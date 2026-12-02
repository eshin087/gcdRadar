import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { log, errorMessage } from "./lib/log";

const exec = promisify(execFile);
const ROOT = process.cwd();

async function git(args: string[]): Promise<string> {
  const { stdout } = await exec("git", args, { cwd: ROOT, maxBuffer: 10 * 1024 * 1024 });
  return stdout.trim();
}

export interface CommitResult {
  committed: boolean;
  pushed: boolean;
  sha?: string;
}

/** Appended to the commit subject when the site need not be rebuilt for it; such a commit never pings the deploy hook. */
export const NO_SITE_CHANGE = "[no site change]";

/**
 * When the site was last rebuilt, as far as the branch knows: the committer
 * date (ISO 8601) of the newest commit whose subject lacks the marker, which
 * is the commit Vercel last built (a data run that was due a rebuild, a merge
 * to main, a manual run). Null when git cannot say (no repository, a shallow
 * clone holding only marked commits), so the caller falls back to the run's
 * own start hour.
 */
export async function lastDeployingCommitAt(): Promise<string | null> {
  try {
    const out = await git(["log", "-1", "--format=%cI", "--fixed-strings", `--grep=${NO_SITE_CHANGE}`, "--invert-grep"]);
    return out && Number.isFinite(Date.parse(out)) ? out : null;
  } catch (err) {
    log.warn("git: could not read the last deploying commit", { error: errorMessage(err).slice(0, 200) });
    return null;
  }
}

function minutesSince(iso: string, now: number): number | null {
  const t = Date.parse(iso);
  return Number.isFinite(t) ? Math.max(0, (now - t) / 60_000) : null;
}

/**
 * How main has been used lately, for collector/cadence.ts: minutes since the
 * branch's newest commit, minutes since the newest data commit of a sweep
 * (subject "data: run …"), and commits in the last 24 hours. Each is null
 * when git cannot say, and the caller then commits and sweeps as before.
 */
export async function mainActivity(now = Date.now()): Promise<{ sinceLastCommit: number | null; sinceLastDataCommit: number | null; commitsLastDay: number | null }> {
  const read = async (args: string[]): Promise<string | null> => {
    try {
      return await git(args);
    } catch (err) {
      log.warn("git: could not read the branch's recent activity", { error: errorMessage(err).slice(0, 200) });
      return null;
    }
  };
  const [last, lastData, count] = await Promise.all([
    read(["log", "-1", "--format=%cI"]),
    read(["log", "-1", "--format=%cI", "--fixed-strings", "--grep=data: run "]),
    read(["rev-list", "--count", `--since=${new Date(now - 86_400_000).toISOString()}`, "HEAD"]),
  ]);
  const n = count === null ? NaN : Number(count);
  return {
    sinceLastCommit: last ? minutesSince(last, now) : null,
    sinceLastDataCommit: lastData ? minutesSince(lastData, now) : null,
    commitsLastDay: Number.isInteger(n) ? n : null,
  };
}

/**
 * Stages the data directory, commits as the configured identity (the repo
 * owner's, so Vercel's Hobby plan deploys the push) and pushes with a
 * rebase-and-retry loop. Never force-pushes. Pings the deploy hook if set,
 * unless `deploy: false` or the message carries NO_SITE_CHANGE. Since
 * 2026-12-02 the hook is the only way main is deployed (vercel.json turns
 * off Vercel's own deployments of main), so a commit that needs the site
 * rebuilt must reach this ping.
 */
export async function commitAndPush(message: string, opts: { push?: boolean; deploy?: boolean } = {}): Promise<CommitResult> {
  await git(["add", "--", "data"]);
  try {
    await git(["diff", "--cached", "--quiet"]);
    log.info("git: no data changes to commit");
    return { committed: false, pushed: false };
  } catch {
    // there are staged changes
  }
  // Identity: explicit variables (set on the repo for Actions) win; on a
  // runner without them fall back to the Actions bot; locally use whatever
  // git is configured with (the owner's own identity).
  const name = process.env.COLLECTOR_GIT_NAME;
  const email = process.env.COLLECTOR_GIT_EMAIL;
  const identity =
    name && email
      ? ["-c", `user.name=${name}`, "-c", `user.email=${email}`]
      : process.env.GITHUB_ACTIONS
        ? ["-c", "user.name=github-actions[bot]", "-c", "user.email=41898282+github-actions[bot]@users.noreply.github.com"]
        : [];
  await git([...identity, "commit", "-q", "-m", message]);
  const sha = await git(["rev-parse", "--short", "HEAD"]);
  const author = await git(["log", "-1", "--format=%an"]);
  log.info(`git: committed ${sha}`, { author });
  if (opts.push === false) return { committed: true, pushed: false, sha };

  const branch = (await git(["rev-parse", "--abbrev-ref", "HEAD"])) || "main";
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      await git(["push", "origin", `HEAD:${branch}`]);
      log.info("git: pushed", { branch, attempt });
      if (opts.deploy !== false && !message.split("\n", 1)[0]!.includes(NO_SITE_CHANGE)) await pingDeployHook();
      else log.info("git: bookkeeping-only commit, deploy hook not pinged");
      return { committed: true, pushed: true, sha };
    } catch (err) {
      log.warn(`git: push failed (attempt ${attempt})`, { error: errorMessage(err).slice(0, 200) });
      try {
        await git([...identity, "pull", "--rebase", "origin", branch]);
      } catch (rebaseErr) {
        // a conflict means another commit changed the same data files (two collector runs from one base);
        // name them, give up on this run's commit, and leave the next run to redo the work from the tip
        const conflicts = (await git(["diff", "--name-only", "--diff-filter=U"]).catch(() => "")).split("\n").filter(Boolean);
        log.error("git: rebase failed", { error: errorMessage(rebaseErr).slice(0, 600), conflicts });
        await git(["rebase", "--abort"]).catch(() => undefined);
        break;
      }
    }
  }
  return { committed: true, pushed: false, sha };
}

async function pingDeployHook(): Promise<void> {
  const hook = process.env.VERCEL_DEPLOY_HOOK;
  if (!hook) {
    // in Actions this means the site is not rebuilt; a local run's push is deployed by .github/workflows/deploy.yml
    log.warn("VERCEL_DEPLOY_HOOK is not set: the deploy hook was not pinged for this commit");
    return;
  }
  try {
    const res = await fetch(hook, { method: "POST" });
    log.info("vercel deploy hook pinged", { status: res.status });
  } catch (err) {
    log.warn("vercel deploy hook failed", { error: errorMessage(err) });
  }
}

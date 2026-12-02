import { existsSync, readFileSync } from "node:fs";
import { appendFile } from "node:fs/promises";
import path from "node:path";
import { briefingCommitMessage, briefingMarkdown, readBriefings, runBriefing } from "./briefing";
import { BUDGET_GAP_MINUTES, commitsSweep, overPushBudget, PUSH_BUDGET, quietSweep } from "./cadence";
import { commitAndPush, lastDeployingCommitAt, mainActivity, NO_SITE_CHANGE } from "./git";
import { liveFilesFromDisk, publishLive, type LivePublishResult } from "./live";
import { loadConfig } from "./lib/config";
import { errorMessage, log, setVerbose } from "./lib/log";
import { BOOKKEEPING_FILES, loadState } from "./lib/state";
import { cveClashes } from "./pipeline/dedupe";
import { classificationStalled, runSummaryMarkdown } from "./pipeline/health";
import { runCollector, type RunOptions } from "./pipeline/run";
import type { Incident, RunRecord } from "../lib/schema";
import { maybeUpdateRadar } from "./radar";
import { runReview, runReviewBatch } from "./review/index";
import { readAllStats, runStats } from "./stats/index";
import { STATS_FILES } from "../lib/stats-schema";

/**
 * gcdRadar collector.
 *
 *   npm run collect                     fetch, classify, publish, commit, push
 *   npm run collect -- --dry-run        everything except writing and committing
 *   npm run collect -- --source=hn      only these sources (comma-separated), ignoring schedules
 *   npm run backfill -- <source> --since=2016-01-01
 *   npm run validate                    Zod-validate every file under /data; fail if two records are about one CVE
 *   npm run review                      walk the review queue interactively
 *   npm run review -- --approve=AIR-2026-0001 --reject=AIR-2026-0002 --reason="…"   decide without the walkthrough
 *   npm run radar                       refresh data/radar.json now (--dry-run to only test the token)
 *   npm run stats                       refresh the statistics files under data/stats (--force, --only=kev,epss, --dry-run)
 *   npm run briefing                    write data/briefings/<week>.json for the ISO week that ended on Sunday (skips if present)
 *   npm run briefing -- --week=2026-W41 --weeks=8 --force   a given week, the 8 weeks ending there, rewrite existing ones
 *
 * Flags: --limit=N  --since=YYYY-MM-DD  --no-enrich  --no-commit  --verbose
 */

function loadDotEnv() {
  const file = path.join(process.cwd(), ".env");
  if (!existsSync(file)) return;
  for (const line of readFileSync(file, "utf8").split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
    if (!m) continue;
    const value = m[2]!.replace(/^["']|["']$/g, "");
    if (value && !process.env[m[1]!]) process.env[m[1]!] = value;
  }
}

interface Args {
  command: string;
  positional: string[];
  flags: Record<string, string | boolean>;
}

function parseArgs(argv: string[]): Args {
  const flags: Record<string, string | boolean> = {};
  const positional: string[] = [];
  for (const a of argv) {
    if (a.startsWith("--")) {
      const [k, v] = a.slice(2).split("=", 2);
      flags[k!] = v ?? true;
    } else positional.push(a);
  }
  return { command: positional.shift() ?? "run", positional, flags };
}

/**
 * The deploy windows: the UTC hours by which the site must have been rebuilt.
 * Every run that changed something commits and pushes its data (a quiet
 * sweep is not committed, collector/cadence.ts), but a scheduled run leaves the
 * marker off its subject and pings the deploy hook only when a window has
 * opened since the last commit that rebuilt the site (windowOpenedSince); the
 * others carry "[no site change]" and Vercel skips their build. Until
 * 2026-11-01 every run with new data deployed (about 30 builds a day of a
 * 3,400-page site), which filled the Vercel account's deployment storage.
 * Until 2026-11-09 a run had to start inside a window hour, and GitHub's thin
 * schedule (three to five runs a day) skipped both windows on some days, so
 * the site once went three days without a rebuild. Two windows a day keep the
 * site within half a day of the data at no more than two builds a day from
 * the collector; a merge to main still deploys at once with everything
 * collected so far. COLLECTOR_DEPLOY_HOURS (comma-separated UTC hours, "*"
 * for every run) overrides the default.
 */
export const DEFAULT_DEPLOY_HOURS_UTC: readonly number[] = [6, 18];

const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;

export function deployHours(env: Record<string, string | undefined> = process.env): readonly number[] | "*" {
  const raw = env.COLLECTOR_DEPLOY_HOURS?.trim();
  if (!raw) return DEFAULT_DEPLOY_HOURS_UTC;
  if (raw === "*") return "*";
  const hours = raw.split(",").map((h) => Number(h.trim())).filter((h) => Number.isInteger(h) && h >= 0 && h < 24);
  return hours.length ? hours : DEFAULT_DEPLOY_HOURS_UTC;
}

/** True when a run started at `startedAt` (ISO, UTC) falls in a deploy window: the fallback when git cannot say when the site was last rebuilt. */
export function inDeployWindow(startedAt: string, hours: readonly number[] | "*" = deployHours()): boolean {
  if (hours === "*") return true;
  const h = new Date(startedAt).getUTCHours();
  return Number.isFinite(h) && hours.includes(h);
}

/**
 * True when a deploy window opened after `sinceAt` (the last commit that
 * rebuilt the site) and no later than `startedAt` (this run's start). The
 * windows are deadlines, not slots a run has to hit: a run deploys when the
 * site has missed one, however thin the schedule, and a second run inside the
 * same window does not deploy again.
 */
export function windowOpenedSince(sinceAt: string, startedAt: string, hours: readonly number[] | "*" = deployHours()): boolean {
  if (hours === "*") return true;
  const from = Date.parse(sinceAt);
  const to = Date.parse(startedAt);
  if (!hours.length || !Number.isFinite(from) || !Number.isFinite(to) || to <= from) return false;
  if (to - from >= DAY_MS) return true; // a full day holds every window hour once
  const d = new Date(from);
  const midnight = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate());
  for (const day of [midnight, midnight + DAY_MS]) {
    for (const h of hours) {
      const w = day + h * HOUR_MS;
      if (w > from && w <= to) return true;
    }
  }
  return false;
}

/**
 * The data commit's subject: what the run changed. The subject ends with the
 * marker that keeps the deploy hook from being pinged (collector/git.ts and
 * .github/workflows/deploy.yml), so no build is spent on it,
 * when only bookkeeping files changed (the run ledger, seen and pending lists,
 * collector state) or when no deploy window has opened since the site was
 * last rebuilt (`deployNow` false; see windowOpenedSince).
 */
export function runCommitMessage(record: RunRecord, changedFiles: string[] = [], radarChanged = false, deployNow = true): string {
  const c = record.counts;
  const base = `data: run ${record.started_at.slice(0, 16)}Z (+${c.published} published, +${c.review} review, ${c.merged} merged, ${c.updated ?? 0} updated, ${c.closed ?? 0} closed)`;
  return !deployNow || siteUnchanged(changedFiles, radarChanged) ? `${base} ${NO_SITE_CHANGE}` : base;
}

/** True when every changed file is bookkeeping (and the radar sidebar data did not change). */
export function siteUnchanged(changedFiles: string[], radarChanged: boolean): boolean {
  return !radarChanged && changedFiles.length > 0 && changedFiles.every((f) => BOOKKEEPING_FILES.has(f));
}

/** `npm run validate`: the checks beyond the schemas, as messages. */
export function validateLifecycle(incidents: Incident[]): string[] {
  const problems: string[] = [];
  for (const i of incidents) {
    if (i.timeline) {
      for (let k = 1; k < i.timeline.length; k++) {
        const a = i.timeline[k - 1]!;
        const b = i.timeline[k]!;
        if (a.date > b.date || (a.date === b.date && a.added_at > b.added_at)) {
          problems.push(`${i.id}: timeline is not sorted at entry ${k}`);
          break;
        }
      }
    }
    if (i.state === "closed" && !i.closed_at) problems.push(`${i.id}: closed without closed_at`);
    if (i.state === "live" && i.closed_at) problems.push(`${i.id}: live with closed_at`);
  }
  return problems;
}

function summarize(summary: Awaited<ReturnType<typeof runCollector>>) {
  const c = summary.record.counts;
  log.info(
    `run ${summary.record.id}: fetched ${c.fetched} · prefiltered ${c.prefiltered} · merged ${c.merged} · classified ${c.classified} · published ${c.published} · review ${c.review} · rejected ${c.rejected} · pending ${c.pending} · updated ${c.updated ?? 0} · closed ${c.closed ?? 0} · reopened ${c.reopened ?? 0}`,
  );
  const l = summary.record.llm;
  log.info(`llm: ${l.calls} calls, ${l.prompt_tokens} prompt + ${l.completion_tokens} completion tokens`, l.by_model);
  for (const e of summary.record.errors) log.warn(`error: ${e}`);
}

async function main() {
  loadDotEnv();
  const { command, positional, flags } = parseArgs(process.argv.slice(2));
  if (flags["verbose"]) setVerbose(true);
  const dryRun = Boolean(flags["dry-run"]);
  const sourceIds = typeof flags["source"] === "string" ? flags["source"].split(",").map((s) => s.trim()).filter(Boolean) : undefined;
  const limit = typeof flags["limit"] === "string" ? Number(flags["limit"]) : undefined;
  const since = typeof flags["since"] === "string" ? flags["since"] : undefined;
  const enrich = !flags["no-enrich"];
  const commit = !flags["no-commit"] && !dryRun;

  switch (command) {
    case "run": {
      const opts: RunOptions = {
        mode: dryRun ? "dry-run" : process.env.GITHUB_ACTIONS ? "scheduled" : "manual",
        dryRun,
        sourceIds,
        limit,
        since,
        enrich,
      };
      // how main has been used lately: a quiet sweep is committed only hourly, and a fuse slows the sweeps
      // down when main has taken its day's commits (collector/cadence.ts)
      const fullSweep = opts.mode === "scheduled" && !sourceIds;
      const activity = fullSweep ? await mainActivity() : null;
      if (activity && overPushBudget(activity.commitsLastDay, activity.sinceLastDataCommit)) {
        const note = `main has taken ${activity.commitsLastDay} commits in 24 hours (budget ${PUSH_BUDGET}): this sweep is skipped, and sweeps run at most every ${BUDGET_GAP_MINUTES} minutes until the count falls`;
        log.warn(note);
        if (process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY, `> ⚠️ ${note}.\n`);
        return;
      }
      const summary = await runCollector(opts);
      summarize(summary);
      const config = loadConfig();
      const settings = config.settings;
      const radarChanged = !sourceIds ? await maybeUpdateRadar(settings, { dryRun }) : false;
      const schedules = new Map(config.sources.map((s) => [s.id, s.schedule]));
      // Is this sweep committed whatever the statistics find? Then the fix stage may also re-read the entries it
      // already holds: a re-read moves only their lookup stamps, which need a commit to persist, and must not
      // be the reason a quiet sweep reaches main (collector/cadence.ts). A new CVE is looked up on any sweep.
      const committedAnyway =
        !fullSweep || commitsSweep(quietSweep({ changedFiles: summary.changedFiles, sideChanged: radarChanged, record: summary.record, lookedUp: summary.lookedUp, schedules }), activity?.sinceLastCommit ?? null);
      // the statistics files (data/stats): each due on its own cadence (the KEV catalog every sweep, most once a day), skipped in dry runs so a pipeline rehearsal stays quick
      const stats = !sourceIds && !dryRun ? await runStats(settings, { rechecks: committedAnyway }) : null;
      const statsChanged = (stats?.changed.length ?? 0) > 0;
      // a stats file whose lookup stamps alone moved (fixes.json) is committed with the run, but is no reason to rebuild the site
      const statsTouched = (stats?.touched.length ?? 0) > 0;
      const sideChanged = radarChanged || statsChanged;
      const quiet = fullSweep && quietSweep({ changedFiles: summary.changedFiles, sideChanged: sideChanged || statsTouched, record: summary.record, lookedUp: summary.lookedUp, schedules });
      const commitNow = commitsSweep(quiet, activity?.sinceLastCommit ?? null);
      if (commit && !commitNow) log.info("a quiet sweep: nothing but the run ledger changed, so nothing is committed (the ledger is committed at least hourly)", { minutes_since_last_commit: Math.round(activity?.sinceLastCommit ?? 0) });
      let unpushed = false;
      if (commit && commitNow && (summary.changedFiles.length || sideChanged || statsTouched)) {
        // a scheduled run rebuilds the site only when a deploy window has opened since the last commit that
        // rebuilt it (the windows are deadlines, so a thin schedule cannot leave the site stale for days);
        // a manual run (the owner at the keyboard) deploys as before
        const lastRebuild = opts.mode === "scheduled" ? await lastDeployingCommitAt() : null;
        const deployNow =
          opts.mode !== "scheduled" ||
          (lastRebuild ? windowOpenedSince(lastRebuild, summary.record.started_at) : inDeployWindow(summary.record.started_at));
        // nothing but lookup stamps: bookkeeping too, even when the run itself wrote no file
        const stampsOnly = statsTouched && !sideChanged && summary.changedFiles.length === 0;
        const quiet = !deployNow || stampsOnly || siteUnchanged(summary.changedFiles, sideChanged);
        if (!deployNow) log.info("no deploy window has opened since the site was last rebuilt: the data is committed, the site is rebuilt at the next window", { last_rebuild: lastRebuild, hours: deployHours() });
        else if (opts.mode === "scheduled") log.info("a deploy window has opened since the site was last rebuilt: this run rebuilds it", { last_rebuild: lastRebuild, hours: deployHours() });
        const result = await commitAndPush(runCommitMessage(summary.record, summary.changedFiles, sideChanged, deployNow && !stampsOnly), { deploy: !quiet });
        unpushed = result.committed && !result.pushed;
      }
      // The live layer: every full sweep posts what the home page and the live board redraw from to the
      // `live` branch (collector/live.ts), committed to main or not. Not after a failed push to main: the
      // next sweep redoes that work and could give a record another id.
      let live: LivePublishResult | null = null;
      if (commit && !sourceIds && !unpushed) {
        try {
          live = await publishLive(await liveFilesFromDisk(summary.record.finished_at), summary.record.finished_at);
        } catch (err) {
          live = { published: false, files: 0, bytes: 0, error: errorMessage(err).slice(0, 400) };
          log.warn("live: the sweep's files could not be built; the page keeps the last ones", { error: live.error });
        }
      }
      // Health: a job summary on Actions, and a failed job (owner gets an email) when classification
      // has stalled or the data commit could not be pushed (rejected by push protection, or the network).
      const stalled = dryRun ? false : classificationStalled((await loadState()).runs, settings.alerts.stalled_runs);
      let md = runSummaryMarkdown(summary.record, { stalled, stalledRuns: settings.alerts.stalled_runs, pendingWarn: settings.alerts.pending_warn });
      if (unpushed) {
        md += "\n\n> ❌ The data commit was made but could not be pushed. If GitHub's push protection rejected it, open the run log for the bypass link or remove the flagged text; the next run retries the push.";
      }
      if (commit && !commitNow) md += "\n\nA quiet sweep: nothing but the run ledger changed, so nothing was committed to `main`.";
      if (live?.published) md += `\n\nLive files published to the \`live\` branch: ${live.files} files, ${Math.round(live.bytes / 1024)} KB.`;
      else if (live) md += `\n\n> ⚠️ The live files were not published (${live.error ?? "unknown error"}); the pages keep the last sweep's until the next one.`;
      if (process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY, `${md}\n`);
      if (stalled) {
        log.error(`classification has stalled: the last ${settings.alerts.stalled_runs} scheduled runs classified nothing while candidates waited`);
        process.exitCode = 2;
      }
      if (unpushed) {
        log.error("git: the data commit was not pushed; the site will not update until a push succeeds");
        process.exitCode = 2;
      }
      return;
    }
    case "backfill": {
      const source = positional[0];
      if (!source) throw new Error("backfill needs a source id, e.g. npm run backfill -- atlas --since=2016-01-01");
      const summary = await runCollector({ mode: "backfill", dryRun, sourceIds: [source], limit, since: since ?? "2016-01-01", enrich });
      summarize(summary);
      if (commit && summary.changedFiles.length) {
        const c = summary.record.counts;
        await commitAndPush(`data: backfill ${source} (+${c.published} published, +${c.review} review)`);
      }
      return;
    }
    case "stats": {
      const settings = loadConfig().settings;
      const only = typeof flags["only"] === "string" ? flags["only"].split(",").map((s) => s.trim()).filter(Boolean) : undefined;
      const result = await runStats(settings, { dryRun, force: Boolean(flags["force"]), only });
      if (commit && result.changed.length) {
        await commitAndPush(`data: stats refresh (${result.changed.map((f) => path.basename(f, ".json")).join(", ")})`);
      } else if (commit && result.touched.length) {
        // only lookup stamps moved: nothing the site shows changed, so no build
        await commitAndPush(`data: stats lookups (${result.touched.map((f) => path.basename(f, ".json")).join(", ")}) ${NO_SITE_CHANGE}`, { deploy: false });
      }
      if (result.failed.length) process.exitCode = 2;
      return;
    }
    case "validate": {
      loadConfig();
      const stats = await readAllStats();
      for (const [key, file] of Object.entries(STATS_FILES) as [keyof typeof STATS_FILES, string][]) {
        if (stats[key] === null && existsSync(path.join(process.cwd(), "data", "stats", file))) {
          log.error(`data/stats/${file} does not match its schema`);
          process.exitCode = 1;
          return;
        }
      }
      const state = await loadState();
      const clashes = cveClashes([...state.incidents, ...state.review]);
      if (clashes.length) {
        log.error(`${clashes.length} CVE id(s) are the subject of more than one record (see docs/cve-dedup.md)`, { clashes: clashes.slice(0, 20) });
        process.exitCode = 1;
        return;
      }
      const lifecycle = validateLifecycle([...state.incidents, ...state.review]);
      if (lifecycle.length) {
        log.error(`${lifecycle.length} lifecycle problem(s)`, { problems: lifecycle.slice(0, 20) });
        process.exitCode = 1;
        return;
      }
      const withLane = state.incidents.filter((i) => i.lane !== undefined).length;
      const live = state.incidents.filter((i) => i.state === "live").length;
      const briefings = await readBriefings();
      log.info("config and data files are valid", {
        incidents: state.incidents.length,
        review: state.review.length,
        rejected: state.rejected.length,
        pending: state.pending.length,
        seen: Object.keys(state.seen).length,
        runs: state.runs.length,
        briefings: briefings.length,
        with_lane: withLane,
        live,
        sources_remembered: Object.keys(state.collector.sources).length,
      });
      return;
    }
    case "briefing": {
      const week = typeof flags["week"] === "string" ? flags["week"] : undefined;
      const weeks = typeof flags["weeks"] === "string" ? Number(flags["weeks"]) : undefined;
      if (weeks !== undefined && !(Number.isInteger(weeks) && weeks >= 1)) throw new Error("--weeks needs a whole number of weeks, e.g. --weeks=8");
      const summary = await runBriefing({ week, weeks, force: Boolean(flags["force"]), dryRun });
      log.info(
        `briefing: ${summary.written.length} written, ${summary.skipped.length} skipped${summary.withoutNarrative.length ? `, ${summary.withoutNarrative.length} without a narrative (${summary.withoutNarrative.join(", ")})` : ""}`,
        { llm: summary.llm },
      );
      if (process.env.GITHUB_STEP_SUMMARY && summary.written.length) {
        await appendFile(process.env.GITHUB_STEP_SUMMARY, `${summary.written.map(briefingMarkdown).join("\n\n")}\n`);
      }
      if (commit && summary.written.length) {
        const result = await commitAndPush(briefingCommitMessage(summary.written));
        if (result.committed && !result.pushed) {
          log.error("git: the briefing commit was not pushed; the site will not show it until a push succeeds");
          process.exitCode = 2;
        }
      }
      return;
    }
    case "review": {
      const list = (v: string | boolean | undefined) => (typeof v === "string" ? v.split(",").map((s) => s.trim()).filter(Boolean) : []);
      const approve = list(flags["approve"]);
      const rejectIds = list(flags["reject"]);
      if (approve.length || rejectIds.length) {
        await runReviewBatch({ approve, reject: rejectIds, reason: typeof flags["reason"] === "string" ? flags["reason"] : undefined, commit });
      } else {
        await runReview();
      }
      return;
    }
    case "radar": {
      const changed = await maybeUpdateRadar(loadConfig().settings, { dryRun, force: true });
      if (changed && commit) await commitAndPush("data: radar refresh");
      return;
    }
    default:
      throw new Error(`unknown command "${command}"`);
  }
}

main().catch((err) => {
  log.error(errorMessage(err));
  if (process.env.COLLECTOR_DEBUG === "1" && err instanceof Error) console.error(err.stack);
  process.exit(1);
});

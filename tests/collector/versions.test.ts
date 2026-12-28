import { describe, expect, it } from "vitest";
import { guardVersions, namedNumbers } from "@/collector/lib/versions";
import { buildIncident } from "@/collector/pipeline/publish";
import { applyModelUpdate } from "@/collector/pipeline/update";
import { withLifecycle } from "@/lib/lifecycle";
import { IncidentSchema } from "@/lib/schema";
import type { ClassificationItem } from "@/collector/llm/schemas";
import { incident } from "../fixtures";
import { candidate, classification } from "./helpers";

const NOW = "2026-12-28T06:07:40.675Z";

/** AIR-2026-2994 as the model wrote it: 1.2.32 and 1.3.0 did not exist, and the report named neither. */
const cactiReport = candidate({
  title: "Critical Cacti flaw lets attackers create admin accounts without logging in on some nginx setups",
  url: "https://example.org/cacti",
  published_at: "2026-12-28",
  hint: "The flaw is rated 9.8. The advisory lists versions 1.2.0 through 1.2.31 as affected.",
});
const cactiAnswer = classification({
  type: "not_ai",
  categories: ["general"],
  severity: 2,
  incident_date: "2026-12-27",
  title: "Cacti Flaw Allows Unauthenticated Administrator Account Creation",
  summary: "A critical flaw in Cacti lets attackers create administrator accounts on some nginx setups. The project released versions 1.2.32 and 1.3.0 to address it.",
  affected: ["Cacti 1.2.0 to 1.2.31"],
  fixed_in: ["Cacti 1.2.32", "Cacti 1.3.0"],
  action: "Update to Cacti version 1.2.32 or 1.3.0.",
  severity_note: "Critical vendor advisory with a patch released.",
  patch_status: "patched",
  cvss: 9.8,
});

/** The guard's verdict on one answer to a report with this text. */
function guard(text: string, answer: Partial<ClassificationItem>) {
  return guardVersions(classification(answer), namedNumbers([candidate({ title: "A report", url: "https://example.org/r", hint: text })]));
}

describe("version guard on a new record", () => {
  it("leaves out fixed versions the report does not name, and everything built on them", () => {
    const { item, dropped } = guardVersions(cactiAnswer, namedNumbers([cactiReport]));
    expect(item.affected).toEqual(["Cacti 1.2.0 to 1.2.31"]);
    expect(item.fixed_in).toEqual([]);
    expect(item.patch_status).toBe("unknown");
    expect(item.action).toBe("");
    expect(item.severity_note).toBe("");
    expect(item.summary).toBe("A critical flaw in Cacti lets attackers create administrator accounts on some nginx setups.");
    expect(dropped).toHaveLength(5);
  });

  it("does so on the way into a record, which still validates", () => {
    const inc = buildIncident({ primary: cactiReport, members: [cactiReport] }, cactiAnswer, "published", "AIR-2026-9101", "cacti", NOW);
    expect(IncidentSchema.safeParse(inc).success).toBe(true);
    expect([inc.patch_status, inc.fixed_in, inc.action]).toEqual(["unknown", [], ""]);
    // a second report in the cluster that names the release settles it
    const release = candidate({ title: "Cacti 1.2.32 and 1.3.0 close admin account hole", url: "https://example.org/cacti-2", published_at: "2026-12-28" });
    const fixed = buildIncident({ primary: cactiReport, members: [cactiReport, release] }, cactiAnswer, "published", "AIR-2026-9102", "cacti-2", NOW);
    expect([fixed.patch_status, fixed.fixed_in, fixed.action]).toEqual(["patched", cactiAnswer.fixed_in, cactiAnswer.action]);
  });

  it("does not let the number after the last affected version stand in for the vendor's (AIR-2026-1642)", () => {
    const text = "IBM Langflow OSS 1.0.0 through 1.12.8 could allow a remote attacker to execute commands on the server. CVSS 8.8 HIGH.";
    const invented = guard(text, { affected: ["IBM Langflow OSS 1.0.0 to 1.12.8"], fixed_in: ["1.12.9"], action: "Update to version 1.12.9 or later." });
    expect([invented.item.affected, invented.item.fixed_in, invented.item.action, invented.item.patch_status]).toEqual([["IBM Langflow OSS 1.0.0 to 1.12.8"], [], "", "unknown"]);
    const stated = guard(`${text} Upgrade to 1.13.0.`, { fixed_in: ["1.13.0"], action: "Update to version 1.13.0 or later." });
    expect(stated.dropped).toEqual([]);
  });

  it("keeps a version the report names, however either of them writes it", () => {
    const cases: [text: string, entry: string][] = [
      ["Fixed in v1.107.1.", "LiteLLM 1.107.1"],
      ["Apple released iOS 26.5.", "iOS 26.5.0"],
      ["Clean packages are 2.3-53.1 and 2.3-50ubuntu1.1.", "anacron 2.3-50ubuntu1.1"],
      ["Resolved in 25.1.1.3 and 22.8R2.6.", "Connect Secure 22.8R2.6"],
      ["llama.cpp before b12658 is affected.", "llama.cpp b12658"],
      ["Microsoft shipped KB5050009.", "KB5050009"],
      ["Google fixed it in the December bulletin.", "Android December 2026 security patch"],
      ["The vendor has shipped a fix.", "latest release"],
      ["F5 has shipped a fix.", "F5 BIG-IP APM hotfix"],
    ];
    for (const [text, entry] of cases) expect(guardVersions(classification({ fixed_in: [entry] }), namedNumbers([candidate({ title: "A report", url: "https://example.org/r", published_at: "2026-12-02", hint: text })])).item.fixed_in, entry).toEqual([entry]);
  });

  it("lets an affected range be worded differently from its source, but never a fixed version", () => {
    const text = "Starting in version 0.12.0 and prior to version 0.13.5, the handler skips a check.";
    const { item } = guard(text, {
      affected: ["Open WebUI 0.12.0 to 0.13.4", "Open WebUI <= 0.13.4", "Open WebUI 0.13.4 and earlier", "Open WebUI 0.12.0 to 0.13.9"],
      fixed_in: ["Open WebUI 0.13.5", "Open WebUI 0.13.6", "Open WebUI 0.13.4"],
      summary: "A missing check in Open WebUI 0.12.0 through 0.13.4 lets chat owners edit other people's messages. Version 0.13.5 fixes it.",
    });
    expect(item.affected).toEqual(["Open WebUI 0.12.0 to 0.13.4", "Open WebUI <= 0.13.4", "Open WebUI 0.13.4 and earlier"]);
    expect(item.fixed_in).toEqual(["Open WebUI 0.13.5"]);
    expect(item.summary).toContain("0.12.0 through 0.13.4");
    expect(guard("From 1.10.0 until 2.2.0, tokens are accepted.", { affected: ["SDK 2.0.0 to 2.1.x"] }).item.affected).toEqual(["SDK 2.0.0 to 2.1.x"]);
  });

  it("does not mistake amounts, scores and counts for versions", () => {
    const answer = {
      summary: "The gang demanded $1.5 million and leaked 3.5 TB covering 2.1 million customers. The flaw it used scores CVSS 9.8, and 99.9% of servers were patched within 1.5 days.",
      severity_note: "Rated 9.8 by the vendor; loss confirmed.",
      action: "Rotate credentials for all 40 exposed accounts.",
    };
    const { item, dropped } = guard("A gang extorted the company.", answer);
    expect(dropped).toEqual([]);
    expect(item).toMatchObject(answer);
  });

  it("knows a release line by the versions the report names (AIR-2026-2993), but not as a fixed version", () => {
    const answer = {
      summary: "A critical flaw in ActiveMQ Classic and version 6 lets attackers run code without a login. Fixed releases 5.19.13 and 6.4.1 were issued with the advisory.",
      affected: ["ActiveMQ 6.x"],
      fixed_in: ["ActiveMQ 5.19.13", "ActiveMQ 6.4.1"],
      action: "Update to 5.19.13, or to 6.4.1 on version 6.",
    };
    expect(guard("Apache fixed the flaw in 5.19.13 and 6.4.1.", answer).dropped).toEqual([]);
    expect(guard("Apache fixed the flaw in 5.19.13 and 6.4.1.", { fixed_in: ["ActiveMQ 6.4"], action: "Update to 6.4." }).item).toMatchObject({ fixed_in: [], action: "" });
  });

  it("does not take a release line for the release that has the fix", () => {
    const report = "Apache fixed the flaw in 5.19.13 and 6.4.1.";
    const what = "A flaw in ActiveMQ lets attackers run code on the server without a login.";
    expect(guard(report, { summary: `${what} Version 6.4 fixes the vulnerability.`, patch_status: "patched" }).item).toMatchObject({ summary: what, patch_status: "unknown" });
    expect(guard(report, { summary: `${what} It affects 5.19.x and the 6.4 branch.` }).dropped).toEqual([]);
  });

  it("reads a build number in running text, and takes the advice out with it", () => {
    const report = "llama.cpp builds up to b12658 are affected.";
    const what = "A flaw in llama.cpp lets a crafted file run code on the computer that loads it.";
    const invented = { summary: `${what} Build b12659 fixes it.`, fixed_in: ["llama.cpp b12659"], action: "Upgrade llama.cpp to b12659.", patch_status: "patched" as const };
    const nothing = { summary: what, fixed_in: [], action: "", patch_status: "unknown" };
    expect(guard(report, invented).item).toMatchObject(nothing);
    expect(guard(report, { ...invented, fixed_in: [] }).item).toMatchObject(nothing);
    expect(guard(report, { summary: "A B2B platform that runs llama.cpp b12658 was breached." }).dropped).toEqual([]);
  });

  it("reads the version fields of a GitHub advisory, and lets the title speak when the summary's opening goes", () => {
    const advisory = candidate({ title: "CVE-2026-1: vLLM flaw", url: "https://github.com/advisories/GHSA-aaaa-bbbb-cccc", extra: { vulnerabilities: [{ package: "vllm", range: "< 0.9.1", first_patched: "0.9.1" }] } });
    expect(guardVersions(classification({ affected: ["vllm < 0.9.1"], fixed_in: ["vllm 0.9.1"] }), namedNumbers([advisory])).dropped).toEqual([]);
    const title = "vLLM flaw lets attackers crash servers";
    expect(guard("A flaw was found.", { title, summary: "Version 0.9.0 crashes and version 0.9.1 fixes it." }).item.summary).toBe(`${title}. The linked report has the details.`);
    expect(guard("A flaw was found.", { title, summary: "Version 0.9.0 crashes on a crafted request. The U.S. agency CISA asks owners to act." }).item.summary).toBe(`${title}. The U.S. agency CISA asks owners to act.`);
  });
});

describe("version guard on a follow-up", () => {
  const answer = { index: 0, add_entry: true, entry: "Cacti ships 1.2.32 with a fix", patch_status: "patched" as const, fixed_in: ["Cacti 1.2.32"], action: "Update Cacti to 1.2.32." };
  const cacti = () =>
    withLifecycle(
      incident({
        first_reported: "2026-12-27",
        patch_status: "unpatched",
        fixed_in: [],
        action: "Make nginx return 404 for PHP files that do not exist.",
        timeline: [{ date: "2026-12-28", title: "Corrected: no fixed release exists yet. This record had named Cacti 1.2.32 and 1.3.0.", added_at: NOW }],
      }),
      "2026-12-29",
    );

  it("changes nothing on a version neither the report nor the record names; a correction is not a source for the version it withdraws", () => {
    const t = cacti();
    const report = candidate({ title: "Thousands of Cacti servers still exposed", url: "https://example.org/exposed", published_at: "2026-12-29" });
    applyModelUpdate(t, report, answer, NOW);
    expect([t.patch_status, t.fixed_in, t.action]).toEqual(["unpatched", [], "Make nginx return 404 for PHP files that do not exist."]);
    expect(t.timeline.at(-1)!.title).toBe("Thousands of Cacti servers still exposed");
  });

  it("keeps the fix status when an invented version in the entry is all that a fix rests on", () => {
    const t = cacti();
    const report = candidate({ title: "Thousands of Cacti servers still exposed", url: "https://example.org/exposed", published_at: "2026-12-29" });
    applyModelUpdate(t, report, { ...answer, fixed_in: [], action: "" }, NOW);
    expect([t.patch_status, t.timeline.at(-1)!.title]).toEqual(["unpatched", "Thousands of Cacti servers still exposed"]);
  });

  it("raises the record as soon as a report names the release", () => {
    const t = cacti();
    applyModelUpdate(t, candidate({ title: "Cacti 1.2.32 closes admin account hole", url: "https://example.org/fix", published_at: "2026-12-29" }), answer, NOW);
    expect([t.patch_status, t.fixed_in, t.action]).toEqual(["patched", ["Cacti 1.2.32"], "Update Cacti to 1.2.32."]);
    expect(t.timeline.at(-1)!.title).toBe("Cacti ships 1.2.32 with a fix");
  });

  it("accepts versions the record already announced (AIR-2026-2962: the report of the release may not repeat them)", () => {
    const t = withLifecycle(
      incident({ first_reported: "2026-12-24", patch_status: "unpatched", fixed_in: [], timeline: [{ date: "2026-12-24", title: "Vendor schedules security updates 26.0.8 and 25.0.15", added_at: NOW }] }),
      "2026-12-29",
    );
    const report = candidate({ title: "PaperCut ships emergency updates for exploited flaws", url: "https://example.org/papercut", published_at: "2026-12-29" });
    applyModelUpdate(t, report, { index: 0, add_entry: true, entry: "Vendor releases 26.0.8 and 25.0.15", patch_status: "patched", fixed_in: ["PaperCut 26.0.8", "PaperCut 25.0.15"], action: "Install 26.0.8 or 25.0.15." }, NOW);
    expect([t.patch_status, t.fixed_in]).toEqual(["patched", ["PaperCut 26.0.8", "PaperCut 25.0.15"]]);
  });
});

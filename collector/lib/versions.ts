import type { ClassificationItem, UpdateResult } from "../llm/schemas";
import type { Candidate } from "../sources/types";

/**
 * The version guard. The classifier reads a report's title and an excerpt,
 * and has filled in fixed versions neither of them names: from "1.2.0 through
 * 1.2.31" it wrote "fixed in 1.2.32 and 1.3.0", two releases that did not
 * exist (AIR-2026-2994), and from "1.0.0 through 1.12.8" it wrote 1.12.9
 * where the vendor says 1.13.0 (AIR-2026-1642). A reader acts on these
 * numbers, so one is printed only when the text the model was given names it.
 *
 * An affected range may be worded differently from its source: "before
 * 0.13.5" does mean "through 0.13.4". A fixed version may not: the number
 * after the last affected one is a release nobody announced. What is dropped
 * is not replaced by a guess; the record page takes a CVE's versions from the
 * CVE's own record (collector/stats/fixes.ts).
 */

interface NumberUse {
  raw: string;
  dots: number;
  before: string;
  after: string;
}

function numbers(text: string): NumberUse[] {
  return [...text.matchAll(/\d+(?:\.\d+)*/g)].map((m) => ({
    raw: m[0],
    dots: m[0].split(".").length - 1,
    before: text.slice(0, m.index),
    after: text.slice(m.index + m[0].length),
  }));
}

/** "1.3.0" and "1.3" are the same version, "1.2.3" and "1.2.32" are not. */
function normal(n: string): string {
  return n.replace(/(?:\.0+)+$/, "").replace(/^0+(?=\d)/, "");
}

/** One step up: 0.13.4 → 0.13.5, 0.11 (from "0.11.x") → 0.12. */
function next(version: string): string {
  const parts = version.split(".");
  return [...parts.slice(0, -1), String(Number(parts.at(-1)) + 1)].join(".");
}

/** The numbers a set of reports gives the model, with the version data an advisory carries as fields. */
export function namedNumbers(reports: readonly Candidate[], more: readonly string[] = []): Set<string> {
  const text = [...more];
  for (const c of reports) {
    // "the December update" of a report from 2026 is the December 2026 update
    text.push(c.title, c.hint, c.published_at.slice(0, 4));
    const note = c.extra?.["classifier_hint"];
    if (typeof note === "string") text.push(note);
    const advisory = c.extra?.["vulnerabilities"];
    if (Array.isArray(advisory)) text.push(JSON.stringify(advisory));
  }
  return new Set(numbers(text.join("\n")).map((n) => normal(n.raw)));
}

type Named = ReadonlySet<string>;

const RANGE_OPENS = /^(?:\.x)?\s*(?:through|thru|to|until|up to|before|prior to|<=?|–|-)\s*(?:versions?\s+|v|b)?\d/i;
const RANGE_CLOSES = /(?:\b(?:through|thru|until|up to(?: and including)?)|<=|≤|\d[\w.]*\s*(?:to|–|-))\s*(?:versions?\s+|v|b)?$/i;
const AND_EARLIER = /^(?:\.x)?,?\s*(?:and|or)\s+(?:prior|earlier|below|older|lower)\b/i;

/** The two ends an affected range may have without the source printing them: "2.0.0 to 2.1.x" for a flaw fixed in 2.2.0. */
function impliedByRange(n: NumberUse, named: Named): boolean {
  if ((RANGE_CLOSES.test(n.before) || AND_EARLIER.test(n.after)) && named.has(normal(next(n.raw)))) return true;
  return RANGE_OPENS.test(n.after) && [...named].some((v) => v.startsWith(`${normal(n.raw)}.`));
}

/** The digit of a name ("F5", "Log4j"), not of a version ("v3", "b12658", "R81", "rc2", "8u401"). */
const IN_A_NAME = /(?:^|[^a-z0-9])(?!(?:v|b|r|u|p|kb|sp|rc|ga|fp|alpha|beta|build|update|patch|release|version)$)[a-z]+$/i;

function entryNumbers(entry: string): NumberUse[] {
  return numbers(entry).filter((n) => n.dots > 0 || !IN_A_NAME.test(n.before));
}

/** An amount or a score: "$1.5 million", "CVSS 9.8", "2.1 million people", "3.5 TB", "99.9%". */
const AMOUNT_BEFORE = /(?:[$€£¥]\s?|\b(?:cvss|epss|scor(?:e|es|ed|ing)|rat(?:ed|ing)|severity)\b[^.;,]{0,24})$/i;
const AMOUNT_AFTER = /^\s?(?:%|(?:percent|million|billion|trillion|thousand|bn|m|k|[kmgtp]i?b|terabytes?|gigabytes?|megabytes?|hours?|days?|weeks?|months?|years?|out of|times|x)\b|\/\s?10\b)/i;
/** A whole number is a version only where the text calls it one: "version 9", "build 12658", "KB5050009", "b12658" (not "B2B"). */
const CALLED_VERSION = /(?:\b(?:versions?|releases?|builds?|firmware|patch level)\s+|\bv|\bkb)$/i;
const BUILD_PREFIX = /\bb$/i;

function proseVersions(text: string): NumberUse[] {
  return numbers(text).filter((n) => {
    if (n.dots === 0) return CALLED_VERSION.test(n.before) || (n.raw.length > 2 && BUILD_PREFIX.test(n.before));
    return n.dots > 1 || !(AMOUNT_BEFORE.test(n.before) || AMOUNT_AFTER.test(n.after));
  });
}

const isNamed = (n: NumberUse, named: Named) => named.has(normal(n.raw));
/** "6" or "12.2", of reports that name 6.4.1 or 12.2.14. */
const isLineOfNamed = (n: NumberUse, named: Named) => n.dots < 2 && [...named].some((v) => v.startsWith(`${n.raw}.`));
/** "version 6", "6.4.x", "the 12.2 branch". "Version 6.4 fixes it" names a release, and the wrong one when the fix is 6.4.1. */
const CALLED_LINE = /^(?:\.x\b|\s+(?:branch|line|series|train)\b)/i;
const isCalledLine = (n: NumberUse, named: Named) => (n.dots === 0 || CALLED_LINE.test(n.after)) && isLineOfNamed(n, named);

const affectedEntryHolds = (entry: string, named: Named) => entryNumbers(entry).every((n) => isNamed(n, named) || isLineOfNamed(n, named) || impliedByRange(n, named));
const sentenceHolds = (text: string, named: Named) => proseVersions(text).every((n) => isNamed(n, named) || isCalledLine(n, named) || impliedByRange(n, named));
// a fixed version and an instruction are what a reader acts on: the number itself has to be there
const fixedEntryHolds = (entry: string, named: Named) => entryNumbers(entry).every((n) => isNamed(n, named));
const actionHolds = (text: string, named: Named) => proseVersions(text).every((n) => isNamed(n, named) || (n.dots === 0 && isLineOfNamed(n, named)));

/** Not after an initial: "the U.S. Treasury" is one sentence. */
const SENTENCE_END = /(?<=[.!?])(?<!\b[A-Z]\.)\s+(?=["'“‘(]?[A-Z0-9])/;
const CLAIMS_A_FIX = /\b(?:patch(?:ed|es)?|fix(?:ed|es)?|updates?|upgrades?|hotfix(?:es)?)\b/i;

export interface Guarded<T> {
  item: T;
  /** What was taken out, for the run's log. */
  dropped: string[];
}

function split(list: readonly string[], holds: (entry: string, named: Named) => boolean, named: Named, dropped: string[]): string[] {
  const kept = list.filter((entry) => holds(entry, named));
  dropped.push(...list.filter((entry) => !holds(entry, named)));
  return kept;
}

/** A summary without the sentences that name a version of the model's own; the title takes the place of an opening that goes. */
function heldSummary(summary: string, title: string, named: Named): string {
  const sentences = summary.split(SENTENCE_END);
  const kept = sentences.filter((s) => sentenceHolds(s, named));
  if (kept[0] === sentences[0] && kept.join(" ").length >= 40) return kept.join(" ");
  return [`${title.replace(/[.\s]+$/, "")}.`, ...(kept.length ? kept : ["The linked report has the details."])].join(" ");
}

/**
 * A classification without the versions its reports do not name. A list entry
 * goes, and so does the sentence of the summary that names it; an action or a
 * severity note built on it goes whole. When every fixed version the model
 * claimed was its own, its word that a fix exists goes too: the status reads
 * "unknown" until a source states one.
 */
export function guardVersions(item: ClassificationItem, named: Named): Guarded<ClassificationItem> {
  const dropped: string[] = [];
  const affected = split(item.affected, affectedEntryHolds, named, dropped);
  const fixed_in = split(item.fixed_in, fixedEntryHolds, named, dropped);

  const action = actionHolds(item.action, named) ? item.action : "";
  if (action !== item.action) dropped.push(`action: ${item.action}`);

  const lost = item.summary.split(SENTENCE_END).filter((s) => !sentenceHolds(s, named));
  const summary = lost.length ? heldSummary(item.summary, item.title, named) : item.summary;
  if (lost.length) dropped.push(`summary: ${item.summary}`);

  const inventedFix = fixed_in.length === 0 && (item.fixed_in.length > 0 || action !== item.action || lost.some((s) => CLAIMS_A_FIX.test(s)));
  const patch_status = inventedFix && (item.patch_status === "patched" || item.patch_status === "partial") ? "unknown" : item.patch_status;

  let severity_note = item.severity_note;
  if (severity_note && (!sentenceHolds(severity_note, named) || (patch_status !== item.patch_status && CLAIMS_A_FIX.test(severity_note)))) {
    dropped.push(`severity note: ${severity_note}`);
    severity_note = "";
  }
  return { item: { ...item, affected, fixed_in, action, summary, severity_note, patch_status }, dropped };
}

/**
 * The same rule for a follow-up: `named` holds the numbers of the new report
 * and of the record it was merged into. A timeline entry that names another
 * version gives way to the report's own headline.
 */
export function guardUpdate(result: UpdateResult, report: Candidate, named: Named): Guarded<UpdateResult> {
  const dropped: string[] = [];
  const fixed_in = split(result.fixed_in, fixedEntryHolds, named, dropped);
  const action = actionHolds(result.action, named) ? result.action : "";
  if (action !== result.action) dropped.push(`action: ${result.action}`);
  const entry = sentenceHolds(result.entry, named) ? result.entry : report.title.slice(0, 200);
  if (entry !== result.entry) dropped.push(`entry: ${result.entry}`);
  // decided last: an invented version in the entry alone may be all that "patched" rests on
  const inventedFix = fixed_in.length === 0 && dropped.length > 0;
  const patch_status = inventedFix && (result.patch_status === "patched" || result.patch_status === "partial") ? "keep" : result.patch_status;
  return { item: { ...result, fixed_in, action, entry, patch_status }, dropped };
}

#!/usr/bin/env node
// Slither gate: fail when Slither reports a High or Medium impact finding that has not been
// triaged, and only then.
//
//   slither . --fail-none --json slither.json
//   node scripts/slither-gate.mjs slither.json
//   node scripts/slither-gate.mjs slither.json --reduce docs/audit/slither-report.json
//
// WHY a script and not Slither's own switches. `--fail-medium` fails on every High or Medium
// finding, including the three already read and classified in docs/CONTRACTS-AUDIT.md section 6.
// The usual way to silence a classified finding is a `slither-disable-next-line` comment in the
// source, but the deployed contracts are frozen: a comment changes the metadata hash at the end
// of the runtime bytecode, which the bytecode manifest (deploy/v4/public-stake-v1-bytecode.json)
// pins. Slither's `--triage-database` keeps opaque ids with no reason next to them. So the
// classified findings live in docs/audit/slither-triage.json, each with a verdict and a reason,
// and this script compares a report against that file.
//
// A finding is matched by its detector name plus its description with the line numbers removed
// (Slither writes `(contracts/X.sol#459-486)`; the gate compares `(contracts/X.sol)`). So moving
// code does not reopen a finding, and changing the flagged expression does: the description
// quotes it.
//
// The report is a file a tool wrote and the triage file is hand-edited, so both parsers are
// strict and fail closed: a report that is not exactly the shape Slither writes, an unknown
// impact word, or an empty report while triaged findings are on file is a failure with a
// reason, never a pass.

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
export const DEFAULT_TRIAGE = join(ROOT, "docs/audit/slither-triage.json");

export const IMPACTS = ["High", "Medium", "Low", "Informational", "Optimization"];
export const CONFIDENCES = ["High", "Medium", "Low"];
export const GATED_IMPACTS = ["High", "Medium"];
export const VERDICTS = ["true-issue", "accepted", "false-positive"];

// Bounds on what is read. The full report for this repo is about 1 MiB and 31 findings.
export const MAX_REPORT_BYTES = 64 * 1024 * 1024;
export const MAX_FINDINGS = 10000;
export const MAX_DESCRIPTION_CHARS = 100000;
const CHECK_NAME = /^[a-z0-9][a-z0-9-]{0,79}$/;
const TRIAGE_ID = /^SL-[0-9]{2}$/;

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const fail = (reason) => ({ ok: false, reason });

/// A Slither description without its line numbers, on one line.
export function normalizeDescription(description) {
  return description.replace(/#[0-9]+(?:-[0-9]+)?/g, "").replace(/\s+/g, " ").trim();
}

/// What a finding is matched by: the detector plus the line-free description.
export function findingKey(finding) {
  return `${finding.check}|${normalizeDescription(finding.description)}`;
}

function parseFinding(raw, at) {
  if (!isObject(raw)) return fail(`${at} is not an object`);
  const { check, impact, confidence, description } = raw;
  if (typeof check !== "string" || !CHECK_NAME.test(check)) return fail(`${at}.check is not a detector name`);
  if (typeof impact !== "string" || !IMPACTS.includes(impact)) return fail(`${at}.impact is not one of ${IMPACTS.join(", ")}`);
  if (typeof confidence !== "string" || !CONFIDENCES.includes(confidence)) return fail(`${at}.confidence is not one of ${CONFIDENCES.join(", ")}`);
  if (typeof description !== "string" || description.length > MAX_DESCRIPTION_CHARS) return fail(`${at}.description is not a string of at most ${MAX_DESCRIPTION_CHARS} characters`);
  if (normalizeDescription(description) === "") return fail(`${at}.description is empty`);
  return { ok: true, finding: { check, impact, confidence, description } };
}

/// Parse the text of `slither --json` output (or of a reduced report this script wrote).
/// Returns { ok: true, findings } or { ok: false, reason }. Never throws.
export function parseReport(text) {
  if (typeof text !== "string") return fail("report is not text");
  if (text.length > MAX_REPORT_BYTES) return fail(`report is larger than ${MAX_REPORT_BYTES} bytes`);
  let json;
  try {
    json = JSON.parse(text);
  } catch (e) {
    return fail(`report is not JSON (${String(e.message).slice(0, 120)})`);
  }
  if (!isObject(json)) return fail("report is not a JSON object");
  // Slither writes success:false with an error string when compilation or analysis failed.
  if (json.success !== true) return fail(`slither did not succeed: ${String(json.error).slice(0, 300)}`);
  if (!isObject(json.results)) return fail("report.results is not an object");
  // No findings at all is written as `"results": {}`.
  const detectors = Object.hasOwn(json.results, "detectors") ? json.results.detectors : [];
  if (!Array.isArray(detectors)) return fail("report.results.detectors is not an array");
  if (detectors.length > MAX_FINDINGS) return fail(`report has more than ${MAX_FINDINGS} findings`);
  const findings = [];
  for (let i = 0; i < detectors.length; i++) {
    const parsed = parseFinding(detectors[i], `report.results.detectors[${i}]`);
    if (!parsed.ok) return parsed;
    findings.push(parsed.finding);
  }
  return { ok: true, findings };
}

/// Parse docs/audit/slither-triage.json. Returns { ok: true, entries, meta } or
/// { ok: false, reason }. Never throws. Only High and Medium findings are listed one by one;
/// the lower impacts are classified per detector in docs/CONTRACTS-AUDIT.md and never gate.
export function parseTriage(text) {
  if (typeof text !== "string") return fail("triage file is not text");
  if (text.length > MAX_REPORT_BYTES) return fail("triage file is too large");
  let json;
  try {
    json = JSON.parse(text);
  } catch (e) {
    return fail(`triage file is not JSON (${String(e.message).slice(0, 120)})`);
  }
  if (!isObject(json)) return fail("triage file is not a JSON object");
  if (json.schemaVersion !== 1) return fail("triage file schemaVersion is not 1");
  if (!Array.isArray(json.findings) || json.findings.length > MAX_FINDINGS) return fail("triage.findings is not an array");
  const entries = [];
  const ids = new Set();
  const keys = new Set();
  for (let i = 0; i < json.findings.length; i++) {
    const raw = json.findings[i];
    const at = `triage.findings[${i}]`;
    const parsed = parseFinding(raw, at);
    if (!parsed.ok) return parsed;
    if (!GATED_IMPACTS.includes(parsed.finding.impact)) return fail(`${at}.impact must be High or Medium: lower impacts are not gated`);
    if (typeof raw.id !== "string" || !TRIAGE_ID.test(raw.id)) return fail(`${at}.id is not of the form SL-01`);
    if (ids.has(raw.id)) return fail(`${at}.id ${raw.id} is used twice`);
    if (typeof raw.verdict !== "string" || !VERDICTS.includes(raw.verdict)) return fail(`${at}.verdict is not one of ${VERDICTS.join(", ")}`);
    if (typeof raw.reason !== "string" || raw.reason.trim().length < 20) return fail(`${at}.reason must say why, in at least 20 characters`);
    const key = findingKey(parsed.finding);
    if (keys.has(key)) return fail(`${at} repeats an earlier finding`);
    ids.add(raw.id);
    keys.add(key);
    entries.push({ ...parsed.finding, id: raw.id, verdict: raw.verdict, reason: raw.reason, key });
  }
  const meta = {};
  for (const name of ["slither", "cryticCompile", "commit", "date"]) {
    if (typeof json[name] === "string" && json[name].length <= 100) meta[name] = json[name];
  }
  return { ok: true, entries, meta };
}

/// Compare parsed findings with parsed triage entries.
///   ok           false when a High or Medium finding is not in the triage file, or when the
///                report is empty while the triage file is not (Slither analysed nothing).
///   untriaged    the High and Medium findings with no triage entry
///   stale        triage entries the report no longer contains (reported, never a failure)
///   counts       findings per impact, and per detector as "impact/check"
export function gate(findings, entries) {
  const triaged = new Map(entries.map((e) => [e.key, e]));
  const seen = new Set();
  const untriaged = [];
  const counts = { byImpact: Object.fromEntries(IMPACTS.map((i) => [i, 0])), byCheck: {} };
  for (const f of findings) {
    counts.byImpact[f.impact]++;
    const group = `${f.impact}/${f.check}`;
    counts.byCheck[group] = (counts.byCheck[group] || 0) + 1;
    if (!GATED_IMPACTS.includes(f.impact)) continue;
    const key = findingKey(f);
    // The impact is part of the match: a triaged Medium must not cover a High of the same text.
    const entry = triaged.get(key);
    if (entry && entry.impact === f.impact) seen.add(key);
    else untriaged.push(f);
  }
  const stale = entries.filter((e) => !seen.has(e.key));
  const empty = findings.length === 0 && entries.length > 0;
  const reasons = [];
  if (empty) reasons.push("the report has no findings at all while triaged findings are on file: Slither analysed nothing");
  if (untriaged.length > 0) reasons.push(`${untriaged.length} High or Medium finding(s) are not in the triage file`);
  return { ok: reasons.length === 0, reasons, untriaged, stale, counts };
}

const IMPACT_RANK = Object.fromEntries(IMPACTS.map((impact, i) => [impact, i]));

/// The report reduced to the four fields the gate reads, in a stable order, in the shape
/// Slither writes so `parseReport` reads it back. This is the form committed as the audit
/// package's Slither output: the full report is about 1 MiB of source mappings.
export function reduceReport(findings) {
  const detectors = findings
    .map(({ check, impact, confidence, description }) => ({ check, impact, confidence, description }))
    .sort((a, b) =>
      IMPACT_RANK[a.impact] - IMPACT_RANK[b.impact] ||
      (a.check < b.check ? -1 : a.check > b.check ? 1 : 0) ||
      (a.description < b.description ? -1 : a.description > b.description ? 1 : 0));
  return { success: true, error: null, results: { detectors } };
}

function main(argv) {
  let reportPath = null;
  let triagePath = DEFAULT_TRIAGE;
  let reducePath = null;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--triage") triagePath = argv[++i];
    else if (argv[i] === "--reduce") reducePath = argv[++i];
    else if (!argv[i].startsWith("--") && reportPath === null) reportPath = argv[i];
    else return usage(`unknown argument ${argv[i]}`);
  }
  if (!reportPath || !triagePath) return usage("a report path is required");

  let reportText;
  let triageText;
  try {
    reportText = readFileSync(reportPath, "utf8");
    triageText = readFileSync(triagePath, "utf8");
  } catch (e) {
    console.error(`slither-gate: cannot read input: ${e.message}`);
    return 2;
  }
  const report = parseReport(reportText);
  if (!report.ok) { console.error(`slither-gate: FAIL ${report.reason}`); return 2; }
  const triage = parseTriage(triageText);
  if (!triage.ok) { console.error(`slither-gate: FAIL ${triage.reason}`); return 2; }
  if (reducePath) writeFileSync(reducePath, JSON.stringify(reduceReport(report.findings), null, 2) + "\n");

  const result = gate(report.findings, triage.entries);
  console.log(`slither-gate: ${report.findings.length} finding(s): ${IMPACTS.map((i) => `${result.counts.byImpact[i]} ${i}`).join(", ")}`);
  for (const group of Object.keys(result.counts.byCheck).sort((a, b) => IMPACT_RANK[a.split("/")[0]] - IMPACT_RANK[b.split("/")[0]] || (a < b ? -1 : 1))) {
    console.log(`  ${String(result.counts.byCheck[group]).padStart(3)}  ${group}`);
  }
  for (const e of triage.entries) {
    if (!result.stale.includes(e)) console.log(`  triaged ${e.id} (${e.verdict}): ${e.impact} ${e.check}`);
  }
  for (const e of result.stale) console.log(`  note: triaged ${e.id} (${e.check}) is no longer reported; remove it from the triage file`);
  for (const f of result.untriaged) console.log(`  NEW ${f.impact} ${f.check}: ${normalizeDescription(f.description).slice(0, 400)}`);
  if (!result.ok) {
    for (const reason of result.reasons) console.error(`slither-gate: FAIL ${reason}`);
    console.error("slither-gate: read each new finding, then either fix it or add it to docs/audit/slither-triage.json and the table in docs/CONTRACTS-AUDIT.md section 6 with a verdict and a reason");
    return 1;
  }
  console.log("slither-gate: PASS no untriaged High or Medium finding");
  return 0;
}

function usage(message) {
  console.error(`slither-gate: ${message}`);
  console.error("usage: node scripts/slither-gate.mjs <slither.json> [--triage <file>] [--reduce <out.json>]");
  return 2;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exit(main(process.argv.slice(2)));
}

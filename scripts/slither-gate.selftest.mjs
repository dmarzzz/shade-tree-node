// Selftest for scripts/slither-gate.mjs, the CI gate over Slither's JSON report.
//
// What it proves:
//   - the committed report (docs/audit/slither-report.json, the run of 2026-12-11) passes
//     against the committed triage file, and every triaged finding is still in it;
//   - a new High or a new Medium fails, a new Low, Informational or Optimization does not
//     (a flipped comparison in the gate would be caught either way);
//   - moving a triaged finding to other lines keeps it triaged, changing the flagged
//     expression reopens it, and a triaged Medium does not cover a High of the same text;
//   - hostile or damaged input (not JSON, wrong shapes, unknown impact words, success:false,
//     oversized fields, prototype keys) comes back ok:false with a reason and never throws;
//   - a report with no findings fails while triaged findings are on file (Slither analysed
//     nothing), so a broken filter cannot turn the gate green;
//   - the triage file, the report and the table in docs/CONTRACTS-AUDIT.md section 6 agree.
//
//   node scripts/slither-gate.selftest.mjs

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_TRIAGE, GATED_IMPACTS, IMPACTS, MAX_DESCRIPTION_CHARS, MAX_FINDINGS,
  findingKey, gate, normalizeDescription, parseReport, parseTriage, reduceReport,
} from "./slither-gate.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const REPORT = join(ROOT, "docs/audit/slither-report.json");
const AUDIT_DOC = join(ROOT, "docs/CONTRACTS-AUDIT.md");
const GATE = join(ROOT, "scripts/slither-gate.mjs");

let failures = 0;
const ok = (cond, msg) => { if (cond) console.log(`  ok   ${msg}`); else { console.log(`  FAIL ${msg}`); failures++; } };
const noThrow = (fn) => { try { return fn(); } catch (e) { return { threw: e }; } };

const reportText = readFileSync(REPORT, "utf8");
const triageText = readFileSync(DEFAULT_TRIAGE, "utf8");
const report = parseReport(reportText);
const triage = parseTriage(triageText);
const finding = (over = {}) => ({ check: "reentrancy-eth", impact: "High", confidence: "Medium", description: "Reentrancy in X.f() (contracts/X.sol#10-20):\n\t- call (contracts/X.sol#12)", ...over });
const reportOf = (detectors) => JSON.stringify({ success: true, error: null, results: { detectors } });

console.log("slither gate: the committed run");
ok(report.ok && triage.ok, "the committed report and triage file parse");
if (!report.ok || !triage.ok) {
  console.log(`  ${report.reason || triage.reason}`);
  console.log("\nFAIL: slither-gate selftest");
  process.exit(1);
}
{
  const r = gate(report.findings, triage.entries);
  ok(r.ok && r.untriaged.length === 0, "the committed report passes the gate");
  ok(r.stale.length === 0, "every triaged finding is in the committed report");
  const gated = report.findings.filter((f) => GATED_IMPACTS.includes(f.impact));
  ok(gated.length === triage.entries.length && gated.length === 3, "the triage file lists exactly the report's High and Medium findings (3)");
  ok(r.counts.byImpact.High === 2 && r.counts.byImpact.Medium === 1, "2 High and 1 Medium in the committed report");
  ok(report.findings.length === 31 && IMPACTS.reduce((n, i) => n + r.counts.byImpact[i], 0) === 31, "31 findings in all, each counted under one impact");
  ok(!/\/Users\/|\/home\//.test(reportText), "the committed report carries no local path");
  ok(JSON.stringify(reduceReport(report.findings), null, 2) + "\n" === reportText, "the committed report is in the reduced, sorted form the gate writes");
  ok(report.findings.every((f) => !/WithdrawGroth16Verifier\.sol|RlnGroth16Verifier\.sol|PoseidonT[23]\.sol/.test(f.description)), "no finding is in a generated file (slither.config.json filter_paths)");
}

console.log("slither gate: what fails and what does not");
{
  const base = report.findings;
  ok(gate([...base, finding()], triage.entries).ok === false, "a new High fails");
  ok(gate([...base, finding({ impact: "Medium" })], triage.entries).ok === false, "a new Medium fails");
  for (const impact of ["Low", "Informational", "Optimization"]) {
    ok(gate([...base, finding({ impact })], triage.entries).ok === true, `a new ${impact} does not fail`);
  }
  const r = gate([...base, finding()], triage.entries);
  ok(r.untriaged.length === 1 && r.untriaged[0].check === "reentrancy-eth", "the failure names the untriaged finding");

  const first = triage.entries[0];
  const moved = { ...first, description: first.description.replace(/#([0-9]+)/g, (_, n) => `#${Number(n) + 37}`) };
  ok(moved.description !== first.description && findingKey(moved) === first.key, "line numbers are not part of the match");
  ok(gate(base.map((f) => (findingKey(f) === first.key ? moved : f)), triage.entries).ok, "a triaged finding that moved to other lines stays triaged");
  const edited = { ...first, description: first.description.replace("reward", "amount") };
  const afterEdit = gate(base.map((f) => (findingKey(f) === first.key ? edited : f)), triage.entries);
  ok(edited.description !== first.description && !afterEdit.ok && afterEdit.stale.length === 1, "a changed flagged expression reopens the finding and leaves the old entry stale");

  const medium = triage.entries.find((e) => e.impact === "Medium");
  const raised = base.map((f) => (findingKey(f) === medium.key ? { ...f, impact: "High" } : f));
  ok(gate(raised, triage.entries).ok === false, "a triaged Medium does not cover a High with the same text");

  ok(gate([], triage.entries).ok === false, "an empty report fails while triaged findings are on file");
  ok(gate([], []).ok === true, "an empty report with an empty triage file passes");
  const lowOnly = base.filter((f) => !GATED_IMPACTS.includes(f.impact));
  const gone = gate(lowOnly, triage.entries);
  ok(gone.ok && gone.stale.length === triage.entries.length, "triaged findings that disappeared are reported as stale, not failed");
}

console.log("slither gate: normalizeDescription");
ok(normalizeDescription("A.f() (contracts/A.sol#459-486) x\n\t- y (contracts/A.sol#12)") === "A.f() (contracts/A.sol) x - y (contracts/A.sol)", "strips #line and #from-to, folds whitespace");
ok(normalizeDescription("uses 0x20 and idx & 1 == 0") === "uses 0x20 and idx & 1 == 0", "leaves code text alone");

console.log("slither gate: hostile and damaged reports are refused, never thrown on");
{
  const bad = [
    ["empty text", ""],
    ["not JSON", "slither: command not found"],
    ["truncated JSON", reportText.slice(0, reportText.length / 2)],
    ["JSON null", "null"],
    ["JSON array", "[]"],
    ["JSON number", "7"],
    ["success false", JSON.stringify({ success: false, error: "Compilation failed", results: {} })],
    ["success missing", JSON.stringify({ results: { detectors: [] } })],
    ["success as the string true", JSON.stringify({ success: "true", error: null, results: {} })],
    ["results missing", JSON.stringify({ success: true, error: null })],
    ["results an array", JSON.stringify({ success: true, error: null, results: [] })],
    ["results null", JSON.stringify({ success: true, error: null, results: null })],
    ["detectors an object", JSON.stringify({ success: true, error: null, results: { detectors: { 0: finding() } } })],
    ["detectors a string", JSON.stringify({ success: true, error: null, results: { detectors: "none" } })],
    ["a null finding", reportOf([null])],
    ["a finding that is an array", reportOf([[]])],
    ["impact in lower case", reportOf([finding({ impact: "high" })])],
    ["an impact word Slither does not use", reportOf([finding({ impact: "Critical" })])],
    ["impact missing", reportOf([{ check: "x", confidence: "High", description: "d" }])],
    ["impact a number", reportOf([finding({ impact: 0 })])],
    ["impact an array holding High", reportOf([finding({ impact: ["High"] })])],
    ["confidence unknown", reportOf([finding({ confidence: "Certain" })])],
    ["check with spaces", reportOf([finding({ check: "reentrancy eth" })])],
    ["check empty", reportOf([finding({ check: "" })])],
    ["check a number", reportOf([finding({ check: 5 })])],
    ["description a number", reportOf([finding({ description: 5 })])],
    ["description only line numbers and spaces", reportOf([finding({ description: " #12-14 \n" })])],
    ["description over the cap", reportOf([finding({ description: "x".repeat(MAX_DESCRIPTION_CHARS + 1) })])],
    ["more findings than the cap", reportOf(Array.from({ length: MAX_FINDINGS + 1 }, () => finding({ impact: "Low" })))],
  ];
  for (const [name, text] of bad) {
    const r = noThrow(() => parseReport(text));
    ok(r && r.ok === false && typeof r.reason === "string" && r.reason.length > 0 && !r.threw, `refused: ${name}`);
  }
  for (const value of [undefined, null, 7, {}, [], Buffer.from("{}")]) {
    const r = noThrow(() => parseReport(value));
    ok(r && r.ok === false && !r.threw, `refused: report given as ${Object.prototype.toString.call(value)}`);
  }
  const none = parseReport(JSON.stringify({ success: true, error: null, results: {} }));
  ok(none.ok && none.findings.length === 0, "accepted: Slither's own no-findings report (results is {})");
  // A `detectors` key that exists only on the prototype is not Slither's detectors list.
  const proto = noThrow(() => parseReport('{"success":true,"error":null,"results":{"__proto__":{"detectors":[{"check":"x","impact":"High","confidence":"High","description":"d"}]}}}'));
  ok(proto.ok && proto.findings.length === 0 && {}.detectors === undefined, "a __proto__ key adds no findings and pollutes nothing");
  const extra = parseReport(reportOf([{ ...finding(), elements: [{ type: "function" }], id: "abc", markdown: "m", first_markdown_element: "f" }]));
  ok(extra.ok && extra.findings.length === 1 && Object.keys(extra.findings[0]).length === 4, "the full Slither finding shape is read, other fields dropped");
}

console.log("slither gate: a damaged triage file is refused");
{
  const good = JSON.parse(triageText);
  const withFinding = (over) => JSON.stringify({ ...good, findings: [{ ...good.findings[0], ...over }] });
  const bad = [
    ["not JSON", "{"],
    ["JSON array", "[]"],
    ["schemaVersion 2", JSON.stringify({ ...good, schemaVersion: 2 })],
    ["findings missing", JSON.stringify({ schemaVersion: 1 })],
    ["findings an object", JSON.stringify({ schemaVersion: 1, findings: {} })],
    ["a null entry", JSON.stringify({ schemaVersion: 1, findings: [null] })],
    ["an id used twice", JSON.stringify({ ...good, findings: [good.findings[0], { ...good.findings[1], id: good.findings[0].id }] })],
    ["the same finding twice", JSON.stringify({ ...good, findings: [good.findings[0], { ...good.findings[0], id: "SL-99" }] })],
    ["an id of another form", withFinding({ id: "1" })],
    ["a verdict outside the three", withFinding({ verdict: "ignore" })],
    ["no reason", withFinding({ reason: "" })],
    ["a reason too short to be one", withFinding({ reason: "fine" })],
    ["a Low entry (lower impacts are not gated one by one)", withFinding({ impact: "Low" })],
    ["an unknown impact", withFinding({ impact: "Critical" })],
    ["no description", withFinding({ description: undefined })],
  ];
  for (const [name, text] of bad) {
    const r = noThrow(() => parseTriage(text));
    ok(r && r.ok === false && typeof r.reason === "string" && !r.threw, `refused: ${name}`);
  }
  for (const value of [undefined, null, 7, {}]) {
    const r = noThrow(() => parseTriage(value));
    ok(r && r.ok === false && !r.threw, `refused: triage given as ${Object.prototype.toString.call(value)}`);
  }
  ok(triage.meta.slither === "0.11.4" && triage.meta.cryticCompile === "0.3.11", "the triage file names the Slither and crytic-compile versions it was made with");
}

console.log("slither gate: the command");
{
  const work = mkdtempSync(join(tmpdir(), "slither-gate-"));
  try {
    const run = (...args) => spawnSync(process.execPath, [GATE, ...args], { encoding: "utf8" });
    const pass = run(REPORT);
    ok(pass.status === 0 && /PASS no untriaged High or Medium finding/.test(pass.stdout), "exit 0 on the committed report");
    const withNew = join(work, "new.json");
    writeFileSync(withNew, reportOf([...report.findings, finding()]));
    const red = run(withNew);
    ok(red.status === 1 && /NEW High reentrancy-eth/.test(red.stdout) && /FAIL 1 High or Medium/.test(red.stderr), "exit 1 and the finding named on a new High");
    const garbage = join(work, "garbage.json");
    writeFileSync(garbage, "Traceback (most recent call last):");
    ok(run(garbage).status === 2, "exit 2 on a report that is not JSON");
    ok(run(join(work, "missing.json")).status === 2, "exit 2 on a missing report");
    ok(run().status === 2, "exit 2 with no report path");
    const emptyReport = join(work, "empty.json");
    writeFileSync(emptyReport, JSON.stringify({ success: true, error: null, results: {} }));
    ok(run(emptyReport).status === 1, "exit 1 on an empty report while triaged findings are on file");
    const reduced = join(work, "reduced.json");
    ok(run(REPORT, "--reduce", reduced).status === 0 && readFileSync(reduced, "utf8") === reportText, "--reduce writes the committed form back unchanged");
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

console.log("slither gate: the docs table matches the files");
{
  const doc = readFileSync(AUDIT_DOC, "utf8");
  const start = doc.indexOf("## 6. Slither results");
  const section = start === -1 ? "" : doc.slice(start);
  ok(start !== -1, "docs/CONTRACTS-AUDIT.md has section 6");
  for (const e of triage.entries) {
    const row = section.split("\n").find((line) => line.startsWith(`| ${e.id} `));
    ok(Boolean(row) && row.includes(`\`${e.check}\``) && row.includes(e.impact), `${e.id} has a row naming ${e.check} and ${e.impact}`);
    const verdictWords = { "true-issue": "True issue", accepted: "Accepted", "false-positive": "False positive" };
    ok(Boolean(row) && row.includes(verdictWords[e.verdict]), `${e.id} row carries the verdict "${verdictWords[e.verdict]}"`);
  }
  const r = gate(report.findings, triage.entries);
  for (const [group, count] of Object.entries(r.counts.byCheck)) {
    const [impact, check] = group.split("/");
    if (GATED_IMPACTS.includes(impact)) continue;
    // A detector whose findings got different verdicts has one row per verdict: add them up.
    const total = section.split("\n")
      .map((line) => line.split("|").map((cell) => cell.trim()))
      .filter((cells) => cells.length >= 8 && /^SL-[0-9]{2}$/.test(cells[1]) && cells[2] === `\`${check}\`` && cells[3] === impact)
      .reduce((n, cells) => n + (/^[0-9]+$/.test(cells[4]) ? Number(cells[4]) : NaN), 0);
    ok(total === count, `the table rows for ${impact} ${check} add up to ${count}`);
  }
  {
    const ids = section.split("\n").map((line) => /^\| (SL-[0-9]{2}) \|/.exec(line)?.[1]).filter(Boolean);
    ok(new Set(ids).size === ids.length && ids.length >= triage.entries.length, "table ids are unique");
    const rows = section.split("\n").filter((line) => /^\| SL-[0-9]{2} \|/.test(line)).map((line) => line.split("|").map((cell) => cell.trim()));
    ok(rows.reduce((n, cells) => n + Number(cells[4]), 0) === report.findings.length, `the table accounts for all ${report.findings.length} findings`);
    ok(rows.every((cells) => ["True issue", "Accepted", "False positive"].includes(cells[6]) && cells[7].length > 20), "every row has one of the three verdicts and a reason");
  }
  ok(section.includes("slither-analyzer 0.11.4") && section.includes("crytic-compile 0.3.11"), "section 6 names the tool versions");
  ok(!/slither was NOT run/i.test(doc), "the doc no longer says Slither was not run");
}

console.log(`\n${failures === 0 ? "PASS" : "FAIL"}: slither-gate selftest (${failures} failure${failures === 1 ? "" : "s"})`);
process.exit(failures === 0 ? 0 : 1);

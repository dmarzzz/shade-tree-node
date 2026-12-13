// Selftest for scripts/gas-snapshot.mjs, the per-step gas measurement of the staking contracts.
//
// Part 1 needs no tool. It proves:
//   - the committed snapshot (docs/audit/gas-snapshot.json) parses and carries the headline
//     figures of the measurement of 2026-12-11, and the table in docs/ECONOMICS.md shows the
//     same numbers;
//   - compareSnapshot fails on a step that is one gas off, on a missing step, on an extra step
//     and on a value just outside a proof step's tolerance, and passes at the tolerance edge
//     (so a flipped or widened comparison would be caught);
//   - a damaged or hostile snapshot or forge artifact is refused with a reason, never thrown on,
//     and a snapshot cannot hide a regression behind a wide tolerance.
//
// Part 2 needs anvil and forge on PATH. It deploys the two libraries and the four contracts,
// runs the lifecycle with real Groth16 proofs, and compares every receipt with the snapshot.
// Without the tools it prints a SKIP line (scripts/test-all.mjs reports the suite as SKIP);
// with SHADENET_REQUIRE_FOUNDRY=1, as in .github/workflows/contract-assurance.yml, that is a
// failure (test/foundry-prerequisite.mjs, the switch the other anvil suites use).
//
//   node scripts/gas-snapshot.selftest.mjs

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { unavailable } from "../test/foundry-prerequisite.mjs";
import {
  CHAIN_ID, HARDFORK, MAX_GAS, MAX_STEPS, MAX_TOLERANCE, SNAPSHOT_PATH,
  compareSnapshot, findTool, formatGas, measure, parseArtifact, parseSnapshot,
} from "./gas-snapshot.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let failures = 0;
const ok = (cond, msg) => { if (cond) console.log(`  ok   ${msg}`); else { console.log(`  FAIL ${msg}`); failures++; } };
const noThrow = (fn) => { try { return fn(); } catch (e) { return { threw: e }; } };

const snapshotText = readFileSync(SNAPSHOT_PATH, "utf8");
const snapshot = parseSnapshot(snapshotText);

async function main() {
  console.log("gas snapshot: the committed snapshot");
  ok(snapshot.ok, "docs/audit/gas-snapshot.json parses");
  if (!snapshot.ok) { console.log(`  ${snapshot.reason}`); return; }
  const gas = Object.fromEntries(snapshot.steps.map((s) => [s.id, s.gas]));
  const tolerance = Object.fromEntries(snapshot.steps.map((s) => [s.id, s.tolerance]));
  ok(snapshot.meta.measured === "2026-12-11" && snapshot.meta.hardfork === HARDFORK && snapshot.meta.chainId === CHAIN_ID, "measured 2026-12-11 under Osaka on chain id 1");
  ok(gas["deploy.poseidonT2"] === 2323240 && gas["deploy.poseidonT3"] === 3612854, "libraries: 2,323,240 and 3,612,854");
  const four = gas["deploy.hasher"] + gas["deploy.groth16Verifier"] + gas["deploy.withdrawVerifier"] + gas["deploy.stakedSet"];
  ok(four === 3733485, "the four contracts: 3,733,485");
  ok(four + gas["deploy.poseidonT2"] + gas["deploy.poseidonT3"] === 9669579, "all six creations: 9,669,579");
  ok(gas["register.1"] === 1317674 && gas["register.2"] === 956445, "first registration 1,317,674, second 956,445");
  ok(gas["exit.index0"] === 1105193 && gas["withdraw.freshRecipient"] === 305147, "exit 1,105,193 and withdraw 305,147");
  ok(gas["slash.active.freshReceiver"] === 954193, "slash 954,193");
  const later = snapshot.steps.filter((s) => /^register\.([3-9]|1[0-9]|2[0-4])$/.test(s.id)).map((s) => s.gas);
  ok(later.length === 22 && Math.min(...later) === 950058 && Math.max(...later) === 1024845, "registrations 3 to 24: 950,058 to 1,024,845");
  const proofSteps = snapshot.steps.filter((s) => s.tolerance > 0).map((s) => s.id).sort();
  ok(proofSteps.join(",") === "exit.index0,exit.index2,exit.index3,withdraw.freshRecipient,withdraw.fundedRecipient", "only the five proof-carrying steps have a tolerance");
  ok(snapshot.steps.filter((s) => s.tolerance === 0).length === snapshot.steps.length - 5, "every other step must match exactly");

  console.log("gas snapshot: docs/ECONOMICS.md shows the snapshot's numbers");
  {
    const doc = readFileSync(join(ROOT, "docs/ECONOMICS.md"), "utf8");
    const start = doc.indexOf("## What a stake costs, measured");
    const end = doc.indexOf("\n## ", start + 1);
    const section = start === -1 ? "" : doc.slice(start, end === -1 ? undefined : end);
    const spaced = (n) => formatGas(n).replace(/,/g, " "); // the page groups digits with spaces
    ok(start !== -1, "the section exists");
    ok(section.includes("2026-12-11") && /Osaka/.test(section), "the table is dated 2026-12-11 and names the hard fork");
    ok(/2026-10-06/.test(section), "the note that Sepolia has run newer gas rules since 2026-10-06 is there");
    const shown = {
      "PoseidonT2": gas["deploy.poseidonT2"], "PoseidonT3": gas["deploy.poseidonT3"], "the four contracts": four,
      "all six creations": four + gas["deploy.poseidonT2"] + gas["deploy.poseidonT3"],
      "first registration": gas["register.1"], "second registration": gas["register.2"],
      "lowest later registration": Math.min(...later), "highest later registration": Math.max(...later),
      "exit": gas["exit.index0"], "withdraw, fresh recipient": gas["withdraw.freshRecipient"],
      "withdraw, funded recipient": gas["withdraw.fundedRecipient"],
      "slash, fresh receiver": gas["slash.active.freshReceiver"], "slash, funded receiver": gas["slash.active.fundedReceiver"],
      "slash of an exiting member": gas["slash.exiting.fundedReceiver"],
      "hasher": gas["deploy.hasher"], "Groth16 verifier": gas["deploy.groth16Verifier"],
      "WithdrawVerifier": gas["deploy.withdrawVerifier"], "set": gas["deploy.stakedSet"],
    };
    for (const [name, value] of Object.entries(shown)) ok(section.includes(spaced(value)), `${name}: ${spaced(value)}`);
    ok(!/withdraw has run only on the fork/.test(doc), "the page no longer says the withdraw has only run on a fork");
  }

  console.log("gas snapshot: compareSnapshot");
  {
    const steps = snapshot.steps;
    ok(compareSnapshot(steps, gas).ok, "the snapshot's own values pass");
    const off = (id, by) => compareSnapshot(steps, { ...gas, [id]: gas[id] + by });
    ok(!off("register.1", 1).ok && !off("register.1", -1).ok, "an exact step one gas off fails, either way");
    ok(off("register.1", 1).problems.length === 1 && /register\.1: measured 1317675, snapshot 1317674 \(\+1/.test(off("register.1", 1).problems[0]), "the failure names the step and both values");
    const t = tolerance["exit.index0"];
    ok(t > 0 && off("exit.index0", t).ok && off("exit.index0", -t).ok, "a proof step passes at the edge of its tolerance");
    ok(!off("exit.index0", t + 1).ok && !off("exit.index0", -t - 1).ok, "a proof step fails one gas past its tolerance");
    const { "slash.active.freshReceiver": _dropped, ...withoutSlash } = gas;
    ok(!compareSnapshot(steps, withoutSlash).ok, "a step that was not measured fails");
    ok(!compareSnapshot(steps, { ...gas, "register.25": 950058 }).ok, "a measured step the snapshot does not list fails");
    for (const [name, value] of [["a string", "1317674"], ["NaN", NaN], ["a float", 1317674.5], ["zero", 0], ["a negative", -1317674], ["null", null], ["more than a block", MAX_GAS + 1], ["a bigint", 1317674n]]) {
      const r = noThrow(() => compareSnapshot(steps, { ...gas, "register.1": value }));
      ok(r && r.ok === false && !r.threw, `a measured value that is ${name} fails`);
    }
    for (const value of [null, undefined, [], "x", 7]) {
      const r = noThrow(() => compareSnapshot(steps, value));
      ok(r && r.ok === false && !r.threw, `measured values given as ${Object.prototype.toString.call(value)} fail`);
    }
    // A value inherited from the prototype is not a measurement.
    const inherited = Object.create({ "register.1": gas["register.1"] });
    for (const [id, value] of Object.entries(gas)) if (id !== "register.1") inherited[id] = value;
    ok(!compareSnapshot(steps, inherited).ok, "an inherited property does not count as measured");
  }

  console.log("gas snapshot: a damaged snapshot is refused, never thrown on");
  {
    const good = JSON.parse(snapshotText);
    const withStep = (over) => JSON.stringify({ ...good, steps: [{ ...good.steps[0], ...over }] });
    const bad = [
      ["empty text", ""],
      ["not JSON", "gas: 1"],
      ["truncated JSON", snapshotText.slice(0, 200)],
      ["JSON null", "null"],
      ["JSON array", "[]"],
      ["schemaVersion 2", JSON.stringify({ ...good, schemaVersion: 2 })],
      ["another hard fork", JSON.stringify({ ...good, hardfork: "prague" })],
      ["another chain id", JSON.stringify({ ...good, chainId: 11155111 })],
      ["chain id as a string", JSON.stringify({ ...good, chainId: "1" })],
      ["no date", JSON.stringify({ ...good, measured: undefined })],
      ["a date that is not one", JSON.stringify({ ...good, measured: "today" })],
      ["no steps", JSON.stringify({ ...good, steps: [] })],
      ["steps an object", JSON.stringify({ ...good, steps: {} })],
      ["a null step", JSON.stringify({ ...good, steps: [null] })],
      ["an id used twice", JSON.stringify({ ...good, steps: [good.steps[0], good.steps[0]] })],
      ["more steps than the cap", JSON.stringify({ ...good, steps: Array.from({ length: MAX_STEPS + 1 }, (_, i) => ({ id: `s.${i}`, label: "x", gas: 1 })) })],
      ["an id with a space", withStep({ id: "deploy poseidon" })],
      ["an id that is __proto__", withStep({ id: "__proto__" })],
      ["an empty label", withStep({ label: "" })],
      ["gas as a string", withStep({ gas: "2323240" })],
      ["gas zero", withStep({ gas: 0 })],
      ["gas negative", withStep({ gas: -5 })],
      ["gas a float", withStep({ gas: 2323240.5 })],
      ["gas above a block", withStep({ gas: MAX_GAS + 1 })],
      ["gas null", withStep({ gas: null })],
      ["a negative tolerance", withStep({ tolerance: -1 })],
      ["a tolerance above the cap", withStep({ tolerance: MAX_TOLERANCE + 1 })],
      ["a tolerance as a string", withStep({ tolerance: "120" })],
      ["a tolerance of null", withStep({ tolerance: null })],
    ];
    for (const [name, text] of bad) {
      const r = noThrow(() => parseSnapshot(text));
      ok(r && r.ok === false && typeof r.reason === "string" && r.reason.length > 0 && !r.threw, `refused: ${name}`);
    }
    for (const value of [undefined, null, 7, {}, Buffer.from("{}")]) {
      const r = noThrow(() => parseSnapshot(value));
      ok(r && r.ok === false && !r.threw, `refused: snapshot given as ${Object.prototype.toString.call(value)}`);
    }
    ok(parseSnapshot(withStep({ tolerance: MAX_TOLERANCE })).ok && parseSnapshot(withStep({})).ok, "accepted: a tolerance at the cap, and none");
  }

  console.log("gas snapshot: a forge artifact that is not fully linked hex is refused");
  {
    const abi = [];
    const artifact = (object) => JSON.stringify({ abi, bytecode: { object } });
    ok(parseArtifact(artifact("0x6080")).ok, "accepted: abi plus hex creation code");
    const bad = [
      ["not JSON", "<html>"],
      ["JSON null", "null"],
      ["no abi", JSON.stringify({ bytecode: { object: "0x6080" } })],
      ["no bytecode", JSON.stringify({ abi })],
      ["bytecode a string", JSON.stringify({ abi, bytecode: "0x6080" })],
      ["bytecode object missing", JSON.stringify({ abi, bytecode: {} })],
      ["an unlinked library placeholder", artifact("0x6080__$5b40dd7ad50a5a0a2e7f8f2b2e3c1a2d3e$__6080")],
      ["empty code", artifact("0x")],
      ["no 0x prefix", artifact("6080")],
      ["an odd number of hex digits", artifact("0x608")],
      ["a non-hex character", artifact("0x60zz")],
      ["code as a number", JSON.stringify({ abi, bytecode: { object: 6080 } })],
    ];
    for (const [name, text] of bad) {
      const r = noThrow(() => parseArtifact(text));
      ok(r && r.ok === false && typeof r.reason === "string" && !r.threw, `refused: ${name}`);
    }
    for (const value of [undefined, null, 7, {}]) {
      const r = noThrow(() => parseArtifact(value));
      ok(r && r.ok === false && !r.threw, `refused: artifact given as ${Object.prototype.toString.call(value)}`);
    }
  }

  console.log("gas snapshot: measure on anvil and compare (real transactions, real Groth16 proofs)");
  {
    const anvilBin = findTool("anvil");
    const forgeBin = findTool("forge");
    if (!anvilBin || !forgeBin) {
      // Prints the SKIP line, or throws when SHADENET_REQUIRE_FOUNDRY=1 makes the tools mandatory.
      try { unavailable("anvil/forge not on PATH: the gas measurement did not run"); } catch (e) { ok(false, e.message); }
      return;
    }
    let run = null;
    try {
      run = await measure({ anvilBin, forgeBin, workDir: process.env.GAS_SNAPSHOT_WORK || null });
    } catch (e) {
      ok(false, `the measurement ran to the end (${String(e.message || e).split("\n")[0].slice(0, 300)})`);
      return;
    }
    ok(run.info.hardfork.toLowerCase() === HARDFORK && run.info.chainId === CHAIN_ID, `anvil ran hard fork ${run.info.hardfork} on chain id ${run.info.chainId}`);
    const result = compareSnapshot(snapshot.steps, run.measured);
    for (const row of result.rows) {
      ok(row.ok, `${row.id}: ${formatGas(row.measured ?? 0)} (snapshot ${formatGas(row.gas)}${row.tolerance ? `, tolerance ${row.tolerance}` : ""})`);
    }
    ok(result.ok, `all ${result.rows.length} steps match the snapshot${result.ok ? "" : `: ${result.problems.join("; ")}`}`);
  }
}

main().then(() => {
  console.log(`\n${failures === 0 ? "PASS" : "FAIL"}: gas-snapshot selftest (${failures} failure${failures === 1 ? "" : "s"})`);
  process.exit(failures === 0 ? 0 : 1);
}).catch((e) => { console.error(e); process.exit(1); });

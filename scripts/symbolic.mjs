// Run the Halmos proofs in test/formal/ and decide whether they mean anything (issue #477).
//
//   node scripts/symbolic.mjs             every proof
//   node scripts/symbolic.mjs --mutants   break the contracts on purpose; each break must be caught
//
// Halmos's own exit status is not enough. It exits 1 on the check_REACHABLE_* functions, which are
// meant to fail (a counterexample there shows the assumptions of the proofs next to them can be
// met), and it reports PASS with only a warning when a loop bound cut paths off. So this reads the
// JSON report: every check_ function in the sources must be in it, proofs with no counterexample
// and no cut path, reachability checks with a counterexample. The exit status still has to be 0 or 1
// and agree with the report: a crash, a signal or a partial report is a failure. A mutant counts as
// caught only if the check named next to it is the one refuted.
//
// Needs forge, halmos (pip install halmos==0.3.3) and z3. A missing tool is an error, not a skip.

import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SET = "contracts/StakedReputationSet.sol";
const REG = "contracts/GatewayRegistry.sol";

// [file, what the source says, what the mutant says, the test contract, the check that must fail]
const MUTANTS = [
  [REG, "delete stakes[msg.sender];", "", "GatewayRegistrySymbolicTest", "check_step_conserves_bonds_and_active_count"],
  [REG, "delete stakes[operator];", "", "GatewayRegistrySymbolicTest", "check_no_second_payout"],
  [REG, "block.timestamp < uint256(s.exitInitiatedAt) + UNBONDING", "false", "GatewayRegistrySymbolicTest", "check_step_exit_paths"],
  [REG, "if (wasActive) activeCount--;", "activeCount--;", "GatewayRegistrySymbolicTest", "check_step_conserves_bonds_and_active_count"],
  [REG, "if (_exists(msg.sender)) revert AlreadyStaked();", "", "GatewayRegistrySymbolicTest", "check_step_conserves_bonds_and_active_count"],
  [SET, "uint256 amount = m.bond;\n        delete members[commitment];", "uint256 amount = m.bond;", "StakedReputationSetSymbolicTest", "check_no_second_payout"],
  [SET, "if (msg.value != bond) revert BadBond();", "if (msg.value < bond) revert BadBond();", "StakedReputationSetSymbolicTest", "check_step_registration"],
  [SET, "uint256 burned = amount - reward;", "uint256 burned = amount - reward - 1;", "StakedReputationSetSymbolicTest", "check_step_conserves_stake_and_active_count"],
  [SET, "if (uint256(m.limit) != limit) revert BadLimit();", "", "StakedReputationSetSymbolicTest", "check_step_exit_paths"],
  [SET, "if (m.exitInitiatedAt != 0) revert AlreadyExiting();", "", "StakedReputationSetSymbolicTest", "check_step_exit_paths"],
  [SET, "bytes32 context = withdrawContext(commitment, recipient);", "bytes32 context = exitContext(commitment);", "StakedReputationSetSymbolicTest", "check_step_exit_paths"],
  // Inside withdrawContext itself: the proof no longer names who is paid.
  [SET, "commitment, uint256(m.index), recipient)", "commitment, uint256(m.index), address(0))", "StakedReputationSetSymbolicTest", "check_step_exit_paths"],
];

const isReach = (name) => name.includes(".check_REACHABLE_");

/** Every check_ function in the proof sources, as "Contract.name". Finding none of a kind is an error. */
function declared() {
  const names = [];
  const dir = join(ROOT, "test/formal");
  for (const file of readdirSync(dir).filter((f) => f.endsWith(".sol"))) {
    let contract = "";
    for (const line of readFileSync(join(dir, file), "utf8").split("\n")) {
      contract = line.match(/^contract (\w+)/)?.[1] ?? contract;
      const check = line.match(/^\s+function (check_\w+)/)?.[1];
      if (check) names.push(`${contract}.${check}`);
    }
  }
  const reach = names.filter(isReach).length;
  if (reach === 0 || reach === names.length) {
    throw new Error(`test/formal has ${names.length - reach} proofs and ${reach} reachability checks; both must be nonzero`);
  }
  return names;
}

/** Run Halmos in `root`; a Map from "Contract.name" to its entry in the JSON report. */
function halmos(root, args) {
  const report = join(root, "out/symbolic/halmos.json");
  rmSync(report, { force: true });
  // Its own build directory: Halmos needs ASTs, which an ordinary `forge build` leaves out.
  const env = { ...process.env, FOUNDRY_OUT: "out/symbolic", FOUNDRY_CACHE_PATH: "cache/symbolic" };
  const run = spawnSync(
    "halmos",
    [
      "--forge-build-out", "out/symbolic", "--json-output", report, "--solver", "z3",
      "--solver-timeout-assertion", "300s",
      "--loop", "24", // the tree is 20 levels deep
      ...args,
    ],
    { cwd: root, env, encoding: "utf8", maxBuffer: 1 << 28 },
  );
  if (run.error) throw new Error(`cannot run halmos: ${run.error.message}`);
  const output = `\n${run.stdout}${run.stderr}`;
  // 0: every check passed. 1: some check did not. Anything else means Halmos did not finish.
  if (run.signal) throw new Error(`halmos was killed by ${run.signal}:${output}`);
  if (run.status !== 0 && run.status !== 1) throw new Error(`halmos exited ${run.status}:${output}`);
  if (!existsSync(report)) throw new Error(`halmos wrote no report:${output}`);
  const { exitcode, test_results } = JSON.parse(readFileSync(report, "utf8"));
  const results = new Map();
  for (const [where, tests] of Object.entries(test_results)) {
    for (const t of tests) results.set(`${where.split(":").pop()}.${t.name.split("(")[0]}`, t);
  }
  const expected = [...results.values()].every((t) => t.exitcode === 0) ? 0 : 1;
  if (results.size === 0 || exitcode !== run.status || expected !== run.status) {
    throw new Error(`halmos exited ${run.status}, which its report of ${results.size} checks does not explain:${output}`);
  }
  return results;
}

const refuted = (t) => t.exitcode === 1 && t.num_models > 0;

function prove(names) {
  const results = halmos(ROOT, ["--match-contract", "(Symbolic|Payout)Test$"]);
  let bad = 0;
  for (const name of names) {
    const t = results.get(name);
    const reach = isReach(name);
    const ok = t !== undefined && (reach ? refuted(t) : t.exitcode === 0 && t.num_bounded_loops === 0);
    const cut = t?.num_bounded_loops ? ", paths cut by the loop bound" : "";
    const detail = t ? `${t.num_paths[0]} paths, exit ${t.exitcode}${cut}` : "did not run";
    console.log(`  ${ok ? (reach ? "reachable" : "proved   ") : "FAIL     "}  ${name} (${detail})`);
    if (!ok) bad++;
  }
  const reached = names.filter(isReach).length;
  console.log(`${names.length - reached} proofs, ${reached} reachability checks`);
  return bad;
}

function mutate(names) {
  let bad = 0;
  for (const [file, from, to, contract, check] of MUTANTS) {
    const name = `${contract}.${check}`;
    if (!names.includes(name)) throw new Error(`no such check: ${name}`);
    const dir = mkdtempSync(join(tmpdir(), "shadenet-mutant-"));
    try {
      for (const p of ["foundry.toml", "contracts", "test/Cheats.sol", "test/formal"]) {
        cpSync(join(ROOT, p), join(dir, p), { recursive: true });
      }
      // Not a proof, and it would pull in more of test/.
      rmSync(join(dir, "test/formal/StakedReputationSet.lifecycle.t.sol"));
      const source = readFileSync(join(dir, file), "utf8");
      if (!source.includes(from)) throw new Error(`${file} no longer contains: ${from}`);
      writeFileSync(join(dir, file), source.replace(from, () => to));
      const results = halmos(dir, ["--contract", contract, "--match-test", `^${check}\\(`]);
      const result = results.get(name);
      const caught = result !== undefined && refuted(result);
      console.log(`  ${caught ? "caught  " : "SURVIVED"}  ${check}: ${from.split("\n").pop().trim()} -> ${to || "(removed)"}`);
      if (!caught) bad++;
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
  console.log(`${MUTANTS.length - bad} of ${MUTANTS.length} mutants caught`);
  return bad;
}

const names = declared();
const bad = process.argv.includes("--mutants") ? mutate(names) : prove(names);
console.log(bad === 0 ? "PASS" : `FAIL: ${bad}`);
process.exit(bad === 0 ? 0 : 1);

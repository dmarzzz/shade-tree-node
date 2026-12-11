#!/usr/bin/env node
// Per-step gas of the staking contracts, measured with real transactions on a throwaway anvil
// and compared with the committed snapshot docs/audit/gas-snapshot.json.
//
//   node scripts/gas-snapshot.mjs                 measure, print the table, compare (exit 1 on drift)
//   node scripts/gas-snapshot.mjs --json out.json also write what was measured
//   node scripts/gas-snapshot.mjs --write         rewrite the snapshot's gas values (reviewed change only)
//
// WHAT IS MEASURED. `gasUsed` from the receipt of every transaction of one deploy and one member
// lifecycle, under the gas rules Ethereum mainnet runs on the snapshot's date (anvil pinned to
// that hard fork, chain id 1):
//   - the two Poseidon libraries, then the four contracts in the order DeployRegistry.s.sol
//     creates them (hasher, Groth16 verifier, WithdrawVerifier, StakedReputationSet), with the
//     constructor values of network/sepolia/economics.json (0.01 ETH, 86 400 s over a 3 720 s
//     floor, divisor 10, one tier);
//   - the order of scripts/smoke-staking.mjs: register a, register b, exit a, slash b, wait out
//     the unbonding window, withdraw a; exit and withdraw carry REAL Groth16 proofs made from
//     circuits/rln/withdraw.wasm and withdraw_final.zkey;
//   - the variants that change the figure: registrations up to the 24th (the cost depends on
//     the leaf index), an exit at a later index, a withdraw to an address that already holds
//     ETH, a slash of a member that is already exiting, a slash paying a funded receiver.
//
// WHY THE NUMBERS REPRODUCE. Gas depends on the calldata bytes and on which accounts and slots
// exist, so everything that feeds them is fixed: the deployer key, the identities and the
// payout addresses are sha256 of constant labels (throwaway values, used on anvil only), the
// libraries are built without link settings and the four contracts with the two library
// addresses linked at compile time (which is what `forge script --libraries` does, and it
// changes the metadata hash in the creation code), the coinbase is moved off address(0) and
// address(0) is given a balance. The last two matter for the slash, which burns to address(0):
// anvil's default coinbase is address(0), and the coinbase is warm (EIP-3651), which makes a
// slash read 2 500 gas cheaper than on a real chain; and on mainnet address(0) is not an empty
// account. The only step inputs that vary from run to run are the Groth16 proofs (the prover
// draws fresh randomness), which moves an exit or a withdraw by 12 gas per zero byte in the
// proof; those steps carry a tolerance in the snapshot and every other step must match exactly.
//
// Nothing is written into the repository: forge output goes to a temporary directory (or
// GAS_SNAPSHOT_WORK), and the chain is an anvil started and stopped here.

import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
export const SNAPSHOT_PATH = join(ROOT, "docs/audit/gas-snapshot.json");
const CIRCUITS = join(ROOT, "circuits/rln");

// The hard fork Ethereum mainnet runs on the snapshot's date. Pinned so a newer anvil, whose
// default follows the newest fork it knows, measures under the same rules.
export const HARDFORK = "osaka";
export const CHAIN_ID = 1;

export const MAX_SNAPSHOT_BYTES = 1024 * 1024;
export const MAX_STEPS = 500;
export const MAX_GAS = 60_000_000; // one mainnet block; no single step can use more
// A tolerance is only for the proof-carrying steps. 12 gas per zero calldata byte, and a proof
// is 256 bytes that are zero with probability 1/256 each: 10 zero bytes of drift is far out.
export const MAX_TOLERANCE = 120;
const STEP_ID = /^[a-z][a-zA-Z0-9]*(?:\.[a-zA-Z0-9]+)*$/;

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const fail = (reason) => ({ ok: false, reason });
const isGas = (v) => Number.isSafeInteger(v) && v > 0 && v <= MAX_GAS;

/// Parse docs/audit/gas-snapshot.json. Returns { ok: true, steps, meta } or { ok: false, reason }.
/// Never throws. A step is { id, label, gas, tolerance }.
export function parseSnapshot(text) {
  if (typeof text !== "string") return fail("snapshot is not text");
  if (text.length > MAX_SNAPSHOT_BYTES) return fail("snapshot is too large");
  let json;
  try {
    json = JSON.parse(text);
  } catch (e) {
    return fail(`snapshot is not JSON (${String(e.message).slice(0, 120)})`);
  }
  if (!isObject(json)) return fail("snapshot is not a JSON object");
  if (json.schemaVersion !== 1) return fail("snapshot schemaVersion is not 1");
  if (json.hardfork !== HARDFORK) return fail(`snapshot hardfork is not ${HARDFORK}`);
  if (json.chainId !== CHAIN_ID) return fail(`snapshot chainId is not ${CHAIN_ID}`);
  if (typeof json.measured !== "string" || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(json.measured)) return fail("snapshot.measured is not a date");
  if (!Array.isArray(json.steps) || json.steps.length === 0 || json.steps.length > MAX_STEPS) return fail("snapshot.steps is not a non-empty array");
  const steps = [];
  const ids = new Set();
  for (let i = 0; i < json.steps.length; i++) {
    const s = json.steps[i];
    const at = `snapshot.steps[${i}]`;
    if (!isObject(s)) return fail(`${at} is not an object`);
    if (typeof s.id !== "string" || s.id.length > 80 || !STEP_ID.test(s.id)) return fail(`${at}.id is not a step id`);
    if (ids.has(s.id)) return fail(`${at}.id ${s.id} is used twice`);
    if (typeof s.label !== "string" || s.label.length === 0 || s.label.length > 200) return fail(`${at}.label is not a short string`);
    if (!isGas(s.gas)) return fail(`${at}.gas is not a whole number of gas`);
    const tolerance = Object.hasOwn(s, "tolerance") ? s.tolerance : 0;
    if (!Number.isSafeInteger(tolerance) || tolerance < 0 || tolerance > MAX_TOLERANCE) return fail(`${at}.tolerance is not between 0 and ${MAX_TOLERANCE}`);
    ids.add(s.id);
    steps.push({ id: s.id, label: s.label, gas: s.gas, tolerance });
  }
  return { ok: true, steps, meta: { measured: json.measured, hardfork: json.hardfork, chainId: json.chainId } };
}

/// Compare snapshot steps with measured { id: gas }. Every step must be measured, nothing
/// may be measured that the snapshot does not list, and each value must be within the step's
/// tolerance (0 unless the step carries a proof).
export function compareSnapshot(steps, measured) {
  const rows = [];
  const problems = [];
  if (!isObject(measured)) return { ok: false, rows, problems: ["measured values are not an object"] };
  const expected = new Set(steps.map((s) => s.id));
  for (const s of steps) {
    const got = Object.hasOwn(measured, s.id) ? measured[s.id] : undefined;
    if (!isGas(got)) {
      rows.push({ ...s, measured: null, delta: null, ok: false });
      problems.push(`${s.id}: not measured`);
      continue;
    }
    const delta = got - s.gas;
    const within = Math.abs(delta) <= s.tolerance;
    rows.push({ ...s, measured: got, delta, ok: within });
    if (!within) problems.push(`${s.id}: measured ${got}, snapshot ${s.gas} (${delta > 0 ? "+" : ""}${delta}, tolerance ${s.tolerance})`);
  }
  for (const id of Object.keys(measured)) {
    if (!expected.has(id)) problems.push(`${id}: measured but not in the snapshot`);
  }
  return { ok: problems.length === 0, rows, problems };
}

/// The ABI and creation bytecode of a forge artifact, refusing anything that is not a fully
/// linked artifact. Returns { ok: true, abi, bytecode } or { ok: false, reason }. Never throws.
export function parseArtifact(text) {
  if (typeof text !== "string") return fail("artifact is not text");
  let json;
  try {
    json = JSON.parse(text);
  } catch (e) {
    return fail(`artifact is not JSON (${String(e.message).slice(0, 120)})`);
  }
  if (!isObject(json) || !Array.isArray(json.abi) || !isObject(json.bytecode)) return fail("artifact has no abi or bytecode");
  const object = json.bytecode.object;
  if (typeof object !== "string") return fail("artifact bytecode.object is not a string");
  // An unlinked library reference is left as __$<34 hex>$__ in the code.
  if (object.includes("__$")) return fail("artifact bytecode has an unlinked library reference");
  if (!/^0x(?:[0-9a-fA-F]{2})+$/.test(object)) return fail("artifact bytecode is not hex");
  return { ok: true, abi: json.abi, bytecode: object };
}

// ---- measurement ---------------------------------------------------------------------------

const FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const sha256Hex = (text) => createHash("sha256").update(text).digest("hex");
// Constant labels: the measurement of 2026-12-11 used these, and the gas of a transaction
// depends on the zero bytes of the values derived from them.
const DEPLOYER_KEY = `0x${sha256Hex("anv-lane-deployer")}`;
const secretOf = (label) => BigInt(`0x${sha256Hex(`anv-lane:${label}`)}`) % FIELD;
const addressOf = (label) => `0x${sha256Hex(`anv-addr:${label}`).slice(0, 40)}`;
const COINBASE = "0x00000000000000000000000000000000000C01ba";

const SET_ABI = [
  "function registerIdentity(uint256 identityCommitment, uint256 limit) payable returns (uint256)",
  "function initiateExit(uint256 commitment, bytes proof)",
  "function withdraw(uint256 commitment, address recipient, bytes proof)",
  "function slash(uint256 commitment, uint256 secret, uint256 limit, address receiver)",
  "function exitContext(uint256 commitment) view returns (bytes32)",
  "function withdrawContext(uint256 commitment, address recipient) view returns (bytes32)",
  "function isActive(uint256 commitment) view returns (bool)",
  "function nextIndex() view returns (uint64)",
];
const BOND = 10_000_000_000_000_000n; // 0.01 ETH
const UNBONDING = 86400;
const MIN_UNBONDING = 3720;
const SLASH_REWARD_DIVISOR = 10;
const LIMIT = 8;
// Under Osaka a transaction may use at most 2^24 gas (EIP-7825). anvil 1.3.2 runs eth_call and
// eth_estimateGas with the block gas limit and refuses both when that is above the cap, so the
// block limit is set to the cap, and every transaction carries an explicit limit so nothing
// depends on estimation. Neither limit changes gasUsed.
const TX_GAS_CAP = 16_777_216;
const CREATE_GAS_LIMIT = 6_000_000;
const CALL_GAS_LIMIT = 3_000_000;

export function findTool(name) {
  const found = spawnSync("which", [name], { encoding: "utf8" });
  return found.status === 0 ? found.stdout.trim() : "";
}

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

function forgeBuild(forgeBin, outDir, cacheDir, libraries) {
  const args = ["build", "--root", ROOT, "--out", outDir, "--cache-path", cacheDir, "--skip", "test", "--skip", "script"];
  for (const [name, address] of Object.entries(libraries)) args.push("--libraries", `contracts/${name}.sol:${name}:${address}`);
  const built = spawnSync(forgeBin, args, { cwd: ROOT, encoding: "utf8", timeout: 600000 });
  if (built.status !== 0) throw new Error(`forge build failed:\n${(built.stdout || "").split("\n").slice(-20).join("\n")}\n${built.stderr || ""}`);
}

function loadArtifact(outDir, name) {
  const path = join(outDir, `${name}.sol`, `${name}.json`);
  if (!existsSync(path)) throw new Error(`forge wrote no artifact for ${name}`);
  const parsed = parseArtifact(readFileSync(path, "utf8"));
  if (!parsed.ok) throw new Error(`${name}: ${parsed.reason}`);
  return parsed;
}

/// Run the deploy and the lifecycle on a fresh anvil. Returns { measured: { id: gas }, info }.
/// `log` receives one line per step. Throws on any failure; always stops anvil.
export async function measure({ anvilBin, forgeBin, workDir, log = () => {} }) {
  const { AbiCoder, Contract, ContractFactory, JsonRpcProvider, NonceManager, Wallet, ZeroAddress, getCreateAddress } = await import("ethers");
  const { poseidon1, poseidon2 } = await import("poseidon-lite");
  const snarkjs = await import("snarkjs");

  const ownWork = !workDir;
  const work = workDir || mkdtempSync(join(tmpdir(), "shadenet-gas-"));
  mkdirSync(work, { recursive: true });
  const port = await freePort();
  const url = `http://127.0.0.1:${port}`;
  const anvil = spawn(anvilBin, ["--port", String(port), "--chain-id", String(CHAIN_ID), "--hardfork", HARDFORK, "--gas-limit", String(TX_GAS_CAP), "--silent"], { stdio: "ignore" });
  const measured = {};
  let provider = null;
  try {
    let up = false;
    for (let i = 0; i < 150 && !up; i++) {
      try {
        const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' });
        up = Number((await res.json()).result) === CHAIN_ID;
      } catch { /* not listening yet */ }
      if (!up) await new Promise((r) => setTimeout(r, 100));
    }
    if (!up) throw new Error("anvil did not come up on chain id 1");
    provider = new JsonRpcProvider(url, undefined, { cacheTimeout: -1, staticNetwork: true });
    const info = await provider.send("anvil_nodeInfo", []);
    if (String(info.hardFork).toLowerCase() !== HARDFORK) throw new Error(`anvil runs hard fork ${info.hardFork}, not ${HARDFORK}`);
    if (Number(info.environment?.chainId) !== CHAIN_ID) throw new Error("anvil is not on chain id 1");

    const deployer = new Wallet(DEPLOYER_KEY, provider);
    const wallet = new NonceManager(deployer);
    await provider.send("anvil_setBalance", [deployer.address, "0x21e19e0c9bab2400000"]);
    await provider.send("anvil_setCoinbase", [COINBASE]);
    await provider.send("anvil_setBalance", [ZeroAddress, "0xde0b6b3a7640000"]);

    const record = async (id, sent) => {
      const tx = await sent;
      const receipt = await tx.wait(1);
      if (!receipt || receipt.status !== 1) throw new Error(`${id} reverted`);
      measured[id] = Number(receipt.gasUsed);
      log(`${id}: ${receipt.gasUsed}`);
      return receipt;
    };
    const create = async (id, artifact, args = []) => {
      const factory = new ContractFactory(artifact.abi, artifact.bytecode, wallet);
      const tx = await wallet.sendTransaction({ ...(await factory.getDeployTransaction(...args)), gasLimit: CREATE_GAS_LIMIT });
      const receipt = await record(id, tx);
      return receipt.contractAddress;
    };

    // The libraries, built with no link settings (as `forge create` builds them).
    const plainOut = join(work, "out-plain");
    forgeBuild(forgeBin, plainOut, join(work, "cache-plain"), {});
    const libraries = {
      PoseidonT2: getCreateAddress({ from: deployer.address, nonce: 0 }),
      PoseidonT3: getCreateAddress({ from: deployer.address, nonce: 1 }),
    };
    const t2 = await create("deploy.poseidonT2", loadArtifact(plainOut, "PoseidonT2"));
    const t3 = await create("deploy.poseidonT3", loadArtifact(plainOut, "PoseidonT3"));
    if (t2 !== libraries.PoseidonT2 || t3 !== libraries.PoseidonT3) throw new Error("library addresses are not the predicted ones");

    // The four contracts, built with the two library addresses linked at compile time.
    const linkedOut = join(work, "out-linked");
    forgeBuild(forgeBin, linkedOut, join(work, "cache-linked"), libraries);
    const hasher = await create("deploy.hasher", loadArtifact(linkedOut, "RateCommitmentHasher"));
    const groth16 = await create("deploy.groth16Verifier", loadArtifact(linkedOut, "WithdrawGroth16Verifier"));
    const verifier = await create("deploy.withdrawVerifier", loadArtifact(linkedOut, "WithdrawVerifier"), [groth16]);
    const setAddress = await create("deploy.stakedSet", loadArtifact(linkedOut, "StakedReputationSet"),
      [BOND, UNBONDING, MIN_UNBONDING, verifier, hasher, [], [], SLASH_REWARD_DIVISOR]);
    const set = new Contract(setAddress, SET_ABI, wallet);

    const identity = (label) => {
      const secret = secretOf(label);
      const idc = poseidon1([secret]);
      return { secret: secret.toString(), idc: idc.toString(), leaf: poseidon2([idc, BigInt(LIMIT)]).toString() };
    };
    const authProof = async (id, context) => {
      const address = (BigInt(context) % FIELD).toString();
      const { proof, publicSignals } = await snarkjs.groth16.fullProve(
        { identitySecret: id.secret, address }, join(CIRCUITS, "withdraw.wasm"), join(CIRCUITS, "withdraw_final.zkey"));
      if (publicSignals[0] !== id.idc || publicSignals[1] !== address) throw new Error("unexpected public signals");
      const [a, b, c] = JSON.parse(`[${await snarkjs.groth16.exportSolidityCallData(proof, publicSignals)}]`);
      return AbiCoder.defaultAbiCoder().encode(["uint256[2]", "uint256[2][2]", "uint256[2]", "uint256"], [a, b, c, id.idc]);
    };
    const must = (cond, message) => { if (!cond) throw new Error(`check failed: ${message}`); };
    const call = { gasLimit: CALL_GAS_LIMIT };
    const register = (n, id) => record(`register.${n}`, set.registerIdentity(id.idc, LIMIT, { ...call, value: BOND }));
    const warp = async () => { await provider.send("evm_increaseTime", [UNBONDING + 1]); await provider.send("evm_mine", []); };

    // The smoke test's order: register a, register b, exit a, slash b, wait, withdraw a.
    const a = identity("a");
    const b = identity("b");
    await register(1, a);
    await register(2, b);
    must(await set.isActive(a.leaf) && await set.isActive(b.leaf), "a and b are active");
    await record("exit.index0", set.initiateExit(a.leaf, await authProof(a, await set.exitContext(a.leaf)), call));
    const receiver = addressOf("slash-receiver");
    await record("slash.active.freshReceiver", set.slash(b.leaf, b.secret, LIMIT, receiver, call));
    must((await provider.getBalance(receiver)) === BOND / 10n, "the bounty is a tenth of the bond");
    await warp();
    const recipient = addressOf("withdraw-recipient");
    await record("withdraw.freshRecipient", set.withdraw(a.leaf, recipient, await authProof(a, await set.withdrawContext(a.leaf, recipient)), call));
    must((await provider.getBalance(recipient)) === BOND, "the whole bond is paid out");

    // Variants: a later exit, a withdraw and two slashes whose payee already holds ETH, a slash
    // of a member that already left the tree.
    const c = identity("c");
    const d = identity("d");
    const e = identity("e");
    await register(3, c);
    await register(4, d);
    await register(5, e);
    await record("exit.index2", set.initiateExit(c.leaf, await authProof(c, await set.exitContext(c.leaf)), call));
    await warp();
    await record("withdraw.fundedRecipient", set.withdraw(c.leaf, recipient, await authProof(c, await set.withdrawContext(c.leaf, recipient)), call));
    await record("exit.index3", set.initiateExit(d.leaf, await authProof(d, await set.exitContext(d.leaf)), call));
    await record("slash.exiting.fundedReceiver", set.slash(d.leaf, d.secret, LIMIT, receiver, call));
    await record("slash.active.fundedReceiver", set.slash(e.leaf, e.secret, LIMIT, receiver, call));

    // Registration cost by leaf index, up to the 24th registration (index 23).
    for (let i = 5; i < 24; i++) await register(i + 1, identity(`fill-${i}`));
    must(Number(await set.nextIndex()) === 24, "24 leaves were appended");

    return { measured, info: { hardfork: String(info.hardFork), chainId: CHAIN_ID, set: setAddress, libraries } };
  } finally {
    anvil.kill();
    provider?.destroy();
    // snarkjs keeps a worker pool alive on the curve object; without this the process hangs.
    try { await globalThis.curve_bn128?.terminate(); } catch { /* nothing to stop */ }
    if (ownWork) rmSync(work, { recursive: true, force: true });
  }
}

export const formatGas = (n) => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ",");

async function main(argv) {
  let jsonOut = null;
  let write = false;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--json") jsonOut = argv[++i];
    else if (argv[i] === "--write") write = true;
    else { console.error(`gas-snapshot: unknown argument ${argv[i]}`); return 2; }
  }
  const anvilBin = findTool("anvil");
  const forgeBin = findTool("forge");
  if (!anvilBin || !forgeBin) { console.error("gas-snapshot: anvil and forge must be on PATH"); return 2; }
  const snapshotText = readFileSync(SNAPSHOT_PATH, "utf8");
  const snapshot = parseSnapshot(snapshotText);
  if (!snapshot.ok) { console.error(`gas-snapshot: ${snapshot.reason}`); return 2; }

  const { measured, info } = await measure({ anvilBin, forgeBin, workDir: process.env.GAS_SNAPSHOT_WORK || null, log: (line) => console.log(`  ${line}`) });
  if (jsonOut) writeFileSync(jsonOut, JSON.stringify({ ...info, measured }, null, 2) + "\n");
  if (write) {
    const json = JSON.parse(snapshotText);
    for (const step of json.steps) {
      if (!Object.hasOwn(measured, step.id)) { console.error(`gas-snapshot: ${step.id} was not measured`); return 1; }
      // A proof-carrying step keeps its recorded value while the new draw is within tolerance.
      if (Math.abs(measured[step.id] - step.gas) > (step.tolerance ?? 0)) step.gas = measured[step.id];
    }
    writeFileSync(SNAPSHOT_PATH, JSON.stringify(json, null, 2) + "\n");
    console.log("gas-snapshot: snapshot rewritten; review the diff and update docs/ECONOMICS.md");
    return 0;
  }
  const result = compareSnapshot(snapshot.steps, measured);
  for (const row of result.rows) {
    console.log(`${row.ok ? "ok  " : "DIFF"} ${row.id.padEnd(30)} ${formatGas(row.measured ?? 0).padStart(10)}  snapshot ${formatGas(row.gas).padStart(10)}${row.tolerance ? ` +-${row.tolerance}` : ""}`);
  }
  if (!result.ok) {
    for (const problem of result.problems) console.error(`gas-snapshot: ${problem}`);
    return 1;
  }
  console.log(`gas-snapshot: PASS ${result.rows.length} steps match the snapshot of ${snapshot.meta.measured} (${info.hardfork}, chain id ${info.chainId})`);
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).then((code) => process.exit(code), (e) => { console.error(e); process.exit(1); });
}

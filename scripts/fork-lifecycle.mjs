#!/usr/bin/env node
// The member lifecycle on an Anvil fork of Ethereum mainnet (issue #478, MN1): stake, prove,
// slash, exit and withdraw, run by the Rust client and the Rust node from a record called
// "mainnet-fork", on chain id 1. No transaction ever reaches mainnet: the mainnet endpoint is
// only read from, through a gate this script puts in front of it, and every transaction goes
// to an Anvil started here on 127.0.0.1.
//
//   node scripts/fork-lifecycle.mjs
//       the lifecycle (crates/shadenet-rln/interop/member-lifecycle-run.sh --record ...)
//   node scripts/fork-lifecycle.mjs -- <command> [args]
//       the same fork and record, kept up for a command of your own. The command gets
//       SHADENET_FORK_DIR, SHADENET_FORK_RECORD, SHADENET_FORK_RPC_URL and
//       SHADENET_FORK_CHAIN_ID (scripts/deploy-contracts.mjs --fork-out sets them) and not
//       the caller's environment: deploy-contracts hands on a short list (PATH, HOME, the
//       temp directory, the locale, the toolchains' own variables) plus the four names in
//       COMMAND_ENV below. A value of your own goes in the command: -- env NAME=value <cmd>.
//
// In order:
//   1. Fork source. MAINNET_FORK_RPC_URL names one (or several, comma-separated). With
//      SHADENET_REQUIRE_FORK=1 the public endpoints in PUBLIC_SOURCES are tried after it, in
//      order. Each must report chain id 1, serve the pinned block, and serve state 1024
//      blocks behind it (an endpoint that only keeps the last few minutes of state would
//      drop the pinned block during the run). With no source named and no
//      SHADENET_REQUIRE_FORK the run prints SKIP and exits 0.
//   2. The block. The first usable source's finalized block, read once. The fork is taken
//      there, so the run does not follow the chain's head.
//   3. The gate. A loopback HTTP server between Anvil and the sources. It passes on the read
//      methods in READ_METHODS and refuses everything else, counts every method, and is the
//      only process that holds a source's URL (a source named by MAINNET_FORK_RPC_URL is
//      shown as "source 0", never by URL). A refused method fails the run unless it is one
//      of the few in KNOWN_REFUSALS, which a fork is known to ask and which change nothing. The
//      gate is also what pins the block: it answers eth_blockNumber with the pinned number
//      and reads "latest", "pending", "safe" and "finalized" as that block, so behind it the
//      chain ends there.
//   4. An Anvil fork of the gate, chain id 1, and on it a real GatewayRegistry created from
//      this checkout's build: the staking deploy records a registry and checks that it
//      answers the way an Elder reads it.
//   5. scripts/deploy-contracts.mjs --network mainnet --fork --fork-out <dir> -- <command>,
//      pointed at that Anvil. It starts its own fork of it, deploys from
//      network/mainnet/economics.json, reads back, runs the staking smoke, writes the
//      "mainnet-fork" record into <dir> and runs the command while its fork is up.
//   6. The verdict. A pass needs the command to exit 0, the lifecycle's last line to name all
//      five steps, and the gate to have refused nothing outside KNOWN_REFUSALS.
//
// Exit codes: 0 pass (or SKIP), 1 the lifecycle or the deploy failed, 3 no fork source
// answered (before or during the run). SHADENET_REQUIRE_FORK=1 turns every SKIP into a
// failure; SHADENET_REQUIRE_FOUNDRY=1 does the same for a missing anvil, forge or cast.
import { spawn, spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { pubkeyToOnion } from "../packages/node/lib/directory.mjs";
import { forkOutProblem, writeFileAtomic } from "./deploy-contracts.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
export const MAINNET_CHAIN_ID = 1;
export const FORK_NETWORK = "mainnet-fork";
export const EXIT_NO_SOURCE = 3;

// Public mainnet endpoints that need no key and serve state well behind the head. Tried in
// order, after MAINNET_FORK_RPC_URL, and only with SHADENET_REQUIRE_FORK=1.
export const PUBLIC_SOURCES = [
  "https://eth.drpc.org",
  "https://eth-mainnet.public.blastapi.io",
  "https://mainnet.gateway.tenderly.co",
];

// What an Anvil fork asks of its source. Reads only; the gate refuses any other method.
export const READ_METHODS = new Set([
  "eth_chainId", "net_version", "web3_clientVersion", "eth_blockNumber", "eth_gasPrice", "eth_maxPriorityFeePerGas", "eth_feeHistory",
  "eth_getBlockByNumber", "eth_getBlockByHash", "eth_getBlockReceipts", "eth_getBalance", "eth_getTransactionCount", "eth_getCode",
  "eth_getStorageAt", "eth_getProof", "eth_getAccount", "eth_getAccountInfo", "eth_getTransactionByHash", "eth_getTransactionReceipt",
  "eth_getLogs", "eth_call",
]);
// What a fork is known to ask of its source besides reads, each refused here and none passed
// on. anvil_metadata and anvil_nodeInfo: Anvil (1.10 and later) asking whether its source is
// itself an Anvil. eth_getBlockAccessList: Anvil 1.10 asking for a block's access list, which
// it does without. Mainnet endpoints answer all three with "method not found", as the gate
// does. Any OTHER refused method fails the run (verdict): the list is exact names, so a
// write spelled another way, or a method nobody has looked at, is never waved through.
export const KNOWN_REFUSALS = new Set(["anvil_metadata", "anvil_nodeInfo", "eth_getBlockAccessList"]);
export function classifyMethod(method) {
  if (typeof method === "string" && READ_METHODS.has(method)) return "read";
  if (typeof method === "string" && KNOWN_REFUSALS.has(method)) return "known";
  return "refused";
}

// How far behind the pinned block a source must still serve state: about three and a half
// hours of blocks. Longer than any run, and well past the hundred or so blocks an endpoint
// that keeps recent state only will answer for.
export const STATE_DEPTH_BLOCKS = 1024;
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
const hex = (n) => "0x" + BigInt(n).toString(16);

// The sources to try, in order. Each is { url, label, named }: `named` sources come from
// MAINNET_FORK_RPC_URL and are never shown by URL.
export function sourceList(env) {
  const named = String(env.MAINNET_FORK_RPC_URL || "").split(",").map((s) => s.trim()).filter(Boolean);
  const sources = named.map((url, i) => ({ url, named: true, label: `source ${i} (MAINNET_FORK_RPC_URL${named.length > 1 ? `, entry ${i + 1}` : ""})` }));
  if (env.SHADENET_REQUIRE_FORK === "1") {
    for (const url of PUBLIC_SOURCES) sources.push({ url, named: false, label: `source ${sources.length} (${url})` });
  }
  for (const source of sources) {
    let parsed = null;
    try { parsed = new URL(source.url); } catch { /* reported below */ }
    if (!parsed || !["http:", "https:"].includes(parsed.protocol)) throw new Error(`${source.named ? source.label : source.url} is not an http(s) URL`);
  }
  return sources;
}

// Why a request to a source failed, without the source's URL or anything it sent back as
// text: a named source's URL may carry a key, and an error body may quote it.
export function failureOf(error) {
  if (error?.rpcCode !== undefined) return `JSON-RPC error ${error.rpcCode}`;
  if (error?.httpStatus !== undefined) return `HTTP ${error.httpStatus}`;
  if (error?.name === "TimeoutError" || error?.name === "AbortError") return "no answer in time";
  const code = error?.cause?.code || error?.code;
  return typeof code === "string" && /^[A-Z_0-9]+$/.test(code) ? code : "request failed";
}

async function post(url, body, { timeoutMs = 20_000, fetchImpl = fetch } = {}) {
  const res = await fetchImpl(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) { await res.arrayBuffer().catch(() => {}); throw Object.assign(new Error("http"), { httpStatus: res.status }); }
  let parsed;
  try { parsed = JSON.parse(await res.text()); } catch { throw Object.assign(new Error("not json"), { httpStatus: `${res.status} with a body that is not JSON` }); }
  return parsed;
}

async function call(url, method, params = [], options) {
  const body = await post(url, { jsonrpc: "2.0", id: 1, method, params }, options);
  if (body?.error) throw Object.assign(new Error("rpc"), { rpcCode: body.error.code });
  return body?.result;
}

// One source, asked whether it can carry the run. `pinned` is null for the first source (its
// finalized block becomes the pin) and { number, hash } for the rest.
export async function probeSource(source, pinned, options) {
  const ask = (method, params) => call(source.url, method, params, options);
  try {
    const chain = BigInt(await ask("eth_chainId"));
    if (chain !== BigInt(MAINNET_CHAIN_ID)) return { ok: false, why: `reports chain id ${chain}, not ${MAINNET_CHAIN_ID}` };
    const block = await ask("eth_getBlockByNumber", [pinned ? hex(pinned.number) : "finalized", false]);
    if (!block || typeof block.number !== "string" || typeof block.hash !== "string") return { ok: false, why: pinned ? `does not have block ${pinned.number}` : "names no finalized block" };
    const number = Number(BigInt(block.number));
    if (pinned && block.hash.toLowerCase() !== pinned.hash.toLowerCase()) return { ok: false, why: `serves another block ${pinned.number} than the first source` };
    for (const [at, what] of [[number, "the pinned block"], [Math.max(number - STATE_DEPTH_BLOCKS, 0), `a block ${STATE_DEPTH_BLOCKS} behind it`]]) {
      try { await ask("eth_getBalance", [ZERO_ADDRESS, hex(at)]); } catch (error) { return { ok: false, why: `does not serve state at ${what} (${failureOf(error)})` }; }
    }
    return { ok: true, pinned: { number, hash: block.hash } };
  } catch (error) {
    return { ok: false, why: failureOf(error) };
  }
}

// Every source that can carry the run, the first one's finalized block as the pin, and what
// was wrong with the rest. A source that fails is asked again (`attempts` times in all).
export async function chooseSources(sources, { attempts = 3, waitMs = 2000, log = () => {}, ...options } = {}) {
  let pinned = null;
  const usable = [];
  for (const source of sources) {
    let last = null;
    for (let attempt = 1; attempt <= attempts; attempt++) {
      last = await probeSource(source, pinned, options);
      if (last.ok) break;
      if (attempt < attempts) await new Promise((r) => setTimeout(r, waitMs));
    }
    if (last.ok) { pinned ??= last.pinned; usable.push(source); log(`  ${source.label}: chain id ${MAINNET_CHAIN_ID}, serves block ${pinned.number} and state ${STATE_DEPTH_BLOCKS} blocks behind it`); }
    else log(`  ${source.label}: not usable after ${attempts} attempt${attempts === 1 ? "" : "s"}: ${last.why}`);
  }
  return { usable, pinned };
}

// JSON-RPC errors that say "this request is wrong", which another source would answer the same
// way. Anything else (a rate limit, missing state, an outage) is worth another source.
const FINAL_RPC_CODES = new Set([-32700, -32600, -32601, -32602, 3]);

// A block tag that follows the head. Behind the gate each of them is the pinned block.
const MOVING_TAGS = new Set(["latest", "pending", "safe", "finalized"]);
export function pinParams(params, pinnedNumber) {
  if (typeof params === "string") return MOVING_TAGS.has(params) ? hex(pinnedNumber) : params;
  if (Array.isArray(params)) return params.map((value) => pinParams(value, pinnedNumber));
  if (params && typeof params === "object") return Object.fromEntries(Object.entries(params).map(([key, value]) => [key, pinParams(value, pinnedNumber)]));
  return params;
}

// The gate: a loopback JSON-RPC endpoint in front of the sources, which ends the chain at
// the pinned block. eth_blockNumber is answered here with the pinned number and a moving
// block tag is read as the pinned block. Other reads go to the sources (the one that answered
// last first; the others when it fails, which is safe because every request names the pinned
// block or older state); anything else is refused here and counted.
export async function startGate(sources, { pinned, rounds = 3, waitMs = 1500, timeoutMs = 30_000, fetchImpl = fetch } = {}) {
  if (!Number.isSafeInteger(pinned?.number) || pinned.number < 0) throw new Error("the gate needs the pinned block");
  const stats = { passed: new Map(), refused: new Map(), refusedKnown: new Map(), perSource: sources.map(() => 0), sourceFailures: 0, unanswered: 0 };
  const bump = (map, key) => map.set(key, (map.get(key) || 0) + 1);
  let preferred = 0;
  async function forward(request) {
    if (request.method === "eth_blockNumber") return { result: hex(pinned.number) };
    let lastError = null;
    for (let round = 0; round < rounds; round++) {
      for (let step = 0; step < sources.length; step++) {
        const index = (preferred + step) % sources.length;
        try {
          const body = await post(sources[index].url, { jsonrpc: "2.0", id: 1, method: request.method, params: pinParams(request.params ?? [], pinned.number) }, { timeoutMs, fetchImpl });
          if (body?.error && !FINAL_RPC_CODES.has(body.error.code)) { lastError = body.error; stats.sourceFailures++; continue; }
          preferred = index;
          stats.perSource[index]++;
          return body?.error ? { error: body.error } : { result: body?.result ?? null };
        } catch (error) { lastError = { code: -32000, message: `the fork source failed: ${failureOf(error)}` }; stats.sourceFailures++; }
      }
      if (round + 1 < rounds) await new Promise((r) => setTimeout(r, waitMs * (round + 1)));
    }
    stats.unanswered++;
    return { error: { code: lastError?.code ?? -32000, message: `fork gate: no source answered ${request.method}` } };
  }
  async function answer(request) {
    const id = request?.id ?? null;
    const method = request?.method;
    const kind = classifyMethod(method);
    if (kind !== "read") {
      bump(kind === "known" ? stats.refusedKnown : stats.refused, typeof method === "string" ? method : `(not a method name: ${JSON.stringify(method) ?? "none"})`);
      return { jsonrpc: "2.0", id, error: { code: -32601, message: `fork gate: ${method} is not passed on to the fork source (reads only)` } };
    }
    bump(stats.passed, method);
    return { jsonrpc: "2.0", id, ...(await forward(request)) };
  }
  const server = createHttpServer((req, res) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", async () => {
      let parsed;
      try { parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { res.writeHead(400).end(); return; }
      const reply = Array.isArray(parsed) ? await Promise.all(parsed.map(answer)) : await answer(parsed);
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(reply));
    });
  });
  await new Promise((done, failed) => { server.once("error", failed); server.listen(0, "127.0.0.1", done); });
  return {
    url: `http://127.0.0.1:${server.address().port}`,
    stats,
    stop: () => new Promise((done) => { server.closeAllConnections?.(); server.close(() => done()); }),
  };
}

// A v3 onion address and a signer key that belong to nobody: the record a client reads must
// name an Elder Tree, and the fork has none. The private halves are thrown away here.
export function standInElder() {
  const publicHex = () => generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("hex");
  return { onion: pubkeyToOnion(publicHex()), canopySigner: publicHex() };
}

// The record template handed to deploy-contracts for the fork. A real network's template is
// written by its operators (network/<net>/deployment.json as a pending record); mainnet has
// none, and this one is written for one run. It is "live" with a stand-in Elder because the
// Rust client only reads a live record that names one. The rate policy is spelled out here
// and is not a decision about mainnet's.
export function forkTemplate({ gatewayRegistry, elder, verificationKeySha256, created }) {
  return {
    schemaVersion: 1,
    network: "mainnet",
    status: "live",
    protocol: { min: 4, max: 4 },
    ratePolicy: {
      scope: "grove-v4", window: "fixed", epochSeconds: 60, previousEpochsAccepted: 1, rootFreshnessSeconds: 60,
      payloadBytesPerSlot: 41943040, slashConfirmationSeconds: 3600, crossGateway: "best-effort-fleet-tally",
    },
    security: { proofArtifacts: "trusted-ceremony", scope: "disposable-research", decisionRef: "fork lifecycle: a record for one run on an Anvil fork, written by scripts/fork-lifecycle.mjs. Not a network and not a launch decision." },
    services: Object.fromEntries(["elder", "node", "heartbeat"].map((name) => [name, { repository: "https://github.com/dmarzzz/shade-tree-node.git", commit: null }])),
    elder: { onion: elder.onion, canopySigner: elder.canopySigner, admission: "stake", gatewayRegistry },
    admission: {
      defaultPath: "staked", paths: ["staked"], roots: { invited: null, staked: null, paid: null },
      operatorAuthorization: { approved: true, decisionRef: "fork lifecycle: no operator is admitted; the Elder named here is a stand-in that does not exist" },
    },
    artifacts: { accepted: [{ id: `rln-${verificationKeySha256.slice(0, 16)}`, verificationKeyPath: "circuits/rln/verification_key.json", sha256: verificationKeySha256 }], legacy: null },
    created,
    note: "mainnet fork lifecycle template (scripts/fork-lifecycle.mjs)",
  };
}

// The lifecycle's last line. It is printed only after all five steps passed.
export const LIFECYCLE_OK = `MEMBER LIFECYCLE OK on ${FORK_NETWORK} (chain id ${MAINNET_CHAIN_ID}): stake, prove, slash, exit, withdraw`;

// What the run amounts to, from the command's exit code, its output and the gate's counters.
export function verdict({ status, output, custom, stats }) {
  const refused = [...stats.refused.keys()];
  if (refused.length) return { code: 1, line: `FAIL: the gate refused ${refused.map((method) => JSON.stringify(method)).join(", ")} on the way to the fork source. Nothing reached the source, but a run asks it for reads only (and the ${KNOWN_REFUSALS.size} methods in KNOWN_REFUSALS, which a fork is known to ask); anything else is treated as an attempt to write.` };
  if (status !== 0) {
    if (stats.unanswered > 0) return { code: EXIT_NO_SOURCE, line: `FORK SOURCE UNAVAILABLE: the run stopped (exit ${status}) after the fork source left ${stats.unanswered} request${stats.unanswered === 1 ? "" : "s"} unanswered. This is the mainnet endpoint failing, not a lifecycle failure.` };
    return { code: 1, line: `FAIL: ${custom ? "the command" : "the fork lifecycle"} exited ${status ?? "on a signal"}` };
  }
  if (custom) return { code: 0, line: "the command exited 0 (a command of the caller's: the five lifecycle steps were not checked)" };
  if (output.includes(LIFECYCLE_OK)) return { code: 0, line: `FORK LIFECYCLE OK: stake, prove, slash, exit and withdraw passed on an Anvil fork of chain id ${MAINNET_CHAIN_ID}, from the ${FORK_NETWORK} record` };
  const skipped = output.split("\n").find((line) => /^[ \t]*SKIP(?::|[ \t]|$)/.test(line));
  if (skipped) return { code: 0, skip: true, line: `SKIP: the lifecycle did not run: ${skipped.trim().replace(/^SKIP:?\s*/, "")}` };
  return { code: 1, line: "FAIL: the lifecycle exited 0 without reporting all five steps" };
}

const freePort = () => new Promise((done) => { const s = createServer(); s.listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => done(port)); }); });

// What the lifecycle is handed from the caller's environment on top of deploy-contracts' own
// short list: where the two Rust binaries are, and the two settings that turn a SKIP inside
// the lifecycle into a failure. None of them names an endpoint, a key or a network.
export const COMMAND_ENV = ["SHADE_TREE_RUST_BIN", "SHADE_TREE_GATEWAY_CMD", "SHADENET_REQUIRE_FOUNDRY", "SHADENET_REQUIRE_NETNS"];

function parseArgs(argv) {
  const opts = { work: null, command: null };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--") { opts.command = argv.slice(i + 1); if (!opts.command.length) throw new Error("a command is expected after --"); break; }
    if (arg === "--work") { if (!argv[i + 1]) throw new Error("--work needs a directory"); opts.work = resolve(argv[++i]); }
    else if (arg === "--help" || arg === "-h") opts.help = true;
    else throw new Error(`unknown option ${arg}`);
  }
  return opts;
}

async function main() {
  let opts;
  try { opts = parseArgs(process.argv.slice(2)); } catch (error) { console.error(`fork-lifecycle: ${error.message}\nusage: node scripts/fork-lifecycle.mjs [--work <dir>] [-- <command> [args]]`); process.exit(2); }
  if (opts.help) { console.log("usage: node scripts/fork-lifecycle.mjs [--work <dir>] [-- <command> [args]]\nMAINNET_FORK_RPC_URL names the mainnet endpoint to fork; SHADENET_REQUIRE_FORK=1 also tries the public ones and turns a SKIP into a failure."); return; }
  // The work directory is held to the rule of deploy-contracts --fork-out, before anything
  // is looked up or created: the template and the fork's record are written under it.
  const workProblem = (dir) => forkOutProblem(dir, { networkRoot: join(ROOT, "network"), manifestPath: join(ROOT, "deploy/v4/public-stake-v1-bytecode.json"), option: "--work" });
  if (opts.work) {
    const misplaced = workProblem(opts.work);
    if (misplaced) { console.error(`fork-lifecycle: ${misplaced}`); process.exit(2); }
  }
  const required = process.env.SHADENET_REQUIRE_FORK === "1";
  const skip = (reason) => {
    if (required) { console.log(`FAIL: SHADENET_REQUIRE_FORK=1 and the fork lifecycle cannot run: ${reason}`); process.exit(1); }
    console.log(`SKIP: ${reason}`);
    process.exit(0);
  };
  let sources;
  try { sources = sourceList(process.env); } catch (error) { console.log(`FAIL: ${error.message}`); process.exit(1); }
  if (!sources.length) skip("no fork source: set MAINNET_FORK_RPC_URL to an Ethereum mainnet RPC endpoint, or SHADENET_REQUIRE_FORK=1 to use the public ones");

  console.log(`fork-lifecycle: looking for a mainnet endpoint to fork (${sources.length} to try)`);
  const { usable, pinned } = await chooseSources(sources, { log: console.log });
  if (!usable.length) {
    console.log(`FORK SOURCE UNAVAILABLE: none of the ${sources.length} mainnet endpoint${sources.length === 1 ? "" : "s"} can carry the run (see above). Nothing was started; this is not a lifecycle failure.`);
    process.exit(EXIT_NO_SOURCE);
  }
  for (const tool of ["anvil", "forge", "cast"]) {
    if (spawnSync(tool, ["--version"], { stdio: "ignore" }).status === 0) continue;
    if (process.env.SHADENET_REQUIRE_FOUNDRY === "1") { console.log(`FAIL: SHADENET_REQUIRE_FOUNDRY=1 requires a working ${tool} on PATH`); process.exit(1); }
    skip(`${tool} unavailable on PATH`);
  }
  console.log(`fork-lifecycle: forking chain id ${MAINNET_CHAIN_ID} at finalized block ${pinned.number} (${pinned.hash}), read through ${usable.map((s) => s.label.split(" (")[0]).join(", ")}`);

  // Asked again now, after the minutes the source checks can take, and of a temp directory too.
  const work = opts.work ?? mkdtempSync(join(tmpdir(), "shadenet-fork-lifecycle-"));
  const misplacedNow = workProblem(work);
  if (misplacedNow) { console.error(`fork-lifecycle: ${misplacedNow}`); process.exit(2); }
  mkdirSync(work, { recursive: true });
  const forkOut = join(work, "fork");
  // No child of this run gets a source's URL or a deploy RPC from the caller's environment.
  const env = { ...process.env };
  for (const name of ["MAINNET_FORK_RPC_URL", "SHADE_TREE_RPC_URL", "SHADENET_RPC_URL", "SHADE_TREE_DEPLOYER_KEY"]) delete env[name];

  const gate = await startGate(usable, { pinned });
  let anvil = null;
  let deploy = null;
  let code = 1;
  // A signal ends the run and leaves nothing running: deploy-contracts is handed the signal
  // (it stops its own fork and the command), this script's Anvil is stopped, and the gate
  // goes with this process.
  const onSignal = (signal) => { deploy?.kill(signal); anvil?.kill(); process.exit(signal === "SIGINT" ? 130 : 143); };
  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);
  try {
    const port = await freePort();
    const outer = `http://127.0.0.1:${port}`;
    // No block is named to Anvil: the gate's head is the pinned block. (Told a block number,
    // Anvil also picks the EVM rules from that number, which is right for mainnet's own
    // history and wrong for any stand-in chain; left alone it runs its newest rules.)
    anvil = spawn("anvil", ["--fork-url", gate.url, "--chain-id", String(MAINNET_CHAIN_ID), "--no-storage-caching", "--host", "127.0.0.1", "--port", String(port), "--silent"], { stdio: "ignore", env });
    let up = false;
    for (let i = 0; i < 600 && !up && anvil.exitCode === null; i++) {
      try { up = BigInt(await call(outer, "eth_chainId", [], { timeoutMs: 2000 })) === BigInt(MAINNET_CHAIN_ID); } catch { await new Promise((r) => setTimeout(r, 100)); }
    }
    if (!up) throw Object.assign(new Error(`the Anvil fork of the gate did not come up on chain id ${MAINNET_CHAIN_ID}`), { noSource: gate.stats.unanswered > 0 });
    const forkedAt = Number(BigInt(await call(outer, "eth_blockNumber")));
    if (forkedAt !== pinned.number) throw new Error(`the Anvil fork is at block ${forkedAt}, not at the pinned block ${pinned.number}`);

    // A real GatewayRegistry on the fork, from this checkout's build. Its constructor takes the
    // operator bond, the unbonding period, the minimum unbonding period and an owner (zero:
    // the sender). The sender is one of Anvil's unlocked accounts; the node holds no key here.
    const inspect = spawnSync("forge", ["inspect", "contracts/GatewayRegistry.sol:GatewayRegistry", "bytecode"], { cwd: ROOT, encoding: "utf8", env, maxBuffer: 64 << 20 });
    const creation = (inspect.stdout || "").trim().split("\n").pop();
    if (inspect.status !== 0 || !/^0x[0-9a-fA-F]+$/.test(creation)) throw new Error(`forge inspect GatewayRegistry bytecode failed:\n${inspect.stderr || inspect.stdout}`);
    const word = (value) => BigInt(value).toString(16).padStart(64, "0");
    const sender = "0xa0Ee7A142d267C1f36714E4a8F75612F20a79720";
    await call(outer, "anvil_setBalance", [sender, hex(10n ** 20n)]);
    const hash = await call(outer, "eth_sendTransaction", [{ from: sender, data: creation + word(10n ** 15n) + word(300) + word(270) + word(0) }]);
    // Anvil answers with the hash before the block is mined; the receipt follows.
    let receipt = null;
    for (let i = 0; i < 600 && !receipt && anvil.exitCode === null; i++) {
      receipt = await call(outer, "eth_getTransactionReceipt", [hash]);
      if (!receipt) await new Promise((r) => setTimeout(r, 100));
    }
    if (receipt?.status !== "0x1" || !receipt.contractAddress) throw new Error(`the GatewayRegistry creation on the fork did not succeed (transaction ${hash}, receipt ${receipt ? `status ${receipt.status}, gas used ${receipt.gasUsed}` : "none"})`);
    console.log(`fork-lifecycle: Anvil fork up on ${outer} (chain id ${MAINNET_CHAIN_ID}); GatewayRegistry created on it at ${receipt.contractAddress}`);

    const templatePath = join(work, "template.json");
    const verificationKeySha256 = createHash("sha256").update(readFileSync(join(ROOT, "circuits/rln/verification_key.json"))).digest("hex");
    // The directory is looked at once more, and the template is not written through a name
    // that is already there: a temp file renamed over it (deploy-contracts.mjs writeFileAtomic),
    // so a link left at that name in a reused or shared work directory is replaced, and what
    // it pointed at is left as it was.
    const movedSince = workProblem(work);
    if (movedSince) throw new Error(movedSince);
    writeFileAtomic(templatePath, JSON.stringify(forkTemplate({ gatewayRegistry: receipt.contractAddress, elder: standInElder(), verificationKeySha256, created: new Date().toISOString().slice(0, 10) }), null, 2) + "\n");

    const custom = opts.command !== null;
    const command = opts.command ?? ["bash", join(ROOT, "crates/shadenet-rln/interop/member-lifecycle-run.sh"), "--record", join(forkOut, "deployment.json"), "--expect-chain", String(MAINNET_CHAIN_ID)];
    deploy = spawn(process.execPath, [
      join(ROOT, "scripts/deploy-contracts.mjs"), "--network", "mainnet", "--rpc-url", outer, "--fork", "--fork-out", forkOut,
      ...COMMAND_ENV.flatMap((name) => ["--fork-env", name]),
      "--record-template", templatePath, "--gateway-registry", receipt.contractAddress, "--", ...command,
    ], { cwd: ROOT, env, stdio: ["ignore", "pipe", "inherit"] });
    let output = "";
    deploy.stdout.on("data", (chunk) => { process.stdout.write(chunk); output = (output + chunk.toString("utf8")).slice(-4_000_000); });
    const status = await new Promise((done) => deploy.on("close", (exit) => done(exit)));
    deploy = null;

    const { stats } = gate;
    const list = (map) => [...map].sort(([a], [b]) => a.localeCompare(b)).map(([method, n]) => `${method} x${n}`).join(", ") || "none";
    console.log(`fork-lifecycle: the fork source was asked: ${list(stats.passed)}`);
    console.log(`fork-lifecycle: refused by the gate: ${list(stats.refused)}; refused and known to be harmless: ${list(stats.refusedKnown)}`);
    console.log(`fork-lifecycle: answered by ${usable.map((s, i) => `${s.label.split(" (")[0]} x${stats.perSource[i]}`).join(", ")}; ${stats.sourceFailures} failed attempt${stats.sourceFailures === 1 ? "" : "s"}, ${stats.unanswered} request${stats.unanswered === 1 ? "" : "s"} left unanswered`);
    if (existsSync(join(forkOut, "deployment.json"))) {
      const record = JSON.parse(readFileSync(join(forkOut, "deployment.json"), "utf8"));
      console.log(`fork-lifecycle: record ${record.network}, chain id ${record.admission.roots.staked.chainId}, set ${record.admission.roots.staked.contract}, forked at block ${pinned.number}`);
    }
    const result = verdict({ status, output, custom, stats });
    console.log(result.line);
    code = result.skip && required ? 1 : result.code;
    if (result.skip && required) console.log("FAIL: SHADENET_REQUIRE_FORK=1 and the lifecycle skipped");
  } catch (error) {
    const noSource = error.noSource || gate.stats.unanswered > 0;
    console.log(noSource
      ? `FORK SOURCE UNAVAILABLE: ${error.message} (the fork source left ${gate.stats.unanswered} request${gate.stats.unanswered === 1 ? "" : "s"} unanswered). This is not a lifecycle failure.`
      : `FAIL: ${error.message}`);
    code = noSource ? EXIT_NO_SOURCE : 1;
  } finally {
    anvil?.kill();
    await gate.stop();
    if (!opts.work) rmSync(work, { recursive: true, force: true });
  }
  process.exit(code);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();

// The parts of scripts/fork-lifecycle.mjs that need no chain: which endpoints are tried and
// how they are named, what makes one usable, what the gate passes on and what it refuses, the
// template it hands to the deploy, how a run's outcome is read, and what the lifecycle script
// and the workflow promise. No outside network: every "mainnet endpoint" here is a local
// HTTP server with canned answers.
//
//   node scripts/fork-lifecycle.selftest.mjs
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { createServer as createTcpServer } from "node:net";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  EXIT_NO_SOURCE, FORK_NETWORK, LIFECYCLE_OK, MAINNET_CHAIN_ID, PUBLIC_SOURCES, READ_METHODS, STATE_DEPTH_BLOCKS,
  COMMAND_ENV, KNOWN_REFUSALS, chooseSources, classifyMethod, failureOf, forkTemplate, pinParams, probeSource, sourceList, standInElder, startGate, verdict,
} from "./fork-lifecycle.mjs";
import { buildRecord, forkEnvProblem, forkRecordOf, forkRecordShapeErrors, stakedRoot, templateProblems, withEconomicsFlags } from "./deploy-contracts.mjs";
import { envDefaultsFromRecords } from "../packages/node/lib/network-record.mjs";
import { isOnion } from "../packages/node/lib/config.mjs";
import { skipLines } from "./suite-skips.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let failures = 0;
const ok = (cond, label) => { console.log(`  ${cond ? "ok  " : "FAIL"} ${label}`); if (!cond) failures++; };

// A canned JSON-RPC endpoint. `answers` maps a method to a result, or to a function of the
// params that returns { result } or { error } or { http: status }.
async function endpoint(answers) {
  const seen = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      const call = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      seen.push(call.method);
      const answer = answers[call.method];
      const out = typeof answer === "function" ? answer(call.params) : answer === undefined ? { error: { code: -32601, message: "no such method" } } : { result: answer };
      if (out.http) { res.writeHead(out.http).end("slow down"); return; }
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ jsonrpc: "2.0", id: call.id, ...out }));
    });
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  return { url: `http://127.0.0.1:${server.address().port}/v3/SECRET-KEY-IN-THE-PATH`, seen, stop: () => new Promise((done) => { server.closeAllConnections?.(); server.close(done); }) };
}
// A loopback URL nothing listens on, with a key in its path that must never be printed.
const deadUrl = await new Promise((done) => { const s = createTcpServer(); s.listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => done(`http://127.0.0.1:${port}/v3/SECRET-KEY-IN-THE-PATH`)); }); });
const PINNED = { number: 26_000_000, hash: "0x" + "ab".repeat(32) };
const hexOf = (n) => "0x" + n.toString(16);
// What a mainnet endpoint with deep state answers.
const mainnet = (over = {}) => ({
  eth_chainId: "0x1",
  eth_getBlockByNumber: (params) => ({ result: { number: hexOf(PINNED.number), hash: PINNED.hash, asked: params[0] } }),
  eth_getBalance: "0x0",
  ...over,
});
const source = (url, named = true, label = "source 0 (MAINNET_FORK_RPC_URL)") => ({ url, named, label });
const quick = { attempts: 2, waitMs: 1 };

console.log("which endpoints are tried:");
{
  ok(sourceList({}).length === 0, "nothing named and no SHADENET_REQUIRE_FORK: no source, so a local run skips");
  const one = sourceList({ MAINNET_FORK_RPC_URL: "https://rpc.example.test/v3/KEY" });
  ok(one.length === 1 && one[0].named && one[0].label === "source 0 (MAINNET_FORK_RPC_URL)" && !one[0].label.includes("example"), "MAINNET_FORK_RPC_URL alone: that endpoint, shown as source 0 and not by URL");
  const two = sourceList({ MAINNET_FORK_RPC_URL: " https://a.example.test , https://b.example.test/KEY " });
  ok(two.length === 2 && two.every((s) => s.named && !/example|KEY/.test(s.label)) && two[1].label === "source 1 (MAINNET_FORK_RPC_URL, entry 2)", "several, comma-separated: each by index");
  const required = sourceList({ SHADENET_REQUIRE_FORK: "1" });
  ok(JSON.stringify(required.map((s) => s.url)) === JSON.stringify(PUBLIC_SOURCES) && required.every((s) => !s.named) && required[0].label === `source 0 (${PUBLIC_SOURCES[0]})`, "SHADENET_REQUIRE_FORK=1 with nothing named: the public endpoints, in order, shown by URL");
  const both = sourceList({ SHADENET_REQUIRE_FORK: "1", MAINNET_FORK_RPC_URL: "https://rpc.example.test/KEY" });
  ok(both.length === PUBLIC_SOURCES.length + 1 && both[0].named && both[1].url === PUBLIC_SOURCES[0] && both[1].label.startsWith("source 1 ("), "with both: the named endpoint first, then the public ones");
  ok(sourceList({ SHADENET_REQUIRE_FORK: "true", MAINNET_FORK_RPC_URL: "" }).length === 0, "only the exact value 1 turns the public endpoints on");
  let message = "";
  try { sourceList({ MAINNET_FORK_RPC_URL: "wss://rpc.example.test/KEY" }); } catch (error) { message = error.message; }
  ok(/source 0 \(MAINNET_FORK_RPC_URL\) is not an http\(s\) URL/.test(message) && !/example|KEY/.test(message), "a named endpoint that is not http(s) is refused without printing it");
  ok(PUBLIC_SOURCES.length >= 2 && PUBLIC_SOURCES.every((url) => { const u = new URL(url); return u.protocol === "https:" && !u.username && !u.password && !u.search && !/[0-9a-f]{16,}/i.test(u.pathname); }), "the public endpoints are https with no credential, query or key in the path");
}

console.log("what makes an endpoint usable:");
{
  const good = await endpoint(mainnet());
  const first = await probeSource(source(good.url), null);
  ok(first.ok && first.pinned.number === PINNED.number && first.pinned.hash === PINNED.hash, "chain id 1, a finalized block, state there and behind it: usable, and its finalized block is the pin");
  ok(JSON.stringify(good.seen) === JSON.stringify(["eth_chainId", "eth_getBlockByNumber", "eth_getBalance", "eth_getBalance"]), "it is asked four reads and nothing else");
  const sepolia = await endpoint(mainnet({ eth_chainId: "0xaa36a7" }));
  const wrongChain = await probeSource(source(sepolia.url), null);
  ok(!wrongChain.ok && wrongChain.why === "reports chain id 11155111, not 1" && sepolia.seen.length === 1, "an endpoint on Sepolia is refused at the chain id, before anything else is asked");
  let asked = [];
  const shallow = await endpoint(mainnet({ eth_getBalance: (params) => { asked.push(params[1]); return params[1] === hexOf(PINNED.number) ? { result: "0x0" } : { error: { code: -32000, message: "missing trie node" } }; } }));
  const noDepth = await probeSource(source(shallow.url), null);
  ok(!noDepth.ok && noDepth.why === `does not serve state at a block ${STATE_DEPTH_BLOCKS} behind it (JSON-RPC error -32000)` && asked[1] === hexOf(PINNED.number - STATE_DEPTH_BLOCKS), "an endpoint that keeps only recent state is refused: it would lose the pinned block during the run");
  const other = await endpoint(mainnet({ eth_getBlockByNumber: () => ({ result: { number: hexOf(PINNED.number), hash: "0x" + "cd".repeat(32) } }) }));
  const forked = await probeSource(source(other.url), PINNED);
  ok(!forked.ok && forked.why === `serves another block ${PINNED.number} than the first source`, "a later endpoint must have the pinned block with the same hash");
  const notFinal = await endpoint(mainnet({ eth_getBlockByNumber: () => ({ result: null }) }));
  ok((await probeSource(source(notFinal.url), null)).why === "names no finalized block", "no finalized block: refused");
  const limited = await endpoint({ eth_chainId: () => ({ http: 429 }) });
  ok((await probeSource(source(limited.url), null)).why === "HTTP 429", "a rate limit is reported as its status");
  const dead = deadUrl;
  ok((await probeSource(source(dead), null)).why === "ECONNREFUSED", "an endpoint that is down is reported by its error code");

  const lines = [];
  const chosen = await chooseSources([source(dead), source(sepolia.url, true, "source 1 (MAINNET_FORK_RPC_URL, entry 2)"), source(good.url, false, "source 2 (public)"), source(other.url, false, "source 3 (public)")], { ...quick, log: (line) => lines.push(line) });
  ok(chosen.usable.length === 1 && chosen.usable[0].url === good.url && chosen.pinned.number === PINNED.number, "of four endpoints the one that qualifies is used, and the pin is its finalized block");
  ok(lines.length === 4 && /source 0 .*not usable after 2 attempts: ECONNREFUSED/.test(lines[0]) && /source 1 .*reports chain id 11155111/.test(lines[1]) && /source 2 .*serves block 26000000/.test(lines[2]) && /source 3 .*serves another block/.test(lines[3]), "each endpoint gets one line saying why");
  ok(!lines.join("\n").includes("SECRET-KEY-IN-THE-PATH") && !lines.join("\n").includes("127.0.0.1"), "no line carries an endpoint's URL or the key in its path");
  const none = await chooseSources([source(dead), source(sepolia.url)], quick);
  ok(none.usable.length === 0 && none.pinned === null, "when none qualifies there is no pin and nothing to start");
  ok(!failureOf(Object.assign(new Error(`fetch failed for ${dead}`), { cause: { code: "ENOTFOUND", hostname: "KEY.rpc.example.test" } })).includes("KEY") && failureOf(new Error(`boom ${dead}`)) === "request failed", "a failure is named by its code, never by the error's text");
  for (const e of [good, sepolia, shallow, other, notFinal, limited]) await e.stop();
}

console.log("the gate:");
{
  const upstream = await endpoint(mainnet({ eth_getCode: "0x60", eth_getStorageAt: "0x01", eth_blockNumber: "0xffffffff", eth_getAccountInfo: () => ({ error: { code: -32601, message: "unknown" } }) }));
  const gate = await startGate([source(upstream.url)], { pinned: PINNED, rounds: 2, waitMs: 1 });
  const ask = async (body) => (await fetch(gate.url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) })).json();
  const one = (method, params = [], id = 7) => ask({ jsonrpc: "2.0", id, method, params });
  ok(/^http:\/\/127\.0\.0\.1:\d+$/.test(gate.url), "it listens on 127.0.0.1");
  const code = await one("eth_getCode", ["0x" + "11".repeat(20), hexOf(PINNED.number)]);
  ok(code.result === "0x60" && code.id === 7, "a read is passed on and its answer comes back under the caller's id");
  const head = await one("eth_blockNumber");
  ok(head.result === hexOf(PINNED.number) && !upstream.seen.includes("eth_blockNumber"), "eth_blockNumber is the pinned block, answered by the gate: the source's head is never asked for");
  const latest = await one("eth_getBlockByNumber", ["latest", false]);
  ok(latest.result.asked === hexOf(PINNED.number), "a read at latest is a read at the pinned block");
  ok(JSON.stringify(pinParams(["0xabc", "pending", { fromBlock: "0x1", toBlock: "latest", topics: [["safe"]] }, false, 5, null], 255)) === JSON.stringify(["0xabc", "0xff", { fromBlock: "0x1", toBlock: "0xff", topics: [["0xff"]] }, false, 5, null]) && pinParams("finalized", 16) === "0x10" && pinParams("earliest", 16) === "earliest", "every moving block tag is pinned, wherever it sits in the params");

  const before = upstream.seen.length;
  const writes = ["eth_sendRawTransaction", "eth_sendTransaction", "eth_sign", "eth_signTransaction", "personal_sign", "anvil_setBalance", "anvil_impersonateAccount", "evm_mine", "evm_increaseTime", "hardhat_setCode", "engine_newPayloadV3", "debug_setHead", "miner_start"];
  let refused = 0;
  for (const method of writes) {
    const reply = await one(method, ["0xdeadbeef"]);
    if (reply.error?.code === -32601 && /is not passed on to the fork source/.test(reply.error.message) && reply.result === undefined) refused++;
  }
  ok(refused === writes.length && upstream.seen.length === before, `${writes.length} write and node control methods are refused by the gate and none reaches the source`);
  ok(writes.every((method) => classifyMethod(method) === "refused") && [...READ_METHODS].every((method) => classifyMethod(method) === "read") && ![...READ_METHODS].some((method) => /send|sign|submit|personal|anvil_|evm_/i.test(method)), "the read list holds no method that sends, signs or drives a node");
  // Refused is everything that is not, letter for letter, a read or a known refusal: a write
  // spelled in capitals or with a space in front, a relay's bundle method, a method no list
  // has, a request with no method name at all.
  const odd = ["ETH_SENDRAWTRANSACTION", " eth_sendRawTransaction", "eth_sendRawTransaction ", "mev_sendBundle", "eth_sendBundle", "foo_bar", "eth_newFilter", "Eth_getBalance"];
  let oddRefused = 0;
  for (const method of odd) { const reply = await one(method, ["0x00"]); if (reply.error?.code === -32601 && reply.result === undefined) oddRefused++; }
  const nameless = await ask({ jsonrpc: "2.0", id: 9, params: [] });
  const numeric = await ask({ jsonrpc: "2.0", id: 9, method: 7, params: [] });
  ok(oddRefused === odd.length && nameless.error?.code === -32601 && numeric.error?.code === -32601 && odd.every((method) => classifyMethod(method) === "refused") && classifyMethod(undefined) === "refused" && classifyMethod(7) === "refused" && upstream.seen.length === before, `${odd.length} methods that are not on the read list letter for letter are refused and none reaches the source: ${odd.map((method) => JSON.stringify(method)).join(", ")}, a request with no method and one whose method is a number`);
  for (const method of ["ETH_SENDRAWTRANSACTION", " eth_sendRawTransaction", "mev_sendBundle"]) {
    const stats = { refused: new Map([[method, 1]]), refusedKnown: new Map(), unanswered: 0 };
    const read = verdict({ status: 0, output: LIFECYCLE_OK, custom: false, stats });
    ok(read.code === 1 && read.line.includes(JSON.stringify(method)) && /^FAIL: the gate refused /.test(read.line) && verdict({ status: 0, output: "", custom: true, stats }).code === 1, `a run in which the gate refused ${JSON.stringify(method)} fails, the lifecycle's and a caller's command alike`);
  }
  // The three methods a fork is known to ask besides reads: refused like any other, never
  // passed on, and the only refusals that do not fail a run.
  const known = [];
  for (const method of KNOWN_REFUSALS) known.push(await one(method, []));
  ok([...KNOWN_REFUSALS].sort().join() === "anvil_metadata,anvil_nodeInfo,eth_getBlockAccessList" && known.every((reply) => reply.error?.code === -32601) && [...KNOWN_REFUSALS].every((method) => classifyMethod(method) === "known") && classifyMethod("anvil_setBalance") === "refused" && classifyMethod("anvil_reset") === "refused" && classifyMethod("ANVIL_NODEINFO") === "refused" && upstream.seen.length === before, "the three known refusals are exact names, refused and not passed on; every other anvil_ method, and the same names spelled another way, are not among them");
  const onlyKnown = { refused: new Map(), refusedKnown: new Map([...KNOWN_REFUSALS].map((method) => [method, 2])), unanswered: 0 };
  ok(verdict({ status: 0, output: LIFECYCLE_OK, custom: false, stats: onlyKnown }).code === 0, "a run in which the gate refused only those three passes");
  const batch = await ask([{ jsonrpc: "2.0", id: 1, method: "eth_getStorageAt", params: [] }, { jsonrpc: "2.0", id: 2, method: "eth_sendRawTransaction", params: ["0x00"] }, { jsonrpc: "2.0", id: 3, method: "eth_chainId" }]);
  ok(Array.isArray(batch) && batch[0].result === "0x01" && batch[1].error?.code === -32601 && batch[2].result === "0x1" && !upstream.seen.includes("eth_sendRawTransaction"), "in a batch each call is judged on its own");
  const info = await one("eth_getAccountInfo", ["0x" + "11".repeat(20), "latest"]);
  ok(info.error?.code === -32601 && gate.stats.sourceFailures === 0, "a source's own 'no such method' is passed back as it is, not counted as an outage");
  ok(gate.stats.refused.size === writes.length + odd.length + 2 && gate.stats.refused.get("eth_sendRawTransaction") === 2 && gate.stats.refused.get("foo_bar") === 1 && gate.stats.refused.get(" eth_sendRawTransaction") === 1 && [...gate.stats.refused.keys()].filter((name) => name.startsWith("(not a method name")).length === 2 && gate.stats.refusedKnown.size === KNOWN_REFUSALS.size && gate.stats.passed.get("eth_getCode") === 1 && gate.stats.passed.get("eth_blockNumber") === 1 && gate.stats.unanswered === 0, "every method is counted: passed, refused, refused and known");
  ok(verdict({ status: 0, output: LIFECYCLE_OK, custom: false, stats: gate.stats }).code === 1 && /^FAIL: the gate refused .*"eth_sendRawTransaction"/.test(verdict({ status: 0, output: LIFECYCLE_OK, custom: false, stats: gate.stats }).line), "one refused write fails the run, whatever else passed");
  await gate.stop();
  await upstream.stop();

  // Two sources: the first is rate limited, the second answers; then both fail.
  let limited = true;
  const flaky = await endpoint(mainnet({ eth_getCode: () => (limited ? { http: 429 } : { result: "0x61" }) }));
  const noState = await endpoint(mainnet({ eth_getCode: () => ({ error: { code: -32000, message: "missing trie node" } }) }));
  const steady = await endpoint(mainnet({ eth_getCode: "0x62" }));
  const pair = await startGate([source(flaky.url), source(noState.url), source(steady.url)], { pinned: PINNED, rounds: 2, waitMs: 1 });
  const read = async () => (await fetch(pair.url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getCode", params: [] }) })).json();
  ok((await read()).result === "0x62" && pair.stats.sourceFailures === 2 && JSON.stringify(pair.stats.perSource) === "[0,0,1]", "a rate limit and a missing-state error each move the read to the next source");
  limited = false;
  ok((await read()).result === "0x62" && JSON.stringify(pair.stats.perSource) === "[0,0,2]", "the source that answered last is asked first");
  await steady.stop();
  ok((await read()).result === "0x61" && JSON.stringify(pair.stats.perSource) === "[1,0,2]" && pair.stats.unanswered === 0, "when it goes away the others are tried again");
  await flaky.stop();
  const lost = await read();
  ok(lost.error && /no source answered eth_getCode/.test(lost.error.message) && pair.stats.unanswered === 1 && !JSON.stringify(lost).includes("SECRET-KEY-IN-THE-PATH"), "when no source answers the gate says so, counts it, and names no endpoint");
  ok(verdict({ status: 1, output: "", custom: false, stats: pair.stats }).code === EXIT_NO_SOURCE && /^FORK SOURCE UNAVAILABLE: .*not a lifecycle failure/.test(verdict({ status: 1, output: "", custom: false, stats: pair.stats }).line), "a run that failed after the source left a request unanswered ends with exit 3 and says it is the source");
  await pair.stop();
  await noState.stop();
  let threw = false;
  try { await startGate([source(deadUrl)], {}); } catch { threw = true; }
  ok(threw, "a gate is not started without a pinned block");
}

console.log("how a run's outcome is read:");
{
  const stats = { refused: new Map(), refusedKnown: new Map(), unanswered: 0 };
  const read = (status, output, custom = false) => verdict({ status, output, custom, stats });
  ok(LIFECYCLE_OK === "MEMBER LIFECYCLE OK on mainnet-fork (chain id 1): stake, prove, slash, exit, withdraw" && FORK_NETWORK === "mainnet-fork" && MAINNET_CHAIN_ID === 1, "the lifecycle's last line names the record, chain id 1 and the five steps");
  const pass = read(0, `noise\n== ${LIFECYCLE_OK}, all from the record ==\n`);
  ok(pass.code === 0 && !pass.skip && /^FORK LIFECYCLE OK: stake, prove, slash, exit and withdraw passed/.test(pass.line), "exit 0 with that line: a pass");
  ok(read(0, "== MEMBER LIFECYCLE OK: register, exit, withdraw signed by shadenet::eth on the real contracts ==").code === 1, "exit 0 with the plain Anvil lifecycle's last line (three steps, chain id 31337) is not a pass");
  ok(read(0, "").code === 1 && /without reporting all five steps/.test(read(0, "").line), "exit 0 with no such line is a failure");
  const skipped = read(0, "deploy ok\nSKIP: cast unavailable on PATH\n");
  ok(skipped.code === 0 && skipped.skip === true && skipLines(skipped.line).total === 1 && /cast unavailable on PATH/.test(skipped.line), "a lifecycle that skipped is reported as a SKIP line the suite runner reads as SKIP, never as a pass");
  ok(read(0, "this line mentions SKIP later\n").code === 1, "a line that only mentions SKIP is not a skip");
  const failed = read(1, LIFECYCLE_OK);
  ok(failed.code === 1 && /^FAIL: the fork lifecycle exited 1$/.test(failed.line) && !/SOURCE/.test(failed.line), "a non-zero exit is a lifecycle failure, exit 1, even if the line was printed");
  ok(read(null, "").code === 1 && /on a signal/.test(read(null, "").line), "so is a run killed by a signal");
  ok(read(0, "", true).code === 0 && /were not checked/.test(read(0, "", true).line) && read(7, "", true).code === 1 && /the command exited 7/.test(read(7, "", true).line), "a command of the caller's is judged by its exit code alone, and the report says the five steps were not checked");
  ok(EXIT_NO_SOURCE === 3, "exit 3 is kept for the fork source");
}

console.log("the record template and the record made from it:");
{
  const elder = standInElder();
  const again = standInElder();
  ok(isOnion(elder.onion) && /^[0-9a-f]{64}$/.test(elder.canopySigner) && elder.onion !== again.onion && elder.canopySigner !== again.canopySigner, "the stand-in Elder is a valid v3 onion and a signer key, new on every run");
  const registry = "0x" + "12".repeat(20);
  const sha = "ae43614cd02ebe951f44465924eff9882d1321b20f0cc129406bc5fa2547fe11";
  const template = forkTemplate({ gatewayRegistry: registry, elder, verificationKeySha256: sha, created: "2026-12-11" });
  ok(templateProblems(template, "mainnet").length === 0 && template.network === "mainnet" && template.status === "live", "the template is one deploy-contracts accepts for the network mainnet");
  ok(!/[Ss]epolia|11155111/.test(JSON.stringify(template)) && template.security.scope === "disposable-research" && /Not a network and not a launch decision/.test(template.security.decisionRef) && template.artifacts.accepted[0].id === "rln-ae43614cd02ebe95", "it takes nothing from Sepolia's record, says it is not a launch decision, and names the artifact by its verification key's hash");
  const econ = JSON.parse(readFileSync(join(ROOT, "network/mainnet/economics.json"), "utf8"));
  const forkUrl = "http://127.0.0.1:18555";
  const staked = stakedRoot(econ, { chainId: 1, recordRpcUrls: [forkUrl], contract: "0x" + "34".repeat(20), deployTx: "0x" + "56".repeat(32), deployBlock: 26000007, hasher: "0x" + "78".repeat(20), withdrawVerifier: "0x" + "9a".repeat(20) });
  const record = forkRecordOf(withEconomicsFlags(buildRecord(template, { staked, gatewayRegistry: registry, commit: "a".repeat(40), version: "9.9.9" }), econ), { forkUrl });
  ok(record.network === FORK_NETWORK && forkRecordShapeErrors(record).length === 0, `the record built from it is called ${FORK_NETWORK} and passes both validators apart from the endpoint rule${forkRecordShapeErrors(record).length ? `: ${JSON.stringify(forkRecordShapeErrors(record))}` : ""}`);
  const env = envDefaultsFromRecords({ deployment: record });
  ok(env.SHADE_TREE_CHAIN_ID === "1" && env.SHADE_TREE_RPC_URL === forkUrl && env.SHADE_TREE_GROUP_CONTRACT === staked.contract && env.SHADE_TREE_FROM_BLOCK === "0x18cba87" && env.SHADE_TREE_EPOCH_SECONDS === "60", "a node reading it gets chain id 1, the fork's URL, the set and its deploy block");

  // record-env.mjs: what the lifecycle gives the Rust node.
  const dir = mkdtempSync(join(tmpdir(), "shadenet-fork-lifecycle-unit-"));
  try {
    const recordPath = join(dir, "deployment.json");
    writeFileSync(recordPath, JSON.stringify(record));
    const derive = (path) => spawnSync(process.execPath, [join(ROOT, "crates/shadenet-rln/interop/record-env.mjs"), path], { encoding: "utf8" });
    const derived = derive(recordPath);
    const lines = derived.stdout.trim().split("\n");
    ok(derived.status === 0 && lines.includes("SHADE_TREE_CHAIN_ID=1") && lines.includes(`SHADE_TREE_RPC_URL=${forkUrl}`) && lines.includes(`SHADE_TREE_GROUP_CONTRACT=${staked.contract}`) && lines.includes("SHADE_TREE_TIERS=8") && lines.every((line) => /^SHADE_TREE_[A-Z_]+=[^\s]+$/.test(line)), "record-env.mjs prints the node's settings from the record, one plain word each");
    ok(!/BOOTNODE|DIR_SIGNER|GATEWAY_REGISTRY|SESSION_TICKETS|LEAF_SOURCE|SHADE_TREE_LIMIT/.test(derived.stdout), "and leaves out the Elder, the heartbeat, the session ticket switch and the client's settings");
    writeFileSync(recordPath, JSON.stringify({ ...record, status: "pending" }));
    const pending = derive(recordPath);
    ok(pending.status === 1 && pending.stdout === "" && /gives a node no SHADE_TREE_GROUP_CONTRACT/.test(pending.stderr), "a record that is not live gives a node nothing, and record-env.mjs fails");
    const sepolia = derive(join(ROOT, "network/sepolia/deployment.json"));
    ok(sepolia.status === 0 && sepolia.stdout.includes("SHADE_TREE_CHAIN_ID=11155111"), "pointed at the Sepolia record it prints chain id 11155111: the chain a node is bound to comes from the record it is given");
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

console.log("the command line:");
{
  // The caller's own fork settings are taken out, so this never reaches a real endpoint.
  const clean = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^(MAINNET_FORK_RPC_URL|SHADENET_REQUIRE_FORK|SHADENET_REQUIRE_FOUNDRY)$/.test(name)));
  const drive = (env, args = []) => spawnSync(process.execPath, [join(ROOT, "scripts/fork-lifecycle.mjs"), ...args], { cwd: ROOT, encoding: "utf8", env: { ...clean, ...env } });
  const none = drive({});
  ok(none.status === 0 && skipLines(none.stdout).total === 1 && /^SKIP: no fork source: set MAINNET_FORK_RPC_URL/.test(none.stdout), "no source named: one SKIP line and exit 0");
  const dead = drive({ MAINNET_FORK_RPC_URL: deadUrl });
  ok(dead.status === EXIT_NO_SOURCE && /^FORK SOURCE UNAVAILABLE: none of the 1 mainnet endpoint can carry the run/m.test(dead.stdout) && skipLines(dead.stdout).total === 0 && !/FAIL/.test(dead.stdout), "a named source that does not answer: exit 3 and FORK SOURCE UNAVAILABLE, neither a SKIP nor a lifecycle FAIL");
  ok(!(dead.stdout + dead.stderr).includes("SECRET-KEY-IN-THE-PATH") && !(dead.stdout + dead.stderr).includes(new URL(deadUrl).host), "its URL is not printed");
  const bad = drive({ MAINNET_FORK_RPC_URL: "not a url" });
  ok(bad.status === 1 && /is not an http\(s\) URL/.test(bad.stdout), "a source that is not a URL is a failure");
  ok(drive({}, ["--broadcast"]).status === 2 && drive({}, ["--"]).status === 2, "an unknown option or an empty command is a usage error");

  // --work is held to the rule of --fork-out before anything is looked up or created, with a
  // source named so that a run that got past the rule would go on (and fail with exit 3).
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "shadenet-fork-work-")));
  const tracked = () => spawnSync("git", ["status", "--porcelain", "--untracked-files=all", "network", "deploy"], { cwd: ROOT, encoding: "utf8" }).stdout;
  const before = tracked();
  try {
    symlinkSync(join(ROOT, "network/mainnet"), join(tmp, "to-network"));
    symlinkSync(join(ROOT, "deploy"), join(tmp, "to-deploy"));
    symlinkSync(tmp, join(tmp, "again"));
    symlinkSync(dirname(ROOT), join(tmp, "repo-parent"));
    for (const [what, dir] of [
      ["network/mainnet-fork", join(ROOT, "network/mainnet-fork")], ["a link to network/mainnet", join(tmp, "to-network")], ["a link to deploy/", join(tmp, "to-deploy")],
      ["a link whose parent is a link", join(tmp, "again/to-network")], ["a path through a link to the checkout's parent", join(tmp, "repo-parent", basename(ROOT), "network/mainnet-fork")],
      ["a new directory below a link to network/mainnet", join(tmp, "to-network/work")], ["the checkout itself", ROOT],
    ]) {
      const r = drive({ MAINNET_FORK_RPC_URL: deadUrl }, ["--work", dir]);
      ok(r.status === 2 && /fork-lifecycle: --work .* a fork writes nothing there/.test(r.stderr) && !/looking for a mainnet endpoint/.test(r.stdout) && tracked() === before && !existsSync(join(ROOT, "network/mainnet-fork")) && !existsSync(join(ROOT, "network/mainnet/work")) && !existsSync(join(ROOT, "network/mainnet/template.json")), `--work as ${what} is a usage error before any endpoint is asked, and nothing is created`);
    }
    const fine = drive({ MAINNET_FORK_RPC_URL: deadUrl }, ["--work", join(tmp, "work")]);
    ok(fine.status === EXIT_NO_SOURCE && !existsSync(join(tmp, "work")), "a directory of its own gets past the rule (and this run then stops for want of a source, before creating it)");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

console.log("what the driver, the lifecycle script and the workflow promise:");
{
  const driver = readFileSync(join(ROOT, "scripts/fork-lifecycle.mjs"), "utf8");
  ok(!/--broadcast|--from-broadcast|launch-approval/.test(driver.replace(/^\/\/.*$/gm, "")) && /"--network", "mainnet", "--rpc-url", outer, "--fork", "--fork-out", forkOut/.test(driver), "the driver only ever asks deploy-contracts for --fork --fork-out, pointed at its own Anvil");
  ok(/spawn\("anvil", \["--fork-url", gate\.url, "--chain-id", String\(MAINNET_CHAIN_ID\), "--no-storage-caching", "--host", "127\.0\.0\.1"/.test(driver) && (driver.match(/spawn\("anvil"/g) || []).length === 1, "its Anvil forks the gate, never a source, keeps chain id 1 and listens on 127.0.0.1");
  ok(/for \(const name of \["MAINNET_FORK_RPC_URL", "SHADE_TREE_RPC_URL", "SHADENET_RPC_URL", "SHADE_TREE_DEPLOYER_KEY"\]\) delete env\[name\];/.test(driver) && (driver.match(/process\.env\b/g) || []).length === (driver.match(/process\.env\.SHADENET_REQUIRE_FO|sourceList\(process\.env\)|\{ \.\.\.process\.env \}/g) || []).length, "no child gets the source's URL: it is dropped from the environment every child is started with");
  ok(/if \(forkedAt !== pinned\.number\) throw/.test(driver), "the fork must stand at the pinned block");
  ok(/const movedSince = workProblem\(work\);\n    if \(movedSince\) throw new Error\(movedSince\);\n    writeFileAtomic\(templatePath, JSON\.stringify\(forkTemplate\(/.test(driver) && /import \{ forkOutProblem, writeFileAtomic \} from "\.\/deploy-contracts\.mjs";/.test(driver) && !/writeFileSync|appendFileSync|createWriteStream|copyFileSync/.test(driver), "the one file the driver writes goes through deploy-contracts' atomic writer, after one more look at the work directory: it writes through no name that is already there");
  ok(/const onSignal = \(signal\) => \{ deploy\?\.kill\(signal\); anvil\?\.kill\(\); process\.exit\(signal === "SIGINT" \? 130 : 143\); \};\n  process\.on\("SIGINT", onSignal\);\n  process\.on\("SIGTERM", onSignal\);/.test(driver) && /\n    deploy = spawn\(process\.execPath, \[/.test(driver), "SIGINT and SIGTERM are handed to deploy-contracts and stop the driver's own Anvil");
  ok(COMMAND_ENV.join() === "SHADE_TREE_RUST_BIN,SHADE_TREE_GATEWAY_CMD,SHADENET_REQUIRE_FOUNDRY,SHADENET_REQUIRE_NETNS" && COMMAND_ENV.every((name) => forkEnvProblem(name) === null) && /\.\.\.COMMAND_ENV\.flatMap\(\(name\) => \["--fork-env", name\]\),/.test(driver), "the lifecycle is handed four names from the caller's environment on top of deploy-contracts' short list, none of which can carry an endpoint, a key or a network");

  const lifecycle = readFileSync(join(ROOT, "crates/shadenet-rln/interop/member-lifecycle-run.sh"), "utf8");
  // The binary is named directly in three places only: the two CLIENT definitions, the plain
  // Anvil mode's chain id checks (they carry COMMON, which is empty from a record, and sit in
  // the block that runs with no record), and the control that is meant to have no record.
  const direct = lifecycle.split("\n").filter((line) => line.includes('"$SHADENET" ') && !/^\s*CLIENT=\(/.test(line));
  const plainOnly = lifecycle.slice(lifecycle.lastIndexOf('if [ -z "$RECORD" ]; then'), lifecycle.lastIndexOf("\n  exit 0\nfi"));
  ok(/CLIENT=\("\$SHADENET" --network "\$RECORD"\)/.test(lifecycle) && direct.length === 4 && direct.filter((line) => line.includes('"${COMMON[@]}"') && plainOnly.includes(line)).length === 3 && direct.filter((line) => line.includes('> "$WORK/control.txt"')).length === 1, "from a record, every client step goes through the one command that names the record");
  ok(lifecycle.includes(`echo "== MEMBER LIFECYCLE OK on $NETWORK (chain id $CHAIN_ID): stake, prove, slash, exit, withdraw, all from the record =="`) && lifecycle.trimEnd().endsWith(`all from the record =="`), "its last line is the one the driver looks for, and nothing follows it");
  for (const step of ["== STAKE:", "== PROVE:", "== SLASH:", "== EXIT:", "after the unbonding delay"]) ok(lifecycle.includes(step), `it has the step ${step.replace(/[=:]/g, "").trim()}`);
  ok(/SHADE_TREE_\*\|SHADENET_\*\) unset "\$name"/.test(lifecycle) && /export XDG_CONFIG_HOME=/.test(lifecycle), "it clears the caller's ShadeNet settings and config directory before the first client call");
  ok(/case "\$URL" in\n\s+http:\/\/127\.0\.0\.1:\*\) ;;/.test(lifecycle), "it refuses a record whose RPC is not a local chain before it moves a clock or funds an account");
  ok(/if \[ "\$\{SHADENET_REQUIRE_NETNS:-\}" = 1 \] && ! bash "\$HERE\/loopback-only\.sh" --check; then\n\s+exec bash "\$HERE\/loopback-only\.sh"/.test(lifecycle), "with SHADENET_REQUIRE_NETNS=1 it runs where only loopback exists, or not at all");
  const ending = lifecycle.slice(lifecycle.indexOf('echo "== nothing but the record:'));
  ok(/if bash "\$HERE\/loopback-only\.sh" --check 2>\/dev\/null; then[\s\S]*\nelif \[ "\$\{SHADENET_REQUIRE_NETNS:-\}" = 1 \]; then\n[\s\S]*?echo "FAIL: SHADENET_REQUIRE_NETNS=1 and this run did not end in a namespace with a loopback interface only"; exit 1\nelse\n\s+echo "NOTE: /.test(ending), "and with that setting a run that does not end in such a namespace fails: the note is for runs that did not ask");
  ok(ending.includes(`SEPOLIA=(-e sepolia -e '(^|[^0-9A-Za-z])11155111([^0-9A-Za-z]|$)' -e '(^|[^0-9A-Za-z])0xaa36a7([^0-9A-Za-z]|$)')`) && ending.includes('NAMED="$(grep -rIilE "${SEPOLIA[@]}" "$WORK" || true)"') && /if \[ -n "\$NAMED" \]; then[\s\S]*?echo "FAIL: a step named Sepolia or its chain id"; exit 1/.test(ending) && ending.indexOf('NAMED="$(grep') < ending.indexOf('> "$WORK/control.txt"'), "it reads every text file the run wrote under its work directory for Sepolia and its chain id, before the control that is meant to name them");
  ok(/SLASH_LEAD=\$\(\( EPOCH_SECONDS \/ 12 \)\)/.test(lifecycle) && /if \[ "\$into" -ge "\$SLASH_LEAD" \]; then sleep \$\(\( EPOCH_SECONDS - into \)\); fi/.test(lifecycle) && /SLASH_WINDOW=\$\(\( \(EPOCH \+ 2\) \* EPOCH_SECONDS - SLASH_STARTED \)\)/.test(lifecycle), "the over-spend pair starts at the beginning of an epoch, so it has nearly two epochs to reach the node");

  const workflow = readFileSync(join(ROOT, ".github/workflows/fork-lifecycle.yml"), "utf8");
  ok(/pull_request:\n\s+paths:/.test(workflow) && /push:\n\s+branches: \[main\]/.test(workflow) && /schedule:\n\s+- cron:/.test(workflow) && /workflow_dispatch:/.test(workflow), "the workflow runs on pull requests that touch its inputs, on main, daily and by hand");
  ok(/SHADENET_REQUIRE_FORK: "1"/.test(workflow) && /SHADENET_REQUIRE_FOUNDRY: "1"/.test(workflow) && /SHADENET_REQUIRE_NETNS: "1"/.test(workflow), "it sets the three require flags, so a skip there is a failure");
  ok(/MAINNET_FORK_RPC_URL: \$\{\{ secrets\.MAINNET_FORK_RPC_URL \}\}/.test(workflow) && (workflow.match(/secrets\./g) || []).length === 1 && /::add-mask::/.test(workflow) && !/echo .*\$\{?MAINNET_FORK_RPC_URL\}?"?\s*$/m.test(workflow), "the one secret reaches one step's environment, and the host it names is masked");
  ok(!/pull_request_target/.test(workflow) && /permissions:\n\s+contents: read\n/.test(workflow), "it never runs with a pull request's code and more than read access");
  const ci = readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8") + readFileSync(join(ROOT, ".github/workflows/rust-verify.yml"), "utf8");
  ok(!/fork-lifecycle\.mjs(?!\S)/.test(ci.replace(/fork-lifecycle\.anvil\.selftest\.mjs/g, "")) && !/MAINNET_FORK_RPC_URL|SHADENET_REQUIRE_FORK/.test(ci), "the required workflows do not run the fork lifecycle: no step there depends on a mainnet endpoint");
}

if (failures) { console.log(`\nFAIL: ${failures} fork-lifecycle check(s)`); process.exit(1); }
console.log("\nPASS: fork-lifecycle selftest");

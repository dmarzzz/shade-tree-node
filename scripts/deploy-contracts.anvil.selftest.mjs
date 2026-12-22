// scripts/deploy-contracts.mjs end to end on a throwaway Anvil with CHAIN ID 1, no fork and no
// network access: the real CLI, real builds held to the public-stake-v1 manifest, real
// transactions. This is the proof that nothing on the deploy path still assumes Sepolia.
// Requires anvil and forge on PATH, otherwise it SKIPs (set SHADENET_REQUIRE_FOUNDRY=1 to make a
// missing toolchain a failure, as the Foundry CI job does).
//
// A network called "mainnet" (economics and record template in a temp dir, a copy of the
// bytecode manifest beside them; nothing under network/ or deploy/ is written) goes through:
//   placeholder economics                      -> refused by the production gate, nothing sent
//   final economics and no launch approval     -> both stages and --from-broadcast refused: chain
//                                                 1 is a real-value chain
//   an approval for another network or chain, not approved, with no decisionRef, not JSON
//                                              -> refused, each by name
//   an approval that covers one stage          -> that stage goes on, the other is refused
//   --deploy-libraries --fork, no approval     -> runs: a fork needs none
//   an RPC on another chain than the network's -> refused
//   no Poseidon libraries pinned for chain 1   -> the contract deploy is refused
//   a deployer that cannot pay for six creations -> the library deploy is refused
//   --deploy-libraries --broadcast while the network directory cannot be fsynced (shown with
//   a second deployer)                         -> the run stops, nothing is submitted
//   then the saved nonce used by another transaction
//                                              -> refused: nothing new is signed
//   --deploy-libraries --broadcast, killed once the first creation is signed and written
//   down, before it is submitted               -> the checkpoint holds its hash and signed bytes,
//                                                 owner-only; the chain holds nothing
//   run again, killed once that creation is confirmed
//                                              -> the saved bytes were submitted: one creation,
//                                                 under the saved hash
//   a checkpoint changed by hand (chain id, address, block, hash, signed bytes, another
//   contract's creation), or readable by group or others
//                                              -> refused, nothing sent
//   run again through a proxy that passes the second submission on and drops the answer
//                                              -> the first library adopted, only the second
//                                                 signed; the run fails, the checkpoint already
//                                                 holds the second hash
//   run again, killed once the audit file is written, before the manifest is pinned
//                                              -> the second found by its saved hash and adopted,
//                                                 nothing signed; audit file on disk, nothing
//                                                 pinned, the checkpoint still there
//   run again                                  -> the audit file kept, the pair pinned under "1",
//                                                 the checkpoint removed: two creations in all,
//                                                 both held to the manifest's hashes
//   the pair pinned and a checkpoint still on disk
//                                              -> removed when it agrees with the pinned pair,
//                                                 refused when it does not
//   a pinned library address with other code, or none -> refused before anything is sent
//   a GatewayRegistry address with no code     -> refused
//   a contract there that is not a registry    -> refused: it does not answer isStaked(address)
//                                                 with a bool (the registry this run records is a
//                                                 real GatewayRegistry, created on the chain)
//   the deploy RPC as the record's RPC         -> refused before anything is sent
//   a record endpoint on another chain, or one that does not answer
//                                              -> refused before anything is sent, named without
//                                                 its path
//   --broadcast through a proxy that passes one of the four submissions on and drops the answer,
//   for each of the four in turn, then run again
//                                              -> the first run fails with that creation in the
//                                                 checkpoint; the second adopts what is on chain
//                                                 and creates only the rest: four creations, four
//                                                 nonces, the gas of four paid
//   the same with the submission lost on its way to the node
//                                              -> the same signed bytes are submitted again
//   --broadcast killed before a submission, after the audit file, after the record
//                                              -> finished by the same command, nothing paid twice
//   an unfinished deploy with another key, other economics, a used nonce, a readable or edited
//   checkpoint, or --from-broadcast            -> refused, nothing sent
//   economics.json changed after creations 1 to 3
//                                              -> refused, nothing sent; finished once restored
//   --broadcast --verify with no --record-template, killed right after the checkpoint's removal,
//   then run again                             -> refused: the record names a deployed set;
//                                                 --redeploy with that set's address replaces it
//                                                 once, and the same command again is refused
//   two --broadcast runs at once               -> one deploys, the other is refused; a run that
//                                                 was killed leaves no lock behind
//   --broadcast                                -> four contracts, read back through the deploy
//                                                 RPC and the record's endpoint, record written
//                                                 with chainId 1, both validators and the
//                                                 on-chain preflight pass
//   --from-broadcast                           -> a deploy sent by `forge script
//                                                 DeployRegistry.s.sol` is recorded; its creation
//                                                 bytes are the ones --broadcast signs
//   a record endpoint on chain 1 that does not hold the deploy
//                                              -> refused, the record is not rewritten
//   --fork --fork-out <dir> -- <command>, with the chain behind a proxy that lists every call
//                                              -> no approval needed; the deploy and the smoke run
//                                                 on a fork this script started; the mainnet-fork
//                                                 record is written into <dir> and names the fork;
//                                                 the command runs while the fork is up; the
//                                                 source got no transaction, and nothing changed
//                                                 under the network directory or in the manifest
// The build goes to the temp dir (FOUNDRY_OUT, FOUNDRY_CACHE_PATH, FOUNDRY_BROADCAST), so this
// suite does not share out/ or broadcast/ with another forge run.
//
// The record takes public https endpoints only, and the script now asks each one, so the CLI
// child is started with a preload (--import) that replaces fetch: a record endpoint's URL is
// sent to the local chain the test routes it to, loopback goes through, and anything else fails
// at once. Nothing leaves the machine, and the script itself has no test switch. The library
// runs that stop part way are stopped the same way, from outside: a second preload wraps
// fs.renameSync (the last step of the checkpoint's atomic write) and kills the process the
// moment the checkpoint it is waiting for is on disk. The lost answer is a small HTTP proxy in
// front of the chain, in this process: it passes eth_sendRawTransaction on, waits for the
// chain's reply, and closes the connection without sending it back.
//
//   node scripts/deploy-contracts.anvil.selftest.mjs

import { spawn, spawnSync } from "node:child_process";
import { chmodSync, cpSync, existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { AbiCoder, Transaction, Wallet, getCreateAddress } from "ethers";
import { validateDeploymentRecord as validateClientRecord } from "../packages/node/lib/network-record.mjs";
import { libraryAddressesFor } from "../packages/node/lib/stake-profiles.mjs";
import { validateDeploymentRecord as preflightRecord, validatePublicStakeOnchain } from "../deploy/v4/preflight.mjs";
import { unavailable } from "../test/foundry-prerequisite.mjs";
import { DEPLOY_GAS, LIBRARY_GAS, constructorArgs } from "./deploy-contracts.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const ANVIL_KEY_0 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const ANVIL_KEY_1 = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
const ANVIL_KEY_2 = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
const ANVIL_KEY_3 = "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6";
// The registry the record names is a real GatewayRegistry, created below from the build's own
// artifact. Its creator is the third Anvil account, so the deployer's nonces, and with them the
// library and contract addresses this file has always measured, stay as they were.
const REGISTRY_CREATOR = new Wallet(ANVIL_KEY_2).address;
const REGISTRY = getCreateAddress({ from: REGISTRY_CREATOR, nonce: 0 });
// Contracts that are not a registry, given code below: one answers every call with nothing
// (what used to stand in for the registry in this file), one with the word 2, one reverts.
const NOT_A_REGISTRY = "0x00000000000000000000000000000000000a11ce";
const ANSWERS_TWO = "0x00000000000000000000000000000000000a11cf";
const REVERTS = "0x00000000000000000000000000000000000a11d0";
const NO_CODE = "0x00000000000000000000000000000000000b0b00";
const RECORD_RPC = "https://rpc.example.test";
const SEPOLIA_RPC = "https://sepolia.example.test";                                  // routed to a chain 11155111 Anvil
const KEY_IN_PATH = "SELFTESTKEY0123456789abcdef";
const DEAD_RPC = `https://dead.example.test/v2/${KEY_IN_PATH}?apikey=${KEY_IN_PATH}`; // routed to a closed port
const EMPTY_RPC = "https://empty.example.test";                                      // routed to a chain 1 Anvil with nothing on it
// The preload for the CLI child (see the header). Routes come from the environment as JSON.
const FETCH_ROUTES = `
const routes = JSON.parse(process.env.SHADENET_SELFTEST_RPC_ROUTES || "{}");
const direct = globalThis.fetch;
globalThis.fetch = (input, init) => {
  const target = String(input);
  if (Object.hasOwn(routes, target)) return direct(routes[target], init);
  if (new URL(target).hostname === "127.0.0.1") return direct(input, init);
  return Promise.reject(new TypeError("this selftest has no route to " + new URL(target).host));
};
`;
// The second preload: stops the CLI child, as a crash or a closed terminal would, right after
// the checkpoint it waits for has been renamed into place.
const stopWhen = (condition, file = "libraries-checkpoint.json") => `
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
const rename = fs.renameSync;
fs.renameSync = (from, to) => {
  rename(from, to);
  if (!String(to).endsWith("${file}")) return;
  const { creations } = JSON.parse(fs.readFileSync(to, "utf8"));
  if (${condition}) { process.kill(process.pid, "SIGKILL"); for (;;) { /* nothing more runs */ } }
};
syncBuiltinESMExports();
`;
// Stops the child right after one file has been renamed into place.
const stopAfterWriting = (file) => `
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
const rename = fs.renameSync;
fs.renameSync = (from, to) => {
  rename(from, to);
  if (String(to).endsWith("/${file}")) { process.kill(process.pid, "SIGKILL"); for (;;) { /* nothing more runs */ } }
};
syncBuiltinESMExports();
`;
// Stops the child right after one file has been removed.
const stopAfterRemoving = (file) => `
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
const remove = fs.rmSync;
fs.rmSync = (path, options) => {
  remove(path, options);
  if (String(path).endsWith("/${file}")) { process.kill(process.pid, "SIGKILL"); for (;;) { /* nothing more runs */ } }
};
syncBuiltinESMExports();
`;
// The audit file is in place; the manifest is not pinned yet.
const STOP_AFTER_AUDIT = stopAfterWriting("libraries-deploy.json");
// The network directory cannot be opened to be fsynced: what a failing disk answers.
const FAIL_DIRECTORY_SYNC = `
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
const open = fs.openSync;
fs.openSync = (path, flags, ...rest) => {
  if (flags === "r" && String(path).endsWith("/mainnet")) throw Object.assign(new Error("EIO: i/o error, open '" + path + "'"), { code: "EIO" });
  return open(path, flags, ...rest);
};
syncBuiltinESMExports();
`;
// One creation signed and written down, nothing submitted yet.
const STOP_BEFORE_SUBMISSION = stopWhen('creations.length === 1 && creations[0].status === "signed"');
// One creation confirmed and written down, the second not yet signed.
const STOP_AFTER_FIRST_LIBRARY = stopWhen('creations.length === 1 && creations[0].status === "confirmed"');

// A proxy in front of a chain that loses one submission, the `nth`: eth_sendRawTransaction is
// passed on, the chain's reply is awaited, and the connection is closed with nothing sent back.
// With `deliver: false` the submission itself is lost and the chain never hears of it. Every
// other call goes through unchanged.
const startDroppingProxy = (target, { nth = 1, deliver = true } = {}) => new Promise((resolve) => {
  const proxy = { submissions: 0 };
  const server = createHttpServer((req, res) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", async () => {
      const body = Buffer.concat(chunks).toString();
      const lose = body.includes('"eth_sendRawTransaction"') && ++proxy.submissions === nth;
      if (lose && !deliver) { req.socket.destroy(); return; }
      const reply = await (await fetch(target, { method: "POST", headers: { "content-type": "application/json" }, body })).text();
      if (lose) { req.socket.destroy(); return; }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(reply);
    });
  });
  server.listen(0, "127.0.0.1", () => resolve(Object.assign(proxy, { url: `http://127.0.0.1:${server.address().port}`, close: () => { server.closeAllConnections(); server.close(); } })));
});

// A proxy in front of a chain that keeps the first submission to itself and never answers it: the
// run behind it stays where it is, mid-deploy, until it is killed. `held` resolves at that point.
const startHoldingProxy = (target) => new Promise((resolve) => {
  let reached;
  const held = new Promise((done) => { reached = done; });
  const server = createHttpServer((req, res) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", async () => {
      const body = Buffer.concat(chunks).toString();
      if (body.includes('"eth_sendRawTransaction"')) { reached(true); return; }
      const reply = await (await fetch(target, { method: "POST", headers: { "content-type": "application/json" }, body })).text();
      res.writeHead(200, { "content-type": "application/json" });
      res.end(reply);
    });
  });
  server.listen(0, "127.0.0.1", () => resolve({ held, url: `http://127.0.0.1:${server.address().port}`, close: () => { server.closeAllConnections(); server.close(); } }));
});

// A proxy in front of a chain that lists the method of every call it passes on: what a fork
// asked of its source.
const startCountingProxy = (target) => new Promise((resolve) => {
  const proxy = { methods: new Map() };
  const server = createHttpServer((req, res) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", async () => {
      const body = Buffer.concat(chunks).toString();
      let calls = [];
      try { calls = [JSON.parse(body)].flat(); } catch { /* counted below as unparsed */ }
      for (const call of calls.length ? calls : [{ method: "(unparsed)" }]) proxy.methods.set(call.method, (proxy.methods.get(call.method) || 0) + 1);
      const reply = await (await fetch(target, { method: "POST", headers: { "content-type": "application/json" }, body })).text();
      res.writeHead(200, { "content-type": "application/json" });
      res.end(reply);
    });
  });
  server.listen(0, "127.0.0.1", () => resolve(Object.assign(proxy, { url: `http://127.0.0.1:${server.address().port}`, close: () => { server.closeAllConnections(); server.close(); } })));
});
// What the command of a --fork-out run sees: the fork's chain id and the set's code, asked while
// the fork is up, written beside the record.
const FORK_PROBE = `
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
const { SHADENET_FORK_DIR: dir, SHADENET_FORK_RECORD: recordPath, SHADENET_FORK_RPC_URL: url, SHADENET_FORK_CHAIN_ID: chainId } = process.env;
const ask = async (method, params = []) => (await (await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) })).json()).result;
const record = JSON.parse(readFileSync(recordPath, "utf8"));
const set = record.admission.roots.staked.contract;
writeFileSync(join(dir, "probe.json"), JSON.stringify({ dir, recordPath, url, chainId, network: record.network, reported: await ask("eth_chainId"), setCode: (await ask("eth_getCode", [set, "latest"])).length, head: await ask("eth_blockNumber"), env: process.env, pid: process.pid }));
if (process.argv[2] === "wait") await new Promise(() => setInterval(() => {}, 1000));
process.exit(Number(process.argv[2] || 0));
`;

let failures = 0;
const ok = (cond, msg) => { if (cond) console.log(`  ok   ${msg}`); else { console.log(`  FAIL ${msg}`); failures++; } };

async function rpc(url, method, params = []) {
  const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  const body = await res.json();
  if (body.error) throw new Error(`${method}: ${body.error.message}`);
  return body.result;
}
// Anvil answers a submission before the block that holds it is there, so a receipt asked for right
// after one can still be null on a busy machine. Asked again for up to ten seconds.
async function minedReceipt(url, hash) {
  for (let attempt = 0; attempt < 100; attempt++) {
    const receipt = await rpc(url, "eth_getTransactionReceipt", [hash]);
    if (receipt) return receipt;
    await new Promise((r) => setTimeout(r, 100));
  }
  return null;
}
const freePort = () => new Promise((resolve) => { const s = createServer(); s.listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => resolve(port)); }); });
const which = (bin) => spawnSync("which", [bin], { encoding: "utf8" }).stdout.trim();

async function main() {
  console.log("deploy-contracts on a chain id 1 Anvil (no fork):");
  // SKIP without the toolchain; SHADENET_REQUIRE_FOUNDRY=1 (the Foundry CI job) makes that a failure.
  if (!which("anvil") || !which("forge")) return unavailable("anvil/forge not on PATH");

  const work = mkdtempSync(join(tmpdir(), "shadenet-deploy-chain1-"));
  const networkRoot = join(work, "network");
  const manifestPath = join(work, "public-stake-v1-bytecode.json");
  const templatePath = join(work, "mainnet-template.json");
  const committedManifest = readFileSync(join(ROOT, "deploy/v4/public-stake-v1-bytecode.json"), "utf8");
  const committedEconomics = readFileSync(join(ROOT, "network/mainnet/economics.json"), "utf8");
  const networkBefore = spawnSync("git", ["status", "--porcelain", "network", "deploy"], { cwd: ROOT, encoding: "utf8" }).stdout;
  mkdirSync(join(networkRoot, "mainnet"), { recursive: true });
  mkdirSync(join(networkRoot, "sepolia-copy"), { recursive: true });
  writeFileSync(manifestPath, committedManifest);
  // The committed mainnet placeholder, as it is.
  writeFileSync(join(networkRoot, "mainnet/economics.json"), committedEconomics);
  // A Sepolia network pointed at this chain id 1 RPC must be refused.
  const sepolia = JSON.parse(readFileSync(join(ROOT, "network/sepolia/economics.json"), "utf8"));
  writeFileSync(join(networkRoot, "sepolia-copy/economics.json"), JSON.stringify({ ...sepolia, network: "sepolia-copy" }));
  const live = JSON.parse(readFileSync(join(ROOT, "network/sepolia/deployment.json"), "utf8"));
  const template = (network) => ({
    schemaVersion: 1, network, status: "pending",
    protocol: live.protocol, ratePolicy: live.ratePolicy,
    security: { proofArtifacts: "trusted-ceremony", scope: "production", decisionRef: `selftest ${network}: security decision` },
    services: Object.fromEntries(["elder", "node", "heartbeat"].map((name) => [name, { repository: live.services.node.repository, commit: null }])),
    elder: { onion: null, canopySigner: null, admission: "stake", gatewayRegistry: REGISTRY },
    admission: { defaultPath: "staked", paths: ["staked"], roots: { invited: null, staked: null, paid: null }, operatorAuthorization: { approved: true, decisionRef: `selftest ${network}: operator authorization` } },
    artifacts: live.artifacts, created: "2026-12-11", note: `${network}: selftest template`,
  });
  writeFileSync(templatePath, JSON.stringify(template("mainnet")));
  writeFileSync(join(networkRoot, "sepolia-copy/deployment.json"), JSON.stringify(template("sepolia-copy")));

  const chains = [];
  const startChain = async (chainId) => {
    const port = await freePort();
    chains.push(spawn("anvil", ["--chain-id", String(chainId), "--port", String(port), "--silent"], { stdio: "ignore" }));
    return `http://127.0.0.1:${port}`;
  };
  const url = await startChain(1);
  // Two chains that only ever answer reads, for the record's endpoints: one on the other allowed
  // chain, one on chain 1 that this deploy never reaches. And a port nothing listens on.
  const sepoliaUrl = await startChain(11155111);
  const emptyUrl = await startChain(1);
  const deadUrl = `http://127.0.0.1:${await freePort()}`;
  const preloadPath = join(work, "fetch-routes.mjs");
  writeFileSync(preloadPath, FETCH_ROUTES);
  const stopSignedPath = join(work, "stop-before-submission.mjs");
  writeFileSync(stopSignedPath, STOP_BEFORE_SUBMISSION);
  const stopConfirmedPath = join(work, "stop-after-first-library.mjs");
  writeFileSync(stopConfirmedPath, STOP_AFTER_FIRST_LIBRARY);
  const stopAfterAuditPath = join(work, "stop-after-audit.mjs");
  writeFileSync(stopAfterAuditPath, STOP_AFTER_AUDIT);
  const failSyncPath = join(work, "fail-directory-sync.mjs");
  writeFileSync(failSyncPath, FAIL_DIRECTORY_SYNC);
  const env = {
    ...process.env,
    FOUNDRY_OUT: join(work, "out"), FOUNDRY_CACHE_PATH: join(work, "cache"), FOUNDRY_BROADCAST: join(work, "broadcast"),
    SHADE_TREE_DEPLOYER_KEY: ANVIL_KEY_0,
    SHADENET_SELFTEST_RPC_ROUTES: JSON.stringify({ [RECORD_RPC]: url, [SEPOLIA_RPC]: sepoliaUrl, [EMPTY_RPC]: emptyUrl, [DEAD_RPC]: deadUrl }),
  };
  delete env.SHADE_TREE_RPC_URL;
  delete env.ETHERSCAN_API_KEY;
  const deploy = (args, extraEnv = {}, preloads = []) => {
    const r = spawnSync(process.execPath, [...[preloadPath, ...preloads].flatMap((path) => ["--import", pathToFileURL(path).href]), join(ROOT, "scripts/deploy-contracts.mjs"), "--network-root", networkRoot, "--bytecode-manifest", manifestPath, ...args], { cwd: ROOT, encoding: "utf8", env: { ...env, ...extraEnv }, timeout: 900_000 });
    return { status: r.status, signal: r.signal, out: `${r.stdout || ""}${r.stderr || ""}` };
  };
  // The same child, not blocking this process: the dropping proxy lives here and has to answer.
  const deployAsync = (args, extraEnv = {}, started = () => {}) => new Promise((resolve) => {
    const child = spawn(process.execPath, ["--import", pathToFileURL(preloadPath).href, join(ROOT, "scripts/deploy-contracts.mjs"), "--network-root", networkRoot, "--bytecode-manifest", manifestPath, ...args], { cwd: ROOT, env: { ...env, ...extraEnv } });
    started(child);
    let out = "";
    child.stdout.on("data", (data) => { out += data; });
    child.stderr.on("data", (data) => { out += data; });
    const timer = setTimeout(() => child.kill("SIGKILL"), 300_000);
    // The run is over when the process is. Its output is complete at "close", which follows
    // at once unless a process it started is still holding the pipes; two seconds are
    // allowed for that, so a run that left something behind is reported and not waited for.
    let ended = null;
    const finish = () => { clearTimeout(timer); resolve({ ...ended, out }); };
    child.on("exit", (status, signal) => { ended = { status, signal }; setTimeout(finish, 2000).unref(); });
    child.on("close", () => { if (ended) finish(); });
  });
  const approvalPath = join(networkRoot, "mainnet/launch-approval.json");
  const checkpointPath = join(networkRoot, "mainnet/libraries-checkpoint.json");
  const approvalFor = (covers, extra = {}) => ({ schemaVersion: 1, network: "mainnet", chainId: 1, status: "approved", decisionRef: "selftest: owner approval for a throwaway chain", covers, ...extra });
  const approve = (covers, extra) => writeFileSync(approvalPath, JSON.stringify(approvalFor(covers, extra), null, 2) + "\n");
  const nonceOf = async (address) => Number(BigInt(await rpc(url, "eth_getTransactionCount", [address, "latest"])));
  const block = async () => Number(BigInt(await rpc(url, "eth_blockNumber")));
  const refused = async (name, pattern, args, extraEnv) => {
    const before = await block();
    const r = deploy(args, extraEnv);
    ok(r.status === 1 && pattern.test(r.out) && (await block()) === before, `${name} (${r.out.trim().split("\n").pop().slice(0, 110)})`);
    return r.out;
  };

  try {
    let up = false;
    for (let i = 0; i < 150 && !up; i++) { try { await rpc(url, "eth_chainId"); await rpc(sepoliaUrl, "eth_chainId"); await rpc(emptyUrl, "eth_chainId"); up = true; } catch { await new Promise((r) => setTimeout(r, 100)); } }
    if (!up) { ok(false, "anvil did not come up"); return; }
    ok(BigInt(await rpc(url, "eth_chainId")) === 1n, "the chain reports chain id 1");
    ok(BigInt(await rpc(sepoliaUrl, "eth_chainId")) === 11155111n && BigInt(await rpc(emptyUrl, "eth_chainId")) === 1n, "the two stand-in record endpoints report 11155111 and 1");
    await rpc(url, "anvil_setCode", [NOT_A_REGISTRY, "0x00"]);
    await rpc(url, "anvil_setCode", [ANSWERS_TWO, "0x600260005260206000f3"]);
    await rpc(url, "anvil_setCode", [REVERTS, "0x60006000fd"]);
    const mainnet = ["--network", "mainnet", "--rpc-url", url];
    const full = [...mainnet, "--broadcast", "--record-template", templatePath, "--record-rpc-url", RECORD_RPC];

    console.log("refusals before anything is sent:");
    await refused("the committed placeholder economics cannot broadcast on a network called mainnet", /not marked as a rehearsal[\s\S]*H2/, full);
    await refused("nor broadcast the libraries", /not marked as a rehearsal[\s\S]*H2/, [...mainnet, "--deploy-libraries", "--broadcast"]);
    writeFileSync(join(networkRoot, "mainnet/economics.json"), JSON.stringify({ ...JSON.parse(committedEconomics), rehearsal: true }));
    await refused("marking it as a rehearsal exempts nothing on chain id 1", /chain id 1 does not allow[\s\S]*H2/, full);
    // From here the temp copy is final: the gate has been shown, the rest needs to get past it.
    writeFileSync(join(networkRoot, "mainnet/economics.json"), JSON.stringify({ ...JSON.parse(committedEconomics), status: "final", decisionRef: "selftest: final for a throwaway chain" }));

    // Final economics and the committed lock (ceremony complete) open the production gate. On
    // chain 1 that is not enough: neither stage, nor recording one, goes on without the
    // network's launch approval, and the refusal comes before the RPC is asked anything.
    console.log("the launch approval on chain id 1:");
    const libraryStage = [...mainnet, "--deploy-libraries", "--broadcast"];
    const recording = [...mainnet, "--from-broadcast", join(work, "no-such-run.json"), "--record-rpc-url", RECORD_RPC];
    const noApproval = /real-value chain[\s\S]*launch-approval\.json does not exist[\s\S]*Nothing was sent/;
    await refused("final economics, a complete ceremony, no approval: the contracts are refused", noApproval, full);
    await refused("and so are the libraries, which need no template and no operator authorization", noApproval, libraryStage);
    await refused("and recording an already-sent deploy", noApproval, recording);
    await refused("with no RPC to ask: the approval is read before any RPC call", noApproval, ["--network", "mainnet", "--rpc-url", deadUrl, "--deploy-libraries", "--broadcast"]);
    for (const [name, extra, pattern] of [
      ["another network", { network: "sepolia" }, /network must be "mainnet" \(it says "sepolia"\)/],
      ["another chain", { chainId: 11155111 }, /chainId must be 1, the chain this network deploys to \(it says 11155111\)/],
      ["a status that is not approved", { status: "pending" }, /status must be "approved" \(it says "pending"\)/],
      ["an empty decisionRef", { decisionRef: " " }, /decisionRef must say who approved what/],
      ["no stages", { covers: [] }, /covers must list the stages/],
    ]) {
      approve(["libraries", "contracts"], extra);
      await refused(`an approval for ${name} approves neither the libraries`, new RegExp(`the libraries stage[\\s\\S]*does not give one: ${pattern.source}`), libraryStage);
      await refused("nor the contracts", new RegExp(`the contracts stage[\\s\\S]*does not give one: ${pattern.source}`), full);
    }
    writeFileSync(approvalPath, "{ not json");
    await refused("an approval file that is not JSON approves nothing", /launch-approval\.json is not JSON[\s\S]*approves nothing/, libraryStage);
    rmSync(approvalPath);
    // A fork spends nothing, so it needs no approval. It forks this chain.
    const rehearsed = deploy([...mainnet, "--deploy-libraries", "--fork"]);
    ok(rehearsed.status === 0 && /library fork rehearsal passed; nothing written/.test(rehearsed.out) && !/launch approval/.test(rehearsed.out) && !existsSync(approvalPath) && !existsSync(checkpointPath) && (await block()) === 0 && (await nonceOf(new Wallet(ANVIL_KEY_0).address)) === 0, `--deploy-libraries --fork runs on chain 1 with no approval, writes nothing and sends nothing here${rehearsed.status === 0 ? "" : `\n${rehearsed.out}`}`);
    // The contracts approved and the libraries not: the libraries stay refused, and the contract
    // stage goes on to the refusals it has always made.
    approve(["contracts"]);
    await refused("an approval that covers only the contracts does not approve the libraries", /covers contracts and not the libraries stage/, libraryStage);
    await refused("no RPC named: chain id 1 has no public default", /has no default RPC/, ["--network", "mainnet", "--broadcast", "--record-template", templatePath, "--record-rpc-url", RECORD_RPC]);
    await refused("--chain-id that contradicts the economics file", /contradicts/, [...full, "--chain-id", "11155111"]);
    const sepoliaCopy = await refused("a Sepolia network through this chain id 1 RPC", /the RPC reports chain id 1; this network is on chain 11155111/, ["--network", "sepolia-copy", "--rpc-url", url, "--broadcast", "--record-rpc-url", RECORD_RPC]);
    ok(!existsSync(join(networkRoot, "sepolia-copy/launch-approval.json")) && !/launch approval|real-value/.test(sepoliaCopy), "that Sepolia network has no launch approval and was not asked for one: it got as far as the RPC");
    await refused("the four contracts while no Poseidon libraries are pinned for chain 1", /pins no Poseidon libraries for chain 1[\s\S]*--deploy-libraries/, full);
    // Now the other way round, as a launch would go: the libraries are approved on their own.
    approve(["libraries"]);
    await refused("an approval that covers only the libraries does not approve the contracts", /covers libraries and not the contracts stage/, full);
    await refused("nor recording them", /covers libraries and not the contracts stage/, recording);
    const poor = new Wallet(ANVIL_KEY_1).address;
    // Enough for the four contracts at this chain's gas price with headroom, not for all six.
    const gasPrice = BigInt(await rpc(url, "eth_gasPrice"));
    await rpc(url, "anvil_setBalance", [poor, "0x" + (DEPLOY_GAS * gasPrice * 4n).toString(16)]);
    await refused("a deployer funded for four creations cannot start the library deploy", /six creations[\s\S]*need up to/, [...mainnet, "--deploy-libraries", "--broadcast"], { SHADE_TREE_DEPLOYER_KEY: ANVIL_KEY_1 });

    console.log("the Poseidon libraries on chain id 1, from a checkpoint written before each submission:");
    const deployerAddress = new Wallet(ANVIL_KEY_0).address;
    const readCheckpoint = () => JSON.parse(readFileSync(checkpointPath, "utf8"));
    const pinned = () => libraryAddressesFor(JSON.parse(readFileSync(manifestPath, "utf8")), 1);
    const leftovers = () => readdirSync(join(networkRoot, "mainnet")).filter((file) => file.endsWith(".tmp"));

    // A checkpoint that may not survive a crash is not good enough to submit under. The entry
    // is renamed into place and then the directory cannot be fsynced: the run stops there and
    // the node hears nothing. Shown with another deployer, so the real one's nonces stay 0 and 1
    // for the two libraries.
    const other = new Wallet(ANVIL_KEY_3).address;
    const otherKey = { SHADE_TREE_DEPLOYER_KEY: ANVIL_KEY_3 };
    const blockAtStart = await block();
    const unsynced = deploy(libraryStage, otherKey, [failSyncPath]);
    ok(unsynced.status === 1 && /EIO: i\/o error/.test(unsynced.out) && !/created at/.test(unsynced.out) && existsSync(checkpointPath), `a library run whose network directory cannot be fsynced stops with that error (status ${unsynced.status})${unsynced.status === 1 ? "" : `\n${unsynced.out}`}`);
    if (!existsSync(checkpointPath)) return;
    // The checkpoint that run left is visible on disk, and nothing says it is durable. A rerun
    // has to save it again itself before it may submit those bytes; with the directory still
    // failing it cannot, so it submits nothing either.
    const unsyncedBytes = readFileSync(checkpointPath, "utf8");
    const stillUnsynced = deploy(libraryStage, otherKey, [failSyncPath]);
    ok(stillUnsynced.status === 1 && /EIO: i\/o error/.test(stillUnsynced.out) && /the chain never got 0x[0-9a-f]{64}/.test(stillUnsynced.out) && !/created at/.test(stillUnsynced.out) && readFileSync(checkpointPath, "utf8") === unsyncedBytes && (await nonceOf(other)) === 0 && (await block()) === blockAtStart, `a rerun from that visible checkpoint, the directory still failing, finds the creation unsubmitted and submits nothing (status ${stillUnsynced.status})${stillUnsynced.status === 1 ? "" : `\n${stillUnsynced.out}`}`);
    // What is left is a creation that was signed, written down and never submitted. Something
    // else then uses its nonce. The saved transaction can never be mined, and the run must not
    // answer that by signing a second creation on its own.
    const stranded = readCheckpoint().creations[0];
    ok(stranded.status === "signed" && stranded.deployer === other && stranded.nonce === 0 && (await nonceOf(other)) === 0 && (await block()) === blockAtStart && (await rpc(url, "eth_getTransactionByHash", [stranded.hash])) === null, "nothing was submitted after the failed sync: the entry is signed with nonce 0, and the chain has neither the transaction nor a used nonce");
    await minedReceipt(url, await rpc(url, "eth_sendTransaction", [{ from: other, to: other, value: "0x0" }]));
    const strandedBytes = readFileSync(checkpointPath, "utf8");
    ok((await nonceOf(other)) === 1 && (await rpc(url, "eth_getTransactionReceipt", [stranded.hash])) === null, "an unrelated transaction from that deployer then used nonce 0");
    for (const [who, keyEnv] of [["the same deployer", otherKey], ["the network's own deployer", {}]]) {
      await refused(`the saved nonce was used by another transaction: refused for ${who}`, /does not verify on chain 1, so nothing was signed or sent[\s\S]*PoseidonT2: transaction 0x[0-9a-f]{64} was signed with nonce 0 and has no receipt, and 0x[0-9a-fA-F]{40} has since used that nonce for another transaction \(its nonce is now 1\)[\s\S]*can never be mined/, libraryStage, keyEnv);
      ok(readFileSync(checkpointPath, "utf8") === strandedBytes && (await nonceOf(other)) === 1 && (await nonceOf(deployerAddress)) === 0 && pinned() === null, "  and no second creation was signed: the checkpoint and both nonces are as they were");
    }
    rmSync(checkpointPath);

    // Killed between the signature and the submission. The hash and the signed bytes are on
    // disk and the node has seen nothing: the boundary a kill-after-send test never reaches.
    const blockBefore = await block();
    const unsent = deploy(libraryStage, {}, [stopSignedPath]);
    ok(unsent.signal === "SIGKILL" && /launch approval: .*covers the libraries stage/.test(unsent.out) && existsSync(checkpointPath), `the library run was killed after PoseidonT2 was signed and written down, before it was submitted (signal ${unsent.signal}, status ${unsent.status})${unsent.signal === "SIGKILL" ? "" : `\n${unsent.out}`}`);
    if (unsent.signal !== "SIGKILL" || !existsSync(checkpointPath)) return;
    ok(/the ceremony's independent verifier statement is "pending" in testdata\/zk-artifacts\.lock\.json/.test(unsent.out), "where the gate passes the run states the independent verifier statement's status from the lock: pending");
    const signedEntry = readCheckpoint().creations[0];
    const signedTx = Transaction.from(signedEntry.raw);
    ok((statSync(checkpointPath).mode & 0o777) === 0o600, "the checkpoint is readable and writable by its owner only (mode 0600)");
    ok(readCheckpoint().creations.length === 1 && signedEntry.name === "PoseidonT2" && signedEntry.status === "signed" && signedEntry.deployer === deployerAddress && signedEntry.nonce === 0 && signedEntry.address === null && signedEntry.block === null && signedTx.hash === signedEntry.hash && signedTx.from === deployerAddress && signedTx.nonce === 0 && signedTx.chainId === 1n && signedTx.to === null && signedTx.gasLimit > 0n && signedTx.maxFeePerGas > 0n, "the checkpoint holds the creation as it was signed: library, chain id, deployer, nonce, hash and the signed bytes, with gas limit and fees fixed");
    ok((await nonceOf(deployerAddress)) === 0 && (await block()) === blockBefore && (await rpc(url, "eth_getTransactionByHash", [signedEntry.hash])) === null && leftovers().length === 0, "the chain has not seen it: no transaction, no block, the deployer's nonce is 0; no temp file is left beside the checkpoint");

    // Twice more with a network directory that cannot be fsynced: each run finds the entry,
    // cannot make it durable itself, and submits nothing.
    for (const attempt of ["first", "second"]) {
      const blocked = deploy(libraryStage, {}, [failSyncPath]);
      ok(blocked.status === 1 && /EIO: i\/o error/.test(blocked.out) && blocked.out.includes(`PoseidonT2: the chain never got ${signedEntry.hash}`) && (await nonceOf(deployerAddress)) === 0 && (await block()) === blockBefore && (await rpc(url, "eth_getTransactionByHash", [signedEntry.hash])) === null && readCheckpoint().creations[0].hash === signedEntry.hash, `the ${attempt} rerun while the directory cannot be fsynced submits nothing: the saved bytes do not leave until this run has saved them again (status ${blocked.status})${blocked.status === 1 ? "" : `\n${blocked.out}`}`);
    }
    // The same command again, on a disk that syncs. It must send those bytes, not sign new ones,
    // and send them once. This run is stopped
    // once the creation is confirmed, which leaves the state a run killed between the two
    // libraries leaves.
    const stopped = deploy(libraryStage, {}, [stopConfirmedPath]);
    ok(stopped.signal === "SIGKILL" && stopped.out.includes(`PoseidonT2: the chain never got ${signedEntry.hash}`) && /submitting the same signed bytes again/.test(stopped.out), `the rerun submits the saved bytes again, and is killed once PoseidonT2 is confirmed (signal ${stopped.signal}, status ${stopped.status})${stopped.signal === "SIGKILL" ? "" : `\n${stopped.out}`}`);
    if (stopped.signal !== "SIGKILL") return;
    const checkpointBytes = readFileSync(checkpointPath, "utf8");
    const checkpoint = JSON.parse(checkpointBytes);
    const first = checkpoint.creations?.[0];
    const firstReceipt = first ? await rpc(url, "eth_getTransactionReceipt", [first.hash]) : null;
    ok(checkpoint.schemaVersion === 1 && checkpoint.network === "mainnet" && checkpoint.chainId === 1 && checkpoint.creations?.length === 1 && first.name === "PoseidonT2" && first.status === "confirmed" && first.hash === signedEntry.hash && first.raw === signedEntry.raw && firstReceipt && BigInt(firstReceipt.status) === 1n && firstReceipt.contractAddress.toLowerCase() === first.address.toLowerCase() && Number(BigInt(firstReceipt.blockNumber)) === first.block, "one creation exists, under the hash saved before anything was submitted, and the checkpoint now records it confirmed with its address and block");
    ok((await nonceOf(deployerAddress)) === 1 && (await block()) === blockBefore + 1 && pinned() === null && !existsSync(join(networkRoot, "mainnet/libraries-deploy.json")), "the deployer's nonce advanced by exactly one: one submission, one creation; the manifest pins nothing for chain 1 and no audit file exists");
    if (!first || !firstReceipt) return;

    // The registry the record will name: a real GatewayRegistry, from the artifact that run built.
    const registryArtifact = JSON.parse(readFileSync(join(work, "out/GatewayRegistry.sol/GatewayRegistry.json"), "utf8"));
    const registryArgs = AbiCoder.defaultAbiCoder().encode(["uint256", "uint256", "uint256", "address"], [10n ** 15n, 300n, 270n, REGISTRY_CREATOR]);
    const registryRaw = await new Wallet(ANVIL_KEY_2).signTransaction({ type: 2, chainId: 1, nonce: 0, gasLimit: 2_000_000n, maxFeePerGas: 10n ** 10n, maxPriorityFeePerGas: 10n ** 9n, to: null, data: registryArtifact.bytecode.object + registryArgs.slice(2) });
    const registryTx = await rpc(url, "eth_sendRawTransaction", [registryRaw]);
    const registryReceipt = await minedReceipt(url, registryTx);
    ok(BigInt(registryReceipt.status) === 1n && registryReceipt.contractAddress.toLowerCase() === REGISTRY.toLowerCase() && (await nonceOf(deployerAddress)) === 1, `a real GatewayRegistry is created at ${REGISTRY} by another account; the deployer's nonce is untouched`);

    // A checkpoint that does not verify is a refusal, never a second creation of the same library.
    const tampered = async (name, pattern, change) => {
      const changed = JSON.parse(checkpointBytes);
      change(changed);
      writeFileSync(checkpointPath, JSON.stringify(changed, null, 2) + "\n");
      const nonce = await nonceOf(deployerAddress);
      await refused(name, pattern, libraryStage);
      ok((await nonceOf(deployerAddress)) === nonce && pinned() === null && existsSync(checkpointPath), "  and nothing was created, pinned or removed");
    };
    const malformed = /is not a checkpoint of this network's library deploy, so nothing was sent/;
    const unverified = /does not verify on chain 1, so nothing was signed or sent/;
    const flipped = first.raw.slice(0, -2) + (first.raw.endsWith("00") ? "01" : "00");
    await tampered("a checkpoint that names another chain", new RegExp(`${malformed.source}[\\s\\S]*chainId must be 1`), (c) => { c.chainId = 11155111; });
    await tampered("a checkpoint whose address is not the one its transaction created", new RegExp(`${unverified.source}[\\s\\S]*PoseidonT2: the checkpoint names 0x[0-9a-fA-F]{40}, but 0x[0-9a-f]{64} created 0x`), (c) => { c.creations[0].address = NOT_A_REGISTRY; });
    await tampered("a checkpoint whose block is not the transaction's", new RegExp(`${unverified.source}[\\s\\S]*names block 99, but`), (c) => { c.creations[0].block = 99; });
    await tampered("a checkpoint whose hash is not the hash of its signed bytes", new RegExp(`${malformed.source}[\\s\\S]*creations\\[0\\]\\.raw hashes to 0x[0-9a-f]{64}, not to the entry's hash`), (c) => { c.creations[0].hash = "0x" + "ab".repeat(32); });
    await tampered("a checkpoint whose signed bytes were edited", new RegExp(`${malformed.source}[\\s\\S]*creations\\[0\\]\\.raw `), (c) => { c.creations[0].raw = flipped; });
    await tampered("a checkpoint whose nonce is not the signed transaction's", new RegExp(`${malformed.source}[\\s\\S]*creations\\[0\\]\\.raw carries nonce 0, not the entry's`), (c) => { c.creations[0].nonce = 5; });
    await tampered("a checkpoint that passes off another contract's creation as the library", new RegExp(`${unverified.source}[\\s\\S]*PoseidonT2: the code at 0x[0-9a-fA-F]{40} `), (c) => { Object.assign(c.creations[0], { deployer: REGISTRY_CREATOR, nonce: 0, hash: registryTx, raw: registryRaw, address: REGISTRY, block: Number(BigInt(registryReceipt.blockNumber)) }); });
    await tampered("a checkpoint that lists the second library first", new RegExp(`${malformed.source}[\\s\\S]*created in that order`), (c) => { c.creations[0].name = "PoseidonT3"; });
    // A checkpoint other users can read or write is refused as it is found, whatever it says.
    writeFileSync(checkpointPath, checkpointBytes);
    for (const mode of [0o640, 0o604, 0o620, 0o644]) {
      chmodSync(checkpointPath, mode);
      await refused(`a checkpoint with mode 0${mode.toString(8)}`, new RegExp(`libraries-checkpoint\\.json is accessible to group or others \\(mode 0${mode.toString(8)}\\)[\\s\\S]*chmod 600[\\s\\S]*Nothing was sent`), libraryStage);
    }
    chmodSync(checkpointPath, 0o600);
    writeFileSync(checkpointPath, "{ not json");
    await refused("a checkpoint that is not JSON", /libraries-checkpoint\.json: [\s\S]*nothing was sent now/, libraryStage);
    // A creation the checkpoint only saw signed is adopted from its receipt. Shown on a fork of
    // this chain, which reconciles like the real run and writes nothing.
    const signedOnly = JSON.stringify({ ...checkpoint, creations: [{ ...first, status: "signed", address: null, block: null }] }, null, 2) + "\n";
    writeFileSync(checkpointPath, signedOnly);
    const forked = deploy([...mainnet, "--deploy-libraries", "--fork"]);
    ok(forked.status === 0 && forked.out.includes("PoseidonT2 adopted from") && forked.out.includes(first.address) && /the earlier run signed it and never saw it mined/.test(forked.out) && /PoseidonT3 created at 0x/.test(forked.out) && !/PoseidonT2 created at/.test(forked.out) && readFileSync(checkpointPath, "utf8") === signedOnly && (await nonceOf(deployerAddress)) === 1, `a fork rehearsal adopts a creation the checkpoint only saw signed, creates the other on the fork, and leaves the checkpoint as it was${forked.status === 0 ? "" : `\n${forked.out}`}`);
    writeFileSync(checkpointPath, checkpointBytes);

    // The same command again, through a node that takes the second creation and whose answer
    // never arrives. Until the hash was written before the submission, this left a mined
    // creation that no file named, and the next run paid for a third.
    const proxy = await startDroppingProxy(url);
    const blockBeforeSecond = await block();
    const lost = await deployAsync(["--network", "mainnet", "--rpc-url", proxy.url, "--deploy-libraries", "--broadcast"]);
    proxy.close();
    ok(lost.status === 1 && proxy.submissions === 1 && lost.out.includes("PoseidonT2 adopted from") && lost.out.includes(`${first.address} (tx ${first.hash}, block ${first.block})`) && !/PoseidonT2 created at/.test(lost.out) && !/submitting the same signed bytes/.test(lost.out), `through the dropping proxy the run adopts PoseidonT2 from the checkpoint, submits one transaction, and fails (status ${lost.status}, ${proxy.submissions} submission)${lost.status === 1 ? "" : `\n${lost.out}`}`);
    ok(/PoseidonT3: the node did not confirm that it took 0x[0-9a-f]{64}/.test(lost.out) && /It may have taken it/.test(lost.out) && /run the same command again/.test(lost.out) && !/PoseidonT3 created at/.test(lost.out), "the failure says the answer was lost, that the node may have taken the creation, and to run the same command again");
    const afterLoss = existsSync(checkpointPath) ? readCheckpoint() : { creations: [] };
    const second = afterLoss.creations[1];
    ok(afterLoss.creations.length === 2 && afterLoss.creations[0].status === "confirmed" && afterLoss.creations[0].hash === first.hash && second?.name === "PoseidonT3" && second.status === "signed" && second.nonce === 1 && second.deployer === deployerAddress && second.address === null && Transaction.from(second.raw).hash === second.hash && lost.out.includes(second.hash), "the checkpoint already held PoseidonT3's hash and signed bytes when the answer was lost");
    if (!second) return;
    const secondReceipt = await minedReceipt(url, second.hash);
    ok(secondReceipt && BigInt(secondReceipt.status) === 1n && (await nonceOf(deployerAddress)) === 2 && (await block()) === blockBeforeSecond + 1 && pinned() === null, "the node had taken it: the creation is mined under the saved hash, and the manifest still pins nothing");

    // The same command once more, straight to the chain, and stopped once more: after the audit
    // file is written and before the manifest is pinned.
    const auditPath = join(networkRoot, "mainnet/libraries-deploy.json");
    const finishing = deploy(libraryStage, {}, [stopAfterAuditPath]);
    ok(finishing.signal === "SIGKILL" && finishing.out.includes("PoseidonT2 adopted from") && finishing.out.includes("PoseidonT3 adopted from") && finishing.out.includes(`(tx ${second.hash}, block ${Number(BigInt(secondReceipt.blockNumber))}), code matches the pinned manifest; the earlier run signed it and never saw it mined`) && !/created at/.test(finishing.out) && !/submitting the same signed bytes/.test(finishing.out), `the rerun finds PoseidonT3's receipt by the saved hash and adopts it: it signs nothing and submits nothing (it is killed once the audit file is written: signal ${finishing.signal})${finishing.signal === "SIGKILL" ? "" : `\n${finishing.out}`}`);
    if (finishing.signal !== "SIGKILL") return;
    const auditBytes = existsSync(auditPath) ? readFileSync(auditPath, "utf8") : "";
    const finalCheckpointBytes = existsSync(checkpointPath) ? readFileSync(checkpointPath, "utf8") : "";
    ok(auditBytes !== "" && JSON.parse(auditBytes).transactions.map((tx) => tx.hash).join() === `${first.hash},${second.hash}` && pinned() === null && finalCheckpointBytes !== "" && JSON.parse(finalCheckpointBytes).creations.every((creation) => creation.status === "confirmed") && leftovers().length === 0, "the audit file is written first: it records both creations while the manifest pins nothing and the checkpoint is still there");

    const libraries = deploy(libraryStage);
    ok(libraries.status === 0, `--deploy-libraries --broadcast, run again, succeeds${libraries.status === 0 ? "" : `\n${libraries.out}`}`);
    if (libraries.status !== 0) return;
    ok(/libraries-deploy\.json already records these two creations/.test(libraries.out) && readFileSync(auditPath, "utf8") === auditBytes && pinned() !== null && !/created at/.test(libraries.out), "the run after the kill keeps the audit file as it is and pins the manifest from the verified checkpoint");
    ok((await nonceOf(deployerAddress)) === 2 && (await block()) === blockBeforeSecond + 1, "the chain holds exactly two library creations from the deployer, not three");
    ok(!existsSync(checkpointPath) && leftovers().length === 0, "the checkpoint is removed once the pair is pinned");

    // The pair is pinned and a checkpoint is still on disk: a run that stopped after the pin and
    // before the removal. It used to be a dead end ("already pins"), with the file left behind.
    const pinnedManifestBytes = readFileSync(manifestPath, "utf8");
    writeFileSync(checkpointPath, finalCheckpointBytes, { mode: 0o600 });
    const leftOver = deploy(libraryStage);
    ok(leftOver.status === 0 && /already pins the Poseidon libraries for chain 1\. .*libraries-checkpoint\.json was left over[\s\S]*agrees with the pinned pair on chain and is removed/.test(leftOver.out) && !existsSync(checkpointPath) && readFileSync(manifestPath, "utf8") === pinnedManifestBytes && readFileSync(auditPath, "utf8") === auditBytes && (await nonceOf(deployerAddress)) === 2, `a checkpoint left beside a pinned pair is checked against it and removed; nothing else changes${leftOver.status === 0 ? "" : `\n${leftOver.out}`}`);
    const disagreeing = JSON.parse(finalCheckpointBytes);
    Object.assign(disagreeing.creations[0], { deployer: REGISTRY_CREATOR, nonce: 0, hash: registryTx, raw: registryRaw, address: REGISTRY, block: Number(BigInt(registryReceipt.blockNumber)) });
    writeFileSync(checkpointPath, JSON.stringify(disagreeing, null, 2) + "\n", { mode: 0o600 });
    await refused("a checkpoint left beside a pinned pair that does not agree with it", /already pins the Poseidon libraries for chain 1, and .*libraries-checkpoint\.json is still on disk and does not agree with that pair, so nothing was changed/, libraryStage);
    ok(existsSync(checkpointPath) && readFileSync(manifestPath, "utf8") === pinnedManifestBytes, "  and both files are left as they were");
    // The same state without an audit file (a tree pinned by the old order): the audit file is
    // written from the verified checkpoint before the checkpoint goes.
    rmSync(auditPath);
    writeFileSync(checkpointPath, finalCheckpointBytes);
    const rebuilt = deploy(libraryStage);
    const rebuiltAudit = existsSync(auditPath) ? JSON.parse(readFileSync(auditPath, "utf8")) : {};
    ok(rebuilt.status === 0 && rebuiltAudit.transactions?.map((tx) => tx.hash).join() === `${first.hash},${second.hash}` && /after the manifest already pinned the pair/.test(rebuiltAudit.note || "") && !existsSync(checkpointPath), `with the pair pinned and no audit file, the audit file is written from the verified checkpoint before the checkpoint is removed${rebuilt.status === 0 ? "" : `\n${rebuilt.out}`}`);
    writeFileSync(auditPath, auditBytes);
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    const pair = libraryAddressesFor(manifest, 1);
    ok(pair !== null && JSON.stringify(libraryAddressesFor(manifest, 11155111)) === JSON.stringify(libraryAddressesFor(JSON.parse(committedManifest), 11155111)) && manifest.schemaVersion === 1, "the pair is pinned under chain 1, Sepolia's pair is untouched, the manifest is still schemaVersion 1");
    ok(JSON.stringify(manifest.contracts) === JSON.stringify(JSON.parse(committedManifest).contracts) && JSON.stringify(manifest.libraries) === JSON.stringify(JSON.parse(committedManifest).libraries), "no bytecode identity changed");
    const libraryAudit = JSON.parse(readFileSync(join(networkRoot, "mainnet/libraries-deploy.json"), "utf8"));
    ok(pair.PoseidonT2.toLowerCase() === first.address.toLowerCase() && pair.PoseidonT3.toLowerCase() === secondReceipt.contractAddress.toLowerCase() && libraryAudit.transactions[0].hash === first.hash && libraryAudit.transactions[0].block === first.block && libraryAudit.transactions[1].hash === second.hash && /PoseidonT2 and PoseidonT3 came from an earlier run/.test(libraryAudit.note || "") && /^[0-9a-f]{64}$/.test(libraryAudit.launchApprovalSha256 || ""), "the pinned pair is the two adopted creations; the audit file lists both under their saved hashes, says they were adopted, and carries the approval's hash");
    const libraryGas = libraryAudit.transactions.reduce((sum, tx) => sum + BigInt(tx.gasUsed), 0n);
    ok(libraryAudit.chainId === 1 && libraryAudit.transactions.map((tx) => tx.contract).join() === "PoseidonT2,PoseidonT3" && libraryAudit.transactions.every((tx) => tx.address === pair[tx.contract] && /^0x[0-9a-f]{64}$/.test(tx.hash)), "libraries-deploy.json records the chain, both creations and their transactions");
    for (const tx of libraryAudit.transactions) {
      const receipt = await rpc(url, "eth_getTransactionReceipt", [tx.hash]);
      ok(BigInt(receipt.status) === 1n && BigInt(receipt.gasUsed) === BigInt(tx.gasUsed) && (await rpc(url, "eth_getCode", [tx.address, "latest"])).length > 2, `${tx.contract}: ${tx.gasUsed} gas, code at ${tx.address}`);
    }
    ok(libraryGas > 0n && libraryGas <= LIBRARY_GAS, `both libraries used ${libraryGas} gas, inside the ${LIBRARY_GAS} library budget`);
    await refused("a second library deploy for a chain that already has its pair", /already pins the Poseidon libraries for chain 1/, [...mainnet, "--deploy-libraries", "--broadcast"]);

    console.log("the four contracts on chain id 1:");
    // A pinned pair is held to the manifest's hashes before the spend, not only to "has code":
    // the contracts link whatever sits at those addresses, and the read-back that would notice
    // runs after the four creations are paid for.
    await refused("the contracts are still not approved", /covers libraries and not the contracts stage/, full);
    approve(["libraries", "contracts"]);
    for (const [what, address] of [["an address that holds other code", NOT_A_REGISTRY], ["an address with no code", NO_CODE]]) {
      const wrongManifestPath = join(work, "wrong-libraries.json");
      writeFileSync(wrongManifestPath, JSON.stringify({ ...manifest, libraryAddresses: { ...manifest.libraryAddresses, 1: { ...pair, PoseidonT2: address } } }));
      await refused(`PoseidonT2 pinned at ${what}`, /library PoseidonT2 at 0x[0-9a-fA-F]{40}: /, [...full, "--bytecode-manifest", wrongManifestPath]);
    }
    await refused("a GatewayRegistry address with no code on this chain", /has no code on chain 1/, [...full, "--gateway-registry", NO_CODE]);
    // Code is not enough: the Elder reads isStaked(address) and takes a bool. Each of these has
    // code, and each passed until the answer was asked for.
    for (const [what, address, pattern] of [
      ["a contract that answers every call with nothing (this file's old stand-in)", NOT_A_REGISTRY, /answered with no data/],
      ["a contract that answers with a word that is no bool", ANSWERS_TWO, /answered with a word that is not 0 or 1/],
      ["a contract that reverts", REVERTS, /reverted or could not be called/],
      ["a real contract of this deploy that is not a registry (PoseidonT2)", pair.PoseidonT2, /reverted or could not be called|answered with/],
    ]) {
      const out = await refused(`${what} in the registry field`, new RegExp(`GatewayRegistry ${address}: isStaked\\(address\\) (${pattern.source})[\\s\\S]*Nothing was sent`, "i"), [...full, "--gateway-registry", address]);
      ok(/Elder admission is "stake"/.test(out), "  the refusal says why the call matters: the template admits Elders by stake");
    }
    await refused("no --record-rpc-url: the deploy RPC is not assumed to be public", /--record-rpc-url is required on chain 1/, [...mainnet, "--broadcast", "--record-template", templatePath]);
    await refused("the deploy RPC named as the record's RPC is caught before the broadcast", /nothing was sent[\s\S]*rpcUrl/, [...mainnet, "--broadcast", "--record-template", templatePath, "--record-rpc-url", url]);
    // The record's endpoints are asked before the spend: until then only the deploy RPC was, and
    // these two would have been written into the public record as they are.
    const withRecordRpc = (list) => [...mainnet, "--broadcast", "--record-template", templatePath, "--record-rpc-url", list];
    await refused("a record endpoint on another chain, as a fallback", /nothing was sent[\s\S]*record endpoint 2 \(https:\/\/sepolia\.example\.test\) reports chain id 11155111; this network is on chain 1/, withRecordRpc(`${RECORD_RPC},${SEPOLIA_RPC}`));
    await refused("a record endpoint on another chain, alone", /nothing was sent[\s\S]*record endpoint 1 \(https:\/\/sepolia\.example\.test\) reports chain id 11155111/, withRecordRpc(SEPOLIA_RPC));
    const dead = await refused("a record endpoint that does not answer", /nothing was sent[\s\S]*record endpoint 2 \(https:\/\/dead\.example\.test\/\[redacted\]\) did not answer eth_chainId/, withRecordRpc(`${RECORD_RPC},${DEAD_RPC}`));
    ok(!dead.includes(KEY_IN_PATH) && !/apikey|\/v2\//.test(dead), "the refusal prints that endpoint's origin and neither its path nor its query");
    await refused("a record endpoint this machine cannot reach at all", /nothing was sent[\s\S]*record endpoint 1 \(https:\/\/unrouted\.example\.test\) did not answer eth_chainId/, withRecordRpc("https://unrouted.example.test"));
    await refused("no record template: nothing is seeded from the Sepolia record", /has no record to build on/, [...mainnet, "--broadcast", "--record-rpc-url", RECORD_RPC]);
    await refused("a template written for another network", /network must be "mainnet"/, [...mainnet, "--broadcast", "--record-rpc-url", RECORD_RPC, "--record-template", join(networkRoot, "sepolia-copy/deployment.json")]);

    // ---- the four creations, interrupted (#517) ----
    // Each case starts from the same chain (a snapshot, reverted afterwards) and the same network
    // directory, and is held to the same end: four creations, four nonces, four creations' gas.
    console.log("the four contracts, interrupted and run again:");
    const CONTRACTS = ["RateCommitmentHasher", "WithdrawGroth16Verifier", "WithdrawVerifier", "StakedReputationSet"];
    const mainnetDir = join(networkRoot, "mainnet");
    const contractCheckpointPath = join(mainnetDir, "contracts-checkpoint.json");
    const contractAuditPath = join(mainnetDir, "contracts-deploy.json");
    const recordPath = join(mainnetDir, "deployment.json");
    const contractCheckpoint = () => JSON.parse(readFileSync(contractCheckpointPath, "utf8"));
    const balanceOf = async (address) => BigInt(await rpc(url, "eth_getBalance", [address, "latest"]));
    const through = (rpcUrl) => ["--network", "mainnet", "--rpc-url", rpcUrl, "--broadcast", "--record-template", templatePath, "--record-rpc-url", RECORD_RPC];
    const preload = (name, source) => { const path = join(work, name); writeFileSync(path, source); return path; };
    const stopSigned = (n) => preload(`stop-contract-${n}.mjs`, stopWhen(`creations.length === ${n} && creations[${n - 1}].status === "signed"`, "contracts-checkpoint.json"));
    const interrupted = async (run) => {
      const snapshot = await rpc(url, "evm_snapshot");
      const start = { nonce: await nonceOf(deployerAddress), block: await block(), balance: await balanceOf(deployerAddress) };
      try { await run(start); } finally {
        await rpc(url, "evm_revert", [snapshot]);
        for (const path of [contractCheckpointPath, contractAuditPath, recordPath]) rmSync(path, { force: true });
      }
    };
    // What a finished deploy must look like however often it was stopped. `saved` are the entries
    // an earlier run left: they must be the creations that are recorded.
    const finishedOnce = async (what, run, start, saved) => {
      ok(run.status === 0, `${what}: the same command again finishes the deploy${run.status === 0 ? "" : `\n${run.out}`}`);
      if (run.status !== 0) return;
      const { transactions, note, deployer } = JSON.parse(readFileSync(contractAuditPath, "utf8"));
      const receipts = await Promise.all(transactions.map(({ hash }) => rpc(url, "eth_getTransactionReceipt", [hash])));
      const paid = receipts.reduce((sum, receipt) => sum + BigInt(receipt.gasUsed) * BigInt(receipt.effectiveGasPrice), 0n);
      ok(transactions.map(({ contract }) => contract).join() === CONTRACTS.join() && receipts.every((receipt, i) => BigInt(receipt.status) === 1n && receipt.contractAddress.toLowerCase() === transactions[i].address.toLowerCase()) && saved.every(({ hash }, i) => transactions[i].hash === hash) && deployer === deployerAddress, "  the audit file lists the four creations, the ones saved before the interruption among them");
      ok((await nonceOf(deployerAddress)) === start.nonce + 4 && (await block()) === start.block + 4 && start.balance - (await balanceOf(deployerAddress)) === paid, "  exactly four transactions left the deployer and it paid the gas of exactly four creations: none twice");
      const finished = JSON.parse(readFileSync(recordPath, "utf8"));
      ok(finished.admission.roots.staked.contract === transactions[3].address && (await validatePublicStakeOnchain(finished, { rpcUrl: url, bytecodeManifest: manifest })).ok && !existsSync(contractCheckpointPath) && leftovers().length === 0 && /came from an earlier run of this deploy that stopped/.test(note || ""), "  the record names that set and passes the on-chain preflight, the audit file says the deploy was resumed, and the checkpoint is gone");
    };

    for (const n of [1, 2, 3, 4]) {
      const name = CONTRACTS[n - 1];
      await interrupted(async (start) => {
        const dropping = await startDroppingProxy(url, { nth: n });
        const lost = await deployAsync(through(dropping.url));
        dropping.close();
        const saved = existsSync(contractCheckpointPath) ? contractCheckpoint().creations : [];
        const last = saved[n - 1];
        ok(Boolean(last) && lost.status === 1 && dropping.submissions === n && new RegExp(`${name}: the node did not confirm that it took 0x[0-9a-f]{64}[\\s\\S]*run the same command again`).test(lost.out) && !existsSync(recordPath) && !existsSync(contractAuditPath), `the answer to creation ${n} of 4 (${name}) is dropped: the run fails, says so, and writes no record (status ${lost.status}, ${dropping.submissions} submissions)${lost.status === 1 && last ? "" : `\n${lost.out}`}`);
        if (!last) return;
        const mined = await minedReceipt(url, last.hash);
        ok(saved.length === n && last.name === name && last.status === "signed" && last.nonce === start.nonce + n - 1 && last.block === null && Transaction.from(last.raw).hash === last.hash && saved.slice(0, -1).every(({ status }) => status === "confirmed") && (statSync(contractCheckpointPath).mode & 0o777) === 0o600 && mined?.contractAddress.toLowerCase() === last.address.toLowerCase() && (await nonceOf(deployerAddress)) === start.nonce + n, "  the checkpoint already held its hash, nonce, address and signed bytes, owner-only, and the chain had mined it at that address");
        const rerun = deploy(full);
        ok(CONTRACTS.every((contract, i) => rerun.out.includes(`${contract} adopted from`) === (i < n) && rerun.out.includes(`${contract} created at`) === (i >= n)) && !/submitting the same signed bytes/.test(rerun.out), `  the rerun adopts ${n} and creates ${4 - n}`);
        await finishedOnce(`the answer to ${name} was dropped`, rerun, start, saved);
      });
    }
    for (const n of [1, 3]) {
      const name = CONTRACTS[n - 1];
      await interrupted(async (start) => {
        const losing = await startDroppingProxy(url, { nth: n, deliver: false });
        const lost = await deployAsync(through(losing.url));
        losing.close();
        const saved = existsSync(contractCheckpointPath) ? contractCheckpoint().creations : [];
        ok(lost.status === 1 && saved.length === n && saved[n - 1].status === "signed" && (await nonceOf(deployerAddress)) === start.nonce + n - 1, `creation ${n} of 4 (${name}) is lost on its way to the node: it is in the checkpoint and not on the chain`);
        const rerun = deploy(full);
        ok(rerun.out.includes(`${name}: the chain never got ${saved[n - 1]?.hash}`) && /submitting the same signed bytes again/.test(rerun.out), "  the rerun submits the saved bytes, under the saved hash");
        await finishedOnce(`${name} never reached the node`, rerun, start, saved);
      });
    }

    // Killed between signature and submission, then everything that must not finish it.
    await interrupted(async (start) => {
      const killed = deploy(full, {}, [stopSigned(3)]);
      ok(killed.signal === "SIGKILL" && existsSync(contractCheckpointPath) && (await nonceOf(deployerAddress)) === start.nonce + 2, `the run is killed once WithdrawVerifier is signed and written down, before it is submitted (signal ${killed.signal})${killed.signal === "SIGKILL" ? "" : `\n${killed.out}`}`);
      if (killed.signal !== "SIGKILL") return;
      const bytes = readFileSync(contractCheckpointPath, "utf8");
      const saved = JSON.parse(bytes).creations;
      const unchanged = async (what) => ok(readFileSync(contractCheckpointPath, "utf8") === bytes && (await nonceOf(deployerAddress)) === start.nonce + 2 && !existsSync(recordPath), `  and ${what} left the checkpoint, the nonce and the record as they were`);
      await refused("an unfinished deploy with another deployer's key", /holds creations signed by 0x[0-9a-fA-F]{40}, and the key given is 0x[0-9a-fA-F]{40}'s[\s\S]*Nothing was signed or sent/, full, { SHADE_TREE_DEPLOYER_KEY: ANVIL_KEY_3 });
      await unchanged("that");
      await refused("--from-broadcast over an unfinished deploy", /contracts-checkpoint\.json is on disk: a deploy of this network is not finished/, [...mainnet, "--from-broadcast", join(work, "no-such-run.json"), "--record-rpc-url", RECORD_RPC]);
      await unchanged("that");
      const blocked = deploy(full, {}, [failSyncPath]);
      ok(blocked.status === 1 && /EIO: i\/o error/.test(blocked.out) && blocked.out.includes(`the chain never got ${saved[2].hash}`), "a rerun that cannot make the checkpoint durable itself does not submit the saved bytes");
      await unchanged("that");
      chmodSync(contractCheckpointPath, 0o644);
      await refused("a checkpoint other users can read", /contracts-checkpoint\.json is accessible to group or others[\s\S]*Nothing was sent/, full);
      chmodSync(contractCheckpointPath, 0o700);
      await refused("a checkpoint with an owner-only mode that is not 0600", /contracts-checkpoint\.json has mode 0700[\s\S]*Nothing was sent/, full);
      chmodSync(contractCheckpointPath, 0o600);
      const movedCheckpoint = join(work, "moved-checkpoint.json");
      renameSync(contractCheckpointPath, movedCheckpoint);
      for (const [what, leadsTo] of [["the real checkpoint, mode 0600", movedCheckpoint], ["nothing", join(work, "no-such-checkpoint.json")]]) {
        symlinkSync(leadsTo, contractCheckpointPath);
        await refused(`a checkpoint that is a symbolic link to ${what}`, /contracts-checkpoint\.json is a symbolic link[\s\S]*Nothing was sent/, full);
        unlinkSync(contractCheckpointPath);
      }
      renameSync(movedCheckpoint, contractCheckpointPath);
      await unchanged("that");
      writeFileSync(contractCheckpointPath, JSON.stringify({ ...JSON.parse(bytes), creations: saved.map((entry, i) => (i === 2 ? { ...entry, address: NOT_A_REGISTRY } : entry)) }));
      await refused("a checkpoint whose address was edited", /is not a checkpoint of this network's contract deploy, so nothing was sent[\s\S]*where this deployer and nonce create/, full);
      writeFileSync(contractCheckpointPath, bytes);
      const rehearsal = deploy([...mainnet, "--fork", "--record-template", templatePath, "--record-rpc-url", RECORD_RPC]);
      ok(rehearsal.status === 0 && /submitting the same signed bytes again/.test(rehearsal.out) && /StakedReputationSet created at/.test(rehearsal.out) && /fork rehearsal passed/.test(rehearsal.out), `--fork rehearses finishing the deploy from the checkpoint${rehearsal.status === 0 ? "" : `\n${rehearsal.out}`}`);
      await unchanged("the rehearsal");
      // What is left is what the deployer must be able to pay for, by name.
      const before = await balanceOf(deployerAddress);
      const price = BigInt(await rpc(url, "eth_gasPrice"));
      await rpc(url, "anvil_setBalance", [deployerAddress, "0x" + (Transaction.from(saved[2].raw).gasLimit * price).toString(16)]);
      await refused("a deployer that cannot pay for what is left", /the creations that are left \(WithdrawVerifier, StakedReputationSet\)/, full);
      await rpc(url, "anvil_setBalance", [deployerAddress, "0x" + before.toString(16)]);
      // The saved nonce goes to something else: the saved creation can never be mined.
      const inner = await rpc(url, "evm_snapshot");
      await minedReceipt(url, await rpc(url, "eth_sendTransaction", [{ from: deployerAddress, to: deployerAddress, value: "0x0" }]));
      await refused("a saved creation whose nonce another transaction used", /WithdrawVerifier: transaction 0x[0-9a-f]{64} was signed with nonce \d+ and has no receipt[\s\S]*can never be mined/, full);
      await rpc(url, "evm_revert", [inner]);
      await finishedOnce("killed before WithdrawVerifier was submitted", deploy(full), start, saved);
    });

    // The set is mined and the economics file changes before the rerun: the same runtime hash,
    // another bond. Then the two stops of the finalisation.
    await interrupted(async (start) => {
      const killed = deploy(full, {}, [preload("stop-after-contract-audit.mjs", stopAfterWriting("contracts-deploy.json"))]);
      ok(killed.signal === "SIGKILL" && existsSync(contractAuditPath) && !existsSync(recordPath) && contractCheckpoint().creations.every(({ status }) => status === "confirmed"), `the run is killed once the audit file is written: no record, and the checkpoint holds four confirmed creations (signal ${killed.signal})`);
      if (killed.signal !== "SIGKILL") return;
      const saved = contractCheckpoint().creations;
      const economicsPath = join(mainnetDir, "economics.json");
      const economics = readFileSync(economicsPath, "utf8");
      const other = JSON.parse(economics);
      other.tiers = other.tiers.map((tier) => ({ ...tier, bondWei: `${tier.bondWei}0` }));
      writeFileSync(economicsPath, JSON.stringify(other));
      await refused("finishing it under another bond", /was started under other economics[\s\S]*Nothing was signed or sent/, full);
      writeFileSync(economicsPath, economics);
      const stopped = deploy(full, {}, [preload("stop-after-record.mjs", stopAfterWriting("deployment.json"))]);
      ok(stopped.signal === "SIGKILL" && !/created at/.test(stopped.out) && existsSync(recordPath) && existsSync(contractCheckpointPath), `the rerun creates nothing and is killed once the record is written, with the checkpoint still there (signal ${stopped.signal})`);
      if (stopped.signal !== "SIGKILL") return;
      const recordBytes = readFileSync(recordPath, "utf8");
      const last = deploy(full);
      ok(/this deploy is already recorded in/.test(last.out) && !/created at|adopted from/.test(last.out) && readFileSync(recordPath, "utf8") === recordBytes, "the next run finds the deploy recorded, removes the checkpoint and does not start a second set");
      await finishedOnce("killed twice while finishing", last, start, saved);
    });

    // Creations 1 to 3 carry nothing of the economics in their bytes; creation 4 carries them all.
    await interrupted(async (start) => {
      const killed = deploy(full, {}, [preload("stop-after-three.mjs", stopWhen('creations.length === 3 && creations[2].status === "confirmed"', "contracts-checkpoint.json"))]);
      ok(killed.signal === "SIGKILL" && contractCheckpoint().creations.length === 3 && (await nonceOf(deployerAddress)) === start.nonce + 3, `the run is killed with creations 1 to 3 confirmed and the set not signed (signal ${killed.signal})`);
      if (killed.signal !== "SIGKILL") return;
      const bytes = readFileSync(contractCheckpointPath, "utf8");
      const economicsPath = join(mainnetDir, "economics.json");
      const economics = readFileSync(economicsPath, "utf8");
      for (const [what, change] of [["another bond", (e) => { e.tiers = e.tiers.map((tier) => ({ ...tier, bondWei: `${tier.bondWei}0` })); }], ["another unbonding time", (e) => { e.unbondingSeconds += 60; }], ["a flag no contract carries", (e) => { e.sessionTickets = !e.sessionTickets; }]]) {
        const other = JSON.parse(economics);
        change(other);
        writeFileSync(economicsPath, JSON.stringify(other));
        await refused(`going on to creation 4 under ${what}`, /was started under other economics: economics\.json now has digest [0-9a-f]{64}[\s\S]*Nothing was signed or sent/, full);
        ok(readFileSync(contractCheckpointPath, "utf8") === bytes && (await nonceOf(deployerAddress)) === start.nonce + 3 && !existsSync(recordPath), "  and the checkpoint, the nonce and the record are as they were");
      }
      // The same values, written another way, are the same economics.
      writeFileSync(economicsPath, JSON.stringify(JSON.parse(economics), null, 4) + "\n");
      const rerun = deploy(full);
      writeFileSync(economicsPath, economics);
      await finishedOnce("the economics restored, in other formatting", rerun, start, JSON.parse(bytes).creations);
    });

    // A finished deploy, and the same command again. The record is the network's own pending
    // deployment.json, so no --record-template stands in the way of a second set.
    await interrupted(async (start) => {
      writeFileSync(recordPath, JSON.stringify(template("mainnet")));
      const plain = [...mainnet, "--broadcast", "--verify", "--record-rpc-url", RECORD_RPC];
      const killed = deploy(plain, {}, [preload("stop-after-removal.mjs", stopAfterRemoving("contracts-checkpoint.json"))]);
      const recordBytes = readFileSync(recordPath, "utf8");
      const first = JSON.parse(recordBytes).admission.roots.staked?.contract;
      ok(killed.signal === "SIGKILL" && Boolean(first) && !existsSync(contractCheckpointPath) && (await nonceOf(deployerAddress)) === start.nonce + 4, `--broadcast --verify with no --record-template is killed right after the checkpoint is removed, before it verifies (signal ${killed.signal})${first ? "" : `\n${killed.out}`}`);
      if (!first) return;
      const untouched = async () => ok((await nonceOf(deployerAddress)) === start.nonce + 4 && readFileSync(recordPath, "utf8") === recordBytes && !existsSync(contractCheckpointPath), "  and no second set was signed: the nonce and the record are as they were, and there is no checkpoint");
      await refused("the same command again", new RegExp(`already deployed: its record names the set ${first}[\\s\\S]*--redeploy ${first}[\\s\\S]*Nothing was sent`), plain);
      await untouched();
      await refused("--redeploy that names another set", /which --redeploy says to replace[\s\S]*Nothing was sent/, [...plain, "--redeploy", NOT_A_REGISTRY]);
      await untouched();
      const redeploy = [...mainnet, "--broadcast", "--record-rpc-url", RECORD_RPC, "--redeploy", first];
      const replaced = deploy(redeploy);
      const next = JSON.parse(readFileSync(recordPath, "utf8")).admission.roots.staked.contract;
      ok(replaced.status === 0 && next !== first && (await nonceOf(deployerAddress)) === start.nonce + 8, `--redeploy with the recorded set's address creates one new set and records it${replaced.status === 0 ? "" : `\n${replaced.out}`}`);
      await refused("the same --redeploy command again", new RegExp(`names the set ${next}[\\s\\S]*not ${first}[\\s\\S]*that deploy is complete`), redeploy);
      ok((await nonceOf(deployerAddress)) === start.nonce + 8, "  and no third set was created");
    });

    // Two runs at once. The first is held in the middle of creation 1 by its RPC.
    await interrupted(async (start) => {
      const holding = await startHoldingProxy(url);
      let holder = null;
      const first = deployAsync(through(holding.url), {}, (child) => { holder = child; });
      const reached = await Promise.race([holding.held, first.then(() => false)]);
      const bytes = reached ? readFileSync(contractCheckpointPath, "utf8") : "";
      ok(reached, "a first run has signed creation 1 and waits for its RPC");
      if (reached) {
        const busy = /another deploy-contracts run of this network is in progress[\s\S]*Nothing was sent/;
        await refused("a second --broadcast meanwhile", busy, full);
        await refused("--from-broadcast meanwhile", busy, [...mainnet, "--from-broadcast", join(work, "no-such-run.json"), "--record-rpc-url", RECORD_RPC]);
        await refused("the library stage meanwhile", busy, libraryStage);
        ok(readFileSync(contractCheckpointPath, "utf8") === bytes && (await nonceOf(deployerAddress)) === start.nonce, "  and the first run's checkpoint is as it wrote it, with nothing sent");
      }
      holder.kill("SIGKILL");
      const ended = await first;
      holding.close();
      if (!reached) { ok(false, `the first run ended early\n${ended.out}`); return; }
      ok(ended.signal === "SIGKILL" && readdirSync(mainnetDir).every((name) => !/lock/.test(name)), "the first run is killed with SIGKILL and leaves no lock file");
      await finishedOnce("a killed run holds no lock", deploy(full), start, JSON.parse(bytes).creations);
    });
    await interrupted(async (start) => {
      const runs = await Promise.all([deployAsync(full), deployAsync(full)]);
      const [won, lost] = [runs.filter(({ status }) => status === 0), runs.filter(({ status }) => status === 1)];
      ok(won.length === 1 && lost.length === 1 && /another deploy-contracts run of this network is in progress/.test(lost[0].out), `two --broadcast runs started together: one deploys, the other is refused (statuses ${runs.map(({ status }) => status).join(", ")})${won.length === 1 ? "" : `\n${runs.map(({ out }) => out).join("\n---\n")}`}`);
      ok((await nonceOf(deployerAddress)) === start.nonce + 4 && existsSync(recordPath) && !existsSync(contractCheckpointPath), "  and exactly four creations left the deployer");
    });

    const sent = deploy(full);
    ok(sent.status === 0, `--broadcast succeeds${sent.status === 0 ? "" : `\n${sent.out}`}`);
    if (sent.status !== 0) return;
    ok(/on chain 1\b/.test(sent.out) && /read back OK: 0x/.test(sent.out) && !/[Ss]epolia/.test(sent.out), "the run names chain 1, reads every value back, and never mentions Sepolia");
    ok(sent.out.includes(`registry ${REGISTRY} answers isStaked(address) as the Elder reads it`) && sent.out.indexOf("answers isStaked(address)") < sent.out.indexOf("deployer 0x") && /launch approval: .*covers the contracts stage/.test(sent.out) && /independent verifier statement is "pending"/.test(sent.out), "the real GatewayRegistry answered the Elder's read before the deployer was looked at, and the run names its approval and the verifier statement's status");
    ok(/the record's endpoint answers with chain id 1/.test(sent.out) && /read back OK through the record's endpoint/.test(sent.out) && sent.out.indexOf("read back OK through the record's endpoint") < sent.out.indexOf("wrote "), "the record's own endpoint was asked for its chain and read through before the record was written");
    const record = JSON.parse(readFileSync(join(networkRoot, "mainnet/deployment.json"), "utf8"));
    const staked = record.admission.roots.staked;
    ok(record.network === "mainnet" && staked.chainId === 1 && staked.profile === "public-stake-v1" && staked.rpcUrl === RECORD_RPC && staked.rpcUrls.join() === RECORD_RPC, "the record is mainnet's: chain id 1 and the named public endpoint, not the deploy RPC");
    ok(record.elder.gatewayRegistry.toLowerCase() === REGISTRY.toLowerCase() && record.security.decisionRef === "selftest mainnet: security decision" && record.admission.operatorAuthorization.decisionRef === "selftest mainnet: operator authorization" && !/[Ss]epolia|staging rehearsal|Dan /.test(JSON.stringify({ ...record, artifacts: null, ratePolicy: null })), "registry, security block and authorization are the template's own, with no Sepolia or staging text");
    ok(validateClientRecord(record).ok && preflightRecord(record, { requireLive: false }).ok, "the record passes the client validator and the preflight shape check");
    const onchain = await validatePublicStakeOnchain(record, { rpcUrl: url, bytecodeManifest: manifest });
    ok(onchain.ok, `the on-chain preflight passes against chain 1 (${onchain.errors.map((e) => `${e.field}: ${e.problem}`).join("; ") || "no errors"})`);
    const elsewhere = await validatePublicStakeOnchain({ ...record, admission: { ...record.admission, roots: { ...record.admission.roots, staked: { ...staked, chainId: 11155111 } } } }, { rpcUrl: url, bytecodeManifest: manifest });
    ok(elsewhere.errors.some((e) => e.field === "onchain.chainId"), "the same contracts under a record that names Sepolia fail the on-chain chain check");
    const audit = JSON.parse(readFileSync(join(networkRoot, "mainnet/contracts-deploy.json"), "utf8"));
    ok(audit.chainId === 1 && audit.transactions.map((tx) => tx.contract).join() === "RateCommitmentHasher,WithdrawGroth16Verifier,WithdrawVerifier,StakedReputationSet", "contracts-deploy.json records chain 1 and the four creations");
    ok(/^[0-9a-f]{64}$/.test(audit.launchApprovalSha256 || "") && audit.launchApprovalSha256 !== libraryAudit.launchApprovalSha256, "and the hash of the approval it was sent under, which is not the one the libraries went out under");
    ok(!existsSync(join(work, "broadcast")) && !existsSync(contractCheckpointPath), "forge sent nothing (it wrote no broadcast file), and the checkpoint is gone");
    let contractGas = 0n;
    for (const tx of audit.transactions) contractGas += BigInt((await rpc(url, "eth_getTransactionReceipt", [tx.hash])).gasUsed);
    ok(contractGas <= DEPLOY_GAS && libraryGas + contractGas <= LIBRARY_GAS + DEPLOY_GAS, `the four contracts used ${contractGas} gas; all six creations used ${libraryGas + contractGas}, inside the ${LIBRARY_GAS + DEPLOY_GAS} the library gate requires`);
    const linked = await rpc(url, "eth_getCode", [staked.hasher, "latest"]);
    ok(linked.toLowerCase().includes(pair.PoseidonT2.slice(2).toLowerCase()) && linked.toLowerCase().includes(pair.PoseidonT3.slice(2).toLowerCase()), "the deployed hasher links the chain 1 library pair");

    // The same deploy sent by `forge script`, from another account. It is what --from-broadcast
    // records, and it is the reference for the creation bytes this script signs itself.
    console.log("recording an already-sent chain 1 deploy:");
    const economicsNow = JSON.parse(readFileSync(join(mainnetDir, "economics.json"), "utf8"));
    const extraTiers = economicsNow.tiers.filter(({ limit }) => limit !== 8);
    await rpc(url, "anvil_setBalance", [poor, "0x8ac7230489e80000"]);
    mkdirSync(join(ROOT, "cache"), { recursive: true });
    const forgeOut = join(ROOT, "cache", `deploy-selftest-${process.pid}.local.json`);
    const forge = spawnSync("forge", ["script", "contracts/script/DeployRegistry.s.sol:DeployRegistry", "--rpc-url", url, "--broadcast", "--slow", "--libraries", `contracts/PoseidonT2.sol:PoseidonT2:${pair.PoseidonT2}`, "--libraries", `contracts/PoseidonT3.sol:PoseidonT3:${pair.PoseidonT3}`], {
      cwd: ROOT, encoding: "utf8", timeout: 900_000,
      env: {
        ...env, SHADE_TREE_DEPLOYER_KEY: ANVIL_KEY_1, SHADE_TREE_PUBLIC_STAKE_PROFILE: "1", SHADE_TREE_EXPECTED_CHAIN_ID: "1",
        SHADE_TREE_DEPLOY_STAKED: "1", SHADE_TREE_DEPLOY_REGISTRY: "0", SHADE_TREE_GATEWAY_REGISTRY: REGISTRY, SHADE_TREE_DEPLOY_REAL_VERIFIER: "1",
        SHADE_TREE_BOND_WEI: economicsNow.tiers.find(({ limit }) => limit === 8).bondWei,
        SHADE_TREE_TIER_LIMITS: extraTiers.map(({ limit }) => limit).join(","), SHADE_TREE_TIER_BONDS_WEI: extraTiers.map(({ bondWei }) => bondWei).join(","),
        SHADE_TREE_UNBONDING: String(economicsNow.unbondingSeconds), SHADE_TREE_MIN_UNBONDING: "3720", SHADE_TREE_SLASH_REWARD_DIVISOR: String(economicsNow.slash.rewardDivisor),
        SHADE_TREE_DEPLOY_OUT: forgeOut, SHADE_TREE_RPC_URL: url,
      },
    });
    rmSync(forgeOut, { force: true });
    const runFile = join(work, "broadcast/DeployRegistry.s.sol/1/run-latest.json");
    ok(forge.status === 0 && existsSync(runFile), `forge script DeployRegistry.s.sol deploys the same four contracts from another account${forge.status === 0 ? "" : `\n${forge.stdout}${forge.stderr}`}`);
    if (forge.status !== 0) return;
    const forgeRun = JSON.parse(readFileSync(runFile, "utf8"));
    const forgeAt = (name) => forgeRun.transactions.find(({ contractName }) => contractName === name).contractAddress;
    const auditAt = (name) => audit.transactions.find(({ contract }) => contract === name).address;
    const inputOf = async (hash) => (await rpc(url, "eth_getTransactionByHash", [hash])).input.toLowerCase();
    for (const [i, { contract, hash }] of audit.transactions.entries()) {
      const [ours, theirs] = [await inputOf(hash), await inputOf(forgeRun.transactions[i].hash)];
      const [ourArgs, theirArgs] = [auditAt, forgeAt].map((at) => constructorArgs(contract, economicsNow, at).slice(2).toLowerCase());
      const code = ours.slice(0, ours.length - ourArgs.length);
      ok(forgeRun.transactions[i].contractName === contract && ours === code + ourArgs && theirs === code + theirArgs, `${contract}: the creation this script signs is byte for byte the one forge sends, apart from the addresses each deploy gave its own contracts`);
    }
    rmSync(approvalPath);
    await refused("recording a chain 1 deploy with no approval on file", noApproval, [...mainnet, "--from-broadcast", runFile, "--record-rpc-url", RECORD_RPC]);
    approve(["contracts"]);
    const recorded = deploy([...mainnet, "--from-broadcast", runFile, "--record-rpc-url", RECORD_RPC]);
    const again = recorded.status === 0 ? JSON.parse(readFileSync(join(networkRoot, "mainnet/deployment.json"), "utf8")) : null;
    const addressed = ({ contract, deployTx, deployBlock, hasher, withdrawVerifier, ...rest }) => ({ rest: JSON.stringify(rest), contract, deployTx, deployBlock, hasher, withdrawVerifier });
    const forged = recorded.status === 0 ? addressed(again.admission.roots.staked) : {};
    ok(recorded.status === 0 && forged.rest === addressed(staked).rest && forged.contract.toLowerCase() === forgeAt("StakedReputationSet").toLowerCase() && forged.deployTx === forgeRun.transactions[3].hash && forged.hasher.toLowerCase() === forgeAt("RateCommitmentHasher").toLowerCase() && forged.withdrawVerifier.toLowerCase() === forgeAt("WithdrawVerifier").toLowerCase(), `--from-broadcast records the deploy in forge's chain 1 file, with the same economics as the record above${recorded.status === 0 ? "" : `\n${recorded.out}`}`);
    // An endpoint on the right chain that does not hold this deploy (a provider that is not in
    // sync, a URL for another network with the same chain id): the chain id check passes, the
    // read-back does not, and the record on disk stays as it was.
    const recordBytes = readFileSync(join(networkRoot, "mainnet/deployment.json"), "utf8");
    const stale = await refused("a record endpoint on chain 1 that does not hold the deploy", /read-back through the record's own endpoints failed[\s\S]*record endpoint 2 \(https:\/\/empty\.example\.test\): [\s\S]*no record was written/, [...mainnet, "--from-broadcast", runFile, "--record-rpc-url", `${RECORD_RPC},${EMPTY_RPC}`]);
    ok(readFileSync(join(networkRoot, "mainnet/deployment.json"), "utf8") === recordBytes && !/record endpoint 1/.test(stale) && !/wrote /.test(stale), "the record was not rewritten, and the endpoint that does hold the deploy is not blamed");
    cpSync(runFile, join(work, "run-sepolia.json"));
    writeFileSync(join(work, "run-sepolia.json"), JSON.stringify({ ...JSON.parse(readFileSync(runFile, "utf8")), chain: 11155111 }));
    await refused("a broadcast file from another chain", /is a chain 11155111 run; this network is on chain 1/, [...mainnet, "--from-broadcast", join(work, "run-sepolia.json"), "--record-rpc-url", RECORD_RPC]);

    console.log("a fork of chain id 1 kept up for a command (--fork-out):");
    // No approval on file from here on: a fork needs none, and nothing below may send to `url`.
    rmSync(approvalPath);
    const tree = (dir) => readdirSync(dir, { recursive: true }).map(String).sort().filter((name) => statSync(join(dir, name)).isFile()).map((name) => `${name}:${readFileSync(join(dir, name), "utf8")}`).join("\n");
    const networkTree = tree(networkRoot);
    const manifestBytes = readFileSync(manifestPath, "utf8");
    const sourceSet = staked.contract;
    const sourceHead = await block();
    const sourceNonces = [await nonceOf(deployerAddress), await nonceOf(REGISTRY_CREATOR)];
    const probePath = join(work, "fork-probe.mjs");
    writeFileSync(probePath, FORK_PROBE);
    const forkOut = join(work, "fork-out");
    const source = await startCountingProxy(url);
    try {
      const forkArgs = ["--network", "mainnet", "--rpc-url", source.url, "--fork"];
      await refused("--fork-out inside the network directory", /is inside the network directory[\s\S]*a fork writes nothing there/, [...forkArgs, "--fork-out", join(networkRoot, "mainnet-fork"), "--", process.execPath, probePath]);
      await refused("--fork-out as the directory that holds the bytecode manifest", /holds the (network directory|bytecode manifest)[\s\S]*a fork writes nothing there/, [...forkArgs, "--fork-out", work, "--", process.execPath, probePath]);
      await refused("the fork-out flags with --broadcast", /--fork-out and a command after -- apply to --fork only/, [...mainnet, "--broadcast", "--record-rpc-url", RECORD_RPC, "--fork-out", forkOut, "--", process.execPath, probePath]);
      // A directory reached through a symbolic link is judged by where the link leads.
      const links = join(work, "links");
      mkdirSync(links);
      symlinkSync(join(networkRoot, "mainnet"), join(links, "to-network"));
      symlinkSync(links, join(work, "links-again"));
      await refused("--fork-out as a symbolic link to the network's directory", /is inside the network directory[\s\S]*a fork writes nothing there/, [...forkArgs, "--fork-out", join(links, "to-network"), "--", process.execPath, probePath]);
      await refused("--fork-out below such a link, reached through a second link", /is inside the network directory[\s\S]*a fork writes nothing there/, [...forkArgs, "--fork-out", join(work, "links-again", "to-network", "fork"), "--", process.execPath, probePath]);
      await refused("--fork-env with a name that can carry an endpoint", /--fork-env SHADE_TREE_RPC_URL: a variable that can name an endpoint, a key or a network is not handed to the command/, [...forkArgs, "--fork-out", forkOut, "--fork-env", "SHADE_TREE_RPC_URL", "--", process.execPath, probePath]);
      await refused("--fork-env with a key's name", /--fork-env SHADE_TREE_DEPLOYER_KEY: /, [...forkArgs, "--fork-out", forkOut, "--fork-env", "SHADE_TREE_DEPLOYER_KEY", "--", process.execPath, probePath]);
      ok(source.methods.size === 0 && !existsSync(forkOut) && tree(networkRoot) === networkTree, "each of those stopped before the source was asked anything and before anything was written");

      // The caller here is an operator who named the fork's source in SHADE_TREE_RPC_URL (no
      // --rpc-url) and has keys and other endpoints exported. None of it may reach the command.
      const CALLER = {
        SHADE_TREE_RPC_URL: source.url, SHADENET_RPC_URL: source.url, MAINNET_FORK_RPC_URL: source.url, ETH_RPC_URL: source.url,
        SHADE_TREE_DEPLOYER_KEY: ANVIL_KEY_1, SHADE_TREE_SMOKE_KEY: "0x" + "5e".repeat(32), SHADENET_REGISTER_KEY: "0x" + "5f".repeat(32),
        SHADE_TREE_NETWORK: "sepolia", SHADENET_RECORD: "/nowhere/deployment.json", SHADE_TREE_GROUP_CONTRACT: "0x" + "6a".repeat(20),
        SELFTEST_PASSED_ON: "named with --fork-env", SELFTEST_NOT_PASSED_ON: "not named",
      };
      const direct = ["--network", "mainnet", "--fork", "--fork-env", "SELFTEST_PASSED_ON"];
      const kept = await deployAsync([...direct, "--fork-out", forkOut, "--", process.execPath, probePath], CALLER);
      const forkUrl = (/the fork stays up at (http:\/\/127\.0\.0\.1:\d+) \(chain 1\)/.exec(kept.out) || [])[1];
      ok(kept.status === 0 && Boolean(forkUrl) && forkUrl !== url && forkUrl !== source.url && /fork rehearsal passed; nothing written under network\//.test(kept.out) && /smoke: register -> exit -> withdraw -> slash all passed/.test(kept.out) && /wrote the mainnet-fork record, contracts-deploy\.json and libraries\.json into /.test(kept.out), `with no launch approval on file the fork run deploys, passes the smoke, writes its record and keeps the fork up at a loopback URL of its own${kept.status === 0 ? "" : `\n${kept.out}`}`);
      const forkRecord = JSON.parse(readFileSync(join(forkOut, "deployment.json"), "utf8"));
      const forkStaked = forkRecord.admission.roots.staked;
      ok(forkRecord.network === "mainnet-fork" && forkStaked.chainId === 1 && forkStaked.rpcUrl === forkUrl && forkStaked.rpcUrls.join() === forkUrl && forkStaked.profile === "public-stake-v1", "the record in --fork-out is mainnet-fork: chain id 1, and its only endpoint is the fork");
      ok(JSON.stringify(forkStaked.tiers) === JSON.stringify(staked.tiers) && forkStaked.unbondingSeconds === staked.unbondingSeconds && forkStaked.slashRewardDivisor === staked.slashRewardDivisor && forkRecord.elder.gatewayRegistry.toLowerCase() === REGISTRY.toLowerCase() && forkRecord.security.decisionRef === record.security.decisionRef, "its economics, registry and security block are the ones a deploy of this network writes");
      ok(validateClientRecord(forkRecord).ok && !preflightRecord(forkRecord, { requireLive: false }).ok && preflightRecord(forkRecord, { requireLive: false }).errors.every((error) => /^admission\.roots\.staked\.rpcUrls?$/.test(error.field)), "the client validator accepts it; the fleet preflight refuses it, for its loopback endpoint and nothing else");
      const forkAudit = JSON.parse(readFileSync(join(forkOut, "contracts-deploy.json"), "utf8"));
      const forkLibraries = JSON.parse(readFileSync(join(forkOut, "libraries.json"), "utf8"));
      ok(forkAudit.network === "mainnet-fork" && forkAudit.chainId === 1 && forkAudit.fork.rpcUrl === forkUrl && forkAudit.transactions.length === 4 && !("launchApprovalSha256" in forkAudit) && forkLibraries.chainId === 1 && forkLibraries.libraries.PoseidonT2 === pair.PoseidonT2 && forkLibraries.libraries.PoseidonT3 === pair.PoseidonT3, "the audit file and the fork's library addresses are beside it; no approval hash, because none was read");
      const probe = JSON.parse(readFileSync(join(forkOut, "probe.json"), "utf8"));
      ok(probe.dir === forkOut && probe.recordPath === join(forkOut, "deployment.json") && probe.url === forkUrl && probe.chainId === "1" && probe.network === "mainnet-fork", "the command was given the directory, the record, the fork's URL and its chain id");
      ok(probe.reported === "0x1" && probe.setCode > 2 && Number(BigInt(probe.head)) > sourceHead, "while the command ran the fork answered with chain id 1 and held the record's set");
      const got = probe.env || {};
      const callerValues = new Set([...Object.values(CALLER).filter((value) => value !== CALLER.SELFTEST_PASSED_ON), ANVIL_KEY_0, env.SHADENET_SELFTEST_RPC_ROUTES, url]);
      const leaked = Object.entries(got).filter(([, value]) => callerValues.has(value)).map(([name]) => name);
      ok(Object.keys(got).length > 0 && leaked.length === 0, `no value the caller had exported reached the command: no endpoint, key, network, record or contract (${leaked.length ? `leaked: ${leaked.join(", ")}` : `it was handed ${Object.keys(got).sort().join(", ")}`})`);
      const rpcNames = Object.keys(got).filter((name) => /RPC|URL/.test(name)).sort();
      ok(rpcNames.join() === "SHADENET_FORK_RPC_URL,SHADENET_RPC_URL,SHADE_TREE_RPC_URL" && rpcNames.every((name) => got[name] === forkUrl), "the RPC variables the command has are SHADENET_FORK_RPC_URL, SHADE_TREE_RPC_URL and SHADENET_RPC_URL, each the fork's loopback URL");
      ok(!Object.keys(got).some((name) => /KEY|SECRET|NETWORK|RECORD$|CONTRACT|^FOUNDRY_|^ETH_|^MAINNET_/.test(name) && name !== "SHADENET_FORK_RECORD") && got.PATH === process.env.PATH && got.HOME === process.env.HOME, "it has no key, network selector or tool endpoint variable at all, and it kept PATH and HOME");
      ok(got.SELFTEST_PASSED_ON === CALLER.SELFTEST_PASSED_ON && !("SELFTEST_NOT_PASSED_ON" in got), "a variable named with --fork-env is handed on; one that is not named is not");
      ok(forkStaked.contract.toLowerCase() !== sourceSet.toLowerCase() && (await rpc(url, "eth_getCode", [forkStaked.contract, "latest"])) === "0x", "that set exists on the fork only: the source chain has no code at its address");
      const asked = [...source.methods.keys()].sort();
      ok(asked.length > 0 && !asked.some((method) => /^eth_send|^eth_sign|^personal_|^anvil_(?!metadata$|nodeInfo$)|^evm_|^debug_|^miner_|unparsed/.test(method)), `the source was read and never written to: no transaction, signature, or node control call reached it (it was asked ${asked.join(", ")})`);
      ok((await block()) === sourceHead && (await nonceOf(deployerAddress)) === sourceNonces[0] && (await nonceOf(REGISTRY_CREATOR)) === sourceNonces[1], "the source chain has the same head and the same account nonces as before");
      ok(tree(networkRoot) === networkTree && readFileSync(manifestPath, "utf8") === manifestBytes && !existsSync(approvalPath), "nothing changed under the network directory, the manifest is byte for byte the same, and no approval file exists");
      const stillUp = await rpc(forkUrl, "eth_chainId").then(() => true, () => false);
      ok(!stillUp, "the fork was stopped when the command ended");

      // The three files are never written through a name that is already there. Before each
      // of the next two runs the three names are made links to files elsewhere (the network's
      // own record among them): symbolic links first, hard links later. What must hold after:
      // each of those files has the bytes and the inode it had, and each name in --fork-out
      // is a regular file of its own that holds this run's record, audit file or libraries.
      const FORK_FILES = ["deployment.json", "contracts-deploy.json", "libraries.json"];
      const elsewhere = join(work, "elsewhere");
      mkdirSync(elsewhere);
      const plant = (kind, make) => FORK_FILES.map((name, index) => {
        const victim = index === 0 ? join(networkRoot, "mainnet", "deployment.json") : join(elsewhere, `${kind}-${name}`);
        if (index !== 0) writeFileSync(victim, `somebody else's ${name}\n`);
        rmSync(join(forkOut, name), { force: true });
        make(victim, join(forkOut, name));
        return { name, victim, bytes: readFileSync(victim, "utf8"), ino: statSync(victim).ino };
      });
      const untouched = (victims) => victims.filter(({ victim, bytes, ino }) => readFileSync(victim, "utf8") !== bytes || statSync(victim).ino !== ino || statSync(victim).nlink !== 1).map(({ name }) => name);
      const fresh = (victims) => {
        const url = JSON.parse(readFileSync(join(forkOut, "probe.json"), "utf8")).url;
        const own = FORK_FILES.every((name) => { const entry = lstatSync(join(forkOut, name)); return entry.isFile() && entry.nlink === 1 && !victims.some(({ ino }) => ino === entry.ino); });
        const read = (name) => JSON.parse(readFileSync(join(forkOut, name), "utf8"));
        return own && read("deployment.json").network === "mainnet-fork" && read("deployment.json").admission.roots.staked.rpcUrl === url && read("contracts-deploy.json").fork?.rpcUrl === url && read("libraries.json").chainId === 1 && !readdirSync(forkOut).some((file) => file.endsWith(".tmp"));
      };

      // The command's exit code is the run's. This is also a second run into the directory the
      // run above left its files in, with the three names now symbolic links.
      const firstRunUrl = JSON.parse(readFileSync(join(forkOut, "probe.json"), "utf8")).url;
      const symbolic = plant("symbolic", symlinkSync);
      rmSync(join(forkOut, "probe.json"));
      const failing = await deployAsync([...forkArgs, "--fork-out", forkOut, "--", process.execPath, probePath, "7"]);
      ok(failing.status === 7 && /the command ended \(exit 7\); stopping the fork/.test(failing.out) && existsSync(join(forkOut, "probe.json")), `a command that exits 7 makes the run exit 7 (status ${failing.status})${failing.status === 7 ? "" : `\n${failing.out}`}`);
      ok(failing.status === 7 && untouched(symbolic).length === 0 && fresh(symbolic) && JSON.parse(readFileSync(join(forkOut, "probe.json"), "utf8")).url !== firstRunUrl, `with the three names symbolic links to files elsewhere, those files are as they were and each name is a regular file with this run's content${untouched(symbolic).length ? ` (written through: ${untouched(symbolic).join(", ")})` : ""}`);
      ok(![...source.methods.keys()].some((method) => /^eth_send/.test(method)) && (await block()) === sourceHead && tree(networkRoot) === networkTree, "again nothing was sent to the source and nothing was written under the network directory");

      // A link put in the directory's place while the run is under way: the directory is
      // looked at again right before the writes. The link is made here when the smoke starts,
      // which is after the first look and before the second.
      rmSync(forkOut, { recursive: true, force: true });
      let seen = "";
      let linked = false;
      const swapped = await deployAsync([...forkArgs, "--fork-out", forkOut, "--", process.execPath, probePath], {}, (child) => {
        child.stdout.on("data", (data) => {
          seen += data;
          if (!linked && seen.includes("running the staking smoke")) { linked = true; symlinkSync(join(networkRoot, "mainnet"), forkOut); }
        });
      });
      ok(linked && swapped.status === 1 && /is inside the network directory[\s\S]*a fork writes nothing there/.test(swapped.out) && !/the fork stays up/.test(swapped.out) && tree(networkRoot) === networkTree, `a link to the network's directory put in --fork-out's place during the run is caught before the writes; nothing was written through it (status ${swapped.status})${swapped.status === 1 ? "" : `\n${swapped.out.split("\n").slice(-12).join("\n")}`}`);
      unlinkSync(forkOut);

      // A third run into the same directory, with the three names now hard links to files
      // elsewhere. A hard link is not a link to look at: only the way the file is written
      // (a new file renamed over the name) keeps the other file out of it.
      mkdirSync(forkOut);
      const hard = plant("hard", linkSync);
      const through = await deployAsync([...forkArgs, "--fork-out", forkOut, "--", process.execPath, probePath]);
      ok(through.status === 0 && untouched(hard).length === 0 && fresh(hard) && tree(networkRoot) === networkTree, `with the three names hard links to files elsewhere, the run succeeds, those files are as they were and each name is a regular file with this run's content (status ${through.status})${untouched(hard).length ? ` (written through: ${untouched(hard).join(", ")})` : ""}${through.status === 0 ? "" : `\n${through.out.split("\n").slice(-12).join("\n")}`}`);
      // And once more as it is: a run into a directory that holds an earlier run's files.
      const earlier = FORK_FILES.map((name) => statSync(join(forkOut, name)).ino);
      const earlierUrl = JSON.parse(readFileSync(join(forkOut, "probe.json"), "utf8")).url;
      const again = await deployAsync([...forkArgs, "--fork-out", forkOut, "--", process.execPath, probePath]);
      ok(again.status === 0 && fresh([]) && JSON.parse(readFileSync(join(forkOut, "probe.json"), "utf8")).url !== earlierUrl && FORK_FILES.every((name, index) => statSync(join(forkOut, name)).ino !== earlier[index]), `a run into a directory that holds an earlier run's files succeeds and leaves new files there (status ${again.status})`);
      rmSync(forkOut, { recursive: true, force: true });

      // A signal while the command runs: the fork and the command both end with this process.
      let waiting = null;
      const interrupted = deployAsync([...forkArgs, "--fork-out", forkOut, "--", process.execPath, probePath, "wait"], {}, (child) => { waiting = child; });
      let liveUrl = null;
      let commandPid = null;
      for (let i = 0; i < 1500 && !liveUrl; i++) {
        try { ({ url: liveUrl, pid: commandPid } = JSON.parse(readFileSync(join(forkOut, "probe.json"), "utf8"))); } catch { await new Promise((r) => setTimeout(r, 200)); }
      }
      const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
      const upBefore = liveUrl ? await rpc(liveUrl, "eth_chainId").then(() => true, () => false) : false;
      waiting.kill("SIGTERM");
      const ended = await interrupted;
      let upAfter = true;
      for (let i = 0; i < 50 && upAfter; i++) { upAfter = await rpc(liveUrl, "eth_chainId").then(() => true, () => false); if (upAfter) await new Promise((r) => setTimeout(r, 100)); }
      let commandAfter = true;
      for (let i = 0; i < 50 && commandAfter; i++) { commandAfter = alive(commandPid); if (commandAfter) await new Promise((r) => setTimeout(r, 100)); }
      if (commandAfter) { try { process.kill(commandPid, "SIGKILL"); } catch { /* gone by now */ } }
      ok(upBefore && ended.status === 143 && !upAfter && !commandAfter, `SIGTERM while the command runs ends the run with 143, stops the fork and ends the command (the fork answered before: ${upBefore}; status ${ended.status}; it answers after: ${upAfter}; the command is still there: ${commandAfter})`);
      ok(tree(networkRoot) === networkTree && (await block()) === sourceHead, "and still nothing was written under the network directory or sent to the source");
    } finally {
      source.close();
    }

    ok(readFileSync(join(ROOT, "deploy/v4/public-stake-v1-bytecode.json"), "utf8") === committedManifest && spawnSync("git", ["status", "--porcelain", "network", "deploy"], { cwd: ROOT, encoding: "utf8" }).stdout === networkBefore, "nothing under network/ or deploy/ in the repository was written");
  } finally {
    for (const chain of chains) chain.kill();
    rmSync(work, { recursive: true, force: true });
  }
}

const outcome = await main();
if (failures) { console.log(`\nFAIL: ${failures} deploy-contracts chain id 1 check(s)`); process.exit(1); }
if (outcome !== "skipped") console.log("\nPASS: deploy-contracts chain id 1 selftest");

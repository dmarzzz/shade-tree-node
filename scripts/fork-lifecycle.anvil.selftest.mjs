// scripts/fork-lifecycle.mjs end to end against a stand-in for mainnet, with no outside
// network: a local Anvil on chain id 1 plays the mainnet endpoint, behind a proxy that lists
// every method it is asked. The driver forks it through its gate, creates the GatewayRegistry,
// has scripts/deploy-contracts.mjs deploy and write the "mainnet-fork" record, and runs a
// stand-in command where the Rust lifecycle would run (that one needs the Rust binaries and
// runs in the "mainnet fork lifecycle" workflow).
//
// What this holds: the source is read and never written to; chain id 1 is kept; the record
// lands in the caller's directory and names the fork only; nothing under network/ or deploy/
// changes; the command's exit code decides the run; no source URL is printed.
//
//   node scripts/fork-lifecycle.anvil.selftest.mjs      (needs anvil, forge and cast)
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { classifyMethod } from "./fork-lifecycle.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let failures = 0;
const ok = (cond, label) => { console.log(`  ${cond ? "ok  " : "FAIL"} ${label}`); if (!cond) failures++; };

for (const tool of ["anvil", "forge", "cast"]) {
  if (spawnSync(tool, ["--version"], { stdio: "ignore" }).status === 0) continue;
  if (process.env.SHADENET_REQUIRE_FOUNDRY === "1") { console.log(`FAIL: SHADENET_REQUIRE_FOUNDRY=1 requires a working ${tool} on PATH`); process.exit(1); }
  console.log(`SKIP: ${tool} unavailable on PATH`);
  process.exit(0);
}

const freePort = () => new Promise((done) => { const s = createServer(); s.listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => done(port)); }); });
const rpc = async (url, method, params = []) => {
  const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  const body = await res.json();
  if (body.error) throw new Error(`${method}: ${body.error.message}`);
  return body.result;
};

// The stand-in endpoint: passes everything on to the local chain and lists the methods.
async function startSource(target) {
  const methods = new Map();
  const server = createHttpServer((req, res) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", async () => {
      const text = Buffer.concat(chunks).toString("utf8");
      let parsed = null;
      try { parsed = JSON.parse(text); } catch { /* passed on as it is */ }
      for (const call of Array.isArray(parsed) ? parsed : [parsed]) if (call?.method) methods.set(call.method, (methods.get(call.method) || 0) + 1);
      const upstream = await fetch(target, { method: "POST", headers: { "content-type": "application/json" }, body: text });
      res.writeHead(upstream.status, { "content-type": "application/json" }).end(await upstream.text());
    });
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  return { url: `http://127.0.0.1:${server.address().port}/a-key-nobody-may-print`, methods, stop: () => new Promise((done) => { server.closeAllConnections?.(); server.close(done); }) };
}

// The stand-in command: what the lifecycle does first (read the record, ask its RPC), one
// transaction to show where writes go, and the exit code it is told to end with.
const PROBE = `
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
const record = JSON.parse(readFileSync(process.env.SHADENET_FORK_RECORD, "utf8"));
const url = process.env.SHADENET_FORK_RPC_URL;
const rpc = async (method, params = []) => (await (await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) })).json()).result;
const staked = record.admission.roots.staked;
const account = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
await rpc("anvil_setBalance", [account, "0xde0b6b3a7640000"]);
const hash = await rpc("eth_sendTransaction", [{ from: account, to: "0x000000000000000000000000000000000000dEaD", value: "0x1" }]);
writeFileSync(join(process.env.SHADENET_FORK_DIR, "probe.json"), JSON.stringify({
  network: record.network, status: record.status, chainId: staked.chainId, rpcUrl: staked.rpcUrl, rpcUrls: staked.rpcUrls, elder: record.elder,
  reported: await rpc("eth_chainId"), setCode: (await rpc("eth_getCode", [staked.contract, "latest"])).length, sent: (await rpc("eth_getTransactionReceipt", [hash]))?.status,
  env: { url, chain: process.env.SHADENET_FORK_CHAIN_ID, leaked: process.env.MAINNET_FORK_RPC_URL ?? null },
}));
process.exit(Number(process.argv[2] || 0));
`;

const work = mkdtempSync(join(tmpdir(), "shadenet-fork-lifecycle-selftest-"));
const probePath = join(work, "probe.mjs");
writeFileSync(probePath, PROBE);
const tracked = () => spawnSync("git", ["status", "--porcelain", "network", "deploy"], { cwd: ROOT, encoding: "utf8" }).stdout;
const manifestBefore = readFileSync(join(ROOT, "deploy/v4/public-stake-v1-bytecode.json"), "utf8");
const trackedBefore = tracked();
const port = await freePort();
const chain = `http://127.0.0.1:${port}`;
const anvil = spawn("anvil", ["--chain-id", "1", "--port", String(port), "--silent"], { stdio: "ignore" });
let source = null;
const drive = (args, env = {}) => new Promise((done) => {
  const child = spawn(process.execPath, [join(ROOT, "scripts/fork-lifecycle.mjs"), ...args], { cwd: ROOT, env: { ...process.env, SHADENET_REQUIRE_FORK: "", MAINNET_FORK_RPC_URL: source.url, ...env } });
  let out = "";
  child.stdout.on("data", (chunk) => { out += chunk; });
  child.stderr.on("data", (chunk) => { out += chunk; });
  child.on("close", (status) => done({ status, out }));
});

try {
  let up = false;
  for (let i = 0; i < 100 && !up; i++) { try { await rpc(chain, "eth_chainId"); up = true; } catch { await new Promise((r) => setTimeout(r, 100)); } }
  // Enough blocks that the stand-in has a finalized block and state as far behind it as a
  // source must serve.
  await rpc(chain, "anvil_mine", ["0x4b0"]);
  source = await startSource(chain);
  const head = await rpc(chain, "eth_blockNumber");
  const nonceOf = (account) => rpc(chain, "eth_getTransactionCount", [account, "latest"]);
  const accounts = ["0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", "0xa0Ee7A142d267C1f36714E4a8F75612F20a79720"];
  const noncesBefore = JSON.stringify(await Promise.all(accounts.map(nonceOf)));

  console.log("the fork driver against a stand-in for mainnet:");
  const forkDir = join(work, "run", "fork");
  const run = await drive(["--work", join(work, "run"), "--", process.execPath, probePath]);
  ok(run.status === 0 && /the command exited 0 \(a command of the caller's: the five lifecycle steps were not checked\)/.test(run.out), `the driver ran the command on the kept fork and exits 0 (status ${run.status})${run.status === 0 ? "" : `\n${run.out.split("\n").filter((line) => !/^\s*\[/.test(line)).slice(-30).join("\n")}`}`);
  const pinned = /forking chain id 1 at finalized block (\d+) /.exec(run.out);
  ok(Boolean(pinned) && Number(pinned[1]) === Number(BigInt(head)) - 64, "the fork is taken at the source's finalized block, read once at the start");
  const probe = existsSync(join(forkDir, "probe.json")) ? JSON.parse(readFileSync(join(forkDir, "probe.json"), "utf8")) : {};
  const record = existsSync(join(forkDir, "deployment.json")) ? JSON.parse(readFileSync(join(forkDir, "deployment.json"), "utf8")) : null;
  ok(probe.network === "mainnet-fork" && probe.status === "live" && probe.chainId === 1 && probe.reported === "0x1" && probe.env?.chain === "1", "the record is mainnet-fork, live, on chain id 1, and the fork reports chain id 1");
  ok(/^http:\/\/127\.0\.0\.1:\d+$/.test(probe.rpcUrl || "") && JSON.stringify(probe.rpcUrls) === JSON.stringify([probe.rpcUrl]) && probe.rpcUrl === probe.env?.url && !source.url.startsWith(probe.rpcUrl) && probe.rpcUrl !== chain, "its only endpoint is the fork deploy-contracts started on loopback, not the source and not the driver's own fork");
  ok(probe.setCode > 2 && probe.sent === "0x1", "the set has code on the fork and a transaction sent by the command landed there");
  ok(/^[a-z2-7]{56}\.onion$/.test(probe.elder?.onion || "") && /^[0-9a-f]{64}$/.test(probe.elder?.canopySigner || "") && /^0x[0-9a-fA-F]{40}$/.test(probe.elder?.gatewayRegistry || ""), "the record names a stand-in Elder and the GatewayRegistry created on the fork");
  ok(probe.env?.leaked === null, "the command does not get MAINNET_FORK_RPC_URL");

  const asked = [...source.methods.keys()].sort();
  ok(asked.length > 0 && asked.every((method) => classifyMethod(method) === "read"), `the source was only read from (${asked.join(", ")})`);
  ok(!asked.some((method) => /^(eth_send|eth_sign|anvil_|evm_|personal_)/.test(method)), `no transaction, signature or node control call reached the source, and none of Anvil's own probes of it either (it was asked ${asked.join(", ")})`);
  ok((await rpc(chain, "eth_blockNumber")) === head && JSON.stringify(await Promise.all(accounts.map(nonceOf))) === noncesBefore, "the source's head and the deployers' nonces there did not move");
  ok(/refused by the gate: writes: none;/.test(run.out) && /the fork source was asked: .*eth_getBalance x\d+/.test(run.out), "the driver reports what the fork asked of its source and that the gate refused no write");
  ok(!run.out.includes(source.url) && !run.out.includes("a-key-nobody-may-print") && /source 0 \(MAINNET_FORK_RPC_URL\)/.test(run.out), "a source named by MAINNET_FORK_RPC_URL is shown as source 0, never by URL");
  ok(tracked() === trackedBefore && readFileSync(join(ROOT, "deploy/v4/public-stake-v1-bytecode.json"), "utf8") === manifestBefore && !existsSync(join(ROOT, "network/mainnet-fork")) && !existsSync(join(ROOT, "network/mainnet/deployment.json")), "nothing under network/ or deploy/ was written, and no network/mainnet-fork exists");
  for (const name of ["deployment.json", "contracts-deploy.json", "libraries.json", "probe.json"]) ok(existsSync(join(forkDir, name)), `${name} is in the caller's directory`);
  ok(record?.note?.includes("is not a network") && record?.security?.scope === "disposable-research", "the record says it is a fork and not a network");

  const failing = await drive(["--", process.execPath, probePath, "7"]);
  ok(failing.status === 1 && /FAIL: the command exited 7/.test(failing.out) && !/FORK SOURCE UNAVAILABLE/.test(failing.out), `a command that fails makes the run fail as a lifecycle failure, exit 1 (status ${failing.status})`);
  ok(![...source.methods.keys()].some((method) => classifyMethod(method) !== "read") && (await rpc(chain, "eth_blockNumber")) === head, "again the source was only read from");
} finally {
  await source?.stop();
  anvil.kill();
  rmSync(work, { recursive: true, force: true });
}
if (failures) { console.log(`\nFAIL: ${failures} fork-lifecycle chain id 1 check(s)`); process.exit(1); }
console.log("\nPASS: fork-lifecycle chain id 1 selftest");

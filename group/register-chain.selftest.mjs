// Selftest for the chain and key rules of `shade-tree register-member` (group/register-onchain.mjs)
// and `shade-tree register-gateway` (group/register-gateway.mjs), #478 MN1. Each case spawns the
// real script against a fake JSON-RPC server on 127.0.0.1 that reports a chosen chain id:
//
//   - the public Anvil keys are selected only when that loopback RPC reports chain id 31337;
//   - a loopback RPC on chain 1 or 11155111 (a node of one's own) gets the funding wallet
//     (register-member) or is asked for SHADE_TREE_REGISTER_KEY (register-gateway);
//   - a chain nothing names, or one that differs from the named one, is refused before any key
//     is chosen, any funding wallet is created and any contract call is made;
//   - register-gateway with no key on an RPC that is not loopback is refused before any request.
//
// The fake never accepts a transaction: every case asserts eth_sendRawTransaction was not asked.
// No real chain, no real key, no network beyond loopback.
//
//   node group/register-chain.selftest.mjs

import { spawn } from "node:child_process";
import http from "node:http";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ethers } from "ethers";

let failures = 0;
const ok = (cond, msg) => { if (cond) console.log(`  ok   ${msg}`); else { console.log(`  FAIL ${msg}`); failures++; } };

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..");
const CLI = join(ROOT, "packages", "node", "bin", "shade-tree.mjs");
const REGISTER_MEMBER = join(HERE, "register-onchain.mjs");
const REGISTER_GATEWAY = join(HERE, "register-gateway.mjs");

const SET = "0x1111111111111111111111111111111111111111";
const REGISTRY = "0x3333333333333333333333333333333333333333";
const IDENTITY_COMMITMENT = "12345";
const ANVIL_KEY_0 = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const ANVIL_ADDR_0 = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
const ANVIL_KEY_1 = "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
const ANVIL_ADDR_1 = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
// A throwaway operator key for the explicit-key cases (never funded anywhere).
const OPERATOR_KEY = `0x${"42".repeat(32)}`;
const OPERATOR_ADDR = new ethers.Wallet(OPERATOR_KEY).address;

const iface = new ethers.Interface([
  "function bondFor(uint256 limit) view returns (uint256)",
  "function isActive(uint256 commitment) view returns (bool)",
  "function BOND() view returns (uint256)",
  "function isStaked(address) view returns (bool)",
]);
const word = (n) => `0x${BigInt(n).toString(16).padStart(64, "0")}`;
const BOND_WEI = 10n ** 16n;
const CALLS = {
  [iface.getFunction("bondFor").selector]: word(BOND_WEI),
  [iface.getFunction("isActive").selector]: word(0),
  [iface.getFunction("BOND").selector]: word(BOND_WEI),
  [iface.getFunction("isStaked").selector]: word(0),
};

// The head block the fee quote reads: no baseFeePerGas, so the quote uses eth_gasPrice.
const BLOCK = {
  number: "0x10", hash: word(0x10), parentHash: word(0xf), timestamp: "0x65000000", nonce: "0x0000000000000000",
  difficulty: "0x0", gasLimit: "0x1c9c380", gasUsed: "0x0", miner: `0x${"00".repeat(20)}`, extraData: "0x", transactions: [],
};

// A JSON-RPC endpoint on loopback that reports `chain` and serves just enough reads for a quote.
// Gas estimation and sending are refused, so a run that reaches the signing step stops there.
async function fakeRpc(chain, host = "127.0.0.1") {
  const asked = [];
  const answer = (call) => {
    asked.push(call.method);
    const reply = (result) => ({ jsonrpc: "2.0", id: call.id, result });
    switch (call.method) {
      case "eth_chainId": return reply(chain);
      case "eth_call": return reply(CALLS[String(call.params?.[0]?.data).slice(0, 10)] ?? "0x");
      case "eth_getBalance": return reply("0x0");
      case "eth_gasPrice": return reply("0x3b9aca00");
      case "eth_getBlockByNumber": return reply(BLOCK);
      case "eth_blockNumber": return reply("0x10");
      default: return { jsonrpc: "2.0", id: call.id, error: { code: -32601, message: `${call.method} is not served by this fake` } };
    }
  };
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => { body += chunk; });
    req.on("end", () => {
      let payload;
      try { payload = JSON.parse(body); } catch { res.statusCode = 400; return res.end(); }
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(Array.isArray(payload) ? payload.map(answer) : answer(payload)));
    });
  });
  await new Promise((resolve, reject) => { server.once("error", reject); server.listen(0, host, resolve); });
  return {
    url: `http://${host}:${server.address().port}`,
    asked,
    close: () => { server.closeAllConnections?.(); return new Promise((resolve) => server.close(resolve)); },
  };
}

function run(script, args, env, timeout = 60_000) {
  const base = {};
  for (const [k, v] of Object.entries(process.env)) if (!k.startsWith("SHADE_TREE_")) base[k] = v;
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [script, ...args], { env: { ...base, ...env }, stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    child.stdout.on("data", (chunk) => { out += chunk; });
    child.stderr.on("data", (chunk) => { out += chunk; });
    const timer = setTimeout(() => { child.kill("SIGKILL"); reject(new Error(`${script} timed out; output so far:\n${out}`)); }, timeout);
    child.on("error", reject);
    child.on("close", (code) => { clearTimeout(timer); resolve({ code, out }); });
  });
}

const work = mkdtempSync(join(tmpdir(), "shade-tree-regchain-e2e-"));
let caseNo = 0;
// One member registration: a fresh fake RPC on `chain`, a funding key path of its own, no key
// unless `env` gives one. HOME points into the scratch directory so no default path is touched.
async function member(chain, env = {}, { viaCli = false } = {}) {
  const rpc = await fakeRpc(chain);
  const fundingKey = join(work, `funding-${caseNo++}.key`);
  try {
    const args = [IDENTITY_COMMITMENT, "--funding-key", fundingKey, "--wait-timeout", "0"];
    const r = await run(viaCli ? CLI : REGISTER_MEMBER, viaCli ? ["register-member", ...args] : args, {
      HOME: work, SHADE_TREE_RPC_URL: rpc.url, SHADE_TREE_GROUP_CONTRACT: SET, SHADE_TREE_RPC_TIMEOUT_MS: "5000", ...env,
    });
    return { ...r, asked: rpc.asked, fundingKey };
  } finally {
    await rpc.close();
  }
}
async function gateway(chain, env = {}) {
  const rpc = await fakeRpc(chain);
  try {
    const r = await run(REGISTER_GATEWAY, [], {
      HOME: work, SHADE_TREE_RPC_URL: rpc.url, SHADE_TREE_GATEWAY_REGISTRY: REGISTRY, SHADE_TREE_RPC_TIMEOUT_MS: "5000", ...env,
    });
    return { ...r, asked: rpc.asked };
  } finally {
    await rpc.close();
  }
}
const noKeyLeaked = (out) => !out.includes(ANVIL_KEY_0) && !out.includes(ANVIL_KEY_1) && !out.includes(OPERATOR_KEY.slice(2));
const neverSent = (asked) => !asked.includes("eth_sendRawTransaction");
const onlyAskedTheChain = (asked) => asked.every((method) => method === "eth_chainId");
// A dev machine may hold a local deploy file, which names a chain of its own and would change
// the cases below that name none. CI has none.
const localDeploy = (() => { try { return JSON.parse(readFileSync(join(ROOT, "contracts", "deployed.local.json"), "utf8")).chainId != null; } catch { return false; } })();

try {
  console.log("register-member: the funding wallet pays on a loopback RPC that is not a development chain:");
  for (const [chain, id, env, label] of [
    ["0x1", 1n, { SHADE_TREE_CHAIN_ID: "1" }, "Ethereum"],
    ["0xaa36a7", 11155111n, { SHADE_TREE_CHAIN_ID: "11155111" }, "Sepolia"],
    ["0xaa36a7", 11155111n, { SHADE_TREE_NETWORK: "sepolia" }, "Sepolia"],
  ]) {
    const r = await member(chain, env);
    const how = `chain ${id} (${Object.keys(env)[0]})`;
    ok(r.code === 4, `${how}: exits 4, not funded (got ${r.code})`);
    ok(/this machine's funding wallet pays/.test(r.out), `${how}: says the funding wallet pays`);
    ok(existsSync(r.fundingKey) && (statSync(r.fundingKey).mode & 0o777) === 0o600, `${how}: a funding wallet of its own was created, owner-only`);
    const fundingAddr = existsSync(r.fundingKey) ? new ethers.Wallet(readFileSync(r.fundingKey, "utf8").trim()).address : "";
    ok(fundingAddr !== "" && fundingAddr !== ANVIL_ADDR_0 && r.out.includes(`address:  ${fundingAddr}`), `${how}: the address to fund is the funding wallet's`);
    ok(!r.out.toLowerCase().includes(ANVIL_ADDR_0.toLowerCase()), `${how}: Anvil's account 0 is never selected`);
    ok(new RegExp(`\\(${label}`).test(r.out), `${how}: the amount is asked for on ${label}`);
    ok(neverSent(r.asked) && noKeyLeaked(r.out), `${how}: nothing was sent and no key was printed`);
  }

  console.log("\nregister-member: the Anvil key signs only on a loopback RPC that reports 31337:");
  if (localDeploy) console.log("  SKIP contracts/deployed.local.json names a chain on this machine");
  else {
    const dev = await member("0x7a69");
    ok(dev.out.includes(`from:     ${ANVIL_ADDR_0}`), "chain 31337: the transaction is prepared from Anvil's account 0");
    ok(!existsSync(dev.fundingKey) && !/funding wallet pays/.test(dev.out), "chain 31337: no funding wallet is created");
    ok(dev.code === 1 && neverSent(dev.asked) && noKeyLeaked(dev.out), "chain 31337: the fake refuses gas estimation, so nothing was sent");
  }
  const devNamed = await member("0x7a69", { SHADE_TREE_CHAIN_ID: "31337" });
  ok(devNamed.out.includes(`from:     ${ANVIL_ADDR_0}`) && !existsSync(devNamed.fundingKey), "chain 31337 named by SHADE_TREE_CHAIN_ID: Anvil's account 0, no funding wallet");
  const explicit = await member("0x1", { SHADE_TREE_CHAIN_ID: "1", SHADE_TREE_REGISTER_KEY: OPERATOR_KEY });
  ok(explicit.out.includes(`from:     ${OPERATOR_ADDR}`) && !existsSync(explicit.fundingKey) && neverSent(explicit.asked) && noKeyLeaked(explicit.out),
    "chain 1 with SHADE_TREE_REGISTER_KEY: that key pays; no funding wallet, no key printed");

  console.log("\nregister-member: a chain that is not the named one is refused before anything else:");
  const refusals = [
    ["0x1", { SHADE_TREE_CHAIN_ID: "11155111" }, /staking RPC chainId 1 does not match chainId 11155111 from SHADE_TREE_CHAIN_ID; refusing to sign/, "chain 1 when Sepolia was named"],
    ["0xaa36a7", { SHADE_TREE_CHAIN_ID: "1" }, /staking RPC chainId 11155111 does not match chainId 1 from SHADE_TREE_CHAIN_ID/, "chain 11155111 when chain 1 was named"],
    ["0x1", { SHADE_TREE_NETWORK: "sepolia" }, /staking RPC chainId 1 does not match chainId 11155111 from the sepolia network record/, "chain 1 under the sepolia network"],
    ["0x7a69", { SHADE_TREE_NETWORK: "sepolia" }, /staking RPC chainId 31337 does not match chainId 11155111 from the sepolia network record/, "a development chain under the sepolia network"],
    ["0x7a69", { SHADE_TREE_CHAIN_ID: "1" }, /staking RPC chainId 31337 does not match chainId 1 from SHADE_TREE_CHAIN_ID/, "a development chain when chain 1 was named"],
    ["0x1", { SHADE_TREE_CHAIN_ID: "mainnet" }, /chainId from SHADE_TREE_CHAIN_ID is invalid; refusing to sign/, "a SHADE_TREE_CHAIN_ID that is not a number"],
  ];
  // The case this change closes: a contract and an RPC with no network named used to sign on any chain.
  if (!localDeploy) refusals.push(["0x1", {}, /staking RPC chainId 1 does not match chainId 11155111 from the sepolia network record, used because no chain was named/, "chain 1 with no chain named"]);
  // A selected network whose record names no chain is not replaced by the bundled network's,
  // even when the RPC reports the bundled network's own chain.
  if (!localDeploy) refusals.push(["0xaa36a7", { SHADE_TREE_NETWORK: "no-such-network" }, /staking RPC reports chainId 11155111, and the selected network record \(SHADE_TREE_NETWORK\) names no chain/, "chain 11155111 under a network whose record names no chain"]);
  for (const [chain, env, reason, label] of refusals) {
    for (const withKey of [false, true]) {
      const r = await member(chain, withKey ? { ...env, SHADE_TREE_REGISTER_KEY: OPERATOR_KEY } : env);
      const how = `${label}${withKey ? " (key given)" : ""}`;
      ok(r.code === 1 && reason.test(r.out), `${how}: refused with the reason`);
      ok(!existsSync(r.fundingKey), `${how}: no funding wallet was created`);
      ok(onlyAskedTheChain(r.asked) && r.asked.length > 0, `${how}: the RPC was asked for its chain id and nothing else`);
      ok(noKeyLeaked(r.out) && !r.out.includes(OPERATOR_ADDR) && !r.out.includes(ANVIL_ADDR_0), `${how}: no key was chosen or printed`);
    }
  }
  if (!localDeploy) {
    const named = await member("0xaa36a7");
    ok(named.code === 4 && /funding wallet pays/.test(named.out), "chain 11155111 with no chain named: accepted as the bundled network's chain, funding wallet pays");
  }

  console.log("\nregister-member through the `shade-tree` router:");
  const routed = await member("0x1", { SHADE_TREE_CHAIN_ID: "1" }, { viaCli: true });
  ok(routed.code === 4 && /funding wallet pays/.test(routed.out) && !routed.out.includes(ANVIL_ADDR_0), "chain 1 on loopback: the funding wallet pays");
  const routedWrong = await member("0x1", { SHADE_TREE_NETWORK: "sepolia" }, { viaCli: true });
  ok(routedWrong.code === 1 && /chainId 1 does not match chainId 11155111/.test(routedWrong.out) && !existsSync(routedWrong.fundingKey) && onlyAskedTheChain(routedWrong.asked),
    "chain 1 under --network sepolia's record: refused before any read");

  console.log("\nregister-gateway: the chain is checked, and the Anvil key needs chain id 31337:");
  for (const [chain, id, env] of [["0x1", 1n, { SHADE_TREE_CHAIN_ID: "1" }], ["0xaa36a7", 11155111n, { SHADE_TREE_CHAIN_ID: "11155111" }]]) {
    const r = await gateway(chain, env);
    ok(r.code === 1 && /gateway registration requires SHADE_TREE_REGISTER_KEY; the public Anvil key is used only on a loopback RPC that reports chain id 31337/.test(r.out),
      `chain ${id} on loopback without a key: asks for SHADE_TREE_REGISTER_KEY`);
    ok(onlyAskedTheChain(r.asked) && !r.out.includes(ANVIL_ADDR_1) && noKeyLeaked(r.out), `chain ${id}: Anvil's account 1 is never selected and nothing else was asked`);
    const keyed = await gateway(chain, { ...env, SHADE_TREE_REGISTER_KEY: OPERATOR_KEY });
    ok(keyed.out.includes(`operator: ${OPERATOR_ADDR}`) && neverSent(keyed.asked) && noKeyLeaked(keyed.out), `chain ${id} with SHADE_TREE_REGISTER_KEY: that operator is used`);
  }
  if (localDeploy) console.log("  SKIP contracts/deployed.local.json names a chain on this machine");
  else {
    const dev = await gateway("0x7a69");
    ok(dev.out.includes(`operator: ${ANVIL_ADDR_1}`) && neverSent(dev.asked) && noKeyLeaked(dev.out), "chain 31337 on loopback: Anvil's account 1 is the operator");
    const unnamed = await gateway("0x1", { SHADE_TREE_REGISTER_KEY: OPERATOR_KEY });
    ok(unnamed.code === 1 && /gateway registry RPC chainId 1 does not match chainId 11155111 from the sepolia network record, used because no chain was named/.test(unnamed.out) && onlyAskedTheChain(unnamed.asked),
      "chain 1 with no chain named: refused even with a key (this command checked no chain before)");
  }
  for (const [chain, env, reason, label] of [
    ["0x1", { SHADE_TREE_CHAIN_ID: "11155111" }, /gateway registry RPC chainId 1 does not match chainId 11155111 from SHADE_TREE_CHAIN_ID; refusing to sign/, "chain 1 when Sepolia was named"],
    ["0x4268", { SHADE_TREE_CHAIN_ID: "1" }, /gateway registry RPC chainId 17000 does not match chainId 1 from SHADE_TREE_CHAIN_ID/, "chain 17000 when chain 1 was named"],
    ["0x7a69", { SHADE_TREE_CHAIN_ID: "1" }, /gateway registry RPC chainId 31337 does not match chainId 1 from SHADE_TREE_CHAIN_ID/, "a development chain when chain 1 was named"],
  ]) {
    const r = await gateway(chain, { ...env, SHADE_TREE_REGISTER_KEY: OPERATOR_KEY });
    ok(r.code === 1 && reason.test(r.out) && onlyAskedTheChain(r.asked) && !r.out.includes(OPERATOR_ADDR) && noKeyLeaked(r.out), `${label}: refused before any contract call`);
  }

  // 127.0.0.2 is not one of the loopback names the key rule accepts, so the command treats it as
  // a remote RPC. Where the OS routes it (Linux), the fake listens there and shows what it was
  // asked; elsewhere nothing listens and the reason alone tells the two orders apart.
  console.log("\nregister-gateway: a remote RPC without a key is refused before any request to it:");
  const remote = await fakeRpc("0x1", "127.0.0.2").catch(() => null);
  try {
    const env = { HOME: work, SHADE_TREE_RPC_URL: remote ? remote.url : "http://127.0.0.2:8545", SHADE_TREE_GATEWAY_REGISTRY: REGISTRY, SHADE_TREE_CHAIN_ID: "1", SHADE_TREE_RPC_TIMEOUT_MS: "5000" };
    const r = await run(REGISTER_GATEWAY, [], env);
    ok(r.code === 1 && /gateway registration requires SHADE_TREE_REGISTER_KEY/.test(r.out) && noKeyLeaked(r.out) && !r.out.includes(ANVIL_ADDR_1), "no key on a remote RPC: asks for SHADE_TREE_REGISTER_KEY");
    if (!remote) console.log("  SKIP nothing can listen on 127.0.0.2 on this machine, so what the RPC was asked is not observed");
    else {
      ok(remote.asked.length === 0, "no key on a remote RPC: the RPC was asked nothing, not even its chain id");
      const keyed = await run(REGISTER_GATEWAY, [], { ...env, SHADE_TREE_REGISTER_KEY: OPERATOR_KEY });
      ok(keyed.out.includes(`operator: ${OPERATOR_ADDR}`) && remote.asked[0] === "eth_chainId" && neverSent(remote.asked) && noKeyLeaked(keyed.out), "a key on a remote RPC: the chain is asked and that operator is used");
    }
  } finally {
    await remote?.close();
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}

if (failures) { console.log(`\nFAIL: register chain selftest (${failures} failures)`); process.exit(1); }
console.log("\nPASS: register chain selftest (0 failures)");

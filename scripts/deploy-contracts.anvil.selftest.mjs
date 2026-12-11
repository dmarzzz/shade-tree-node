// scripts/deploy-contracts.mjs end to end on a throwaway Anvil with CHAIN ID 1, no fork and no
// network access: the real CLI, the real forge script under the public-stake-v1 profile, real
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
//   --deploy-libraries --broadcast, killed after the first creation is confirmed
//                                              -> the checkpoint holds that creation
//   a checkpoint changed by hand (chain id, address, hash, another contract's creation)
//                                              -> refused, nothing sent
//   --deploy-libraries --broadcast again       -> the first library adopted, only the second
//                                                 created, both held to the manifest's hashes,
//                                                 pinned under "1", gas recorded, the checkpoint
//                                                 removed
//   a pinned library address with other code, or none -> refused before anything is sent
//   a GatewayRegistry address with no code     -> refused
//   a contract there that is not a registry    -> refused: it does not answer isStaked(address)
//                                                 with a bool (the registry this run records is a
//                                                 real GatewayRegistry, created on the chain)
//   the deploy RPC as the record's RPC         -> refused before anything is sent
//   a record endpoint on another chain, or one that does not answer
//                                              -> refused before anything is sent, named without
//                                                 its path
//   --broadcast                                -> four contracts, read back through the deploy
//                                                 RPC and the record's endpoint, record written
//                                                 with chainId 1, both validators and the
//                                                 on-chain preflight pass
//   --from-broadcast                           -> the same record again from forge's chain-1 file
//   a record endpoint on chain 1 that does not hold the deploy
//                                              -> refused, the record is not rewritten
// The build goes to the temp dir (FOUNDRY_OUT, FOUNDRY_CACHE_PATH, FOUNDRY_BROADCAST), so this
// suite does not share out/ or broadcast/ with another forge run.
//
// The record takes public https endpoints only, and the script now asks each one, so the CLI
// child is started with a preload (--import) that replaces fetch: a record endpoint's URL is
// sent to the local chain the test routes it to, loopback goes through, and anything else fails
// at once. Nothing leaves the machine, and the script itself has no test switch. The run that
// stops between the two library creations is stopped the same way, from outside: a second
// preload wraps fs.writeFileSync and kills the process the moment the checkpoint with one
// confirmed creation is on disk.
//
//   node scripts/deploy-contracts.anvil.selftest.mjs

import { spawn, spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { AbiCoder, Wallet, getCreateAddress } from "ethers";
import { validateDeploymentRecord as validateClientRecord } from "../packages/node/lib/network-record.mjs";
import { libraryAddressesFor } from "../packages/node/lib/stake-profiles.mjs";
import { validateDeploymentRecord as preflightRecord, validatePublicStakeOnchain } from "../deploy/v4/preflight.mjs";
import { unavailable } from "../test/foundry-prerequisite.mjs";
import { DEPLOY_GAS, LIBRARY_GAS } from "./deploy-contracts.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const ANVIL_KEY_0 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const ANVIL_KEY_1 = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
const ANVIL_KEY_2 = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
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
// The second preload: stops the CLI child, as a crash or a closed terminal would, right after it
// has written the checkpoint that holds one confirmed creation and nothing else.
const STOP_AFTER_FIRST_LIBRARY = `
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
const write = fs.writeFileSync;
fs.writeFileSync = (path, data, ...rest) => {
  write(path, data, ...rest);
  if (!String(path).endsWith("libraries-checkpoint.json")) return;
  const { creations } = JSON.parse(String(data));
  if (creations.length === 1 && creations[0].address) process.kill(process.pid, "SIGKILL");
};
syncBuiltinESMExports();
`;

let failures = 0;
const ok = (cond, msg) => { if (cond) console.log(`  ok   ${msg}`); else { console.log(`  FAIL ${msg}`); failures++; } };

async function rpc(url, method, params = []) {
  const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  const body = await res.json();
  if (body.error) throw new Error(`${method}: ${body.error.message}`);
  return body.result;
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
  const stopPath = join(work, "stop-after-first-library.mjs");
  writeFileSync(stopPath, STOP_AFTER_FIRST_LIBRARY);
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
    ok(rehearsed.status === 0 && /library fork rehearsal passed; nothing written/.test(rehearsed.out) && !/launch approval/.test(rehearsed.out) && !existsSync(approvalPath) && !existsSync(checkpointPath) && (await block()) === 0, `--deploy-libraries --fork runs on chain 1 with no approval, writes nothing and sends nothing here${rehearsed.status === 0 ? "" : `\n${rehearsed.out}`}`);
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

    console.log("the Poseidon libraries on chain id 1, in two runs:");
    // The first run is stopped from outside once the first creation is confirmed and written
    // down. Until the checkpoint existed, this left a paid creation that no file knew about.
    const deployerAddress = new Wallet(ANVIL_KEY_0).address;
    const stopped = deploy(libraryStage, {}, [stopPath]);
    ok(stopped.signal === "SIGKILL" && /launch approval: .*covers the libraries stage/.test(stopped.out), `the first library run was killed between the two creations (signal ${stopped.signal}, status ${stopped.status})${stopped.signal === "SIGKILL" ? "" : `\n${stopped.out}`}`);
    if (stopped.signal !== "SIGKILL") return;
    ok(/the ceremony's independent verifier statement is "pending" in testdata\/zk-artifacts\.lock\.json/.test(stopped.out), "where the gate passes the run states the independent verifier statement's status from the lock: pending");
    const checkpointBytes = existsSync(checkpointPath) ? readFileSync(checkpointPath, "utf8") : "{}";
    const checkpoint = JSON.parse(checkpointBytes);
    const first = checkpoint.creations?.[0];
    const firstReceipt = first ? await rpc(url, "eth_getTransactionReceipt", [first.hash]) : null;
    ok(checkpoint.schemaVersion === 1 && checkpoint.network === "mainnet" && checkpoint.chainId === 1 && checkpoint.creations?.length === 1 && first.name === "PoseidonT2" && firstReceipt && BigInt(firstReceipt.status) === 1n && firstReceipt.contractAddress.toLowerCase() === first.address.toLowerCase() && Number(BigInt(firstReceipt.blockNumber)) === first.block, "the checkpoint holds the one confirmed creation: name, chain id, transaction hash, address and block, as the chain has them");
    ok((await nonceOf(deployerAddress)) === 1 && (await block()) === 1 && libraryAddressesFor(JSON.parse(readFileSync(manifestPath, "utf8")), 1) === null && !existsSync(join(networkRoot, "mainnet/libraries-deploy.json")), "one creation is on chain and paid for; the manifest pins nothing for chain 1 and no audit file exists");
    if (!first || !firstReceipt) return;

    // The registry the record will name: a real GatewayRegistry, from the artifact that run built.
    const registryArtifact = JSON.parse(readFileSync(join(work, "out/GatewayRegistry.sol/GatewayRegistry.json"), "utf8"));
    const registryArgs = AbiCoder.defaultAbiCoder().encode(["uint256", "uint256", "uint256", "address"], [10n ** 15n, 300n, 270n, REGISTRY_CREATOR]);
    const registryTx = await rpc(url, "eth_sendTransaction", [{ from: REGISTRY_CREATOR, data: registryArtifact.bytecode.object + registryArgs.slice(2) }]);
    const registryReceipt = await rpc(url, "eth_getTransactionReceipt", [registryTx]);
    ok(BigInt(registryReceipt.status) === 1n && registryReceipt.contractAddress.toLowerCase() === REGISTRY.toLowerCase() && (await nonceOf(deployerAddress)) === 1, `a real GatewayRegistry is created at ${REGISTRY} by another account; the deployer's nonce is untouched`);

    // A checkpoint that does not verify is a refusal, never a second creation of the same library.
    const tampered = async (name, pattern, change) => {
      const changed = JSON.parse(checkpointBytes);
      change(changed);
      writeFileSync(checkpointPath, JSON.stringify(changed, null, 2) + "\n");
      const nonce = await nonceOf(deployerAddress);
      await refused(name, pattern, libraryStage);
      ok((await nonceOf(deployerAddress)) === nonce && libraryAddressesFor(JSON.parse(readFileSync(manifestPath, "utf8")), 1) === null && existsSync(checkpointPath), "  and nothing was created, pinned or removed");
    };
    await tampered("a checkpoint that names another chain", /is not a checkpoint of this network's library deploy, so nothing was sent[\s\S]*chainId must be 1/, (c) => { c.chainId = 11155111; });
    await tampered("a checkpoint whose address is not the one its transaction created", /does not verify on chain 1, so nothing was sent[\s\S]*PoseidonT2: the checkpoint names 0x[0-9a-fA-F]{40}, but 0x[0-9a-f]{64} created 0x/, (c) => { c.creations[0].address = NOT_A_REGISTRY; });
    await tampered("a checkpoint whose block is not the transaction's", /does not verify[\s\S]*names block 99, but/, (c) => { c.creations[0].block = 99; });
    await tampered("a checkpoint whose transaction this chain does not have", /does not verify[\s\S]*PoseidonT2: transaction 0x[0-9a-f]{64} has no receipt on this chain/, (c) => { c.creations[0].hash = "0x" + "ab".repeat(32); });
    await tampered("a checkpoint that passes off another contract's creation as the library", /does not verify[\s\S]*PoseidonT2: the code at 0x[0-9a-fA-F]{40} /, (c) => { Object.assign(c.creations[0], { hash: registryTx, address: REGISTRY, block: Number(BigInt(registryReceipt.blockNumber)) }); });
    await tampered("a checkpoint that lists the second library first", /is not a checkpoint of this network's library deploy[\s\S]*created in that order/, (c) => { c.creations[0].name = "PoseidonT3"; });
    writeFileSync(checkpointPath, "{ not json");
    await refused("a checkpoint that is not JSON", /libraries-checkpoint\.json: [\s\S]*nothing was sent now/, libraryStage);
    // A creation that was sent and never seen confirmed is adopted from its receipt. Shown on a
    // fork of this chain, which adopts and creates like the real run and writes nothing.
    const sentOnly = JSON.stringify({ ...checkpoint, creations: [{ ...first, address: null, block: null }] }, null, 2) + "\n";
    writeFileSync(checkpointPath, sentOnly);
    const forked = deploy([...mainnet, "--deploy-libraries", "--fork"]);
    ok(forked.status === 0 && forked.out.includes(`PoseidonT2 adopted from`) && forked.out.includes(first.address) && /PoseidonT3 created at 0x/.test(forked.out) && !/PoseidonT2 created at/.test(forked.out) && readFileSync(checkpointPath, "utf8") === sentOnly && (await nonceOf(deployerAddress)) === 1, `a fork rehearsal adopts a creation the checkpoint only saw sent, creates the other on the fork, and leaves the checkpoint as it was${forked.status === 0 ? "" : `\n${forked.out}`}`);
    writeFileSync(checkpointPath, checkpointBytes);

    // The same command again, with the checkpoint as the stopped run left it.
    const blockBefore = await block();
    const libraries = deploy(libraryStage);
    ok(libraries.status === 0, `--deploy-libraries --broadcast, run again, succeeds${libraries.status === 0 ? "" : `\n${libraries.out}`}`);
    if (libraries.status !== 0) return;
    ok(libraries.out.includes(`PoseidonT2 adopted from`) && libraries.out.includes(`${first.address} (tx ${first.hash}, block ${first.block})`) && !/PoseidonT2 created at/.test(libraries.out) && /PoseidonT3 created at 0x/.test(libraries.out), "the rerun adopts PoseidonT2 from the checkpoint and creates only PoseidonT3");
    ok((await nonceOf(deployerAddress)) === 2 && (await block()) === blockBefore + 1, "exactly one more transaction left the deployer: two creations in all, not three");
    ok(!existsSync(checkpointPath), "the checkpoint is removed once the pair is pinned");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    const pair = libraryAddressesFor(manifest, 1);
    ok(pair !== null && JSON.stringify(libraryAddressesFor(manifest, 11155111)) === JSON.stringify(libraryAddressesFor(JSON.parse(committedManifest), 11155111)) && manifest.schemaVersion === 1, "the pair is pinned under chain 1, Sepolia's pair is untouched, the manifest is still schemaVersion 1");
    ok(JSON.stringify(manifest.contracts) === JSON.stringify(JSON.parse(committedManifest).contracts) && JSON.stringify(manifest.libraries) === JSON.stringify(JSON.parse(committedManifest).libraries), "no bytecode identity changed");
    const libraryAudit = JSON.parse(readFileSync(join(networkRoot, "mainnet/libraries-deploy.json"), "utf8"));
    ok(pair.PoseidonT2.toLowerCase() === first.address.toLowerCase() && libraryAudit.transactions[0].hash === first.hash && libraryAudit.transactions[0].block === first.block && /PoseidonT2 came from an earlier run/.test(libraryAudit.note || "") && /^[0-9a-f]{64}$/.test(libraryAudit.launchApprovalSha256 || ""), "the pinned PoseidonT2 is the adopted one; the audit file lists both creations, says which was adopted, and carries the approval's hash");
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
    const runFile = join(work, "broadcast/DeployRegistry.s.sol/1/run-latest.json");
    ok(existsSync(runFile) && JSON.parse(readFileSync(runFile, "utf8")).chain === 1, "forge wrote its broadcast under the chain 1 folder, where the script looked for it");
    let contractGas = 0n;
    for (const tx of audit.transactions) contractGas += BigInt((await rpc(url, "eth_getTransactionReceipt", [tx.hash])).gasUsed);
    ok(contractGas <= DEPLOY_GAS && libraryGas + contractGas <= LIBRARY_GAS + DEPLOY_GAS, `the four contracts used ${contractGas} gas; all six creations used ${libraryGas + contractGas}, inside the ${LIBRARY_GAS + DEPLOY_GAS} the library gate requires`);
    const linked = await rpc(url, "eth_getCode", [staked.hasher, "latest"]);
    ok(linked.toLowerCase().includes(pair.PoseidonT2.slice(2).toLowerCase()) && linked.toLowerCase().includes(pair.PoseidonT3.slice(2).toLowerCase()), "the deployed hasher links the chain 1 library pair");

    console.log("recording an already-sent chain 1 deploy:");
    rmSync(approvalPath);
    await refused("recording a chain 1 deploy with no approval on file", noApproval, [...mainnet, "--from-broadcast", runFile, "--record-rpc-url", RECORD_RPC]);
    approve(["contracts"]);
    const recorded = deploy([...mainnet, "--from-broadcast", runFile, "--record-rpc-url", RECORD_RPC]);
    const again = recorded.status === 0 ? JSON.parse(readFileSync(join(networkRoot, "mainnet/deployment.json"), "utf8")) : null;
    ok(recorded.status === 0 && JSON.stringify(again.admission.roots.staked) === JSON.stringify(staked), `--from-broadcast rebuilds the same staked root from forge's chain 1 file${recorded.status === 0 ? "" : `\n${recorded.out}`}`);
    // An endpoint on the right chain that does not hold this deploy (a provider that is not in
    // sync, a URL for another network with the same chain id): the chain id check passes, the
    // read-back does not, and the record on disk stays as it was.
    const recordBytes = readFileSync(join(networkRoot, "mainnet/deployment.json"), "utf8");
    const stale = await refused("a record endpoint on chain 1 that does not hold the deploy", /read-back through the record's own endpoints failed[\s\S]*record endpoint 2 \(https:\/\/empty\.example\.test\): [\s\S]*no record was written/, [...mainnet, "--from-broadcast", runFile, "--record-rpc-url", `${RECORD_RPC},${EMPTY_RPC}`]);
    ok(readFileSync(join(networkRoot, "mainnet/deployment.json"), "utf8") === recordBytes && !/record endpoint 1/.test(stale) && !/wrote /.test(stale), "the record was not rewritten, and the endpoint that does hold the deploy is not blamed");
    cpSync(runFile, join(work, "run-sepolia.json"));
    writeFileSync(join(work, "run-sepolia.json"), JSON.stringify({ ...JSON.parse(readFileSync(runFile, "utf8")), chain: 11155111 }));
    await refused("a broadcast file from another chain", /is a chain 11155111 run; this network is on chain 1/, [...mainnet, "--from-broadcast", join(work, "run-sepolia.json"), "--record-rpc-url", RECORD_RPC]);

    ok(readFileSync(join(ROOT, "deploy/v4/public-stake-v1-bytecode.json"), "utf8") === committedManifest && spawnSync("git", ["status", "--porcelain", "network", "deploy"], { cwd: ROOT, encoding: "utf8" }).stdout === networkBefore, "nothing under network/ or deploy/ in the repository was written");
  } finally {
    for (const chain of chains) chain.kill();
    rmSync(work, { recursive: true, force: true });
  }
}

const outcome = await main();
if (failures) { console.log(`\nFAIL: ${failures} deploy-contracts chain id 1 check(s)`); process.exit(1); }
if (outcome !== "skipped") console.log("\nPASS: deploy-contracts chain id 1 selftest");

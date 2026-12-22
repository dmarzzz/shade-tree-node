// scripts/deploy-contracts.mjs unit checks (fast lane, no chain): economics validation, the
// network's chain id and RPC, the four contracts' constructor arguments, argument parsing, the
// production gate, the launch approval, the record template, the registry's interface, the two
// checkpoints (the libraries' and the four contracts'), the questions asked of the record's own endpoints (against stubs and a loopback
// HTTP server) and the gas gates. The end-to-end run on a chain id 1
// Anvil is scripts/deploy-contracts.anvil.selftest.mjs; the `--fork` rehearsal needs an RPC of
// the network's chain and runs by hand or in the staging workflow.
//
//   node scripts/deploy-contracts.selftest.mjs

import { spawnSync } from "node:child_process";
import { chmodSync, closeSync, existsSync, fsyncSync, linkSync, lstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync, writeSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { AbiCoder, Transaction, Wallet, getCreateAddress } from "ethers";
import {
  DEPLOY_GAS, GAS_PRICE_HEADROOM, LAUNCH_STAGES, LIBRARY_GAS, RECORD_READ_BACK, REGISTRY_PROBE, adoptContractCheckpoint, adoptLibraryCheckpoint, buildRecord, constructorArgs, contractArtifactProblem, contractCheckpointProblems, contractDeployGas, contractMismatch, deployIsRecorded, deployRpcUrls, nextNonce,
  deployedFromBroadcast, draftRecordErrors, expectedChainId, gasGate, gatewayRegistryProblem, launchApprovalProblem, launchGate, CHECKPOINT_MODE, checkpointModeProblem, libraryCheckpointProblems, outstandingCreation, recordThenSubmit, writeFileAtomic,
  libraryDeployGas, parseArgs, productionGate, recordEndpointName, recordEndpointProblems, recordEndpointReadBack, recordRpcUrlsFor, registryAnswerProblem,
  sourcifyVerifyUrl, stakedRoot, templateProblems, validateEconomics,
  checkpointFileProblem, childEnv, economicsDigest, economicsProblem, lockNetwork, redeployProblem,
  FORK_ENV_KEPT, FORK_SUFFIX, forkCommandEnv, forkEnvProblem, forkOutProblem, forkRecordOf, forkRecordShapeErrors, isLoopbackUrl, recordShapeErrors, resolvedPath,
} from "./deploy-contracts.mjs";
import { validateDeploymentRecord as preflightRecord } from "../deploy/v4/preflight.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let failures = 0;
const ok = (cond, msg) => { if (cond) console.log(`  ok   ${msg}`); else { console.log(`  FAIL ${msg}`); failures++; } };
const copy = (v) => JSON.parse(JSON.stringify(v));
const throws = (fn) => { try { fn(); return false; } catch { return true; } };
const message = (fn) => { try { fn(); return ""; } catch (error) { return error.message; } };
const SEPOLIA_ID = 11155111;
const MAINNET_ID = 1;
const REGISTRY = "0x94ECeD0C1c7a8793a5c901c8C1995C8E7039A868";
const SOURCE = readFileSync(join(ROOT, "scripts/deploy-contracts.mjs"), "utf8");

for (const network of ["sepolia", "sepolia-staging", "mainnet"]) {
  const econ = JSON.parse(readFileSync(join(ROOT, "network", network, "economics.json"), "utf8"));
  ok(validateEconomics(econ, network).length === 0, `network/${network}/economics.json is valid`);
}
const econ = JSON.parse(readFileSync(join(ROOT, "network/sepolia/economics.json"), "utf8"));
const errs = (mutate) => { const e = copy(econ); mutate(e); return validateEconomics(e, "sepolia"); };
ok(errs((e) => { e.tiers = e.tiers.filter((t) => t.limit !== 8); }).some((m) => m.startsWith("tiers")), "tier 8 is required (the contract always admits it)");
ok(errs((e) => { e.defaultLimit = 2; }).some((m) => m.startsWith("defaultLimit")), "the default tier must be admitted");
const two = (e) => { e.tiers = [{ limit: 1, bondWei: "1" }, ...e.tiers.filter((t) => t.limit === 8)]; e.defaultLimit = 1; };
ok(errs(two).length === 0, "a table with a tier beside 8 is still valid");
ok(errs((e) => { two(e); e.tiers.reverse(); }).some((m) => m.startsWith("tiers")), "tiers must ascend");
ok(errs((e) => { e.tiers = [{ limit: 8, bondWei: "10000000000000000" }]; e.defaultLimit = 8; }).length === 0, "tier 8 alone is a valid table (the one tier the contract always admits)");
ok(!("sponsorSeats" in econ), "production economics carries no sponsor seat pool (decided 2026-10-05)");
ok(errs((e) => { e.tiers[0].bondWei = "0"; }).some((m) => m.startsWith("tiers[0]")), "a zero bond is rejected");
ok(errs((e) => { e.unbondingSeconds = 3719; }).some((m) => m.startsWith("unbondingSeconds")), "unbonding below F+E+C is rejected");
ok(errs((e) => { e.slash.rewardDivisor = 1; }).some((m) => m.startsWith("slash")), "a slash split that burns under half is rejected");
ok(errs((e) => { e.network = "mainnet"; }).some((m) => m.startsWith("network")), "the file must name its own network");


// ---- the network's chain ----
console.log("the network's chain:");
const mainnetEcon = JSON.parse(readFileSync(join(ROOT, "network/mainnet/economics.json"), "utf8"));
const stagingEcon = JSON.parse(readFileSync(join(ROOT, "network/sepolia-staging/economics.json"), "utf8"));
ok(!/\bSEPOLIA\b/.test(SOURCE) && SOURCE.split("\n").filter((line) => /11155111/.test(line) && !/^\s*\/\//.test(line)).join("\n") === "const DEFAULT_RPCS = { 11155111: PUBLIC_RPCS };",
  "the script holds no Sepolia chain constant: the one line that names 11155111 keys the public default RPCs");
ok(expectedChainId({ network: "sepolia", chainId: null }, econ) === SEPOLIA_ID && expectedChainId({ network: "mainnet", chainId: null }, mainnetEcon) === MAINNET_ID, "each committed network names its chain in economics.json (Sepolia 11155111, mainnet 1)");
const noChain = (() => { const e = copy(econ); delete e.chainId; return e; })();
ok(validateEconomics(noChain, "sepolia").length === 0 && expectedChainId({ network: "sepolia", chainId: MAINNET_ID }, noChain) === MAINNET_ID, "--chain-id names the chain when the file names none");
ok(/names no chain/.test(message(() => expectedChainId({ network: "sepolia", chainId: null }, noChain))), "a network that names no chain is refused: nothing defaults to Sepolia");
ok(expectedChainId({ network: "sepolia", chainId: SEPOLIA_ID }, econ) === SEPOLIA_ID && /contradicts/.test(message(() => expectedChainId({ network: "sepolia", chainId: MAINNET_ID }, econ))), "--chain-id must agree with the file, and a contradiction is refused");
for (const chainId of [31337, 17000, 8453, 5, 0]) {
  ok(/not allowed/.test(message(() => expectedChainId({ network: "x", chainId }, noChain))), `--chain-id ${chainId} is off the allowlist and refused`);
}
for (const chainId of ["1", "11155111", 1.5, null, true, 31337, 0, -1, [1], { toString: () => "1" }]) {
  ok(errs((e) => { e.chainId = chainId; }).some((m) => m.startsWith("chainId")), `economics chainId ${JSON.stringify(chainId)} is rejected`);
}
ok(errs((e) => { e.chainId = MAINNET_ID; }).length === 0, "economics chainId 1 is valid");
for (const rehearsal of ["true", 1, null, "yes", []]) {
  ok(errs((e) => { e.rehearsal = rehearsal; }).some((m) => m.startsWith("rehearsal")), `economics rehearsal ${JSON.stringify(rehearsal)} is rejected (a marker that is not exactly true or false)`);
}
ok(mainnetEcon.status === "placeholder" && /PLACEHOLDER/.test(mainnetEcon.decisionRef) && mainnetEcon.rehearsal === undefined, "network/mainnet/economics.json is a marked placeholder and not a rehearsal");
ok(JSON.stringify([mainnetEcon.tiers, mainnetEcon.defaultLimit, mainnetEcon.unbondingSeconds, mainnetEcon.slash, mainnetEcon.sessionTickets]) === JSON.stringify([econ.tiers, econ.defaultLimit, econ.unbondingSeconds, econ.slash, econ.sessionTickets]), "its numbers are the Sepolia values, not invented ones");

ok(deployRpcUrls({ rpcUrls: null }, SEPOLIA_ID).length === 2 && deployRpcUrls({ rpcUrls: null }, SEPOLIA_ID).every((url) => /sepolia/.test(url)), "Sepolia keeps its public default RPCs");
ok(/--rpc-url/.test(message(() => deployRpcUrls({ rpcUrls: null }, MAINNET_ID))) && /--rpc-url/.test(message(() => deployRpcUrls({ rpcUrls: [] }, MAINNET_ID))), "off Sepolia there is no default: --rpc-url is required");
ok(deployRpcUrls({ rpcUrls: ["http://127.0.0.1:8545"] }, MAINNET_ID)[0] === "http://127.0.0.1:8545" && deployRpcUrls({ rpcUrls: ["https://own.example"] }, SEPOLIA_ID)[0] === "https://own.example", "an explicit RPC is used on any chain");
ok(/--rpc-url/.test(message(() => deployRpcUrls({ rpcUrls: null }, "__proto__"))) && /--rpc-url/.test(message(() => deployRpcUrls({ rpcUrls: null }, "constructor"))), "a hostile chain key finds no default");

const CONTRACT_NAMES = ["RateCommitmentHasher", "WithdrawGroth16Verifier", "WithdrawVerifier", "StakedReputationSet"];
const contractAt = (name) => "0x" + String(CONTRACT_NAMES.indexOf(name) + 1).repeat(40);
const setArgs = (economics) => AbiCoder.defaultAbiCoder().decode(["uint256", "uint256", "uint256", "address", "address", "uint256[]", "uint256[]", "uint256"], constructorArgs("StakedReputationSet", economics, contractAt));
const threeTiers = { ...copy(econ), tiers: [{ limit: 1, bondWei: "5" }, { limit: 8, bondWei: "70" }, { limit: 32, bondWei: "900" }] };
const [bond, unbonding, minUnbonding, withdrawVerifierArg, hasherArg, limits, bonds, divisor] = setArgs(threeTiers);
ok(bond === 70n && limits.join() === "1,32" && bonds.join() === "5,900", "tier 8 becomes BOND; the other tiers become the extra table, in order");
const oneTier = setArgs({ ...copy(econ), tiers: [{ limit: 8, bondWei: "10000000000000000" }], defaultLimit: 8 });
ok(oneTier[0] === 10n ** 16n && oneTier[5].length === 0 && oneTier[6].length === 0, "a one-tier table deploys with empty extra limits and bonds");
ok(divisor === 10n && unbonding === 86400n && minUnbonding === 3720n, "slash split, unbonding and the F+E+C floor are passed through");
ok(withdrawVerifierArg === contractAt("WithdrawVerifier") && hasherArg === contractAt("RateCommitmentHasher") && constructorArgs("WithdrawVerifier", econ, contractAt) === "0x" + contractAt("WithdrawGroth16Verifier").slice(2).padStart(64, "0"), "the set names the exit verifier and the hasher, and the exit verifier names the Groth16 one");
ok(constructorArgs("RateCommitmentHasher", econ, contractAt) === "0x" && constructorArgs("WithdrawGroth16Verifier", econ, contractAt) === "0x" && throws(() => constructorArgs("MockWithdrawVerifier", econ, contractAt)), "the other two take no arguments, and no other contract is known: the mock verifier cannot be deployed here");
ok(!/spawnSync\("forge", \["script"/.test(SOURCE) && !/SHADE_TREE_DEPLOYER_KEY:/.test(SOURCE), "the script does not send through forge script and hands the deployer key to no other program");

// ---- what a child process inherits ----
console.log("the deployer key and child processes:");
{
  const KEY = "0x" + "a7".repeat(32);
  const caller = { ...process.env, SHADE_TREE_DEPLOYER_KEY: KEY, SHADE_TREE_SMOKE_KEY: "0x" + "b8".repeat(32), SELFTEST_ALIAS: KEY.slice(2).toUpperCase(), SELFTEST_KEPT: "kept", ETHERSCAN_API_KEY: "selftest" };
  const seen = JSON.parse(spawnSync(process.execPath, ["-e", "console.log(JSON.stringify(process.env))"], { env: childEnv(caller), encoding: "utf8" }).stdout);
  ok(!["SHADE_TREE_DEPLOYER_KEY", "SHADE_TREE_SMOKE_KEY", "SELFTEST_ALIAS"].some((name) => name in seen) && !/a7a7a7|b8b8b8/i.test(JSON.stringify(seen)), "a child started with childEnv has neither name of the deployer key, nor another variable that holds the same key");
  ok(seen.SELFTEST_KEPT === "kept" && seen.PATH === process.env.PATH && seen.ETHERSCAN_API_KEY === "selftest" && caller.SHADE_TREE_DEPLOYER_KEY === KEY, "everything else is passed on, and the caller's own environment is not changed");
  ok(childEnv({ SHADE_TREE_DEPLOYER_KEY: "", EMPTY: "" }).EMPTY === "", "an empty key variable does not take other empty variables with it");
  // The script itself, with a forge on PATH that writes down what it was given.
  const dir = mkdtempSync(join(tmpdir(), "shadenet-child-env-"));
  try {
    const dump = join(dir, "forge.env");
    writeFileSync(join(dir, "forge"), `#!/bin/sh\nenv > '${dump}'\nexit 1\n`);
    chmodSync(join(dir, "forge"), 0o755);
    const run = spawnSync(process.execPath, [join(ROOT, "scripts/deploy-contracts.mjs"), "--network", "mainnet", "--deploy-libraries", "--fork", "--rpc-url", "http://127.0.0.1:1"], { cwd: ROOT, encoding: "utf8", timeout: 60_000, env: { ...caller, PATH: `${dir}:${process.env.PATH}` } });
    const given = existsSync(dump) ? readFileSync(dump, "utf8") : "";
    ok(/forge build failed/.test(run.stderr) && /^SELFTEST_KEPT=kept$/m.test(given) && !/SHADE_TREE_DEPLOYER_KEY|SHADE_TREE_SMOKE_KEY|SELFTEST_ALIAS|a7a7a7|b8b8b8/i.test(given), `the forge build the script starts does not inherit the key${given ? "" : `\n${run.stdout}${run.stderr}`}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  const spawns = SOURCE.split(/(?=\bspawn(?:Sync)?\()/).slice(1).filter((text) => !/^spawn(?:Sync)?\((?:opts\.forkCommand|\))/.test(text));
  ok(spawns.length === 9 && spawns.every((text) => /env: childEnv\(\)/.test(text.slice(0, text.indexOf("\n")))), `every other program the script starts gets that environment too (${spawns.length} calls)`);
}

// ---- one run at a time ----
console.log("the network lock:");
{
  const dir = mkdtempSync(join(tmpdir(), "shadenet-lock-"));
  try {
    const absent = lockNetwork(dir, { tool: "shadenet-selftest-no-such-tool" });
    ok(absent.fd === undefined && /cannot be locked: .* is not on PATH/.test(absent.problem), "with no flock on PATH the run is refused, not let through unlocked");
    if (spawnSync("flock", ["--version"]).error) {
      console.log("  skip the lock itself: flock is not on PATH");
    } else {
      const first = lockNetwork(dir);
      const second = lockNetwork(dir);
      ok(Number.isInteger(first.fd) && second.fd === undefined && /another deploy-contracts run of this network is in progress/.test(second.problem), "the first run has the lock after its helper has exited, and a second is refused");
      ok(readdirSync(dir).length === 0, "the lock leaves no file behind that could go stale");
      closeSync(first.fd);
      const third = lockNetwork(dir);
      ok(Number.isInteger(third.fd), "once the holder's descriptor is closed, as the kernel does when a process ends, the lock is free");
      if (third.fd !== undefined) closeSync(third.fd);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  const main = SOURCE.slice(SOURCE.indexOf("async function main()"));
  const lock = main.indexOf("lockNetwork(netDir)");
  ok(lock > 0 && ["readFileSync(opts.manifestPath", "return deployLibraries(", "readCheckpoint(checkpointFile", "loadTemplate(opts, netDir)", 'join(netDir, "deployment.json")'].every((needle) => main.indexOf(needle) > lock), "main takes it before the manifest, either checkpoint or the record is read");
}

// ---- a second set only on request ----
console.log("a network that is already deployed:");
{
  const SET = "0x" + "Ab".repeat(20);
  const recordWith = (staked) => ({ admission: { roots: { staked } } });
  const deployed = recordWith({ contract: SET, deployTx: "0x" + "12".repeat(32) });
  ok(redeployProblem(null, null) === null && redeployProblem(recordWith(null), null) === null, "no record, or a pending one, is a first deploy");
  ok(new RegExp(`already deployed: its record names the set ${SET}[\\s\\S]*pass --redeploy ${SET}`).test(redeployProblem(deployed, null) || ""), "a record that names a set refuses a broadcast, and says how a redeploy is asked for");
  ok(redeployProblem(deployed, SET.toLowerCase()) === null, "--redeploy with that set's address allows one");
  ok(/that deploy is complete/.test(redeployProblem(deployed, "0x" + "cd".repeat(20)) || "") && /names no deployed set/.test(redeployProblem(null, SET) || ""), "with another address, or nothing to replace, it does not: the flag is used up by the redeploy it allowed");
  ok(parseArgs(["--network", "sepolia", "--broadcast", "--redeploy", SET], {}).redeploy === SET && parseArgs(["--network", "sepolia", "--broadcast"], {}).redeploy === null, "--redeploy parses with --broadcast and is absent by default");
  ok([["--fork", "--redeploy", SET], ["--from-broadcast", "run.json", "--redeploy", SET], ["--broadcast", "--deploy-libraries", "--redeploy", SET], ["--broadcast", "--redeploy"], ["--broadcast", "--redeploy", "yes"]].every((args) => throws(() => parseArgs(["--network", "sepolia", ...args], {}))), "it needs an address and goes with no other mode");
}

ok(throws(() => parseArgs(["--network", "sepolia"])), "exactly one of --fork / --broadcast is required");
ok(throws(() => parseArgs(["--network", "sepolia", "--fork", "--broadcast"])), "--fork and --broadcast are exclusive");
ok(throws(() => parseArgs(["--network", "sepolia", "--fork", "--verify"])), "--verify needs --broadcast");
ok(parseArgs(["--network", "sepolia-staging", "--broadcast", "--verify"]).verify, "staging broadcast with verification parses");
ok(parseArgs(["--network", "sepolia", "--from-broadcast", "run-latest.json", "--verify"]).fromBroadcast === "run-latest.json", "recording an already-sent deploy parses, with verification");
ok(throws(() => parseArgs(["--network", "sepolia", "--broadcast", "--from-broadcast", "run-latest.json"])) && throws(() => parseArgs(["--network", "sepolia", "--from-broadcast"])), "--from-broadcast is its own mode and needs the file");
ok(parseArgs(["--network", "mainnet", "--fork", "--chain-id", "1"], {}).chainId === 1 && parseArgs(["--network", "mainnet", "--fork"], {}).chainId === null, "--chain-id parses as a decimal chain id and is absent by default");
for (const bad of ["0x1", "1e3", "01", "-1", "1.0", "mainnet", "", " 1", "99999999999999999"]) {
  ok(throws(() => parseArgs(["--network", "mainnet", "--fork", "--chain-id", bad], {})), `--chain-id ${JSON.stringify(bad)} is refused`);
}
ok(parseArgs(["--network", "mainnet", "--fork"], {}).rpcUrls === null && parseArgs(["--network", "mainnet", "--fork"], { SHADE_TREE_RPC_URL: "https://a.example, https://b.example" }).rpcUrls.length === 2, "no RPC is assumed at parse time; SHADE_TREE_RPC_URL is an explicit list");
ok(parseArgs(["--network", "mainnet", "--fork", "--rpc-url", "https://c.example"], { SHADE_TREE_RPC_URL: "https://a.example" }).rpcUrls.join() === "https://c.example", "--rpc-url beats the environment");
ok(throws(() => parseArgs(["--network", "mainnet", "--fork", "--rpc-url", ","], {})) && throws(() => parseArgs(["--network", "mainnet", "--fork", "--record-rpc-url", " , "], {})), "an RPC list with no endpoint in it is refused");
ok(parseArgs(["--network", "mainnet", "--deploy-libraries", "--broadcast", "--verify"], {}).deployLibraries && parseArgs(["--network", "mainnet", "--deploy-libraries", "--fork"], {}).deployLibraries, "the library deploy runs on a fork or for real");
ok(throws(() => parseArgs(["--network", "mainnet", "--deploy-libraries"], {})) && throws(() => parseArgs(["--network", "mainnet", "--deploy-libraries", "--from-broadcast", "run.json"], {})), "the library deploy needs --fork or --broadcast and has nothing to record from a file");
ok(parseArgs(["--network", "mainnet", "--fork", "--record-template", "t.json", "--record-rpc-url", "https://a.example,https://b.example"], {}).recordRpcUrls.length === 2, "the record template and the record's own RPC list are explicit inputs");

const devLock = { trust: "UNTRUSTED-TESTNET", ceremony: { status: "not-run" } };
const doneLock = { trust: "CEREMONY", ceremony: { status: "complete" } };
const finalEcon = { ...copy(econ), status: "final" };
const placeholderEcon = { ...copy(econ), status: "placeholder" };
console.log("the production gate:");
ok(/H2/.test(productionGate({ network: "sepolia", broadcast: true }, placeholderEcon, doneLock, SEPOLIA_ID) || ""), "production refuses placeholder economics (H2)");
ok(/H3/.test(productionGate({ network: "sepolia", broadcast: true }, finalEcon, devLock, SEPOLIA_ID) || ""), "production refuses dev proving keys (H3)");
ok(productionGate({ network: "sepolia", broadcast: true }, finalEcon, doneLock, SEPOLIA_ID) === null, "production proceeds with final economics and ceremony keys");
ok(productionGate({ network: "sepolia", fork: true, broadcast: false }, econ, devLock, SEPOLIA_ID) === null, "a fork rehearsal of production is always allowed");
ok(stagingEcon.rehearsal === true && productionGate({ network: "sepolia-staging", broadcast: true }, { ...copy(stagingEcon), status: "placeholder" }, devLock, SEPOLIA_ID) === null, "staging is marked as a rehearsal by a field, and deploys with placeholder economics and dev keys");

ok(/H2/.test(productionGate({ network: "sepolia", fromBroadcast: "run-latest.json" }, placeholderEcon, doneLock, SEPOLIA_ID) || ""), "recording a production deploy passes the same gates as sending one");

// The gate reads a field, never the name. It used to return null for every network not called
// "sepolia", so each of these would have broadcast.
const realLock = JSON.parse(readFileSync(join(ROOT, "testdata/zk-artifacts.lock.json"), "utf8"));
ok(/H2/.test(productionGate({ network: "mainnet", broadcast: true }, mainnetEcon, realLock, MAINNET_ID) || ""), "a network called mainnet is gated: the committed placeholder economics cannot broadcast");
ok(/H2/.test(productionGate({ network: "mainnet", fromBroadcast: "run-latest.json" }, mainnetEcon, realLock, MAINNET_ID) || "") && /H2/.test(productionGate({ network: "mainnet", broadcast: true, deployLibraries: true }, mainnetEcon, realLock, MAINNET_ID) || ""), "nor can it record a deploy or broadcast the libraries");
ok(productionGate({ network: "mainnet", fork: true }, mainnetEcon, devLock, MAINNET_ID) === null, "the placeholder can still be rehearsed on a fork");
ok(/H3/.test(productionGate({ network: "mainnet", broadcast: true }, { ...copy(mainnetEcon), status: "final" }, devLock, MAINNET_ID) || "") && productionGate({ network: "mainnet", broadcast: true }, { ...copy(mainnetEcon), status: "final" }, doneLock, MAINNET_ID) === null, "mainnet deploys from final economics with ceremony keys, and from nothing less");
const unmarked = (() => { const e = { ...copy(stagingEcon), status: "placeholder" }; delete e.rehearsal; return e; })();
for (const network of ["sepolia-staging", "staging", "rehearsal", "testnet", "devnet", "mainnet-staging", "sepolia"]) {
  ok(/H2/.test(productionGate({ network, broadcast: true }, unmarked, doneLock, SEPOLIA_ID) || ""), `a network called ${network} with no rehearsal field is gated`);
}
ok(productionGate({ network: "mainnet", broadcast: true }, { ...unmarked, rehearsal: true }, devLock, SEPOLIA_ID) === null, "the exemption follows the field whatever the network is called");
for (const rehearsal of ["true", 1, "yes", {}, [true], null, false]) {
  ok(/H2/.test(productionGate({ network: "staging", broadcast: true }, { ...unmarked, rehearsal }, doneLock, SEPOLIA_ID) || ""), `rehearsal ${JSON.stringify(rehearsal)} is not the marker and stays gated`);
}
ok(/does not allow/.test(productionGate({ network: "mainnet", broadcast: true }, { ...copy(mainnetEcon), rehearsal: true }, doneLock, MAINNET_ID) || ""), "marking a chain id 1 network as a rehearsal exempts nothing: rehearsals are for testnets");
for (const chainId of [undefined, null, "11155111", 31337]) {
  ok(productionGate({ network: "staging", broadcast: true }, { ...unmarked, rehearsal: true }, doneLock, chainId) !== null, `a rehearsal on chain ${JSON.stringify(chainId) ?? "undefined"} is gated`);
}

// ---- the launch approval: a real-value chain needs the owner's recorded decision ----
// Final economics and ceremony keys used to be enough on every chain. The committed lock already
// says the ceremony is complete, so the day the mainnet bond became final both stages would have
// broadcast with no launch decision on file.
console.log("the launch approval:");
const finalMainnet = { ...copy(mainnetEcon), status: "final" };
const approved = { schemaVersion: 1, network: "mainnet", chainId: MAINNET_ID, status: "approved", decisionRef: "selftest: owner approval, issue and date", covers: ["libraries", "contracts"] };
const contractsRun = { network: "mainnet", broadcast: true };
const librariesRun = { network: "mainnet", broadcast: true, deployLibraries: true };
const recordingRun = { network: "mainnet", fromBroadcast: "run-latest.json" };
ok(realLock.ceremony.status === "complete" && realLock.trust !== "UNTRUSTED-TESTNET" && productionGate(contractsRun, finalMainnet, realLock, MAINNET_ID) === null && productionGate(librariesRun, finalMainnet, realLock, MAINNET_ID) === null, "with a final bond the production gate is open on mainnet today: the committed lock already records a complete ceremony");
for (const [stage, run] of [["contracts", contractsRun], ["libraries", librariesRun], ["contracts", recordingRun]]) {
  const refusal = launchGate(run, MAINNET_ID, undefined) || "";
  ok(/real-value chain/.test(refusal) && refusal.includes(`the ${stage} stage`) && /network\/mainnet\/launch-approval\.json does not exist/.test(refusal) && /Nothing was sent/.test(refusal), `final economics, a complete ceremony and no approval: ${run.fromBroadcast ? "recording" : "broadcasting"} the ${stage} stage on chain 1 is refused, and the refusal names the missing file`);
}
ok(launchGate(contractsRun, MAINNET_ID, approved) === null && launchGate(librariesRun, MAINNET_ID, approved) === null && launchGate(recordingRun, MAINNET_ID, approved) === null, "an approval that covers both stages opens both");
const malformedApprovals = [
  ["a JSON array", () => [approved], /must be a JSON object/],
  ["null", () => null, /must be a JSON object/],
  ["a string", () => "approved", /must be a JSON object/],
  ["no schemaVersion", (a) => { delete a.schemaVersion; return a; }, /schemaVersion must be 1/],
  ["schemaVersion 2", (a) => { a.schemaVersion = 2; return a; }, /schemaVersion must be 1/],
  ["another network's name", (a) => { a.network = "sepolia"; return a; }, /network must be "mainnet" \(it says "sepolia"\)/],
  ["no network", (a) => { delete a.network; return a; }, /network must be "mainnet"/],
  ["Sepolia's chain id", (a) => { a.chainId = SEPOLIA_ID; return a; }, /chainId must be 1, the chain this network deploys to \(it says 11155111\)/],
  ["the chain id as a string", (a) => { a.chainId = "1"; return a; }, /chainId must be 1/],
  ["no chain id", (a) => { delete a.chainId; return a; }, /chainId must be 1/],
  ["status pending", (a) => { a.status = "pending"; return a; }, /status must be "approved" \(it says "pending"\)/],
  ["status true", (a) => { a.status = true; return a; }, /status must be "approved"/],
  ["no status", (a) => { delete a.status; return a; }, /status must be "approved"/],
  ["an empty decisionRef", (a) => { a.decisionRef = ""; return a; }, /decisionRef must say/],
  ["a blank decisionRef", (a) => { a.decisionRef = "   "; return a; }, /decisionRef must say/],
  ["no decisionRef", (a) => { delete a.decisionRef; return a; }, /decisionRef must say/],
  ["a decisionRef that is not text", (a) => { a.decisionRef = { by: "someone" }; return a; }, /decisionRef must say/],
  ["no covers", (a) => { delete a.covers; return a; }, /covers must list/],
  ["empty covers", (a) => { a.covers = []; return a; }, /covers must list/],
  ["covers as a string", (a) => { a.covers = "contracts"; return a; }, /covers must list/],
  ["an unknown stage in covers", (a) => { a.covers = ["contracts", "everything"]; return a; }, /covers must list/],
  ["a stage named twice", (a) => { a.covers = ["contracts", "contracts"]; return a; }, /covers must list/],
];
for (const [name, mutate, pattern] of malformedApprovals) {
  const approval = mutate(copy(approved));
  const refusals = [contractsRun, librariesRun, recordingRun].map((run) => launchGate(run, MAINNET_ID, approval) || "");
  ok(refusals.every((refusal) => pattern.test(refusal) && /does not give one/.test(refusal)), `an approval with ${name} approves nothing, and the refusal says which field (${(refusals[0].match(/does not give one: (.*)\. Nothing/) || [])[1]})`);
}
const librariesOnly = { ...copy(approved), covers: ["libraries"] };
const contractsOnly = { ...copy(approved), covers: ["contracts"] };
ok(launchGate(librariesRun, MAINNET_ID, librariesOnly) === null && /covers libraries and not the contracts stage/.test(launchGate(contractsRun, MAINNET_ID, librariesOnly) || "") && /not the contracts stage/.test(launchGate(recordingRun, MAINNET_ID, librariesOnly) || ""), "an approval that covers only the libraries lets the libraries through and still refuses the contracts");
ok(launchGate(contractsRun, MAINNET_ID, contractsOnly) === null && /covers contracts and not the libraries stage/.test(launchGate(librariesRun, MAINNET_ID, contractsOnly) || ""), "and one that covers only the contracts does not approve the libraries");
ok(LAUNCH_STAGES.join() === "libraries,contracts" && launchApprovalProblem(approved, { network: "mainnet", chainId: MAINNET_ID, stage: "verify" }) !== null, "the stages are the libraries and the contracts; an approval covers nothing else");
ok(launchGate({ network: "mainnet", fork: true }, MAINNET_ID, undefined) === null && launchGate({ network: "mainnet", fork: true, deployLibraries: true }, MAINNET_ID, undefined) === null, "a fork rehearsal on chain 1 needs no approval, for either stage");
for (const network of ["sepolia", "sepolia-staging"]) {
  ok([{ network, broadcast: true }, { network, broadcast: true, deployLibraries: true }, { network, fromBroadcast: "run.json" }, { network, fork: true }].every((run) => launchGate(run, SEPOLIA_ID, undefined) === null), `${network} on Sepolia needs no launch approval: its flow is as it was`);
}
ok(productionGate({ network: "sepolia-staging", broadcast: true }, stagingEcon, realLock, SEPOLIA_ID) === null && productionGate({ network: "sepolia", broadcast: true }, finalEcon, doneLock, SEPOLIA_ID) === null && /H2/.test(productionGate({ network: "sepolia", broadcast: true }, placeholderEcon, doneLock, SEPOLIA_ID) || ""), "and the production gate there decides as before");
for (const chainId of [31337, 17000, "1", undefined, null]) {
  ok(launchGate({ network: "x", broadcast: true }, chainId, undefined) !== null, `a chain with no row that says otherwise (${JSON.stringify(chainId) ?? "undefined"}) is treated as real value`);
}
ok(launchGate({ network: "mainnet", broadcast: true }, MAINNET_ID, { ...copy(approved), network: "mainnet-staging" }) !== null && launchGate({ network: "mainnet-staging", broadcast: true }, MAINNET_ID, approved, "x/launch-approval.json").includes("x/launch-approval.json"), "an approval is for one network; the refusal names the file as the caller shows it");
ok(!/launch-approval/.test(spawnSync("git", ["ls-files", "network"], { cwd: ROOT, encoding: "utf8" }).stdout), "no launch approval is committed for any network: the real-value gate is closed on this tree");
{
  const mainText = SOURCE.slice(SOURCE.indexOf("async function main()"));
  const at = (needle) => mainText.indexOf(needle);
  ok(at("const closed = launchGate(opts, chainId, approval") > 0 && at("if (closed) fail(closed);") > at("const closed = launchGate(") && at("if (closed) fail(closed);") < at("if (opts.deployLibraries) return deployLibraries(") && at("if (closed) fail(closed);") < at("await startFork(") && at("if (closed) fail(closed);") < at("await requireChain("), "main closes the launch gate before the library branch and before the first RPC call");
  ok(/\n  if \(\(opts\.broadcast \|\| opts\.fromBroadcast\) && isRealValueChain\(chainId\)\) \{\n    const approvalPath = join\(netDir, "launch-approval\.json"\);/.test(mainText) && /if \(existsSync\(approvalPath\)\) \{\n\s+try \{ approval = JSON\.parse\(readFileSync\(approvalPath, "utf8"\)\); \}/.test(mainText), "it reads the approval from the network directory for every broadcast and recording on a real-value chain");
  ok(!/isRealValueChain\([^)]*\b1\b/.test(SOURCE) && !/chainId === 1\b/.test(SOURCE), "the script names no real-value chain itself: it asks the chain's row");
}

// --from-broadcast: forge's broadcast file stands in for the script's own output.
const created = (name, n) => ({ transactionType: "CREATE", contractName: name, contractAddress: `0x${String(n).repeat(40)}`, hash: `0x${String(n).repeat(64)}` });
const runFile = {
  chain: 11155111,
  transactions: [created("RateCommitmentHasher", 1), created("WithdrawGroth16Verifier", 2), created("WithdrawVerifier", 3), created("StakedReputationSet", 4)],
};
runFile.receipts = runFile.transactions.map((tx) => ({ transactionHash: tx.hash, status: "0x1" }));
const fromRun = deployedFromBroadcast(runFile, SEPOLIA_ID);
ok(fromRun.hasher === `0x${"1".repeat(40)}` && fromRun.verifier === `0x${"3".repeat(40)}` && fromRun.stakedReputationSet === `0x${"4".repeat(40)}`, "a broadcast file yields the hasher, the exit verifier (not the Groth16 one) and the set");
ok(throws(() => deployedFromBroadcast({ ...runFile, chain: 1 }, SEPOLIA_ID)) && throws(() => deployedFromBroadcast(runFile, MAINNET_ID)), "a broadcast file from another chain is refused, in both directions");
ok(deployedFromBroadcast({ ...runFile, chain: 1 }, MAINNET_ID).stakedReputationSet === fromRun.stakedReputationSet, "a chain id 1 broadcast file is read for a chain id 1 network");
ok(throws(() => deployedFromBroadcast({ ...runFile, chain: "1" }, MAINNET_ID)) && throws(() => deployedFromBroadcast({ ...runFile, chain: undefined }, MAINNET_ID)) && throws(() => deployedFromBroadcast(null, MAINNET_ID)) && throws(() => deployedFromBroadcast({ ...runFile, chain: 31337 }, 31337)) && throws(() => deployedFromBroadcast(runFile)), "a broadcast file with a missing or mistyped chain, or for an unlisted chain, is refused");
ok(throws(() => deployedFromBroadcast({ ...runFile, transactions: runFile.transactions.slice(0, 3) }, SEPOLIA_ID)), "a broadcast file that stops before the set is refused");
ok(throws(() => deployedFromBroadcast({ ...runFile, receipts: runFile.receipts.map((r, i) => (i === 3 ? { ...r, status: "0x0" } : r)) }, SEPOLIA_ID)), "a reverted creation is refused");
ok(sourcifyVerifyUrl(MAINNET_ID, REGISTRY) === `https://sourcify.dev/server/v2/verify/1/${REGISTRY}` && sourcifyVerifyUrl(SEPOLIA_ID, REGISTRY).includes("/verify/11155111/") && throws(() => sourcifyVerifyUrl(31337, REGISTRY)) && throws(() => sourcifyVerifyUrl("1/../..", REGISTRY)), "source verification is addressed to the network's chain");
ok(/"--chain", String\(chainId\)/.test(SOURCE) && !/"--chain", "/.test(SOURCE), "forge verify-contract is given the network's chain id, never a chain name");

// ---- the record: explicit per-network inputs ----
console.log("the record:");
const liveSepolia = JSON.parse(readFileSync(join(ROOT, "network/sepolia/deployment.json"), "utf8"));
ok(!/network\/sepolia\/deployment\.json/.test(SOURCE.split("\n").filter((line) => !/^\s*\/\//.test(line)).join("\n")), "the script reads no other network's record");
ok(templateProblems(liveSepolia, "sepolia").length === 0, "a network's own record is its template on a redeploy");
ok(templateProblems(liveSepolia, "mainnet").some((p) => /network must be "mainnet"/.test(p)), "the Sepolia record cannot be the template of another network");
const pending = {
  schemaVersion: 1, network: "mainnet", status: "pending",
  protocol: liveSepolia.protocol, ratePolicy: liveSepolia.ratePolicy,
  security: { proofArtifacts: "trusted-ceremony", scope: "production", decisionRef: "selftest: a mainnet decision reference" },
  services: Object.fromEntries(["elder", "node", "heartbeat"].map((name) => [name, { repository: "https://github.com/dmarzzz/shade-tree-node.git", commit: null }])),
  elder: { onion: null, canopySigner: null, admission: "stake", gatewayRegistry: null },
  admission: { defaultPath: "staked", paths: ["staked"], roots: { invited: null, staked: null, paid: null }, operatorAuthorization: { approved: true, decisionRef: "selftest: a mainnet operator authorization" } },
  artifacts: liveSepolia.artifacts, created: "2026-12-11", note: "selftest template",
};
ok(templateProblems(pending, "mainnet").length === 0, "a hand-written pending record is a valid template");
const withoutSecurity = [
  ["no security block", (t) => { delete t.security; }],
  ["a null security scope", (t) => { t.security.scope = null; }],
  ["an empty security decisionRef", (t) => { t.security.decisionRef = "  "; }],
  ["a null proofArtifacts", (t) => { t.security.proofArtifacts = null; }],
  ["no operator authorization", (t) => { t.admission.operatorAuthorization = null; }],
  ["an unapproved operator authorization", (t) => { t.admission.operatorAuthorization.approved = "true"; }],
  ["an operator authorization with no decisionRef", (t) => { delete t.admission.operatorAuthorization.decisionRef; }],
  ["no elder", (t) => { delete t.elder; }],
  ["no admission roots", (t) => { delete t.admission.roots; }],
  ["no admission", (t) => { delete t.admission; }],
];
for (const [name, mutate] of withoutSecurity) {
  const t = copy(pending); mutate(t);
  ok(templateProblems(t, "mainnet").length > 0, `a template with ${name} is refused: nothing is filled in from another network`);
}
for (const garbage of [null, undefined, "{}", 1, [], [pending], true]) {
  ok(!throws(() => templateProblems(garbage, "mainnet")) && templateProblems(garbage, "mainnet").length > 0, `template ${JSON.stringify(garbage) ?? "undefined"} is refused without throwing`);
}
const root = (recordRpcUrls) => stakedRoot(mainnetEcon, { chainId: MAINNET_ID, recordRpcUrls, contract: REGISTRY, deployTx: "0x" + "22".repeat(32), deployBlock: 7, hasher: REGISTRY, withdrawVerifier: REGISTRY });
const before = JSON.stringify(pending);
const built = buildRecord(pending, { staked: root(["https://rpc.example.test"]), gatewayRegistry: REGISTRY, commit: "a".repeat(40), version: "9.9.9" });
ok(JSON.stringify(pending) === before, "building the record does not change the template");
ok(built.admission.roots.staked.chainId === MAINNET_ID && built.admission.roots.staked.profile === "public-stake-v1" && built.elder.gatewayRegistry === REGISTRY, "the record carries the network's chain id and the registry it was told to record");
ok(built.security.decisionRef === pending.security.decisionRef && built.admission.operatorAuthorization.decisionRef === pending.admission.operatorAuthorization.decisionRef && !/Dan|staging rehearsal/.test(JSON.stringify(built)), "the security block and the authorization are the template's, with no staging text or name written in");
ok(Object.values(built.services).every((service) => service.commit === "a".repeat(40) && service.version === "9.9.9"), "a service the template has not pinned names the commit whose contracts were deployed");
const pinned = copy(pending); pinned.services.node.commit = "b".repeat(40); pinned.services.node.version = "1.2.3";
ok(buildRecord(pinned, { staked: root(["https://rpc.example.test"]), gatewayRegistry: REGISTRY, commit: "a".repeat(40), version: "9.9.9" }).services.node.commit === "b".repeat(40), "a service the template already pins is left alone");
ok(buildRecord(liveSepolia, { staked: liveSepolia.admission.roots.staked, gatewayRegistry: liveSepolia.elder.gatewayRegistry, commit: "a".repeat(40), version: "9.9.9" }).services.node.commit === liveSepolia.services.node.commit && JSON.stringify(buildRecord(liveSepolia, { staked: liveSepolia.admission.roots.staked, gatewayRegistry: liveSepolia.elder.gatewayRegistry, commit: "a".repeat(40), version: "9.9.9" })) === JSON.stringify(liveSepolia), "rebuilding the live Sepolia record from itself changes nothing");

// The shape of the record is judged before anything is sent.
const draft = (recordRpcUrls, template = pending) => draftRecordErrors(template, mainnetEcon, { chainId: MAINNET_ID, recordRpcUrls, gatewayRegistry: REGISTRY });
ok(draft(["https://rpc.example.test", "https://fallback.example.test"]).length === 0, "a chain id 1 record with public https endpoints passes both validators as a draft");
ok(draft(["http://127.0.0.1:8545"]).some((e) => /rpcUrl/.test(e.field)), "an own-node deploy RPC in the record is caught before the broadcast, not after it");
ok(draft(["https://user:secret@rpc.example.test"]).some((e) => /rpcUrl/.test(e.field)), "an endpoint with credentials is caught before the broadcast");
ok(draft(["https://rpc.example.test", "https://rpc.example.test"]).some((e) => /rpcUrls/.test(e.field)), "a repeated endpoint is caught before the broadcast");
ok(draftRecordErrors(pending, mainnetEcon, { chainId: 31337, recordRpcUrls: ["https://rpc.example.test"], gatewayRegistry: REGISTRY }).some((e) => /chainId/.test(e.field)), "a draft on an unlisted chain is invalid");
ok(draft(["https://rpc.example.test"], { ...copy(pending), security: { proofArtifacts: "untrusted-testnet", scope: "production", decisionRef: "x" } }).some((e) => e.field === "security"), "a template that claims production with untrusted artifacts is caught as a draft");
ok(recordRpcUrlsFor({ recordRpcUrls: null, broadcast: true }, SEPOLIA_ID, ["https://deploy.example"]).join() === "https://deploy.example", "on Sepolia the record keeps carrying the deploy RPC by default");
ok(/--record-rpc-url is required/.test(message(() => recordRpcUrlsFor({ recordRpcUrls: null, broadcast: true }, MAINNET_ID, ["https://provider.example/v2/SECRETKEY"]))) && /--record-rpc-url is required/.test(message(() => recordRpcUrlsFor({ recordRpcUrls: null, fromBroadcast: "run.json" }, MAINNET_ID, ["http://127.0.0.1:8545"]))), "on any other chain a real deploy must name the record's endpoints: a keyed provider URL is never copied into the public record");
ok(recordRpcUrlsFor({ recordRpcUrls: ["https://public.example"], broadcast: true }, MAINNET_ID, ["http://127.0.0.1:8545"]).join() === "https://public.example" && recordRpcUrlsFor({ recordRpcUrls: null, fork: true }, MAINNET_ID, ["https://fork-source.example"]).join() === "https://fork-source.example", "the named endpoints are used; a fork, which writes no record, drafts with its source");

// ---- the registry answers as a registry ----
// "Has code" used to be the whole check, so a rehearsal passed with a stand-in contract in this
// field. The Elder reads isStaked(address) and takes a bool.
console.log("the GatewayRegistry:");
const WORD = (n) => "0x" + n.toString(16).padStart(64, "0");
ok(registryAnswerProblem(WORD(0n)) === null && registryAnswerProblem(WORD(1n)) === null, "a 32-byte 0 or 1 is a bool");
for (const [answer, pattern] of [["0x", /no data/], [WORD(2n), /not 0 or 1/], ["0x" + "ff".repeat(32), /not 0 or 1/], [WORD(1n) + "00".repeat(32), /64 bytes/], ["0x01", /1 bytes/], ["0x" + "00".repeat(31), /31 bytes/], [null, /hex data/], [undefined, /hex data/], [1, /hex data/], ["true", /hex data/], ["0x0", /hex data/], [{}, /hex data/]]) {
  ok(pattern.test(registryAnswerProblem(answer) || ""), `an answer of ${typeof answer === "string" && answer.length > 20 ? `${(answer.length - 2) / 2} bytes (${answer.slice(0, 6)}..${answer.slice(-2)})` : JSON.stringify(answer) ?? "undefined"} is not one`);
}
const registryCalls = [];
const registryRpc = (answer) => async (method, params) => { registryCalls.push([method, params]); if (answer instanceof Error) throw answer; return answer; };
ok((await gatewayRegistryProblem(REGISTRY, { call: registryRpc(WORD(0n)) })) === null && registryCalls.length === 1 && registryCalls[0][0] === "eth_call" && registryCalls[0][1][0].to === REGISTRY && registryCalls[0][1][0].data === "0x6177fd18" + "00".repeat(12) + REGISTRY_PROBE.slice(2).toLowerCase() && registryCalls[0][1][1] === "latest", "the registry is asked isStaked(address) (selector 0x6177fd18) about a fixed probe address, at latest");
ok(/^GatewayRegistry 0x94ECeD0C1c7a8793a5c901c8C1995C8E7039A868: isStaked\(address\) reverted or could not be called \(eth_call: execution reverted\)$/.test(await gatewayRegistryProblem(REGISTRY, { call: registryRpc(new Error("eth_call: execution reverted")) })), "a contract that reverts on the call is refused, by address and call");
ok(/isStaked\(address\) answered with no data$/.test(await gatewayRegistryProblem(REGISTRY, { call: registryRpc("0x") })) && /not 0 or 1/.test(await gatewayRegistryProblem(REGISTRY, { call: registryRpc(WORD(7n)) })) && /64 bytes/.test(await gatewayRegistryProblem(REGISTRY, { call: registryRpc("0x" + "00".repeat(64)) })), "so is one that answers with nothing, with a word that is no bool, or with another shape");
{
  const mainText = SOURCE.slice(SOURCE.indexOf("async function main()"));
  const at = (needle) => mainText.indexOf(needle);
  ok(at("await gatewayRegistryProblem(gatewayRegistry") > 0 && at("if (notARegistry) fail(") > at("await gatewayRegistryProblem(gatewayRegistry") && at("if (notARegistry) fail(") < at("await deployContracts(") && /if \(template\.elder\.admission === "stake"\) \{\n\s+const notARegistry = await gatewayRegistryProblem/.test(mainText), "main makes that call for a stake-admission template and stops on a problem before the contract stage starts");
}
ok(liveSepolia.elder.admission === "stake" && JSON.parse(readFileSync(join(ROOT, "network/sepolia-staging/deployment.json"), "utf8")).elder.admission === "stake" && pending.elder.admission === "stake", "the committed records, and this file's mainnet template, admit Elders by stake");

// ---- the library checkpoint ----
// The pair is pinned only when both creations are in. Until this file existed a run that stopped
// after the first left nothing to recover from. An entry holds the signed transaction and is on
// disk before the transaction is submitted, so a lost answer leaves a hash to look for.
{
console.log("the library checkpoint:");
const GWEI = 10n ** 9n;
const SIGNER = new Wallet("0x" + "5e".repeat(32));
const OTHER_SIGNER = new Wallet("0x" + "6f".repeat(32));
const T2_CODE = "0x6001600155";
const T3_CODE = "0x6002600255";
const signCreation = async (wallet, fields) => {
  const raw = await wallet.signTransaction({ type: 2, chainId: MAINNET_ID, nonce: 0, gasLimit: 3_000_000n, maxFeePerGas: 30n * GWEI, maxPriorityFeePerGas: GWEI, to: null, data: T2_CODE, ...fields });
  return { raw, hash: Transaction.from(raw).hash };
};
const T2 = { name: "PoseidonT2", status: "confirmed", deployer: SIGNER.address, nonce: 7, ...(await signCreation(SIGNER, { nonce: 7 })), address: "0x" + "c1".repeat(20), block: 7 };
const T3 = { name: "PoseidonT3", status: "confirmed", deployer: SIGNER.address, nonce: 8, ...(await signCreation(SIGNER, { nonce: 8, data: T3_CODE })), address: "0x" + "c2".repeat(20), block: 8 };
const signedOnly = (entry) => ({ ...entry, status: "signed", address: null, block: null });
const checkpointOf = (...creations) => ({ schemaVersion: 1, network: "mainnet", chainId: MAINNET_ID, creations: copy(creations) });
const shape = (checkpoint, where = { network: "mainnet", chainId: MAINNET_ID }) => libraryCheckpointProblems(checkpoint, where);
ok(shape(checkpointOf(T2)).length === 0 && shape(checkpointOf(T2, T3)).length === 0, "one confirmed creation, or both, is a well-formed checkpoint");
ok(shape(checkpointOf(signedOnly(T2))).length === 0 && shape(checkpointOf(T2, signedOnly(T3))).length === 0, "the last entry may be a creation that was signed and not yet seen confirmed");
ok(shape(checkpointOf(T2), { network: "mainnet", chainId: SEPOLIA_ID }).some((problem) => /chainId must be 11155111/.test(problem)) && shape({ ...checkpointOf(T2), chainId: SEPOLIA_ID }).some((problem) => /chainId must be 1, this network's chain \(it says 11155111\)/.test(problem)) && shape({ ...checkpointOf(T2), chainId: "1" }).length > 0, "a checkpoint from another chain is refused, in both directions and by type");
ok(shape({ ...checkpointOf(T2), network: "sepolia" }).some((problem) => /network must be "mainnet"/.test(problem)) && shape({ ...checkpointOf(T2), schemaVersion: 2 }).some((problem) => /schemaVersion/.test(problem)), "so is one from another network or another schema");
const elsewhere = await signCreation(SIGNER, { nonce: 7, chainId: SEPOLIA_ID });
const transfer = await signCreation(SIGNER, { nonce: 7, to: OTHER_SIGNER.address, data: "0x" });
const byAnother = await signCreation(OTHER_SIGNER, { nonce: 7 });
const unsigned = Transaction.from({ type: 2, chainId: MAINNET_ID, nonce: 7, gasLimit: 3_000_000n, maxFeePerGas: GWEI, maxPriorityFeePerGas: GWEI, to: null, data: T2_CODE }).unsignedSerialized;
const badCheckpoints = [
  ["no creations", { ...checkpointOf(), creations: [] }, /creations must list/],
  ["creations that are not a list", { ...checkpointOf(T2), creations: { PoseidonT2: T2 } }, /creations must list/],
  ["three creations", checkpointOf(T2, T3, T3), /creations must list/],
  ["PoseidonT3 first", checkpointOf(T3), /created in that order/],
  ["PoseidonT2 twice", checkpointOf(T2, T2), /created in that order/],
  ["an unknown library", checkpointOf({ ...T2, name: "PoseidonT4" }), /created in that order/],
  ["a status it does not know", checkpointOf({ ...T2, status: "sent" }), /status must be "signed" or "confirmed"/],
  ["no status", checkpointOf({ ...T2, status: undefined }), /status must be/],
  ["a hash that is not one", checkpointOf({ ...T2, hash: "0x1234" }), /hash must be a transaction hash/],
  ["a deployer that is not an address", checkpointOf({ ...T2, deployer: "0x1234" }), /deployer must be/],
  ["no nonce", checkpointOf({ ...T2, nonce: null }), /nonce must be/],
  ["a nonce as text", checkpointOf({ ...T2, nonce: "7" }), /nonce must be/],
  ["an address that is not one", checkpointOf({ ...T2, address: "0x1234" }), /address must be/],
  ["a confirmed entry with no block", checkpointOf({ ...T2, block: null }), /block must be/],
  ["a confirmed entry with no address", checkpointOf({ ...T2, address: null }), /address must be/],
  ["a negative block", checkpointOf({ ...T2, block: -1 }), /block must be/],
  ["a signed entry that already names an address", checkpointOf({ ...signedOnly(T2), address: T2.address }), /is not confirmed, so it has no address or block yet/],
  ["an unconfirmed first creation followed by a second", checkpointOf(signedOnly(T2), T3), /is not confirmed, yet a later creation follows it/],
  ["no signed transaction", checkpointOf({ ...T2, raw: undefined }), /raw must be the signed transaction/],
  ["signed bytes that are no transaction", checkpointOf({ ...T2, raw: "0xdeadbeef" }), /raw is not a transaction/],
  ["an unsigned transaction", checkpointOf({ ...T2, raw: unsigned }), /raw is not signed/],
  ["a hash that is not the signed transaction's", checkpointOf({ ...T2, hash: "0x" + "ab".repeat(32) }), /raw hashes to 0x[0-9a-f]{64}, not to the entry's hash/],
  ["another creation's bytes under this entry's hash", checkpointOf({ ...T2, raw: T3.raw }), /raw hashes to/],
  ["a transaction signed by someone else", checkpointOf({ ...T2, ...byAnother }), /raw is signed by 0x[0-9a-fA-F]{40}, not by the entry's deployer/],
  ["a nonce that is not the signed transaction's", checkpointOf({ ...T2, nonce: 9 }), /raw carries nonce 7, not the entry's/],
  ["a transaction signed for another chain", checkpointOf({ ...T2, ...elsewhere }), /raw is a transaction for chain 11155111/],
  ["a signed transfer in place of a creation", checkpointOf({ ...T2, ...transfer }), /raw is not a contract creation/],
];
for (const [name, checkpoint, pattern] of badCheckpoints) ok(shape(checkpoint).some((problem) => pattern.test(problem)), `a checkpoint with ${name} is refused (${shape(checkpoint)[0]?.slice(0, 90)})`);
for (const garbage of [null, undefined, [], "x", 1]) ok(!throws(() => shape(garbage)) && shape(garbage).length > 0, `checkpoint ${JSON.stringify(garbage) ?? "undefined"} is refused without throwing`);

// Held to the chain. The runtime check is the preflight's own; a real library's code is on the
// Anvil run, here the stub chain has none, so every path up to and including that check is seen.
const committedManifest = JSON.parse(readFileSync(join(ROOT, "deploy/v4/public-stake-v1-bytecode.json"), "utf8"));
const receiptOf = (creation, extra = {}) => ({ transactionHash: creation.hash, status: "0x1", to: null, contractAddress: creation.address ?? "0x" + "c9".repeat(20), blockNumber: "0x" + (creation.block ?? 9).toString(16), gasUsed: "0x5208", from: creation.deployer, ...extra });
const hex = (n) => "0x" + n.toString(16);
// A stub chain: receipts by hash, code by address, what the node's pool knows, the deployer's nonces.
const chainWith = ({ receipts = {}, code = {}, pool = [], latest = 0, pending = latest } = {}, asked = []) => async (method, params) => {
  asked.push(method);
  if (method === "eth_getTransactionReceipt") { const receipt = receipts[params[0]]; if (receipt instanceof Error) throw receipt; return receipt ?? null; }
  if (method === "eth_getCode") return code[params[0].toLowerCase()] ?? "0x";
  if (method === "eth_getTransactionByHash") return pool.includes(params[0]) ? { hash: params[0], blockNumber: null } : null;
  if (method === "eth_getTransactionCount") return hex(params[1] === "pending" ? pending : latest);
  throw new Error(`unexpected ${method}`);
};
const creationOf = (name) => ({ PoseidonT2: T2_CODE, PoseidonT3: T3_CODE })[name];
const adopt = (checkpoint, call) => adoptLibraryCheckpoint(checkpoint, { call, manifest: committedManifest, creationOf });
const onlyProblem = async (checkpoint, call, pattern) => { const read = await adopt(checkpoint, call); return read.adopted.length === 0 && read.outstanding === null && read.problems.length === 1 && pattern.test(read.problems[0]); };
ok(await onlyProblem(checkpointOf(T2), chainWith(), /^PoseidonT2: transaction 0x[0-9a-f]{64} has no receipt on this chain, though the checkpoint records it as confirmed$/), "a confirmed creation the chain has no receipt for does not verify");
ok(await onlyProblem(checkpointOf(T2), chainWith({ receipts: { [T2.hash]: receiptOf(T2, { status: "0x0" }) } }), /was mined and failed/) && await onlyProblem(checkpointOf(signedOnly(T2)), chainWith({ receipts: { [T2.hash]: receiptOf(T2, { status: "0x0" }) } }), new RegExp(`transaction ${T2.hash} was mined and failed`)), "a creation that was mined and failed is refused by its hash, confirmed or only signed");
ok(await onlyProblem(checkpointOf(T2), chainWith({ receipts: { [T2.hash]: receiptOf(T2, { to: "0x" + "ee".repeat(20), contractAddress: null }) } }), /created no contract/), "a transaction that created nothing does not verify");
ok(await onlyProblem(checkpointOf(T2), chainWith({ receipts: { [T2.hash]: receiptOf(T2, { contractAddress: T3.address }) } }), /the checkpoint names 0xc1c1.*, but 0x[0-9a-f]{64} created 0x[Cc]2[Cc]2/), "an address that is not the one the transaction created does not verify");
ok(await onlyProblem(checkpointOf(T2), chainWith({ receipts: { [T2.hash]: receiptOf(T2, { blockNumber: "0x9" }) } }), /names block 7, but .* is in block 9/), "nor does a block that is not the receipt's");
ok(await onlyProblem(checkpointOf(T2), chainWith({ receipts: { [T2.hash]: receiptOf(T2) } }), /^PoseidonT2: the code at 0x[0-9a-fA-F]{40} /), "a creation whose address holds no code does not verify");
ok(await onlyProblem(checkpointOf(T2), chainWith({ receipts: { [T2.hash]: receiptOf(T2) }, code: { [T2.address]: "0x6001600055" } }), /^PoseidonT2: the code at 0x[0-9a-fA-F]{40} /), "nor one whose address holds code that is not the pinned library");
ok(await onlyProblem(checkpointOf(signedOnly(T2)), chainWith({ receipts: { [T2.hash]: receiptOf(signedOnly(T2)) } }), /^PoseidonT2: the code at 0x[0-9a-fA-F]{40} /), "a signed entry whose transaction was mined is held to the same code check before it is adopted");
ok(await onlyProblem(checkpointOf(T2), chainWith({ receipts: { [T2.hash]: new Error("eth_getTransactionReceipt: upstream timeout") } }), /^PoseidonT2: eth_getTransactionReceipt: upstream timeout$/), "an RPC failure while verifying is a problem, not an adoption");
const both = await adopt(checkpointOf(T2, T3), chainWith({ receipts: { [T2.hash]: receiptOf(T2, { status: "0x0" }) } }));
ok(both.adopted.length === 0 && both.problems.length === 2 && /^PoseidonT2/.test(both.problems[0]) && /^PoseidonT3/.test(both.problems[1]), "every entry is verified and every problem reported");

// A creation that was signed and has no receipt: the answer may have been lost, or the bytes may
// never have left. The chain says which, and no answer is "sign another one".
console.log("a signed creation with no receipt:");
const pendingT2 = signedOnly(T2);
const decide = (chain) => outstandingCreation(pendingT2, { call: chainWith(chain), creationOf });
ok(JSON.stringify(await decide({ latest: 7 })) === '{"action":"submit"}', "its nonce is unused and the node does not know it: the same signed bytes are submitted again");
ok(JSON.stringify(await decide({ latest: 7, pending: 8, pool: [T2.hash] })) === '{"action":"wait"}' && JSON.stringify(await decide({ latest: 9, pool: [T2.hash] })) === '{"action":"wait"}', "the node knows the transaction: it is waited for, whatever the nonces say");
const usedNonce = (await decide({ latest: 8 })).problem || "";
ok(/was signed with nonce 7 and has no receipt, and 0x[0-9a-fA-F]{40} has since used that nonce for another transaction \(its nonce is now 8\)/.test(usedNonce) && /can never be mined/.test(usedNonce) && /no new creation is signed/.test(usedNonce) && usedNonce.includes(T2.hash), "its nonce was used by another transaction: refused, by hash, and nothing new is signed");
ok(/nonce on this chain is 5: a transaction before it is missing/.test((await decide({ latest: 5 })).problem || ""), "the deployer's nonce is below the saved one: refused");
ok(/another transaction from 0x[0-9a-fA-F]{40} with nonce 7 is pending/.test((await decide({ latest: 7, pending: 8 })).problem || ""), "another transaction is pending on its nonce: refused until that one is settled");
ok(/does not carry this build's creation code for PoseidonT2, so it is not submitted again/.test((await outstandingCreation(pendingT2, { call: chainWith({ latest: 7 }), creationOf: () => T3_CODE })).problem || "") && /not submitted again/.test((await outstandingCreation(pendingT2, { call: chainWith({ latest: 7 }), creationOf: () => undefined })).problem || ""), "saved bytes that are not this build's creation of the library are not submitted again");
const waiting = await adopt(checkpointOf(T2, signedOnly(T3)), chainWith({ receipts: { [T2.hash]: new Error("x") }, latest: 8 }));
ok(waiting.problems.length === 1 && waiting.outstanding?.name === "PoseidonT3" && waiting.outstanding.action === "submit" && waiting.outstanding.raw === T3.raw, "the reconciliation reports the outstanding creation with its saved bytes, beside any problem");
const asked = [];
const none = await adoptLibraryCheckpoint(checkpointOf(signedOnly(T2)), { call: chainWith({ latest: 8 }, asked), manifest: committedManifest, creationOf });
ok(none.outstanding === null && none.problems.length === 1 && none.adopted.length === 0 && !asked.includes("eth_sendRawTransaction") && asked[0] === "eth_getTransactionReceipt", "a refused entry leaves nothing outstanding: the receipt is asked for by the saved hash first, and nothing is submitted");
{
  const librariesText = SOURCE.slice(SOURCE.indexOf("async function deployLibraries("), SOURCE.indexOf("// ---- the four contracts ---"));
  const at = (needle) => librariesText.indexOf(needle);
  // The steps both stages share, each between its own name and the next function's.
  const textOf = (start, end) => SOURCE.slice(SOURCE.indexOf(start), SOURCE.indexOf(end, SOURCE.indexOf(start)));
  const readText = textOf("function readCheckpoint(", "\n}\n");
  const keepText = textOf("function keepCheckpoint(", "\n}\n");
  const resumeText = textOf("async function resumeCheckpoint(", "\n}\n");
  const settleText = textOf("async function settleOutstanding(", "\n}\n");
  const contractsText = textOf("async function deployContracts(", "\n}\n");
  const settle = "await settleOutstanding(url, outstanding, keeper";
  const resume = "await resumeCheckpoint(url, checkpointFile, checkpoint, keeper";
  ok(/await adoptCheckpoint\(checkpoint, [^\n]*\n\s+if \(read\.problems\.length\) fail\(/.test(resumeText) && /if \(malformed\.length\) fail\(/.test(readText), "a checkpoint that is malformed, or that the chain contradicts, ends the run");
  for (const [stage, text, create] of [["library", librariesText, "await createLibraries("], ["contract", contractsText, "await createInOrder("]]) {
    ok(text.indexOf(resume) > 0 && text.indexOf(resume) < text.indexOf(settle) && text.indexOf(settle) < text.indexOf(create), `the ${stage} stage verifies a checkpoint, then settles an outstanding creation, and only then signs anything new`);
  }
  ok(/const remaining = artifacts\.filter\(\(\{ name \}\) => !entries\.some\(\(entry\) => entry\.name === name\)\);/.test(librariesText) && at("await createLibraries(url, key, manifest, remaining") > at("const remaining = artifacts.filter(") && at("rmSync(checkpointFile") > 0, "it signs only the libraries the checkpoint has no entry for, and removes the checkpoint after the pair is pinned");
  ok(/\n  const checkpoint = readCheckpoint\(checkpointFile, \{ network: opts\.network, chainId, stage: LIBRARY_STAGE \}\);/.test(librariesText) && /\n  let checkpoint = readCheckpoint\(checkpointFile, \{ network: opts\.network, chainId, stage: CONTRACT_STAGE \}\);/.test(SOURCE) && /\n    if \(checkpoint\) \{\n/.test(librariesText) && /\n  if \(checkpoint\) \{\n/.test(contractsText), "a checkpoint file in the network directory is always read, by either stage");
  const settling = ["await recordThenSubmit(outstanding, { record: keeper.save, submit: resubmit ? (tx) => submitCreation(url, tx, { recorded }) : async () => null });", "await awaitCreation(url, outstanding", "keeper.confirmed(done);", "await requirePinnedCode("].map((needle) => settleText.indexOf(needle));
  ok(settling.every((index, i) => index > 0 && (i === 0 || index > settling[i - 1])) && !/signTransaction/.test(settleText), "an outstanding creation is settled from its saved bytes, submitted again or waited for, and settling signs nothing");
  ok((SOURCE.match(/submitCreation\(url, /g) || []).length === 3 && (SOURCE.match(/=> submitCreation\(url, /g) || []).length === 2 && (SOURCE.match(/await recordThenSubmit\(/g) || []).length === 2, "on a rerun the checkpoint is saved again, by this run, before saved bytes are submitted or waited for: every submission in the script goes through the record-then-submit step");
  ok(/if \(fork\) return;\n\s+mkdirSync\(dirname\(file\), \{ recursive: true \}\);\n\s+writeFileAtomic\(file, /.test(keepText) && (keepText.match(/\n    save\(\);\n/g) || []).length === 2 && /createLibraries\(url, key, manifest, remaining, \{ fresh: !fork, chainId, keeper \}\)/.test(librariesText) && /createInOrder\(url, key, remaining, \{ stage: CONTRACT_STAGE, manifest, creationOf, fresh: !fork, chainId, keeper \}\)/.test(contractsText), "a real deploy of either stage saves the checkpoint, atomically, when a creation is signed and when it is confirmed; a fork saves nothing");
  const createText = textOf("async function createInOrder(", "\n}\n");
  const order = ["await wallet.signTransaction(await wallet.populateTransaction({ data, gasLimit, nonce, chainId }))", "Transaction.from(raw).hash", "await recordThenSubmit(signed, { record: keeper?.signed, submit: (tx) => submitCreation(url, tx, { recorded }) });", "await awaitCreation(url, signed", "keeper?.confirmed(done);", "await requirePinnedCode("].map((needle) => createText.indexOf(needle));
  ok(order.every((index, i) => index > 0 && (i === 0 || index > order[i - 1])) && !/sendTransaction\(/.test(SOURCE), "a creation is signed with its nonce, gas limit and chain id fixed, written down, and only then submitted as those bytes; nothing is handed to a send call that signs and submits in one step");
  ok(/writeFileAtomic\(file, JSON\.stringify\(\{ \.\.\.head, creations: entries \}, null, 2\) \+ "\\n", \{ mode: CHECKPOINT_MODE \}\);/.test(keepText) && CHECKPOINT_MODE === 0o600, "the checkpoint is written owner-only");
  ok(/const stat = entryAt\(file\);\n\s+if \(!stat\) return null;\n\s+const unsafe = checkpointFileProblem\(stat\);\n\s+if \(unsafe\) fail\(/.test(readText) && !/\bstatSync\b/.test(SOURCE) && readText.indexOf("if (unsafe) fail(") < readText.indexOf("checkpoint = JSON.parse(") && at("readCheckpoint(") < at("await startFork("), "a checkpoint found on disk is held to that mode before it is read or anything is asked of the chain");
  const finish = ["writeFileAtomic(auditFile, JSON.stringify(auditOf(created, deployer, note), null, 2)", "writeFileAtomic(opts.manifestPath, manifestText(withLibraryAddresses(manifest, chainId, pairOf(created))));", "rmSync(checkpointFile, { force: true });\n    console.log(`  wrote the chain"].map((needle) => librariesText.indexOf(needle));
  ok(finish.every((index, i) => index > 0 && (i === 0 || index > finish[i - 1])) && !/writeFileSync\(/.test(librariesText), "the stage finishes in the order audit file, manifest pin, checkpoint removal, and writes every file through the atomic writer");
  ok(/if \(pinnedPair && !entryAt\(checkpointFile\)\) fail\(/.test(librariesText) && /\n  if \(pinnedPair\) \{\n/.test(librariesText) && at("if (disagreements.length) fail(") > 0 && at("if (disagreements.length) fail(") < at("rmSync(checkpointFile, { force: true });"), "a pinned pair with a checkpoint still on disk is not a dead end: the checkpoint is checked against the pair before it is removed");
  const submitText = SOURCE.slice(SOURCE.indexOf("async function submitCreation("), SOURCE.indexOf("async function awaitCreation("));
  ok(/await rpc\(url, "eth_sendRawTransaction", \[raw\]\)/.test(submitText) && (SOURCE.match(/"eth_sendRawTransaction"/g) || []).length === 1, "the only submission in the script is eth_sendRawTransaction of the saved bytes");
}
}

// ---- the checkpoint of the four contracts ----
// The same rules through the same code (#517). What is different is tested here: four entries, an
// address from the moment of signing, one deployer, and bytes that must be the ones this run
// would sign.
console.log("the contract checkpoint:");
{
  const GWEI = 10n ** 9n;
  const SIGNER = new Wallet("0x" + "5e".repeat(32));
  const OTHER = new Wallet("0x" + "6f".repeat(32));
  const COMMIT = "c".repeat(40);
  const CODE = Object.fromEntries(CONTRACT_NAMES.map((name, i) => [name, `0x600${i + 1}600155`]));
  const FIRST_NONCE = 5;
  const at = (name) => getCreateAddress({ from: SIGNER.address, nonce: FIRST_NONCE + CONTRACT_NAMES.indexOf(name) });
  const dataOf = (name, economics = econ) => CODE[name] + constructorArgs(name, economics, at).slice(2);
  const entryOf = async (name, { nonce = FIRST_NONCE + CONTRACT_NAMES.indexOf(name), wallet = SIGNER, data = dataOf(name) } = {}) => {
    const raw = await wallet.signTransaction({ type: 2, chainId: MAINNET_ID, nonce, gasLimit: 3_000_000n, maxFeePerGas: 30n * GWEI, maxPriorityFeePerGas: GWEI, to: null, data });
    return { name, status: "confirmed", deployer: wallet.address, nonce, hash: Transaction.from(raw).hash, raw, address: getCreateAddress({ from: wallet.address, nonce }), block: 40 + nonce };
  };
  const four = await Promise.all(CONTRACT_NAMES.map((name) => entryOf(name)));
  const signedOnly = (entry) => ({ ...entry, status: "signed", block: null });
  const checkpointOf = (...creations) => ({ schemaVersion: 1, network: "mainnet", chainId: MAINNET_ID, commit: COMMIT, economicsDigest: economicsDigest(econ), creations: copy(creations) });
  // The economics are bound from the first creation on, whose bytes carry none of them.
  const reordered = Object.fromEntries(Object.entries(copy(econ)).reverse());
  ok(/^[0-9a-f]{64}$/.test(economicsDigest(econ)) && economicsDigest(reordered) === economicsDigest(econ) && JSON.stringify(reordered) !== JSON.stringify(econ), "the economics digest does not depend on key order or formatting");
  ok(economicsProblem(checkpointOf(four[0]), econ) === null && [(e) => { e.tiers[0].bondWei += "0"; }, (e) => { e.unbondingSeconds++; }, (e) => { e.slash.rewardDivisor++; }, (e) => { e.sessionTickets = !e.sessionTickets; }].every((change) => { const other = copy(econ); change(other); return /was started under other economics/.test(economicsProblem(checkpointOf(four[0]), other) || ""); }), "a deploy with one creation signed goes on under its own economics and under no other");
  ok([undefined, null, "", "ab", 1].every((digest) => contractCheckpointProblems({ ...checkpointOf(four[0]), economicsDigest: digest }, { network: "mainnet", chainId: MAINNET_ID }).some((problem) => /^economicsDigest must be/.test(problem))), "a contract checkpoint without that digest is refused");
  // As a run leaves it when it stops right after signing creation n.
  const stoppedAt = (n) => checkpointOf(...four.slice(0, n - 1), signedOnly(four[n - 1]));
  const shape = (checkpoint) => contractCheckpointProblems(checkpoint, { network: "mainnet", chainId: MAINNET_ID });
  ok([1, 2, 3, 4].every((n) => shape(checkpointOf(...four.slice(0, n))).length === 0 && shape(stoppedAt(n)).length === 0), "one to four creations are well formed, the last one confirmed or only signed");
  ok(shape({ ...checkpointOf(four[0]), commit: null }).length === 0 && [undefined, "", "main", 1].every((commit) => shape({ ...checkpointOf(four[0]), commit }).some((problem) => /^commit must be/.test(problem))), "the commit is a full hash, or null where git gave none");
  for (const [name, checkpoint, pattern] of [
    ["no creations", checkpointOf(), /creations must list RateCommitmentHasher then WithdrawGroth16Verifier then WithdrawVerifier then StakedReputationSet/],
    ["five creations", checkpointOf(...four, four[3]), /creations must list/],
    ["a creation left out", checkpointOf(four[0], four[2]), /creations\[1\] must be WithdrawGroth16Verifier: the contracts are created in that order/],
    ["a signed creation with no address", checkpointOf({ ...signedOnly(four[0]), address: null }), /address must be a 20-byte hex address/],
    ["a signed creation at an address its nonce does not give", checkpointOf({ ...signedOnly(four[0]), address: four[1].address }), /address must be 0x[0-9a-fA-F]{40}, where this deployer and nonce create/],
    ["a signed creation with a block", checkpointOf({ ...signedOnly(four[0]), block: 3 }), /is not confirmed, so it has no block yet/],
    ["an unconfirmed creation before the last", checkpointOf(signedOnly(four[0]), four[1]), /is not confirmed, yet a later creation follows it/],
    ["creations of two deployers", checkpointOf(four[0], await entryOf(CONTRACT_NAMES[1], { wallet: OTHER })), /deployer is not the deployer of the creation before it/],
    ["two creations under one nonce", checkpointOf(four[0], await entryOf(CONTRACT_NAMES[1], { nonce: FIRST_NONCE })), /nonce must be higher than the nonce of the creation before it/],
    ["an edited hash", checkpointOf({ ...four[0], hash: "0x" + "ab".repeat(32) }), /raw hashes to/],
    ["another network's name", { ...checkpointOf(four[0]), network: "sepolia" }, /network must be "mainnet"/],
    ["another chain", { ...checkpointOf(four[0]), chainId: SEPOLIA_ID }, /chainId must be 1/],
  ]) ok(shape(checkpoint).some((problem) => pattern.test(problem)), `a checkpoint with ${name} is refused (${shape(checkpoint)[0]?.slice(0, 90)})`);
  for (const garbage of [null, undefined, [], "x", { ...checkpointOf(four[0]), creations: [null] }, { ...checkpointOf(four[0], four[1]), creations: [null, four[1]] }]) ok(!throws(() => shape(garbage)) && shape(garbage).length > 0, `checkpoint ${JSON.stringify(garbage)?.slice(0, 40) ?? "undefined"} is refused without throwing`);

  // The bytes are compared, because the runtime hash cannot tell two sets with other bonds apart.
  const mismatchWith = (economics, code = CODE) => (creation) => contractMismatch(creation, { code: code[creation.name], args: constructorArgs(creation.name, economics, at), commit: COMMIT });
  ok(four.every((entry) => mismatchWith(econ)(entry) === null), "saved bytes that are this run's own creations match");
  const dearer = { ...copy(econ), tiers: econ.tiers.map((tier) => ({ ...tier, bondWei: `${tier.bondWei}0` })) };
  ok(four.slice(0, 3).every((entry) => mismatchWith(dearer)(entry) === null) && /signed with other constructor arguments[\s\S]*economics\.json is not the one it was signed under/.test(mismatchWith(dearer)(four[3])), "a set signed under another bond is refused, and the refusal names economics.json");
  ok(new RegExp(`does not carry this build's creation code\\. Check out commit ${COMMIT}`).test(mismatchWith(econ, { ...CODE, RateCommitmentHasher: "0x60ff600155" })(four[0])), "a creation from another build is refused, and the refusal names the commit it was signed from");

  // Held to a stub chain. The code check needs real runtimes (the Anvil run has them), so a
  // manifest is made here for the stub's code.
  const RUNTIME = "0x" + "5b".repeat(8);
  const { createHash } = await import("node:crypto");
  const spec = { runtimeBytes: 8, normalizedSha256: createHash("sha256").update(Buffer.from(RUNTIME.slice(2), "hex")).digest("hex"), zeroRanges: [] };
  const manifest = { contracts: { hasher: spec, groth16: spec, withdrawVerifier: spec, staking: spec } };
  const hex = (n) => "0x" + n.toString(16);
  const chain = ({ mined = 0, status = "0x1", known = [], latest = FIRST_NONCE + mined, pending = latest, code = RUNTIME } = {}, asked = []) => async (method, params) => {
    asked.push(method);
    if (method === "eth_getTransactionReceipt") {
      const i = four.findIndex(({ hash }) => hash === params[0]);
      return i >= 0 && i < mined ? { status, to: null, contractAddress: four[i].address, blockNumber: hex(four[i].block), gasUsed: "0x5208", from: SIGNER.address } : null;
    }
    if (method === "eth_getCode") return code;
    if (method === "eth_getTransactionByHash") return known.includes(params[0]) ? { hash: params[0] } : null;
    if (method === "eth_getTransactionCount") return hex(params[1] === "pending" ? pending : latest);
    throw new Error(`unexpected ${method}`);
  };
  const adopt = (checkpoint, call, mismatch = mismatchWith(econ)) => adoptContractCheckpoint(checkpoint, { call, manifest, creationOf: dataOf, mismatch });
  for (const n of [1, 2, 3, 4]) {
    const name = CONTRACT_NAMES[n - 1];
    const mined = await adopt(stoppedAt(n), chain({ mined: n }));
    ok(mined.problems.length === 0 && mined.outstanding === null && mined.adopted.length === n && mined.adopted[n - 1].wasConfirmed === false && mined.adopted[n - 1].address === four[n - 1].address, `stopped after signing ${name}, and the chain has it: all ${n} adopted, nothing outstanding`);
    const unsent = await adopt(stoppedAt(n), chain({ mined: n - 1 }));
    ok(unsent.problems.length === 0 && unsent.adopted.length === n - 1 && unsent.outstanding?.action === "submit" && unsent.outstanding.raw === four[n - 1].raw, `stopped after signing ${name}, and the chain never got it: the saved bytes are to be submitted again`);
    const pool = await adopt(stoppedAt(n), chain({ mined: n - 1, known: [four[n - 1].hash], pending: FIRST_NONCE + n }));
    ok(pool.problems.length === 0 && pool.outstanding?.action === "wait", `stopped after signing ${name}, and it is pending: it is waited for`);
  }
  const refusal = async (checkpoint, call, pattern, mismatch) => { const read = await adopt(checkpoint, call, mismatch); return read.outstanding === null && read.problems.some((problem) => pattern.test(problem)); };
  ok(await refusal(stoppedAt(2), chain({ mined: 1, latest: FIRST_NONCE + 2 }), /^WithdrawGroth16Verifier: .*has since used that nonce for another transaction/), "a saved creation whose nonce something else used is refused");
  ok(await refusal(stoppedAt(1), chain({ mined: 1, status: "0x0" }), /^RateCommitmentHasher: .*was mined and failed/), "one that was mined and failed is refused");
  ok(await refusal(checkpointOf(...four), chain({ mined: 3 }), /^StakedReputationSet: .*has no receipt on this chain, though the checkpoint records it as confirmed/), "one recorded as confirmed that the chain does not have is refused");
  ok(await refusal(stoppedAt(1), chain({ mined: 1, code: "0x" + "5c".repeat(8) }), /^RateCommitmentHasher: the code at 0x/), "one with other code at its address is refused");
  const asked = [];
  ok(await refusal(stoppedAt(4), chain({ mined: 4 }, asked), /^StakedReputationSet: .*other constructor arguments/, mismatchWith(dearer)) && asked.filter((method) => method === "eth_getTransactionReceipt").length === 3, "a set mined under another bond is not adopted, though its runtime hash is the pinned one");

  // The nonce of the next creation, against a node that is behind.
  ok(nextNonce(6, [], SIGNER.address) === 6 && nextNonce(6, four.slice(0, 1), SIGNER.address) === 6 && nextNonce(9, four.slice(0, 2), SIGNER.address) === 9, "the next nonce is the node's when the node is up to date");
  ok(nextNonce(5, four.slice(0, 1), SIGNER.address) === 6 && nextNonce(6, four.slice(0, 3), SIGNER.address.toLowerCase()) === 8, "a node that has not seen a saved creation yet does not make its nonce used twice");
  ok(nextNonce(0, four, OTHER.address) === 0, "another account's entries do not move the nonce (a fork signs with Anvil's key)");

  // What the stage still has to pay for.
  ok(contractDeployGas([1n, 1n, 1n, 1n]) === DEPLOY_GAS && contractDeployGas([4_000_000n, 1n, 1n, 1n]) === 5_200_003n, "a fresh run is held to the measured budget, or to the node's estimate when that is higher");
  ok(contractDeployGas([1_000_000n]) === 1_300_000n && contractDeployGas([1_000_000n], { resubmitted: 700_000n }) === 2_000_000n && contractDeployGas([], { resubmitted: 700_000n }) === 700_000n, "a resumed run is held to what is left: its new creations and the saved one it submits again");

  // The build is held to the manifest and to the chain's library pair before it is signed.
  const link = "ab".repeat(20);
  const linkedRuntime = "60" + link + "00";
  const linkedSpec = { runtimeBytes: 22, normalizedSha256: createHash("sha256").update(Buffer.from("60" + "00".repeat(21), "hex")).digest("hex"), zeroRanges: [{ start: 1, length: 20 }], links: { PoseidonT3: [{ start: 1, length: 20 }] } };
  const artifact = (runtime = linkedRuntime, creation = "0x6001" + runtime) => ({ deployedBytecode: { object: "0x" + runtime }, bytecode: { object: creation } });
  const linkedPair = { PoseidonT3: "0x" + link.toUpperCase() };
  ok(contractArtifactProblem(artifact(), linkedSpec, linkedPair) === null, "an artifact that is the pinned code, linked with the chain's pair, is accepted");
  ok(/does not link PoseidonT3 at/.test(contractArtifactProblem(artifact(), linkedSpec, { PoseidonT3: "0x" + "cd".repeat(20) })) && /digest/.test(contractArtifactProblem(artifact("61" + link + "00"), linkedSpec, linkedPair)) && /does not carry its runtime/.test(contractArtifactProblem(artifact(linkedRuntime, "0x6001"), linkedSpec, linkedPair)) && /no fully linked creation bytecode/.test(contractArtifactProblem(artifact(linkedRuntime, "0x60__$ab$__"), linkedSpec, linkedPair)) && contractArtifactProblem(undefined, linkedSpec, linkedPair) !== null, "another library address, other code, creation code without that runtime and an unlinked artifact are refused");

  // Finished but for the checkpoint's removal.
  const audit = { chainId: MAINNET_ID, transactions: four.map(({ name, address, hash }) => ({ contract: name, address, hash })) };
  const recordOf = (set) => ({ admission: { roots: { staked: { chainId: MAINNET_ID, contract: set.address.toLowerCase(), deployTx: set.hash } } } });
  ok(deployIsRecorded(checkpointOf(...four), { record: recordOf(four[3]), audit }), "a record and an audit file that name the checkpoint's four creations: the deploy is recorded");
  ok(!deployIsRecorded(checkpointOf(...four), { record: null, audit }) && !deployIsRecorded(checkpointOf(...four), { record: recordOf(four[3]), audit: null }) && !deployIsRecorded(checkpointOf(...four), { record: liveSepolia, audit }) && !deployIsRecorded(checkpointOf(...four), { record: recordOf(four[2]), audit }) && !deployIsRecorded(checkpointOf(...four), { record: recordOf(four[3]), audit: { ...audit, transactions: audit.transactions.slice(0, 3) } }) && !deployIsRecorded(checkpointOf(...four.slice(0, 3)), { record: recordOf(four[3]), audit }), "one file missing, an earlier deploy's record, another set or an unfinished checkpoint: it is not");
}

// ---- the writer every library-stage file goes through ----
// Against a real temp directory, with the file system passed in so each step can be made to fail.
console.log("the atomic writer:");
{
  const dir = mkdtempSync(join(tmpdir(), "shadenet-atomic-"));
  const DISK = { openSync, writeSync, fsyncSync, closeSync, renameSync, rmSync };
  const target = join(dir, "libraries-checkpoint.json");
  const temps = () => readdirSync(dir).filter((file) => file.endsWith(".tmp"));
  const fails = (fn) => { try { fn(); return null; } catch (error) { return error; } };
  try {
    writeFileAtomic(target, "first\n", { mode: CHECKPOINT_MODE });
    ok(readFileSync(target, "utf8") === "first\n" && temps().length === 0, "it writes the file and leaves no temp file behind");
    ok(process.platform === "win32" || (statSync(target).mode & 0o777) === 0o600, "a file written with the checkpoint's mode is 0600: owner-only");
    writeFileAtomic(join(dir, "audit.json"), "{}\n");
    ok(process.platform === "win32" || (statSync(join(dir, "audit.json")).mode & 0o077 & ~0o044) === 0, "a file written with the default mode is not writable by group or others");

    // A short write: the disk takes at most five bytes per call. Every byte still arrives.
    const text = JSON.stringify({ creations: [{ name: "PoseidonT2", raw: "0x" + "ab".repeat(300) }] }, null, 2) + "\n";
    let calls = 0;
    writeFileAtomic(target, text, { mode: CHECKPOINT_MODE, io: { ...DISK, writeSync: (fd, bytes, offset, length) => { calls++; return writeSync(fd, bytes, offset, Math.min(length, 5)); } } });
    ok(readFileSync(target, "utf8") === text && calls === Math.ceil(Buffer.byteLength(text) / 5) && temps().length === 0, `a short write is continued until every byte is on disk (${calls} writes for ${Buffer.byteLength(text)} bytes)`);

    // A write that makes no progress, and every other step before the rename, failing: the
    // error is thrown, nothing is renamed, the temp file is gone and the old file is intact.
    const renames = [];
    const spyRename = (from, to) => { renames.push(to); return renameSync(from, to); };
    const boom = (step) => () => { throw Object.assign(new Error(`EIO: ${step}`), { code: "EIO" }); };
    for (const [name, io] of [
      ["a write that stops making progress", { writeSync: () => 0 }],
      ["a write that fails", { writeSync: boom("write") }],
      ["an fsync that fails", { fsyncSync: boom("fsync") }],
      ["a close that fails", { closeSync: (fd) => { closeSync(fd); boom("close")(); } }],
      ["a rename that fails", { renameSync: boom("rename") }],
    ]) {
      const error = fails(() => writeFileAtomic(target, "torn", { mode: CHECKPOINT_MODE, io: { ...DISK, renameSync: spyRename, ...io } }));
      ok(error !== null && renames.length === 0 && readFileSync(target, "utf8") === text && temps().length === 0, `${name} throws before any rename, removes the temp file and leaves the old file whole (${error?.message.slice(0, 60)})`);
    }
    // The temp file is created exclusively: one that is already there is not reused or removed.
    const staleTemp = `${target}.${process.pid}.tmp`;
    writeFileSync(staleTemp, "somebody else's");
    const exclusive = fails(() => writeFileAtomic(target, "x", { mode: CHECKPOINT_MODE }));
    ok(exclusive?.code === "EEXIST" && readFileSync(staleTemp, "utf8") === "somebody else's" && readFileSync(target, "utf8") === text, "a temp file that already exists is neither reused nor removed: the write is refused");
    rmSync(staleTemp);

    // The directory sync. On Linux and macOS a failure to open or to fsync the directory is an
    // error; only win32, which cannot open a directory, skips the step.
    const dirOpens = [];
    const directoryIo = (failure) => ({
      ...DISK,
      openSync: (path, flags, mode) => { if (flags === "r") { dirOpens.push(path); if (failure === "open") boom("open directory")(); } return openSync(path, flags, mode); },
      fsyncSync: (fd) => { if (failure === "fsync" && dirOpens.length) boom("fsync directory")(); return fsyncSync(fd); },
    });
    for (const platform of ["linux", "darwin"]) {
      for (const failure of ["open", "fsync"]) {
        dirOpens.length = 0;
        const error = fails(() => writeFileAtomic(target, text, { mode: CHECKPOINT_MODE, platform, io: directoryIo(failure) }));
        ok(error?.code === "EIO" && dirOpens.join() === dir, `on ${platform} a directory that cannot be ${failure === "open" ? "opened" : "fsynced"} is a thrown error, not a skipped step`);
      }
    }
    dirOpens.length = 0;
    ok(fails(() => writeFileAtomic(target, text, { mode: CHECKPOINT_MODE, platform: "win32", io: directoryIo("open") })) === null && dirOpens.length === 0, "on win32, and only there, the directory is not opened at all");
    dirOpens.length = 0;
    writeFileAtomic(target, text, { mode: CHECKPOINT_MODE, platform: "linux", io: directoryIo(null) });
    ok(dirOpens.join() === dir, "elsewhere the directory is opened and fsynced after every rename");

    // The checkpoint write comes before the submission, and a write that throws stops it.
    const submitted = [];
    const submit = async (signed) => { submitted.push(signed.hash); return signed.hash; };
    dirOpens.length = 0;
    const lostSync = await recordThenSubmit({ hash: "0x01" }, { record: () => writeFileAtomic(target, text, { mode: CHECKPOINT_MODE, platform: "linux", io: directoryIo("fsync") }), submit }).then(() => null, (error) => error);
    ok(lostSync?.code === "EIO" && submitted.length === 0, "a directory sync that fails before the submission throws, and the submission is never made");
    const shortWrite = await recordThenSubmit({ hash: "0x02" }, { record: () => writeFileAtomic(target, "torn", { mode: CHECKPOINT_MODE, io: { ...DISK, writeSync: () => 0 } }), submit }).then(() => null, (error) => error);
    ok(shortWrite !== null && submitted.length === 0 && readFileSync(target, "utf8") === text, "nor after a write that could not be completed");
    // The same, across runs. Run 1 writes the entry, the rename shows it, the directory sync
    // fails: no submission. Run 2 finds that visible entry and the sync still fails: it has to
    // save it again before it may submit, so again no submission. Run 3, with a disk that
    // syncs: exactly one submission, of the saved bytes.
    const journal = join(dir, "journal.json");
    const entry = { hash: "0x05", raw: "0xsaved" };
    const run = (io) => { dirOpens.length = 0; return attempt(io); };
    const attempt = (io) => recordThenSubmit(JSON.parse(existsSync(journal) ? readFileSync(journal, "utf8") : JSON.stringify(entry)), { record: (signed) => writeFileAtomic(journal, JSON.stringify(signed), { mode: CHECKPOINT_MODE, platform: "linux", io }), submit: async (signed) => { submitted.push(signed.raw); } }).then(() => null, (error) => error);
    submitted.length = 0;
    const firstRun = await run(directoryIo("fsync"));
    ok(firstRun?.code === "EIO" && submitted.length === 0 && existsSync(journal), "run 1: the entry is written and visible, the directory sync fails, nothing is submitted");
    const secondRun = await run(directoryIo("fsync"));
    ok(secondRun?.code === "EIO" && submitted.length === 0, "run 2: it resumes from the visible entry, the sync still fails, and still nothing is submitted");
    const thirdRun = await run(directoryIo(null));
    ok(thirdRun === null && submitted.join() === "0xsaved", "run 3: the sync succeeds and exactly one submission follows, of the saved bytes");
    submitted.length = 0;
    const sequence = [];
    await recordThenSubmit({ hash: "0x03" }, { record: () => sequence.push("recorded"), submit: async () => { sequence.push("submitted"); } });
    await recordThenSubmit({ hash: "0x04" }, { record: null, submit });
    ok(sequence.join() === "recorded,submitted" && submitted.join() === "0x04", "when the write succeeds the submission follows it; a fork, which records nothing, just submits");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  ok(!existsSync(dir), "the temp directory is gone");

  // A checkpoint found on disk must be this script's own: a regular file, mode 0600 exactly.
  ok(checkpointModeProblem(0o100600, "linux") === null && checkpointModeProblem(0o100600, "darwin") === null, "a checkpoint with mode 0600 is accepted");
  for (const mode of [0o100700, 0o100400, 0o100200, 0o100000]) {
    const problem = checkpointModeProblem(mode, "linux") || "";
    ok(problem.startsWith(`has mode ${(mode & 0o777).toString(8).padStart(4, "0")}.`) && /chmod 600/.test(problem), `a checkpoint with owner-only mode 0${(mode & 0o777).toString(8)} is refused: this script writes 0600`);
  }
  for (const mode of [0o104600, 0o102600, 0o101600]) {
    const problem = checkpointModeProblem(mode, "linux") || "";
    ok(problem.startsWith(`has mode ${(mode & 0o7777).toString(8)}.`) && /chmod 600/.test(problem), `a checkpoint with a special bit set (mode ${(mode & 0o7777).toString(8)}) is refused, and the message names that bit`);
  }
  const found = mkdtempSync(join(tmpdir(), "shadenet-checkpoint-file-"));
  try {
    const [file, link, dangling] = ["file.json", "link.json", "dangling.json"].map((name) => join(found, name));
    writeFileSync(file, "{}", { mode: 0o600 });
    symlinkSync(file, link);
    symlinkSync(join(found, "nowhere"), dangling);
    ok(checkpointFileProblem(lstatSync(file)) === null, "a regular file with that mode is read");
    ok([link, dangling].every((path) => /is a symbolic link/.test(checkpointFileProblem(lstatSync(path)) || "")) && /is a symbolic link/.test(checkpointFileProblem(lstatSync(link), "win32") || ""), "a symbolic link is refused, whether it leads to a good 0600 file or nowhere, on every platform");
    ok(checkpointFileProblem(lstatSync(found)) === "is not a regular file", "so is a directory at that name");
    if (process.platform !== "win32") for (const mode of [0o700, 0o644]) { chmodSync(file, mode); ok(/chmod 600/.test(checkpointFileProblem(lstatSync(file)) || ""), `and a file on disk with mode 0${mode.toString(8)}`); }
  } finally {
    rmSync(found, { recursive: true, force: true });
  }
  for (const mode of [0o100644, 0o100640, 0o100604, 0o100660, 0o100620, 0o100602, 0o100666, 0o100610]) {
    const problem = checkpointModeProblem(mode, "linux") || "";
    ok(/accessible to group or others/.test(problem) && problem.includes(`mode 0${(mode & 0o777).toString(8)}`) && /chmod 600/.test(problem), `a checkpoint with mode 0${(mode & 0o777).toString(8)} is refused on resume`);
  }
  ok(checkpointModeProblem(0o100666, "win32") === null, "win32 has no such mode bits, so nothing is refused there");
}

// ---- the record's endpoints are asked, not only written ----
// Before this check the chain id and the read-back went through the deploy RPC alone, so a typo
// or another chain's URL in --record-rpc-url was written into the public record unasked.
console.log("the record's endpoints:");
const A = "https://rpc.example.test";
const B = "https://fallback.example.test";
const KEYED = "https://provider.example.test/v2/SELFTESTKEY0123456789abcdef?apikey=SELFTESTQUERYSECRET";
const asked = [];
const answering = (table) => async (url, method, params) => {
  asked.push([url, method, JSON.stringify(params)]);
  const answer = table[url];
  if (answer instanceof Error) throw answer;
  return answer;
};
asked.length = 0;
ok((await recordEndpointProblems([A, B], MAINNET_ID, { rpcCall: answering({ [A]: "0x1", [B]: "0x1" }) })).length === 0 && JSON.stringify(asked) === JSON.stringify([[A, "eth_chainId", "[]"], [B, "eth_chainId", "[]"]]), "every endpoint the record would carry is asked eth_chainId, once, and the network's chain passes");
ok((await recordEndpointProblems([A], SEPOLIA_ID, { rpcCall: answering({ [A]: "0xaa36a7" }) })).length === 0 && (await recordEndpointProblems([A], SEPOLIA_ID, { rpcCall: answering({ [A]: "0xAA36A7" }) })).length === 0, "a Sepolia network's endpoint passes on 0xaa36a7, in either letter case");
const wrongChain = await recordEndpointProblems([A, B], MAINNET_ID, { rpcCall: answering({ [A]: "0x1", [B]: "0xaa36a7" }) });
ok(wrongChain.length === 1 && wrongChain[0] === "record endpoint 2 (https://fallback.example.test) reports chain id 11155111; this network is on chain 1", "an endpoint on the other allowed chain is refused and named, a fallback included");
ok((await recordEndpointProblems([A], SEPOLIA_ID, { rpcCall: answering({ [A]: "0x1" }) })).some((p) => /endpoint 1 .*reports chain id 1; this network is on chain 11155111/.test(p)) && (await recordEndpointProblems([A], MAINNET_ID, { rpcCall: answering({ [A]: "0x7a69" }) })).some((p) => /reports chain id 31337/.test(p)), "the same in the other direction, and for a chain off the allowlist");
const silent = await recordEndpointProblems([A, B], MAINNET_ID, { rpcCall: answering({ [A]: new Error("eth_chainId: RPC request timed out after 15000ms at https://rpc.example.test"), [B]: new Error("eth_chainId: RPC request failed at https://fallback.example.test: fetch failed") }) });
ok(silent.length === 2 && /^record endpoint 1 \(https:\/\/rpc\.example\.test\) did not answer eth_chainId: .*timed out/.test(silent[0]) && /^record endpoint 2 \(https:\/\/fallback\.example\.test\) did not answer eth_chainId: .*fetch failed/.test(silent[1]), "an endpoint that does not answer is refused like one that answers wrongly, and every endpoint is reported in one run");
for (const garbage of [null, undefined, "", "1", 1, "0x", "0xzz", {}, ["0x1"], true]) {
  ok((await recordEndpointProblems([A], MAINNET_ID, { rpcCall: answering({ [A]: garbage }) })).some((p) => /not a chain id/.test(p)), `an endpoint that answers eth_chainId with ${JSON.stringify(garbage) ?? "undefined"} is refused`);
}
ok((await recordEndpointProblems([], MAINNET_ID, { rpcCall: answering({}) })).length === 0, "no endpoint, no question (the caller has already refused an empty list)");

// A refusal names the endpoint without the part of the URL that can hold a key.
ok(recordEndpointName(A, 0) === "record endpoint 1 (https://rpc.example.test)" && recordEndpointName(`${A}/`, 4) === "record endpoint 5 (https://rpc.example.test)" && recordEndpointName("https://rpc.example.test:8443", 0) === "record endpoint 1 (https://rpc.example.test:8443)", "an endpoint is named by its place in the list and its origin");
ok(recordEndpointName(KEYED, 1) === "record endpoint 2 (https://provider.example.test/[redacted])" && recordEndpointName("https://rpc.example.test/eth", 0).endsWith("(https://rpc.example.test/[redacted])") && recordEndpointName("https://rpc.example.test?key=abc", 0).endsWith("(https://rpc.example.test/[redacted])") && recordEndpointName("https://rpc.example.test/#abc", 0).endsWith("(https://rpc.example.test/[redacted])"), "a path, a query or a fragment is never printed, only marked");
ok(recordEndpointName("https://user:hunter2@rpc.example.test/x", 0) === "record endpoint 1 (https://rpc.example.test/[redacted])" && !/hunter2|not a url at all/.test(recordEndpointName("not a url at all", 0)), "credentials and an unparsable argument are not printed either");
const quoting = [
  await recordEndpointProblems([A, KEYED], MAINNET_ID, { rpcCall: answering({ [A]: "0x1", [KEYED]: new Error(`request to ${KEYED} failed, reason: connect ECONNREFUSED`) }) }),
  await recordEndpointProblems([KEYED], MAINNET_ID, { rpcCall: answering({ [KEYED]: new Error(`request to ${new URL(KEYED).href} failed`) }) }),
  await recordEndpointProblems([KEYED], MAINNET_ID, { rpcCall: answering({ [KEYED]: "0xaa36a7" }) }),
  await recordEndpointProblems([KEYED], MAINNET_ID, { rpcCall: answering({ [KEYED]: "nonsense" }) }),
  await recordEndpointReadBack({}, [KEYED], { validate: async () => ({ ok: false, errors: [{ field: "onchain.rpc", problem: `eth_chainId: could not reach ${KEYED}` }] }), attempts: 1 }),
];
ok(quoting.every((problems) => problems.length === 1 && problems[0].includes("(https://provider.example.test/[redacted])") && !/SELFTEST|apikey|\/v2/.test(problems[0])), "a keyed URL passed by mistake stays out of every refusal, even when the transport's own error quotes it");

// The default transport, over the wire: a loopback HTTP server stands in for an endpoint.
const servers = [];
const serve = (handler) => new Promise((resolve) => {
  const server = createServer((req, res) => { let body = ""; req.on("data", (chunk) => { body += chunk; }); req.on("end", () => handler(JSON.parse(body), res)); });
  servers.push(server);
  server.listen(0, "127.0.0.1", () => resolve(`http://127.0.0.1:${server.address().port}`));
});
const reply = (result) => (request, res) => { res.setHeader("content-type", "application/json"); res.end(JSON.stringify({ jsonrpc: "2.0", id: request.id, result })); };
const wire = [];
const onMainnet = await serve((request, res) => { wire.push(request.method); reply("0x1")(request, res); });
const onSepolia = await serve(reply("0xaa36a7"));
const broken = await serve((request, res) => { res.statusCode = 500; res.end("no"); });
const hanging = await serve(() => { /* never answers */ });
const closed = await serve(reply("0x1"));
await new Promise((resolve) => servers.pop().close(resolve));
const timeoutBefore = process.env.SHADE_TREE_RPC_TIMEOUT_MS;
process.env.SHADE_TREE_RPC_TIMEOUT_MS = "1500";
try {
  ok((await recordEndpointProblems([onMainnet], MAINNET_ID)).length === 0 && wire.join() === "eth_chainId", "with no stub, the endpoint itself is asked over HTTP");
  const overWire = await recordEndpointProblems([onMainnet, onSepolia, broken, hanging, closed], MAINNET_ID);
  ok(overWire.length === 4 && /^record endpoint 2 .* reports chain id 11155111; this network is on chain 1$/.test(overWire[0]) && /^record endpoint 3 .* did not answer eth_chainId: .*HTTP 500/.test(overWire[1]) && /^record endpoint 4 .* did not answer eth_chainId: .*timed out after 1500ms/.test(overWire[2]) && /^record endpoint 5 .* did not answer eth_chainId: /.test(overWire[3]), "over the wire: another chain, an HTTP error, an endpoint that never answers (bounded by the request deadline) and a closed port are each refused");
} finally {
  if (timeoutBefore === undefined) delete process.env.SHADE_TREE_RPC_TIMEOUT_MS; else process.env.SHADE_TREE_RPC_TIMEOUT_MS = timeoutBefore;
  for (const server of servers) { server.closeAllConnections(); server.close(); }
}

// After the deploy: the set is read back through each endpoint before the record is written.
const reads = [];
const pauses = [];
const reading = (outcome) => async (record, options) => { reads.push(options); return outcome(options, reads.filter((r) => r.rpcUrl === options.rpcUrl).length); };
const good = { ok: true, errors: [] };
const missing = { ok: false, errors: [{ field: "onchain.bytecode.staking", problem: "no deployed bytecode" }] };
const readBack = (urls, outcome, extra = {}) => { reads.length = 0; pauses.length = 0; return recordEndpointReadBack({ marker: true }, urls, { bytecodeManifest: { marker: true }, validate: reading(outcome), sleep: async (ms) => { pauses.push(ms); }, ...extra }); };
ok((await readBack([A, B], () => good)).length === 0 && reads.length === 2 && reads[0].rpcUrl === A && reads[0].history === true && reads[1].rpcUrl === B && reads[1].history === false && reads.every((r) => r.bytecodeManifest.marker) && pauses.length === 0, "each endpoint is read once: the first with the full history check, a fallback for current state, as the fleet preflight reads a record");
ok((await readBack([A, B], () => good, { alreadyReadThrough: A })).length === 0 && reads.length === 1 && reads[0].rpcUrl === B && reads[0].history === false, "the deploy RPC, when the record carries it, is not read a second time");
ok((await readBack([A, B], (options, nth) => (options.rpcUrl === B && nth < 3 ? missing : good))).length === 0 && reads.filter((r) => r.rpcUrl === B).length === 3 && pauses.join() === `${RECORD_READ_BACK.delayMs},${RECORD_READ_BACK.delayMs}`, "a provider that sees a fresh creation a few seconds late is asked again");
const stale = await readBack([A, B], (options) => (options.rpcUrl === B ? missing : good));
ok(stale.length === 1 && stale[0] === "record endpoint 2 (https://fallback.example.test): onchain.bytecode.staking: no deployed bytecode" && reads.filter((r) => r.rpcUrl === B).length === RECORD_READ_BACK.attempts && pauses.length === RECORD_READ_BACK.attempts - 1, "an endpoint that keeps disagreeing is refused after a fixed number of reads, and named");
ok(Number.isInteger(RECORD_READ_BACK.attempts) && RECORD_READ_BACK.attempts >= 2 && RECORD_READ_BACK.attempts <= 10 && RECORD_READ_BACK.attempts * RECORD_READ_BACK.delayMs <= 30_000, "the wait for a lagging provider is bounded: at most 30 s of pauses per endpoint");
ok((await readBack([A, B], () => missing)).length === 2, "every disagreeing endpoint is reported, not only the first");

// The order in main(): the endpoints are asked before forge is started, and read through before
// the record is written. Removing either call fails here as well as on the Anvil run.
const mainSource = SOURCE.slice(SOURCE.indexOf("async function main()"));
const position = (needle) => mainSource.indexOf(needle);
ok(position("await recordEndpointProblems(recordRpcUrls, chainId)") > 0 && position("await recordEndpointProblems(recordRpcUrls, chainId)") < position("await deployContracts(") && position("fail(`the record this deploy would write names an RPC endpoint") < position("await deployContracts("), "main asks the record's endpoints, and stops on a problem, before the contract stage starts");
const recordWrite = position('writeFileAtomic(join(netDir, "deployment.json")');
ok(position("await recordEndpointReadBack(record, recordRpcUrls") > position("await deployContracts(") && position("await recordEndpointReadBack(record, recordRpcUrls") < recordWrite && position("fail(`read-back through the record's own endpoints failed") < recordWrite && recordWrite > 0, "main reads the deployed set back through the record's endpoints, and stops on a disagreement, before it writes the record");
ok(position('writeFileAtomic(join(netDir, "contracts-deploy.json")') > 0 && position('writeFileAtomic(join(netDir, "contracts-deploy.json")') < recordWrite && mainSource.lastIndexOf("rmSync(checkpointFile, { force: true });") > recordWrite && !/writeFileSync\(/.test(SOURCE), "the contract stage finishes in the order audit file, record, checkpoint removal, and the script writes every file through the atomic writer");

// The deploy of 2026-09-30: 0.007 ETH against a 2 gwei price stopped after three creations.
const GWEI = 10n ** 9n;
ok(/holds 0\.007000 ETH/.test(gasGate({ balanceWei: 7n * 10n ** 15n, gasPriceWei: 2n * GWEI }) || ""), "a deployer that cannot pay for every creation at the headroom price is refused before anything is sent");
ok(gasGate({ balanceWei: DEPLOY_GAS * GWEI * GAS_PRICE_HEADROOM, gasPriceWei: GWEI }) === null && gasGate({ balanceWei: DEPLOY_GAS * GWEI * GAS_PRICE_HEADROOM - 1n, gasPriceWei: GWEI }) !== null, "the gas gate is exactly the deploy gas at the headroom multiple of the current price");

// All six creations. Measured on a chain id 1 Anvil, 2026-12-11 (what
// deploy-contracts.anvil.selftest.mjs prints, locally and in CI): PoseidonT2 2,323,240 +
// PoseidonT3 3,612,854 = 5,936,094 for the libraries, 3,733,497 for the four contracts,
// 9,669,591 together. docs/audit/gas-snapshot.json pins 12 less (3,733,485 and 9,669,579, from
// another deployer) and a mainnet fork measured 72 less that day; the comment at DEPLOY_GAS says
// why. The old gate budgeted 5,000,000 for a deploy that needs that.
const MEASURED_LIBRARIES = 5_936_094n;
const MEASURED_SIX = 9_669_591n;
ok(DEPLOY_GAS < MEASURED_SIX, "the four-contract budget alone does not cover a chain that still needs its libraries");
ok(LIBRARY_GAS >= (MEASURED_LIBRARIES * 13n) / 10n && libraryDeployGas() === LIBRARY_GAS + DEPLOY_GAS && libraryDeployGas() >= MEASURED_SIX, "the library gate budgets both libraries at their 1.3x limits plus the four contracts: all six creations");
const six = { gas: libraryDeployGas(), creations: "six creations" };
ok(/six creations/.test(gasGate({ balanceWei: MEASURED_SIX * GWEI * GAS_PRICE_HEADROOM, gasPriceWei: GWEI, ...six }) || "") && gasGate({ balanceWei: libraryDeployGas() * GWEI * GAS_PRICE_HEADROOM, gasPriceWei: GWEI, ...six }) === null, "a deployer funded for exactly the measured gas is refused; one funded for the budget at the headroom price proceeds");
ok(gasGate({ balanceWei: DEPLOY_GAS * GWEI * GAS_PRICE_HEADROOM, gasPriceWei: GWEI, ...six }) !== null, "a deployer that can pay for the four contracts but not the libraries cannot start the library deploy");
// A chain with dearer creation: what a Sepolia node estimated for the two libraries on 2026-12-11.
ok(libraryDeployGas([16_569_787n, 25_864_500n]) === (16_569_787n * 13n) / 10n + (25_864_500n * 13n) / 10n + DEPLOY_GAS && libraryDeployGas([1n, 1n]) === LIBRARY_GAS + DEPLOY_GAS, "the node's own estimate raises the library budget and never lowers it");

console.log("a fork kept up for a command (--fork-out):");
{
  const forkArgs = (...extra) => parseArgs(["--network", "mainnet", "--fork", ...extra], {});
  const forkUrlOf = (port) => `http://127.0.0.1:${port}`;
  const kept = forkArgs("--fork-out", "/tmp/fork-out", "--", "bash", "run.sh", "--flag");
  ok(kept.forkOut === "/tmp/fork-out" && JSON.stringify(kept.forkCommand) === JSON.stringify(["bash", "run.sh", "--flag"]) && kept.fork && !kept.broadcast && kept.fromBroadcast === null, "--fork-out <dir> -- <command> parses; everything after -- is the command, flags included");
  ok(forkArgs().forkOut === null && forkArgs().forkCommand === null, "a plain --fork run has neither");
  for (const mode of [["--broadcast"], ["--from-broadcast", "run-latest.json"]]) {
    for (const extra of [["--fork-out", "/tmp/fork-out", "--", "true"], ["--", "true"], ["--fork-out", "/tmp/fork-out"]]) {
      ok(/apply to --fork only/.test(message(() => parseArgs(["--network", "mainnet", ...mode, ...extra], {}))), `${mode[0]} with ${extra.filter((a) => a.startsWith("--")).join(" ")} is a usage error: the fork-out flags are not a way to send`);
    }
  }
  ok(/needs the command/.test(message(() => forkArgs("--fork-out", "/tmp/fork-out"))) && /needs the command/.test(message(() => forkArgs("--fork-out", "/tmp/fork-out", "--"))), "--fork-out with no command is refused: a record of a fork that is already gone is of no use");
  ok(/needs --fork-out/.test(message(() => forkArgs("--", "true"))), "a command with no --fork-out is refused");
  ok(/--deploy-libraries/.test(message(() => forkArgs("--deploy-libraries", "--fork-out", "/tmp/fork-out", "--", "true"))), "--fork-out does not go with --deploy-libraries");
  ok(/names the fork itself/.test(message(() => forkArgs("--record-rpc-url", "https://rpc.example.test", "--fork-out", "/tmp/fork-out", "--", "true"))), "--record-rpc-url does not go with --fork-out: the record names the fork");

  const places = { networkRoot: join(ROOT, "network"), manifestPath: join(ROOT, "deploy/v4/public-stake-v1-bytecode.json") };
  for (const inside of [join(ROOT, "network"), join(ROOT, "network/mainnet"), join(ROOT, "network/mainnet-fork"), join(ROOT, "deploy/v4"), join(ROOT, "deploy")]) {
    ok(/a fork writes nothing there/.test(forkOutProblem(inside, places) || ""), `--fork-out ${inside.slice(ROOT.length + 1)} is refused`);
  }
  const elsewhere = { networkRoot: "/tmp/rehearsal/network", manifestPath: "/tmp/rehearsal/manifest/pins.json" };
  ok(/a fork writes nothing there/.test(forkOutProblem("/tmp/rehearsal/network/mainnet", elsewhere) || "") && /holds the bytecode manifest/.test(forkOutProblem("/tmp/rehearsal/manifest", elsewhere) || "") && /a fork writes nothing there/.test(forkOutProblem(join(ROOT, "network/x"), elsewhere) || ""), "a --network-root or --bytecode-manifest of the run's own is kept clear as well, and the repository's network directory always is");
  ok(/holds the network directory/.test(forkOutProblem(ROOT, places) || "") && /holds the network directory/.test(forkOutProblem("/tmp/rehearsal", elsewhere) || "") && /holds/.test(forkOutProblem("/", places) || ""), "a directory that contains the network directory or the manifest is refused too: the checkout itself, a rehearsal's own root, the file system root");
  ok(forkOutProblem("/tmp/fork-out", places) === null && forkOutProblem(join(ROOT, "cache/fork"), places) === null && forkOutProblem(join(ROOT, "network-fork"), places) === null && forkOutProblem("/tmp/rehearsal/fork-out", elsewhere) === null, "a directory of its own is accepted: a sibling whose name only starts like the network directory, and a sibling of a rehearsal's network directory and manifest");

  // The same rule on the paths as the file system resolves them: a symbolic link is judged by
  // where it leads. Each case is asked of the function and of the command itself, and the
  // repository's network directory is compared before and after.
  {
    const tmp = realpathSync(mkdtempSync(join(tmpdir(), "shadenet-fork-out-")));
    const repoNetwork = () => spawnSync("git", ["status", "--porcelain", "--untracked-files=all", "network", "deploy"], { cwd: ROOT, encoding: "utf8" }).stdout;
    const before = repoNetwork();
    try {
      const own = { networkRoot: join(tmp, "network"), manifestPath: join(tmp, "manifest/pins.json") };
      mkdirSync(join(tmp, "network/mainnet"), { recursive: true });
      mkdirSync(join(tmp, "manifest"));
      mkdirSync(join(tmp, "plain"));
      mkdirSync(join(tmp, "links"));
      symlinkSync(join(tmp, "network/mainnet"), join(tmp, "links/to-network"));
      symlinkSync(join(ROOT, "network/mainnet"), join(tmp, "links/to-repo-network"));
      symlinkSync(join(ROOT, "deploy"), join(tmp, "links/to-repo-deploy"));
      symlinkSync(join(tmp, "links"), join(tmp, "links-again"));
      symlinkSync(dirname(ROOT), join(tmp, "repo-parent"));
      symlinkSync(join(tmp, "manifest"), join(tmp, "links/to-manifest-dir"));
      symlinkSync(join(tmp, "nowhere"), join(tmp, "links/dangling"));
      symlinkSync(join(tmp, "plain"), join(tmp, "links/to-plain"));
      const cases = [
        ["a link to the run's network directory", join(tmp, "links/to-network"), /is inside the network directory/],
        ["a new directory below such a link", join(tmp, "links/to-network/fork"), /is inside the network directory/],
        ["a link to the repository's network/mainnet", join(tmp, "links/to-repo-network"), /is inside the repository's network directory/],
        ["a link to the repository's deploy directory", join(tmp, "links/to-repo-deploy"), /is inside the repository's deploy directory/],
        ["a link whose parent is itself a link", join(tmp, "links-again/to-network"), /is inside the network directory/],
        ["a path through a link to the checkout's parent", join(tmp, "repo-parent", basename(ROOT), "network/mainnet-fork"), /is inside the repository's network directory/],
        ["a link to the directory that holds the manifest", join(tmp, "links/to-manifest-dir"), /holds the bytecode manifest/],
        ["a link that leads nowhere", join(tmp, "links/dangling"), /cannot be resolved/],
      ];
      for (const [what, dir, pattern] of cases) {
        const problem = forkOutProblem(dir, own) || "";
        ok(pattern.test(problem) && /Name a directory of its own/.test(problem), `--fork-out as ${what} is refused`);
      }
      ok(forkOutProblem(join(tmp, "links/to-plain"), own) === null && forkOutProblem(join(tmp, "links/to-plain/new/deeper"), own) === null && forkOutProblem(join(tmp, "plain"), own) === null, "a link to a directory of its own is accepted, and so is a path that does not exist yet below it");
      ok(resolvedPath(join(tmp, "links-again/to-network/a/b")) === join(tmp, "network/mainnet/a/b") && resolvedPath(join(tmp, "plain/x")) === join(tmp, "plain/x"), "a path that does not exist yet resolves through its nearest existing ancestor");
      ok(/--work .* is inside the repository's network directory/.test(forkOutProblem(join(tmp, "links/to-repo-network"), { ...own, option: "--work" }) || ""), "the message names the option it was asked for");

      // The command itself, asked with each link that leads into this checkout: refused before
      // any RPC call (the endpoint named here does not exist), nothing created.
      const run = (dir) => spawnSync(process.execPath, [join(ROOT, "scripts/deploy-contracts.mjs"), "--network", "mainnet", "--rpc-url", "http://127.0.0.1:1", "--fork", "--fork-out", dir, "--", "true"], { cwd: ROOT, encoding: "utf8" });
      for (const dir of [join(tmp, "links/to-repo-network"), join(tmp, "links/to-repo-deploy"), join(tmp, "links-again/to-repo-network"), join(tmp, "repo-parent", basename(ROOT), "network/mainnet-fork"), join(tmp, "links/to-repo-network/fork")]) {
        const r = run(dir);
        ok(r.status === 1 && /a fork writes nothing there/.test(r.stderr) && repoNetwork() === before && !existsSync(join(ROOT, "network/mainnet-fork")) && !existsSync(join(ROOT, "network/mainnet/fork")), `the command refuses --fork-out ${dir.slice(tmp.length + 1)} and nothing appears under network/ or deploy/`);
      }

      // How a fork run's four files are written: never through a name that is already there.
      // For each of them, the name is first a symbolic link and then a hard link to a file
      // elsewhere. After the write that other file has the bytes and the inode it had, and
      // the name is a regular file of its own with the new text.
      mkdirSync(join(tmp, "elsewhere"));
      for (const name of ["deployment.json", "contracts-deploy.json", "libraries.json", "template.json"]) {
        const out = join(tmp, "plain", name);
        for (const [kind, plant] of [["a symbolic link", symlinkSync], ["a hard link", linkSync]]) {
          const victim = join(tmp, "elsewhere", `${name}.${kind.split(" ")[1]}`);
          writeFileSync(victim, "somebody else's file\n");
          const was = statSync(victim);
          rmSync(out, { force: true });
          plant(victim, out);
          const text = JSON.stringify({ written: name, over: kind }) + "\n";
          writeFileAtomic(out, text);
          const is = statSync(victim);
          const made = lstatSync(out);
          ok(readFileSync(victim, "utf8") === "somebody else's file\n" && is.ino === was.ino && is.nlink === 1 && is.mtimeMs === was.mtimeMs
            && made.isFile() && made.nlink === 1 && made.ino !== was.ino && readFileSync(out, "utf8") === text
            && readdirSync(join(tmp, "plain")).every((file) => !file.endsWith(".tmp")),
            `${name} written over ${kind} to a file elsewhere: that file keeps its bytes and its inode, and ${name} is a regular file of its own with the new text`);
        }
        // A second write into the same directory (a reused --work or --fork-out) replaces the first.
        writeFileAtomic(out, "again\n");
        ok(readFileSync(out, "utf8") === "again\n" && lstatSync(out).nlink === 1, `${name} is written again over the file an earlier run left`);
      }
      // The temp name itself, planted as a link: the exclusive open refuses it and nothing is written.
      const planted = join(tmp, "elsewhere", "behind-the-temp-name");
      writeFileSync(planted, "untouched\n");
      symlinkSync(planted, `${join(tmp, "plain", "deployment.json")}.${process.pid}.tmp`);
      ok(/EEXIST/.test(message(() => writeFileAtomic(join(tmp, "plain", "deployment.json"), "x\n"))) && readFileSync(planted, "utf8") === "untouched\n" && readFileSync(join(tmp, "plain", "deployment.json"), "utf8") === "again\n", "a link planted at the temp file's own name is not followed: the write fails and both files are as they were");
      ok(/is inside the network directory/.test(forkOutProblem(join(tmp, "links/to-network"), own) || ""), "and a directory that has become a link into the network directory is refused when it is looked at again");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  // The command's environment is built, not inherited.
  {
    const caller = {
      PATH: "/usr/bin:/bin", HOME: "/home/op", TMPDIR: "/tmp/x", LANG: "en_US.UTF-8", LC_ALL: "C", TERM: "xterm", CARGO_HOME: "/home/op/.cargo", NODE_OPTIONS: "--max-old-space-size=4096",
      SHADE_TREE_RPC_URL: "https://mainnet.example.test/key", SHADENET_RPC_URL: "https://mainnet.example.test/key", MAINNET_FORK_RPC_URL: "https://mainnet.example.test/key",
      ETH_RPC_URL: "https://eth.example.test/key", FOUNDRY_ETH_RPC_URL: "https://foundry.example.test/key", HTTPS_PROXY: "http://proxy.example.test:3128",
      SHADE_TREE_DEPLOYER_KEY: "0x" + "aa".repeat(32), SHADE_TREE_SMOKE_KEY: "0x" + "bb".repeat(32), SHADENET_REGISTER_KEY: "0x" + "cc".repeat(32), SHADE_TREE_SLASH_KEY: "0x" + "dd".repeat(32),
      ETHERSCAN_API_KEY: "etherscan", SOPS_AGE_KEY_FILE: "/home/op/keys.txt", SHADE_TREE_NETWORK: "sepolia", SHADENET_RECORD: "/etc/shadenet/deployment.json", SHADE_TREE_GROUP_CONTRACT: "0x" + "ee".repeat(20),
      SHADE_TREE_CHAIN_ID: "11155111", SHADE_TREE_RUST_BIN: "/opt/shadenet", SHADENET_FORK_RPC_URL: "https://stale.example.test", SOMETHING_ELSE: "x",
    };
    const fork = { dir: "/tmp/fork-out", recordPath: "/tmp/fork-out/deployment.json", url: forkUrlOf(49152), chainId: 1 };
    const built = forkCommandEnv(caller, fork);
    const callerValues = new Set(Object.entries(caller).filter(([name]) => !FORK_ENV_KEPT.includes(name) && name !== "LC_ALL").map(([, value]) => value));
    ok(!Object.values(built).some((value) => callerValues.has(value)), "nothing the caller exported beyond the short list reaches the command: no endpoint, key, proxy, network, record or contract");
    ok(Object.keys(built).filter((name) => /RPC|URL/.test(name)).sort().join() === "SHADENET_FORK_RPC_URL,SHADENET_RPC_URL,SHADE_TREE_RPC_URL" && built.SHADE_TREE_RPC_URL === fork.url && built.SHADENET_RPC_URL === fork.url && built.SHADENET_FORK_RPC_URL === fork.url, "SHADE_TREE_RPC_URL and SHADENET_RPC_URL are set to the fork, so a tool that falls back to the environment lands there");
    ok(built.SHADENET_FORK_DIR === fork.dir && built.SHADENET_FORK_RECORD === fork.recordPath && built.SHADENET_FORK_CHAIN_ID === "1", "the fork's directory, record and chain id are named");
    ok(built.PATH === caller.PATH && built.HOME === caller.HOME && built.TMPDIR === caller.TMPDIR && built.LANG === caller.LANG && built.LC_ALL === "C" && built.CARGO_HOME === caller.CARGO_HOME && built.NODE_OPTIONS === caller.NODE_OPTIONS, "PATH, HOME, the temp directory, the locale and the toolchains' own variables are kept");
    ok(Object.keys(built).sort().join() === ["CARGO_HOME", "HOME", "LANG", "LC_ALL", "NODE_OPTIONS", "PATH", "SHADENET_FORK_CHAIN_ID", "SHADENET_FORK_DIR", "SHADENET_FORK_RECORD", "SHADENET_FORK_RPC_URL", "SHADENET_RPC_URL", "SHADE_TREE_RPC_URL", "TERM", "TMPDIR"].join(), "and that is the whole of it");
    ok(!FORK_ENV_KEPT.some((name) => /SHADE|ETH|FOUNDRY|RPC|URL|ENDPOINT|KEY|SECRET|TOKEN|PASSWORD|NETWORK|RECORD|CONTRACT|PROXY/.test(name)) && FORK_ENV_KEPT.length === 27 && new Set(FORK_ENV_KEPT).size === 27, "the short list holds 27 names and none that can carry an endpoint, a key or a network");
    const passed = forkCommandEnv(caller, { ...fork, passed: ["SHADE_TREE_RUST_BIN", "SOMETHING_ELSE", "NOT_SET", "SHADE_TREE_RPC_URL", "SHADE_TREE_DEPLOYER_KEY"] });
    ok(passed.SHADE_TREE_RUST_BIN === "/opt/shadenet" && passed.SOMETHING_ELSE === "x" && !("NOT_SET" in passed) && passed.SHADE_TREE_RPC_URL === fork.url && !("SHADE_TREE_DEPLOYER_KEY" in passed), "a name passed with --fork-env is handed on when it is set; an endpoint or key name is not, even if it got this far");
    // A name on the short list, or one passed with --fork-env, can still hold the key's value.
    const aliased = { ...caller, TERM: caller.SHADE_TREE_DEPLOYER_KEY, LC_ALL: caller.SHADE_TREE_SMOKE_KEY, SOMETHING_ELSE: caller.SHADE_TREE_DEPLOYER_KEY.slice(2).toUpperCase() };
    const stripped = forkCommandEnv(childEnv(aliased), { ...fork, passed: ["SOMETHING_ELSE", "SHADE_TREE_RUST_BIN"] });
    ok(!["TERM", "LC_ALL", "SOMETHING_ELSE"].some((name) => name in stripped) && !/(aa|bb){32}/i.test(JSON.stringify(stripped)) && stripped.PATH === caller.PATH && stripped.SHADE_TREE_RUST_BIN === "/opt/shadenet", "a kept or passed variable that holds the deployer or smoke key does not reach the command, and the others still do");
    for (const name of ["SHADE_TREE_RPC_URL", "SHADENET_RPC_URL", "MAINNET_FORK_RPC_URL", "ETH_RPC_URL", "FOUNDRY_PROFILE", "SHADE_TREE_DEPLOYER_KEY", "SHADE_TREE_SMOKE_KEY", "SHADENET_REGISTER_KEY", "ETHERSCAN_API_KEY", "SOPS_AGE_KEY_FILE", "SHADE_TREE_NETWORK", "SHADENET_NETWORK", "SHADENET_RECORD", "SHADE_TREE_GROUP_CONTRACT", "SHADE_TREE_CHAIN_ID", "HTTPS_PROXY", "shade_tree_rpc_url", "SHADENET_FORK_DIR", "MNEMONIC", "A B", ""]) {
      ok(forkEnvProblem(name) !== null && /apply|not handed|not a variable name/.test(message(() => forkArgs("--fork-out", "/tmp/fork-out", "--fork-env", name, "--", "true")) || "x"), `--fork-env ${JSON.stringify(name)} is refused`);
    }
    for (const name of ["SHADE_TREE_RUST_BIN", "SHADE_TREE_GATEWAY_CMD", "SHADENET_REQUIRE_FOUNDRY", "SHADENET_REQUIRE_NETNS", "MY_FLAG"]) ok(forkEnvProblem(name) === null, `--fork-env ${name} is accepted`);
    ok(JSON.stringify(forkArgs("--fork-out", "/tmp/fork-out", "--fork-env", "A", "--fork-env", "B", "--", "true").forkEnv) === JSON.stringify(["A", "B"]) && /applies with --fork-out only/.test(message(() => forkArgs("--fork-env", "A"))) && /needs a value/.test(message(() => forkArgs("--fork-out", "/tmp/fork-out", "--fork-env", "--", "true"))), "--fork-env repeats, and it is a usage error without --fork-out");
  }

  const forkUrl = forkUrlOf(49152);
  const public_ = buildRecord(pending, { staked: root(["https://rpc.example.test"]), gatewayRegistry: REGISTRY, commit: "a".repeat(40), version: "9.9.9" });
  const onFork = buildRecord(pending, { staked: root([forkUrl]), gatewayRegistry: REGISTRY, commit: "a".repeat(40), version: "9.9.9" });
  const forkRecord = forkRecordOf(onFork, { forkUrl });
  const staked = forkRecord.admission.roots.staked;
  ok(FORK_SUFFIX === "-fork" && forkRecord.network === "mainnet-fork" && staked.chainId === MAINNET_ID && staked.rpcUrl === forkUrl && JSON.stringify(staked.rpcUrls) === JSON.stringify([forkUrl]), "the fork's record is called mainnet-fork, keeps chain id 1 and names the fork's URL as its only endpoint");
  ok(staked.contract === onFork.admission.roots.staked.contract && JSON.stringify(staked.tiers) === JSON.stringify(mainnetEcon.tiers.map(({ limit, bondWei }) => ({ limit, bondWei }))) && staked.unbondingSeconds === mainnetEcon.unbondingSeconds && staked.slashRewardDivisor === mainnetEcon.slash.rewardDivisor && onFork.network === "mainnet", "everything else is the record the deploy built from network/mainnet/economics.json; the record it was made from is not changed");
  ok(/an Anvil fork of chain 1,/.test(forkRecord.note) && /is not a network/.test(forkRecord.note), "its note says what it is");
  ok(forkRecordShapeErrors(onFork).length === 0 && forkRecordShapeErrors(forkRecord).length === 0, "the fork's record passes both validators apart from the endpoint rule");
  const asNetworkRecord = preflightRecord(forkRecord, { requireLive: false }).errors;
  ok(asNetworkRecord.length > 0 && asNetworkRecord.every((error) => /^admission\.roots\.staked\.rpcUrls?$/.test(error.field)) && recordShapeErrors(forkRecord).length > 0, "the fleet preflight refuses it for exactly that endpoint: a fork's record cannot pass as a network's record");
  ok(recordShapeErrors(public_).length === 0, "the same record with a public https endpoint is one a real deploy may write");
  const broken = copy(onFork); delete broken.security;
  const wrongChain = copy(onFork); wrongChain.admission.roots.staked.chainId = 31337;
  ok(forkRecordShapeErrors(broken).some((error) => /security/.test(error.field)) && forkRecordShapeErrors(wrongChain).some((error) => /chainId/.test(error.field)), "every other rule still applies to a fork's record: a missing security block and an unlisted chain are caught");
  const credentialed = copy(onFork); credentialed.admission.roots.staked.rpcUrls = [forkUrl, forkUrl];
  ok(forkRecordShapeErrors(credentialed).some((error) => /rpcUrls/.test(error.field)), "the client's own endpoint rules still apply (an endpoint listed twice)");
  ok(isLoopbackUrl(forkUrl) && !isLoopbackUrl("https://127.0.0.1:8545") && !isLoopbackUrl("http://localhost:8545") && !isLoopbackUrl("http://10.0.0.5:8545") && !isLoopbackUrl("https://ethereum-rpc.publicnode.com") && !isLoopbackUrl("http://127.0.0.1.example.test:8545") && !isLoopbackUrl("nonsense"), "a fork's URL is http on 127.0.0.1 and nothing else counts as one");

  const mainText = SOURCE.slice(SOURCE.indexOf("async function main()"));
  const at = (needle) => mainText.indexOf(needle);
  ok(at("if ((opts.broadcast || opts.fromBroadcast) && isRealValueChain(chainId)) {") > 0 && !/forkOut[^\n]*launch|launch[^\n]*forkOut|forkOut[^\n]*productionGate/.test(SOURCE) && at("const gate = productionGate(opts, econ, lock, chainId);") < at("forkOutProblem(opts.forkOut, opts)"), "the launch approval and the production gate read nothing of the fork-out flags: they are asked as before, first");
  const forkBranch = mainText.slice(at("    if (fork) {\n      console.log(\"  fork rehearsal: running the staking smoke"), at("    // The audit file, then the record, then the checkpoint's removal"));
  const writes = forkBranch.match(/\n      writeFileAtomic\((recordPath|auditPath|librariesPath), JSON\.stringify\(/g) || [];
  ok(forkBranch.includes('const auditPath = join(opts.forkOut, "contracts-deploy.json");') && forkBranch.includes('const librariesPath = join(opts.forkOut, "libraries.json");') && forkBranch.includes("if (!opts.forkOut) return;") && writes.length === 3 && (forkBranch.match(/writeFileSync\(|renameSync\(|writeFileAtomic\(/g) || []).length === 3 && forkBranch.includes('const recordPath = join(opts.forkOut, "deployment.json");') && !/netDir|manifestPath/.test(forkBranch.replace("nothing written under network/", "")), "a fork run writes three files, all into --fork-out, and the fork branch names neither the network directory nor the manifest");
  ok(/process\.exitCode = command\.status \?\? 1;\n      return;\n    \}\s*$/.test(forkBranch), "the fork branch always returns before the code that writes a network's record, and the command's exit code is the run's");
  ok(at("if (!isLoopbackUrl(url)) fail(") > at("const fork = opts.fork ? await startFork(rpcUrls[0]) : null;") && at("if (!isLoopbackUrl(url)) fail(") < at("await deployContracts(") && /spawn\("anvil", \["--fork-url", forkUrl, [^\n]*"--host", "127\.0\.0\.1", "--port", String\(port\)/.test(SOURCE) && /const url = `http:\/\/127\.0\.0\.1:\$\{port\}`;\n  const anvil = spawn\("anvil"/.test(SOURCE), "the fork is an Anvil this script starts on 127.0.0.1, and a --fork-out run checks that before anything is sent to its URL");
  const spawned = forkBranch.slice(forkBranch.indexOf("const child = spawn(opts.forkCommand[0]"));
  ok(/env: forkCommandEnv\(childEnv\(\), \{ passed: opts\.forkEnv, dir: opts\.forkOut, recordPath, url, chainId \}\),/.test(spawned) && !/\.\.\.process\.env/.test(forkBranch.slice(forkBranch.indexOf("if (!opts.forkOut) return;"))) && at("const child = spawn(opts.forkCommand[0]") > at('if (smoke.status !== 0) fail("staking smoke failed on the fork");'), "the command runs after the smoke with a built environment: this process's own is not spread into it");
  const lastLook = forkBranch.indexOf("const moved = forkOutProblem(opts.forkOut, opts);");
  ok(forkBranch.indexOf("const before = forkOutProblem(opts.forkOut, opts);") > 0 && forkBranch.indexOf("const before = forkOutProblem(opts.forkOut, opts);") < forkBranch.indexOf("mkdirSync(opts.forkOut, { recursive: true });") && forkBranch.indexOf("mkdirSync(opts.forkOut, { recursive: true });") < lastLook && lastLook < forkBranch.indexOf("writeFileAtomic(recordPath") && !/writeFileSync\(/.test(forkBranch) && forkBranch.includes("if (moved) fail(moved);") && forkBranch.includes("if (before) fail(before);"), "the directory is asked about again before it is made and once more right before the writes, and none of the three is written in place");
  ok(/process\.on\("SIGINT", onSignal\);\n  process\.on\("SIGTERM", onSignal\);/.test(SOURCE) && /const onSignal = \(signal\) => \{ fork\.child\?\.kill\(signal\); fork\.stop\(\); process\.exit\(/.test(SOURCE) && /fork\.child = child;/.test(forkBranch) && !/spawnSync\(opts\.forkCommand/.test(SOURCE), "while a fork is up SIGINT and SIGTERM stop it and the command, and the command is not run with spawnSync (which would hold the signal back)");
  ok(!existsSync(join(ROOT, "network/mainnet-fork")), "no network/mainnet-fork directory is committed: the name exists only in a fork's own directory");
}

if (failures) { console.log(`\nFAIL: ${failures} deploy-contracts check(s)`); process.exit(1); }
console.log("\nPASS: deploy-contracts selftest");

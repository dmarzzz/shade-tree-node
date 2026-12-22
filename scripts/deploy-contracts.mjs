#!/usr/bin/env node
// Deploy the ShadeNet staking contracts for one network from its economics file, read every
// value back from the chain, and write the network's deployment record. This is the one script
// a rehearsal and a production launch run, on any chain the public-stake-v1 profile allows
// (packages/node/lib/stake-profiles.mjs: Sepolia and Ethereum mainnet). Between two networks
// only their own inputs differ: network/<net>/economics.json and the network's record template.
//
//   node scripts/deploy-contracts.mjs --network sepolia-staging --fork
//       rehearse on an anvil fork of the network's chain: deploy, read back, then run the staking
//       smoke (register -> exit -> 24 h -> withdraw -> slash) with time warped; writes nothing
//       under network/
//   node scripts/deploy-contracts.mjs --network mainnet --fork --fork-out <dir> -- <command> [args]
//       the same rehearsal, kept up for a command: after the smoke the record a deploy would have
//       written is written into <dir>, pointed at the fork (network "<net>-fork", the fork's
//       loopback URL as its only endpoint), then <command> runs with the fork still up, and the
//       fork is stopped when it ends. The exit code is the command's. Nothing is written under
//       network/ or into the bytecode manifest. scripts/fork-lifecycle.mjs is the caller.
//   node scripts/deploy-contracts.mjs --network sepolia-staging --broadcast [--verify]
//       deploy for real; writes network/<net>/deployment.json and network/<net>/contracts-deploy.json.
//       Every creation is signed here and written to network/<net>/contracts-checkpoint.json (hash,
//       nonce, address and signed bytes) before it is submitted. A run that stopped anywhere after
//       that is finished by running the same command again: it adopts what was mined, submits the
//       same bytes again if the chain never got them, and creates only what was never signed.
//       A network whose deployment.json already names a deployed set is refused, so the same command
//       after a finished deploy never pays for a second set; --redeploy (below) replaces one.
//   node scripts/deploy-contracts.mjs --network sepolia-staging --from-broadcast <run-latest.json> [--verify]
//       the creations are already on chain, sent by `forge script DeployRegistry.s.sol` (by hand, or
//       by this script before it signed them itself): send nothing, take addresses and hashes from
//       forge's broadcast file, then read back, write the record and verify exactly as --broadcast
//       does. Refused while a contracts-checkpoint.json is on disk: that deploy is finished first,
//       with --broadcast
//   node scripts/deploy-contracts.mjs --network <net> --deploy-libraries --fork | --broadcast [--verify]
//       a chain the bytecode manifest pins no Poseidon libraries for: create PoseidonT2 and
//       PoseidonT3 there, hold their runtime to the manifest's hashes and report the gas. With
//       --broadcast it writes the pair into the manifest under the chain id and writes
//       network/<net>/libraries-deploy.json. Once per chain, before the four contracts. Every
//       creation is signed here and written to network/<net>/libraries-checkpoint.json (hash
//       and signed bytes) before it is submitted; a run that stopped anywhere after that is
//       finished by running the same command again, which finds each recorded transaction by
//       its hash, adopts what was mined, submits the same bytes again if the chain never got
//       them, and creates only what was never signed.
//
// Per-network inputs (nothing is taken from another network's files):
//   network/<net>/economics.json   tiers, bonds, unbonding, slash split, and
//                                  "chainId": the chain the network is on
//                                  "rehearsal": true marks a rehearsal network (see the gate below)
//   the record template            network/<net>/deployment.json when it exists (a hand-written
//                                  pending record, or the live record on a redeploy), else
//                                  --record-template <file>. It must carry this network's own
//                                  security block (proofArtifacts, scope, decisionRef) and
//                                  admission.operatorAuthorization.
//
// Options:
//   --network <name>         network/<name>/economics.json is the input            (required)
//   --chain-id <id>          the network's chain when economics.json names none; when both name
//                            one they must agree. Checked against the profile's allowlist, and the
//                            RPC must report exactly this id.
//   --rpc-url <url[,url]>    the RPC to deploy through, also the fork source (SHADE_TREE_RPC_URL).
//                            Only Sepolia has a public default; any other chain needs one named.
//   --record-rpc-url <url[,url]>
//                            the public endpoints written into the record. On Sepolia the
//                            default is the deploy RPC; on any other chain a real deploy must pass
//                            it. The deploy RPC may be your own node or carry a key; the record is
//                            public and takes credential-free https URLs only. Every endpoint
//                            named is asked for its chain id before anything is sent, and the
//                            deployed set is read back through each before the record is written.
//   --record-template <file> the record to build on, for a network with no deployment.json yet
//   --gateway-registry <0x>  GatewayRegistry to record (reused, never redeployed)
//                            (default: the template's elder.gatewayRegistry). It must have code
//                            on the network's chain and, when the template's Elder admission is
//                            "stake", answer isStaked(address) the way the Elder reads it.
//   --fork | --broadcast | --from-broadcast <file>
//                            rehearse on a fork, send real transactions, or record transactions
//                            already sent (exactly one)
//   --fork-out <dir>         with --fork and a command after "--": where the fork's record
//                            (deployment.json), its audit file (contracts-deploy.json) and the
//                            fork's library addresses (libraries.json) are written. It must lie
//                            outside the network directory and the manifest's directory. The
//                            command gets SHADENET_FORK_DIR, SHADENET_FORK_RECORD,
//                            SHADENET_FORK_RPC_URL and SHADENET_FORK_CHAIN_ID. It does NOT get
//                            this process's environment: only the names in FORK_ENV_KEPT below
//                            (PATH, HOME, the temp directory, the locale, the Rust and Node
//                            toolchain's own variables) are handed on, and SHADE_TREE_RPC_URL and
//                            SHADENET_RPC_URL are set to the fork. No RPC endpoint, key or
//                            network selector of the caller's reaches the command.
//   --fork-env <NAME>        with --fork-out, repeatable: hand the caller's NAME on to the
//                            command as well. A name that can carry an endpoint, a key or a
//                            network selector is refused (forkEnvProblem). For a value of the
//                            command's own, write it in the command: -- env NAME=value <command>.
//   --redeploy <0x>          with --broadcast, on a network whose deployment.json names a deployed set:
//                            create a new set in its place. The value is the address of the set
//                            being replaced, as the record has it now. Once the new set is recorded
//                            that address no longer matches, so the same command run again is
//                            refused and does not create a third.
//   --deploy-libraries       deploy the two Poseidon libraries (with --fork or --broadcast)
//   --verify                 after --broadcast or --from-broadcast: source-verify on Sourcify, and
//                            on Etherscan when ETHERSCAN_API_KEY is set
//   --network-root <dir>     where network/<name>/ lives                       (default: network/)
//   --bytecode-manifest <f>  the bytecode manifest to read, and to write library addresses into
//                            (default: deploy/v4/public-stake-v1-bytecode.json). These two exist
//                            for rehearsals and tests that must not touch the committed files.
//
// The production gate: every --broadcast and --from-broadcast needs final economics (H2) and
// ceremony keys (H3). The only exemption is a network whose economics.json says
// "rehearsal": true AND whose chain allows rehearsals (testnets). The gate never reads the
// network's name: a network called mainnet, or anything else, is gated.
//
// The launch approval: on a chain where ETH has a price (the chain's row in
// packages/node/lib/stake-profiles.mjs; Ethereum mainnet today) every --broadcast and
// --from-broadcast also needs network/<net>/launch-approval.json:
//   { "schemaVersion": 1, "network": "<net>", "chainId": <the chain>, "status": "approved",
//     "decisionRef": "who approved what, and where that is recorded",
//     "covers": ["libraries", "contracts"] }
// `covers` names the stages it approves, so the libraries can be approved on their own. Final
// economics and ceremony keys do not stand in for it. A --fork run needs none.
//
// The deployer key comes from SHADE_TREE_DEPLOYER_KEY (hex) or, with --key-from-sops <file>, from
// the sops-encrypted vault_shadenet_deployer_key (agent-devops secrets/shadenet/deployer.sops.yml;
// SOPS_AGE_KEY_FILE must be set). Creations are signed in this process: the key is put in no
// other program's argv or environment (childEnv), and forge only builds.
//
// One run at a time: --broadcast and --from-broadcast hold an exclusive lock on the network's
// directory from before they read its state until they exit (lockNetwork). It needs flock(1): util-linux, or `brew install flock` on macOS.

import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { closeSync, constants, existsSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, renameSync, rmSync, writeSync } from "node:fs";
import { createServer } from "node:net";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { AbiCoder, Interface, JsonRpcProvider, Transaction, Wallet, getAddress, getCreateAddress } from "ethers";
import { validateDeploymentRecord as validateClientRecord } from "../packages/node/lib/network-record.mjs";
import { jsonRpcCall, rpcOrigin } from "../packages/node/lib/rpc-safety.mjs";
import {
  forgeLibraryArgs, isRealValueChain, isRehearsalChain, libraryAddressProblems, libraryAddressesFor, manifestText, parseChainId,
  stakeProfileAllowsChain, stakeProfileChains, withLibraryAddresses,
} from "../packages/node/lib/stake-profiles.mjs";
import { normalizedRuntime, validateDeploymentRecord as preflightRecord, validatePublicStakeOnchain } from "../deploy/v4/preflight.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const MIN_UNBONDING = 3720; // ratePolicy root freshness 60 + epoch 60 + slash confirmation 3600
// ADR 0012: the record carries an RPC failover list. A full-history endpoint goes first (publicnode
// answered eth_getLogs / receipts with nothing during the M7 rehearsal); publicnode stays as fallback.
// Both replay the member set's eth_getLogs from a set's deploy block (checked 2026-10-06);
// publicnode intermittently answers that with "pruned history unavailable" (task 19).
const PUBLIC_RPCS = ["https://rpc.sepolia.ethpandaops.io", "https://sepolia.gateway.tenderly.co"];
const rpcList = (v) => String(v).split(",").map((s) => s.trim()).filter(Boolean);
const ANVIL_KEY_0 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

const PROFILE = "public-stake-v1";
const LIBRARY_NAMES = ["PoseidonT2", "PoseidonT3"];
// PUBLIC_RPCS above are Sepolia endpoints, so they are the default for that chain id and no
// other. A chain without an entry has no default: the operator names the endpoint.
const DEFAULT_RPCS = { 11155111: PUBLIC_RPCS };
// forge reads this from the environment; read its output from wherever it wrote it.
const OUT_DIR = resolve(ROOT, process.env.FOUNDRY_OUT || "out");
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
// A path as a message shows it: relative inside the repository, absolute outside it.
const shown = (path) => { const rel = relative(ROOT, path); return rel.startsWith("..") ? path : rel; };
const nonEmpty = (v) => typeof v === "string" && v.trim() !== "";

// A failure must not leave the rehearsal fork running: process.exit skips `finally`.
let activeFork = null;
const fail = (message) => { activeFork?.stop(); console.error(`deploy-contracts: ${message}`); process.exit(1); };

// The environment of every program this script starts, apart from the command of a --fork-out run,
// which gets a shorter one (forkCommandEnv). Creations are signed in this process, so no child
// needs the deployer key. Removed are the two names this repository exports it under
// (scripts/staging-up.sh sets both) and any other variable that holds the same key.
const DEPLOYER_KEY_NAMES = ["SHADE_TREE_DEPLOYER_KEY", "SHADE_TREE_SMOKE_KEY"];
export function childEnv(env = process.env) {
  const bare = (value) => String(value ?? "").trim().replace(/^0x/i, "").toLowerCase();
  const keys = new Set(DEPLOYER_KEY_NAMES.map((name) => bare(env[name])).filter(Boolean));
  return Object.fromEntries(Object.entries(env).filter(([name, value]) => !DEPLOYER_KEY_NAMES.includes(name) && !keys.has(bare(value))));
}

export function parseArgs(argv, env = process.env) {
  const opts = {
    network: null, chainId: null, rpcUrls: env.SHADE_TREE_RPC_URL ? rpcList(env.SHADE_TREE_RPC_URL) : null, recordRpcUrls: null,
    recordTemplate: null, gatewayRegistry: null, deployLibraries: false, fork: false, broadcast: false, fromBroadcast: null,
    verify: false, keyFromSops: null, networkRoot: join(ROOT, "network"), manifestPath: join(ROOT, "deploy/v4/public-stake-v1-bytecode.json"),
    forkOut: null, forkCommand: null, forkEnv: [], redeploy: null,
  };
  // Everything after a bare "--" is the command a --fork-out run keeps the fork up for.
  const split = argv.indexOf("--");
  if (split !== -1) { opts.forkCommand = argv.slice(split + 1); argv = argv.slice(0, split); }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const value = () => { const v = argv[++i]; if (v == null || v.startsWith("--")) throw new Error(`${arg} needs a value`); return v; };
    if (arg === "--network") opts.network = value();
    else if (arg === "--chain-id") { opts.chainId = parseChainId(value()); if (opts.chainId === null) throw new Error("--chain-id needs a decimal chain id"); }
    else if (arg === "--rpc-url") opts.rpcUrls = rpcList(value());
    else if (arg === "--record-rpc-url") opts.recordRpcUrls = rpcList(value());
    else if (arg === "--record-template") opts.recordTemplate = value();
    else if (arg === "--gateway-registry") opts.gatewayRegistry = value();
    else if (arg === "--key-from-sops") opts.keyFromSops = value();
    else if (arg === "--network-root") opts.networkRoot = resolve(value());
    else if (arg === "--bytecode-manifest") opts.manifestPath = resolve(value());
    else if (arg === "--deploy-libraries") opts.deployLibraries = true;
    else if (arg === "--fork") opts.fork = true;
    else if (arg === "--fork-out") opts.forkOut = resolve(value());
    else if (arg === "--fork-env") opts.forkEnv.push(value());
    else if (arg === "--broadcast") opts.broadcast = true;
    else if (arg === "--from-broadcast") opts.fromBroadcast = value();
    else if (arg === "--redeploy") opts.redeploy = value();
    else if (arg === "--verify") opts.verify = true;
    else throw new Error(`unknown argument ${arg}`);
  }
  if (!opts.network || !/^[a-z0-9-]+$/.test(opts.network)) throw new Error("--network <name> is required");
  if ([opts.fork, opts.broadcast, opts.fromBroadcast !== null].filter(Boolean).length !== 1) throw new Error("pass exactly one of --fork, --broadcast or --from-broadcast <file>");
  if (opts.verify && opts.fork) throw new Error("--verify only applies to --broadcast and --from-broadcast");
  if (opts.redeploy !== null && (!opts.broadcast || opts.deployLibraries)) throw new Error("--redeploy applies to a --broadcast of the four contracts only");
  if (opts.redeploy !== null && !/^0x[0-9a-fA-F]{40}$/.test(opts.redeploy)) throw new Error("--redeploy needs the address of the deployed set it replaces");
  if (opts.deployLibraries && opts.fromBroadcast !== null) throw new Error("--deploy-libraries runs with --fork or --broadcast");
  // The fork-out mode exists on a fork only. With --broadcast or --from-broadcast these flags are
  // a usage error, so nothing here is a second way to send to a chain.
  if (!opts.fork && (opts.forkOut !== null || opts.forkCommand !== null)) throw new Error("--fork-out and a command after -- apply to --fork only");
  if (opts.forkEnv.length && opts.forkOut === null) throw new Error("--fork-env names a variable for the command of a --fork-out run; it applies with --fork-out only");
  for (const name of opts.forkEnv) { const problem = forkEnvProblem(name); if (problem) throw new Error(problem); }
  if (opts.forkOut !== null && opts.deployLibraries) throw new Error("--fork-out writes the record of a contract deploy; it does not go with --deploy-libraries");
  if (opts.forkOut !== null && !opts.forkCommand?.length) throw new Error("--fork-out needs the command to run while the fork is up: --fork-out <dir> -- <command> [args]");
  if (opts.forkCommand !== null && opts.forkOut === null) throw new Error("a command after -- needs --fork-out <dir>: the command reads the fork's record from there");
  if (opts.forkOut !== null && opts.recordRpcUrls) throw new Error("--record-rpc-url does not go with --fork-out: the record written there names the fork itself");
  for (const [flag, list] of [["--rpc-url", opts.rpcUrls], ["--record-rpc-url", opts.recordRpcUrls]]) {
    if (list && list.length === 0) throw new Error(`${flag} needs at least one endpoint`);
  }
  return opts;
}

// ---- economics ----------------------------------------------------------------------------

export function validateEconomics(econ, network) {
  const errors = [];
  const bad = (field, problem) => errors.push(`${field}: ${problem}`);
  const isWei = (v) => typeof v === "string" && /^[1-9][0-9]*$/.test(v);
  if (econ?.schemaVersion !== 1) bad("schemaVersion", "must be 1");
  if (econ?.network !== network) bad("network", `must be "${network}"`);
  // The chain is optional here because --chain-id can name it (expectedChainId); when the file
  // names one it is held to the profile's allowlist, type included ("1" is not 1).
  if (econ?.chainId !== undefined && !stakeProfileAllowsChain(PROFILE, econ.chainId)) bad("chainId", `must be one of ${stakeProfileChains(PROFILE).join(", ")} (the chains ${PROFILE} allows)`);
  if (econ?.rehearsal !== undefined && typeof econ.rehearsal !== "boolean") bad("rehearsal", "must be true or false");
  if (!["placeholder", "final"].includes(econ?.status)) bad("status", "must be placeholder or final");
  if (typeof econ?.decisionRef !== "string" || !econ.decisionRef) bad("decisionRef", "must say who set these numbers and when");
  const tiers = Array.isArray(econ?.tiers) ? econ.tiers : [];
  if (tiers.length === 0) bad("tiers", "must be a non-empty array");
  tiers.forEach((tier, i) => {
    if (!Number.isInteger(tier?.limit) || tier.limit < 1 || tier.limit > 65535) bad(`tiers[${i}].limit`, "must be 1..65535");
    if (!isWei(tier?.bondWei)) bad(`tiers[${i}].bondWei`, "must be a positive decimal wei string");
    if (i > 0 && !(tier?.limit > tiers[i - 1]?.limit)) bad("tiers", "must be strictly ascending by limit");
  });
  if (!tiers.some((tier) => tier.limit === 8)) bad("tiers", "must include limit 8 (the contract's DEFAULT_LIMIT, always admitted)");
  if (!tiers.some((tier) => tier.limit === econ?.defaultLimit)) bad("defaultLimit", "must be one of the tiers");
  if (!Number.isInteger(econ?.unbondingSeconds) || econ.unbondingSeconds < MIN_UNBONDING) bad("unbondingSeconds", `must be an integer >= ${MIN_UNBONDING} (F + E + C)`);
  const divisor = econ?.slash?.rewardDivisor;
  if (!Number.isInteger(divisor) || divisor < 2 || divisor > 1000) bad("slash.rewardDivisor", "must be an integer in 2..1000 (at least half of a slashed bond burns)");
  if (typeof econ?.sessionTickets !== "boolean") bad("sessionTickets", "must be true or false");
  return errors;
}

// SHA-256 of the whole economics config in one canonical form: keys sorted at every level, no
// white space, arrays in their order. Reformatting the file does not change it, any value does.
const canonicalJson = (value) => {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (!isObject(value)) return JSON.stringify(value);
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
};
export const economicsDigest = (econ) => createHash("sha256").update(canonicalJson(econ)).digest("hex");

// Which chain a network is on. Its economics.json says so ("chainId"), or --chain-id does; when
// both do they must agree, and when neither does nothing is assumed. The result is on the
// profile's allowlist or this throws: every later step (the RPC check, the forge run, the
// broadcast folder, the record, source verification) takes the chain from here.
export function expectedChainId(opts, econ) {
  const fromFile = econ?.chainId;
  const fromFlag = opts.chainId ?? undefined;
  if (fromFile !== undefined && fromFlag !== undefined && fromFile !== fromFlag) {
    throw new Error(`--chain-id ${fromFlag} contradicts "chainId": ${JSON.stringify(fromFile)} in network/${opts.network}/economics.json`);
  }
  const chainId = fromFile ?? fromFlag;
  if (chainId === undefined) throw new Error(`network "${opts.network}" names no chain: add "chainId" to its economics.json or pass --chain-id`);
  if (!stakeProfileAllowsChain(PROFILE, chainId)) throw new Error(`chain id ${JSON.stringify(chainId)} is not allowed for ${PROFILE} (allowed: ${stakeProfileChains(PROFILE).join(", ")})`);
  return chainId;
}

// The RPC list to deploy through. An explicit list (--rpc-url, SHADE_TREE_RPC_URL) always wins;
// without one only a chain with a public default has anything to fall back to.
export function deployRpcUrls(opts, chainId) {
  if (opts.rpcUrls?.length) return opts.rpcUrls;
  if (Object.hasOwn(DEFAULT_RPCS, chainId)) return DEFAULT_RPCS[chainId];
  throw new Error(`chain id ${chainId} has no default RPC: pass --rpc-url (or set SHADE_TREE_RPC_URL)`);
}

// Every broadcast, and every recording of one, passes both human gates: final economics (H2)
// and a completed trusted-setup ceremony whose keys the lock records (H3). A fork sends nothing
// real and is never gated. The one exemption is a rehearsal network, and that is a field the
// network's own economics.json carries ("rehearsal": true), honoured only on a chain that allows
// rehearsals. The network's NAME decides nothing: this function used to exempt everything not
// called "sepolia", so a network called "mainnet" would have deployed from placeholder numbers.
export function productionGate(opts, econ, lock, chainId) {
  if (!(opts.broadcast || opts.fromBroadcast)) return null;
  const marked = econ?.rehearsal === true;
  if (marked && isRehearsalChain(chainId)) return null;
  const why = marked
    ? `network "${opts.network}" is marked as a rehearsal, which chain id ${chainId} does not allow, so it`
    : `network "${opts.network}" is not marked as a rehearsal ("rehearsal": true in its economics.json), so it`;
  if (econ?.status !== "final") return `${why} deploys only from final economics (H2); status is still ${econ?.status}`;
  if (lock?.ceremony?.status !== "complete" || lock?.trust === "UNTRUSTED-TESTNET") {
    return `${why} deploys only with ceremony keys (H3); testdata/zk-artifacts.lock.json still records the dev setup`;
  }
  return null;
}

// The second gate, on a chain where ETH has a price (isRealValueChain: a property of the chain's
// row in stake-profiles.mjs, not a chain id written here). The production gate above says the
// numbers and the keys are decided. It does not say anyone decided to spend real ETH: the
// committed lock already records a complete ceremony, so the day a mainnet bond was set to
// final, `--deploy-libraries --broadcast` would have sent two creations with no launch decision
// on file, before a record template or an operator authorization was even read. That decision is
// a file the owner writes, network/<net>/launch-approval.json, and it names the stages it
// covers so the libraries can be approved before the contracts are.
export const LAUNCH_STAGES = Object.freeze(["libraries", "contracts"]);
export const launchStage = (opts) => (opts.deployLibraries ? "libraries" : "contracts");

// Why `approval` (the parsed file; undefined when there is none) does not approve `stage` of
// this network on this chain, or null when it does. One reason at a time, the first that holds.
export function launchApprovalProblem(approval, { network, chainId, stage }) {
  if (approval === undefined) return "the file does not exist";
  if (!isObject(approval)) return "it must be a JSON object";
  if (approval.schemaVersion !== 1) return "schemaVersion must be 1";
  if (approval.network !== network) return `network must be "${network}" (it says ${JSON.stringify(approval.network) ?? "nothing"})`;
  if (approval.chainId !== chainId) return `chainId must be ${chainId}, the chain this network deploys to (it says ${JSON.stringify(approval.chainId) ?? "nothing"})`;
  if (approval.status !== "approved") return `status must be "approved" (it says ${JSON.stringify(approval.status) ?? "nothing"})`;
  if (!nonEmpty(approval.decisionRef)) return "decisionRef must say who approved what, and where that is recorded";
  const covers = approval.covers;
  if (!Array.isArray(covers) || covers.length === 0 || covers.some((name) => !LAUNCH_STAGES.includes(name)) || new Set(covers).size !== covers.length) {
    return `covers must list the stages it approves, each once, from: ${LAUNCH_STAGES.join(", ")}`;
  }
  if (!covers.includes(stage)) return `it covers ${covers.join(", ")} and not the ${stage} stage`;
  return null;
}

// Null when this run may go on, else the refusal. `file` is how the approval file is shown.
export function launchGate(opts, chainId, approval, file = `network/${opts.network}/launch-approval.json`) {
  if (!(opts.broadcast || opts.fromBroadcast) || !isRealValueChain(chainId)) return null;
  const stage = launchStage(opts);
  const problem = launchApprovalProblem(approval, { network: opts.network, chainId, stage });
  if (problem === null) return null;
  const head = `chain ${chainId} is a real-value chain, so the ${stage} stage of network "${opts.network}" needs a recorded launch approval`;
  if (approval === undefined) {
    return `${head}, and ${file} does not exist. Final economics (H2) and ceremony keys (H3) settle the numbers and the keys; they do not approve spending real ETH. The owner records that decision in ${file}: schemaVersion 1, network, chainId, status "approved", decisionRef, and covers (${LAUNCH_STAGES.join(", ")}). Nothing was sent.`;
  }
  return `${head}, and ${file} does not give one: ${problem}. Nothing was sent.`;
}

// The four contracts in the order they are created, each with its entry in the bytecode manifest.
// The order is DeployRegistry.s.sol's: a contract comes after the ones its constructor names.
const CONTRACT_ROLES = Object.freeze({ RateCommitmentHasher: "hasher", WithdrawGroth16Verifier: "groth16", WithdrawVerifier: "withdrawVerifier", StakedReputationSet: "staking" });
const CREATED = Object.freeze(Object.keys(CONTRACT_ROLES));

// The ABI-encoded constructor arguments of one of the four contracts, "0x" when it takes none.
// `at(name)` is the address of a contract created before it. This is what DeployRegistry.s.sol
// passes under the public-stake-v1 profile, from the same economics: tier 8 is the bond, every
// other tier goes into the extra table, and F+E+C is the profile's fixed floor. The Anvil
// selftest holds the creation bytes equal to the ones forge sends.
export function constructorArgs(name, econ, at) {
  const encode = (types, values) => AbiCoder.defaultAbiCoder().encode(types, values);
  if (name === "RateCommitmentHasher" || name === "WithdrawGroth16Verifier") return "0x";
  if (name === "WithdrawVerifier") return encode(["address"], [at("WithdrawGroth16Verifier")]);
  if (name !== "StakedReputationSet") throw new Error(`${name} is not a contract of this deploy`);
  const tier8 = econ.tiers.find((tier) => tier.limit === 8);
  const extra = econ.tiers.filter((tier) => tier.limit !== 8);
  return encode(["uint256", "uint256", "uint256", "address", "address", "uint256[]", "uint256[]", "uint256"], [
    tier8.bondWei, econ.unbondingSeconds, MIN_UNBONDING, at("WithdrawVerifier"), at("RateCommitmentHasher"),
    extra.map((tier) => tier.limit), extra.map((tier) => tier.bondWei), econ.slash.rewardDivisor,
  ]);
}

// The 2026-09-30 production deploy stopped after three of four contract creations: the deployer
// held 0.007 ETH and the gas price doubled mid-run, so the set had to be finished by hand. A
// broadcast now starts only when the deployer can pay for every creation it leads to at several
// times the current gas price.
export const DEPLOY_GAS = 5_000_000n; // the four CREATE gas limits, 1.3x the estimate each, sum to 4,853,545 (fork run, 2026-10-05)
// The two Poseidon libraries a chain needs once, before the four contracts: PoseidonT2 2,323,240
// and PoseidonT3 3,612,854 gas used, 5,936,094 together (chain id 1 Anvil and a mainnet fork,
// 2026-12-11), 7,716,923 with the 1.3x limit this script sets. The four contracts used 3,733,497
// and all six creations 9,669,591 on the chain id 1 Anvil: that is the figure the docs and the
// changelog quote and scripts/deploy-contracts.anvil.selftest.mjs prints, the same with Foundry
// 1.3.2 locally and 1.10.1 in CI, because the addresses there never change. The four contracts'
// figure is not one number on every chain: their creation calldata carries addresses (the linked
// libraries, constructor arguments), a zero byte of calldata costs 4 gas and any other byte 16, so
// it moves in steps of 12 with the addresses a run gets. docs/audit/gas-snapshot.json pins the
// other pair in this tree, 3,733,485 and 9,669,579 for all six: scripts/gas-snapshot.mjs deploys
// the same contracts on a chain id 1 Anvil from its own deployer key, so its addresses differ.
// The selftest's Anvil with the deployer's nonce moved reproduces that figure when the created
// addresses hold one more zero byte, and gives 3,733,509 when they hold none. On a mainnet fork
// the addresses follow the deployer's nonce at the time: a fork run on 2026-12-11 measured
// 3,733,425.
// Both constants are measured under mainnet's gas rules of that date; a chain with other rules
// (Sepolia since 2026-10-06) needs more, which is why the library gate also asks the node.
export const LIBRARY_GAS = 8_000_000n;
export const GAS_PRICE_HEADROOM = 4n;
const ethString = (wei) => { const s = BigInt(wei).toString().padStart(19, "0"); return `${s.slice(0, -18)}.${s.slice(-18, -12)}`; };
export function gasGate({ balanceWei, gasPriceWei, gas = DEPLOY_GAS, creations = "four contract creations" }) {
  const need = BigInt(gas) * BigInt(gasPriceWei) * GAS_PRICE_HEADROOM;
  if (BigInt(balanceWei) >= need) return null;
  return `the deployer holds ${ethString(balanceWei)} ETH; ${creations} need up to ${ethString(need)} ETH (${BigInt(gas)} gas at ${GAS_PRICE_HEADROOM}x the current gas price of ${BigInt(gasPriceWei)} wei). Fund it or wait for gas to fall: a deploy that stops part-way has to be finished by hand`;
}
// A library broadcast is the first step of a six-creation deploy, so its gate covers all six:
// libraries that are paid for and contracts that are not leave a chain half deployed. The
// library share is the larger of the measured constant and what the node itself estimates
// (with the same 1.3x margin the limits get), so a chain with dearer creation is not under-gated.
export function libraryDeployGas(estimates = []) {
  const estimated = estimates.reduce((sum, gas) => sum + (BigInt(gas) * 13n) / 10n, 0n);
  return (estimated > LIBRARY_GAS ? estimated : LIBRARY_GAS) + DEPLOY_GAS;
}
// What the contract stage still has to pay for: the node's estimate of every creation not signed
// yet, with the 1.3x margin its limit gets, plus the fixed gas limit of a saved creation that is
// submitted again. A run that starts from nothing is held to the measured constant as well. A
// resumed run is not: asking for the gas of creations already mined would refuse a deployer that
// can pay for everything that is left.
export function contractDeployGas(estimates, { resubmitted = 0n } = {}) {
  const needed = estimates.reduce((sum, gas) => sum + (BigInt(gas) * 13n) / 10n, 0n) + BigInt(resubmitted);
  return estimates.length === CREATED.length && needed < DEPLOY_GAS ? DEPLOY_GAS : needed;
}

// The addresses of a deploy that `forge script DeployRegistry.s.sol` sent, from forge's broadcast
// file. This script no longer sends that way; the file is how a deploy that did is recorded.
export function deployedFromBroadcast(run, chainId) {
  if (!stakeProfileAllowsChain(PROFILE, chainId)) throw new Error(`chain id ${JSON.stringify(chainId)} is not allowed for ${PROFILE}`);
  // forge writes `chain` as a JSON number; a file from another chain (an allowed one included)
  // describes other contracts than this network's.
  if (run?.chain !== chainId) throw new Error(`the broadcast file is a chain ${JSON.stringify(run?.chain)} run; this network is on chain ${chainId}`);
  const creates = (run.transactions || []).filter((tx) => tx.transactionType === "CREATE");
  if (creates.map((tx) => tx.contractName).join(",") !== CREATED.join(",")) throw new Error(`the broadcast file must hold exactly the creations ${CREATED.join(", ")}`);
  for (const tx of creates) {
    const receipt = (run.receipts || []).find((r) => r.transactionHash === tx.hash);
    if (!receipt || BigInt(receipt.status ?? 0) !== 1n) throw new Error(`${tx.contractName} ${tx.hash} has no successful receipt in the broadcast file`);
  }
  const at = (name) => getAddress(creates.find((tx) => tx.contractName === name).contractAddress);
  return { stakedReputationSet: at("StakedReputationSet"), hasher: at("RateCommitmentHasher"), verifier: at("WithdrawVerifier") };
}

// ---- the record ---------------------------------------------------------------------------

// The endpoints the public record will carry. On a chain with public defaults the deploy RPC has
// always been written into the record, and that stays. On any other chain the deploy RPC is most
// likely the operator's own node or a provider URL with a key in its path, which the record's
// shape check cannot tell from a public endpoint, so a real deploy there must name the record's
// endpoints itself. A fork writes no record and only has its draft judged.
export function recordRpcUrlsFor(opts, chainId, rpcUrls) {
  if (opts.recordRpcUrls?.length) return opts.recordRpcUrls;
  if (opts.fork || Object.hasOwn(DEFAULT_RPCS, chainId)) return rpcUrls;
  throw new Error(`--record-rpc-url is required on chain ${chainId}: the record is public, so name the endpoints it should carry (the deploy RPC is not assumed to be one)`);
}

// What a network's record template must say for itself before anything is deployed. This script
// used to copy the security block and the operator authorization from network/sepolia and write
// a fixed staging sentence (with a person's name) into every new record; a mainnet record would
// have claimed Sepolia's scope and someone else's approval. Now they are inputs, and their
// absence is a refusal. The two record validators check the values; this checks they exist.
export function templateProblems(template, network) {
  if (!isObject(template)) return ["must be a JSON object"];
  const problems = [];
  if (template.network !== network) problems.push(`network must be "${network}"`);
  const security = template.security;
  if (!isObject(security) || !nonEmpty(security.proofArtifacts) || !nonEmpty(security.scope) || !nonEmpty(security.decisionRef)) {
    problems.push("security must state proofArtifacts, scope and decisionRef for this network");
  }
  const authorization = template.admission?.operatorAuthorization;
  if (!isObject(authorization) || authorization.approved !== true || !nonEmpty(authorization.decisionRef)) {
    problems.push("admission.operatorAuthorization must be { approved: true, decisionRef } for this network");
  }
  if (!isObject(template.elder)) problems.push("elder must be an object (onion and canopySigner may be null while pending)");
  if (!isObject(template.admission?.roots)) problems.push("admission.roots must name invited, staked and paid (null while pending)");
  return problems;
}

export function stakedRoot(econ, { chainId, recordRpcUrls, contract, deployTx, deployBlock, hasher, withdrawVerifier }) {
  return {
    profile: PROFILE,
    // ShadeNet sets take the identity commitment and derive the leaf (registerIdentity); clients
    // (@shadenet/sdk, the Get access page) switch ABI on this field.
    registerInput: "identityCommitment",
    chainId,
    contract,
    deployTx,
    rpcUrl: recordRpcUrls[0],
    // ADR 0012: failover order for every reader of the record (nodes, both SDKs, the site).
    rpcUrls: recordRpcUrls,
    deployBlock,
    hasher,
    withdrawVerifier,
    defaultLimit: econ.defaultLimit,
    tiers: econ.tiers.map(({ limit, bondWei }) => ({ limit, bondWei })),
    unbondingSeconds: econ.unbondingSeconds,
    minUnbondingSeconds: MIN_UNBONDING,
    slashRewardDivisor: econ.slash.rewardDivisor,
  };
}

// The template with this deploy written into it: the staked root, the GatewayRegistry the deploy
// was told to record, and, for a service the template has not pinned yet, the commit whose
// contracts were deployed (the canopy pins its own when ops brings it up, record-canopy.mjs;
// `version` is the release the fleet runs, which `shadenet doctor` compares). Everything else
// is the template's, untouched.
export function buildRecord(template, { staked, gatewayRegistry, commit, version }) {
  const services = isObject(template.services)
    ? Object.fromEntries(Object.entries(template.services).map(([name, service]) => [name, isObject(service) && service.commit == null ? { ...service, commit, version } : service]))
    : template.services;
  return {
    ...template,
    services,
    elder: { ...template.elder, gatewayRegistry },
    admission: { ...template.admission, roots: { ...template.admission.roots, staked } },
  };
}

// H2's session-ticket switch (ADR 0011) rides in the record next to the economics it belongs to:
// the node role, the heartbeat and both SDKs read `sessionTickets` from here.
export function withEconomicsFlags(record, econ) {
  return { ...record, sessionTickets: econ.sessionTickets === true };
}

export function recordShapeErrors(record) {
  return [...validateClientRecord(record).errors, ...preflightRecord(record, { requireLive: false }).errors];
}

// The record this deploy would write, with stand-in addresses, so its shape is judged BEFORE a
// transaction is sent. The shape check used to run after the broadcast: a deploy through an own
// node (http://127.0.0.1:8545) mined four creations and then stopped on "record is invalid",
// because the deploy RPC is not a URL a public record may carry.
export function draftRecordErrors(template, econ, { chainId, recordRpcUrls, gatewayRegistry }) {
  const standIn = "0x" + "11".repeat(20);
  const staked = stakedRoot(econ, { chainId, recordRpcUrls, contract: standIn, deployTx: "0x" + "11".repeat(32), deployBlock: 1, hasher: standIn, withdrawVerifier: standIn });
  return recordShapeErrors(withEconomicsFlags(buildRecord(template, { staked, gatewayRegistry, commit: "1".repeat(40), version: "0.0.0" }), econ));
}

// ---- a fork kept up for a command (--fork-out) ------------------------------------------------

const within = (dir, path) => { const rel = relative(dir, path); return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel)); };

// A path as the file system resolves it, for a path that may not exist yet: the real path of
// its nearest existing ancestor (symbolic links followed) with the missing rest appended. A
// link that points nowhere throws: nothing may be created through it.
export function resolvedPath(path) {
  let current = resolve(path);
  const rest = [];
  for (;;) {
    let exists = true;
    try { lstatSync(current); } catch { exists = false; }
    if (exists) return join(realpathSync(current), ...rest);
    const parent = dirname(current);
    if (parent === current) return join(current, ...rest);
    rest.unshift(basename(current));
    current = parent;
  }
}

// Where a fork may write. Never in or around the network directory (the committed one or the
// one this run reads), never in the repository's deploy directory and never the directory that
// holds the bytecode manifest: a fork's record and addresses describe a chain that stops
// existing when the run ends. The test is made on the paths as written and again on the paths
// as the file system resolves them, so a symbolic link (the directory itself, one of its
// parents, or a link that leads back into the checkout) is judged by where it leads.
export function forkOutProblem(dir, { networkRoot, manifestPath, option = "--fork-out" }) {
  const own = "Name a directory of its own, for example one from mktemp -d";
  let real;
  try { real = resolvedPath(dir); } catch (error) { return `${option} ${dir} cannot be resolved (${error.code || error.message}); nothing is created through a link that leads nowhere. ${own}`; }
  const resolved = (path) => { try { return resolvedPath(path); } catch { return resolve(path); } };
  const named = real === resolve(dir) ? dir : `${dir} (which is ${real})`;
  for (const [kept, what] of [[networkRoot, "the network directory"], [join(ROOT, "network"), "the repository's network directory"], [join(ROOT, "deploy"), "the repository's deploy directory"]]) {
    for (const [at, keptAt] of [[resolve(dir), resolve(kept)], [real, resolved(kept)]]) {
      if (within(keptAt, at)) return `${option} ${named} is inside ${what} (${kept}); a fork writes nothing there. ${own}`;
      if (within(at, keptAt)) return `${option} ${named} holds ${what} (${kept}); a fork writes nothing there. ${own}`;
    }
  }
  for (const [at, manifestAt] of [[resolve(dir), resolve(manifestPath)], [real, resolved(manifestPath)]]) {
    if (within(at, manifestAt)) return `${option} ${named} holds the bytecode manifest (${manifestPath}); a fork writes nothing there. ${own}`;
  }
  return null;
}

// ---- the environment of the command a fork is kept up for -----------------------------------

// What the command gets from this process's environment, and nothing else: where programs and
// the home directory are, the temp directory, the locale and terminal, and the variables the
// Rust and Node toolchains read to find themselves. No RPC endpoint, no key and no network
// selector is on this list, so none of the caller's can reach the command by being exported:
// a client that prefers SHADE_TREE_RPC_URL over the record would otherwise sign for whatever
// chain the caller had named as the fork's source.
export const FORK_ENV_KEPT = [
  "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "TMP", "TEMP", "LANG", "LANGUAGE", "TERM", "TZ", "NO_COLOR", "FORCE_COLOR", "CI",
  "CARGO_HOME", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN", "CARGO_TARGET_DIR", "CARGO_INCREMENTAL", "CARGO_BUILD_JOBS", "CARGO_TERM_COLOR", "RUSTFLAGS",
  "NODE_OPTIONS", "NODE_PATH", "SSL_CERT_FILE", "SSL_CERT_DIR",
];
const FORK_ENV_KEPT_PREFIX = /^LC_[A-Z]+$/;
// Names --fork-env will not hand on, whatever the caller says: anything that reads as an
// endpoint, a key or secret, or a choice of network, chain, record or contract, and the
// families that configure where a tool sends (FOUNDRY_*, ETH_*) or that this script sets.
const FORK_ENV_REFUSED = /RPC|URL|ENDPOINT|HOST|KEY|SECRET|MNEMONIC|SEED|PASSWORD|PASSPHRASE|TOKEN|CREDENTIAL|NETWORK|RECORD|CHAIN|CONTRACT|PROXY/i;
const FORK_ENV_REFUSED_FAMILY = /^(FOUNDRY_|ETH_|SHADENET_FORK_|ETHERSCAN|SOPS_|AWS_|DAPP_)/i;
export function forkEnvProblem(name) {
  if (typeof name !== "string" || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) return `--fork-env ${name}: not a variable name`;
  if (FORK_ENV_REFUSED.test(name) || FORK_ENV_REFUSED_FAMILY.test(name)) return `--fork-env ${name}: a variable that can name an endpoint, a key or a network is not handed to the command of a fork. The fork's own endpoint and record are in SHADENET_FORK_RPC_URL and SHADENET_FORK_RECORD`;
  return null;
}
// The command's whole environment. SHADE_TREE_RPC_URL and its SHADENET_ twin are set to the
// fork, so a tool of this repository that falls back to the environment lands on the fork.
export function forkCommandEnv(env, { passed = [], dir, recordPath, url, chainId }) {
  const out = {};
  for (const [name, value] of Object.entries(env)) {
    if (value === undefined) continue;
    if (FORK_ENV_KEPT.includes(name) || FORK_ENV_KEPT_PREFIX.test(name)) out[name] = value;
  }
  for (const name of passed) {
    if (forkEnvProblem(name)) continue;
    if (env[name] !== undefined) out[name] = env[name];
  }
  return { ...out, SHADENET_FORK_DIR: dir, SHADENET_FORK_RECORD: recordPath, SHADENET_FORK_RPC_URL: url, SHADENET_FORK_CHAIN_ID: String(chainId), SHADE_TREE_RPC_URL: url, SHADENET_RPC_URL: url };
}

// The record of a fork: the record this deploy built, under the name "<network>-fork" and with
// the fork's own URL as its only endpoint. That URL is a loopback http port, which the fleet
// preflight refuses in a record (rpcUrl must be credential-free https), so this record can be
// read by a client or a node on this machine and can never pass as a network's record.
export const FORK_SUFFIX = "-fork";
export function forkRecordOf(record, { forkUrl }) {
  const staked = record.admission.roots.staked;
  return {
    ...record,
    network: `${record.network}${FORK_SUFFIX}`,
    admission: { ...record.admission, roots: { ...record.admission.roots, staked: { ...staked, rpcUrl: forkUrl, rpcUrls: [forkUrl] } } },
    note: `${record.network}${FORK_SUFFIX}: an Anvil fork of chain ${staked.chainId}, deployed by scripts/deploy-contracts.mjs --fork --fork-out from network/${record.network}/economics.json. It exists on one machine for one run and is not a network.`,
  };
}
const FORK_ENDPOINT_FIELD = /^admission\.roots\.staked\.rpcUrls?$/;
// A fork's record is held to both validators except in the one place it must differ.
export function forkRecordShapeErrors(record) {
  return [...validateClientRecord(record).errors, ...preflightRecord(record, { requireLive: false }).errors.filter((error) => !FORK_ENDPOINT_FIELD.test(error.field))];
}
export const isLoopbackUrl = (url) => { try { const { protocol, hostname } = new URL(url); return protocol === "http:" && hostname === "127.0.0.1"; } catch { return false; } };

// ---- the record's endpoints -----------------------------------------------------------------

// How a record endpoint is named in a message: its place in the list and its origin, which is
// how packages/node/lib/rpc-safety.mjs names an RPC in an error (rpcOrigin). A path or a query
// can hold a provider key, so neither is printed, only that there was one (the same mark
// packages/node/lib/log.mjs leaves). The record is meant to be public, but a refusal is exactly
// the case where the wrong URL was passed.
export function recordEndpointName(url, index) {
  let rest = "";
  try { const u = new URL(url); if (u.pathname !== "/" || u.search || u.hash) rest = "/[redacted]"; } catch { /* rpcOrigin names what does not parse */ }
  return `record endpoint ${index + 1} (${rpcOrigin(url)}${rest})`;
}
// An error text that may quote the endpoint, with the endpoint's URL replaced by its name.
function withoutEndpointUrl(text, url, name) {
  const spellings = [url];
  try { spellings.push(new URL(url).href); } catch { /* only the spelling that was passed */ }
  return spellings.reduce((out, spelling) => out.split(spelling).join(name), String(text));
}

// Asked before anything is sent. The chain id check and the read-back used to go through the
// deploy RPC only, and off Sepolia the record no longer carries that RPC: a typo or another
// chain's URL in --record-rpc-url would have been written into the record every client reads.
// Each endpoint must answer eth_chainId with the network's chain. One that does not answer is a
// refusal too: the record would point every reader at it. Every endpoint is asked, so one run
// lists every problem. jsonRpcCall bounds each request (SHADE_TREE_RPC_TIMEOUT_MS, 15 s).
export async function recordEndpointProblems(recordRpcUrls, chainId, { rpcCall = jsonRpcCall } = {}) {
  const problems = [];
  for (const [index, url] of recordRpcUrls.entries()) {
    const name = recordEndpointName(url, index);
    let answer;
    try { answer = await rpcCall(url, "eth_chainId", []); } catch (error) {
      problems.push(`${name} did not answer eth_chainId: ${withoutEndpointUrl(error?.message || error, url, name).replace(/^eth_chainId: /, "")}`);
      continue;
    }
    if (typeof answer !== "string" || !/^0x[0-9a-fA-F]+$/.test(answer)) problems.push(`${name} answered eth_chainId with something that is not a chain id`);
    else if (BigInt(answer) !== BigInt(chainId)) problems.push(`${name} reports chain id ${BigInt(answer)}; this network is on chain ${chainId}`);
  }
  return problems;
}

// After the deploy and before the record is written: the deployed set read back through the
// record's own endpoints, the way deploy/v4/preflight.mjs later reads every endpoint of a record.
// The first carries the full history check; a fallback (ADR 0012) is checked for current state
// only, since a pooled fallback may have pruned the deploy history. A second provider can be a
// few seconds behind the deploy RPC on a creation that was just mined, so a failing read is
// repeated a bounded number of times, and after that it is the answer. `alreadyReadThrough` is
// the deploy RPC when the record carries it: that endpoint has just passed the same read.
export const RECORD_READ_BACK = Object.freeze({ attempts: 6, delayMs: 3000 });
export async function recordEndpointReadBack(record, recordRpcUrls, {
  bytecodeManifest, alreadyReadThrough = null, validate = validatePublicStakeOnchain,
  attempts = RECORD_READ_BACK.attempts, delayMs = RECORD_READ_BACK.delayMs, sleep = (ms) => new Promise((r) => setTimeout(r, ms)),
} = {}) {
  const problems = [];
  for (const [index, url] of recordRpcUrls.entries()) {
    if (url === alreadyReadThrough) continue;
    const name = recordEndpointName(url, index);
    let result = null;
    for (let attempt = 0; attempt < attempts && !result?.ok; attempt++) {
      if (attempt) await sleep(delayMs);
      result = await validate(record, { rpcUrl: url, bytecodeManifest, history: index === 0 });
    }
    if (!result?.ok) problems.push(`${name}: ${withoutEndpointUrl((result?.errors || []).map((e) => `${e.field}: ${e.problem}`).join("; ") || "no read was made", url, name)}`);
  }
  return problems;
}

// ---- the GatewayRegistry --------------------------------------------------------------------

// The registry is reused, never deployed here, and "has code" is not "is a registry": any
// contract passed that. When Elder admission is "stake" the Elder decides whether an operator
// may announce with one read, eth_call isStaked(address) returning a bool
// (crates/shadenet-elder/src/stake.rs), so a record pointing at some other contract would pass
// every later check and leave the Elder unable to admit anyone. The same call is made here,
// about an address nobody holds the key of, and the answer must be one ABI word that is 0 or 1.
// This checks the interface, not the identity: no committed file pins a GatewayRegistry runtime
// (its bond and unbonding are immutables, so two honest registries differ in code).
const REGISTRY_ABI = new Interface(["function isStaked(address operator) view returns (bool)"]);
export const REGISTRY_PROBE = "0x000000000000000000000000000000000000dEaD";
export function registryAnswerProblem(answer) {
  if (typeof answer !== "string" || !/^0x([0-9a-fA-F]{2})*$/.test(answer)) return "did not answer with hex data";
  if (answer.length !== 66) return answer === "0x" ? "answered with no data" : `answered with ${(answer.length - 2) / 2} bytes, not one 32-byte word`;
  if (BigInt(answer) > 1n) return "answered with a word that is not 0 or 1, so it is not a bool";
  return null;
}
// `call(method, params)` is the deploy RPC. Null when the registry answers as a registry does.
export async function gatewayRegistryProblem(address, { call }) {
  const what = `GatewayRegistry ${address}: isStaked(address)`;
  let answer;
  try { answer = await call("eth_call", [{ to: address, data: REGISTRY_ABI.encodeFunctionData("isStaked", [REGISTRY_PROBE]) }, "latest"]); } catch (error) {
    return `${what} reverted or could not be called (${String(error?.message || error).split("\n")[0].slice(0, 200)})`;
  }
  const problem = registryAnswerProblem(answer);
  return problem ? `${what} ${problem}` : null;
}

// ---- the checkpoints ------------------------------------------------------------------------

// network/<net>/libraries-checkpoint.json: every library creation this stage has signed. The
// pair is only pinned in the manifest once both creations are confirmed, so without this a run
// that stopped after the first one left a paid creation with no trace but a line on a screen,
// and the next run created the first library again.
//
// An entry is written BEFORE its transaction goes to the node. The creation is signed here with
// its nonce, gas limit, fees and chain id fixed, and its hash and signed bytes are on disk (temp
// file, fsync, rename) before the first byte is submitted. A node can take a transaction while
// the answer is lost (a dropped connection, a timeout, a killed process); with the hash written
// first there is no moment at which a creation may exist that no file names. The entry is
// completed when the receipt is in. A later run reads the file and holds every entry to the
// chain. An entry that was signed and never seen confirmed is looked up by its saved hash:
// mined, it is adopted; never received, the same bytes are submitted again, which cannot pay
// twice; and a fresh creation of that library is never signed while the entry stands.
//   { "schemaVersion": 1, "network": "<net>", "chainId": <id>,
//     "creations": [{ "name": "PoseidonT2", "status": "confirmed", "deployer": "0x..", "nonce": 7,
//                     "hash": "0x..", "raw": "0x02f9..", "address": "0x..", "block": 123 }] }
// `status` is "signed" (address and block null) or "confirmed". `raw` is the signed transaction:
// exactly what is broadcast, so it is no secret, and it is why the file is not edited by hand.
export const libraryCheckpointPath = (netDir) => join(netDir, "libraries-checkpoint.json");

// network/<net>/contracts-checkpoint.json: the same for the four contracts, by the same rules and
// through the same code. forge used to send them (`forge script --broadcast --slow`). It signs at
// submission and records a hash only when the node answers, so a creation whose answer was lost
// was in no file by hash, and running the deploy again created all four a second time (#517).
// Three things differ from the library file:
//   - an entry carries its address from the moment it is signed. The address follows from the
//     deployer and the nonce, and the constructors of later contracts name it;
//   - "commit" is the checkout the first creation was signed from. Every entry must carry exactly
//     the bytes this run would sign (creation code, linked libraries, constructor arguments), so
//     a set is never put together from two builds or two economics files, and the refusal can
//     say which commit to go back to;
//   - "economicsDigest" is the digest of the economics the first creation was signed under
//     (economicsDigest above). Only the last creation carries economics in its bytes, so without
//     this a file changed after the first three would go into the fourth unnoticed.
export const contractCheckpointPath = (netDir) => join(netDir, "contracts-checkpoint.json");

// What the shared checkpoint code has to know about each stage.
const LIBRARY_STAGE = Object.freeze({
  names: LIBRARY_NAMES, plural: "libraries", deploy: "library deploy", again: "create both libraries again",
  label: (name) => `library ${name}`, specOf: (manifest, name) => manifest.libraries?.[name], addressAtSigning: false,
});
const CONTRACT_STAGE = Object.freeze({
  names: CREATED, plural: "contracts", deploy: "contract deploy", again: "create all four contracts again",
  label: (name) => name, specOf: (manifest, name) => manifest.contracts?.[CONTRACT_ROLES[name]], addressAtSigning: true,
});

// Why `creation.raw` is not the signed creation the entry describes, or null when it is.
function signedCreationProblem(creation, chainId) {
  if (typeof creation.raw !== "string" || !/^0x([0-9a-fA-F]{2})+$/.test(creation.raw)) return "must be the signed transaction, as hex";
  let tx;
  try { tx = Transaction.from(creation.raw); } catch { return "is not a transaction"; }
  if (!tx.isSigned()) return "is not signed";
  if (tx.hash !== creation.hash) return `hashes to ${tx.hash}, not to the entry's hash`;
  if (tx.from.toLowerCase() !== String(creation.deployer).toLowerCase()) return `is signed by ${tx.from}, not by the entry's deployer`;
  if (tx.nonce !== creation.nonce) return `carries nonce ${tx.nonce}, not the entry's`;
  if (tx.chainId !== BigInt(chainId)) return `is a transaction for chain ${tx.chainId}`;
  if (tx.to !== null) return "is not a contract creation";
  return null;
}

export const libraryCheckpointProblems = (checkpoint, where) => checkpointProblems(checkpoint, where, LIBRARY_STAGE);
export const contractCheckpointProblems = (checkpoint, where) => checkpointProblems(checkpoint, where, CONTRACT_STAGE);
function checkpointProblems(checkpoint, { network, chainId }, stage) {
  if (!isObject(checkpoint)) return ["must be a JSON object"];
  const problems = [];
  if (checkpoint.schemaVersion !== 1) problems.push("schemaVersion must be 1");
  if (checkpoint.network !== network) problems.push(`network must be "${network}" (it says ${JSON.stringify(checkpoint.network) ?? "nothing"})`);
  if (checkpoint.chainId !== chainId) problems.push(`chainId must be ${chainId}, this network's chain (it says ${JSON.stringify(checkpoint.chainId) ?? "nothing"})`);
  if (stage.addressAtSigning && checkpoint.commit !== null && !(typeof checkpoint.commit === "string" && /^[0-9a-f]{40}$/.test(checkpoint.commit))) problems.push("commit must be the commit the creations were signed from, or null");
  if (stage.addressAtSigning && !(typeof checkpoint.economicsDigest === "string" && /^[0-9a-f]{64}$/.test(checkpoint.economicsDigest))) problems.push("economicsDigest must be the SHA-256 digest of the economics the deploy was started under");
  const creations = checkpoint.creations;
  if (!Array.isArray(creations) || creations.length === 0 || creations.length > stage.names.length) {
    return [...problems, `creations must list ${stage.names.join(" then ")}, as far as they were signed`];
  }
  if (problems.length) return problems;
  creations.forEach((creation, i) => {
    const at = `creations[${i}]`;
    if (!isObject(creation) || creation.name !== stage.names[i]) { problems.push(`${at} must be ${stage.names[i]}: the ${stage.plural} are created in that order`); return; }
    const before = problems.length;
    const confirmed = creation.status === "confirmed";
    if (!confirmed && creation.status !== "signed") problems.push(`${at}.status must be "signed" or "confirmed"`);
    if (typeof creation.hash !== "string" || !/^0x[0-9a-f]{64}$/.test(creation.hash)) problems.push(`${at}.hash must be a transaction hash, in lower case`);
    if (typeof creation.deployer !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(creation.deployer)) problems.push(`${at}.deployer must be a 20-byte hex address`);
    if (!Number.isSafeInteger(creation.nonce) || creation.nonce < 0) problems.push(`${at}.nonce must be the transaction's nonce`);
    const addressed = confirmed || stage.addressAtSigning;
    if (addressed && (typeof creation.address !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(creation.address))) problems.push(`${at}.address must be a 20-byte hex address`);
    if (confirmed && (!Number.isSafeInteger(creation.block) || creation.block < 0)) problems.push(`${at}.block must be a block number`);
    if (!addressed && (creation.address != null || creation.block != null)) problems.push(`${at} is not confirmed, so it has no address or block yet`);
    if (addressed && !confirmed && creation.block != null) problems.push(`${at} is not confirmed, so it has no block yet`);
    if (!confirmed && i < creations.length - 1) problems.push(`${at} is not confirmed, yet a later creation follows it`);
    if (problems.length > before) return;
    const signed = signedCreationProblem(creation, chainId);
    if (signed) { problems.push(`${at}.raw ${signed}`); return; }
    if (!stage.addressAtSigning) return;
    const address = getCreateAddress({ from: creation.deployer, nonce: creation.nonce });
    if (creation.address.toLowerCase() !== address.toLowerCase()) problems.push(`${at}.address must be ${address}, where this deployer and nonce create`);
    // One deploy is one deployer's, one creation after the other.
    const previous = i > 0 ? creations[i - 1] : null;
    if (isObject(previous) && String(previous.deployer).toLowerCase() !== creation.deployer.toLowerCase()) problems.push(`${at}.deployer is not the deployer of the creation before it`);
    if (isObject(previous) && !(creation.nonce > previous.nonce)) problems.push(`${at}.nonce must be higher than the nonce of the creation before it`);
  });
  return problems;
}

// A creation that was signed and has no receipt: what may be done about it, decided from the
// chain alone. It is never "sign another one". `creationOf(name)` is this build's creation code.
//   the node knows the transaction         -> wait for it
//   its nonce was used by something else   -> refuse: the saved transaction can never be mined
//   the deployer's nonce is below it       -> refuse: a transaction before it is missing
//   another transaction holds its nonce    -> refuse until that one is mined or dropped
//   its nonce is free and the pool is clear -> submit the same signed bytes again
export async function outstandingCreation(creation, { call, creationOf }) {
  const { name, hash, deployer, nonce, raw } = creation;
  if (await call("eth_getTransactionByHash", [hash])) return { action: "wait" };
  const latest = Number(BigInt(await call("eth_getTransactionCount", [deployer, "latest"])));
  const pending = Number(BigInt(await call("eth_getTransactionCount", [deployer, "pending"])));
  if (latest > nonce) {
    return { problem: `transaction ${hash} was signed with nonce ${nonce} and has no receipt, and ${deployer} has since used that nonce for another transaction (its nonce is now ${latest}). The saved transaction can never be mined, and no new creation is signed while the checkpoint names it. Look up what used nonce ${nonce}. If that was not a creation of ${name}, delete this one entry from the checkpoint, keeping the entries before it (when it is the only entry, remove the file), and run again: ${name} is then signed afresh` };
  }
  if (latest < nonce) {
    return { problem: `transaction ${hash} was signed with nonce ${nonce}, but ${deployer}'s nonce on this chain is ${latest}: a transaction before it is missing (the RPC may be behind, or a block was reorganized away). Run again when the chain shows nonce ${nonce}` };
  }
  if (pending > nonce) {
    return { problem: `transaction ${hash} is not known to this node, and another transaction from ${deployer} with nonce ${nonce} is pending. Wait until that one is mined or dropped and run again; no new creation is signed meanwhile` };
  }
  const expected = creationOf(name);
  if (typeof expected !== "string" || Transaction.from(raw).data.toLowerCase() !== expected.toLowerCase()) {
    return { problem: `the saved transaction ${hash} does not carry this build's creation code for ${name}, so it is not submitted again. Check out the commit it was signed from and run again` };
  }
  return { action: "submit" };
}

// Every entry of a well-formed checkpoint held to the chain. An entry with a receipt must have
// succeeded and created a contract, at the address and block the entry names when it names
// them, and the code there must normalize to the manifest's hash for that contract; then it is
// adopted, whether the checkpoint saw it confirmed or only signed. A confirmed entry with no
// receipt is a problem. A signed entry with no receipt goes to outstandingCreation. `call(method,
// params)` is the deploy RPC, already held to the network's chain. Returns what verified, every
// problem, and the one creation that is still outstanding (with what to do about it), if any;
// the caller goes on only when there is no problem.
export const adoptLibraryCheckpoint = (checkpoint, options) => adoptCheckpoint(checkpoint, options, LIBRARY_STAGE);
// The contract stage also passes `mismatch(creation)`: why the entry's signed bytes are not the
// ones this run would sign, or null. The runtime hash alone does not say it: constructor values
// and library links are zeroed before hashing, so a set with another bond has the same hash.
export const adoptContractCheckpoint = (checkpoint, options) => adoptCheckpoint(checkpoint, options, CONTRACT_STAGE);
async function adoptCheckpoint(checkpoint, { call, manifest, creationOf = () => null, mismatch = () => null }, stage) {
  const adopted = [];
  const problems = [];
  let outstanding = null;
  for (const creation of checkpoint.creations) {
    const { name, hash } = creation;
    const confirmed = creation.status === "confirmed";
    const other = mismatch(creation);
    if (other) { problems.push(`${name}: ${other}`); continue; }
    try {
      const receipt = await call("eth_getTransactionReceipt", [hash]);
      if (!receipt) {
        if (confirmed) { problems.push(`${name}: transaction ${hash} has no receipt on this chain, though the checkpoint records it as confirmed`); continue; }
        const decision = await outstandingCreation(creation, { call, creationOf });
        if (decision.problem) problems.push(`${name}: ${decision.problem}`);
        else outstanding = { ...creation, action: decision.action };
        continue;
      }
      if (BigInt(receipt.status ?? 0) !== 1n) { problems.push(`${name}: transaction ${hash} was mined and failed. It is not created again automatically: find out why it failed first`); continue; }
      if (receipt.to != null || !/^0x[0-9a-fA-F]{40}$/.test(receipt.contractAddress || "")) { problems.push(`${name}: transaction ${hash} created no contract`); continue; }
      const address = getAddress(receipt.contractAddress);
      const block = Number(BigInt(receipt.blockNumber));
      if (creation.address != null && creation.address.toLowerCase() !== address.toLowerCase()) { problems.push(`${name}: the checkpoint names ${creation.address}, but ${hash} created ${address}`); continue; }
      if (confirmed && creation.block !== block) { problems.push(`${name}: the checkpoint names block ${creation.block}, but ${hash} is in block ${block}`); continue; }
      try { normalizedRuntime(await call("eth_getCode", [address, "latest"]), stage.specOf(manifest, name)); } catch (error) { problems.push(`${name}: the code at ${address} ${error.message}`); continue; }
      adopted.push({ name, address, hash, block, gasUsed: BigInt(receipt.gasUsed), deployer: receipt.from ? getAddress(receipt.from) : null, wasConfirmed: confirmed });
    } catch (error) {
      problems.push(`${name}: ${String(error?.message || error).split("\n")[0]}`);
    }
  }
  return { adopted, problems, outstanding };
}

// The nonce of the next creation. The node's pending count is not enough on its own: a pooled
// public RPC can be a block behind, and right after a creation was settled it would hand out that
// creation's nonce again. The signed entry would then name a used nonce, which only a person can
// clear. A nonce the checkpoint already holds for this deployer is never used twice.
export function nextNonce(pendingCount, entries, deployer) {
  return entries.reduce((next, entry) => (entry.deployer.toLowerCase() === deployer.toLowerCase() && entry.nonce >= next ? entry.nonce + 1 : next), pendingCount);
}

// Every file a real deploy writes (both checkpoints, both audit files, the manifest, the record)
// and every file of a fork run (the three in --fork-out, and the template scripts/fork-lifecycle.mjs
// writes into its work directory) goes through this writer, so what is on disk is always a whole
// file and nothing is ever written through a name that already exists: the rename replaces the
// directory entry, and what a symbolic link or a hard link at that name pointed at is untouched. The text goes to a temp file beside the
// target, created exclusively (a stale temp is never reused) with the mode asked for; every byte
// is written (a short write is continued from where it stopped), the file is fsynced and closed,
// and it is renamed over the target. Any error before the rename removes the temp file and is
// thrown: the old target is untouched. Then the directory is fsynced, so the rename itself
// survives a crash, and a failure there is thrown as well: the caller must not go on as if the
// file were durable. The one exception is win32, which cannot open a directory to fsync it; there
// the step is skipped, and nowhere else. `io` is the file system, a parameter so a test can make
// each step fail; the default is the real one.
const DISK = Object.freeze({ openSync, writeSync, fsyncSync, closeSync, renameSync, rmSync });
export function writeFileAtomic(path, text, { mode = 0o644, io = DISK, platform = process.platform } = {}) {
  const tmp = `${path}.${process.pid}.tmp`;
  const bytes = Buffer.from(text, "utf8");
  const fd = io.openSync(tmp, "wx", mode);
  let open = true;
  try {
    for (let offset = 0; offset < bytes.length;) {
      const written = io.writeSync(fd, bytes, offset, bytes.length - offset);
      if (!Number.isInteger(written) || written <= 0) throw new Error(`${tmp}: the write stopped at byte ${offset} of ${bytes.length}`);
      offset += written;
    }
    io.fsyncSync(fd);
    io.closeSync(fd);
    open = false;
    io.renameSync(tmp, path);
  } catch (error) {
    if (open) { try { io.closeSync(fd); } catch { /* the first error is the one to report */ } }
    try { io.rmSync(tmp, { force: true }); } catch { /* the first error is the one to report */ }
    throw error;
  }
  if (platform === "win32") return;
  const dir = io.openSync(dirname(path), "r");
  try { io.fsyncSync(dir); } finally { io.closeSync(dir); }
}

// The checkpoint is written owner-only. Before its transaction is submitted, a signed creation
// is a spend authorization: whoever can read the file can submit it at a time of their choosing,
// and whoever can write it can swap what a rerun submits. A checkpoint found with any other mode
// is therefore refused, not repaired, and so is anything at that name that is not a regular file
// (a symbolic link is not followed): this script never writes one that way, so it was copied,
// restored or changed by hand. win32 has no such mode bits.
export const CHECKPOINT_MODE = 0o600;
export function checkpointModeProblem(mode, platform = process.platform) {
  if (platform === "win32" || (mode & 0o7777) === CHECKPOINT_MODE) return null;
  const found = `mode ${(mode & 0o7777).toString(8).padStart(4, "0")}`;
  return `${(mode & 0o077) === 0 ? `has ${found}` : `is accessible to group or others (${found})`}. It holds signed transactions, which anyone who can read it could submit and anyone who can write it could replace. This script writes it owner-only (0600); if you copied or restored it, check where it has been, then chmod 600 it and run again`;
}

// `stat` is lstat's answer about the checkpoint's own name, so a link is seen as a link.
export function checkpointFileProblem(stat, platform = process.platform) {
  if (stat.isSymbolicLink()) return "is a symbolic link. This script writes the checkpoint as a regular file and follows no link to one; find out where it leads and who made it";
  if (!stat.isFile()) return "is not a regular file";
  return checkpointModeProblem(stat.mode, platform);
}
// lstat, or null when nothing is at that name. existsSync follows links and says no for one that
// leads nowhere, and a checkpoint that cannot be read must not pass for no checkpoint.
const entryAt = (path) => lstatSync(path, { throwIfNoEntry: false }) ?? null;

// The order in which a creation is written down and submitted, in one place. `record`
// (the checkpoint write, when there is one) has returned before `submit` is called; if it throws,
// for a failed write or a failed directory sync, nothing is submitted.
export async function recordThenSubmit(signed, { record, submit }) {
  if (record) record(signed);
  return submit(signed);
}

// What an earlier run of a stage left behind, or null. A file that is not a well-formed checkpoint
// of this network and stage, or that is not this script's own owner-only file, ends the run.
function readCheckpoint(file, { network, chainId, stage }) {
  const stat = entryAt(file);
  if (!stat) return null;
  const unsafe = checkpointFileProblem(stat);
  if (unsafe) fail(`${shown(file)} ${unsafe}. Nothing was sent.`);
  let checkpoint;
  try { checkpoint = JSON.parse(readFileSync(file, "utf8")); } catch (error) { fail(`${shown(file)}: ${error.message}. It records creations an earlier run sent; nothing was sent now`); }
  const malformed = checkpointProblems(checkpoint, { network, chainId }, stage);
  if (malformed.length) fail(`${shown(file)} is not a checkpoint of this network's ${stage.deploy}, so nothing was sent:\n  ${malformed.join("\n  ")}`);
  return checkpoint;
}

// The checkpoint as this run keeps it: the entries it found, then the ones it signs. The file is
// rewritten whole at every step: when a creation is signed, before it is submitted, and again
// when it is confirmed. A fork keeps the entries in memory and writes nothing.
function keepCheckpoint(file, { network, chainId, stage, found, fork, commit = null, economics = null }) {
  const entries = found ? found.creations.map((creation) => ({ ...creation })) : [];
  const head = { schemaVersion: 1, network, chainId, ...(stage.addressAtSigning ? { commit: found ? found.commit : commit, economicsDigest: found ? found.economicsDigest : economics } : {}) };
  const save = () => {
    if (fork) return;
    mkdirSync(dirname(file), { recursive: true });
    writeFileAtomic(file, JSON.stringify({ ...head, creations: entries }, null, 2) + "\n", { mode: CHECKPOINT_MODE });
  };
  const signed = ({ name, deployer, nonce, hash, raw }) => {
    entries.push({ name, status: "signed", deployer, nonce, hash, raw, address: stage.addressAtSigning ? getCreateAddress({ from: deployer, nonce }) : null, block: null });
    save();
  };
  const confirmed = ({ name, address, block }) => {
    Object.assign(entries.find((entry) => entry.name === name), { status: "confirmed", address, block });
    save();
  };
  return { entries, recorded: !fork, save, signed, confirmed };
}

// ---- one run at a time ----------------------------------------------------------------------

// Two overlapping runs would both find no checkpoint, sign two sets and overwrite each other's
// file. So a run that sends or records takes an exclusive flock(2) on the network's directory
// before it reads any of its state, and holds it until the process is gone. The lock belongs to
// the open descriptor, and the kernel drops it when this process ends in any way, SIGKILL
// included: there is no lock file to go stale or to clean up. Node has no flock call, so a helper
// takes the lock on the descriptor it inherits; the helper exits and the lock stays with this
// process. Node opens descriptors close-on-exec, so no other child (a forge that outlives a
// killed run) holds it. Without flock(1) the run is refused: it cannot know that it is alone.
// The lock covers one directory on one machine, not a second checkout or another host.
// { fd } when this process now holds the lock, else { problem }.
const LOCK_HELD = 75; // the exit code asked of flock for "somebody else has it", apart from its own errors
export function lockNetwork(dir, { tool = "flock" } = {}) {
  const fd = openSync(dir, constants.O_RDONLY | (constants.O_DIRECTORY ?? 0));
  const refuse = (problem) => { closeSync(fd); return { problem }; };
  const r = spawnSync(tool, ["-x", "-n", "-E", String(LOCK_HELD), "3"], { stdio: ["ignore", "ignore", "pipe", fd], encoding: "utf8", env: childEnv() });
  if (r.status === 0) return { fd };
  if (r.status === LOCK_HELD) return refuse("another deploy-contracts run of this network is in progress. Wait for it to end, then look at what it wrote before you run anything again");
  if (r.error?.code === "ENOENT") return refuse(`the network directory cannot be locked: ${tool} is not on PATH (util-linux has it; on macOS, brew install flock), and without a lock two runs could each pay for a set`);
  return refuse(`the network directory could not be locked with ${tool} (${r.error?.message || r.stderr?.trim() || `exit ${r.status ?? r.signal}`})`);
}

// ---- chain helpers --------------------------------------------------------------------------

async function rpc(url, method, params = []) {
  const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  const body = await res.json();
  if (body.error) throw new Error(`${method}: ${body.error.message}`);
  return body.result;
}

async function freePort() {
  return new Promise((resolve) => { const s = createServer(); s.listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => resolve(port)); }); });
}

async function startFork(forkUrl) {
  const port = await freePort();
  const url = `http://127.0.0.1:${port}`;
  const anvil = spawn("anvil", ["--fork-url", forkUrl, "--host", "127.0.0.1", "--port", String(port), "--silent"], { stdio: "ignore", env: childEnv() });
  // A signal must not leave the fork running either. While the fork is up, SIGINT and SIGTERM
  // stop it (and the command it is kept up for, when one is running) and end this process.
  const onSignal = (signal) => { fork.child?.kill(signal); fork.stop(); process.exit(signal === "SIGINT" ? 130 : 143); };
  const fork = {
    url, child: null,
    stop: () => { anvil.kill(); process.off("SIGINT", onSignal); process.off("SIGTERM", onSignal); if (activeFork === fork) activeFork = null; },
  };
  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);
  activeFork = fork;
  for (let i = 0; i < 300; i++) {
    try { await rpc(url, "eth_chainId"); return fork; } catch { await new Promise((r) => setTimeout(r, 200)); }
  }
  fork.stop();
  throw new Error("anvil fork did not come up");
}

function deployerKey(opts) {
  if (opts.fork) return ANVIL_KEY_0;
  if (opts.keyFromSops) {
    const r = spawnSync("sops", ["-d", "--extract", '["vault_shadenet_deployer_key"]', opts.keyFromSops], { encoding: "utf8", env: childEnv() });
    if (r.status !== 0) fail("could not decrypt the deployer key (is SOPS_AGE_KEY_FILE set?)");
    return "0x" + r.stdout.trim().replace(/^0x/, "");
  }
  if (process.env.SHADE_TREE_DEPLOYER_KEY) return process.env.SHADE_TREE_DEPLOYER_KEY;
  fail("no deployer key: set SHADE_TREE_DEPLOYER_KEY or pass --key-from-sops <file>");
}

function sha256File(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

// The RPC must be on the network's chain: not "an allowed chain", this one.
async function requireChain(url, chainId) {
  const reported = BigInt(await rpc(url, "eth_chainId"));
  if (reported !== BigInt(chainId)) fail(`the RPC reports chain id ${reported}; this network is on chain ${chainId}`);
}

// Code at `address` that normalizes to the manifest's hash for that contract. A pooled public RPC
// can serve state from before a creation for a few seconds, so a fresh address is asked again.
async function requirePinnedCode(url, label, address, spec, { attempts = 1 } = {}) {
  let problem = null;
  for (let attempt = 0; attempt < attempts; attempt++) {
    if (attempt) await new Promise((r) => setTimeout(r, 3000));
    try { normalizedRuntime(await rpc(url, "eth_getCode", [address, "latest"]), spec); return; } catch (error) { problem = error.message; }
  }
  fail(`${label} at ${address}: ${problem}`);
}

// ---- the Poseidon libraries -----------------------------------------------------------------

// Not spawnSync: the contract stage builds between two RPC calls, and a build can take longer than
// a server keeps an idle connection open. A blocked process does not see the connection close and
// sends its next call into it ("fetch failed").
async function forgeBuild(args = []) {
  const built = await new Promise((done) => {
    const child = spawn("forge", ["build", ...args], { cwd: ROOT, env: childEnv(), stdio: ["ignore", "pipe", "pipe"], timeout: 900_000 });
    let [stdout, stderr] = ["", ""];
    child.stdout.on("data", (chunk) => { stdout += chunk; });
    child.stderr.on("data", (chunk) => { stderr += chunk; });
    child.once("error", (error) => done({ status: null, stdout, stderr: error.message }));
    child.once("close", (status) => done({ status, stdout, stderr }));
  });
  if (built.status !== 0) fail(`forge build failed:\n${built.stdout.split("\n").slice(-25).join("\n")}\n${built.stderr}`);
}

// The creation bytecode of both libraries, from a build made now and held to the manifest's
// runtime hashes before a byte of it is sent: a stale or edited out/ is refused here.
async function libraryArtifacts(manifest) {
  await forgeBuild();
  return LIBRARY_NAMES.map((name) => {
    const spec = manifest.libraries?.[name];
    const artifact = JSON.parse(readFileSync(join(OUT_DIR, spec.artifact), "utf8"));
    try { normalizedRuntime(artifact.deployedBytecode?.object, spec); } catch (error) { fail(`${name}: the built artifact ${error.message}`); }
    const creation = artifact.bytecode?.object;
    if (!/^0x([0-9a-f]{2})+$/i.test(creation || "")) fail(`${name}: the built artifact has no linkable creation bytecode`);
    return { name, creation };
  });
}

// How long a creation is waited for before the run stops and leaves it to the next run.
const CREATION_WAIT = Object.freeze({ timeoutMs: 600_000, intervalMs: 1000 });

// Hand signed bytes to the node. An error here does not mean the node did not take them: the
// answer may have been lost on the way back. `recorded` says whether the checkpoint holds them.
async function submitCreation(url, { name, hash, raw }, { recorded }) {
  let answer;
  try { answer = await rpc(url, "eth_sendRawTransaction", [raw]); } catch (error) {
    const why = String(error?.cause?.message || error?.message || error).split("\n")[0];
    fail(recorded
      ? `${name}: the node did not confirm that it took ${hash} (${why}). It may have taken it. The signed transaction is in the checkpoint, so nothing is lost and nothing can be paid twice: run the same command again. It looks for ${hash}, adopts it if it was mined, and submits the same bytes again if the chain never got them`
      : `${name}: the node did not take ${hash} (${why})`);
  }
  if (String(answer).toLowerCase() !== hash) fail(`${name}: the node answered the submission of ${hash} with ${JSON.stringify(answer)}`);
}

// Wait for a submitted creation and return what it created. A failed read is asked again.
async function awaitCreation(url, { name, hash, nonce }, { recorded }) {
  const deadline = Date.now() + CREATION_WAIT.timeoutMs;
  let receipt = null;
  for (;;) {
    try { receipt = await rpc(url, "eth_getTransactionReceipt", [hash]); } catch { receipt = null; }
    if (receipt) break;
    if (Date.now() > deadline) {
      fail(`${name}: ${hash} is not mined after ${CREATION_WAIT.timeoutMs / 1000} s.${recorded ? ` It is in the checkpoint: run the same command again to go on waiting for it. No other creation of ${name} is signed while it is outstanding, and its fees are not raised for you. If it is stuck on its fee, replacing it is your decision: send your own transaction from the deployer with nonce ${nonce}; the next run then reports that nonce as used and says how to go on` : ""}`);
    }
    await new Promise((r) => setTimeout(r, CREATION_WAIT.intervalMs));
  }
  if (BigInt(receipt.status ?? 0) !== 1n || !receipt.contractAddress) fail(`${name}: creation ${hash} was mined and failed`);
  return { name, hash, address: getAddress(receipt.contractAddress), block: Number(BigInt(receipt.blockNumber)), gasUsed: BigInt(receipt.gasUsed), deployer: getAddress(receipt.from) };
}

// Hold a checkpoint to the chain before anything is signed or sent. It is adopted whole or not at
// all. One that does not verify is a refusal, never a reason to create a contract again: the
// earlier creation was paid for and may be there. Returns what was adopted and the one creation
// that is still outstanding, if any.
async function resumeCheckpoint(url, file, checkpoint, keeper, { stage, chainId, manifest, creationOf, mismatch }) {
  const read = await adoptCheckpoint(checkpoint, { call: (method, params) => rpc(url, method, params), manifest, creationOf, mismatch }, stage);
  if (read.problems.length) fail(`${shown(file)} does not verify on chain ${chainId}, so nothing was signed or sent:\n  ${read.problems.join("\n  ")}\n  The file records creations an earlier run signed. Look them up before touching it: removing it makes the next run ${stage.again}.`);
  for (const done of read.adopted) {
    console.log(`  ${done.name} adopted from ${shown(file)}: ${done.address} (tx ${done.hash}, block ${done.block}), code matches the pinned manifest${done.wasConfirmed ? "" : "; the earlier run signed it and never saw it mined"}`);
    if (!done.wasConfirmed) keeper.confirmed(done);
  }
  return read;
}

// A creation an earlier run signed and the chain has no receipt for is settled first, from the
// saved bytes: nothing new is signed for that contract. The entry was read from a file this
// process did not write, and the run that wrote it may have stopped exactly because the file
// could not be made durable (the rename showed it, the directory sync failed). So the checkpoint
// is saved again, through the same writer, before those bytes are submitted or waited for; if
// that save fails, nothing is submitted. The rule for both stages: no eth_sendRawTransaction of a
// real deploy leaves this process unless this process, in this run, made the entry for exactly
// those bytes durable first.
async function settleOutstanding(url, outstanding, keeper, { stage, manifest, fresh }) {
  const { name, hash, nonce } = outstanding;
  const { recorded } = keeper;
  const resubmit = outstanding.action === "submit";
  console.log(resubmit
    ? `  ${name}: the chain never got ${hash} (nonce ${nonce} of ${outstanding.deployer} is unused and the node does not know the transaction); submitting the same signed bytes again`
    : `  ${name}: ${hash} is pending; waiting for it`);
  await recordThenSubmit(outstanding, { record: keeper.save, submit: resubmit ? (tx) => submitCreation(url, tx, { recorded }) : async () => null });
  const done = await awaitCreation(url, outstanding, { recorded });
  keeper.confirmed(done);
  console.log(`  ${name} created at ${done.address} (tx ${done.hash}, ${done.gasUsed} gas)`);
  await requirePinnedCode(url, stage.label(name), done.address, stage.specOf(manifest, name), { attempts: fresh ? 6 : 1 });
  return done;
}

// Create `names` from `key`, one after the other, and hold the code that landed to the manifest.
// Each creation is signed here, not by the node and not inside a send call: nonce, gas limit,
// fees and chain id are fixed first, the signed bytes and their hash exist before anything is
// submitted, and `keeper.signed` (how a real deploy writes its checkpoint) runs between the
// signature and the submission. `keeper.confirmed` runs as soon as the receipt is in, before
// anything else is checked or sent. `creationOf(name)` is asked when its turn comes, because a
// constructor may name a contract created just before.
async function createInOrder(url, key, names, { stage, manifest, creationOf, fresh, chainId, keeper = null }) {
  const provider = new JsonRpcProvider(url);
  const recorded = Boolean(keeper?.recorded);
  try {
    const wallet = new Wallet(key, provider);
    // The nonce is counted here, not asked for per transaction: the provider caches
    // eth_getTransactionCount for a moment, and a chain that mines at once (Anvil) answers the
    // second creation with the first one's nonce.
    let nonce = nextNonce(Number(BigInt(await rpc(url, "eth_getTransactionCount", [wallet.address, "pending"]))), keeper?.entries ?? [], wallet.address);
    const created = [];
    for (const name of names) {
      const data = creationOf(name);
      const gasLimit = ((await provider.estimateGas({ from: wallet.address, data })) * 13n) / 10n;
      const raw = await wallet.signTransaction(await wallet.populateTransaction({ data, gasLimit, nonce, chainId }));
      const signed = { name, deployer: wallet.address, nonce, hash: Transaction.from(raw).hash, raw };
      nonce++;
      await recordThenSubmit(signed, { record: keeper?.signed, submit: (tx) => submitCreation(url, tx, { recorded }) });
      const done = await awaitCreation(url, signed, { recorded });
      keeper?.confirmed(done);
      console.log(`  ${name} created at ${done.address} (tx ${done.hash}, ${done.gasUsed} gas)`);
      await requirePinnedCode(url, stage.label(name), done.address, stage.specOf(manifest, name), { attempts: fresh ? 6 : 1 });
      created.push(done);
    }
    return created;
  } finally {
    provider.destroy();
  }
}

const createLibraries = (url, key, manifest, artifacts, { fresh, chainId, keeper = null }) => createInOrder(url, key, artifacts.map(({ name }) => name), {
  stage: LIBRARY_STAGE, manifest, creationOf: (name) => artifacts.find((artifact) => artifact.name === name).creation, fresh, chainId, keeper,
});

const pairOf = (created) => Object.fromEntries(created.map(({ name, address }) => [name, address]));

async function deployLibraries({ opts, econ, lock, chainId, manifest, rpcUrls, netDir, econPath, launchApproval }) {
  const checkpointFile = libraryCheckpointPath(netDir);
  const auditFile = join(netDir, "libraries-deploy.json");
  const pinnedPair = libraryAddressesFor(manifest, chainId);
  if (pinnedPair && !entryAt(checkpointFile)) fail(`${shown(opts.manifestPath)} already pins the Poseidon libraries for chain ${chainId}; there is nothing to deploy`);
  // What an earlier run of this stage left behind, read before anything is built or asked.
  const checkpoint = readCheckpoint(checkpointFile, { network: opts.network, chainId, stage: LIBRARY_STAGE });
  // What the audit file says about a pair, from the creations as the chain has them.
  const auditOf = (created, deployer, note) => ({
    network: opts.network,
    chainId,
    deployedAt: new Date().toISOString(),
    commit: spawnSync("git", ["rev-parse", "HEAD"], { cwd: ROOT, encoding: "utf8", env: childEnv() }).stdout.trim(),
    economicsSha256: sha256File(econPath),
    economicsStatus: econ.status,
    artifactsLockSha256: sha256File(join(ROOT, "testdata/zk-artifacts.lock.json")),
    ceremonyStatus: lock.ceremony?.status ?? null,
    deployer,
    transactions: created.map(({ name, address, hash, block, gasUsed }) => ({ contract: name, address, hash, block, gasUsed: gasUsed.toString() })),
    ...(launchApproval ? { launchApprovalSha256: launchApproval.sha256 } : {}),
    ...(note ? { note } : {}),
  });
  // Whether an audit file already on disk records exactly these creations: a run that wrote it
  // and stopped before pinning the manifest. Then it is kept as it is, not written again.
  const auditRecords = (created) => {
    if (!existsSync(auditFile)) return false;
    let audit;
    try { audit = JSON.parse(readFileSync(auditFile, "utf8")); } catch { return false; }
    return isObject(audit) && audit.network === opts.network && audit.chainId === chainId && Array.isArray(audit.transactions) && audit.transactions.length === created.length
      && created.every(({ name, address, hash }, i) => audit.transactions[i]?.contract === name && audit.transactions[i]?.hash === hash && String(audit.transactions[i]?.address).toLowerCase() === address.toLowerCase());
  };
  if (pinnedPair) {
    // The manifest pins the pair and a checkpoint is still on disk: a run pinned the pair and
    // stopped before removing it. Nothing is deployed. The checkpoint is held to the chain and
    // to the pinned pair; if it agrees it is removed and the stage is done, if not it stays.
    const fork = opts.fork ? await startFork(rpcUrls[0]) : null;
    const url = fork ? fork.url : rpcUrls[0];
    try {
      await requireChain(url, chainId);
      const read = await adoptLibraryCheckpoint(checkpoint, { call: (method, params) => rpc(url, method, params), manifest });
      const disagreements = [
        ...read.problems,
        ...(read.outstanding ? [`${read.outstanding.name}: ${read.outstanding.hash} is signed and has no receipt`] : []),
        ...read.adopted.filter(({ name, address }) => address.toLowerCase() !== pinnedPair[name].toLowerCase()).map(({ name, address }) => `${name}: the checkpoint's creation is at ${address}, the manifest pins ${pinnedPair[name]}`),
        ...(read.problems.length === 0 && !read.outstanding && read.adopted.length < LIBRARY_NAMES.length ? [`the checkpoint holds ${read.adopted.map(({ name }) => name).join(", ")} only`] : []),
      ];
      if (disagreements.length) fail(`${shown(opts.manifestPath)} already pins the Poseidon libraries for chain ${chainId}, and ${shown(checkpointFile)} is still on disk and does not agree with that pair, so nothing was changed:\n  ${disagreements.join("\n  ")}`);
      if (fork) { console.log(`deploy-contracts: ${shown(opts.manifestPath)} already pins the Poseidon libraries for chain ${chainId} and ${shown(checkpointFile)} agrees with that pair; a fork run leaves both as they are`); return; }
      if (!auditRecords(read.adopted)) {
        writeFileAtomic(auditFile, JSON.stringify(auditOf(read.adopted, read.adopted[0].deployer, "written from libraries-checkpoint.json after the manifest already pinned the pair: the run that pinned it left no audit file"), null, 2) + "\n");
        console.log(`  wrote ${shown(auditFile)} from the checkpoint: the manifest pinned the pair and no audit file recorded it`);
      }
      rmSync(checkpointFile, { force: true });
      console.log(`deploy-contracts: ${shown(opts.manifestPath)} already pins the Poseidon libraries for chain ${chainId}. ${shown(checkpointFile)} was left over from the run that pinned them; it agrees with the pinned pair on chain and is removed. There is nothing to deploy`);
      return;
    } finally {
      fork?.stop();
    }
  }
  const artifacts = await libraryArtifacts(manifest);
  const fork = opts.fork ? await startFork(rpcUrls[0]) : null;
  const url = fork ? fork.url : rpcUrls[0];
  try {
    await requireChain(url, chainId);
    const keeper = keepCheckpoint(checkpointFile, { network: opts.network, chainId, stage: LIBRARY_STAGE, found: checkpoint, fork: Boolean(fork) });
    const { entries } = keeper;
    let adopted = [];
    let outstanding = null;
    if (checkpoint) {
      ({ adopted, outstanding } = await resumeCheckpoint(url, checkpointFile, checkpoint, keeper, { stage: LIBRARY_STAGE, chainId, manifest, creationOf: (name) => artifacts.find((artifact) => artifact.name === name)?.creation }));
    }
    const remaining = artifacts.filter(({ name }) => !entries.some((entry) => entry.name === name));
    const key = deployerKey(opts);
    const deployer = new Wallet(key).address;
    if (fork) await rpc(url, "anvil_setBalance", [deployer, "0x21e19e0c9bab2400000"]);
    else if (remaining.length) {
      const estimates = [];
      for (const { creation } of remaining) estimates.push(BigInt(await rpc(url, "eth_estimateGas", [{ from: deployer, data: creation }])));
      const [balanceWei, gasPriceWei] = [BigInt(await rpc(url, "eth_getBalance", [deployer, "latest"])), BigInt(await rpc(url, "eth_gasPrice"))];
      const creations = remaining.length === LIBRARY_NAMES.length
        ? "six creations (the two Poseidon libraries now, the four contracts after them)"
        : `five creations (${remaining.map(({ name }) => name).join(", ")} now, the four contracts after it)`;
      const short = gasGate({ balanceWei, gasPriceWei, gas: libraryDeployGas(estimates), creations });
      if (short) fail(short);
      console.log(`  deployer ${deployer} holds ${ethString(balanceWei)} ETH; gas price ${gasPriceWei} wei`);
    }
    console.log(`deploy-contracts: ${opts.network}: the Poseidon libraries on ${fork ? `an anvil fork of chain ${chainId}` : `chain ${chainId}`}`);
    if (outstanding) adopted = [...adopted, await settleOutstanding(url, outstanding, keeper, { stage: LIBRARY_STAGE, manifest, fresh: !fork })];
    const created = [...adopted, ...await createLibraries(url, key, manifest, remaining, { fresh: !fork, chainId, keeper })];
    console.log(`  both libraries match the pinned manifest; ${created.reduce((sum, { gasUsed }) => sum + gasUsed, 0n)} gas in total`);
    if (fork) { console.log("deploy-contracts: library fork rehearsal passed; nothing written"); return; }

    // Finalisation, in an order no crash can strand: the audit file, then the manifest pin, then
    // the checkpoint's removal, each file written whole. Stopped after the audit file, the next
    // run still has the checkpoint, verifies it again and pins the manifest. Stopped after the
    // pin, the next run finds the pin and the checkpoint, checks that they agree and removes the
    // checkpoint. The manifest is never pinned while no audit file records the pair.
    mkdirSync(netDir, { recursive: true });
    if (auditRecords(created)) {
      console.log(`  ${shown(auditFile)} already records these two creations (an earlier run wrote it and stopped before the manifest was pinned); it is kept as it is`);
    } else {
      const note = adopted.length ? `${adopted.map(({ name }) => name).join(" and ")} came from an earlier run of this stage that stopped; this run settled ${adopted.length === 1 ? "it" : "them"} from libraries-checkpoint.json${remaining.length ? " and signed only what remained" : " and signed nothing new"}` : null;
      writeFileAtomic(auditFile, JSON.stringify(auditOf(created, deployer, note), null, 2) + "\n");
    }
    writeFileAtomic(opts.manifestPath, manifestText(withLibraryAddresses(manifest, chainId, pairOf(created))));
    rmSync(checkpointFile, { force: true });
    console.log(`  wrote the chain ${chainId} pair into ${shown(opts.manifestPath)} and ${shown(auditFile)}; commit both before deploying the contracts`);
    if (opts.verify) await verifySources(chainId, created.map(({ name, address, hash }) => ({ name, address, hash, constructorArgs: null })), []);
  } finally {
    fork?.stop();
  }
}

// ---- the four contracts ---------------------------------------------------------------------

// The creation code of the four contracts, from a build made now with the chain's library pair
// linked in, and held to the manifest before a byte of it is sent. The manifest pins runtime code
// with links and immutables zeroed, so the links are compared with the pair on their own, and the
// creation code must carry exactly the runtime that was checked.
async function contractArtifacts(manifest, pair) {
  await forgeBuild(forgeLibraryArgs(pair));
  return Object.fromEntries(CREATED.map((name) => {
    const spec = CONTRACT_STAGE.specOf(manifest, name);
    const artifact = JSON.parse(readFileSync(join(OUT_DIR, spec.artifact), "utf8"));
    const problem = contractArtifactProblem(artifact, spec, pair);
    if (problem) fail(`${name}: the built artifact ${problem}. Nothing was signed or sent.`);
    return [name, artifact.bytecode.object.toLowerCase()];
  }));
}
export function contractArtifactProblem(artifact, spec, pair) {
  let runtime;
  try { runtime = normalizedRuntime(artifact?.deployedBytecode?.object, spec); } catch (error) { return error.message; }
  for (const [library, ranges] of Object.entries(spec.links || {})) {
    const address = String(pair[library]).slice(2).toLowerCase();
    if (!ranges.length || ranges.some(({ start, length }) => runtime.slice(start * 2, (start + length) * 2) !== address)) return `does not link ${library} at ${pair[library]}`;
  }
  const creation = artifact.bytecode?.object;
  if (typeof creation !== "string" || !/^0x([0-9a-f]{2})+$/i.test(creation)) return "has no fully linked creation bytecode";
  if (!creation.toLowerCase().includes(runtime)) return "has creation bytecode that does not carry its runtime";
  return null;
}

// Why a saved creation is not the one this run would sign, or null when it is, byte for byte.
export function contractMismatch(creation, { code, args, commit }) {
  const data = Transaction.from(creation.raw).data.toLowerCase();
  if (data === code + args.slice(2)) return null;
  if (data.startsWith(code)) return `transaction ${creation.hash} was signed with other constructor arguments than this run would use: economics.json is not the one it was signed under. Restore that file and run again`;
  return `transaction ${creation.hash} does not carry this build's creation code. Check out ${commit ? `commit ${commit}` : "the commit it was signed from"}, with the library pair and the Foundry version it was built with, and run again`;
}

// Create the four contracts, or finish what an earlier run started. Returns the creations in
// order and how many of them an earlier run had signed.
async function deployContracts({ opts, econ, chainId, manifest, pair, url, fork, key, checkpointFile, checkpoint, commit }) {
  const codes = await contractArtifacts(manifest, pair);
  const keeper = keepCheckpoint(checkpointFile, { network: opts.network, chainId, stage: CONTRACT_STAGE, found: checkpoint, fork: Boolean(fork), commit, economics: economicsDigest(econ) });
  const { entries } = keeper;
  const signedBefore = entries.length;
  const deployer = new Wallet(key).address;
  // One deploy is one deployer's: the audit file names one, and another key here is most likely
  // the wrong key. A fork signs with Anvil's key, whoever signed what it adopts.
  if (!fork && signedBefore && entries[0].deployer.toLowerCase() !== deployer.toLowerCase()) {
    fail(`${shown(checkpointFile)} holds creations signed by ${entries[0].deployer}, and the key given is ${deployer}'s. Run again with the key that started this deploy. Nothing was signed or sent.`);
  }
  const at = (name) => entries.find((entry) => entry.name === name).address;
  const creationWith = (address) => (name) => codes[name] + constructorArgs(name, econ, address).slice(2);
  const creationOf = creationWith(at);
  let adopted = [];
  let outstanding = null;
  if (checkpoint) {
    ({ adopted, outstanding } = await resumeCheckpoint(url, checkpointFile, checkpoint, keeper, {
      stage: CONTRACT_STAGE, chainId, manifest, creationOf,
      mismatch: (creation) => contractMismatch(creation, { code: codes[creation.name], args: constructorArgs(creation.name, econ, at), commit: checkpoint.commit }),
    }));
  }
  const remaining = CREATED.slice(signedBefore);
  const resubmitted = outstanding?.action === "submit" ? Transaction.from(outstanding.raw).gasLimit : 0n;
  if (!fork && (remaining.length || resubmitted)) {
    // The addresses the remaining creations will get, so what is estimated is what will be signed.
    const base = nextNonce(Number(BigInt(await rpc(url, "eth_getTransactionCount", [deployer, "pending"]))), entries, deployer);
    const planned = creationWith((name) => (remaining.includes(name) ? getCreateAddress({ from: deployer, nonce: base + remaining.indexOf(name) }) : at(name)));
    const estimates = [];
    for (const name of remaining) estimates.push(BigInt(await rpc(url, "eth_estimateGas", [{ from: deployer, data: planned(name) }])));
    const [balanceWei, gasPriceWei] = [BigInt(await rpc(url, "eth_getBalance", [deployer, "latest"])), BigInt(await rpc(url, "eth_gasPrice"))];
    const left = [...(resubmitted ? [outstanding.name] : []), ...remaining];
    const short = gasGate({ balanceWei, gasPriceWei, gas: contractDeployGas(estimates, { resubmitted }), ...(left.length < CREATED.length ? { creations: `the creations that are left (${left.join(", ")})` } : {}) });
    if (short) fail(short);
    console.log(`  deployer ${deployer} holds ${ethString(balanceWei)} ETH; gas price ${gasPriceWei} wei`);
  }
  if (outstanding) adopted = [...adopted, await settleOutstanding(url, outstanding, keeper, { stage: CONTRACT_STAGE, manifest, fresh: !fork })];
  const created = [...adopted, ...await createInOrder(url, key, remaining, { stage: CONTRACT_STAGE, manifest, creationOf, fresh: !fork, chainId, keeper })];
  console.log(`  the four contracts match the pinned manifest; ${created.reduce((sum, { gasUsed }) => sum + gasUsed, 0n)} gas in total`);
  return { created, signedBefore };
}

// Whether the network's record and audit file already describe the checkpoint's four creations:
// a run that wrote both and stopped before it removed the checkpoint.
export function deployIsRecorded(checkpoint, { record, audit }) {
  const { creations, chainId } = checkpoint;
  if (creations.length !== CREATED.length) return false;
  const same = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();
  const set = creations[CREATED.length - 1];
  const staked = record?.admission?.roots?.staked;
  return staked?.chainId === chainId && same(staked.contract, set.address) && same(staked.deployTx, set.hash)
    && audit?.chainId === chainId && Array.isArray(audit.transactions) && audit.transactions.length === creations.length
    && creations.every(({ name, hash, address }, i) => audit.transactions[i]?.contract === name && same(audit.transactions[i].hash, hash) && same(audit.transactions[i].address, address));
}

// Why a --broadcast with no unfinished deploy on disk may not create a set, or null when it may.
// `record` is the network's deployment.json, null when there is none. Once a deploy is recorded
// its checkpoint is gone, and the record it wrote is also what a redeploy builds on: without this
// the same command run again (after a kill during --verify, say) would pay for a second set.
// `redeploy` names the set to replace, not just the wish to, so it is used up by the deploy it
// allowed: from then on the record names the new set.
export function redeployProblem(record, redeploy) {
  const staked = record?.admission?.roots?.staked ?? null;
  if (staked === null) return redeploy === null ? null : `--redeploy ${redeploy} names a set to replace, and the network's record names no deployed set`;
  const current = `this network is already deployed: its record names the set ${staked.contract} (tx ${staked.deployTx})`;
  if (redeploy === null) return `${current}. If this is the command that deployed it, the deploy is complete and at most --verify was cut short. To create a new set in its place, pass --redeploy ${staked.contract}`;
  if (String(staked.contract).toLowerCase() === redeploy.toLowerCase()) return null;
  return `${current}, not ${redeploy}, which --redeploy says to replace. If this is the command that replaced ${redeploy}, that deploy is complete`;
}

// Why an unfinished deploy may not go on under these economics, or null when it may.
export function economicsProblem(checkpoint, econ) {
  const digest = economicsDigest(econ);
  if (checkpoint.economicsDigest === digest) return null;
  return `was started under other economics: economics.json now has digest ${digest}, the deploy was started under ${checkpoint.economicsDigest}. Restore the economics.json it was started under and run again`;
}
const jsonOrNull = (path) => { try { return JSON.parse(readFileSync(path, "utf8")); } catch { return null; } };

// ---- main ----------------------------------------------------------------------------------

function loadTemplate(opts, netDir) {
  const own = join(netDir, "deployment.json");
  if (opts.recordTemplate && existsSync(own)) fail(`${own} exists and is the record this deploy builds on; --record-template is for a network that has none yet`);
  const path = opts.recordTemplate ?? (existsSync(own) ? own : null);
  if (!path) fail(`network "${opts.network}" has no record to build on. Write ${own} as a pending record, or pass --record-template <file>; nothing is taken from another network's record`);
  let template;
  try { template = JSON.parse(readFileSync(path, "utf8")); } catch (error) { fail(`${path}: ${error.message}`); }
  const problems = templateProblems(template, opts.network);
  if (problems.length) fail(`${path} cannot be this network's record template:\n  ${problems.join("\n  ")}`);
  return template;
}

async function main() {
  let opts;
  try { opts = parseArgs(process.argv.slice(2)); } catch (error) { fail(error.message); }
  const netDir = join(opts.networkRoot, opts.network);
  const econPath = join(netDir, "economics.json");
  if (!existsSync(econPath)) fail(`${econPath} does not exist`);
  const econ = JSON.parse(readFileSync(econPath, "utf8"));
  const econErrors = validateEconomics(econ, opts.network);
  if (econErrors.length) fail(`economics.json is invalid:\n  ${econErrors.join("\n  ")}`);
  let chainId, rpcUrls;
  try { chainId = expectedChainId(opts, econ); rpcUrls = deployRpcUrls(opts, chainId); } catch (error) { fail(error.message); }
  const lock = JSON.parse(readFileSync(join(ROOT, "testdata/zk-artifacts.lock.json"), "utf8"));
  const gate = productionGate(opts, econ, lock, chainId);
  if (gate) fail(gate);
  if (opts.forkOut) {
    const misplaced = forkOutProblem(opts.forkOut, opts);
    if (misplaced) fail(misplaced);
  }
  // The launch approval, read only where it is needed: a real-value chain, a real broadcast. It
  // sits before the library branch and before the first RPC call of either stage.
  let launchApproval = null;
  if ((opts.broadcast || opts.fromBroadcast) && isRealValueChain(chainId)) {
    const approvalPath = join(netDir, "launch-approval.json");
    let approval;
    if (existsSync(approvalPath)) {
      try { approval = JSON.parse(readFileSync(approvalPath, "utf8")); } catch (error) { fail(`${shown(approvalPath)} is not JSON (${error.message}), so it approves nothing. Nothing was sent.`); }
    }
    const closed = launchGate(opts, chainId, approval, shown(approvalPath));
    if (closed) fail(closed);
    launchApproval = { sha256: sha256File(approvalPath) };
    console.log(`  launch approval: ${shown(approvalPath)} covers the ${launchStage(opts)} stage (${approval.decisionRef.trim()})`);
    // Shown, not enforced: how much outside verification a launch waits for is the owner's call.
    console.log(`  the ceremony's independent verifier statement is "${lock.ceremony?.independentVerifierStatement?.status ?? "not recorded"}" in testdata/zk-artifacts.lock.json`);
  }

  // Before the manifest, the checkpoints and the record are read, and never given back: the lock
  // goes with the process, on every way out. A fork writes nothing here and takes none.
  if (!opts.fork) {
    const { problem } = lockNetwork(netDir);
    if (problem) fail(`${shown(netDir)}: ${problem}. Nothing was sent.`);
  }
  const manifest = JSON.parse(readFileSync(opts.manifestPath, "utf8"));
  const manifestProblems = libraryAddressProblems(manifest);
  if (manifestProblems.length) fail(`${shown(opts.manifestPath)}: ${manifestProblems.join("; ")}`);
  if (opts.deployLibraries) return deployLibraries({ opts, econ, lock, chainId, manifest, rpcUrls, netDir, econPath, launchApproval });

  // What an earlier run of the contract stage left behind, before anything is asked of the chain.
  const checkpointFile = contractCheckpointPath(netDir);
  if (opts.fromBroadcast && entryAt(checkpointFile)) fail(`${shown(checkpointFile)} is on disk: a deploy of this network is not finished. Finish it with --broadcast, which adopts what is on chain; a broadcast file is not recorded over it. Nothing was written.`);
  let checkpoint = readCheckpoint(checkpointFile, { network: opts.network, chainId, stage: CONTRACT_STAGE });
  if (checkpoint && deployIsRecorded(checkpoint, { record: jsonOrNull(join(netDir, "deployment.json")), audit: jsonOrNull(join(netDir, "contracts-deploy.json")) })) {
    if (opts.fork) {
      console.log(`  ${shown(checkpointFile)} was left over from a deploy that is already recorded; a fork run leaves it and rehearses a new deploy`);
      checkpoint = null;
    } else {
      // Before the template is read: with the record written, the same command would be refused
      // for its --record-template, and one without it must not go on to a second set.
      await requireChain(rpcUrls[0], chainId);
      const read = await adoptContractCheckpoint(checkpoint, { call: (method, params) => rpc(rpcUrls[0], method, params), manifest });
      const disagreements = [...read.problems, ...(read.outstanding ? [`${read.outstanding.name}: ${read.outstanding.hash} is signed and has no receipt`] : [])];
      if (disagreements.length) fail(`${shown(checkpointFile)} is the checkpoint of the deploy that ${shown(join(netDir, "deployment.json"))} records, and it does not verify on chain ${chainId}, so nothing was changed:\n  ${disagreements.join("\n  ")}`);
      rmSync(checkpointFile, { force: true });
      console.log(`deploy-contracts: this deploy is already recorded in ${shown(join(netDir, "deployment.json"))}. ${shown(checkpointFile)} was left over from the run that wrote it; it agrees with the chain and is removed. Nothing was sent${opts.verify ? ", and --verify was not run" : ""}`);
      return;
    }
  }

  if (checkpoint) {
    const changed = economicsProblem(checkpoint, econ);
    if (changed) fail(`the deploy in ${shown(checkpointFile)} ${changed}. Nothing was signed or sent.`);
  } else if (opts.broadcast) {
    const deployed = redeployProblem(jsonOrNull(join(netDir, "deployment.json")), opts.redeploy);
    if (deployed) fail(`${deployed}. Nothing was sent.`);
  }

  const template = loadTemplate(opts, netDir);
  const gatewayRegistry = opts.gatewayRegistry || template.elder.gatewayRegistry;
  if (!/^0x[0-9a-fA-F]{40}$/.test(gatewayRegistry || "")) fail("no GatewayRegistry to record: pass --gateway-registry, or name it in the template's elder.gatewayRegistry");
  let recordRpcUrls;
  // With --fork-out the record names the fork itself. Its URL is known once the fork is up; until
  // then a loopback stand-in holds the place, and the one rule a loopback endpoint cannot meet
  // is left out of the shape check (forkRecordShapeErrors).
  try { recordRpcUrls = opts.forkOut ? ["http://127.0.0.1:1"] : recordRpcUrlsFor(opts, chainId, rpcUrls); } catch (error) { fail(error.message); }
  const draftErrors = draftRecordErrors(template, econ, { chainId, recordRpcUrls, gatewayRegistry }).filter((error) => !(opts.forkOut && FORK_ENDPOINT_FIELD.test(error.field)));
  if (draftErrors.length) fail(`the record this deploy would write is invalid, so nothing was sent: ${JSON.stringify(draftErrors)}${opts.recordRpcUrls ? "" : "\n  The record carries the deploy RPC unless --record-rpc-url names the public endpoints."}`);
  let pinnedLibraries = libraryAddressesFor(manifest, chainId);
  if (!pinnedLibraries && !opts.fork) fail(`${shown(opts.manifestPath)} pins no Poseidon libraries for chain ${chainId}. Deploy them first: --network ${opts.network} --deploy-libraries --broadcast`);
  // A fork of a chain without the libraries rehearses all six creations, so build them now.
  const libraryBuild = pinnedLibraries ? null : await libraryArtifacts(manifest);

  const fork = opts.fork ? await startFork(rpcUrls[0]) : null;
  const url = fork ? fork.url : rpcUrls[0];
  try {
    await requireChain(url, chainId);
    if (opts.forkOut) {
      // Every transaction of this run goes to `url`. Here that is the Anvil this process just
      // started on loopback, and the record written for the command names nothing else.
      if (!isLoopbackUrl(url)) fail(`the fork is at ${url}, which is not a loopback http URL; nothing was sent`);
      recordRpcUrls = [url];
    }
    // The endpoints the record will carry, asked now: nothing has been sent yet. On a fork they
    // are asked as well (by default they are the fork's source), so a rehearsal refuses what
    // the real run would refuse. A --fork-out record's one endpoint is the fork just checked.
    const endpointProblems = opts.forkOut ? [] : await recordEndpointProblems(recordRpcUrls, chainId);
    if (endpointProblems.length) fail(`the record this deploy would write names an RPC endpoint that cannot serve it, so nothing was sent:\n  ${endpointProblems.join("\n  ")}\n  ${opts.recordRpcUrls ? "--record-rpc-url names the endpoints the record carries: every one must answer on this network's chain." : "The record carries the deploy RPC unless --record-rpc-url names the public endpoints."}`);
    console.log(opts.forkOut ? `  the record will name the fork itself, ${url} (chain id ${chainId})` : `  the record's ${recordRpcUrls.length === 1 ? "endpoint answers" : `${recordRpcUrls.length} endpoints answer`} with chain id ${chainId}`);
    // The registry is reused, never deployed here, and the record will point every Elder at it:
    // an address with no code on this chain (another chain's registry, a typo) is refused now.
    const registryCode = await rpc(url, "eth_getCode", [gatewayRegistry, "latest"]);
    if (!registryCode || registryCode === "0x") fail(`GatewayRegistry ${gatewayRegistry} has no code on chain ${chainId}`);
    // With stake admission the Elder's one read of the registry is made here first, before the
    // staking deployment is sent. With open admission the Elder never reads it.
    if (template.elder.admission === "stake") {
      const notARegistry = await gatewayRegistryProblem(gatewayRegistry, { call: (method, params) => rpc(url, method, params) });
      if (notARegistry) fail(`${notARegistry}. The template's Elder admission is "stake" and the Elder admits operators by this call, so this address cannot be the record's registry on chain ${chainId}. Nothing was sent.`);
      console.log(`  registry ${gatewayRegistry} answers isStaked(address) as the Elder reads it`);
    } else {
      console.log(`  Elder admission is "${template.elder.admission}": registry ${gatewayRegistry} has code; its interface is not checked`);
    }
    for (const [name, address] of Object.entries(pinnedLibraries ?? {})) await requirePinnedCode(url, LIBRARY_STAGE.label(name), address, manifest.libraries[name]);
    const key = opts.fromBroadcast ? null : deployerKey(opts);
    if (fork) await rpc(url, "anvil_setBalance", [new Wallet(key).address, "0x21e19e0c9bab2400000"]);

    console.log(`deploy-contracts: ${opts.network} (${econ.status} economics) on ${fork ? `an anvil fork of chain ${chainId}` : `chain ${chainId}`}${opts.fromBroadcast ? `, recording ${opts.fromBroadcast} (nothing is sent)` : ""}`);
    for (const tier of econ.tiers) console.log(`  tier ${tier.limit}: ${tier.bondWei} wei`);
    console.log(`  unbonding ${econ.unbondingSeconds}s, slash bounty 1/${econ.slash.rewardDivisor}, registry ${gatewayRegistry}`);
    if (!pinnedLibraries) {
      console.log(`  no Poseidon libraries are pinned for chain ${chainId}: creating them on the fork first (rehearsal only)`);
      pinnedLibraries = pairOf(await createLibraries(url, key, manifest, libraryBuild, { fresh: false, chainId }));
    }
    const libs = forgeLibraryArgs(pinnedLibraries);

    const commit = spawnSync("git", ["rev-parse", "HEAD"], { cwd: ROOT, encoding: "utf8", env: childEnv() }).stdout.trim();
    let created;
    let sentAt = null;
    let note = null;
    if (opts.fromBroadcast) {
      let run;
      try { run = JSON.parse(readFileSync(opts.fromBroadcast, "utf8")); deployedFromBroadcast(run, chainId); } catch (error) { fail(`${opts.fromBroadcast}: ${error.message}`); }
      created = run.transactions.filter((tx) => tx.transactionType === "CREATE").map((tx) => ({ name: tx.contractName, address: getAddress(tx.contractAddress), hash: tx.hash, deployer: tx.transaction?.from ?? null }));
      const setTx = created.find(({ name }) => name === "StakedReputationSet");
      // A pooled public RPC can answer a receipt with null; ask again, then fall back to the
      // receipt forge itself waited for, so a deployed set never ends without its record.
      let receipt = null;
      for (let attempt = 0; attempt < 4 && !receipt; attempt++) receipt = await rpc(url, "eth_getTransactionReceipt", [setTx.hash]).catch(() => null);
      receipt ??= run.receipts.find((r) => r.transactionHash === setTx.hash);
      setTx.block = Number(BigInt(receipt.blockNumber));
      if (Number.isFinite(run.timestamp)) sentAt = run.timestamp;
      note = "recorded with --from-broadcast: the creations were already on chain, sent by forge script, and this run sent nothing";
    } else {
      const deploy = await deployContracts({ opts, econ, chainId, manifest, pair: pinnedLibraries, url, fork, key, checkpointFile, checkpoint, commit: commit || null });
      created = deploy.created;
      if (deploy.signedBefore) note = `${created.slice(0, deploy.signedBefore).map(({ name }) => name).join(", ")} came from an earlier run of this deploy that stopped; this run settled ${deploy.signedBefore === 1 ? "it" : "them"} from contracts-checkpoint.json and signed ${deploy.signedBefore < CREATED.length ? "only what remained" : "nothing new"}`;
    }
    const byName = Object.fromEntries(created.map((creation) => [creation.name, creation]));
    const set = byName.StakedReputationSet;

    const staked = stakedRoot(econ, {
      chainId, recordRpcUrls, contract: set.address, deployTx: set.hash,
      deployBlock: set.block, hasher: byName.RateCommitmentHasher.address, withdrawVerifier: byName.WithdrawVerifier.address,
    });
    const version = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")).version;
    const record = withEconomicsFlags(buildRecord(template, { staked, gatewayRegistry, commit, version }), econ);

    const shape = opts.forkOut ? forkRecordShapeErrors(record) : recordShapeErrors(record);
    if (shape.length) fail(`record is invalid: ${JSON.stringify(shape)}`);
    // A pooled public RPC can serve state from before the creations for a few seconds (the
    // 2026-10-05 production deploy read "no deployed bytecode" one block after the set was mined).
    let onchain;
    for (let attempt = 0; ; attempt++) {
      onchain = await validatePublicStakeOnchain(record, { rpcUrl: url, bytecodeManifest: manifest });
      if (onchain.ok || fork || attempt >= 5) break;
      await new Promise((resolve) => setTimeout(resolve, 6000));
    }
    const recover = (extra = "") => (fork ? "" : `\n  The creations are on chain and no record was written. ${opts.fromBroadcast ? "Do not deploy again: run this command again" : `They are in ${shown(checkpointFile)}, so nothing is paid twice: run the same command again`}${extra}.`);
    if (!onchain.ok) fail(`read-back failed: ${JSON.stringify(onchain.errors)}${recover()}`);
    console.log(`  read back OK: ${staked.contract} (block ${staked.deployBlock}), bytecode matches the pinned manifest`);
    // The same read through every endpoint the record names, before the record exists. A fork's
    // creations are on the fork only and a fork writes no record, so there is nothing to ask.
    if (!fork) {
      const disagree = await recordEndpointReadBack(record, recordRpcUrls, { bytecodeManifest: manifest, alreadyReadThrough: url });
      if (disagree.length) fail(`read-back through the record's own endpoints failed:\n  ${disagree.join("\n  ")}${recover(`, with --record-rpc-url naming endpoints that serve this deploy on chain ${chainId}`)}`);
      console.log(`  read back OK through the record's ${recordRpcUrls.length === 1 ? "endpoint" : `${recordRpcUrls.length} endpoints`}`);
    }

    const audit = {
      network: opts.network,
      chainId,
      deployedAt: new Date(sentAt ?? Date.now()).toISOString(),
      commit,
      economicsSha256: sha256File(econPath),
      economicsStatus: econ.status,
      artifactsLockSha256: sha256File(join(ROOT, "testdata/zk-artifacts.lock.json")),
      artifactsTrust: lock.trust ?? null,
      ceremonyStatus: lock.ceremony?.status ?? null,
      deployer: created[0].deployer,
      transactions: created.map(({ name, address, hash }) => ({ contract: name, address, hash })),
      ...(launchApproval ? { launchApprovalSha256: launchApproval.sha256 } : {}),
      ...(note ? { note } : {}),
    };

    if (fork) {
      console.log("  fork rehearsal: running the staking smoke (register -> exit -> 24 h -> withdraw -> slash)");
      const smoke = spawnSync(process.execPath, [join(ROOT, "scripts/smoke-staking.mjs"), "--rpc-url", url, "--contract", staked.contract, "--warp", "--key", ANVIL_KEY_0], { cwd: ROOT, env: childEnv(), encoding: "utf8", stdio: "inherit", timeout: 900_000 });
      if (smoke.status !== 0) fail("staking smoke failed on the fork");
      console.log("deploy-contracts: fork rehearsal passed; nothing written under network/");
      if (!opts.forkOut) return;
      // Keep the fork up for the caller's command. What a real deploy would have written under
      // network/ goes to the caller's directory instead, pointed at the fork.
      const forkRecord = forkRecordOf(record, { forkUrl: url });
      const recordPath = join(opts.forkOut, "deployment.json");
      const auditPath = join(opts.forkOut, "contracts-deploy.json");
      const librariesPath = join(opts.forkOut, "libraries.json");
      // Asked again here, minutes after the first time and right before the writes: once before
      // the directory is made (nothing is created through a link that appeared meanwhile) and
      // once after, of the directory as it now is.
      const before = forkOutProblem(opts.forkOut, opts);
      if (before) fail(before);
      mkdirSync(opts.forkOut, { recursive: true });
      const moved = forkOutProblem(opts.forkOut, opts);
      if (moved) fail(moved);
      // No file is written through a name that is already there. Each goes to a new temp file
      // in this directory, opened exclusively, and is renamed over its name: the rename
      // replaces the directory entry, so a file from an earlier run, a symbolic link or a hard
      // link at that name is replaced and whatever it pointed at is left as it was.
      writeFileAtomic(recordPath, JSON.stringify(forkRecord, null, 2) + "\n");
      writeFileAtomic(auditPath, JSON.stringify({ ...audit, network: forkRecord.network, fork: { rpcUrl: url } }, null, 2) + "\n");
      writeFileAtomic(librariesPath, JSON.stringify({ chainId, libraries: pinnedLibraries, note: "the Poseidon libraries the fork's contracts are linked against; the bytecode manifest was not changed" }, null, 2) + "\n");
      console.log(`  wrote the ${forkRecord.network} record, contracts-deploy.json and libraries.json into ${opts.forkOut}`);
      console.log(`deploy-contracts: the fork stays up at ${url} (chain ${chainId}) for: ${opts.forkCommand.join(" ")}`);
      // Not spawnSync: this process must stay able to take a signal while the command runs,
      // or the fork would outlive it. The command gets a built environment, not this one.
      const command = await new Promise((done) => {
        const child = spawn(opts.forkCommand[0], opts.forkCommand.slice(1), {
          stdio: "inherit",
          env: forkCommandEnv(childEnv(), { passed: opts.forkEnv, dir: opts.forkOut, recordPath, url, chainId }),
        });
        fork.child = child;
        child.once("error", (error) => done({ error }));
        child.once("exit", (status, signal) => done({ status, signal }));
      });
      fork.child = null;
      if (command.error) fail(`could not run ${opts.forkCommand[0]}: ${command.error.message}`);
      console.log(`deploy-contracts: the command ended (${command.signal ? `signal ${command.signal}` : `exit ${command.status}`}); stopping the fork`);
      process.exitCode = command.status ?? 1;
      return;
    }

    // The audit file, then the record, then the checkpoint's removal, each file written whole.
    // Stopped before the record, the next run adopts the four creations and writes both again.
    // Stopped after it, the next run finds the deploy recorded and only removes the checkpoint.
    mkdirSync(netDir, { recursive: true });
    writeFileAtomic(join(netDir, "contracts-deploy.json"), JSON.stringify(audit, null, 2) + "\n");
    writeFileAtomic(join(netDir, "deployment.json"), JSON.stringify(record, null, 2) + "\n");
    rmSync(checkpointFile, { force: true });
    console.log(`  wrote ${shown(join(netDir, "deployment.json"))} and contracts-deploy.json`);
    if (opts.verify) await verifySources(chainId, verifyTargets(audit, econ), libs);
  } finally {
    fork?.stop();
  }
}

function verifyTargets(audit, econ) {
  const at = (name) => audit.transactions.find((tx) => tx.contract === name).address;
  return audit.transactions.filter(({ contract }) => CREATED.includes(contract)).map(({ contract: name, address, hash }) => {
    const args = constructorArgs(name, econ, at);
    return { name, address, hash, constructorArgs: args === "0x" ? null : args };
  });
}

// forge takes a chain id for --chain, so nothing here names a chain.
async function verifySources(chainId, targets, libs) {
  const verifiers = [["sourcify", []]];
  if (process.env.ETHERSCAN_API_KEY) verifiers.push(["etherscan", ["--etherscan-api-key", process.env.ETHERSCAN_API_KEY]]);
  else console.log("  ETHERSCAN_API_KEY unset: Etherscan verification skipped (Sourcify only)");
  for (const [verifier, extraArgs] of verifiers) {
    for (const { name, address, hash, constructorArgs } of targets) {
      if (verifier === "sourcify") {
        const result = await verifyOnSourcify(name, address, hash, libs, chainId).catch((error) => `FAILED\n${error.message}`);
        console.log(`  sourcify ${name} ${address}: ${result}`);
        continue;
      }
      const r = spawnSync("forge", ["verify-contract", address, `contracts/${name}.sol:${name}`, "--chain", String(chainId), "--verifier", verifier, "--watch", ...libs, ...(constructorArgs ? ["--constructor-args", constructorArgs] : []), ...extraArgs], { cwd: ROOT, env: childEnv(), encoding: "utf8", timeout: 600_000 });
      console.log(`  ${verifier} ${name} ${address}: ${r.status === 0 ? "verified" : "FAILED\n" + (r.stdout || "") + (r.stderr || "")}`);
    }
  }
}

// Sourcify retired the v1 /verify endpoint that `forge verify-contract --verifier sourcify` (1.3.x)
// posts to, so submit forge's standard JSON input to the v2 API and poll the job. Sourcify reads the
// constructor arguments from the creation transaction.
const SOURCIFY = "https://sourcify.dev/server";
export function sourcifyVerifyUrl(chainId, address) {
  if (!stakeProfileAllowsChain(PROFILE, chainId)) throw new Error(`chain id ${JSON.stringify(chainId)} is not allowed for ${PROFILE}`);
  return `${SOURCIFY}/v2/verify/${chainId}/${address}`;
}
export async function verifyOnSourcify(name, address, creationTransactionHash, libs, chainId) {
  const url = sourcifyVerifyUrl(chainId, address);
  const input = spawnSync("forge", ["verify-contract", address, `contracts/${name}.sol:${name}`, "--chain", String(chainId), ...libs, "--show-standard-json-input"], { cwd: ROOT, env: childEnv(), encoding: "utf8", maxBuffer: 64 << 20 });
  if (input.status !== 0) throw new Error(input.stderr || "forge --show-standard-json-input failed");
  const artifact = JSON.parse(readFileSync(join(OUT_DIR, `${name}.sol`, `${name}.json`), "utf8"));
  const response = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      stdJsonInput: JSON.parse(input.stdout),
      compilerVersion: artifact.metadata.compiler.version,
      contractIdentifier: `contracts/${name}.sol:${name}`,
      ...(creationTransactionHash ? { creationTransactionHash } : {}),
    }),
  });
  const submitted = await response.json();
  if (response.status === 409) return "verified (already on Sourcify)";
  if (!response.ok) throw new Error(`${response.status} ${submitted.message || JSON.stringify(submitted)}`);
  for (let attempt = 0; attempt < 60; attempt++) {
    await new Promise((resolve) => setTimeout(resolve, 5000));
    const job = await (await fetch(`${SOURCIFY}/v2/verify/${submitted.verificationId}`)).json();
    if (!job.isJobCompleted) continue;
    if (job.error) throw new Error(job.error.message || JSON.stringify(job.error));
    return `verified (${job.contract.creationMatch || job.contract.runtimeMatch})`;
  }
  throw new Error(`Sourcify job ${submitted.verificationId} did not finish in 5 minutes`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => fail(error.stack || error.message));
}

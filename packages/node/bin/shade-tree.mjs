#!/usr/bin/env node
// shade-tree — one entrypoint for ShadeNet.
//
// Every subcommand is a thin router: it maps clean --flags onto the SHADE_TREE_* environment the
// underlying module already reads (so flags and env vars stay in one-to-one sync and either
// works), then runs that module as a child so its own main() and lifecycle are unchanged.
//
//   shade-tree <command> [--flags] [args]
//
// Run `shade-tree help` for the command list, or `shade-tree <command> --help` for a command's flags.

import { spawn } from "node:child_process";
import { createConnection } from "node:net";
import { fileURLToPath } from "node:url";
import { delimiter, dirname, join, sep } from "node:path";
import { existsSync, readFileSync, statSync } from "node:fs";
import { validateConfig, formatErrors } from "../lib/config.mjs";
import { applyClientNetworkEnv, applyNetworkEnv, isNetworkName, loadNetworkRecords, networkDir, validateDeploymentRecord, DEFAULT_CLIENT_NETWORK } from "../lib/network-record.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "../../..");
const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
const DEFAULT_NO_PROXY = ["127.0.0.1", "localhost", "::1", "host.docker.internal"];
// What the Elder's `str::trim` removes: the Unicode White_Space property. JavaScript's trim()
// differs at two code points (it keeps U+0085 and strips U+FEFF), so a value the Elder reads is
// never judged blank, or trimmed, with trim() here.
const WHITE_SPACE_ONLY = /^\p{White_Space}*$/u;
const WHITE_SPACE_ENDS = /^\p{White_Space}+|\p{White_Space}+$/gu;

// flag -> SHADE_TREE_ env var. A flag is valid for any command; it simply sets env, which is
// harmless where unused, and keeps the surface small and uniform.
const FLAG_ENV = {
  // global
  network: "SHADE_TREE_NETWORK",
  "rpc-url": "SHADE_TREE_RPC_URL",
  "tor-host": "SHADE_TREE_TOR_HOST",
  "tor-port": "SHADE_TREE_TOR_PORT",
  "epoch-seconds": "SHADE_TREE_EPOCH_SECONDS",
  "log-level": "SHADE_TREE_LOG_LEVEL",
  "log-format": "SHADE_TREE_LOG_FORMAT",
  "metrics-port": "SHADE_TREE_METRICS_PORT",
  "heartbeat-metrics-port": "SHADE_TREE_HEARTBEAT_METRICS_PORT",
  // bootnode
  port: "SHADE_TREE_BOOTNODE_PORT",
  admission: "SHADE_TREE_BOOTNODE_ADMISSION",
  ttl: "SHADE_TREE_BOOTNODE_TTL",
  "signer-key": "SHADE_TREE_BOOTNODE_SIGNER_KEY",
  "stake-mode": "SHADE_TREE_STAKE_MODE",
  "gateway-registry": "SHADE_TREE_GATEWAY_REGISTRY",
  "stake-allowlist": "SHADE_TREE_STAKE_ALLOWLIST",
  // gateway
  "gateway-port": "SHADE_TREE_GATEWAY_PORT",
  "group-contract": "SHADE_TREE_GROUP_CONTRACT",
  "root-provider": "SHADE_TREE_ROOT_PROVIDER",
  "slash-key": "SHADE_TREE_SLASH_KEY",
  "slash-contract": "SHADE_TREE_SLASH_CONTRACT",
  // client
  secret: "SHADE_TREE_SECRET",
  onion: "SHADE_TREE_ONION",
  bootnode: "SHADE_TREE_BOOTNODE_ONION",
  directory: "SHADE_TREE_DIRECTORY",
  "dir-signer": "SHADE_TREE_DIR_SIGNER",
  "directory-refresh-ms": "SHADE_TREE_DIRECTORY_REFRESH_MS",
  "rotation-spread": "SHADE_TREE_ROTATION_SPREAD",
  "shim-port": "SHADE_TREE_SHIM_PORT",
  // gateway announce / heartbeat
  identity: "SHADE_TREE_GW_IDENTITY",
  weight: "SHADE_TREE_GW_WEIGHT",
  interval: "SHADE_TREE_BOOTNODE_HEARTBEAT",
  "operator-key": "SHADE_TREE_GW_OPERATOR_KEY",
  operator: "SHADE_TREE_GW_OPERATOR",
  "operator-sig": "SHADE_TREE_GW_OPERATOR_SIG",
  "register-key": "SHADE_TREE_REGISTER_KEY",
  bond: "SHADE_TREE_BOND",
  // tiers / paid access (T-FEAT-7): the member's tier limit is read from SHADE_TREE_LIMIT by client,
  // identity and register-member alike, so `--limit` maps to it for every command.
  limit: "SHADE_TREE_LIMIT",
  "paid-access-contract": "SHADE_TREE_PAID_ACCESS_CONTRACT",
  roots: "SHADE_TREE_ROOTS",           // DEPRECATED alias of --admit (T-FEAT-9)
  // admission policy + payment rails (T-FEAT-9, docs/adr/0008)
  admit: "SHADE_TREE_ADMIT",                     // gateway: invited[,staked][,paid] (default invited = max-anon)
  "pay-protocols": "SHADE_TREE_PAY_PROTOCOLS",   // registrar / bootnode advert: x402,mpp subset
  "leaf-source": "SHADE_TREE_LEAF_SOURCE",       // client: auto|invited|staked|paid
  "max-anon": "SHADE_TREE_MAX_ANON",             // client: only invited-only gateways (bare flag => "true")
};

// command -> { script, help }. `long` marks a durable service (just for the help hint).
const COMMANDS = {
  run:               { help: "run an agent with process-scoped ShadeNet routing: shade-tree run [--proxy http://127.0.0.1:8888] -- <command> [args]" },
  drain:             { help: "operator: shade-tree-node drain on|off|status [--wait] -- announce a planned stop (clients route around this node), then restart or stop it" },
  keygen:            { script: "packages/node/bootnode/keygen.mjs",       help: "mint an onion identity (refuses overwrite): shade-tree-node keygen <hsDir> [--label name] [--force]" },
  elder:             { binary: "run", bin: "shadenet-elder",             help: "run the Elder Tree, which signs the canopy directory (the Rust shadenet-elder)", long: true },
  bootnode:          { binary: "run", bin: "shadenet-elder",             help: "legacy alias for `elder`", long: true },
  heartbeat:         { retired: "the Rust node announces itself to every Elder Tree from inside `shade-tree-node node` (`shadenet-node run`, ADR 0014); set SHADE_TREE_BOOTNODE_ONIONS on the node", help: "retired: the node announces itself (see `node`)" },
  join:              { script: "group/join.mjs",            help: "guided front door: `shade-tree-node join [member]` or `shade-tree-node join node`; make an identity + print the next commands (`gateway` remains an alias)" },
  enroll:            { script: "group/enroll.mjs",          help: "generate a member identity + print its secret/commitment" },
  identity:          { script: "group/identity.mjs",         help: "export the Rust client's --identity file {identitySecret, leaf} from your secret: shade-tree identity [--out <path>] [--secret-file <path>] (secret: --secret-file | SHADE_TREE_SECRET | ./.secret)" },
  "register-member": { script: "group/register-onchain.mjs", help: "stake a member identity into StakedReputationSet: shade-tree-node register-member <identity-commitment> [--limit N] [--funding-key <path>] [--wait-timeout <s>] (current Sepolia default: 8; no SHADE_TREE_REGISTER_KEY: pays from its own funding wallet and prints the address + amount to send)" },
  pay:               { script: "group/pay.mjs",              help: "BUY a membership leaf over HTTP 402 (x402 or MPP; stablecoin, no gas): shade-tree-node pay --bootnode <onion> --limit 8|32 [--protocol x402|mpp] [--key-file <buyer-key>] [--dry-run]" },
  leaves:            { script: "group/leaves.mjs",           help: "export an on-chain set's ordered leaves as a members.json for the Rust client: shade-tree leaves --contract 0x.. [--out members.json]" },
  "register-gateway":{ script: "group/register-gateway.mjs", help: "stake a gateway operator bond into GatewayRegistry" },
  // exit/withdraw/status share one script (group/exit-gateway.mjs); `prepend` selects the mode.
  "exit-gateway":    { script: "group/exit-gateway.mjs", prepend: ["exit"],     help: "start the GatewayRegistry unbonding clock for this operator (leave the active set; stay slashable for UNBONDING): shade-tree-node exit-gateway [--dry-run]" },
  "withdraw-gateway":{ script: "group/exit-gateway.mjs", prepend: ["withdraw"], help: "after UNBONDING, reclaim the gateway bond: shade-tree-node withdraw-gateway [--recipient 0x..] [--dry-run]" },
  "gateway-status":  { script: "group/exit-gateway.mjs", prepend: ["status"],   help: "read-only: this operator's GatewayRegistry stake state (staked / exiting / withdrawableAt): shade-tree-node gateway-status [--operator 0x..]" },
  "sign-directory":  { script: "group/sign-directory.mjs",  help: "sign a static fleet directory (offline discovery)" },
  node:              { binary: "run", bin: "shadenet-node",              help: "run a proof-gated Shade Tree egress node (the Rust shadenet-node)", long: true },
  gateway:           { binary: "run", bin: "shadenet-node",              help: "legacy alias for `node`", long: true },
  proxy:             { script: "packages/node/client/shim.mjs",           help: "run the local HTTP-CONNECT proxy", long: true },
  client:            { script: "packages/node/client/shim.mjs",           help: "legacy alias for `proxy`", long: true },
  shim:              { script: "packages/node/client/shim.mjs",           help: "legacy alias for `proxy`", long: true },
  doctor:            { script: "scripts/doctor.mjs",        help: "check the local setup (node, tor, keys, deps) and the Ethereum RPC in use" },
  // backup/restore share one script (scripts/backup.mjs); `prepend` selects the mode. The
  // passphrase is passed only via SHADE_TREE_BACKUP_PASSPHRASE (never on argv), inherited into the child.
  backup:            { script: "scripts/backup.mjs", prepend: ["backup"],  help: "encrypt & back up secret key material (onion seeds + signer key): shade-tree-node backup <srcDir> <outFile> (SHADE_TREE_BACKUP_PASSPHRASE)" },
  restore:           { script: "scripts/backup.mjs", prepend: ["restore"], help: "restore an encrypted key backup: shade-tree-node restore <inFile> <destDir> [--force] (SHADE_TREE_BACKUP_PASSPHRASE)" },
  "record-deploy":   { script: "scripts/record-deploy.mjs", help: "record a broadcast contract deploy into network/<name>/contracts.json: shade-tree-node record-deploy --network <name> --from-broadcast <run-latest.json>" },
};

// command -> config ROLE (packages/node/lib/config.mjs). Before spawning a service we validate the effective
// SHADE_TREE_* env for its role and fail fast on a misconfig, instead of surfacing an opaque crash deep
// inside Tor/RPC/crypto. Only commands whose role's required vars genuinely apply are listed:
//   - client/shim share the client role (SHADE_TREE_SECRET + a discovery source are the real needs).
//   - register-member maps to member-enroll (the on-chain member registration vars).
// Deliberately NOT validated (skipped): keygen/enroll/join/sign-directory/doctor read no service
// config, and register-gateway has no role whose required vars map cleanly (its bond/registry/
// register-key inputs don't match any ROLE_SPEC), so we do not guess — it spawns unvalidated.
const COMMAND_ROLE = {
  elder: "bootnode",
  bootnode: "bootnode",
  node: "gateway",
  gateway: "gateway",
  proxy: "client",
  client: "client",
  shim: "client",
  "register-member": "member-enroll",
};

// Flags whose meaning depends on the command's role. `--identity` is the node's onion identity
// for node commands (FLAG_ENV above) and, for the proxy, the member's identity file: the one
// `shadenet init` writes and the Rust client takes as `--identity` (#251).
const CLIENT_FLAG_ENV = {
  identity: "SHADE_TREE_IDENTITY",
};

function parse(argv, keepRpc = false) {
  const flags = {}, positionals = [], rpcArgs = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (keepRpc && (a === "--rpc-url" || a.startsWith("--rpc-url="))) {
      const value = a === "--rpc-url" ? (argv[i + 1] !== undefined && !argv[i + 1].startsWith("--") ? argv[++i] : "") : a.slice(10);
      rpcArgs.push(`--rpc-url=${value}`);
      continue;
    }
    if (a === "--help" || a === "-h") { flags.help = true; continue; }
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      if (eq !== -1) { flags[a.slice(2, eq)] = a.slice(eq + 1); }
      else if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) { flags[a.slice(2)] = argv[++i]; }
      else { flags[a.slice(2)] = "true"; }
    } else positionals.push(a);
  }
  return { flags, positionals, rpcArgs };
}

function topHelp() {
  console.log(`shade-tree ${pkg.version}: ShadeNet\n`);
  console.log("usage: shade-tree <command> [--flags] [args]\n");
  const order = ["run", "proxy", "node", "elder", "join", "keygen", "heartbeat", "enroll", "identity", "register-member", "pay", "leaves", "register-gateway", "exit-gateway", "withdraw-gateway", "gateway-status", "sign-directory", "doctor", "drain", "backup", "restore", "record-deploy", "client", "shim", "gateway", "bootnode"];
  for (const name of order) console.log(`  ${name.padEnd(18)}${COMMANDS[name].help}`);
  console.log(`\ncommon flags: --bootnode <onion> --secret <hex> --port N --admission open|stake --stake-mode onchain|mock`);
  console.log(`operator output: --log-level debug|info|warn|error|off --log-format auto|pretty|text|json --metrics-port N --banner|--no-banner --quiet`);
  console.log(`admission (T-FEAT-9): node --admit invited[,staked][,paid] (default invited); proxy --leaf-source auto|invited|staked|paid, --max-anon`);
  console.log(`every --flag maps to an SHADE_TREE_* env var (see docs/CLI.md); flags override the environment.`);
  console.log(`--network <name> (SHADE_TREE_NETWORK) fills unset vars from network/<name> records; clients default to ${DEFAULT_CLIENT_NETWORK}.`);
}

function runHelp() {
  console.log(`shade-tree run: start one command with scoped HTTP(S) proxy settings\n`);
  console.log("usage: shade-tree run [--proxy URL] [--no-proxy HOSTS] [--check-timeout-ms N] -- <command> [args]");
  console.log("\nThe local proxy is checked before launch. If it is unavailable, the command is not run.");
  console.log("Only the child receives proxy variables; the current shell and unrelated services are unchanged.");
  console.log("Proxy credentials and other inherited SHADE_TREE_* settings are stripped from the child.");
  console.log("Uppercase and lowercase HTTP(S)/WSS proxy variables are set; inherited ALL_PROXY is removed.");
  console.log("Loopback services bypass the proxy. Add other agent-local hosts with --no-proxy.");
  console.log("Software that ignores standard proxy environment variables is not routed by this wrapper.");
}

function proxyHelp(command = "proxy") {
  console.log(`shade-tree ${command}: run the loopback HTTP-CONNECT Proxy for one or more local agents\n`);
  console.log("usage: shade-tree proxy [--bootnode ONION --dir-signer HEX] [--limit N] [--tor-port N]");
  console.log("   or: shade-tree proxy --onion NODE_ONION [--limit N] [--tor-port N]\n");
  console.log("Load the member secret without putting it in shell history or process arguments:");
  console.log("  read -s SHADE_TREE_SECRET && export SHADE_TREE_SECRET");
  console.log("or use the identity file `shadenet init` wrote (the tier comes from the file):");
  console.log("  shade-tree proxy --identity ~/.config/shadenet/identity.json\n");
  console.log("The bundled Sepolia profile uses public staked tier 1; invited/alternate profiles also set");
  console.log("SHADE_TREE_MEMBERS_FILE and their exact tier. Start Tor first, then route one child with:");
  console.log("  shade-tree run -- your-agent\n");
  console.log(`Discovery defaults to the bundled current v4 ${DEFAULT_CLIENT_NETWORK} Elder and refreshes its signed Canopy about every five minutes.`);
  console.log("An explicit --bootnode/--dir-signer, --directory/--dir-signer, or --onion overrides discovery.");
  console.log("New tunnels rotate smoothly across healthy weighted gateways by default; --no-rotation-spread restores weighted-random first picks.");
  console.log("The bundled staking contract/RPC/tier/rate policy need no flags; alternate canopies do.");
  console.log("Guide: https://github.com/dmarzzz/shade-tree-node/blob/main/docs/AGENT.md");
}

function nodeHelp(command = "node") {
  console.log(`shade-tree ${command}: run the proof-gated destination-facing Shade Tree node\n`);
  console.log("usage: shade-tree-node node --admit invited[,staked][,paid] [operator flags]\n");
  console.log("The node is the Rust `shadenet-node` binary (ADR 0014): a build in this checkout, else the one on PATH.");
  console.log("Every flag becomes its SHADE_TREE_* variable; the heartbeat to the Elder Trees runs inside the node.\n");
  console.log("A node verifies one RLN proof before each CONNECT tunnel and publishes no direct listener;");
  console.log("Tor maps its onion service to the loopback gateway. Keep private services unreachable.");
  console.log("Public rollout remains blocked by the deployment gates and development ZK setup.\n");
  console.log("Guided local setup: shade-tree-node join node");
  console.log("Guide: https://github.com/dmarzzz/shade-tree-node/blob/main/docs/OPERATOR.md");
}

function elderHelp(command = "elder") {
  console.log(`shade-tree ${command}: run the Elder Tree (the bootnode), the live node directory behind an onion\n`);
  console.log("usage: shade-tree-node elder [--port N] [--admission open|stake] [--stake-mode onchain|mock] [--gateway-registry 0x..] [--rpc-url URL[,URL...]]\n");
  console.log("The Elder is the Rust `shadenet-elder` binary (ADR 0015): a build in this checkout, else the one on PATH.");
  console.log("Every flag becomes its SHADE_TREE_BOOTNODE_* variable (docs/CONFIG.md); federation, probing and the");
  console.log("incident webhook are environment-only knobs (docs/BOOTNODE.md).");
  console.log("Guide: https://github.com/dmarzzz/shade-tree-node/blob/main/docs/BOOTNODE.md");
}

function parseRunArgs(argv) {
  if (argv.length === 1 && (argv[0] === "--help" || argv[0] === "-h")) return { help: true };
  const separator = argv.indexOf("--");
  if (separator === -1) throw new Error("missing `--` before the command");
  const { flags, positionals } = parse(argv.slice(0, separator));
  if (positionals.length) throw new Error(`unexpected argument before \`--\`: ${positionals[0]}`);
  const allowed = new Set(["proxy", "no-proxy", "check-timeout-ms"]);
  const unknown = Object.keys(flags).find((flag) => !allowed.has(flag));
  if (unknown) throw new Error(`unknown run flag: --${unknown}`);
  const command = argv[separator + 1];
  if (!command) throw new Error("missing command after `--`");
  return { flags, command, args: argv.slice(separator + 2) };
}

function proxyUrlFor(flags, env) {
  const fallbackPort = Number(env.SHADE_TREE_SHIM_PORT || 8888);
  const raw = flags.proxy || env.SHADE_TREE_PROXY_URL || `http://127.0.0.1:${fallbackPort}`;
  let url;
  try { url = new URL(raw); } catch { throw new Error(`invalid proxy URL: ${raw}`); }
  if (url.protocol !== "http:") throw new Error("the preview supports an http:// CONNECT proxy URL only");
  if (!url.hostname || url.pathname !== "/" || url.search || url.hash) {
    throw new Error(`proxy URL must contain only a host and port: ${raw}`);
  }
  return url;
}

function noProxyFor(flags, env) {
  const extra = flags["no-proxy"] ?? env.SHADE_TREE_NO_PROXY ?? "";
  if (extra === "true") throw new Error("--no-proxy requires a comma-separated value");
  const values = [...DEFAULT_NO_PROXY, ...String(extra).split(",")]
    .map((value) => value.trim())
    .filter(Boolean);
  if (values.includes("*")) throw new Error("a wildcard `*` in --no-proxy would bypass ShadeNet");
  return [...new Set(values)].join(",");
}

function checkProxy(url, timeoutMs) {
  const port = Number(url.port || 80);
  const host = url.hostname.replace(/^\[|\]$/g, "");
  return new Promise((resolve, reject) => {
    let settled = false;
    const socket = createConnection({ host, port });
    const timer = setTimeout(() => {
      done(new Error(`proxy check timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    const done = (error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (error) reject(error); else resolve();
    };
    socket.once("connect", () => done());
    socket.once("error", (error) => done(error));
  });
}

function scopedProxyEnv(base, proxyUrl, noProxy) {
  const env = { ...base };
  // The Proxy owns every SHADE_TREE_* credential and operator setting. The agent child needs
  // only the three scoped routing markers installed below. In particular, a user commonly
  // exports SHADE_TREE_SECRET to start the Proxy from one terminal; inheriting it here would
  // hand the member credential to the very agent process the Proxy is meant to isolate.
  for (const key of Object.keys(env)) {
    if (key.startsWith("SHADE_TREE_")) delete env[key];
  }
  for (const key of ["ALL_PROXY", "all_proxy"]) delete env[key];
  Object.assign(env, {
    HTTPS_PROXY: proxyUrl,
    https_proxy: proxyUrl,
    HTTP_PROXY: proxyUrl,
    http_proxy: proxyUrl,
    WSS_PROXY: proxyUrl,
    wss_proxy: proxyUrl,
    NO_PROXY: noProxy,
    no_proxy: noProxy,
    NODE_USE_ENV_PROXY: "1",
    SHADE_TREE_ACTIVE: "1",
    SHADE_TREE_PROXY_URL: proxyUrl,
    SHADE_TREE_NO_PROXY: noProxy,
  });
  return env;
}

function forwardChild(child, label) {
  let settled = false;
  const forwarded = new Map();
  const stopForwarding = () => {
    for (const [signal, handler] of forwarded) process.removeListener(signal, handler);
  };
  child.once("error", (error) => {
    if (settled) return;
    settled = true;
    stopForwarding();
    console.error(`${label}: could not start child: ${error.message}`);
    process.exit(127);
  });
  child.once("exit", (code, signal) => {
    if (settled) return;
    settled = true;
    stopForwarding();
    if (signal) process.kill(process.pid, signal); else process.exit(code ?? 1);
  });
  for (const signal of ["SIGINT", "SIGTERM"]) {
    const handler = () => { try { child.kill(signal); } catch {} };
    forwarded.set(signal, handler);
    process.on(signal, handler);
  }
}

async function runScoped(argv) {
  let parsed;
  try { parsed = parseRunArgs(argv); } catch (error) {
    console.error(`shade-tree run: ${error.message}\n`);
    runHelp();
    process.exit(2);
  }
  if (parsed.help) { runHelp(); process.exit(0); }

  let url, noProxy, timeoutMs;
  try {
    url = proxyUrlFor(parsed.flags, process.env);
    noProxy = noProxyFor(parsed.flags, process.env);
    timeoutMs = Number(parsed.flags["check-timeout-ms"] || process.env.SHADE_TREE_PROXY_CHECK_TIMEOUT_MS || 2000);
    if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 30_000) {
      throw new Error("--check-timeout-ms must be an integer from 1 to 30000");
    }
    await checkProxy(url, timeoutMs);
  } catch (error) {
    console.error(`shade-tree run: local proxy unavailable; command not started (${error.message})`);
    process.exit(1);
  }

  const proxyUrl = url.toString().replace(/\/$/, "");
  const env = scopedProxyEnv(process.env, proxyUrl, noProxy);
  const child = spawn(parsed.command, parsed.args, { stdio: "inherit", env, shell: false });
  forwardChild(child, "shade-tree run");
}

// Operator drain (packages/node/lib/drain.mjs, docs/OPERATOR.md "Drain for maintenance"):
//   on      create the flag; the node announces `draining: true` within SHADE_TREE_DRAIN_POLL_MS
//           (2 s) and its /readyz turns 503. With --wait, block until the node's metrics
//           (SHADE_TREE_METRICS_PORT) show the drain announced and then one directory refresh
//           (60 s) so clients have seen it.
//   off     remove the flag (announced on the next poll).
//   status  print the flag state and age; exit 0 when draining, 1 when not.
async function drainCommand(argv) {
  const { drainFilePath, isDraining, setDraining, drainingSince, drainPollMs } = await import("../lib/drain.mjs");
  const { flags, positionals } = parse(argv);
  const action = positionals[0];
  const path = flags.file || drainFilePath();
  if (flags.help || !["on", "off", "status"].includes(action)) {
    console.log("usage: shade-tree-node drain on|off|status [--file PATH] [--wait] [--metrics-port N]\n");
    console.log(`flag file: ${path} (SHADE_TREE_DRAIN_FILE). Create it as root; the service user only reads it.`);
    console.log("on: announce draining (heartbeat caps + readyz 503). --wait blocks until announced + one directory refresh.");
    console.log("off: remove the flag. status: exit 0 when draining.");
    process.exit(flags.help ? 0 : 1);
  }
  if (action === "status") {
    const on = isDraining(process.env, path);
    console.log(on ? `draining for ${drainingSince(process.env, path)}s (${path})` : `not draining (${path})`);
    process.exit(on ? 0 : 1);
  }
  if (action === "off") {
    setDraining(false, process.env, path);
    console.log(`drain flag removed (${path}); announced on the next heartbeat poll (${drainPollMs()} ms)`);
    return;
  }
  setDraining(true, process.env, path);
  console.log(`drain flag set (${path}); the heartbeat announces draining within ${drainPollMs()} ms`);
  if (!("wait" in flags)) return;
  const port = Number(flags["metrics-port"] || process.env.SHADE_TREE_METRICS_PORT || 0);
  if (!(port > 0)) { console.log("--wait: no node metrics port known (set SHADE_TREE_METRICS_PORT or --metrics-port); waiting 60 s blind"); await new Promise((r) => setTimeout(r, 60_000)); return; }
  const deadline = Date.now() + 120_000;
  let announced = false;
  while (Date.now() < deadline) {
    try {
      const text = await (await fetch(`http://127.0.0.1:${port}/metrics`)).text();
      const m = text.match(/^shade_tree_heartbeat_draining (\d+)/m);
      if (m && m[1] === "1") { announced = true; break; }
    } catch { /* heartbeat may be restarting */ }
    await new Promise((r) => setTimeout(r, 1000));
  }
  if (!announced) { console.error("--wait: the heartbeat did not report the drain within 120 s (is it running with metrics?)"); process.exit(2); }
  console.log("announced; waiting 60 s for clients to refresh the directory");
  await new Promise((r) => setTimeout(r, 60_000));
  console.log("drained: safe to restart or stop the gateway");
}

async function main() {
  const [, , cmd, ...rest] = process.argv;
  if (!cmd || cmd === "help" || cmd === "--help" || cmd === "-h") { topHelp(); process.exit(0); }
  if (cmd === "version" || cmd === "--version") { console.log(pkg.version); process.exit(0); }
  const entry = COMMANDS[cmd];
  if (!entry) { console.error(`unknown command: ${cmd}\n`); topHelp(); process.exit(1); }
  if (cmd === "run") { await runScoped(rest); return; }
  if (cmd === "drain") { await drainCommand(rest); return; }
  if (entry.retired) { console.error(`shade-tree ${cmd}: ${entry.retired}`); process.exit(2); }

  const keepRpc = ["doctor", "elder", "bootnode"].includes(cmd);
  const { flags, positionals, rpcArgs } = parse(rest, keepRpc);
  if (flags.help) {
    if (["proxy", "client", "shim"].includes(cmd)) proxyHelp(cmd);
    else if (["node", "gateway"].includes(cmd)) nodeHelp(cmd);
    else if (["elder", "bootnode"].includes(cmd)) elderHelp(cmd);
    else console.log(`shade-tree ${cmd}: ${entry.help}`);
    process.exit(0);
  }

  // Opt-out for unusual setups: `--no-validate` (or SHADE_TREE_SKIP_VALIDATE=1) bypasses the config
  // check below. Consume the flag here so it never leaks to the child as a passthrough arg.
  const skipValidate = "no-validate" in flags || process.env.SHADE_TREE_SKIP_VALIDATE === "1";
  delete flags["no-validate"];

  const env = { ...process.env };
  const passthrough = [...rpcArgs]; // flags the module parses itself (e.g. keygen --label)
  if (Object.hasOwn(flags, "quiet")) {
    if (!Object.hasOwn(flags, "log-level")) env.SHADE_TREE_LOG_LEVEL = "warn";
    delete flags.quiet;
  }
  if (Object.hasOwn(flags, "banner")) {
    env.SHADE_TREE_BANNER = flags.banner === "true" ? "always" : flags.banner;
    delete flags.banner;
  }
  if (Object.hasOwn(flags, "no-banner")) {
    env.SHADE_TREE_BANNER = "never";
    delete flags["no-banner"];
  }
  if (Object.hasOwn(flags, "no-rotation-spread")) {
    env.SHADE_TREE_ROTATION_SPREAD = "0";
    delete flags["no-rotation-spread"];
  }
  // The member credential is one of two: an explicit --identity or --secret flag chooses, and
  // the other variable, exported in the shell, must not win over it (#251).
  if (COMMAND_ROLE[cmd] === "client") {
    if (Object.hasOwn(flags, "identity")) delete env.SHADE_TREE_SECRET;
    if (Object.hasOwn(flags, "secret")) delete env.SHADE_TREE_IDENTITY;
  }
  for (const [flag, val] of Object.entries(flags)) {
    const envKey = (COMMAND_ROLE[cmd] === "client" && CLIENT_FLAG_ENV[flag]) || FLAG_ENV[flag];
    if (envKey) env[envKey] = val;
    else { passthrough.push(`--${flag}`); if (val !== "true") passthrough.push(val); }
  }

  // Named network records fill unset values. Client commands additionally use the bundled current
  // v4 profile when no discovery source was supplied. Explicit flags/env always win, and non-client
  // services never inherit that client default.
  const role = COMMAND_ROLE[cmd];
  const usesClientNetwork = role === "client" || ["enroll", "identity", "register-member"].includes(cmd);
  // The native Elder reads the record name under either prefix and refuses two different values,
  // so the launcher does the same before it fills defaults: a name set only as SHADENET_NETWORK
  // gets the record defaults below, and a disagreement stops here with the Elder's own wording. A
  // blank value counts as unset and is dropped, so it cannot conflict with the other prefix.
  // Blank is what the Elder trims to nothing, so the two never disagree on which values are set.
  // Anything that is not a record name must be a deployment file, or a directory holding one, as
  // `Network::resolve` reads it. The Elder reads that file only for onchain stake and otherwise
  // ignores it, so the launcher checks it here: a typo, a missing path or a broken, retired or
  // pending record stops before the Elder starts. The path is passed on and supplies nothing else.
  const elder = entry.bin === "shadenet-elder";
  const unset = (v) => v === undefined || v === null || WHITE_SPACE_ONLY.test(String(v));
  if (elder) {
    for (const key of ["SHADENET_NETWORK", "SHADE_TREE_NETWORK"]) if (Object.hasOwn(env, key) && unset(env[key])) delete env[key];
    const current = env.SHADENET_NETWORK, legacy = env.SHADE_TREE_NETWORK;
    if (current !== undefined && legacy !== undefined && current !== legacy) {
      console.error(`shade-tree ${cmd}: SHADENET_NETWORK and SHADE_TREE_NETWORK are both set to different values; unset one`);
      process.exit(1);
    }
    const spec = current ?? legacy;
    if (spec !== undefined && !isNetworkName(spec)) {
      const source = current !== undefined ? "SHADENET_NETWORK" : "SHADE_TREE_NETWORK";
      // The Elder trims the value and takes its bundled record for a bare name before it looks
      // for any path, while the path check below would read a directory of that name in the
      // working directory: `" sepolia "` could be checked against one record and run on another.
      // The padding does not say which was meant, so a padded record name is refused.
      const bare = spec.replace(WHITE_SPACE_ENDS, "");
      if (bare !== spec && isNetworkName(bare)) {
        const shown = JSON.stringify(spec).replace(/[^\x20-\x7e]/gu, (c) => `\\u{${c.codePointAt(0).toString(16)}}`);
        console.error(`shade-tree ${cmd}: ${source}=${shown}: whitespace around the record name; use ${bare} for the network record or ./${bare} for a directory in the working directory`);
        process.exit(1);
      }
      try { checkDeploymentPath(spec); } catch (e) {
        console.error(`shade-tree ${cmd}: ${source}=${spec}: ${e.message}`);
        process.exit(1);
      }
    } else if (legacy === undefined && current !== undefined) env.SHADE_TREE_NETWORK = current;
  }
  const elderPath = elder && Boolean(env.SHADE_TREE_NETWORK) && !isNetworkName(env.SHADE_TREE_NETWORK);
  if ((env.SHADE_TREE_NETWORK && !elderPath) || usesClientNetwork) {
    try {
      // For the Elder the record fills exactly what the Elder would read as unset: a value it
      // reads as set is never replaced, and one it trims to nothing never blocks a default.
      const filled = usesClientNetwork ? applyClientNetworkEnv(env) : applyNetworkEnv(env, elder ? { blank: unset } : {});
      // The Elder reads SHADENET_<name> before SHADE_TREE_<name> and refuses two different values,
      // so a record default never goes beside an explicit current-prefix value: the explicit one wins.
      if (elder) {
        for (let i = filled.length - 1; i >= 0; i--) {
          if (!unset(env[`SHADENET_${filled[i].slice("SHADE_TREE_".length)}`])) { delete env[filled[i]]; filled.splice(i, 1); }
        }
      }
      // A record without deployment.json gives the Elder its registry and RPC list from
      // contracts.json but, passing no name on (below), no chain: the onchain Elder would then
      // refuse to start for want of a chain ID. The contracts record's chain fills it, unless
      // either prefix already names one. A retired contracts record configures nothing.
      if (elder && !existsSync(join(networkDir(env.SHADE_TREE_NETWORK), "deployment.json"))) {
        const { contracts } = loadNetworkRecords(env.SHADE_TREE_NETWORK);
        if (contracts && contracts.status !== "retired" && unset(env.SHADE_TREE_CHAIN_ID) && unset(env.SHADENET_CHAIN_ID)) {
          env.SHADE_TREE_CHAIN_ID = String(contracts.chainId);
          filled.push("SHADE_TREE_CHAIN_ID");
        }
      }
      if (filled.length) {
        const network = env.SHADE_TREE_NETWORK || DEFAULT_CLIENT_NETWORK;
        console.error(`shade-tree ${cmd}: network "${network}" supplied ${filled.join(", ")}`);
      }
    } catch (e) {
      const network = env.SHADE_TREE_NETWORK || DEFAULT_CLIENT_NETWORK;
      console.error(`shade-tree ${cmd}: SHADE_TREE_NETWORK=${network}: ${e.message}`);
      process.exit(1);
    }
  }

  const recordRpc = env.SHADE_TREE_RPC_URL;
  // These readers resolve their own RPC list. Do not turn a record default into an explicit
  // override, nor let launcher validation reject a shadowed environment value.
  if (keepRpc) {
    if (rpcArgs.length || process.env.SHADE_TREE_RPC_URL === undefined) delete env.SHADE_TREE_RPC_URL;
    else env.SHADE_TREE_RPC_URL = process.env.SHADE_TREE_RPC_URL;
    if (rpcArgs.length) delete env.SHADENET_RPC_URL;
  }

  // The Elder compares the two spellings of a variable as raw strings before it trims them, while
  // the launcher counts a blank value as unset. So wherever one spelling is blank beside the
  // other, it goes: a filled value never meets a blank alias in the child, and two different
  // non-blank values are still left for the Elder to refuse with its own message. This runs
  // before the config check, which reads only the SHADE_TREE_ spelling and would otherwise refuse
  // a blank one (`SHADE_TREE_CONFIRMATIONS=" "`) that the Elder never sees beside the set one.
  if (elder) dropBlankAliases(env, unset);

  // Fail fast on invalid config BEFORE spawning a service: print exactly which SHADE_TREE_* var is
  // wrong and why, then exit nonzero (never start the long-running process on a known-bad env).
  if (role && !skipValidate) {
    // The native Elder owns RPC alias conflicts, ordered deduplication and the list limit.
    const result = validateConfig(role, keepRpc ? { ...env, SHADE_TREE_RPC_URL: undefined } : env);
    if (!result.ok) {
      console.error(`shade-tree ${cmd}: config invalid for role "${role}":`);
      console.error(formatErrors(result));
      console.error(`\nfix the above, or pass --no-validate (or set SHADE_TREE_SKIP_VALIDATE=1) to bypass.`);
      process.exit(1);
    }
  }

  // The native Elder bundles only `sepolia` and resolves anything else as a path, so a bare record
  // name (`--network sepolia-staging`) would take its registry from the record here and then fail
  // there with `invalid stake network record`. Hand it the record's deployment.json instead: it
  // reads the chain ID and RPC list from the same file, and an explicit list still wins. A record
  // without deployment.json keeps the registry, list and contracts chain ID filled above and
  // passes no name.
  if (entry.bin === "shadenet-elder" && isNetworkName(env.SHADE_TREE_NETWORK)) {
    const name = env.SHADE_TREE_NETWORK;
    const path = join(networkDir(name), "deployment.json");
    if (existsSync(path)) {
      if (env.SHADENET_NETWORK === name) env.SHADENET_NETWORK = path;
      env.SHADE_TREE_NETWORK = path;
    } else {
      delete env.SHADE_TREE_NETWORK;
      if (env.SHADENET_NETWORK === name) delete env.SHADENET_NETWORK;
      if (!rpcArgs.length && unset(env.SHADE_TREE_RPC_URL) && unset(env.SHADENET_RPC_URL) && recordRpc !== undefined) {
        env.SHADE_TREE_RPC_URL = recordRpc;
      }
    }
  }

  // Again after the record's RPC list was put back above: it can land beside a blank
  // SHADENET_RPC_URL that had no partner when the first sweep ran.
  if (elder) dropBlankAliases(env, unset);

  const [program, ...prefix] = entry.binary
    ? [nodeBinary(cmd, entry.bin), entry.binary]
    : [process.execPath, join(ROOT, entry.script), ...(entry.prepend || [])];
  const child = spawn(program, [...prefix, ...positionals, ...passthrough], { stdio: "inherit", env });
  forwardChild(child, `shade-tree ${cmd}`);
}

// Remove the blank spelling wherever a variable is present under both prefixes. Of two blank
// spellings the current one goes, so at most the legacy one is left.
function dropBlankAliases(env, blank) {
  for (const key of Object.keys(env)) {
    if (!key.startsWith("SHADE_TREE_")) continue;
    const alias = `SHADENET_${key.slice("SHADE_TREE_".length)}`;
    if (!Object.hasOwn(env, alias)) continue;
    if (blank(env[alias])) delete env[alias];
    else if (blank(env[key])) delete env[key];
  }
}

// What `Network::resolve` takes besides a name: a deployment file, or a directory holding
// `deployment.json`, relative to the working directory the Elder inherits. The record must pass
// the deployment schema and be live, the only status the Elder's reader accepts.
// The file name is appended to the directory as given, the way `Path::join` does it. path.join()
// would first cancel `link/..` textually, and where `link` is a symlink that names another
// directory than the one the operating system, and so the Elder, opens.
function checkDeploymentPath(spec) {
  const given = spec.replace(WHITE_SPACE_ENDS, "");
  const dir = existsSync(given) && statSync(given).isDirectory();
  const file = dir ? `${given}${given.endsWith("/") || given.endsWith(sep) ? "" : sep}deployment.json` : given;
  if (!existsSync(file) || !statSync(file).isFile()) {
    throw new Error(dir
      ? "the directory holds no deployment.json"
      : "not a network record name ([a-z0-9-]) and no such deployment file or directory");
  }
  let record;
  try { record = JSON.parse(readFileSync(file, "utf8")); } catch (e) { throw new Error(`${file}: invalid JSON (${e.message})`); }
  const result = validateDeploymentRecord(record);
  if (!result.ok) throw new Error(`${file}: invalid record\n${result.errors.map((e) => `  ${e.field}: ${e.problem}`).join("\n")}`);
  if (record.status === "retired") throw new Error(`${file}: retired deployment record; select a current v4 record`);
  if (record.status !== "live") throw new Error(`${file}: deployment record is ${record.status}; the Elder reads only a live one`);
}

// The node and the Elder are Rust binaries (ADR 0014, ADR 0015): a build in this checkout first,
// then the one on PATH, so a developer runs what they just built and an installed CLI runs the
// release.
function nodeBinary(cmd, name) {
  const built = ["release", "debug"]
    .map((profile) => join(ROOT, "target", profile, name))
    .find((path) => existsSync(path));
  if (built) return built;
  const onPath = (process.env.PATH || "").split(delimiter).some((dir) => dir && existsSync(join(dir, name)));
  if (onPath) return name;
  console.error(`shade-tree ${cmd}: this command is the Rust \`${name}\` binary and none was found: put a release build on PATH or run \`cargo build --release -p ${name}\` in this checkout`);
  process.exit(127);
}

main().catch((error) => { console.error(`shade-tree: ${error.message}`); process.exit(1); });

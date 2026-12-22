// `--onion <addr> --network <record>` (#250): the record is enough to find the member source.
// Covers the env resolution, the values the leaf loader really reads with, the SDK constructor and
// the CLI, with explicit overrides, incomplete or malformed records, and the non-onion paths.
//
//   node packages/node/client/pinned-network.selftest.mjs
//
// Offline: loaders are injected, and the CLI cases stop at a missing identity file before a proxy starts.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { applyClientNetworkEnv, applyNetworkEnv, loadNetworkRecords } from "../lib/network-record.mjs";
import { fromBlockFor } from "../lib/root-provider.mjs";
import { identityFor, newGroup, rateCommitmentOf } from "../lib/rln.mjs";
import { ShadeTreeClient, makeLeafSourceLoader } from "./shade-tree-client.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "../../..");
const CLI = join(ROOT, "packages/node/bin/shade-tree.mjs");
const ONION = "ucnkl5d2m5myal7zkx4nyljkcss4thjdx2l7qzasp74tqncvutypp3ad.onion";
const OTHER = "0x" + "11".repeat(20);
const PAID = "0x" + "22".repeat(20);
const SECRET = "0x2222";
const base = JSON.parse(readFileSync(join(ROOT, "network/sepolia-staging/deployment.json"), "utf8"));
const staked = base.admission.roots.staked;
const scratch = mkdtempSync(join(tmpdir(), "shade-tree-pinned-"));

let passed = 0, failed = 0;
async function test(name, fn) {
  try { await fn(); passed++; console.log(`  ok   ${name}`); }
  catch (e) { failed++; console.log(`  FAIL ${name}\n${e.stack}`); }
}
let files = 0;
function record(edit = () => {}) {
  const value = structuredClone(base);
  edit(value, value.admission.roots.staked);
  const path = join(scratch, `record-${files++}.json`);
  writeFileSync(path, JSON.stringify(value));
  return path;
}
const pinned = (path, extra = {}) => ({ SHADE_TREE_ONION: ONION, SHADE_TREE_NETWORK: path, ...extra });
const resolved = (env, opts) => { applyClientNetworkEnv(env, opts); return env; };
const NO_DISCOVERY = ["SHADE_TREE_BOOTNODE_ONION", "SHADE_TREE_BOOTNODE_ONIONS", "SHADE_TREE_DIR_SIGNER", "SHADE_TREE_DIRECTORY", "SHADE_TREE_GATEWAY_REGISTRY"];

try {
  await test("a record path alone gives the member source, and no discovery", () => {
    const env = resolved(pinned(record()));
    assert.equal(env.SHADE_TREE_GROUP_CONTRACT, staked.contract);
    assert.equal(env.SHADE_TREE_RPC_URL, staked.rpcUrls.join(","));
    assert.equal(env.SHADE_TREE_CHAIN_ID, String(staked.chainId));
    assert.equal(env.SHADE_TREE_LEAF_SOURCE, "staked");
    assert.equal(env.SHADE_TREE_EPOCH_SECONDS, "60");
    assert.equal(BigInt(fromBlockFor(staked.contract, env)), BigInt(staked.deployBlock));
    for (const key of NO_DISCOVERY) assert.ok(!(key in env), `${key} must not follow a pinned onion`);
    assert.ok(!("SHADE_TREE_LIMIT" in env), "the tier is the member's, not the record's");
    assert.ok(!("SHADE_TREE_SESSION_TICKETS" in env));
    // The CLI resolves once and the client it spawns resolves again.
    assert.deepEqual(applyClientNetworkEnv(env), [], "a second pass changes nothing");
  });

  await test("a directory and a committed name resolve like the file", () => {
    const dir = join(scratch, "canopy"); mkdirSync(dir);
    writeFileSync(join(dir, "deployment.json"), JSON.stringify(base));
    for (const network of [dir, "sepolia-staging", " sepolia-staging "]) {
      assert.equal(resolved(pinned(network)).SHADE_TREE_GROUP_CONTRACT, staked.contract, network);
    }
  });

  await test("the leaf loader reads the record's set, on its RPC list, at finalized", async () => {
    const env = resolved(pinned(record()));
    const reads = [];
    const group = newGroup([BigInt(rateCommitmentOf(identityFor(SECRET), 8))]);
    const found = await makeLeafSourceLoader({
      secret: SECRET, limit: 8, env,
      loadStatic: async () => { throw new Error("members.json must not be read"); },
      loadContract: async (args) => { reads.push(args); return { group, root: group.root.toString(), count: 1 }; },
    })();
    assert.equal(found.source, `staked(${staked.contract})`);
    assert.deepEqual(reads, [{ contract: staked.contract, rpcUrl: staked.rpcUrls.join(","), blockTag: "finalized" }]);
  });

  await test("explicit RPC, start block and rate win one by one", () => {
    const path = record();
    const rpc = resolved(pinned(path, { SHADE_TREE_RPC_URL: "https://rpc.example" }));
    assert.equal(rpc.SHADE_TREE_RPC_URL, "https://rpc.example");
    assert.equal(rpc.SHADE_TREE_GROUP_CONTRACT, staked.contract);
    const block = resolved(pinned(path, { SHADE_TREE_FROM_BLOCK: "0x7" }));
    assert.equal(fromBlockFor(staked.contract, block), "0x7");
    assert.ok(!("SHADE_TREE_FROM_BLOCKS" in block));
    assert.equal(resolved(pinned(path, { SHADE_TREE_EPOCH_SECONDS: "120" })).SHADE_TREE_EPOCH_SECONDS, "120");
  });

  await test("SHADE_TREE_FROM_BLOCKS counts only for the contracts it names", () => {
    const noBlock = () => record((_r, s) => { delete s.profile; delete s.deployBlock; });
    const match = `${staked.contract.toUpperCase().replace("0X", "0x")}=0x7`;
    const unrelated = `${OTHER}=5`;
    for (const path of [record(), noBlock()]) {
      const env = resolved(pinned(path, { SHADE_TREE_FROM_BLOCKS: match }));
      assert.equal(env.SHADE_TREE_FROM_BLOCKS, match, "a matching entry is left as written");
      assert.equal(fromBlockFor(staked.contract, env), "0x7");
    }
    // With and without a pinned onion: the unrelated entry stays, the record's block is added.
    for (const env of [pinned(record(), { SHADE_TREE_FROM_BLOCKS: unrelated }), { SHADE_TREE_NETWORK: record(), SHADE_TREE_FROM_BLOCKS: unrelated }]) {
      assert.ok(applyClientNetworkEnv(env).includes("SHADE_TREE_FROM_BLOCKS"));
      assert.equal(fromBlockFor(OTHER, env), "0x5");
      assert.equal(BigInt(fromBlockFor(staked.contract, env)), BigInt(staked.deployBlock));
      assert.ok(!("SHADE_TREE_FROM_BLOCK" in env));
      assert.deepEqual(applyClientNetworkEnv(env), [], "a second pass changes nothing");
    }
    const path = noBlock();
    const lacking = pinned(path, { SHADE_TREE_FROM_BLOCKS: unrelated });
    assert.throws(() => applyClientNetworkEnv(lacking), /a deploy block/);
    assert.deepEqual(lacking, pinned(path, { SHADE_TREE_FROM_BLOCKS: unrelated }));
    // One start block for every contract still covers it, and is not outranked by a merged map.
    const one = resolved(pinned(record(), { SHADE_TREE_FROM_BLOCKS: unrelated, SHADE_TREE_FROM_BLOCK: "0x9" }));
    assert.equal(one.SHADE_TREE_FROM_BLOCKS, unrelated);
    assert.equal(fromBlockFor(staked.contract, one), "0x9");
    const bad = { SHADE_TREE_NETWORK: record(), SHADE_TREE_FROM_BLOCKS: "junk" };
    const before = { ...bad };
    assert.throws(() => applyClientNetworkEnv(bad), /bad entry/);
    assert.deepEqual(bad, before);
  });

  await test("the record's own contract, spelled out, keeps the record's read settings", () => {
    const contract = staked.contract.toLowerCase();
    const env = resolved(pinned(record(), { SHADE_TREE_GROUP_CONTRACT: contract }));
    assert.equal(env.SHADE_TREE_GROUP_CONTRACT, contract);
    assert.equal(env.SHADE_TREE_STAKE_PROFILE, "public-stake-v1");
    assert.equal(BigInt(fromBlockFor(contract, env)), BigInt(staked.deployBlock));
  });

  await test("another contract gets the rate policy and nothing about the record's set", () => {
    for (const explicit of [{ SHADE_TREE_GROUP_CONTRACT: OTHER }, { SHADE_TREE_GROUP_CONTRACT: `${staked.contract},${OTHER}` }, { SHADE_TREE_PAID_ACCESS_CONTRACT: PAID }]) {
      const env = pinned(record(), explicit);
      assert.deepEqual(applyClientNetworkEnv(env).sort(), ["SHADE_TREE_EPOCH_SECONDS", "SHADE_TREE_ROOT_FRESHNESS_SECONDS", "SHADE_TREE_TUNNEL_MAX_PAYLOAD_BYTES"]);
    }
  });

  await test("an invited leaf or a members file is its own member source", () => {
    const path = record();
    assert.deepEqual(applyClientNetworkEnv(pinned(path, { SHADE_TREE_LEAF_SOURCE: "invited" })), []);
    assert.deepEqual(applyClientNetworkEnv(pinned(path, { SHADE_TREE_MEMBERS_FILE: "/m.json" })), []);
    assert.deepEqual(applyClientNetworkEnv(pinned(path), { leafSource: "invited" }), [], "the SDK option counts");
    const both = resolved(pinned(path, { SHADE_TREE_MEMBERS_FILE: "/m.json", SHADE_TREE_LEAF_SOURCE: "staked" }));
    assert.equal(both.SHADE_TREE_GROUP_CONTRACT, staked.contract, "an explicit staked leaf still means the record's set");
  });

  await test("a set the caller named next to the record's own stays in the search", () => {
    const own = { SHADE_TREE_GROUP_CONTRACT: staked.contract };
    const file = resolved(pinned(record(), { ...own, SHADE_TREE_MEMBERS_FILE: "/m.json" }));
    assert.ok(!("SHADE_TREE_LEAF_SOURCE" in file), "the members file is not hidden by a staked pin");
    const paid = resolved(pinned(record(), { ...own, SHADE_TREE_PAID_ACCESS_CONTRACT: PAID }));
    assert.ok(!("SHADE_TREE_LEAF_SOURCE" in paid));
    assert.equal(BigInt(fromBlockFor(staked.contract, paid)), BigInt(staked.deployBlock));
    assert.equal(fromBlockFor(PAID, paid), "0x0", "the record's deploy block is not applied to another set");
    assert.deepEqual(applyClientNetworkEnv(paid), [], "a second pass changes nothing");
  });

  await test("a paid leaf uses the record's paid set, or is refused when there is none", () => {
    assert.throws(() => resolved(pinned(record(), { SHADE_TREE_LEAF_SOURCE: "paid" })), /no member source: .*a paid access contract/);
    const root = join(scratch, "network"); mkdirSync(join(root, "paidnet"), { recursive: true });
    writeFileSync(join(root, "paidnet", "deployment.json"), JSON.stringify({ ...base, network: "paidnet" }));
    writeFileSync(join(root, "paidnet", "contracts.json"), JSON.stringify({
      network: "paidnet", chainId: 11155111, status: "live", rpcUrl: "https://paid.example", deployBlock: 9, contracts: { paidAccessSet: PAID },
    }));
    for (const extra of [{ SHADE_TREE_LEAF_SOURCE: "paid" }, { SHADE_TREE_PAID_ACCESS_CONTRACT: PAID }]) {
      const env = resolved(pinned("paidnet", extra), { root });
      assert.equal(env.SHADE_TREE_PAID_ACCESS_CONTRACT, PAID);
      assert.equal(env.SHADE_TREE_RPC_URL, "https://paid.example");
      assert.notEqual(env.SHADE_TREE_LEAF_SOURCE, "staked", "a paid client is not pinned to the staked set");
    }
  });

  await test("a missing or malformed field is refused and leaves the env untouched", () => {
    const loose = (edit) => record((_r, s) => { delete s.profile; edit(s); });
    const cases = [
      [record((_r, s) => { delete s.deployBlock; }), /deployBlock/],
      [record((_r, s) => { s.deployBlock = "12"; }), /deployBlock/],
      [record((_r, s) => { s.rpcUrls = ["not a url"]; }), /rpcUrls/],
      [record((_r, s) => { delete s.contract; }), /a staked contract/],
      [record((_r, s) => { s.contract = "0x1234"; }), /a staked contract/],
      [record((_r, s) => { delete s.rpcUrl; delete s.rpcUrls; }), /an RPC URL/],
      [record((_r, s) => { s.rpcUrl = "nope"; delete s.rpcUrls; }), /an RPC URL/],
      [loose((s) => { delete s.deployBlock; }), /a deploy block/],
      [loose((s) => { s.deployBlock = "12"; }), /a deploy block/],
      [record((r) => { r.admission.roots.staked = null; }), /a staked contract/],
      [record((r) => { delete r.ratePolicy; }), /ratePolicy/],
      [record((r) => { r.status = "pending"; }), /its status is pending/],
      [record((r) => { r.status = "retired"; }), /retired deployment record/],
    ];
    for (const [path, reason] of cases) {
      const env = pinned(path);
      assert.throws(() => applyClientNetworkEnv(env), reason);
      assert.deepEqual(env, pinned(path));
    }
    // An explicit value covers the field the record lacks.
    const noRpc = record((_r, s) => { delete s.rpcUrl; delete s.rpcUrls; });
    assert.equal(resolved(pinned(noRpc, { SHADE_TREE_RPC_URL: "https://rpc.example" })).SHADE_TREE_GROUP_CONTRACT, staked.contract);
  });

  await test("a path that is not a record is refused", () => {
    const text = join(scratch, "broken.json"); writeFileSync(text, "{not json");
    const nil = join(scratch, "null.json"); writeFileSync(nil, "null");
    const empty = join(scratch, "empty"); mkdirSync(empty);
    assert.throws(() => resolved(pinned(text)), /invalid JSON/);
    for (const path of [nil, empty, join(scratch, "absent.json")]) assert.throws(() => resolved(pinned(path)), /no deployment record at/);
    assert.throws(() => resolved(pinned("no-such-network")), /no such network record/);
  });

  await test("only path syntax is a path: a bad or empty name is refused as a name", () => {
    const cwd = process.cwd();
    const dir = join(scratch, "cwd"); mkdirSync(join(dir, "sepolia_bad"), { recursive: true });
    for (const at of [dir, join(dir, "sepolia_bad")]) writeFileSync(join(at, "deployment.json"), JSON.stringify(base));
    try {
      process.chdir(dir); // records that a lookup in the working directory would find
      for (const name of ["", " ", "\t\n", "sepolia_bad", "Sepolia", undefined, null]) {
        assert.throws(() => loadNetworkRecords(name, { allowPath: true }), /bad network name/, JSON.stringify(name));
      }
      assert.throws(() => resolved(pinned("sepolia_bad")), /bad network name/);
      for (const path of ["./sepolia_bad", "sepolia_bad/", ".", "deployment.json", join(dir, "sepolia_bad")]) {
        assert.equal(loadNetworkRecords(path, { allowPath: true }).deployment.network, base.network, path);
      }
    } finally { process.chdir(cwd); }
  });

  await test("a path that is not a regular file is refused without reading it", () => {
    const dir = join(scratch, "fifo"); mkdirSync(dir);
    const fifo = join(dir, "deployment.json");
    assert.equal(spawnSync("mkfifo", [fifo]).status, 0);
    // In a child with a timeout: a read of the FIFO would block forever.
    for (const path of [fifo, dir, "/dev/null"]) {
      const r = spawnSync(process.execPath, [CLI, "proxy", "--onion", ONION, "--network", path], { env: { PATH: process.env.PATH, HOME: scratch }, encoding: "utf8", timeout: 20_000 });
      assert.equal(r.status, 1, `${path}: ${r.signal} ${r.stderr}`);
      assert.match(r.stderr, /is not a regular file/);
    }
    const nested = join(scratch, "nested"); mkdirSync(join(nested, "deployment.json"), { recursive: true });
    assert.throws(() => loadNetworkRecords(nested, { allowPath: true }), /is not a regular file/);
  });

  await test("without an onion the same path gives discovery too; a foreign canopy takes nothing", () => {
    const path = record();
    const env = resolved({ SHADE_TREE_NETWORK: path });
    assert.equal(env.SHADE_TREE_BOOTNODE_ONION, base.elder.onion);
    assert.equal(env.SHADE_TREE_GROUP_CONTRACT, staked.contract);
    assert.equal(env.SHADE_TREE_LIMIT, String(staked.defaultLimit));
    assert.deepEqual(applyClientNetworkEnv({ SHADE_TREE_NETWORK: path, SHADE_TREE_BOOTNODE_ONION: ONION }), []);
    assert.deepEqual(applyClientNetworkEnv({ SHADE_TREE_NETWORK: path, SHADE_TREE_DIRECTORY: "/fleet.json" }), []);
    assert.deepEqual(applyClientNetworkEnv({ SHADE_TREE_ONION: ONION }), [], "an onion with no network named");
  });

  await test("only clients accept a path", () => {
    const path = record();
    assert.throws(() => loadNetworkRecords(path), /bad network name/);
    assert.throws(() => applyNetworkEnv({ SHADE_TREE_NETWORK: path }), /bad network name/);
  });

  await test("the SDK constructor resolves { onion, network }", () => {
    const saved = { ...process.env };
    try {
      for (const key of Object.keys(process.env)) if (/^SHADE(_TREE|NET)_/.test(key)) delete process.env[key];
      const client = new ShadeTreeClient({
        secret: SECRET, onion: ONION, network: record(), slotStateDir: join(scratch, "slots"),
        loadGroupFn: async () => ({ group: newGroup([]) }), prove: async () => ({}),
      });
      assert.equal(client.onion, ONION.replace(/\.onion$/, ""));
      assert.equal(client.leafSourcePin, "staked");
      assert.equal(client.limit, 8);
      assert.equal(client.ratePolicy.epochSeconds, 60);
      assert.equal(process.env.SHADE_TREE_GROUP_CONTRACT, staked.contract);
    } finally {
      for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key];
      Object.assign(process.env, saved);
    }
  });

  await test("`shade-tree proxy --onion --network <path>` resolves, and fails closed", () => {
    const env = { PATH: process.env.PATH, HOME: scratch };
    const run = (path, ...more) => {
      const r = spawnSync(process.execPath, [CLI, "proxy", "--identity", join(scratch, "absent-id.json"), "--onion", ONION, "--network", path, ...more], { env, encoding: "utf8", timeout: 60_000 });
      assert.equal(r.status, 1, r.stdout + r.stderr);
      return r.stdout + r.stderr;
    };
    const supplied = (out) => (out.match(/supplied (.*)/)?.[1] || "").split(", ");
    const alone = run(record());
    for (const key of ["SHADE_TREE_GROUP_CONTRACT", "SHADE_TREE_RPC_URL", "SHADE_TREE_FROM_BLOCKS"]) assert.ok(supplied(alone).includes(key), alone);
    assert.match(alone, /absent-id\.json: file not found/, "the client itself started");
    const flagged = supplied(run(record(), "--rpc-url", "https://rpc.example"));
    assert.ok(flagged.includes("SHADE_TREE_GROUP_CONTRACT") && !flagged.includes("SHADE_TREE_RPC_URL"));
    const broken = run(record((_r, s) => { delete s.contract; }));
    assert.match(broken, /no member source/);
    assert.ok(!/absent-id\.json/.test(broken), "refused before the client is spawned");
  });

  await test("CLI flags for the contract and start block beat the record and the shell", () => {
    // Preloaded into the CLI and its child: the child prints the environment it was given and stops.
    const probe = join(scratch, "probe.mjs");
    writeFileSync(probe, `if (/(shim|register-onchain)\\.mjs$/.test(process.argv[1] || "")) { console.log("ENV" + JSON.stringify(process.env)); process.exit(0); }\n`);
    const path = record();
    const spawnCli = (args, extra = {}) => spawnSync(process.execPath, [CLI, ...args], {
      env: { PATH: process.env.PATH, HOME: scratch, NODE_OPTIONS: `--import=${pathToFileURL(probe)}`, SHADE_TREE_SECRET: SECRET, ...extra }, encoding: "utf8", timeout: 60_000,
    });
    const childEnv = (args, extra) => {
      const r = spawnCli(args, extra);
      assert.equal(r.status, 0, r.stdout + r.stderr);
      return JSON.parse(r.stdout.match(/^ENV(.*)$/m)[1]);
    };
    const proxy = ["proxy", "--onion", ONION, "--network", path];
    const shell = { SHADE_TREE_GROUP_CONTRACT: PAID, SHADE_TREE_FROM_BLOCKS: `${staked.contract}=5` };

    assert.equal(childEnv(proxy).SHADE_TREE_GROUP_CONTRACT, staked.contract, "control: the record supplies it");
    for (const flag of ["--contract", "--group-contract"]) {
      for (const args of [[flag, OTHER], [`${flag}=${OTHER}`]]) {
        const env = childEnv([...proxy, ...args], { SHADE_TREE_GROUP_CONTRACT: PAID });
        assert.equal(env.SHADE_TREE_GROUP_CONTRACT, OTHER, flag);
        assert.ok(!("SHADE_TREE_RPC_URL" in env) && !("SHADE_TREE_FROM_BLOCKS" in env), "the record's set is not mixed in");
        assert.equal(env.SHADE_TREE_EPOCH_SECONDS, "60");
      }
    }
    for (const flag of ["--from-block", "--deploy-block"]) {
      for (const [value, start] of [["7", 7n], ["0x10", 16n]]) {
        const env = childEnv([...proxy, "--contract", staked.contract, flag, value], shell);
        assert.equal(BigInt(fromBlockFor(staked.contract, env)), start, flag);
        assert.equal(env.SHADE_TREE_RPC_URL, staked.rpcUrls.join(","), "the rest still comes from the record");
      }
    }
    assert.equal(childEnv(["register-member", "1", "--network", path, "--contract", OTHER]).SHADE_TREE_GROUP_CONTRACT, OTHER);

    const refused = [
      [["--contract", OTHER, "--group-contract", PAID], /pass only one of --contract and --group-contract/],
      [["--from-block", "7", "--deploy-block", "8"], /pass only one of --from-block and --deploy-block/],
      [["--contract"], /--contract needs an address/],
      [["--contract="], /--contract needs an address/],
      [["--contract", "0x1234"], /--contract needs an address/],
      [["--group-contract"], /--group-contract needs an address/],
      [["--group-contract="], /--group-contract needs an address/],
      [["--group-contract", " "], /--group-contract needs an address/],
      [["--group-contract", "0x1234"], /--group-contract needs an address/],
      [["--group-contract", `${OTHER},0x1234`], /--group-contract needs an address/],
      [["--group-contract", `${OTHER},`], /--group-contract needs an address/],
      [["--from-block"], /--from-block needs a block number/],
      [["--deploy-block=latest"], /--deploy-block needs a block number/],
    ];
    for (const [args, reason] of refused) {
      const r = spawnCli([...proxy, ...args]);
      assert.equal(r.status, 2, r.stdout + r.stderr);
      assert.match(r.stderr, reason);
      assert.doesNotMatch(r.stderr, /supplied/, "refused before the record is resolved");
    }
    const list = `${OTHER},${PAID}`;
    assert.equal(childEnv([...proxy, "--group-contract", list]).SHADE_TREE_GROUP_CONTRACT, list, "a list of sets is allowed");

    // An empty --network must not select the default network, nor skip the record behind an onion.
    for (const before of [["proxy"], ["proxy", "--onion", ONION]]) {
      for (const network of [["--network="], ["--network", ""], ["--network= \t"], ["--network"]]) {
        const r = spawnCli([...before, ...network], { SHADE_TREE_NETWORK: "sepolia" });
        assert.equal(r.status, 2, JSON.stringify([...before, ...network]) + r.stdout + r.stderr);
        assert.match(r.stderr, /--network needs a network name or record path/);
        assert.doesNotMatch(r.stdout + r.stderr, /supplied|^ENV/m, "refused before resolution and before the client");
      }
    }
  });
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
console.log(`\n${failed ? "FAIL" : "PASS"}: pinned-network selftest (${passed} passed, ${failed} failed)`);
process.exit(failed ? 1 : 0);

// Selftest for the RPC check of scripts/doctor.mjs (issue #478, MN1): doctor tests the RPC that
// is in use. With an operator override the record's public list is never dialed. No network:
// local JSON-RPC stubs stand in for the operator's node and for the record's endpoint.

import assert from "node:assert/strict";
import http from "node:http";
import { spawn, spawnSync } from "node:child_process";
import { copyFileSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { checkRpcs, rpcOrigin, rpcsInUse } from "./doctor-rpc.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const CONTRACT = "0x" + "ab".repeat(20);

// A stub endpoint: `answers` maps a method to a result, or to { error } for a JSON-RPC error.
async function stub(answers) {
  const calls = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => { body += chunk; });
    req.on("end", () => {
      const request = JSON.parse(body);
      calls.push(request);
      const answer = answers[request.method];
      const reply = answer && answer.error
        ? { jsonrpc: "2.0", id: request.id, error: { code: -32000, message: answer.error } }
        : { jsonrpc: "2.0", id: request.id, result: answer ?? null };
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(reply));
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { url: `http://127.0.0.1:${server.address().port}`, calls, close: () => server.close() };
}
const OWN_NODE = {
  eth_chainId: "0xaa36a7",
  eth_blockNumber: "0xb44f00",
  eth_getBlockByNumber: { number: "0xb44ec0" },
  eth_getProof: { accountProof: [], storageProof: [{ key: "0x3", proof: ["0xc0"] }] },
};

function doctor(args, env) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [join(HERE, "doctor.mjs"), ...args], {
      env: { PATH: process.env.PATH, HOME: process.env.HOME, ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    child.stdout.on("data", (chunk) => { out += chunk; });
    child.stderr.on("data", (chunk) => { out += chunk; });
    child.on("close", (code) => resolve({ code, out }));
  });
}

const record = await stub(OWN_NODE);
const own = await stub(OWN_NODE);
const shallow = await stub({ ...OWN_NODE, eth_getProof: { error: "SENTINEL_PROVIDER (proof unavailable)" } });
const noFinalized = await stub({ ...OWN_NODE, eth_getBlockByNumber: null });
const recordDefaults = (name) => {
  assert.equal(name, "sepolia");
  return { SHADE_TREE_RPC_URL: `${record.url},https://fallback.example`, SHADE_TREE_CHAIN_ID: "11155111", SHADE_TREE_GROUP_CONTRACT: CONTRACT };
};

try {
  // --- which list is in use -------------------------------------------------------------------
  const none = rpcsInUse({ env: {}, argv: [], recordDefaults });
  assert.deepEqual(none.urls, [], "nothing configured: nothing to test");
  const fromRecord = rpcsInUse({ env: { SHADE_TREE_NETWORK: "sepolia" }, recordDefaults });
  assert.deepEqual(fromRecord.urls, [record.url, "https://fallback.example"]);
  assert.equal(fromRecord.source, "record sepolia");
  assert.equal(fromRecord.chainId, 11155111);
  for (const name of ["SHADENET_RPC_URL", "SHADE_TREE_RPC_URL"]) {
    const plan = rpcsInUse({ env: { SHADENET_NETWORK: "sepolia", [name]: ` ${own.url} , http://127.0.0.1:1 ` }, recordDefaults });
    assert.deepEqual(plan.urls, [own.url, "http://127.0.0.1:1"], `${name} replaces the record's list`);
    assert.equal(plan.source, name);
    assert.equal(plan.chainId, 11155111, "the record still says which chain to expect");
  }
  const flag = rpcsInUse({ env: { SHADENET_RPC_URL: "https://env.example" }, argv: ["--rpc-url", own.url], recordDefaults });
  assert.deepEqual([flag.urls, flag.source], [[own.url], "--rpc-url"], "the flag wins over the environment");
  assert.equal(rpcsInUse({ env: {}, argv: [`--rpc-url=${own.url}`] }).urls[0], own.url);
  assert.match(rpcsInUse({ env: { SHADENET_RPC_URL: "https://a.example", SHADE_TREE_RPC_URL: "https://b.example" } }).error, /both set to different values/);
  for (const raw of ["", ",", "http:///bad", "https://x/#token", `${own.url},`]) assert.ok(rpcsInUse({ env: { SHADENET_RPC_URL: raw } }).error);
  assert.deepEqual(rpcsInUse({env:{}, argv:["--rpc-url", own.url, `--rpc-url=${own.url},http://[::1]`]}).urls, [own.url, "http://[::1]"]);
  assert.equal(rpcOrigin("https://own.example/v2/secret-key"), "https://own.example", "an API key in the path is never printed");

  // --- the override is tested and the record's endpoint is not dialed -------------------------
  const overridden = await checkRpcs(rpcsInUse({ env: { SHADENET_NETWORK: "sepolia", SHADENET_RPC_URL: own.url }, recordDefaults }));
  assert.equal(record.calls.length, 0, "the record's RPC is not in use and is not dialed");
  assert.ok(own.calls.length > 0);
  assert.deepEqual(overridden.map((l) => `${l.level} ${l.what}`), [
    "ok rpc: testing 1 endpoint from SHADENET_RPC_URL, the list in use",
    `ok rpc ${own.url}: chain 11155111, head 11816704, finalized 11816640`,
  ]);
  // without an override the record's list is the one in use
  const viaRecord = await checkRpcs(rpcsInUse({ env: { SHADENET_NETWORK: "sepolia" }, recordDefaults: () => ({ SHADE_TREE_RPC_URL: record.url }) }));
  assert.ok(record.calls.length > 0 && viaRecord.every((l) => l.level === "ok"));

  // --- what an own node must serve ------------------------------------------------------------
  const light = { SHADENET_RPC_URL: own.url, SHADE_TREE_ROOT_PROVIDER: "light", SHADE_TREE_GROUP_CONTRACT: CONTRACT };
  const proven = await checkRpcs(rpcsInUse({ env: light }));
  assert.ok(proven.some((l) => l.what === `rpc ${own.url}: serves eth_getProof at finalized block 11816640`), JSON.stringify(proven));
  const proofCall = own.calls.find((c) => c.method === "eth_getProof");
  assert.deepEqual(proofCall.params, [CONTRACT, ["0x" + "3".padStart(64, "0")], "0xb44ec0"], "the proof is asked for at the finalized block, for the root slot");
  const tooShallow = await checkRpcs(rpcsInUse({ env: { ...light, SHADENET_RPC_URL: shallow.url } }));
  assert.ok(tooShallow.some((l) => l.level === "warn" && /no eth_getProof at finalized block 11816640: invalid or unavailable proof/.test(l.what)), JSON.stringify(tooShallow));
  assert.equal(tooShallow.at(-1).level, "fail");
  const untagged = await checkRpcs(rpcsInUse({ env: { SHADENET_RPC_URL: noFinalized.url } }));
  assert.ok(untagged.some((l) => l.level === "warn" && l.what.includes("no `finalized` block")) && untagged.at(-1).level === "fail", JSON.stringify(untagged));
  const headMinusN = await checkRpcs(rpcsInUse({ env: { SHADENET_RPC_URL: noFinalized.url, SHADE_TREE_CONFIRMATIONS: "6" } }));
  assert.ok(headMinusN.every((l) => l.level === "ok"), "head - N readers never ask for the finalized tag");
  const wrongChain = await checkRpcs(rpcsInUse({ env: { SHADENET_RPC_URL: own.url, SHADE_TREE_CHAIN_ID: "1" } }));
  assert.ok(wrongChain.some((l) => l.level === "fail" && l.what.endsWith("chain 11155111, expected 1")));
  // a dead first endpoint is a warning while the next one works; all dead is a failure
  const failover = await checkRpcs(rpcsInUse({ env: { SHADENET_RPC_URL: `http://127.0.0.1:1,${own.url}` } }), { timeoutMs: 2000 });
  assert.deepEqual(failover.map((l) => l.level), ["ok", "warn", "ok"]);
  const dead = await checkRpcs(rpcsInUse({ env: { SHADENET_RPC_URL: "http://127.0.0.1:1" } }), { timeoutMs: 2000 });
  assert.equal(dead.at(-1).what, "rpc: no usable endpoint in SHADENET_RPC_URL; the member set cannot be read");

  // --- the doctor command ---------------------------------------------------------------------
  record.calls.length = 0;
  own.calls.length = 0;
  // SHADE_TREE_TOR_PORT=1: one closed port instead of four probes; Tor is not under test here.
  const base = { SHADE_TREE_TOR_PORT: "1" };
  const run = await doctor([], { ...base, SHADENET_NETWORK: "sepolia", SHADENET_RPC_URL: own.url });
  assert.ok(run.out.includes(`  ok   rpc ${own.url}: chain 11155111, head 11816704, finalized 11816640`), run.out);
  assert.ok(run.out.includes("from SHADENET_RPC_URL, the list in use"), run.out);
  assert.ok(!/ethpandaops|publicnode/.test(run.out), `the bundled record's public RPCs are not tested when overridden:\n${run.out}`);
  assert.ok(own.calls.length > 0, "doctor dialed the overridden RPC");
  const legacy = await doctor([], { ...base, SHADE_TREE_RPC_URL: own.url });
  assert.ok(legacy.out.includes(`  ok   rpc ${own.url}: chain 11155111`) && legacy.out.includes("from SHADE_TREE_RPC_URL"), legacy.out);
  const flagged = await doctor(["--rpc-url", own.url], { ...base, SHADENET_RPC_URL: "http://127.0.0.1:1" });
  assert.ok(flagged.out.includes(`  ok   rpc ${own.url}: chain 11155111`) && flagged.out.includes("from --rpc-url"), flagged.out);
  for (const endpoint of [shallow.url, "http://user:SENTINEL_PASS@127.0.0.1:1"]) {
    const failed = await doctor([], { ...base, ...light, SHADENET_RPC_URL:`${endpoint}/SENTINEL_PATH?key=SENTINEL_QUERY` });
    assert.equal(failed.code, 1);
    assert.ok(failed.out.includes("no usable endpoint") && !failed.out.includes("SENTINEL"));
  }
  const down = await doctor([], { ...base, SHADENET_RPC_URL: "http://127.0.0.1:1" });
  assert.equal(down.code, 1, down.out);
  assert.ok(down.out.includes("  FAIL rpc: no usable endpoint in SHADENET_RPC_URL"), down.out);
  // through the launcher, which maps --rpc-url to the environment and fills the rest from the record
  for (const argv of [["--rpc-url", own.url], ["--rpc-url", `${own.url}/SENTINEL_PATH?q=SENTINEL_QUERY`, `--rpc-url=${own.url.replace("http://", "http://user:SENTINEL_PASS@")} `]]) {
  const cli = await new Promise((resolve) => {
    const child = spawn(process.execPath, [join(HERE, "..", "packages", "node", "bin", "shade-tree.mjs"), "doctor", "--network", "sepolia", ...argv], {
      env: { PATH: process.env.PATH, HOME: process.env.HOME, SHADENET_RPC_URL: "http://127.0.0.1:1", ...base }, stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    child.stdout.on("data", (chunk) => { out += chunk; });
    child.stderr.on("data", (chunk) => { out += chunk; });
    child.on("close", (code) => resolve({ code, out }));
  });
  assert.ok(cli.out.includes(`  ok   rpc ${own.url}: chain 11155111, head 11816704, finalized 11816640`), cli.out);
  assert.ok(!/  (ok|warn|FAIL) +rpc https:/.test(cli.out), `the record's public RPCs are not dialed:\n${cli.out}`);
  assert.ok(!cli.out.includes("SENTINEL"));
  assert.ok(cli.out.includes(`testing ${argv.length === 2 ? 1 : 2} endpoint`));
  }
  for (const broken of [{eth_blockNumber:"0x00"}, {eth_getBlockByNumber:{number:"oops"}}, {eth_getProof:{storageProof:[]}}, {eth_getProof:{storageProof:null}}]) {
    const bad = await stub({...OWN_NODE,...broken});
    try {
      const lines = await checkRpcs(rpcsInUse({env:{...light, SHADENET_RPC_URL:`${bad.url},${own.url}`}}));
      assert.ok(lines.some(l => l.level === "warn" && l.what.includes(bad.url)) && lines.at(-1).level === "ok");
    } finally { bad.close(); }
  }
  own.calls.length = 0;
  await checkRpcs(rpcsInUse({env:{...light, SHADENET_CONFIRMATIONS:"6", SHADE_TREE_GROUP_CONTRACT:`${CONTRACT},${"0x"+"12".repeat(20)}`}}));
  assert.deepEqual(own.calls.filter(c=>c.method === "eth_getProof").map(c=>[c.params[0], c.params[2]]), [[CONTRACT,"0xb44efa"],["0x"+"12".repeat(20),"0xb44efa"]]);
  // Isolate binary discovery from any native build in the checkout. Stand in only for the child.
  const fixture = mkdtempSync(join(tmpdir(), "elder-launch-"));
  try {
    const bin = join(fixture, "packages/node/bin");
    mkdirSync(bin, { recursive: true });
    const launcher = join(bin, "shade-tree.mjs");
    copyFileSync(join(HERE, "../packages/node/bin/shade-tree.mjs"), launcher);
    // A copy, not a link: the launcher's records then come from the fixture's network/, which
    // holds the committed records and a contracts-only record made here.
    cpSync(join(HERE, "../packages/node/lib"), join(bin, "../lib"), { recursive: true });
    copyFileSync(join(HERE, "../package.json"), join(fixture, "package.json"));
    mkdirSync(join(fixture, "network"));
    for (const name of ["sepolia", "sepolia-staging"]) symlinkSync(join(HERE, "../network", name), join(fixture, "network", name));
    writeFileSync(join(fixture, "shadenet-elder"), `#!${process.execPath}\nconsole.log(JSON.stringify(process.argv.slice(2)));`, { mode: 0o700 });
    for (const values of [[own.url], [own.url, record.url]]) {
      const child = spawnSync(process.execPath, [launcher, "elder", ...values.flatMap(u => ["--rpc-url", u])], { encoding:"utf8", env:{ PATH:fixture, SHADENET_RPC_URL:"inherited", SHADE_TREE_RPC_URL:"also-inherited" } });
      assert.equal(child.status, 0, child.stderr);
      assert.deepEqual(JSON.parse(child.stdout), ["run", ...values.map(u => `--rpc-url=${u}`)]);
    }
    // A record the native Elder does not bundle (only `sepolia` is): the Elder gets the record's
    // deployment.json path, which `Network::resolve` reads, plus the record's chain ID. The RPC list
    // is left for the Elder to take from that record, so it is not an explicit override.
    writeFileSync(join(fixture, "shadenet-elder"), `#!${process.execPath}\nconsole.log(JSON.stringify(["SHADE_TREE_NETWORK","SHADENET_NETWORK","SHADE_TREE_RPC_URL","SHADE_TREE_CHAIN_ID"].map(k => process.env[k] ?? null)));`);
    const staging = join(fixture, "network/sepolia-staging/deployment.json");
    for (const [cmd, env] of [["elder", {}], ["bootnode", {}], ["elder", { SHADENET_NETWORK: "sepolia-staging" }]]) {
      const child = spawnSync(process.execPath, [launcher, cmd, "--network", "sepolia-staging"], {
        encoding: "utf8", env: { PATH: fixture, ...env },
      });
      assert.equal(child.status, 0, child.stderr);
      assert.deepEqual(JSON.parse(child.stdout), [staging, env.SHADENET_NETWORK ? staging : null, null, "11155111"]);
    }
    // The current prefix alone, with no --network, names the record the same way for both
    // spellings of the command: the Elder gets the record's path under both prefixes and its chain.
    for (const cmd of ["elder", "bootnode"]) {
      const child = spawnSync(process.execPath, [launcher, cmd], { encoding: "utf8", env: { PATH: fixture, SHADENET_NETWORK: "sepolia-staging" } });
      assert.equal(child.status, 0, `${cmd}: ${child.stderr}`);
      assert.deepEqual(JSON.parse(child.stdout), [staging, staging, null, "11155111"], cmd);
    }
    // Two different names under the two prefixes stop in the launcher, before a child starts,
    // as the Elder itself would refuse them; nothing is filled from either record.
    for (const [argv, env] of [[["--network", "sepolia"], { SHADENET_NETWORK: "sepolia-staging" }], [[], { SHADENET_NETWORK: "sepolia-staging", SHADE_TREE_NETWORK: "sepolia" }]]) {
      for (const cmd of ["elder", "bootnode"]) {
        const child = spawnSync(process.execPath, [launcher, cmd, ...argv], { encoding: "utf8", env: { PATH: fixture, ...env } });
        assert.equal(child.status, 1, `${cmd} ${argv}: ${child.stdout}${child.stderr}`);
        assert.equal(child.stdout, "");
        assert.ok(child.stderr.includes("SHADENET_NETWORK and SHADE_TREE_NETWORK are both set to different values; unset one"), child.stderr);
      }
    }
    // A path is not a record name: it reaches the Elder unchanged under the prefix it came in
    // on, and the launcher fills nothing (the Elder reads chain and list from the file itself).
    const committed = join(HERE, "../network/sepolia-staging/deployment.json");
    for (const [argv, env, want] of [
      [[], { SHADENET_NETWORK: committed }, [null, committed, null, null]],
      [["--network", committed], {}, [committed, null, null, null]],
      [["--network", committed], { SHADENET_NETWORK: committed }, [committed, committed, null, null]],
    ]) {
      const child = spawnSync(process.execPath, [launcher, "elder", ...argv], { encoding: "utf8", env: { PATH: fixture, ...env } });
      assert.equal(child.status, 0, child.stderr);
      assert.deepEqual(JSON.parse(child.stdout), want);
    }
    // A blank value under the other prefix is unset, not a second value: no conflict, and the
    // blank spelling does not reach the Elder. A directory holding deployment.json is a path too.
    for (const [argv, env, want] of [
      [["--network", committed], { SHADENET_NETWORK: "" }, [committed, null, null, null]],
      [[], { SHADENET_NETWORK: committed, SHADE_TREE_NETWORK: "  " }, [null, committed, null, null]],
      [[], { SHADENET_NETWORK: " ", SHADE_TREE_NETWORK: "sepolia-staging" }, [staging, null, null, "11155111"]],
      [["--network", dirname(committed)], {}, [dirname(committed), null, null, null]],
      // Blank is what the Elder's trim leaves empty. U+0085 (NEXT LINE) is whitespace to it and
      // not to JavaScript's trim(): alone it is a dropped blank, and around a path it is trimmed
      // by the Elder, so the launcher checks the same file and passes the value on untouched.
      [[], { SHADENET_NETWORK: "\u0085", SHADE_TREE_NETWORK: "sepolia-staging" }, [staging, null, null, "11155111"]],
      [["--network", `\u0085${committed}\u0085`], {}, [`\u0085${committed}\u0085`, null, null, null]],
    ]) {
      const child = spawnSync(process.execPath, [launcher, "elder", ...argv], { encoding: "utf8", env: { PATH: fixture, ...env } });
      assert.equal(child.status, 0, `${argv} ${JSON.stringify(env)}: ${child.stderr}`);
      assert.deepEqual(JSON.parse(child.stdout), want, `${argv} ${JSON.stringify(env)}`);
    }
    // Not a record name and not a live deployment file: refused before a child starts, even with
    // no registry or stake mode set, where the Elder itself would never read the file.
    const badRecords = join(fixture, "bad-records");
    mkdirSync(join(badRecords, "empty-dir"), { recursive: true });
    const stagingRecord = JSON.parse(readFileSync(committed, "utf8"));
    writeFileSync(join(badRecords, "malformed.json"), "{not json");
    writeFileSync(join(badRecords, "schema.json"), JSON.stringify({ ...stagingRecord, schemaVersion: 7 }));
    writeFileSync(join(badRecords, "retired.json"), JSON.stringify({ ...stagingRecord, status: "retired" }));
    writeFileSync(join(badRecords, "pending.json"), JSON.stringify({ ...stagingRecord, status: "pending" }));
    const refused = (cmd, argv, env, want) => {
      const child = spawnSync(process.execPath, [launcher, cmd, ...argv], { encoding: "utf8", cwd: fixture, env: { PATH: fixture, ...env } });
      assert.equal(child.status, 1, `${cmd} ${argv} ${JSON.stringify(env)}: ${child.stdout}${child.stderr}`);
      assert.equal(child.stdout, "", "no child started");
      assert.match(child.stderr, want, `${cmd} ${argv} ${JSON.stringify(env)}`);
    };
    const notFound = /no such deployment file or directory/;
    // A directory reached through a symlink and `..`: the Elder appends deployment.json to the
    // path as given, so the operating system follows `link` before it applies `..`. In `live-here`
    // the directory holds a live record and the link's real parent a retired one; in `live-there`
    // it is the other way round. Cancelling `link/..` textually would read the wrong one of each.
    const live = JSON.stringify(stagingRecord), retiredRecord = JSON.stringify({ ...stagingRecord, status: "retired" });
    for (const [name, here, there] of [["live-here", live, retiredRecord], ["live-there", retiredRecord, live]]) {
      const base = join(fixture, "symlinks", name);
      mkdirSync(join(base, "other/subdir"), { recursive: true });
      writeFileSync(join(base, "deployment.json"), here);
      writeFileSync(join(base, "other/deployment.json"), there);
      symlinkSync("other/subdir", join(base, "link"));
    }
    for (const cmd of ["elder", "bootnode"]) {
      for (const tail of ["", "/"]) {
        refused(cmd, ["--network", `./symlinks/live-here/link/..${tail}`], {}, /\.\/symlinks\/live-here\/link\/\.\.\/deployment\.json: retired deployment record/);
        refused(cmd, [], { SHADENET_NETWORK: `./symlinks/live-here/link/..${tail}` }, /link\/\.\.\/deployment\.json: retired deployment record/);
        for (const [argv, env, want] of [
          [["--network", `./symlinks/live-there/link/..${tail}`], {}, [`./symlinks/live-there/link/..${tail}`, null, null, null]],
          [[], { SHADENET_NETWORK: `./symlinks/live-there/link/..${tail}` }, [null, `./symlinks/live-there/link/..${tail}`, null, null]],
        ]) {
          const child = spawnSync(process.execPath, [launcher, cmd, ...argv], { encoding: "utf8", cwd: fixture, env: { PATH: fixture, ...env } });
          assert.equal(child.status, 0, `${cmd} ${argv} ${JSON.stringify(env)}: ${child.stderr}`);
          assert.deepEqual(JSON.parse(child.stdout), want, `${cmd} ${argv} ${JSON.stringify(env)}`);
        }
      }
      // U+FEFF is not whitespace to the Elder: it stays part of the value, so a path behind it
      // names no file, and alone it is a second, different network value.
      refused(cmd, ["--network", `\uFEFF${committed}`], {}, notFound);
      refused(cmd, ["--network", "sepolia-staging"], { SHADENET_NETWORK: "\uFEFF" }, /SHADENET_NETWORK and SHADE_TREE_NETWORK are both set to different values; unset one/);
      refused(cmd, ["--network", "sepolia_staging"], {}, /SHADE_TREE_NETWORK=sepolia_staging: not a network record name/);
      refused(cmd, [], { SHADE_TREE_NETWORK: "sepolia_staging" }, /SHADE_TREE_NETWORK=sepolia_staging: not a network record name/);
      refused(cmd, [], { SHADENET_NETWORK: "sepolia_staging" }, /SHADENET_NETWORK=sepolia_staging: not a network record name/);
      refused(cmd, ["--network", "./missing/deployment.json"], {}, notFound);
      refused(cmd, [], { SHADENET_NETWORK: "./missing/deployment.json" }, notFound);
      refused(cmd, ["--network", "./bad-records/empty-dir"], {}, /holds no deployment\.json/);
      refused(cmd, ["--network", "./bad-records/malformed.json"], {}, /invalid JSON/);
      refused(cmd, [], { SHADENET_NETWORK: "./bad-records/schema.json" }, /invalid record\n  schemaVersion: must be 1 or 2/);
      refused(cmd, ["--network", "./bad-records/retired.json"], {}, /retired deployment record/);
      refused(cmd, [], { SHADE_TREE_NETWORK: join(badRecords, "retired.json") }, /retired deployment record/);
      refused(cmd, ["--network", "./bad-records/pending.json"], {}, /deployment record is pending/);
    }
    // A valid path with an explicit registry: the path and the registry reach the Elder as
    // given. The path supplies no registry and no chain of its own; the Elder reads the file.
    writeFileSync(join(fixture, "shadenet-elder"), `#!${process.execPath}\nconsole.log(JSON.stringify(["SHADE_TREE_NETWORK","SHADENET_NETWORK","SHADE_TREE_GATEWAY_REGISTRY","SHADE_TREE_CHAIN_ID","SHADE_TREE_RPC_URL"].map(k => process.env[k] ?? null)));`);
    const explicitRegistry = "0x" + "cd".repeat(20);
    for (const [argv, env, want] of [
      [["--network", committed], { SHADE_TREE_GATEWAY_REGISTRY: explicitRegistry }, [committed, null, explicitRegistry, null, null]],
      [[], { SHADENET_NETWORK: committed, SHADE_TREE_NETWORK: "", SHADE_TREE_GATEWAY_REGISTRY: explicitRegistry }, [null, committed, explicitRegistry, null, null]],
    ]) {
      const child = spawnSync(process.execPath, [launcher, "elder", ...argv], { encoding: "utf8", env: { PATH: fixture, ...env } });
      assert.equal(child.status, 0, child.stderr);
      assert.deepEqual(JSON.parse(child.stdout), want);
    }
    // A blank spelling beside a set one is dropped before the config check. That check reads only
    // the SHADE_TREE_ spelling, so a blank legacy value beside a valid current one would stop the
    // launcher although the Elder is never handed the blank. The config check is on throughout.
    const PAIR_KEYS = ["SHADE_TREE_NETWORK", "SHADENET_NETWORK", "SHADE_TREE_GATEWAY_REGISTRY", "SHADENET_GATEWAY_REGISTRY", "SHADE_TREE_CONFIRMATIONS", "SHADENET_CONFIRMATIONS", "SHADE_TREE_CHAIN_ID"];
    writeFileSync(join(fixture, "shadenet-elder"), `#!${process.execPath}\nconsole.log(JSON.stringify(Object.fromEntries(${JSON.stringify(PAIR_KEYS)}.map(k => [k, process.env[k] ?? null]))));`);
    const at = (cwd, cmd, argv, env) => spawnSync(process.execPath, [launcher, cmd, ...argv], { encoding: "utf8", cwd, env: { PATH: fixture, ...env } });
    const handed = (cwd, cmd, argv, env) => {
      const child = at(cwd, cmd, argv, env);
      assert.equal(child.status, 0, `${cmd} ${argv} ${JSON.stringify(env)}: ${child.stderr}`);
      return JSON.parse(child.stdout);
    };
    const stopped = (cwd, cmd, argv, env, want) => {
      const child = at(cwd, cmd, argv, env);
      assert.equal(child.status, 1, `${cmd} ${argv} ${JSON.stringify(env)}: ${child.stdout}${child.stderr}`);
      assert.equal(child.stdout, "", "no child started");
      assert.match(child.stderr, want, `${cmd} ${argv} ${JSON.stringify(env)}`);
    };
    const noPair = Object.fromEntries(PAIR_KEYS.map((k) => [k, null]));
    const otherRegistry = "0x" + "12".repeat(20);
    for (const cmd of ["elder", "bootnode"]) {
      for (const blank of [" ", "\u0085", "\u2003\u0085"]) {
        const tag = `${cmd} blank=${JSON.stringify(blank)}`;
        assert.deepEqual(handed(fixture, cmd, [], { SHADENET_NETWORK: committed, SHADENET_CONFIRMATIONS: "2", SHADE_TREE_CONFIRMATIONS: blank }),
          { ...noPair, SHADENET_NETWORK: committed, SHADENET_CONFIRMATIONS: "2" }, tag);
        assert.deepEqual(handed(fixture, cmd, ["--network", committed], { SHADENET_GATEWAY_REGISTRY: explicitRegistry, SHADE_TREE_GATEWAY_REGISTRY: blank }),
          { ...noPair, SHADE_TREE_NETWORK: committed, SHADENET_GATEWAY_REGISTRY: explicitRegistry }, tag);
        assert.deepEqual(handed(fixture, cmd, [], { SHADENET_NETWORK: committed, SHADENET_CONFIRMATIONS: "2", SHADE_TREE_CONFIRMATIONS: blank, SHADENET_GATEWAY_REGISTRY: explicitRegistry, SHADE_TREE_GATEWAY_REGISTRY: blank }),
          { ...noPair, SHADENET_NETWORK: committed, SHADENET_CONFIRMATIONS: "2", SHADENET_GATEWAY_REGISTRY: explicitRegistry }, tag);
        // The other way round, the set legacy spelling stays and the blank current one goes.
        assert.deepEqual(handed(fixture, cmd, ["--network", committed], { SHADE_TREE_CONFIRMATIONS: "2", SHADENET_CONFIRMATIONS: blank, SHADE_TREE_GATEWAY_REGISTRY: explicitRegistry, SHADENET_GATEWAY_REGISTRY: blank }),
          { ...noPair, SHADE_TREE_NETWORK: committed, SHADE_TREE_CONFIRMATIONS: "2", SHADE_TREE_GATEWAY_REGISTRY: explicitRegistry }, tag);
        // With a named record too: the confirmation depth is no record default, so only the
        // sweep keeps the blank legacy spelling from the config check.
        assert.deepEqual(handed(fixture, cmd, ["--network", "sepolia-staging"], { SHADENET_CONFIRMATIONS: "2", SHADE_TREE_CONFIRMATIONS: blank }),
          { ...noPair, SHADE_TREE_NETWORK: staging, SHADE_TREE_GATEWAY_REGISTRY: stagingRecord.elder.gatewayRegistry, SHADENET_CONFIRMATIONS: "2", SHADE_TREE_CHAIN_ID: "11155111" }, tag);
      }
      // Two different non-blank values are not the launcher's to settle: both reach the Elder,
      // which refuses them. A non-blank legacy value the config check rejects still stops here,
      // and U+FEFF is not blank.
      assert.deepEqual(handed(fixture, cmd, [], { SHADENET_NETWORK: committed, SHADENET_CONFIRMATIONS: "2", SHADE_TREE_CONFIRMATIONS: "3" }),
        { ...noPair, SHADENET_NETWORK: committed, SHADENET_CONFIRMATIONS: "2", SHADE_TREE_CONFIRMATIONS: "3" }, cmd);
      assert.deepEqual(handed(fixture, cmd, ["--network", committed], { SHADENET_GATEWAY_REGISTRY: explicitRegistry, SHADE_TREE_GATEWAY_REGISTRY: otherRegistry }),
        { ...noPair, SHADE_TREE_NETWORK: committed, SHADENET_GATEWAY_REGISTRY: explicitRegistry, SHADE_TREE_GATEWAY_REGISTRY: otherRegistry }, cmd);
      stopped(fixture, cmd, [], { SHADENET_NETWORK: committed, SHADENET_CONFIRMATIONS: "2", SHADE_TREE_CONFIRMATIONS: "x" }, /config invalid for role "bootnode":\n.*SHADE_TREE_CONFIRMATIONS/);
      stopped(fixture, cmd, [], { SHADENET_NETWORK: committed, SHADENET_CONFIRMATIONS: "2", SHADE_TREE_CONFIRMATIONS: "\uFEFF" }, /config invalid for role "bootnode":\n.*SHADE_TREE_CONFIRMATIONS/);
      stopped(fixture, cmd, ["--network", committed], { SHADENET_GATEWAY_REGISTRY: explicitRegistry, SHADE_TREE_GATEWAY_REGISTRY: "\uFEFF" }, /config invalid for role "bootnode":\n.*SHADE_TREE_GATEWAY_REGISTRY/);
    }
    // A record name with whitespace around it. The Elder trims the value and takes its bundled
    // `sepolia` before it looks at any path, while a path check would read ./sepolia in the
    // working directory. Here that directory holds a live record that is not the bundled one, so
    // accepting the padded name would check one record and run on the other. It is refused under
    // either prefix and from the flag, with the two unambiguous spellings named.
    const collision = join(fixture, "collision");
    mkdirSync(join(collision, "sepolia"), { recursive: true });
    mkdirSync(join(collision, "sepolia-staging"));
    const bundled = join(fixture, "network/sepolia/deployment.json");
    assert.notEqual(live, readFileSync(bundled, "utf8"));
    writeFileSync(join(collision, "sepolia/deployment.json"), live);
    writeFileSync(join(collision, "sepolia-staging/deployment.json"), live);
    for (const cmd of ["elder", "bootnode"]) {
      for (const padded of [" sepolia ", "\u0085sepolia\u0085", " sepolia", "sepolia\u0085", "\tsepolia\u2003"]) {
        const guidance = /whitespace around the record name; use sepolia for the network record or \.\/sepolia for a directory in the working directory/;
        for (const cwd of [collision, fixture]) {
          stopped(cwd, cmd, ["--network", padded], {}, guidance);
          stopped(cwd, cmd, [], { SHADE_TREE_NETWORK: padded }, guidance);
          stopped(cwd, cmd, [], { SHADENET_NETWORK: padded }, guidance);
          stopped(cwd, cmd, [], { SHADENET_NETWORK: padded, SHADE_TREE_NETWORK: padded, SHADE_TREE_GATEWAY_REGISTRY: explicitRegistry }, guidance);
        }
        // The raw values are compared first, as the Elder compares them.
        stopped(collision, cmd, ["--network", "sepolia"], { SHADENET_NETWORK: padded }, /SHADENET_NETWORK and SHADE_TREE_NETWORK are both set to different values; unset one/);
      }
      stopped(collision, cmd, [], { SHADENET_NETWORK: " sepolia " }, /^shade-tree \w+: SHADENET_NETWORK=" sepolia ": whitespace/);
      stopped(collision, cmd, ["--network", "\u0085sepolia\u0085"], {}, /SHADE_TREE_NETWORK="\\u\{85\}sepolia\\u\{85\}": whitespace/);
      stopped(collision, cmd, [], { SHADENET_NETWORK: "\u0085sepolia-staging " }, /use sepolia-staging for the network record or \.\/sepolia-staging for a directory/);
      // U+FEFF is not whitespace to the Elder, so this is no padded name: it names no record and no file.
      stopped(collision, cmd, ["--network", "\uFEFFsepolia"], {}, notFound);
      // The bare name is the record, whatever the working directory holds, and an explicit
      // ./sepolia is the directory there, also with whitespace around it (the Elder trims it).
      assert.deepEqual(handed(collision, cmd, ["--network", "sepolia"], {}),
        { ...noPair, SHADE_TREE_NETWORK: bundled, SHADE_TREE_GATEWAY_REGISTRY: JSON.parse(readFileSync(bundled, "utf8")).elder.gatewayRegistry, SHADE_TREE_CHAIN_ID: "11155111" }, cmd);
      assert.deepEqual(handed(collision, cmd, [], { SHADENET_NETWORK: "sepolia" }).SHADENET_NETWORK, bundled, cmd);
      for (const path of ["./sepolia", "./sepolia/", " ./sepolia ", "\u0085./sepolia\u0085", "./sepolia/deployment.json"]) {
        assert.deepEqual(handed(collision, cmd, ["--network", path], {}), { ...noPair, SHADE_TREE_NETWORK: path }, `${cmd} ${JSON.stringify(path)}`);
        assert.deepEqual(handed(collision, cmd, [], { SHADENET_NETWORK: path }), { ...noPair, SHADENET_NETWORK: path }, `${cmd} ${JSON.stringify(path)}`);
      }
    }
    // A record with contracts.json and no deployment.json: the launcher passes no name on, so
    // the record's registry, RPC and chain must all arrive as variables. Without the chain an
    // onchain Elder refuses to start.
    const registry = "0x" + "ab".repeat(20);
    mkdirSync(join(fixture, "network/contracts-only"));
    const contractsRecord = { network: "contracts-only", chainId: 17000, status: "live", rpcUrl: "https://rpc.example.test", contracts: { gatewayRegistry: registry, stakedReputationSet: null } };
    writeFileSync(join(fixture, "network/contracts-only/contracts.json"), JSON.stringify(contractsRecord));
    const KEYS = ["SHADE_TREE_NETWORK", "SHADENET_NETWORK", "SHADE_TREE_RPC_URL", "SHADENET_RPC_URL", "SHADE_TREE_CHAIN_ID", "SHADENET_CHAIN_ID", "SHADE_TREE_GATEWAY_REGISTRY"];
    writeFileSync(join(fixture, "shadenet-elder"), `#!${process.execPath}\nconsole.log(JSON.stringify({ argv: process.argv.slice(2), env: Object.fromEntries(${JSON.stringify(KEYS)}.map(k => [k, process.env[k] ?? null])) }));`);
    const launch = (cmd, argv, env) => {
      const child = spawnSync(process.execPath, [launcher, cmd, ...argv], { encoding: "utf8", env: { PATH: fixture, ...env } });
      assert.equal(child.status, 0, `${cmd} ${argv}: ${child.stderr}`);
      return JSON.parse(child.stdout);
    };
    const none = Object.fromEntries(KEYS.map((k) => [k, null]));
    const fromRecord = { ...none, SHADE_TREE_RPC_URL: "https://rpc.example.test", SHADE_TREE_CHAIN_ID: "17000", SHADE_TREE_GATEWAY_REGISTRY: registry };
    for (const cmd of ["elder", "bootnode"]) {
      for (const [argv, env] of [[["--network", "contracts-only"], {}], [[], { SHADENET_NETWORK: "contracts-only" }]]) {
        const got = launch(cmd, argv, env);
        assert.deepEqual(got, { argv: ["run"], env: fromRecord }, `${cmd} ${argv} ${JSON.stringify(env)}`);
      }
    }
    // An explicit chain under either prefix is kept and the record's is not added beside it.
    assert.deepEqual(launch("elder", ["--network", "contracts-only"], { SHADENET_CHAIN_ID: "5" }).env, { ...fromRecord, SHADE_TREE_CHAIN_ID: null, SHADENET_CHAIN_ID: "5" });
    assert.deepEqual(launch("elder", ["--network", "contracts-only"], { SHADE_TREE_CHAIN_ID: "5" }).env, { ...fromRecord, SHADE_TREE_CHAIN_ID: "5" });
    // A blank chain under either prefix is unset: the record's chain fills the legacy one and the
    // blank spelling is removed, since the Elder compares the raw strings and would refuse ""
    // beside "17000" as two different values.
    // Blank is judged as the Elder's trim does: U+0085 alone is blank, also beside a filled or
    // an explicit spelling, and beside a blank registry or RPC list the record still fills them.
    const NEL = "\u0085", BOM = "\uFEFF";
    for (const env of [{ SHADENET_CHAIN_ID: "" }, { SHADENET_CHAIN_ID: "   " }, { SHADENET_CHAIN_ID: "", SHADE_TREE_CHAIN_ID: "" }, { SHADENET_CHAIN_ID: " ", SHADE_TREE_CHAIN_ID: "\t" }, { SHADE_TREE_CHAIN_ID: "" },
      { SHADENET_CHAIN_ID: NEL }, { SHADE_TREE_CHAIN_ID: NEL }, { SHADENET_CHAIN_ID: `${NEL}\u2003`, SHADE_TREE_CHAIN_ID: NEL }, { SHADENET_CHAIN_ID: NEL, SHADE_TREE_CHAIN_ID: "17000" },
      { SHADENET_GATEWAY_REGISTRY: NEL }, { SHADE_TREE_GATEWAY_REGISTRY: NEL }, { SHADENET_RPC_URL: NEL }, { SHADE_TREE_RPC_URL: NEL }]) {
      for (const [cmd, argv, extra] of [["elder", ["--network", "contracts-only"], {}], ["bootnode", [], { SHADENET_NETWORK: "contracts-only" }]]) {
        assert.deepEqual(launch(cmd, argv, { ...extra, ...env }).env, fromRecord, `${cmd} ${JSON.stringify(env)}`);
      }
    }
    // An explicit chain beside a U+0085 alias is kept and reaches the Elder alone, in either order.
    assert.deepEqual(launch("elder", ["--network", "contracts-only"], { SHADENET_CHAIN_ID: NEL, SHADE_TREE_CHAIN_ID: "5" }).env, { ...fromRecord, SHADE_TREE_CHAIN_ID: "5" });
    assert.deepEqual(launch("bootnode", [], { SHADENET_NETWORK: "contracts-only", SHADENET_CHAIN_ID: "5", SHADE_TREE_CHAIN_ID: NEL }).env, { ...fromRecord, SHADE_TREE_CHAIN_ID: null, SHADENET_CHAIN_ID: "5" });
    // U+FEFF is not whitespace to the Elder, so it is a value: nothing is filled beside or over
    // it and it is not removed, also where it disagrees with the other spelling. The Elder then
    // refuses it with its own message. (The config check is skipped for the registry case
    // because it would stop the launcher first; the point is that the record does not replace it.)
    assert.deepEqual(launch("elder", ["--network", "contracts-only"], { SHADENET_CHAIN_ID: BOM }).env, { ...fromRecord, SHADE_TREE_CHAIN_ID: null, SHADENET_CHAIN_ID: BOM });
    assert.deepEqual(launch("elder", ["--network", "contracts-only"], { SHADE_TREE_CHAIN_ID: BOM }).env, { ...fromRecord, SHADE_TREE_CHAIN_ID: BOM });
    assert.deepEqual(launch("elder", ["--network", "contracts-only"], { SHADENET_CHAIN_ID: BOM, SHADE_TREE_CHAIN_ID: "17000" }).env, { ...fromRecord, SHADENET_CHAIN_ID: BOM });
    assert.deepEqual(launch("bootnode", [], { SHADENET_NETWORK: "contracts-only", SHADENET_CHAIN_ID: "17000", SHADE_TREE_CHAIN_ID: BOM }).env, { ...fromRecord, SHADE_TREE_CHAIN_ID: BOM, SHADENET_CHAIN_ID: "17000" });
    assert.deepEqual(launch("elder", ["--network", "contracts-only"], { SHADE_TREE_RPC_URL: BOM }).env, { ...fromRecord, SHADE_TREE_RPC_URL: BOM });
    assert.deepEqual(launch("elder", ["--network", "contracts-only"], { SHADENET_RPC_URL: BOM }).env, { ...fromRecord, SHADE_TREE_RPC_URL: null, SHADENET_RPC_URL: BOM });
    assert.deepEqual(launch("elder", ["--network", "contracts-only"], { SHADE_TREE_SKIP_VALIDATE: "1", SHADE_TREE_GATEWAY_REGISTRY: BOM }).env, { ...fromRecord, SHADE_TREE_GATEWAY_REGISTRY: BOM });
    assert.deepEqual(launch("elder", ["--network", "contracts-only"], { SHADENET_GATEWAY_REGISTRY: BOM }).env, { ...fromRecord, SHADE_TREE_GATEWAY_REGISTRY: null });
    // The same for the RPC list and the registry: a blank current spelling is dropped and the
    // record fills the legacy one.
    assert.deepEqual(launch("elder", ["--network", "contracts-only"], { SHADENET_RPC_URL: " ", SHADENET_GATEWAY_REGISTRY: "" }).env, fromRecord);
    // An explicit current-prefix registry wins over the record's, which is then not filled beside it.
    const ownRegistry = "0x" + "ef".repeat(20);
    assert.deepEqual(launch("elder", ["--network", "contracts-only"], { SHADENET_GATEWAY_REGISTRY: ownRegistry }).env, { ...fromRecord, SHADE_TREE_GATEWAY_REGISTRY: null });
    // Two different non-blank chains are the operator's conflict, not the launcher's: both reach
    // the Elder unchanged, which refuses them with its own message.
    assert.deepEqual(launch("elder", ["--network", "contracts-only"], { SHADENET_CHAIN_ID: "5", SHADE_TREE_CHAIN_ID: "7" }).env, { ...fromRecord, SHADE_TREE_CHAIN_ID: "7", SHADENET_CHAIN_ID: "5" });
    // An explicit RPC list wins over the record's while the record's chain still arrives.
    assert.deepEqual(launch("elder", ["--network", "contracts-only", "--rpc-url", own.url], {}), { argv: ["run", `--rpc-url=${own.url}`], env: { ...fromRecord, SHADE_TREE_RPC_URL: null } });
    assert.deepEqual(launch("bootnode", [], { SHADENET_NETWORK: "contracts-only", SHADENET_RPC_URL: own.url }).env, { ...fromRecord, SHADE_TREE_RPC_URL: null, SHADENET_RPC_URL: own.url });
    assert.deepEqual(launch("elder", ["--network", "contracts-only"], { SHADE_TREE_RPC_URL: own.url }).env, { ...fromRecord, SHADE_TREE_RPC_URL: own.url });
    // A retired contracts record configures nothing, the chain included.
    writeFileSync(join(fixture, "network/contracts-only/contracts.json"), JSON.stringify({ ...contractsRecord, status: "retired" }));
    const retired = spawnSync(process.execPath, [launcher, "elder", "--network", "contracts-only"], { encoding: "utf8", env: { PATH: fixture } });
    assert.equal(retired.status, 1, retired.stdout);
    assert.equal(retired.stdout, "");
    assert.ok(retired.stderr.includes("retired deployment record"), retired.stderr);
  } finally { rmSync(fixture, { recursive:true, force:true }); }
  const quiet = await doctor([], base);
  assert.ok(quiet.out.includes("  ok   rpc: none configured, nothing to test"), quiet.out);
  assert.equal(record.calls.length, 0, "the record stub was never dialed by doctor");

  console.log("doctor selftest: ok");
} finally {
  for (const server of [record, own, shallow, noFinalized]) server.close();
}

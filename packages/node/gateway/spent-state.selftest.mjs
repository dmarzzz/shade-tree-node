// OPS-17: the spent set survives a gateway restart (fast lane, temp dir only).
//   - an exported snapshot restores into a fresh set: a second distinct share under a restored
//     nullifier still slashes, and an exact late replay is still refused;
//   - expired entries are neither exported nor imported;
//   - the persister writes 0600 atomically, skips unchanged snapshots, tolerates a missing file,
//     refuses a corrupt snapshot, and SHADE_TREE_SPENT_STATE_FILE=off disables it.
//   node packages/node/gateway/spent-state.selftest.mjs
import assert from "node:assert/strict";
import fs, { mkdtempSync, rmSync, statSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { makeSpentSet, makeSpentStatePersister, spentStatePath } from "./gateway.mjs";

let clock = 1_000_000;
const now = () => clock;
const slashed = [];
const mk = () => makeSpentSet({
  now,
  ttlMs: 120_000,
  replayWindowMs: 5_000,
  reconstruct: () => 7n,
  derive: () => "leaf",
  slash: async (commitment) => { slashed.push(commitment); },
});

const dir = mkdtempSync(join(tmpdir(), "shade-spent-"));
const path = join(dir, "spent-set.json");
try {
  const legacy = mk();
  const fixture = JSON.parse(readFileSync(new URL("../../../testdata/spent-v1.json", import.meta.url)));
  for (const e of fixture.entries) e.at = clock - e.at;
  for (const pair of fixture.envs) pair[1] = clock - pair[1];
  legacy.importState(fixture);
  const share = { x: "1", y: "9" };
  assert.equal((await legacy.admit("11", share, { nonce: "a|b" })).action, "replay");
  // Each retry appears twice, in both orders, so only the earliest time may win.
  for (const nonce of ["late|retry", "early|retry"]) {
    assert.equal((await legacy.admit("11", share, { nonce })).action, "replayed-envelope", nonce);
  }
  for (const n of ["12", "13"]) assert.equal((await legacy.admit(n, { x: "3", y: "9" })).action, "slashed");
  assert.deepEqual(slashed, []);
  fixture.entries[3].n = "invalid";
  writeFileSync(path, JSON.stringify(fixture));
  assert.throws(() => makeSpentStatePersister(mk(), { path }).load(), (error) => {
    assert.match(error.message, /cannot restore spent snapshot/);
    assert.ok(error.message.includes(path), "error names the snapshot file");
    assert.match(error.message, /do not delete/);
    return true;
  });

  // A second `entries` member must not shadow the live one (raw text, never pre-parsed).
  const live = `{"n":"11","xs":["1"],"first":{"x":"1","y":"9"},"slashed":false,"at":${clock}}`;
  writeFileSync(path, `{"version":1,"entries":[${live}],"envs":[],"entries":[]}`);
  assert.throws(() => makeSpentStatePersister(mk(), { path }).load(), /cannot restore spent snapshot.*duplicate JSON key "entries"/);
  writeFileSync(path, String.raw`{"version":1,"entries":[${live}],"envs":[],"\u0065ntries":[]}`);
  assert.throws(() => makeSpentStatePersister(mk(), { path }).load(), /duplicate JSON key "entries"/, "escaped duplicate");
  writeFileSync(path, `{"version":1,"entries":[{"n":"11","n":"12","xs":[],"first":{"x":"1","y":"9"},"slashed":false,"at":${clock}}],"envs":[]}`);
  assert.throws(() => makeSpentStatePersister(mk(), { path }).load(), /duplicate JSON key "n"/, "nested duplicate");
  writeFileSync(path, `{"version":1,"entries":[${live},${live.replace("\"11\"", "\"12\"")}],"envs":[[${JSON.stringify('11|1|a\\"}{,"entries"')},${clock}]]}`);
  assert.equal(makeSpentStatePersister(mk(), { path }).load(), 2, "repeated keys in sibling objects and key-like string values are fine");

  const a = mk();
  assert.equal((await a.admit("11", { x: "1", y: "10" }, { nonce: "k" })).action, "first");
  assert.equal((await a.admit("12", { x: "2", y: "20" }, { nonce: "k" })).action, "first");
  const p = makeSpentStatePersister(a, { path });
  assert.equal(p.flush(), true, "first flush writes");
  assert.equal(p.flush(), false, "unchanged snapshot is not rewritten");
  assert.equal(statSync(path).mode & 0o777, 0o600, "snapshot is 0600");

  // A file sync error preserves the previous snapshot. A directory sync error happens
  // after replacement. In either case the same state must be retried on the next flush.
  const stages = process.platform === "win32" ? ["file"] : ["file", "directory"];
  for (const stage of stages) {
    const testPath = join(dir, `sync-${stage}.json`);
    const empty = mk();
    let current = empty;
    const calls = [];
    let fail = false;
    const persister = makeSpentStatePersister({ exportState: () => current.exportState() }, { path: testPath, fs: {
      ...fs,
      fsyncSync(fd) {
        const kind = fs.fstatSync(fd).isDirectory() ? "directory" : "file";
        calls.push(kind);
        if (fail && kind === stage) throw new Error("simulated sync failure");
        fs.fsyncSync(fd);
      },
      renameSync(src, dest) {
        calls.push("rename");
        fs.renameSync(src, dest);
      },
    } });
    assert.equal(persister.flush(), true);
    const previous = readFileSync(testPath, "utf8");
    calls.length = 0;
    current = a;
    fail = true;
    assert.equal(persister.flush(), false);
    if (stage === "file") {
      assert.deepEqual(calls, ["file"]);
      assert.equal(readFileSync(testPath, "utf8"), previous);
    } else {
      assert.deepEqual(calls, ["file", "rename", "directory"]);
      assert.equal(JSON.parse(readFileSync(testPath, "utf8")).entries.length, 2);
      // The target now contains the new data. Returning to the last successful state
      // still requires a write because the directory sync failed after replacement.
      current = empty;
    }
    assert.ok(fs.readdirSync(dir).every((name) => !name.endsWith(".tmp")));
    fail = false;
    calls.length = 0;
    assert.equal(persister.flush(), true, "retry after a failed sync");
    assert.deepEqual(calls, process.platform === "win32" ? ["file", "rename"] : ["file", "rename", "directory"]);
    assert.equal(JSON.parse(readFileSync(testPath, "utf8")).entries.length, stage === "file" ? 2 : 0);
    assert.equal(persister.flush(), false, "skip only after a successful flush");
  }

  // Restart: a fresh set restores both nullifiers.
  clock += 30_000;
  const b = mk();
  assert.equal(makeSpentStatePersister(b, { path }).load(), 2);
  assert.equal((await b.admit("11", { x: "1", y: "10" }, { nonce: "k" })).action, "replayed-envelope", "late exact replay still refused after restart");
  const r = await b.admit("11", { x: "3", y: "30" }, { nonce: "k2" });
  assert.equal(r.action, "slash", "a second distinct share after restart still slashes");
  assert.deepEqual(slashed, ["leaf"]);
  assert.equal((await b.admit("11", { x: "4", y: "40" })).action, "slashed", "slashed flag survives");

  // Expiry: entries older than ttl are dropped on export and on import.
  clock += 200_000;
  assert.equal(b.exportState().entries.length, 0, "expired entries are not exported");
  const c = mk();
  assert.equal(makeSpentStatePersister(c, { path }).load(), 0, "expired snapshot restores nothing");

  // Only missing files start empty.
  writeFileSync(path, "{not json");
  assert.throws(() => makeSpentStatePersister(mk(), { path }).load(), /cannot restore/);
  assert.equal(makeSpentStatePersister(mk(), { path: join(dir, "absent.json") }).load(), 0);
  // Rust pins this fixture to its actual post-commit, pre-compaction snapshot.
  // The journal holds an additional admission that this gateway cannot recover.
  const walSnapshot = new URL("../../../testdata/spent-v2.json", import.meta.url);
  assert.throws(() => makeSpentStatePersister(mk(), { path: walSnapshot }).load(), /unsupported or oversized spent snapshot/);

  // Path resolution.
  assert.equal(spentStatePath({ SHADE_TREE_SPENT_STATE_FILE: "off" }), null);
  assert.equal(spentStatePath({ SHADE_TREE_SPENT_STATE_FILE: path }), path);
  const disabled = makeSpentStatePersister(mk(), { path: null });
  assert.equal(disabled.flush(), false);
  assert.ok(fs.readdirSync(dir).every((name) => !name.startsWith(".spent-")), "no snapshot temp file left behind");
} finally {
  rmSync(dir, { recursive: true, force: true });
}
console.log("PASS: spent set persists across restarts");

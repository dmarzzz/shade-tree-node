import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync, unlinkSync, rmSync, utimesSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { allocatePersistentSlot } from '../client/slot-state.mjs';

process.env.SHADE_TREE_RLN_IDENTIFIER = '1';
process.env.SHADE_TREE_FROM_BLOCK = '0x1';
delete process.env.SHADE_TREE_FROM_BLOCKS;
delete process.env.SHADE_TREE_CONFIRMATIONS;
const { identityFor, identityCommitmentOf, rateCommitmentOf, newGroup, proveForSlot, requestSignal, cleanUp } = await import('./rln.mjs');
const { NodeRootProvider, reconstructRoot, _internals: { TOPIC } } = await import('./root-provider.mjs');
const vector = JSON.parse(readFileSync(new URL('./parity-vector.json', import.meta.url)));
const id = identityFor(42n);
const leaves = [1, 8, 32, 65535].map(limit => String(rateCommitmentOf(id, limit)));
const group = newGroup(leaves);
group.removeMember(1);
const proof = group.generateMerkleProof(2);
assert.deepEqual({ commitment: String(identityCommitmentOf(id)), leaves, root: String(group.root),
  siblings: proof.siblings.map(String), indices: proof.pathIndices }, vector);
console.log('Rust commitment, tier, sparse root and path vectors: PASS');

const dir = mkdtempSync(join(tmpdir(), 'slot-parity-'));
try {
  const path = join(dir, 'cursor');
  const lock = path + '.lock';
  writeFileSync(lock, '');
  utimesSync(lock, 1, 1);
  const allocate = () => allocatePersistentSlot({ path, epoch: 10, limit: 8, lockTimeoutMs: 5 });
  assert.throws(allocate, { code: 'SHADE_TREE_SLOT_STATE_LOCKED' });
  assert.equal(readFileSync(lock, 'utf8'), '');
  unlinkSync(lock);
  assert.equal(allocate().slot, 0);
} finally { rmSync(dir, { recursive: true }); }
console.log('Rust file fence: PASS');

let head = 1, fork = 0, failure = false, badParent = false, changeDuringReplay = false;
let delaySuffix = false;
const logs = [], ranges = [];
const word = n => '0x' + BigInt(n).toString(16).padStart(64, '0');
const hash = n => word(n + fork * 10000);
const append = (leaf, topic = TOPIC.registeredV4) => logs.push({ blockNumber: ++head, logIndex: 0, topics: [topic, word(leaf)] });
const originalFetch = globalThis.fetch;
globalThis.fetch = async (_, { body }) => {
  const { method, params, id } = JSON.parse(body);
  let result;
  if (method === 'eth_getBlockByNumber') {
    const n = params[0] === 'finalized' ? head : Number(params[0]);
    result = { number: '0x' + n.toString(16), hash: hash(n), parentHash: hash(badParent ? 999 : n - 1) };
  } else if (method === 'eth_call') {
    const removed = logs.filter(l => l.topics[0] === TOPIC.slashedV4).length;
    result = word(logs.length - removed * (params[0].data === '0xfc7e9c6f' ? 1 : 2));
  } else {
    assert.equal(method, 'eth_getLogs');
    const { fromBlock, toBlock } = params[0];
    ranges.push(Number(fromBlock));
    if (delaySuffix) await new Promise(resolve => setTimeout(resolve, 30));
    result = failure ? null : logs.filter(l => l.blockNumber >= Number(fromBlock) && l.blockNumber <= Number(toBlock))
      .map(l => ({ ...l, blockHash: hash(l.blockNumber) }));
    if (changeDuringReplay) fork++;
  }
  return Response.json({ jsonrpc: '2.0', id, result });
};
try {
  const make = () => NodeRootProvider({ contract: '0x' + '11'.repeat(20), rpcUrl: 'http://localhost:8545' });
  const provider = make();
  async function check() {
    const got = await provider.currentRoots();
    assert.ok(!got.stale, got.error);
    assert.equal(got.roots[0] ?? null, reconstructRoot(logs));
    return got.roots;
  }
  await check();
  for (const leaf of leaves) { append(leaf); await check(); assert.equal(ranges.at(-1), head); }
  append(leaves[1], TOPIC.slashedV4);
  assert.equal((await check())[0], vector.root);
  const count = ranges.length;
  append(76);
  delaySuffix = true;
  const [roots, second] = await Promise.all([check(), check()]);
  delaySuffix = false;
  assert.deepEqual(ranges.slice(count), [head]);
  assert.deepEqual(roots, second);
  assert.notEqual(roots[0], vector.root);
  append(77);
  failure = true;
  const stale = await provider.currentRoots();
  assert.equal(stale.stale, true);
  assert.deepEqual(stale.roots, roots.slice(0, 1));
  failure = false;
  await check();
  assert.equal(ranges.at(-1), 1);
  fork++;
  logs.pop(); head--; append(99);
  assert.equal((await check()).length, 1);
  assert.equal(ranges.at(-1), 1);
  logs.pop(); head--;
  await check();
  assert.equal(ranges.at(-1), 1);
  append(111); badParent = true;
  assert.equal((await provider.currentRoots()).stale, true);
  badParent = false;
  await check();
  assert.equal(ranges.at(-1), 1);
  // Reorg after fetching logs, before committing a mutated private tree.
  append(222);
  changeDuringReplay = true;
  assert.equal((await provider.currentRoots()).stale, true);
  changeDuringReplay = false;
  logs.pop(); head--; append(333);
  await check();
  assert.equal(ranges.at(-1), 1);
  // A known orphan must not leak through the last-good cache on failed recovery.
  fork++; failure = true;
  await assert.rejects(provider.currentRoots(), /Invalid membership log page/);
  failure = false;
  await check();
  console.log('Incremental vs cold replay, recovery and reorg: PASS');
  if (process.argv.includes('--bench')) {
    while (logs.length < 129) append(1000 + head);
    await check();
    for (const mode of ['cold', 'incremental']) {
      const start = performance.now();
      for (let i = 0; i < 10; i++) {
        const got = await (mode === 'cold' ? make() : provider).currentRoots();
        assert.equal(got.leafCount, 127);
        assert.ok(!got.stale);
      }
      console.log(mode, ((performance.now() - start) / 10).toFixed(3), 'ms/poll');
    }
  }
} finally { globalThis.fetch = originalFetch; }

if (!process.env.SHADENET_PARITY_ORACLE) {
  if (process.env.SHADENET_PARITY_REQUIRE_ORACLE === '1' || process.argv.includes('--require-oracle')) {
    throw new Error('SHADENET_PARITY_ORACLE is required');
  }
  console.log('JS proof -> Rust: SKIP (SHADENET_PARITY_ORACLE unset)');
} else {
  const p = await proveForSlot(42n, 123n, 0, requestSignal('example.org:443', 'test'), { group, limit: 32 });
  const run = spawnSync(process.env.SHADENET_PARITY_ORACLE, ['verify'], { input: JSON.stringify(p.proof.snarkProof), encoding: 'utf8' });
  cleanUp();
  assert.equal(run.status, 0, run.stderr);
  assert.deepEqual(JSON.parse(run.stdout), vector);
  console.log(run.stderr.trim());
  process.exit(0);
}

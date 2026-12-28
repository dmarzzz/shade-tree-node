// Nothing slow may run between the node's ack and the return of connect(): in that gap the tunnel
// has neither a reader nor an error handler, so bytes are dropped and a reset ends the process.
// The slow step here is the first import of selection.mjs, which a pinned node with receipts needs.
//
//   node packages/node/client/ack-gap.selftest.mjs

import assert from "node:assert/strict";
import net from "node:net";
import { ShadeTreeClient } from "./shade-tree-client.mjs";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const uncaught = [];
process.on("uncaughtException", (e) => {
  if (e.code !== "ECONNRESET") { console.error("FAIL:", e.message); process.exit(1); } // our own assertions too
  uncaught.push(e.code);
});

async function scenario(afterAck) {
  const node = net.createServer((c) => {
    c.on("error", () => {});
    c.once("data", () => { c.write('{"ok":true,"receipt":{"bogus":1}}\n'); setTimeout(() => afterAck(c), 10); });
  });
  await new Promise((r) => node.listen(0, "127.0.0.1", r));
  const client = new ShadeTreeClient({
    secret: "0x" + "11".repeat(31), onion: "a".repeat(56), dialAttempts: 1, unsafeAllowSlotReuseForTests: true,
    loadGroupFn: async () => ({ group: {}, source: "members.json" }),
    prove: async () => ({ proof: { snarkProof: { publicSignals: {}, proof: {} }, epoch: 1, rlnIdentifier: 1 }, nullifier: "1", externalNullifier: "1", share: {} }),
    socksClient: { createConnection: async () => {
      const socket = net.connect(node.address().port, "127.0.0.1");
      await new Promise((r) => socket.once("connect", r));
      return { socket };
    } },
  });
  const load = client._sel.bind(client);
  client._sel = async () => { const loaded = await load(); await sleep(40); return loaded; };
  const tunnel = await client.connect("agent.example:443");
  const seen = { text: "", errors: [], closed: false, receipt: tunnel.shadeTree.receipt };
  tunnel.on("data", (d) => { seen.text += d; });
  tunnel.on("error", (e) => seen.errors.push(e.code));
  tunnel.on("close", () => { seen.closed = true; });
  await sleep(80);
  tunnel.destroy();
  node.close();
  return seen;
}

const spoke = await scenario((c) => c.write("server speaks first"));
assert.deepEqual([spoke.receipt.present, spoke.receipt.valid], [true, false]);
const reset = await scenario((c) => c.resetAndDestroy());
assert.deepEqual(uncaught, [], "a reset right after the ack must not be an uncaught exception");
assert.deepEqual([reset.errors, reset.closed], [["ECONNRESET"], true], "the caller sees the reset");
assert.equal(spoke.text, "server speaks first", "bytes right behind the ack are kept");
console.log("PASS: nothing is lost between the ack and the tunnel");
process.exit(0);

// A local application may reset its connection at any moment. That must cancel its own CONNECT and
// never end the Proxy: the real client and Proxy on loopback, with a planted ticket book.
//
//   node packages/node/client/shim-local-reset.selftest.mjs

import assert from "node:assert/strict";
import net from "node:net";
import { randomBytes } from "node:crypto";
import { makeRegistry } from "../lib/metrics.mjs";
import { SESSION_CLASSES, buildTicketBook } from "../lib/session-tickets.mjs";
import { ShadeTreeClient } from "./shade-tree-client.mjs";
import { makeProxyServer } from "./shim.mjs";

let failures = 0;
const uncaught = [];
process.on("uncaughtException", (e) => uncaught.push(e.code || e.message));
const gate = () => { let open; const wait = new Promise((r) => { open = r; }); return { wait, open }; };
const listen = (server) => new Promise((r) => server.listen(0, "127.0.0.1", () => r(server.address().port)));
async function until(pred, what) {
  const end = Date.now() + 4000;
  while (!pred()) { if (Date.now() > end) throw new Error("timed out waiting for " + what); await new Promise((r) => setTimeout(r, 2)); }
}
const CONNECT = "CONNECT agent.example:443 HTTP/1.1\r\nHost: agent.example:443\r\n\r\n";
const ONION = "a".repeat(56);

async function world({ group = Promise.resolve(), dial = Promise.resolve() } = {}) {
  const node = net.createServer((c) => { c.on("error", () => {}); c.once("data", () => c.write('{"ok":true}\n')); });
  const nodePort = await listen(node);
  const seen = { connects: 0, dials: 0, local: [] };
  const client = new ShadeTreeClient({
    secret: "0x" + "11".repeat(31), onion: ONION, sessionTickets: true, dialAttempts: 1, unsafeAllowSlotReuseForTests: true,
    loadGroupFn: async () => { await group; return { group: {}, source: "members.json" }; },
    prove: async () => { throw new Error("no proof expected"); },
    socksClient: { createConnection: async () => {
      seen.dials += 1;
      await dial;
      const socket = net.connect(nodePort, "127.0.0.1");
      await new Promise((r) => socket.once("connect", r));
      return { socket };
    } },
  });
  const built = buildTicketBook(Array.from({ length: 6 }, () => randomBytes(32)));
  client._books.set(ONION, {
    version: 4, digest: built.ticketBookDigest, secrets: built.secrets, commitments: built.commitments, nonce: "n", policy: SESSION_CLASSES["research-v1"],
    socksAuth: null, unused: [0, 1, 2, 3, 4, 5], openedAt: Date.now(), lastUse: Date.now(), slot: 0, nullifier: "1", artifact: null,
  });
  const reg = makeRegistry();
  const proxy = makeProxyServer(client, { reg, logger: { debug() {}, warn() {} } });
  proxy.on("connection", (s) => { const at = { closed: false }; seen.local.push(at); s.on("close", () => { at.closed = true; }); });
  proxy.on("connect", () => { seen.connects += 1; }); // after the Proxy's own handler ran
  const port = await listen(proxy);
  const open = (bytes) => { const s = net.connect(port, "127.0.0.1"); s.on("error", () => {}); s.text = ""; s.on("data", (d) => { s.text += d; }); if (bytes) s.write(bytes); return s; };
  const failed = (reason) => reg.render().includes(`shade_tree_proxy_tunnels_total{reason="${reason}",result="failed"} 1`);
  return { seen, open, failed, close: () => { proxy.close(); proxy.closeAllConnections(); node.close(); } };
}

async function test(name, fn) {
  const w = {};
  uncaught.length = 0;
  try {
    await fn(w);
    assert.deepEqual(uncaught, [], "no uncaught exception");
    // The Proxy still serves the next application.
    const next = w.w.open(CONNECT);
    await until(() => next.text.startsWith("HTTP/1.1 200 "), "the next tunnel");
    next.destroy();
    console.log("  PASS  " + name);
  } catch (e) { failures++; console.log("  FAIL  " + name + "  ::  " + (uncaught.length ? "uncaught " + uncaught.join(", ") : e.message)); } finally { w.w?.close(); }
}

for (const [where, key, started] of [["member discovery", "group", (s) => s.connects > 0 && s.dials === 0], ["the SOCKS dial", "dial", (s) => s.dials > 0]]) {
  await test(`a reset during ${where} cancels that CONNECT only`, async (t) => {
    const g = gate();
    const w = t.w = await world({ [key]: g.wait });
    const app = w.open(CONNECT);
    await until(() => started(w.seen), where);
    app.resetAndDestroy();
    await until(() => w.seen.local[0].closed, "the Proxy to see the reset");
    g.open();
    await until(() => w.failed("client-closed"), "the bounded client-closed count");
  });
}

// The other ways into the listener. Node's HTTP server keeps its own error handler on these.
for (const [name, bytes] of [
  ["a plain request", "GET http://agent.example/ HTTP/1.1\r\nHost: agent.example\r\n\r\n"],
  ["half a request", "GET http://agent.exa"],
  ["an upgrade request", "GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"],
  ["a malformed request", "nonsense\r\n\r\n"],
  ["no bytes at all", ""],
]) {
  await test(`a reset after ${name}`, async (t) => {
    const w = t.w = await world();
    const app = w.open(bytes);
    await until(() => w.seen.local.length > 0, "the connection");
    app.resetAndDestroy();
    await until(() => w.seen.local[0].closed, "the close");
  });
}

console.log(failures ? `\nFAIL: ${failures} local reset check(s) failed` : "\nPASS: local reset selftest");
process.exit(failures ? 1 : 0);

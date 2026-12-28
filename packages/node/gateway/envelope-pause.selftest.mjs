// The client socket is paused from the end of the envelope line until its relay is attached, so
// bytes a client sends in that gap (proof check, spent set, DNS, upstream connect) are kept. Real
// loopback sockets through the real handler; the proof check, DNS and dial are injected so each
// gap can be held open.
//
//   node packages/node/gateway/envelope-pause.selftest.mjs

import assert from "node:assert/strict";
import net from "node:net";
import { randomBytes } from "node:crypto";

process.env.SHADE_TREE_EGRESS_ALLOW = "*:*";
process.env.SHADE_TREE_ALLOW_PRIVATE_TARGETS = "1";
const { makeHandler, makeConnLimiter } = await import("./gateway.mjs");
const { makeSessionBooks } = await import("./session.mjs");
const st = await import("../lib/session-tickets.mjs");

let failures = 0;
async function test(name, fn) {
  let timer;
  try {
    await Promise.race([fn(), new Promise((_, no) => { timer = setTimeout(() => no(new Error("test timed out")), 8000); })]);
    console.log("  PASS  " + name);
  } catch (e) { failures++; console.log("  FAIL  " + name + "  ::  " + (e?.message || e)); } finally { clearTimeout(timer); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(pred, what, ms = 1500) {
  const end = Date.now() + ms;
  while (!pred()) { if (Date.now() > end) throw new Error("timed out waiting for " + what); await sleep(2); }
}
const gate = () => { let open; const wait = new Promise((r) => { open = r; }); return { wait, open }; };

const ONION = "ucnkl5d2m5myal7zkx4nyljkcss4thjdx2l7qzasp74tqncvutypp3ad.onion";
const hex = () => randomBytes(16).toString("hex");
const GREETING = "server hello";

// One node with a destination that records what it receives and answers its first bytes.
async function world(options = {}) {
  const got = { bytes: Buffer.alloc(0), connections: 0 };
  const destination = net.createServer((c) => {
    got.connections += 1;
    c.on("error", () => {});
    c.on("data", (d) => { if (!got.bytes.length) c.write(GREETING); got.bytes = Buffer.concat([got.bytes, d]); });
  });
  await new Promise((r) => destination.listen(0, "127.0.0.1", r));
  const target = `agent.example:${destination.address().port}`; // a name, so the injected lookup runs
  const limiter = makeConnLimiter({ maxConns: 0, maxPerNullifier: 0 });
  let open = 0;
  const node = net.createServer(makeHandler({ admit: async () => ({ ok: true }), commit() {} }, {
    limiter: { ...limiter, acquire: () => { open += 1; return true; }, release: () => { open -= 1; } },
    verify: async () => ({ ok: true, nullifier: hex(), externalNullifier: "1", share: { x: "1", y: "2" } }),
    verifySession: async (env) => ({ ok: true, nullifier: hex(), externalNullifier: "1", share: { x: "1", y: "2" }, session: { classId: "research-v1", digest: env.session.ticketBookDigest, commitments: env.session.ticketCommitments } }),
    sessions: makeSessionBooks(), sessionOnion: ONION, idleTimeoutMs: 0, envelopeTimeoutMs: 1000,
    lookup: async () => [{ address: "127.0.0.1", family: 4 }], ...options,
  }));
  await new Promise((r) => node.listen(0, "127.0.0.1", r));
  const clients = [];
  const dial = async () => {
    const sock = net.connect({ port: node.address().port, host: "127.0.0.1", noDelay: true });
    const c = { sock, text: "", closed: false, write: (d) => new Promise((r) => sock.write(d, r)) };
    sock.on("data", (d) => { c.text += d.toString("latin1"); });
    sock.on("error", () => {});
    sock.on("close", () => { c.closed = true; });
    clients.push(sock);
    await new Promise((r) => sock.once("connect", r));
    return c;
  };
  const book = st.buildTicketBook(Array.from({ length: 6 }, () => randomBytes(32)));
  const init = JSON.stringify({ v: 4, session: st.sessionInitFields({ classId: "research-v1", gateway: ONION, nonce: hex(), commitments: book.commitments, ticketBookDigest: book.ticketBookDigest }) }) + "\n";
  const lines = {
    tunnel: async () => JSON.stringify({ v: 4, target, nonce: hex() }) + "\n",
    ticket: async () => {
      const c = await dial();
      await c.write(init);
      await until(() => c.text.includes("\n"), "the session ack");
      assert.equal(JSON.parse(c.text).ok, true, c.text);
      c.sock.destroy();
      return JSON.stringify({ v: 4, ticket: st.ticketFields({ ticketBookDigest: book.ticketBookDigest, index: 0, secret: book.secrets[0], requestNonce: hex() }), target }) + "\n";
    },
  };
  const close = () => { for (const s of clients) s.destroy(); node.close(); destination.close(); };
  return { got, dial, lines, init, close, open: () => open };
}
const run = (name, options, fn) => test(name, async () => { const w = await world(options); try { await fn(w); } finally { w.close(); } });

const slowLookup = (ms) => ({ lookup: async () => { await sleep(ms); return [{ address: "127.0.0.1", family: 4 }]; } });
const held = () => { const g = gate(); return { g, options: { lookup: async () => { await g.wait; return [{ address: "127.0.0.1", family: 4 }]; } } }; };

for (const path of ["tunnel", "ticket"]) {
  console.log(`${path} envelope:`);

  await run("separate writes sent before the ack all reach the destination, in order", slowLookup(80), async (w) => {
    const c = await w.dial();
    await c.write(await w.lines[path]());
    for (const part of ["one ", "two ", "three"]) { await sleep(10); await c.write(part); }
    assert.equal(c.text, "", "nothing was acknowledged yet");
    await until(() => w.got.bytes.toString() === "one two three", "the early bytes");
    await until(() => c.text === `{"ok":true}\n${GREETING}`, "the ack and the answer");
  });

  await run("bytes read together with the line go first and nothing is repeated", slowLookup(60), async (w) => {
    const c = await w.dial();
    await c.write((await w.lines[path]()) + "with the line, ");
    await sleep(10);
    await c.write("after it");
    await until(() => c.text.includes(GREETING), "the answer");
    await c.write(", after the ack");
    await until(() => w.got.bytes.toString() === "with the line, after it, after the ack", "every byte once");
  });

  await run("100 KB sent before the ack arrives intact", slowLookup(80), async (w) => {
    const big = randomBytes(100_000);
    const c = await w.dial();
    await c.write(await w.lines[path]());
    await sleep(10);
    c.sock.write(big);
    await until(() => w.got.bytes.length >= big.length, "the whole flight", 4000);
    assert.ok(w.got.bytes.equals(big));
  });

  await run("100 KB in the same write as the line, then more, arrives intact", slowLookup(60), async (w) => {
    const big = randomBytes(100_000);
    const c = await w.dial();
    await c.write(Buffer.concat([Buffer.from(await w.lines[path]()), big]));
    await c.write("tail");
    await until(() => w.got.bytes.length >= big.length + 4, "the whole flight", 4000);
    assert.ok(w.got.bytes.equals(Buffer.concat([big, Buffer.from("tail")])));
  });

  await run("a refusal with bytes waiting still reaches the client and frees the connection", { lookup: async () => { await sleep(40); throw new Error("no such host"); } }, async (w) => {
    const c = await w.dial();
    await c.write(await w.lines[path]());
    await sleep(10);
    c.sock.write(randomBytes(200_000));
    await until(() => c.closed, "the close");
    assert.match(c.text, /^\{"ok":false,"err":"bad-target-dns"\}\n$/);
    await until(() => w.open() === 0, "the connection slot");
    assert.equal(w.got.connections, 0);
  });

  for (const [how, leave] of [["closes", (s) => s.end()], ["resets", (s) => s.resetAndDestroy()]]) {
    const { g, options } = held();
    await run(`a client that ${how} during the gap frees its slot and starts no dial`, options, async (w) => {
      const c = await w.dial();
      await c.write(await w.lines[path]());
      await sleep(20);
      leave(c.sock);
      await until(() => w.open() === 0, "the connection slot");
      g.open();
      await sleep(30);
      assert.equal(w.got.connections, 0);
    });
  }

  {
    const { g, options } = held();
    await run("a reset with bytes waiting frees the slot at once", options, async (w) => {
      const c = await w.dial();
      await c.write(await w.lines[path]());
      await sleep(10);
      await c.write("waiting");
      await sleep(20);
      c.sock.resetAndDestroy();
      await until(() => w.open() === 0, "the connection slot");
      g.open();
    });
  }

  await run("a close with bytes waiting frees the slot once the dial is over", slowLookup(60), async (w) => {
    const c = await w.dial();
    await c.write(await w.lines[path]());
    await sleep(10);
    c.sock.end("waiting");
    await until(() => w.open() === 0, "the connection slot");
  });

  await run("an upstream that never connects times out with bytes waiting", { idleTimeoutMs: 120, connect: () => new net.Socket() }, async (w) => {
    const c = await w.dial();
    await c.write(await w.lines[path]());
    await sleep(10);
    await c.write("waiting");
    await until(() => c.closed, "the close");
    assert.match(c.text, /upstream:ETIMEDOUT/);
    await until(() => w.open() === 0, "the connection slot");
  });

  await run("an idle tunnel that began with early bytes is still closed by the idle timeout", { ...slowLookup(40), idleTimeoutMs: 150 }, async (w) => {
    const c = await w.dial();
    await c.write(await w.lines[path]());
    await sleep(10);
    await c.write("early");
    await until(() => w.got.bytes.toString() === "early", "the early bytes");
    await until(() => c.closed && w.open() === 0, "the idle close");
  });
}

await run("early bytes over the payload ceiling: only the ceiling is relayed, then the tunnel closes", { maxPayloadBytes: 10 }, async (w) => {
  const c = await w.dial();
  await c.write((await w.lines.tunnel()) + "0123456789 too much");
  await until(() => c.closed && w.open() === 0, "the close");
  assert.equal(w.got.bytes.toString(), "0123456789");
});

await run("bytes read with the line wait for the session's rate; what follows stays behind them", {
  sessions: makeSessionBooks({ classes: { "research-v1": { ...st.SESSION_CLASSES["research-v1"], agentToDestinationBytesPerSecond: 50_000, agentToDestinationBurstBytes: 1000 } } }),
}, async (w) => {
  const first = randomBytes(20_000), later = randomBytes(8000);
  const c = await w.dial();
  const line = await w.lines.ticket();
  const started = Date.now();
  await c.write(Buffer.concat([Buffer.from(line), first]));
  await until(() => c.text.includes('"ok":true'), "the ack");
  await c.write(later);
  await until(() => w.got.bytes.length >= 28_000, "every byte", 4000);
  assert.ok(w.got.bytes.equals(Buffer.concat([first, later])));
  assert.ok(Date.now() - started >= 400, "both parts were charged to the session's bucket");
});

console.log("refused before any dial, and session initialization:");
await run("a slow proof check: later writes are kept, then relayed", { verify: async () => { await sleep(60); return { ok: true, nullifier: "7", externalNullifier: "1", share: { x: "1", y: "2" } }; } }, async (w) => {
  const c = await w.dial();
  await c.write(await w.lines.tunnel());
  await sleep(10);
  await c.write("during the proof");
  await until(() => w.got.bytes.toString() === "during the proof", "the early bytes");
});
await run("a failed proof with bytes waiting: refusal, close, slot freed", { verify: async () => { await sleep(40); return { ok: false, reason: "invalid-proof" }; } }, async (w) => {
  const c = await w.dial();
  await c.write(await w.lines.tunnel());
  await sleep(10);
  await c.write("waiting");
  await until(() => c.closed && w.open() === 0, "the close");
  assert.match(c.text, /"err":"gate:/);
});
await run("a book closed for idleness takes a paused ticket connection with it", {
  connect: () => new net.Socket(), sessions: makeSessionBooks({ classes: { "research-v1": { ...st.SESSION_CLASSES["research-v1"], idleTimeoutMs: 120 } } }),
}, async (w) => {
  const c = await w.dial();
  await c.write(await w.lines.ticket());
  await sleep(10);
  await c.write("waiting");
  await until(() => c.closed && w.open() === 0, "the close");
});
await run("session init followed by stray bytes: acknowledged, then closed with its slot freed", {}, async (w) => {
  const c = await w.dial();
  await c.write(w.init);
  await c.write("stray");
  await until(() => c.text.includes('"ok":true'), "the session ack");
  c.sock.end("more");
  await until(() => c.closed && w.open() === 0, "the close");
});
await run("session init during a slow proof check keeps nothing open either", { verifySession: async (env) => { await sleep(40); return { ok: true, nullifier: "9", externalNullifier: "1", share: { x: "1", y: "2" }, session: { classId: "research-v1", digest: env.session.ticketBookDigest, commitments: env.session.ticketCommitments } }; } }, async (w) => {
  const c = await w.dial();
  await c.write(w.init);
  await sleep(10);
  c.sock.end("stray");
  await until(() => w.open() === 0, "the connection slot");
});

console.log(failures ? `\nFAIL: ${failures} envelope-pause check(s) failed` : "\nPASS: envelope pause selftest");
process.exit(failures ? 1 : 0);

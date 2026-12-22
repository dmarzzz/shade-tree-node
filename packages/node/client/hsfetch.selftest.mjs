// Offline proof of the per-server descriptor fetch timeout (#422): no Tor, no outside network.
//
// A mock control port on loopback plays Tor: SAFECOOKIE auth, HS_DESC events, and an HSFETCH that
// asks the next untried directory server, as real Tor does. Time is a fake clock wherever a bound is
// checked, so "at 5 s" and "at 50 s" are exact and the suite does not sleep through them.
//
//   node packages/node/client/hsfetch.selftest.mjs

import assert from "node:assert/strict";
import net from "node:net";
import { createHmac, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pubkeyToOnion } from "../lib/directory.mjs";
import {
  makeHsfetchHelper, hsfetchHelperFor, makeReplyParser, parseHsDescEvent, cookiePathOf, controlOnion,
  isLoopbackHost, MAX_CONTROL_LINE_BYTES, MAX_CONTROL_REPLY_BYTES,
} from "./hsfetch.mjs";
import { ShadeTreeClient } from "./shade-tree-client.mjs";

delete process.env.SHADE_TREE_TOR_CONTROL_PORT;
delete process.env.SHADE_TREE_HSFETCH_STEP_MS;

let failures = 0;
async function test(name, fn) {
  try { await fn(); console.log("  PASS  " + name); } catch (e) { failures++; console.log("  FAIL  " + name + "  ::  " + (e?.stack || e)); }
}

const ONION = pubkeyToOnion("11".repeat(32)).replace(/\.onion$/, "");
const OTHER = pubkeyToOnion("22".repeat(32)).replace(/\.onion$/, "");
const DIRS = ["A", "B", "C", "D", "E", "F"].map((c) => c.repeat(40));
const tmp = mkdtempSync(join(tmpdir(), "hsfetch-selftest-"));
const COOKIE = randomBytes(32);
const COOKIE_PATH = join(tmp, "control_auth_cookie");
writeFileSync(COOKIE_PATH, COOKIE);

async function until(cond, what) {
  const giveUp = Date.now() + 5000;
  while (!cond()) {
    if (Date.now() > giveUp) throw new Error("timed out waiting for " + what);
    await new Promise((r) => setTimeout(r, 1));
  }
}
// Long enough for loopback I/O that should NOT happen to show itself.
const settle = () => new Promise((r) => setTimeout(r, 25));

function fakeClock() {
  let t = 0, id = 0;
  const timers = new Map();
  return {
    now: () => t,
    setTimeout: (fn, ms) => { timers.set(++id, { at: t + ms, fn }); return id; },
    clearTimeout: (i) => timers.delete(i),
    pending: () => timers.size,
    advance(ms) {
      const target = t + ms;
      for (;;) {
        const due = [...timers].filter(([, x]) => x.at <= target).sort((a, b) => a[1].at - b[1].at)[0];
        if (!due) break;
        timers.delete(due[0]);
        t = due[1].at;
        due[1].fn();
      }
      t = target;
    },
  };
}

// `answers` lists the directory servers that reply; every other one stays silent. `override` maps a
// command verb to a function that returns raw bytes to send in place of the normal reply.
async function mockTor({ answers = [], cached = false, override = {}, cookiePath = COOKIE_PATH, cookie = COOKIE, dirs = DIRS } = {}) {
  const tor = { commands: [], sockets: new Set(), connections: 0, untried: [...dirs], raw: "", onReceived: null };
  const mac = (key, material) => createHmac("sha256", key).update(material).digest("hex");
  const event = (action, dir, onion = ONION) => `650 HS_DESC ${action} ${onion} NO_AUTH $${dir}~relay blindedkey\r\n`;
  tor.send = (bytes) => { for (const s of tor.sockets) s.write(bytes); };
  tor.request = (onion = ONION) => {
    const dir = tor.untried.shift();
    if (!dir) return;
    tor.send(event("REQUESTED", dir, onion));
    if (answers.includes(dir)) { tor.send(event("RECEIVED", dir, onion)); tor.onReceived?.(); }
  };
  tor.count = (verb) => tor.commands.filter((c) => c.startsWith(verb)).length;
  const server = net.createServer((socket) => {
    tor.connections += 1;
    tor.sockets.add(socket);
    let buffered = "", expected = null, authed = false;
    socket.on("error", () => {});
    socket.on("close", () => tor.sockets.delete(socket));
    socket.on("data", (chunk) => {
      buffered += chunk.toString("latin1");
      tor.raw += chunk.toString("latin1");
      for (let nl = buffered.indexOf("\r\n"); nl !== -1; nl = buffered.indexOf("\r\n")) {
        const line = buffered.slice(0, nl);
        buffered = buffered.slice(nl + 2);
        tor.commands.push(line);
        handle(line);
      }
    });
    function handle(line) {
      const [verb, arg, extra] = line.split(" ");
      if (override[verb]) { const bytes = override[verb](line); if (bytes) socket.write(bytes); return; }
      if (verb === "PROTOCOLINFO") {
        socket.write(`250-PROTOCOLINFO 1\r\n250-AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE="${cookiePath}"\r\n250-VERSION Tor="0.4.9.11"\r\n250 OK\r\n`);
      } else if (verb === "AUTHCHALLENGE") {
        assert.equal(arg, "SAFECOOKIE");
        const nonce = randomBytes(32);
        const material = Buffer.concat([cookie, Buffer.from(extra, "hex"), nonce]);
        expected = mac("Tor safe cookie authentication controller-to-server hash", material);
        const hash = mac("Tor safe cookie authentication server-to-controller hash", material);
        socket.write(`250 AUTHCHALLENGE SERVERHASH=${hash.toUpperCase()} SERVERNONCE=${nonce.toString("hex").toUpperCase()}\r\n`);
      } else if (verb === "AUTHENTICATE") {
        authed = arg === expected;
        socket.write(authed ? "250 OK\r\n" : "515 Authentication failed\r\n");
        if (!authed) socket.end();
      } else if (!authed) {
        socket.write("514 Authentication required.\r\n"); socket.end();
      } else if (verb === "GETINFO") {
        socket.write(cached ? `250+${arg}=\r\nhs-descriptor 3\r\n650 not an event\r\n.\r\n250 OK\r\n` : "551 Not found in cache\r\n");
      } else if (verb === "HSFETCH") {
        socket.write("250 OK\r\n");
        tor.request();
      } else socket.write("250 OK\r\n");
    }
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  tor.port = server.address().port;
  tor.close = () => { for (const s of tor.sockets) s.destroy(); return new Promise((r) => server.close(r)); };
  return tor;
}

// Start one watch against a mock and hand both to `fn`, with the events seen so far.
async function withWatch(options, fn) {
  const tor = await mockTor(options);
  const clock = fakeClock();
  const events = [];
  const helper = makeHsfetchHelper({ port: tor.port, stepMs: 5000, capMs: 50000, clock, onEvent: (e) => events.push(e) });
  const seen = (type) => events.filter((e) => e.type === type);
  const ctx = {
    tor, clock, events, helper, seen,
    ready: () => until(() => seen("ready").length, "ready"),
    requests: (n) => until(() => seen("request").length >= n, `${n} request events`),
    ended: async () => { await until(() => seen("end").length, "end"); return seen("end")[0]; },
  };
  ctx.stop = helper.watch(ONION + ".onion");
  try { await fn(ctx); } finally { ctx.stop(); await tor.close(); }
}

// After the end no timer is left, the socket is gone, and time passing sends nothing.
async function assertQuiet({ tor, clock }) {
  const before = tor.commands.length;
  assert.equal(clock.pending(), 0, "no timer left");
  clock.advance(200000);
  await until(() => tor.sockets.size === 0, "socket close");
  await settle();
  assert.equal(tor.commands.length, before, "no command after the end");
}

console.log("re-fetch policy:");

await test("a silent first server: re-fetch at exactly 5 s, the next server answers, watch ends", () =>
  withWatch({ answers: [DIRS[1]] }, async (c) => {
    await c.ready();
    c.tor.request();
    await c.requests(1);
    c.clock.advance(4999); // the "fetch" event is synchronous with the step, so no wait is needed
    assert.equal(c.seen("fetch").length, 0, "nothing before the step");
    c.clock.advance(1);
    assert.deepEqual(await c.ended(), { type: "end", reason: "received", fetches: 1 });
    assert.deepEqual(c.tor.commands.filter((x) => x.startsWith("HSFETCH")), [`HSFETCH ${ONION}`]);
    await assertQuiet(c);
  }));

await test("a first server that answers: no re-fetch at all", () =>
  withWatch({ answers: [DIRS[0]] }, async (c) => {
    await c.ready();
    c.tor.request();
    assert.deepEqual(await c.ended(), { type: "end", reason: "received", fetches: 0 });
    await assertQuiet(c);
  }));

await test("a request that passed before the subscription still gets its re-fetch", () =>
  withWatch({ answers: [DIRS[1]] }, async (c) => {
    c.tor.untried.shift(); // Tor asked the first server already; no event reached us
    await c.ready();
    c.clock.advance(5000);
    assert.equal((await c.ended()).reason, "received");
    assert.equal(c.tor.count("HSFETCH"), 1);
  }));

await test("a new request by Tor itself restarts the step", () =>
  withWatch({}, async (c) => {
    await c.ready();
    c.tor.request(); await c.requests(1);
    c.clock.advance(3000);
    c.tor.request(); await c.requests(2);
    c.clock.advance(4999);
    assert.equal(c.seen("fetch").length, 0);
    c.clock.advance(1); await c.requests(3);
    assert.equal(c.tor.count("HSFETCH"), 1);
  }));

await test("descriptor already cached: nothing is fetched", () =>
  withWatch({ cached: true }, async (c) => {
    await c.ready();
    assert.equal(c.seen("ready")[0].cached, true);
    c.clock.advance(50000);
    assert.deepEqual(await c.ended(), { type: "end", reason: "cap", fetches: 0 });
    assert.equal(c.tor.count("HSFETCH"), 0);
  }));

await test("cached but unusable: once Tor asks again, a silent server is walked past", () =>
  withWatch({ cached: true, answers: [DIRS[1]] }, async (c) => {
    await c.ready();
    c.tor.request(); await c.requests(1);
    c.clock.advance(5000);
    assert.deepEqual(await c.ended(), { type: "end", reason: "received", fetches: 1 });
  }));

await test("all servers silent: each is asked once, then the helper sends nothing more", () =>
  withWatch({}, async (c) => {
    await c.ready();
    c.tor.request(); await c.requests(1);
    for (let n = 2; n <= DIRS.length; n++) { c.clock.advance(5000); await c.requests(n); }
    c.clock.advance(5000); // Tor says 250 OK and asks nobody
    await until(() => c.tor.count("HSFETCH") === DIRS.length, "last HSFETCH");
    c.clock.advance(5000);
    assert.equal((await c.ended()).reason, "no-untried-server");
    assert.equal(c.tor.count("HSFETCH"), DIRS.length);
    await assertQuiet(c);
  }));

await test("the 50 s cap is a wall-clock stop, and wins a tie with a due step", () =>
  withWatch({ dirs: Array.from({ length: 40 }, (_, i) => i.toString(16).toUpperCase().padStart(40, "0")) }, async (c) => {
    await c.ready();
    c.tor.request(); await c.requests(1);
    for (let n = 2; n <= 10; n++) { c.clock.advance(5000); await c.requests(n); }
    c.clock.advance(4999);
    assert.equal(c.seen("end").length, 0, "still running at 49.999 s");
    c.clock.advance(1);
    assert.deepEqual(await c.ended(), { type: "end", reason: "cap", fetches: 9 });
    await settle();
    assert.equal(c.tor.count("HSFETCH"), 9, "no fetch at 50 s");
    await assertQuiet(c);
  }));

await test("stop and cap in either order end once", async () => {
  await withWatch({}, async (c) => {
    await c.ready(); c.stop(); c.clock.advance(50000); c.stop();
    assert.deepEqual(c.seen("end").map((e) => e.reason), ["stopped"]);
    await assertQuiet(c);
  });
  // Cached, so no step is due on the way: otherwise one synchronous advance() runs two steps before
  // the mock can reply, and the watch ends on that and not on the cap.
  await withWatch({ cached: true }, async (c) => {
    await c.ready(); c.clock.advance(50000); c.stop();
    assert.deepEqual(c.seen("end").map((e) => e.reason), ["cap"]);
    await assertQuiet(c);
  });
});

await test("a stop before the control port has connected leaves nothing behind", () =>
  withWatch({}, async (c) => {
    c.stop();
    await settle();
    assert.equal(c.tor.commands.length, 0);
    assert.equal(c.clock.pending(), 0);
  }));

await test("concurrent dials to one onion share one watch; the last one ends it", () =>
  withWatch({}, async (c) => {
    const second = c.helper.watch(ONION);
    await c.ready();
    c.stop(); c.stop(); // a double release must not take the other dial's share
    assert.equal(c.seen("end").length, 0);
    second();
    assert.equal((await c.ended()).reason, "stopped");
    assert.equal(c.tor.connections, 1);
  }));

await test("a dial that outlives its watch does not release the watch that replaced it", () =>
  withWatch({ cached: true }, async (c) => {
    await c.ready();
    c.clock.advance(50000);
    assert.deepEqual(c.seen("end").map((e) => e.reason), ["cap"]);
    const second = c.helper.watch(ONION);
    await until(() => c.seen("ready").length === 2, "replacement ready");
    c.stop(); // the first dial ends only now
    assert.equal(c.seen("end").length, 1, "the replacement still runs");
    const third = c.helper.watch(ONION);
    second();
    assert.equal(c.seen("end").length, 1, "the third dial shares the replacement");
    third();
    assert.deepEqual(c.seen("end").map((e) => e.reason), ["cap", "stopped"]);
    await assertQuiet(c);
    assert.equal(c.tor.connections, 2);
  }));

console.log("authentication:");

await test("the cookie itself never crosses the socket", () =>
  withWatch({}, async (c) => {
    await c.ready();
    assert.equal(c.tor.count("AUTHENTICATE"), 1);
    assert.ok(!c.tor.raw.toLowerCase().includes(COOKIE.toString("hex")));
  }));

const authFails = async (options, { authenticates }) => withWatch(options, async (c) => {
  assert.deepEqual(await c.ended(), { type: "end", reason: "auth-failed", fetches: 0 });
  assert.equal(c.tor.count("AUTHENTICATE"), authenticates);
  assert.equal(c.tor.count("HSFETCH"), 0);
  await assertQuiet(c);
});

await test("a port that does not know the cookie gets no answer to its challenge", () =>
  authFails({ cookie: randomBytes(32) }, { authenticates: 0 }));
await test("Tor refuses AUTHENTICATE: the helper ends", () =>
  authFails({ override: { AUTHENTICATE: () => "515 Authentication failed\r\n" } }, { authenticates: 1 }));
await test("no SAFECOOKIE offered (password, null or plain cookie only): the helper ends", async () => {
  for (const auth of ["METHODS=HASHEDPASSWORD", "METHODS=NULL", `METHODS=COOKIE COOKIEFILE="${COOKIE_PATH}"`]) {
    await authFails({ override: { PROTOCOLINFO: () => `250-PROTOCOLINFO 1\r\n250-AUTH ${auth}\r\n250 OK\r\n` } }, { authenticates: 0 });
  }
});
await test("a named file that is missing, a directory, or not 32 bytes is not used", async () => {
  const big = join(tmp, "big");
  writeFileSync(big, Buffer.alloc(33));
  for (const cookiePath of [join(tmp, "missing"), tmp, big]) await authFails({ cookiePath }, { authenticates: 0 });
});
await test("a symlink is not used, even one to the real cookie", async () => {
  const link = join(tmp, "cookie-link");
  symlinkSync(COOKIE_PATH, link);
  await authFails({ cookiePath: link }, { authenticates: 0 });
});
await test("malformed challenges end the helper", async () => {
  for (const reply of ["250 AUTHCHALLENGE\r\n", "250 AUTHCHALLENGE SERVERHASH=zz SERVERNONCE=zz\r\n", "250 OK\r\n"]) {
    await authFails({ override: { AUTHCHALLENGE: () => reply } }, { authenticates: 0 });
  }
});

console.log("hostile or broken control port:");

await test("malformed, oversized and unsolicited replies end the helper", async () => {
  const bad = ["garbage\r\n", "250 OK\n", "999 no\r\n", "250-a\r\n550 b\r\n", "250 OK\r\n250 OK\r\n", "x".repeat(MAX_CONTROL_LINE_BYTES + 2)];
  for (const bytes of bad) {
    await withWatch({ override: { SETEVENTS: () => bytes } }, async (c) => {
      assert.equal((await c.ended()).reason, "control-error", JSON.stringify(bytes.slice(0, 20)));
      assert.equal(c.tor.count("HSFETCH"), 0);
      await assertQuiet(c);
    });
  }
});
await test("a port that accepts and never speaks is dropped at the cap", () =>
  withWatch({ override: { PROTOCOLINFO: () => "" } }, async (c) => {
    await until(() => c.tor.commands.length === 1, "PROTOCOLINFO");
    c.clock.advance(50000);
    assert.equal((await c.ended()).reason, "cap");
    await assertQuiet(c);
  }));
await test("a refused or unanswered HSFETCH ends the helper", async () => {
  for (const reply of ["552 Server not found\r\n", ""]) {
    await withWatch({ override: { HSFETCH: () => reply } }, async (c) => {
      await c.ready();
      c.clock.advance(5000);
      await until(() => c.tor.count("HSFETCH") === 1, "HSFETCH");
      if (!reply) c.clock.advance(5000); // silence ends it at the next step, a refusal at once
      assert.equal((await c.ended()).reason, "control-error");
      assert.equal(c.tor.count("HSFETCH"), 1);
    });
  }
});
await test("a control port that hangs up ends the helper", () =>
  withWatch({}, async (c) => {
    await c.ready();
    for (const s of c.tor.sockets) s.end();
    assert.equal((await c.ended()).reason, "closed");
    await assertQuiet(c);
  }));
await test("unrelated and malformed HS_DESC events change nothing", () =>
  withWatch({}, async (c) => {
    await c.ready();
    c.clock.advance(4000);
    c.tor.send(`650 HS_DESC RECEIVED ${OTHER} NO_AUTH $${DIRS[0]} k\r\n`);
    c.tor.send(`650 HS_DESC REQUESTED ${OTHER} NO_AUTH $${DIRS[0]} k\r\n`);
    c.tor.send(`650 HS_DESC RECEIVED ${ONION} NO_AUTH nothex k\r\n`);
    c.tor.send(`650 HS_DESC RECEIVED ${ONION}\r\n650 HS_DESC\r\n650 STREAM 1 NEW\r\n`);
    c.tor.send(`650 HS_DESC FAILED ${ONION} NO_AUTH $${DIRS[0]} k REASON=NOT_FOUND\r\n`);
    await settle();
    assert.equal(c.seen("end").length + c.seen("request").length, 0);
    c.clock.advance(1000); await c.requests(1);
    assert.equal(c.tor.count("HSFETCH"), 1, "the step was neither reset nor cancelled");
  }));
await test("no control port: the helper ends and nothing throws", async () => {
  const tor = await mockTor();
  await tor.close();
  const events = [];
  const stop = makeHsfetchHelper({ port: tor.port, onEvent: (e) => events.push(e) }).watch(ONION);
  await until(() => events.length, "end");
  assert.deepEqual(events, [{ type: "end", reason: "unreachable", fetches: 0 }]);
  stop();
});

console.log("parsers and guards:");

await test("only a checksum-valid v3 address reaches the socket", async () => {
  assert.equal(controlOnion(ONION.toUpperCase() + ".onion"), ONION);
  const flipped = (ONION[0] === "a" ? "b" : "a") + ONION.slice(1);
  const bad = [flipped, ONION + "\r\nSIGNAL SHUTDOWN", ONION + "\n", ONION + " SERVER=x", ONION + ".onion.onion", "gatewayonion", "", null, undefined, 7, {}];
  const tor = await mockTor();
  const helper = makeHsfetchHelper({ port: tor.port });
  for (const value of bad) { assert.equal(controlOnion(value), null); helper.watch(value)(); }
  await settle();
  assert.equal(tor.connections, 0);
  await tor.close();
});
await test("reply parser: any chunking gives the same replies, and data blocks are dropped", () => {
  const text = "250-a\r\n250+b=\r\n250 inside\r\n.\r\n250 OK\r\n650 HS_DESC x\r\n";
  const want = [{ code: "250", lines: ["a", "b=", "OK"] }, { code: "650", lines: ["HS_DESC x"] }];
  for (let size = 1; size <= text.length; size++) {
    const feed = makeReplyParser(), got = [];
    for (let i = 0; i < text.length; i += size) got.push(...feed(Buffer.from(text.slice(i, i + size))));
    assert.deepEqual(got, want, `chunk size ${size}`);
  }
});
await test("reply parser: an endless data block hits the reply limit", () => {
  const feed = makeReplyParser();
  feed(Buffer.from("250+x=\r\n"));
  const line = Buffer.from("y".repeat(1000) + "\r\n");
  assert.throws(() => { for (let i = 0; i <= MAX_CONTROL_REPLY_BYTES / 1000; i++) feed(line); }, /too long/);
});
await test("cookie path: escapes are decoded, relative and NUL paths are refused", () => {
  const of = (path) => cookiePathOf(["PROTOCOLINFO 1", `AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE="${path}"`]);
  assert.equal(of("/a b/c\\\"d\\\\e"), "/a b/c\"d\\e");
  assert.equal(of("/caf\\303\\251"), "/caf\u00e9");
  for (const path of ["relative/cookie", "", "/a\\000b", "/a\"b"]) assert.equal(of(path), null);
  assert.equal(cookiePathOf([]), null);
});
await test("HS_DESC parser accepts the forms Tor writes for a server", () => {
  for (const tail of ["", "~nick", "=nick"]) {
    assert.deepEqual(parseHsDescEvent(`HS_DESC REQUESTED ${ONION} NO_AUTH $${DIRS[0]}${tail} k HSDIR_INDEX=00`), { action: "REQUESTED", onion: ONION, hsdir: DIRS[0] });
  }
  assert.equal(parseHsDescEvent(`HS_DESC RECEIVED ${ONION} NO_AUTH UNKNOWN k`), null);
});
await test("settings: off by default, strict values, loopback only", () => {
  const of = (o) => hsfetchHelperFor({ torHost: "127.0.0.1", ...o });
  for (const controlPort of [undefined, "", "0", 0, "00", " 000 "]) assert.equal(of({ controlPort }), null);
  for (const controlPort of ["x", "-1", "65536", "9261 "+"1", "1.5"]) assert.throws(() => of({ controlPort }), /CONTROL_PORT/);
  for (const stepMs of ["0", "999", "30001", "5s"]) assert.throws(() => of({ controlPort: 9261, stepMs }), /STEP_MS/);
  assert.ok(of({ controlPort: "9261" }));
  for (const torHost of ["10.0.0.1", "tor", "127.evil.example", "0.0.0.0"]) {
    assert.equal(isLoopbackHost(torHost), false);
    assert.equal(hsfetchHelperFor({ torHost, controlPort: 9261 }), null);
    assert.throws(() => makeHsfetchHelper({ host: torHost, port: 9261 }), /must be loopback/);
  }
});
await test("localhost is dialed as 127.0.0.1, without a lookup", async () => {
  const tor = await mockTor();
  const connect = net.connect;
  const hosts = [], events = [];
  net.connect = (options) => { hosts.push(options.host); return connect(options); };
  try {
    const stop = makeHsfetchHelper({ host: "localhost", port: tor.port, onEvent: (e) => events.push(e) }).watch(ONION);
    await until(() => events.length, "ready");
    stop();
  } finally {
    net.connect = connect;
    await tor.close();
  }
  assert.deepEqual(hosts, ["127.0.0.1"]);
  assert.equal(events[0].type, "ready");
});

console.log("the client's dial:");

function dialClient(createConnection, options) {
  return new ShadeTreeClient({ secret: "test-secret", onion: ONION, socksClient: { createConnection }, ...options });
}
await test("a dial stuck on a silent server connects once the re-fetch lands", async () => {
  const tor = await mockTor({ answers: [DIRS[1]] });
  const socket = { ok: true };
  // The SOCKS side of Tor: asks the first server, and connects when any fetch lands.
  const client = dialClient(({ timeout }) => new Promise((resolve) => {
    assert.equal(timeout, 120000, "the SOCKS dial keeps its own timeout");
    tor.untried.shift();
    tor.onReceived = () => resolve({ socket });
  }), { torControlPort: tor.port, hsfetchStepMs: 1000 });
  assert.equal(await client._dial(ONION, 1), socket);
  assert.equal(tor.count("HSFETCH"), 1);
  await until(() => tor.sockets.size === 0, "watch end");
  await tor.close();
});
await test("a failed dial keeps its own error and ends its watch", async () => {
  const tor = await mockTor();
  const client = dialClient(async () => { await until(() => tor.count("GETINFO"), "watch"); throw new Error("socks said no"); }, { torControlPort: tor.port });
  await assert.rejects(client._dial(ONION, 1), /socks said no/);
  await until(() => tor.sockets.size === 0, "watch end");
  await tor.close();
});
await test("a helper that throws synchronously changes neither a good nor a failed dial", async () => {
  const socket = {};
  let watches = 0, stops = 0;
  const watchThrows = { watch() { watches += 1; throw new Error("watch bug"); } };
  const stopThrows = { watch() { watches += 1; return () => { stops += 1; throw new Error("stop bug"); }; } };
  for (const hsfetchHelper of [watchThrows, stopThrows]) {
    const good = dialClient(async () => ({ socket }), { hsfetchHelper });
    assert.equal(await good._dial(ONION, 1), socket);
    const bad = dialClient(async () => { throw new Error("socks said no"); }, { hsfetchHelper });
    await assert.rejects(bad._dial(ONION, 1), /socks said no/);
  }
  assert.equal(watches, 4);
  assert.ok(stops >= 2, "the stop ran for both dials");
});
await test("no control port set, or nothing on it: the dial is unchanged", async () => {
  const tor = await mockTor();
  await tor.close();
  const socket = {};
  const off = dialClient(async () => ({ socket }));
  assert.equal(off._hsfetch, null);
  assert.equal(await off._dial(ONION, 1), socket);
  const dead = dialClient(async () => { await settle(); return { socket }; }, { torControlPort: tor.port });
  assert.equal(await dead._dial(ONION, 1), socket);
});

rmSync(tmp, { recursive: true, force: true });
console.log(failures ? `\nSELFTEST FAILED: ${failures} failing case(s)` : "\nSELFTEST PASSED: all cases green");
process.exit(failures ? 1 : 0);

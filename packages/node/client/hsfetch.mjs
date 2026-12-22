// Per-server descriptor fetch timeout for onion dials, over the client's own Tor control port (#422).
//
// On a cold dial Tor asks ONE of the onion's directory servers (HSDirs) for the descriptor. If that
// server never answers, Tor asks no other until the SOCKS stream has already timed out (120 s). This
// helper watches the control port next to the dial: while no descriptor has arrived and the newest
// request is `stepMs` old, it sends `HSFETCH <onion>`, for at most `capMs` in total. The SOCKS dial
// is not touched. It picks the descriptor up as soon as any fetch lands.
//
// WHICH SERVER NEXT. The command deliberately carries no `SERVER=`. Without it, Tor picks the server
// exactly as it does for a dial (hs_pick_hsdir in hs_common.c): from the servers responsible for this
// onion in its own consensus, minus those it asked in the last 15 minutes. So the "next untried
// server" comes from Tor's own ring and history, the client needs no candidate list that could be
// stale or poisoned, and a server that is not responsible is never asked. When none is left, Tor
// answers `250 OK` and sends nothing: no HS_DESC REQUESTED event follows, and the helper stops.
//
// BEST EFFORT. Every failure here (no port, wrong auth, bad reply) ends the helper and nothing else.
// The dial does not wait for it and sees none of its errors. One effect goes through Tor: these
// fetches count as asked in Tor's history, so when every responsible server was asked and the last
// open request fails, Tor closes the waiting stream then and not at 120 s. _dial retries as for any
// failed dial. Do not add a "descriptor not found means
// unreachable" shortcut on top of it: extra fetches meet more 404s, and Tor can keep that label on a
// stream whose descriptor arrived later.
//
// TRUST. The control port can reconfigure Tor, so the helper speaks only to loopback, only with
// SAFECOOKIE auth, and only sends the fixed commands below with a checksum-valid onion in them.

import net from "node:net";
import { constants } from "node:fs";
import { lstat, open } from "node:fs/promises";
import { isAbsolute } from "node:path";
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { onionToPubkey } from "../lib/directory.mjs";
import { createLogger } from "../lib/log.mjs";

export const DEFAULT_HSFETCH_STEP_MS = 5_000;
export const MIN_HSFETCH_STEP_MS = 1_000;
export const MAX_HSFETCH_STEP_MS = 30_000;
export const HSFETCH_CAP_MS = 50_000;

// A control line holds at most a file path or an event; a reply at most one descriptor (Tor's own
// limit is 50 kB). Whatever listens on the port cannot make the client buffer more than this.
export const MAX_CONTROL_LINE_BYTES = 8 * 1024;
export const MAX_CONTROL_REPLY_BYTES = 128 * 1024;

const COOKIE_BYTES = 32;
const SERVER_HASH_KEY = "Tor safe cookie authentication server-to-controller hash";
const CLIENT_HASH_KEY = "Tor safe cookie authentication controller-to-server hash";
const HSDIR_RE = /^\$[0-9A-F]{40}(?:[~=][A-Za-z0-9]{1,19})?$/;

const log = createLogger("tor-control");

// The bare 56-char address, or null. The checksum check means that only [a-z2-7] can reach the
// control socket, so an address cannot carry a second command.
export function controlOnion(onion) {
  if (typeof onion !== "string") return null;
  const bare = onion.replace(/\.onion$/i, "").toLowerCase();
  if (!/^[a-z2-7]{56}$/.test(bare)) return null;
  try { onionToPubkey(bare); } catch { return null; }
  return bare;
}

export function isLoopbackHost(host) {
  return host === "localhost" || host === "::1" || (net.isIPv4(host) && host.startsWith("127."));
}

// Incremental parser for control replies (control-spec 2.3). feed() returns the complete replies as
// { code, lines }, and throws on anything that is not the protocol. The body of a `250+` data block
// is counted against the reply limit and dropped: no caller needs a descriptor's text.
export function makeReplyParser({ maxLine = MAX_CONTROL_LINE_BYTES, maxReply = MAX_CONTROL_REPLY_BYTES } = {}) {
  let buffered = "";
  let size = 0;
  let inData = false;
  let reply = null;
  return function feed(chunk) {
    const out = [];
    buffered += chunk.toString("latin1");
    let start = 0;
    for (let nl = buffered.indexOf("\n"); nl !== -1; nl = buffered.indexOf("\n", start)) {
      const raw = buffered.slice(start, nl);
      start = nl + 1;
      if (raw.length > maxLine) throw new Error("control line too long");
      if (!raw.endsWith("\r")) throw new Error("control line without CRLF");
      const line = raw.slice(0, -1);
      size += raw.length + 1;
      if (size > maxReply) throw new Error("control reply too long");
      if (inData) {
        if (line === ".") inData = false;
        continue;
      }
      const m = /^([2-6][0-9]{2})([ +-])(.*)$/.exec(line);
      if (!m || (reply && reply.code !== m[1])) throw new Error("malformed control reply");
      reply ||= { code: m[1], lines: [] };
      reply.lines.push(m[3]);
      if (m[2] === "+") inData = true;
      if (m[2] === " ") { out.push(reply); reply = null; size = 0; }
    }
    buffered = buffered.slice(start);
    if (buffered.length > maxLine) throw new Error("control line too long");
    return out;
  };
}

// One HS_DESC event as { action, onion, hsdir }, or null for any other or malformed line.
export function parseHsDescEvent(line) {
  const [kind, action, onion, , hsdir] = String(line).split(" ");
  if (kind !== "HS_DESC" || (action !== "REQUESTED" && action !== "RECEIVED")) return null;
  if (!/^[a-z2-7]{56}$/.test(onion || "") || !HSDIR_RE.test(hsdir || "")) return null;
  return { action, onion, hsdir: hsdir.slice(1, 41) };
}

// The cookie path from a PROTOCOLINFO reply, or null when SAFECOOKIE is not offered. Tor writes the
// path as a C-escaped string with octal escapes for bytes outside printable ASCII.
export function cookiePathOf(lines) {
  const auth = lines.find((l) => l.startsWith("AUTH "));
  const m = auth && /^AUTH METHODS=([A-Z,]+) COOKIEFILE="((?:[^"\\]|\\.)*)"$/.exec(auth);
  if (!m || !m[1].split(",").includes("SAFECOOKIE")) return null;
  const named = { n: "\n", r: "\r", t: "\t" };
  const bytes = m[2].replace(/\\([0-7]{1,3}|.)/g, (_, e) =>
    /^[0-7]/.test(e) ? String.fromCharCode(parseInt(e, 8) & 0xff) : (named[e] ?? e));
  const path = Buffer.from(bytes, "latin1").toString("utf8");
  return isAbsolute(path) && !path.includes("\0") ? path : null;
}

// The path comes from whatever answered on the port, so it is only read when it is a regular file of
// exactly the cookie's size. A symlink is refused: lstat() covers platforms without O_NOFOLLOW, and
// O_NOFOLLOW covers a swap between the two calls. O_NONBLOCK keeps a FIFO from hanging the open.
async function readCookie(path) {
  if (!(await lstat(path)).isFile()) throw new Error("not a control cookie");
  const file = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
  try {
    const st = await file.stat();
    if (!st.isFile() || st.size !== COOKIE_BYTES) throw new Error("not a control cookie");
    const cookie = Buffer.alloc(COOKIE_BYTES);
    const { bytesRead } = await file.read(cookie, 0, COOKIE_BYTES, 0);
    if (bytesRead !== COOKIE_BYTES) throw new Error("not a control cookie");
    return cookie;
  } finally {
    await file.close();
  }
}

const REAL_CLOCK = {
  now: () => performance.now(),
  setTimeout: (fn, ms) => setTimeout(fn, ms),
  clearTimeout: (t) => clearTimeout(t),
};

// Watch one onion. Returns { stop, active }. `onEvent` sees { type: "ready" | "request" | "fetch" |
// "end" }; it exists for tests and debugging and never carries an address or the cookie.
function startWatch({ host, port, onion, stepMs, capMs, clock, onEvent }) {
  const feed = makeReplyParser();
  const deadline = clock.now() + capMs;
  let ended = false;
  let waiting = null;        // the one command whose reply is outstanding
  let stepTimer = null;
  let ready = false;         // subscribed, and the cache has been looked at
  let cached = false;        // Tor already holds a descriptor: nothing to do unless it asks again
  let sawRequest = false;    // any REQUESTED for this onion during this watch
  let answered = true;       // a REQUESTED followed our latest HSFETCH
  let fetches = 0;

  const emit = (event) => { try { onEvent?.(event); } catch { /* observer only */ } };
  const socket = net.connect({ host, port });
  const capTimer = clock.setTimeout(() => end("cap"), capMs);

  function end(reason) {
    if (ended) return;
    ended = true;
    clock.clearTimeout(capTimer);
    clock.clearTimeout(stepTimer);
    socket.destroy();
    waiting?.reject(new Error(reason));
    waiting = null;
    log.debug("descriptor watch ended", { reason, fetches });
    emit({ type: "end", reason, fetches });
  }

  // One command at a time. The guard is a second line of defence behind controlOnion(): no caller
  // can put a line break, and so a second command, on the socket.
  function command(line) {
    if (ended) return Promise.reject(new Error("ended"));
    if (waiting) return Promise.reject(new Error("control port did not answer"));
    if (!/^[\x20-\x7e]{1,512}$/.test(line)) return Promise.reject(new Error("unsafe control command"));
    return new Promise((resolve, reject) => {
      waiting = { resolve, reject };
      socket.write(line + "\r\n");
    });
  }

  async function expectOk(line) {
    const reply = await command(line);
    if (reply.code !== "250") throw new Error("control command refused");
    return reply.lines;
  }

  function armStep() {
    clock.clearTimeout(stepTimer);
    if (ended || !ready || cached) return;
    stepTimer = clock.setTimeout(step, stepMs);
  }

  function step() {
    // The cap wins a tie, so no command leaves at or after it.
    if (ended) return;
    if (clock.now() >= deadline) { end("cap"); return; }
    // Tor accepted our last HSFETCH but asked nobody: every responsible server was asked already.
    // Before any request was seen this means something else (Tor is still loading its directory),
    // so keep trying until the cap.
    if (!answered && sawRequest) { end("no-untried-server"); return; }
    if (waiting) { end("control-error"); return; } // a whole step without a reply
    answered = false;
    fetches += 1;
    expectOk(`HSFETCH ${onion}`).catch(() => end("control-error"));
    emit({ type: "fetch", fetches });
    armStep();
  }

  function onHsDesc(line) {
    const event = parseHsDescEvent(line);
    if (!event || event.onion !== onion) return;
    if (event.action === "RECEIVED") { end("received"); return; }
    sawRequest = true;
    answered = true;
    cached = false; // Tor is asking although it had a copy: that copy was not usable
    emit({ type: "request" });
    armStep();
  }

  socket.on("data", (chunk) => {
    if (ended) return;
    let replies;
    try { replies = feed(chunk); } catch { end("control-error"); return; }
    for (const reply of replies) {
      if (ended) return;
      if (reply.code === "650") { onHsDesc(reply.lines[0]); continue; }
      if (!waiting) { end("control-error"); return; }
      const { resolve } = waiting;
      waiting = null;
      resolve(reply);
    }
  });
  socket.on("error", () => end("unreachable"));
  socket.on("close", () => end("closed"));

  async function setup() {
    const path = cookiePathOf(await expectOk("PROTOCOLINFO 1"));
    if (!path) throw new Error("no cookie auth");
    const cookie = await readCookie(path);
    // SAFECOOKIE: the port proves it knows the cookie before we answer, and the cookie itself is
    // never sent. A stranger on this port that names some other 32-byte file learns nothing of it.
    const clientNonce = randomBytes(32);
    const [challenge] = await expectOk(`AUTHCHALLENGE SAFECOOKIE ${clientNonce.toString("hex")}`);
    const m = /^AUTHCHALLENGE SERVERHASH=([0-9A-Fa-f]{64}) SERVERNONCE=([0-9A-Fa-f]{64})$/.exec(challenge);
    if (!m) throw new Error("bad challenge");
    const material = Buffer.concat([cookie, clientNonce, Buffer.from(m[2], "hex")]);
    const mac = (key) => createHmac("sha256", key).update(material).digest();
    if (!timingSafeEqual(mac(SERVER_HASH_KEY), Buffer.from(m[1], "hex"))) throw new Error("wrong server hash");
    await expectOk(`AUTHENTICATE ${mac(CLIENT_HASH_KEY).toString("hex")}`);
  }

  async function run() {
    try { await setup(); } catch { end("auth-failed"); return; }
    // Subscribe first, then look at the cache: a descriptor that lands in between shows up in one
    // of the two. The dial does not wait for this, so its first REQUESTED may already have passed.
    // That is why the step clock starts here and not at the first event.
    await expectOk("SETEVENTS HS_DESC");
    const have = await command(`GETINFO hs/client/desc/id/${onion}`);
    if (!sawRequest) cached = have.code === "250";
    ready = true;
    emit({ type: "ready", cached });
    armStep();
  }
  run().catch(() => end("control-error"));

  return { stop: () => end("stopped"), active: () => !ended };
}

// makeHsfetchHelper(...) -> { watch(onion) -> stop }. Concurrent dials to one onion share one watch,
// so N tunnels do not send N times the directory requests. The watch ends with its last dial.
// Throws on a host that is not loopback, so no caller can point the helper across a network.
export function makeHsfetchHelper({
  host = "127.0.0.1", port, stepMs = DEFAULT_HSFETCH_STEP_MS, capMs = HSFETCH_CAP_MS,
  clock = REAL_CLOCK, onEvent = null,
}) {
  if (!isLoopbackHost(host)) throw new Error("makeHsfetchHelper: the control port host must be loopback");
  // Numeric, so that no resolver or hosts file decides where "localhost" is.
  const address = host === "localhost" ? "127.0.0.1" : host;
  const shared = new Map(); // onion -> { watch, dials }
  return {
    watch(onion) {
      const bare = controlOnion(onion);
      if (!bare) return () => {};
      let entry = shared.get(bare);
      if (!entry || !entry.watch.active()) {
        entry = { watch: startWatch({ host: address, port, onion: bare, stepMs, capMs, clock, onEvent }), dials: 0 };
        shared.set(bare, entry);
      }
      entry.dials += 1;
      let released = false;
      return () => {
        if (released) return;
        released = true;
        entry.dials -= 1;
        if (entry.dials > 0) return;
        entry.watch.stop();
        if (shared.get(bare) === entry) shared.delete(bare);
      };
    },
  };
}

export function isHsfetchStep(v) {
  const s = String(v).trim();
  return /^\d+$/.test(s) && Number(s) >= MIN_HSFETCH_STEP_MS && Number(s) <= MAX_HSFETCH_STEP_MS;
}

// The helper for a client's settings, or null when it is off. Off is the default: a Tor we did not
// start (system Tor, Tor Browser) is not ours to command. A malformed value is an error, not "off",
// so a typo does not silently bring the 120 s wait back.
export function hsfetchHelperFor({ torHost, controlPort, stepMs }) {
  const port = String(controlPort ?? "").trim();
  if (port === "") return null;
  if (!/^\d+$/.test(port) || Number(port) > 65535) {
    throw new Error("ShadeTreeClient: SHADE_TREE_TOR_CONTROL_PORT must be an integer port in 0..65535 (0 = off)");
  }
  if (Number(port) === 0) return null; // also "00", which the config validator accepts as off
  const step = String(stepMs ?? "").trim() || DEFAULT_HSFETCH_STEP_MS;
  if (!isHsfetchStep(step)) {
    throw new Error(`ShadeTreeClient: SHADE_TREE_HSFETCH_STEP_MS must be an integer in ${MIN_HSFETCH_STEP_MS}..${MAX_HSFETCH_STEP_MS}`);
  }
  // The control port is always the one of the Tor we dial through. It must not cross a network.
  if (!isLoopbackHost(torHost)) {
    log.debug("descriptor watch off", { reason: "tor-host-not-loopback" });
    return null;
  }
  return makeHsfetchHelper({ host: torHost, port: Number(port), stepMs: Number(step) });
}

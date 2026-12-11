// RPC endpoint probe: does a JSON-RPC endpoint serve what a ShadeNet client reads, directly or
// through a SOCKS proxy (Tor)?
//
// A client that reads the chain itself needs five things from an execution RPC, and a public
// endpoint can refuse each of them separately (a block-range cap, a pruned backend, a method
// that needs a key, a 403 for every Tor exit). This asks for exactly those, a few times per
// endpoint, and prints one row per endpoint:
//
//   chain id            eth_chainId
//   finalized block     eth_getBlockByNumber("finalized")
//   member log pages    eth_getLogs over 1,000 and 10,000 blocks, near the head and far back.
//                       10,000 is the client's first page (crates/shadenet/src/leaves.rs); "far
//                       back" stands for the set's deploy block once the set has aged.
//   root proof          eth_getProof at finalized, with the slot key padded to 32 bytes the way
//                       the node sends it (crates/shadenet-node/src/light.rs). A short key such
//                       as 0x3 is refused by some providers, so the padding is part of the test.
//   contract counters   eth_call at finalized
//
// For a refused log page it prints the provider's cap text and says whether the client would
// act on it: the range-error matcher has to recognise the text (isLogRangeError; the Rust twin
// is range_error), and the answer has to be HTTP 2xx, because both clients drop the body of any
// other status. "Recognised" is the JS matcher's answer. The Rust one is only known to agree on
// the texts in testdata/log-range-errors.json, so a cap text that is not in that file yet belongs
// there whichever way it is marked: both tests then have to agree on it.
//
//   node scripts/rpc-endpoint-probe.mjs [options] <url | label=url> ...
//
//   --endpoints <file>     one endpoint per line (url or label=url; # starts a comment)
//   --socks <host:port>    send every request through this SOCKS5 proxy, e.g. Tor's SocksPort.
//                          Hostnames are resolved by the proxy, never locally.
//   --tries <n>            passes per endpoint (default 3 with --socks, else 1). With --socks each
//                          pass uses new SOCKS credentials, which Tor (IsolateSOCKSAuth, its
//                          default) answers with a new circuit, so n passes see up to n exits.
//   --exit-ip-url <url>    with --socks: GET this URL once per pass and record the address it
//                          reports, to count distinct exits (https://check.torproject.org/api/ip)
//   --head <block>         head block the log pages are placed against (default: eth_blockNumber
//                          from the first endpoint that answers). Every endpoint gets the same
//                          pages, so their log counts can be compared.
//   --back <blocks>        how far behind the head the "far back" pages end (default 2628000,
//                          one year of 12 s blocks). For a deployed set: head minus deploy block.
//   --address <0x..>       contract to read (default: WETH on mainnet, a stand-in, see below)
//   --topics <json>        eth_getLogs topics filter, a JSON array
//   --slot <n>             storage slot for eth_getProof (default 3, the set's root slot)
//   --call-data <0x..>     eth_call data
//   --expect-chain-id <n>  report wrong_chain when eth_chainId answers anything else
//   --timeout-ms <n>       per request, connect included (default 30000)
//   --max-bytes <n>        largest response read (default 67108864); more is too_large
//   --delay-ms <n>         pause between calls to one endpoint (default 400)
//   --concurrency <n>      endpoints probed at once (default 8)
//   --out <file>           append one JSON line per call: its status, a one-line summary of
//                          what was read, and about 200 characters of a refusal's text. A whole
//                          response body is never written.
//   --json                 print the summary as JSON (default: a Markdown table)
//
// Stand-in defaults. Before a set is deployed on a chain there is nothing of ShadeNet's to read
// there, so with no --address the probe reads WETH on mainnet: Deposit logs from one sender (a
// topic filter keeps a 10,000 block page near 6,000 logs), storage slot 3, totalSupply(). With
// --address the defaults are a set's: no topics filter and nextIndex().
//
// What it is not. One run is one window from one vantage point. A Tor exit block is per exit and
// changes, a free tier's quota depends on what else that exit sent, and a public pool can answer
// from a different backend each time. The proof is checked for shape only, not verified. Each
// call opens a new connection, so the times include the TLS handshake (and through Tor, a new
// stream); a client that keeps one connection open pays that once.
//
// Privacy and secrets. Without --socks the endpoints see this machine's address. An endpoint is
// printed as host and path, with every path segment of 20 or more letters, digits, - and _
// replaced by <redacted> and its query string dropped. That is a guess at what a key looks like:
// a shorter key, or one in the host name, is printed. Give a keyed URL a label
// (name=https://...) and only the label is printed.
//
// Exit code: 0 when the run finished, whatever the endpoints answered (this measures, it does
// not gate); 1 when no endpoint gave a head block and --head was not passed; 2 for bad
// arguments or a run that could not finish (an unwritable --out file); 3 when the SOCKS proxy
// itself is not reachable.
//
// Not for CI against a live chain: the selftest (scripts/rpc-endpoint-probe.selftest.mjs) runs
// it against local stub servers only.

import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import { appendFileSync, readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { pathToFileURL } from "node:url";
import { SocksClient } from "socks";
import { isLogRangeError } from "../packages/node/lib/root-provider.mjs";

const WETH = "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2";
const WETH_DEPOSIT_TOPIC = "0xe1fffcc4923d04b559f4d29a8bfc6cda04eb5b0d3c460751c2402c5c5cc9109c";
const UNISWAP_V2_ROUTER_TOPIC = "0x0000000000000000000000007a250d5630b4cf539739df2c5dacb4c659f2488d";
const TOTAL_SUPPLY = "0x18160ddd";   // totalSupply()
const NEXT_INDEX = "0xfc7e9c6f";     // nextIndex(), the counter the client reads from a set

export const DEFAULTS = Object.freeze({
  back: 2_628_000,        // 365 days of 12 s blocks
  slot: 3n,               // ROOT_SLOT in crates/shadenet-node/src/light.rs
  timeoutMs: 30_000,
  maxBytes: 64 * 1024 * 1024,
  delayMs: 400,
  concurrency: 8,
  headMargin: 101,        // near-head pages end here behind the head, clear of the reorg-prone tip
});

// The calls, in the order they run. chain_id is first on purpose: an endpoint that cannot be
// reached for it is not asked the rest on that pass.
export const CALL_NAMES = Object.freeze([
  "chain_id", "finalized_block", "logs_1k_head", "logs_10k_head", "logs_1k_back", "logs_10k_back", "proof_finalized", "call_finalized",
]);

class UsageError extends Error {}

// ---- arguments -----------------------------------------------------------------

const LABEL = /^[A-Za-z0-9._-]{1,40}$/;

// host[:port]/path with anything key-shaped removed. A public endpoint's path names it
// (1rpc.io/eth); a keyed one carries the key as a long opaque segment or in the query. 20 is the
// cut: provider keys start at about 21 characters (a nanoid), public path names stay well under.
export function displayName(url) {
  const u = new URL(url);
  const path = u.pathname.split("/").map((segment) => (/^[A-Za-z0-9_-]{20,}$/.test(segment) ? "<redacted>" : segment)).join("/");
  return u.host + (path === "/" ? "" : path) + (u.search ? "?<redacted>" : "");
}

// "label=url" or "url" -> { name, url }. Refuses anything that is not a plain http(s) URL.
export function parseEndpoint(text) {
  const raw = String(text ?? "").trim();
  const eq = raw.indexOf("=");
  const labelled = eq > 0 && LABEL.test(raw.slice(0, eq)) && /^https?:\/\//i.test(raw.slice(eq + 1));
  const candidate = labelled ? raw.slice(eq + 1) : raw;
  let u;
  // The refusal never echoes the argument: it may be a keyed URL with a typo in it.
  try { u = new URL(candidate); } catch { throw new UsageError("an endpoint is not a URL (expected https://host/path or label=https://host/path)"); }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new UsageError("an endpoint must be an http or https URL");
  if (u.username || u.password) throw new UsageError("an endpoint URL must not carry a user name or password");
  if (!u.hostname) throw new UsageError("an endpoint URL has no host");
  return { name: labelled ? raw.slice(0, eq) : displayName(u.href), url: u.href };
}

export function parseEndpointFile(content) {
  return String(content).split(/\r?\n/).map((line) => line.replace(/(^|\s)#.*$/, "").trim()).filter(Boolean).map(parseEndpoint);
}

export function parseSocks(text) {
  const m = /^(?:socks5h?:\/\/)?(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+):(\d{1,5})\/?$/.exec(String(text ?? "").trim());
  const port = m ? Number(m[2]) : 0;
  if (!m || port < 1 || port > 65535) throw new UsageError("--socks expects host:port");
  return { host: m[1].replace(/^\[|\]$/g, ""), port };
}

// A storage slot number -> the 32-byte key eth_getProof is sent.
export function paddedSlot(slot) {
  // BigInt("") is 0n and BigInt(true) is 1n: say what a slot number looks like first.
  const wellFormed = typeof slot === "bigint" || (typeof slot === "number" && Number.isSafeInteger(slot)) || (typeof slot === "string" && /^(?:0x[0-9a-fA-F]{1,80}|-?\d{1,80})$/.test(slot));
  if (!wellFormed) throw new UsageError("--slot expects a slot number");
  const n = BigInt(slot);
  if (n < 0n || n >= 1n << 256n) throw new UsageError("--slot is outside 0..2^256-1");
  return "0x" + n.toString(16).padStart(64, "0");
}

function intArg(flag, value, { min, max }) {
  if (!/^\d{1,16}$/.test(String(value ?? ""))) throw new UsageError(`${flag} expects a whole number`);
  const n = Number(value);
  if (n < min || n > max) throw new UsageError(`${flag} must be between ${min} and ${max}`);
  return n;
}

const TOPIC = /^0x[0-9a-fA-F]{64}$/;
function parseTopics(text) {
  let topics;
  try { topics = JSON.parse(text); } catch { throw new UsageError("--topics expects a JSON array"); }
  const position = (t) => t === null || (typeof t === "string" && TOPIC.test(t)) || (Array.isArray(t) && t.length > 0 && t.every((x) => typeof x === "string" && TOPIC.test(x)));
  if (!Array.isArray(topics) || topics.length > 4 || !topics.every(position)) throw new UsageError("--topics expects up to four positions, each null, a 32-byte hex topic, or an array of them");
  return topics;
}

const VALUE_FLAGS = new Set(["--endpoints", "--socks", "--tries", "--exit-ip-url", "--head", "--back", "--address", "--topics", "--slot", "--call-data", "--expect-chain-id", "--timeout-ms", "--max-bytes", "--delay-ms", "--concurrency", "--out"]);

// argv -> the options runProbe takes. Throws UsageError; reads --endpoints through `readFile`.
export function parseArgs(argv, { readFile = (path) => readFileSync(path, "utf8") } = {}) {
  const flags = new Map();
  const endpoints = [];
  let json = false;
  for (let i = 0; i < argv.length; i++) {
    let arg = argv[i];
    if (arg === "--json") { json = true; continue; }
    if (arg === "--help" || arg === "-h") return { help: true };
    if (!arg.startsWith("--")) { endpoints.push(parseEndpoint(arg)); continue; }
    let value;
    const eq = arg.indexOf("=");
    if (eq > 0) { value = arg.slice(eq + 1); arg = arg.slice(0, eq); }
    if (!VALUE_FLAGS.has(arg)) throw new UsageError(`unknown option ${arg.slice(0, 40)}`);
    if (value === undefined) {
      if (i + 1 >= argv.length) throw new UsageError(`${arg} needs a value`);
      value = argv[++i];
    }
    if (flags.has(arg)) throw new UsageError(`${arg} was given twice`);
    flags.set(arg, value);
  }
  if (flags.has("--endpoints")) {
    let content;
    try { content = readFile(flags.get("--endpoints")); } catch { throw new UsageError("--endpoints: the file could not be read"); }
    endpoints.push(...parseEndpointFile(content));
  }
  if (endpoints.length === 0) throw new UsageError("no endpoint given");

  const socks = flags.has("--socks") ? parseSocks(flags.get("--socks")) : null;
  const custom = flags.has("--address");
  const address = custom ? flags.get("--address") : WETH;
  if (!/^0x[0-9a-fA-F]{40}$/.test(address)) throw new UsageError("--address expects a 20-byte hex address");
  const callData = flags.get("--call-data") ?? (custom ? NEXT_INDEX : TOTAL_SUPPLY);
  if (!/^0x(?:[0-9a-fA-F]{2}){0,1024}$/.test(callData)) throw new UsageError("--call-data expects 0x-prefixed hex bytes");
  let exitIpUrl = null;
  if (flags.has("--exit-ip-url")) {
    if (!socks) throw new UsageError("--exit-ip-url only makes sense with --socks");
    try { exitIpUrl = parseEndpoint(flags.get("--exit-ip-url")).url; } catch { throw new UsageError("--exit-ip-url expects an http or https URL"); }
  }
  const whole = (flag, fallback, bounds) => (flags.has(flag) ? intArg(flag, flags.get(flag), bounds) : fallback);
  return {
    endpoints,
    socks,
    tries: whole("--tries", socks ? 3 : 1, { min: 1, max: 20 }),
    exitIpUrl,
    head: whole("--head", null, { min: 0, max: Number.MAX_SAFE_INTEGER }),
    back: whole("--back", DEFAULTS.back, { min: 0, max: Number.MAX_SAFE_INTEGER }),
    address: address.toLowerCase(),
    topics: flags.has("--topics") ? parseTopics(flags.get("--topics")) : (custom ? null : [WETH_DEPOSIT_TOPIC, UNISWAP_V2_ROUTER_TOPIC]),
    slotKey: paddedSlot(flags.has("--slot") ? flags.get("--slot") : DEFAULTS.slot),
    callData: callData.toLowerCase(),
    expectChainId: whole("--expect-chain-id", null, { min: 1, max: Number.MAX_SAFE_INTEGER }),
    timeoutMs: whole("--timeout-ms", DEFAULTS.timeoutMs, { min: 1, max: 600_000 }),
    maxBytes: whole("--max-bytes", DEFAULTS.maxBytes, { min: 1, max: 1024 * 1024 * 1024 }),
    delayMs: whole("--delay-ms", DEFAULTS.delayMs, { min: 0, max: 60_000 }),
    concurrency: whole("--concurrency", DEFAULTS.concurrency, { min: 1, max: 64 }),
    out: flags.get("--out") ?? null,
    json,
  };
}

// ---- the calls -------------------------------------------------------------------

const hexBlock = (n) => "0x" + BigInt(n).toString(16);

// The log pages for a head block: [from, to] inclusive, `span` blocks wide, clamped at genesis.
export function logWindows(head, back, margin = DEFAULTS.headMargin) {
  const page = (to, span) => { const end = Math.max(0, to); return { from: Math.max(0, end - span + 1), to: end }; };
  const near = head - margin, far = head - back - 1;
  return {
    logs_1k_head: page(near, 1_000),
    logs_10k_head: page(near, 10_000),
    logs_1k_back: page(far, 1_000),
    logs_10k_back: page(far, 10_000),
  };
}

export function buildCalls({ head, back, address, topics, slotKey, callData }) {
  const windows = logWindows(head, back);
  const logs = (name) => ({
    name, method: "eth_getLogs",
    params: [{ address, ...(topics ? { topics } : {}), fromBlock: hexBlock(windows[name].from), toBlock: hexBlock(windows[name].to) }],
  });
  return [
    { name: "chain_id", method: "eth_chainId", params: [] },
    { name: "finalized_block", method: "eth_getBlockByNumber", params: ["finalized", false] },
    logs("logs_1k_head"), logs("logs_10k_head"), logs("logs_1k_back"), logs("logs_10k_back"),
    { name: "proof_finalized", method: "eth_getProof", params: [address, [slotKey], "finalized"] },
    { name: "call_finalized", method: "eth_call", params: [{ to: address, data: callData }, "finalized"] },
  ];
}

// ---- transport -------------------------------------------------------------------

// Provider text ends up in a terminal and in a table: no control characters, bounded length.
export function clip(value, max = 200) {
  const text = String(value ?? "").replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").replace(/\s+/g, " ").trim();
  return text.length > max ? text.slice(0, max) + "..." : text;
}

const transportError = (kind, message) => Object.assign(new Error(clip(message)), { kind });

// One HTTP exchange, bounded in time (connect included) and in size. Resolves
// { http, body, ms, bytes }. Rejects with an Error whose .kind is timeout, conn_error or
// too_large. A new connection per exchange, direct or through the proxy, so the two compare.
export async function httpExchange(url, { method = "POST", payload = null, socks = null, auth = null, timeoutMs = DEFAULTS.timeoutMs, maxBytes = DEFAULTS.maxBytes, socksClient = SocksClient } = {}) {
  const target = new URL(url);
  const secure = target.protocol === "https:";
  const host = target.hostname.replace(/^\[|\]$/g, "");
  const port = Number(target.port || (secure ? 443 : 80));
  const started = Date.now();
  let tunnel = null;
  if (socks) {
    try {
      // The destination is passed as a NAME: the proxy resolves it (socks5h), so a Tor run never
      // leaks the endpoint's hostname to the local resolver.
      ({ socket: tunnel } = await socksClient.createConnection({
        proxy: { host: socks.host, port: socks.port, type: 5, ...(auth ? { userId: auth.user, password: auth.pass } : {}) },
        command: "connect",
        destination: { host, port },
        timeout: timeoutMs,
      }));
    } catch (e) {
      const message = String(e?.message || e);
      throw transportError(/timed out/i.test(message) ? "timeout" : "conn_error", `socks: ${message}`);
    }
  }
  return new Promise((resolve, reject) => {
    const body = payload == null ? null : Buffer.from(JSON.stringify(payload), "utf8");
    let settled = false;
    let timer = null;
    const finish = (settle, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      settle(value);
    };
    const request = (secure ? https : http).request({
      method, host, port, path: target.pathname + target.search,
      headers: { accept: "application/json", ...(body ? { "content-type": "application/json", "content-length": body.length } : {}) },
      // Through the proxy the request rides the tunnel (TLS inside it for https) and no agent is
      // involved. Direct, `agent: false` gives the same one-connection-per-exchange behaviour.
      ...(tunnel
        ? { createConnection: () => (secure ? tls.connect({ socket: tunnel, servername: net.isIP(host) ? undefined : host, ALPNProtocols: ["http/1.1"] }) : tunnel) }
        : { agent: false }),
    }, (response) => {
      const chunks = [];
      let bytes = 0;
      response.on("data", (chunk) => {
        bytes += chunk.length;
        // An endpoint is untrusted: an unbounded body must not exhaust the probe.
        if (bytes > maxBytes) { request.destroy(); finish(reject, transportError("too_large", `response is larger than ${maxBytes} bytes`)); return; }
        chunks.push(chunk);
      });
      response.on("end", () => finish(resolve, { http: response.statusCode, body: Buffer.concat(chunks).toString("utf8"), ms: Date.now() - started, bytes }));
      response.on("error", (e) => finish(reject, transportError("conn_error", e?.message)));
    });
    timer = setTimeout(() => {
      request.destroy();
      tunnel?.destroy();
      finish(reject, transportError("timeout", `no answer in ${timeoutMs} ms`));
    }, Math.max(1, timeoutMs - (Date.now() - started)));
    request.on("error", (e) => finish(reject, transportError("conn_error", e?.message || e?.code)));
    request.end(body ?? undefined);
  });
}

// ---- reading an answer -----------------------------------------------------------

const RATE = /rate limit|too many requests|requests per (?:second|minute|hour|day)|request too fast|compute units|usage limit|quota|throttl/i;
const PROOF_WINDOW = /proof window/i;
const ARCHIVE = /archive|pruned|history unavailable|historical state|missing trie node/i;
const GONE = /no longer available|discontinued/i;
const KEY = /api ?key|unauthori[sz]ed|must authenticate|personal token/i;
const METHOD = /not supported|not available|not allowed|method not found|unsupported|does not exist|disabled|whitelist/i;
const BLOCK_PAGE = /captcha|just a moment|attention required|cf-chl|access denied|forbidden/i;
// Wider than the client's matcher on purpose: this is how a cap text the client does NOT know
// yet still gets reported as a cap, with `clientMatcher: false` beside it.
const CAP_HINT = /range|limited to [\d,]+|up to a? ?[\d,]+k? blocks?|(?:more than|over) [\d,]+ (?:results|logs|blocks)|too many (?:results|logs|blocks)|response size|max results/i;

// How much of an error text the patterns above are run over. A provider's message is a sentence
// or two; an endpoint that sends megabytes of it does not get megabytes of regex work.
const MATCHED_CHARS = 4000;

const quantity = (value) => {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{1,64}$/.test(value)) return null;
  const n = BigInt(value);
  return n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : null;
};
const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
// JSON.stringify recurses: a body nested deep enough to parse can still overflow it.
const stringify = (value) => { try { return JSON.stringify(value) ?? ""; } catch { return "[unprintable]"; } };

// What one answer means for the client: (method, HTTP status, body text) -> { status, detail,
// text, summary }. The body is whatever an untrusted endpoint (or a block page in front of it)
// sent, so this never throws and never trusts a shape. Statuses:
//   ok             the call returned what the client needs (summary says what)
//   range_cap      eth_getLogs refused for the width or size of the page
//   archive_refused, proof_window   the block is too old for this backend (logs/state, proofs)
//   rate_limited, key_required, method_refused, gone, blocked   refusals of the caller
//   wrong_chain, bad_proof, null_result, bad_response, http_error, rpc_error   everything else
// Rate limits are read first: "Rate limit exceeded" on eth_getLogs is a quota, not a range cap,
// although the client's matcher (broad by design there) takes it for one.
export function classify(method, httpStatus, body, { expectChainId = null } = {}) {
  const raw = typeof body === "string" ? body : "";
  const success = httpStatus >= 200 && httpStatus < 300;
  let doc = null;
  try { doc = JSON.parse(raw); } catch { doc = null; }
  if (!isObject(doc)) {
    const start = raw.slice(0, MATCHED_CHARS);
    const detail = `HTTP ${httpStatus}: ${clip(start, 120)}`;
    const status = httpStatus === 401 || httpStatus === 403 ? "blocked"
      : httpStatus === 429 ? "rate_limited"
      : BLOCK_PAGE.test(start) ? "blocked"
      : RATE.test(start) ? "rate_limited"
      : success ? "bad_response" : "http_error";
    return { status, detail, text: clip(start, 120), summary: null };
  }
  const failed = doc.error !== undefined && doc.error !== null && doc.error !== false;
  if (failed || !("result" in doc)) {
    // A JSON-RPC error (an object, or for some providers a bare string), or a JSON refusal that
    // is not JSON-RPC at all ({"statusCode":429,"message":"..."}).
    const error = failed ? doc.error : doc;
    const message = (typeof error === "string" ? error : isObject(error) && typeof error.message === "string" ? error.message : stringify(error)).slice(0, MATCHED_CHARS);
    const code = isObject(error) && (typeof error.code === "number" || typeof error.code === "string") ? error.code : null;
    const text = clip(message);
    const detail = `HTTP ${httpStatus}${code === null ? "" : ` code ${clip(code, 24)}`}: ${text}`;
    const refusal = (status, extra = {}) => ({ status, detail, text, summary: null, ...extra });
    if (httpStatus === 429 || RATE.test(message)) return refusal("rate_limited");
    if (PROOF_WINDOW.test(message)) return refusal("proof_window");
    if (ARCHIVE.test(message)) return refusal("archive_refused");
    if (method === "eth_getLogs" && (isLogRangeError(message) || CAP_HINT.test(message))) {
      return refusal("range_cap", { clientMatcher: isLogRangeError(message), bodyReadByClient: success });
    }
    if (httpStatus === 402 || httpStatus === 410 || GONE.test(message)) return refusal("gone");
    if (KEY.test(message)) return refusal("key_required");
    if (code === -32601 || METHOD.test(message)) return refusal("method_refused");
    if (httpStatus === 401 || httpStatus === 403) return refusal("blocked");
    if (!failed) return refusal(success ? "bad_response" : "http_error");
    return refusal("rpc_error");
  }
  const result = doc.result;
  const answer = (status, summary = null, detail = "") => ({ status, detail, text: detail, summary });
  if (!success) return answer("http_error", null, `HTTP ${httpStatus} with a result`);
  if (result === null) return answer("null_result", null, "result is null");
  if (method === "eth_chainId" || method === "eth_blockNumber") {
    const n = quantity(result);
    if (n === null) return answer("bad_response", null, "result is not a quantity");
    if (method === "eth_chainId" && expectChainId !== null && n !== expectChainId) return answer("wrong_chain", n, `chain id ${n}, expected ${expectChainId}`);
    return answer("ok", n);
  }
  if (method === "eth_getBlockByNumber") {
    const n = isObject(result) ? quantity(result.number) : null;
    return n === null ? answer("bad_response", null, "block has no number") : answer("ok", n);
  }
  if (method === "eth_getLogs") {
    return Array.isArray(result) ? answer("ok", result.length) : answer("bad_response", null, "result is not an array");
  }
  if (method === "eth_getProof") {
    const account = isObject(result) && Array.isArray(result.accountProof) ? result.accountProof.length : 0;
    const first = isObject(result) && Array.isArray(result.storageProof) && isObject(result.storageProof[0]) ? result.storageProof[0] : null;
    const storage = first && Array.isArray(first.proof) ? first.proof.length : 0;
    // Shape only. An absent slot can have a short storage proof, an account cannot have none.
    return account > 0 && first ? answer("ok", `account ${account} nodes, storage ${storage} nodes`) : answer("bad_proof", null, "no account proof or no storage proof entry");
  }
  if (method === "eth_call") {
    return typeof result === "string" && /^0x[0-9a-fA-F]*$/.test(result) ? answer("ok", clip(result, 18)) : answer("bad_response", null, "result is not hex data");
  }
  return answer("ok");
}

// ---- probing ---------------------------------------------------------------------

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function rpcOnce(endpoint, call, ctx, auth) {
  try {
    const reply = await ctx.exchange(endpoint.url, {
      payload: { jsonrpc: "2.0", id: 1, method: call.method, params: call.params },
      socks: ctx.socks, auth, timeoutMs: ctx.timeoutMs, maxBytes: ctx.maxBytes,
    });
    return { ...classify(call.method, reply.http, reply.body, { expectChainId: ctx.expectChainId }), http: reply.http, ms: reply.ms, bytes: reply.bytes };
  } catch (e) {
    const status = ["timeout", "conn_error", "too_large"].includes(e?.kind) ? e.kind : "conn_error";
    const text = clip(e?.message || e);
    return { status, detail: text, text, summary: null, http: 0, ms: null, bytes: 0 };
  }
}

// The address the exit-check URL reports for this pass, or null. Tor reuses a circuit for
// streams with the same SOCKS credentials, so this is normally the exit the calls leave from.
async function exitAddress(ctx, auth) {
  try {
    const reply = await ctx.exchange(ctx.exitIpUrl, { method: "GET", socks: ctx.socks, auth, timeoutMs: ctx.timeoutMs, maxBytes: 4096 });
    let doc = null;
    try { doc = JSON.parse(reply.body); } catch { doc = reply.body.trim(); }
    const ip = isObject(doc) ? (doc.IP ?? doc.ip) : doc;
    return typeof ip === "string" && net.isIP(ip) ? ip : null;
  } catch {
    return null;
  }
}

// Every pass of every call against one endpoint -> rows, in order.
export async function probeEndpoint(endpoint, calls, ctx) {
  const rows = [];
  for (let pass = 1; pass <= ctx.tries; pass++) {
    // New credentials per pass: with Tor that is a new circuit, so a new exit.
    const auth = ctx.socks ? { user: `probe-${randomBytes(8).toString("hex")}`, pass: "x" } : null;
    const exit = ctx.socks && ctx.exitIpUrl ? await exitAddress(ctx, auth) : null;
    let unreachable = false;
    for (const call of calls) {
      const base = { endpoint: endpoint.name, via: ctx.socks ? "socks" : "direct", try: pass, call: call.name, method: call.method, exit };
      let row;
      if (unreachable) {
        row = { ...base, status: "skipped", detail: "not asked: the endpoint was unreachable for chain_id on this pass", text: "", summary: null, http: 0, ms: null, bytes: 0 };
      } else {
        row = { ...base, ...(await rpcOnce(endpoint, call, ctx, auth)) };
        if (call.name === "chain_id" && (row.status === "timeout" || row.status === "conn_error")) unreachable = true;
        if (ctx.delayMs > 0) await sleep(ctx.delayMs);
      }
      rows.push(row);
      ctx.onRow?.(row);
    }
  }
  return rows;
}

const median = (values) => {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = sorted.length >> 1;
  return sorted.length % 2 ? sorted[mid] : Math.round((sorted[mid - 1] + sorted[mid]) / 2);
};

// Failure statuses of one call, most frequent first (ties by name, so the order is stable).
const ranked = (tally) => Object.entries(tally).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([status]) => status);
const dominant = (tally) => ranked(tally)[0] ?? null;

// Rows of one endpoint -> its line in the report.
export function summarize(name, rows) {
  const calls = {};
  for (const callName of CALL_NAMES) {
    const mine = rows.filter((row) => row.call === callName);
    const good = mine.filter((row) => row.status === "ok");
    const tally = {};
    for (const row of mine) if (row.status !== "ok") tally[row.status] = (tally[row.status] || 0) + 1;
    calls[callName] = {
      ok: good.length,
      tries: mine.length,
      failed: tally,
      medianMs: median(good.map((row) => row.ms).filter((ms) => typeof ms === "number")),
      summaries: [...new Set(good.map((row) => row.summary).filter((s) => s !== null && s !== undefined))],
    };
  }
  const caps = [];
  const errors = [];
  for (const row of rows) {
    if (row.status === "ok" || row.status === "skipped" || !row.text) continue;
    if (row.status === "range_cap") {
      if (!caps.some((cap) => cap.text === row.text && cap.http === row.http)) caps.push({ text: row.text, http: row.http, clientMatcher: row.clientMatcher === true, bodyReadByClient: row.bodyReadByClient === true });
    } else if (!errors.some((error) => error.text === row.text)) {
      errors.push({ status: row.status, text: row.text, http: row.http });
    }
  }
  const failing = CALL_NAMES.filter((callName) => calls[callName].ok < calls[callName].tries);
  let verdict = "ok";
  if (failing.length > 0) {
    // chain_id is the cheapest call there is: an endpoint that never answers it is not partly
    // usable, it is refusing this caller.
    verdict = calls.chain_id.ok === 0 ? (dominant(calls.chain_id.failed) ?? "no_answer") : "partial";
  }
  const asked = rows.filter((row) => typeof row.ms === "number" && row.status === "ok").map((row) => row.ms);
  return {
    endpoint: name,
    verdict,
    failing: failing.map((callName) => ({ call: callName, status: dominant(calls[callName].failed) })),
    calls,
    caps,
    errors,
    medianMs: median(asked),
    exits: [...new Set(rows.map((row) => row.exit).filter(Boolean))],
  };
}

async function resolveHead(endpoints, ctx) {
  for (const endpoint of endpoints) {
    const answer = await rpcOnce(endpoint, { method: "eth_blockNumber", params: [] }, ctx, ctx.socks ? { user: `probe-${randomBytes(8).toString("hex")}`, pass: "x" } : null);
    if (answer.status === "ok") return { head: answer.summary, from: endpoint.name };
  }
  throw Object.assign(new Error("no endpoint answered eth_blockNumber; pass --head <block>"), { exitCode: 1 });
}

// options (parseArgs' shape) -> { startedAt, finishedAt, via, head, headFrom, windows, tries,
// endpoints: [summarize()], rows }. `exchange` and `onRow` are seams for the selftest and --out.
export async function runProbe(options, { exchange = httpExchange, onRow = null } = {}) {
  const ctx = {
    exchange, onRow,
    socks: options.socks ?? null,
    tries: options.tries ?? 1,
    exitIpUrl: options.exitIpUrl ?? null,
    expectChainId: options.expectChainId ?? null,
    timeoutMs: options.timeoutMs ?? DEFAULTS.timeoutMs,
    maxBytes: options.maxBytes ?? DEFAULTS.maxBytes,
    delayMs: options.delayMs ?? DEFAULTS.delayMs,
  };
  const startedAt = new Date().toISOString();
  const resolved = options.head == null ? await resolveHead(options.endpoints, ctx) : { head: options.head, from: "--head" };
  const back = options.back ?? DEFAULTS.back;
  const calls = buildCalls({ head: resolved.head, back, address: options.address, topics: options.topics ?? null, slotKey: options.slotKey, callData: options.callData });
  const results = new Array(options.endpoints.length);
  let next = 0;
  const worker = async () => {
    while (next < options.endpoints.length) {
      const index = next++;
      results[index] = await probeEndpoint(options.endpoints[index], calls, ctx);
    }
  };
  await Promise.all(Array.from({ length: Math.min(options.concurrency ?? DEFAULTS.concurrency, options.endpoints.length) }, worker));
  return {
    startedAt,
    finishedAt: new Date().toISOString(),
    via: ctx.socks ? `socks5 ${ctx.socks.host}:${ctx.socks.port}` : "direct",
    head: resolved.head,
    headFrom: resolved.from,
    back,
    windows: logWindows(resolved.head, back),
    tries: ctx.tries,
    endpoints: options.endpoints.map((endpoint, index) => summarize(endpoint.name, results[index])),
    rows: results.flat(),
  };
}

// ---- report ----------------------------------------------------------------------

const cell = (text) => String(text).replace(/\|/g, "\\|");

function capNote(cap) {
  if (!cap.clientMatcher) return "NOT recognised by the client's range matcher";
  if (!cap.bodyReadByClient) return `recognised, but sent with HTTP ${cap.http}: the client drops that body and fails the endpoint`;
  return "recognised: the client halves the page";
}

export function renderTable(report) {
  const lines = [
    `Head ${report.head} (from ${report.headFrom}); ${report.tries} ${report.tries === 1 ? "try" : "tries"} per endpoint, ${report.via}; ${report.startedAt} to ${report.finishedAt}.`,
    `Near-head pages end at block ${report.windows.logs_1k_head.to}, far-back pages at ${report.windows.logs_1k_back.to} (${report.back} blocks behind the head).`,
    "",
    "| Endpoint | Verdict | chain id | finalized | logs 1k head | logs 10k head | logs 1k back | logs 10k back | proof | eth_call | median ms | Cap or error text |",
    "|---|---|---|---|---|---|---|---|---|---|---|---|",
  ];
  for (const endpoint of report.endpoints) {
    const count = (callName) => {
      const c = endpoint.calls[callName];
      // Every reason, not only the most frequent: one exit blocked and another capped is the finding.
      const why = ranked(c.failed).join(", ");
      return `${c.ok}/${c.tries}${why ? ` ${why}` : ""}`;
    };
    const texts = [
      ...endpoint.caps.map((cap) => `${cap.text} (${capNote(cap)})`),
      ...endpoint.errors.slice(0, 3).map((error) => `${error.text} (${error.status})`),
    ];
    lines.push(`| ${[endpoint.endpoint, endpoint.verdict, ...CALL_NAMES.map(count), endpoint.medianMs ?? "n/a", texts.join("; ") || "none"].map(cell).join(" | ")} |`);
  }
  const exits = new Set(report.endpoints.flatMap((endpoint) => endpoint.exits));
  if (exits.size > 0) lines.push("", `${exits.size} distinct exit ${exits.size === 1 ? "address" : "addresses"} seen.`);
  return lines.join("\n");
}

const USAGE = `usage: node scripts/rpc-endpoint-probe.mjs [options] <url | label=url> ...
  --endpoints <file>  --socks <host:port>  --tries <n>  --exit-ip-url <url>
  --head <block>  --back <blocks>  --address <0x..>  --topics <json>  --slot <n>
  --call-data <0x..>  --expect-chain-id <n>  --timeout-ms <n>  --max-bytes <n>
  --delay-ms <n>  --concurrency <n>  --out <file>  --json
The header of scripts/rpc-endpoint-probe.mjs explains each option.`;

// A closed proxy port would turn every row into conn_error and read like 26 dead endpoints.
function socksReachable({ host, port }, timeoutMs = 5000) {
  return new Promise((resolve) => {
    const socket = net.connect({ host, port });
    const done = (ok) => { socket.destroy(); resolve(ok); };
    socket.setTimeout(timeoutMs, () => done(false));
    socket.once("connect", () => done(true));
    socket.once("error", () => done(false));
  });
}

export async function main(argv, { stdout = console.log, stderr = console.error } = {}) {
  let options;
  try {
    options = parseArgs(argv);
  } catch (e) {
    if (!(e instanceof UsageError)) throw e;
    stderr(`${e.message}\n${USAGE}`);
    return 2;
  }
  if (options.help) { stdout(USAGE); return 0; }
  if (options.socks && !(await socksReachable(options.socks))) {
    stderr(`the SOCKS proxy at ${options.socks.host}:${options.socks.port} is not reachable; nothing was probed`);
    return 3;
  }
  const onRow = options.out ? (row) => appendFileSync(options.out, JSON.stringify(row) + "\n") : null;
  let report;
  try {
    report = await runProbe(options, { onRow });
  } catch (e) {
    stderr(clip(e?.message || e));
    return e?.exitCode === 1 ? 1 : 2;
  }
  if (options.json) {
    const { rows: _rows, ...summary } = report;
    stdout(JSON.stringify(summary, null, 2));
  } else {
    stdout(renderTable(report));
  }
  return 0;
}

// Only run when invoked directly; importing (the selftest) has no side effects.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).then((code) => { process.exitCode = code; }, (e) => {
    console.error(clip(e?.message || e));
    process.exitCode = 2;
  });
}

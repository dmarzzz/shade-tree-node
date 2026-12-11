// Selftest for the RPC endpoint probe (scripts/rpc-endpoint-probe.mjs).
//
// No live chain and no Tor: a STUB JSON-RPC server on 127.0.0.1 plays the public endpoints
// (one behaviour per URL path, each copied from an answer measured on mainnet on 2026-12-11),
// and a STUB SOCKS5 server plays the proxy. The probe is driven in-process for the checks and
// as a subprocess for the exit codes a caller sees.
//
//   arguments       garbage is refused with a usage error and never echoed; a keyed URL is
//                   never printed
//   the calls       1,000 and 10,000 block pages near the head and far back, the 32-byte slot
//                   key, the finalized tag
//   classify()      every measured refusal lands in its status; hostile bodies never throw
//   direct run      one row per endpoint with the right counts, cap text and client note
//   SOCKS run       hostnames go to the proxy as names, each pass has its own credentials,
//                   the exit address is recorded, a proxy refusal is a conn_error
//   CLI             table / --json / --out, exit 0, 1, 2, 3
//
//   node scripts/rpc-endpoint-probe.selftest.mjs   (exit 0 = all invariants held)

import http from "node:http";
import net from "node:net";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  CALL_NAMES, buildCalls, classify, clip, displayName, httpExchange, logWindows, main, paddedSlot,
  parseArgs, parseEndpoint, parseEndpointFile, parseSocks, renderTable, runProbe, summarize,
} from "./rpc-endpoint-probe.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const PROBE = join(HERE, "rpc-endpoint-probe.mjs");

let failures = 0;
const ok = (cond, msg) => { if (cond) console.log(`  ok   ${msg}`); else { console.log(`  FAIL ${msg}`); failures++; } };
const throwsUsage = (fn) => { try { fn(); return null; } catch (e) { return e; } };

// ---- stub JSON-RPC server --------------------------------------------------------

const HEAD = 30_000_000;
const BACK = 2_628_000;
const hex = (n) => "0x" + n.toString(16);
const seenRpc = [];             // { route, method, params }
const flakyHits = new Map();    // route -> requests so far
const userByUpstreamPort = new Map(); // filled by the SOCKS stub: which credentials opened a connection
const exitOrdinal = new Map();  // SOCKS user -> the "exit" number the stub invents for it

const rpcError = (message, code = -32000) => ({ error: { code, message } });
const good = (method, params) => {
  if (method === "eth_chainId") return { result: "0x1" };
  if (method === "eth_blockNumber") return { result: hex(HEAD) };
  if (method === "eth_getBlockByNumber") return { result: { number: hex(HEAD - 70), hash: "0x" + "ab".repeat(32) } };
  if (method === "eth_getLogs") {
    const width = Number(BigInt(params[0].toBlock) - BigInt(params[0].fromBlock)) + 1;
    return { result: Array.from({ length: width / 100 }, (_, i) => ({ logIndex: hex(i) })) };
  }
  if (method === "eth_getProof") {
    // The short key is what some providers refuse: the probe must send 32 bytes.
    if (!/^0x[0-9a-f]{64}$/.test(params[1][0])) return rpcError("invalid params", -32602);
    return { result: { accountProof: ["0xaa", "0xbb"], storageProof: [{ key: params[1][0], value: "0x1", proof: ["0xcc"] }] } };
  }
  if (method === "eth_call") return { result: "0x" + "00".repeat(31) + "2a" };
  return rpcError("the method does not exist/is not available", -32601);
};
const width = (params) => Number(BigInt(params[0].toBlock) - BigInt(params[0].fromBlock)) + 1;
const html403 = "\n<html><head>\n<title>403 Forbidden</title>\n</head>\n<body>Request forbidden by administrative rules.</body></html>\n";

// One behaviour per first path segment. Returns { status, body } (body: object = JSON-RPC
// fields, string = sent as is) or null for "never answer".
const ROUTES = {
  full: (method, params) => ({ status: 200, body: good(method, params) }),
  drpc: (method, params) => (method === "eth_getLogs" && width(params) > 100
    ? { status: 400, body: { error: { message: "ranges over 100 blocks are not supported on free plan", code: 35 } } }
    : { status: 200, body: good(method, params) }),
  onerpc: (method, params) => ({ status: 200, body: method === "eth_getLogs" && width(params) > 50 ? rpcError("eth_getLogs is limited to 0 - 50 blocks range") : good(method, params) }),
  newcap: (method, params) => ({ status: 200, body: method === "eth_getLogs" && width(params) > 64 ? rpcError("window wider than 64 blocks; narrow the range") : good(method, params) }),
  publicnode: (method, params) => {
    if (method === "eth_getLogs" && Number(BigInt(params[0].toBlock)) < HEAD - 9_000) return { status: 403, body: rpcError("Archive requests require a personal token. Get one at: https://www.allnodes.com/publicnode") };
    if (method === "eth_getProof") return { status: 200, body: rpcError("distance to target block exceeds maximum proof window", 4444) };
    return { status: 200, body: good(method, params) };
  },
  flashbots: (method, params) => (method === "eth_call" ? { status: 403, body: rpcError("rpc method is not whitelisted") } : { status: 200, body: good(method, params) }),
  tenderly: () => ({ status: 403, body: html403 }),
  ankr: () => ({ status: 200, body: rpcError("Unauthorized: You must authenticate your request with an API key. Create an account on https://www.ankr.com/rpc/ and generate your personal API key for free.") }),
  merkle: () => ({ status: 429, body: rpcError("Rate limit exceeded") }),
  sepolia: (method, params) => ({ status: 200, body: method === "eth_chainId" ? { result: "0xaa36a7" } : good(method, params) }),
  garbage: () => ({ status: 200, body: "<html>hello</html>" }),
  huge: (method, params) => (method === "eth_getLogs" ? { status: 200, body: JSON.stringify({ jsonrpc: "2.0", id: 1, result: ["0x" + "ff".repeat(100_000)] }) } : { status: 200, body: good(method, params) }),
  slow: (method, params) => (method === "eth_chainId" ? null : { status: 200, body: good(method, params) }),
  badproof: (method, params) => ({ status: 200, body: method === "eth_getProof" ? { result: { accountProof: [], storageProof: [] } } : good(method, params) }),
  nullcall: (method, params) => ({ status: 200, body: method === "eth_call" ? { result: null } : good(method, params) }),
  flaky: (method, params, route) => {
    const n = (flakyHits.get(route) || 0) + 1;
    flakyHits.set(route, n);
    return n === 1 ? { status: 429, body: "Too Many Requests" } : { status: 200, body: good(method, params) };
  },
  nohead: (method, params) => ({ status: 200, body: method === "eth_blockNumber" ? rpcError("Cannot fulfill request", -32046) : good(method, params) }),
};

const hanging = new Set();
const rpcServer = http.createServer((req, res) => {
  const route = req.url.split("?")[0].split("/")[1] || "full";
  if (req.method === "GET") {
    // The exit-address lookups. The "exit" is derived from the SOCKS credentials that opened
    // this connection, the way a Tor circuit (so an exit) follows them.
    const user = userByUpstreamPort.get(req.socket.remotePort);
    if (!exitOrdinal.has(user)) exitOrdinal.set(user, exitOrdinal.size + 1);
    const body = route === "exit-ip" ? JSON.stringify({ IsTor: true, IP: `203.0.113.${exitOrdinal.get(user)}` })
      : route === "exit-ip-plain" ? "198.51.100.9\n"
      : JSON.stringify({ IP: "<script>alert(1)</script>" });
    res.writeHead(200, { "content-type": "application/json" });
    res.end(body);
    return;
  }
  let raw = "";
  req.on("data", (d) => { raw += d; });
  req.on("end", () => {
    const { method, params } = JSON.parse(raw);
    seenRpc.push({ route, method, params, headers: req.headers });
    const reply = (ROUTES[route] || ROUTES.full)(method, params, route);
    if (reply === null) { hanging.add(res); return; }
    const body = typeof reply.body === "string" ? reply.body : JSON.stringify({ jsonrpc: "2.0", id: 1, ...reply.body });
    res.writeHead(reply.status, { "content-type": typeof reply.body === "string" ? "text/html" : "application/json" });
    res.end(body);
  });
});
await new Promise((resolve) => rpcServer.listen(0, "127.0.0.1", resolve));
const RPC_PORT = rpcServer.address().port;
const local = (route) => `http://127.0.0.1:${RPC_PORT}/${route}`;

// A port with nothing behind it.
const closedPort = await new Promise((resolve) => {
  const s = net.createServer();
  s.listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

// ---- stub SOCKS5 server ----------------------------------------------------------

// Enough of RFC 1928 / 1929 for a CONNECT with user/password auth. Every destination NAME is
// connected to 127.0.0.1 (the names used below do not resolve anywhere), "*.refused.test" is
// answered "host unreachable", "*.hang.test" is never answered.
const seenSocks = []; // { user, atyp, host, port }
const socksClients = new Set();
const socksServer = net.createServer((client) => {
  socksClients.add(client);
  client.on("close", () => socksClients.delete(client));
  client.on("error", () => {});
  let buf = Buffer.alloc(0);
  let stage = "greeting";
  let user = null;
  const onData = (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    for (;;) {
      if (stage === "greeting") {
        if (buf.length < 2 || buf.length < 2 + buf[1]) return;
        const offered = [...buf.subarray(2, 2 + buf[1])];
        buf = buf.subarray(2 + buf[1]);
        if (offered.includes(2)) { client.write(Buffer.from([5, 2])); stage = "auth"; } else { client.write(Buffer.from([5, 0])); stage = "request"; }
      } else if (stage === "auth") {
        if (buf.length < 2 || buf.length < 3 + buf[1] || buf.length < 3 + buf[1] + buf[2 + buf[1]]) return;
        const ulen = buf[1], plen = buf[2 + ulen];
        user = buf.subarray(2, 2 + ulen).toString("utf8");
        buf = buf.subarray(3 + ulen + plen);
        client.write(Buffer.from([1, 0]));
        stage = "request";
      } else {
        if (buf.length < 5) return;
        const atyp = buf[3];
        const hostLen = atyp === 3 ? buf[4] : 4;
        const hostAt = atyp === 3 ? 5 : 4;
        if (buf.length < hostAt + hostLen + 2) return;
        const host = atyp === 3 ? buf.subarray(hostAt, hostAt + hostLen).toString("utf8") : [...buf.subarray(hostAt, hostAt + 4)].join(".");
        const port = buf.readUInt16BE(hostAt + hostLen);
        client.removeListener("data", onData);
        seenSocks.push({ user, atyp, host, port });
        if (host.endsWith("hang.test")) return;
        if (host.endsWith("refused.test")) { client.end(Buffer.from([5, 4, 0, 1, 0, 0, 0, 0, 0, 0])); return; }
        const upstream = net.connect({ host: "127.0.0.1", port }, () => {
          userByUpstreamPort.set(upstream.localPort, user);
          client.write(Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]));
          client.pipe(upstream);
          upstream.pipe(client);
        });
        upstream.on("error", () => client.destroy());
        client.on("close", () => upstream.destroy());
        return;
      }
    }
  };
  client.on("data", onData);
});
await new Promise((resolve) => socksServer.listen(0, "127.0.0.1", resolve));
const SOCKS = { host: "127.0.0.1", port: socksServer.address().port };

const baseOptions = (endpoints, extra = {}) => ({
  // A generous deadline: only the runs that test the deadline itself shorten it.
  ...parseArgs(["--head", String(HEAD), "--delay-ms", "0", "--timeout-ms", "5000", "--max-bytes", "50000", ...endpoints]),
  ...extra,
});
const byName = (report, name) => report.endpoints.find((e) => e.endpoint === name);

try {
  // ---- arguments (a parse surface: garbage in, a usage error out) -----------------
  console.log("arguments:");
  {
    const plain = parseEndpoint("https://1rpc.io/eth");
    ok(plain.name === "1rpc.io/eth" && plain.url === "https://1rpc.io/eth", "a bare URL is named by host and path");
    const labelled = parseEndpoint("mine=https://eth-mainnet.example.com/v2/abcdefghijklmnopqrstuvwxyz012345?key=s3cr3t");
    ok(labelled.name === "mine" && labelled.url.includes("s3cr3t"), "label=url keeps the URL for the request and prints only the label");
    ok(displayName("https://eth-mainnet.example.com/v2/abcdefghijklmnopqrstuvwxyz012345") === "eth-mainnet.example.com/v2/<redacted>", "an unlabelled key-shaped path segment is redacted");
    ok(displayName("https://rpc.example.com:8443/eth?apikey=s3cr3t") === "rpc.example.com:8443/eth?<redacted>" && displayName("https://rpc.mevblocker.io") === "rpc.mevblocker.io", "a query string is dropped, a port is kept, a bare host stays bare");
    ok(displayName("https://endpoints.omniatech.io/v1/eth/mainnet/public") === "endpoints.omniatech.io/v1/eth/mainnet/public", "an ordinary public path is printed whole");
    ok(displayName("https://mainnet.gateway.example.com/V1StGXR8_Z5jdHi6B-myT") === "mainnet.gateway.example.com/<redacted>" && displayName("https://rpc.example.com/eth/0123456789abcdefABCD/logs") === "rpc.example.com/eth/<redacted>/logs" && displayName("https://rpc.example.com/ethereum-mainnet-v1") === "rpc.example.com/ethereum-mainnet-v1", "a 20 or 21 character key (a nanoid) is redacted too, a 19 character path name is not");
    ok(parseEndpoint("https://x.example/y?a=b").name === "x.example/y?<redacted>", "an = inside a URL is not taken for a label");

    const bad = ["", "   ", "not a url", "ftp://host/x", "file:///etc/passwd", "javascript:alert(1)", "https://user:pw@host/x", "https://", "label=", "label=ftp://x", "=https://x", "//host/path", "\u0000", "https://ho st/"];
    const errors = bad.map((b) => throwsUsage(() => parseEndpoint(b)));
    ok(errors.every((e) => e && e.constructor.name === "UsageError"), `${bad.length} malformed endpoints are each refused with a usage error`);
    const keyed = throwsUsage(() => parseEndpoint("htps://host/v2/SUPERSECRETKEY0123456789abcdef"));
    ok(keyed && !/SUPERSECRET/.test(keyed.message), "a refused endpoint is never echoed back (it may be a keyed URL with a typo)");

    const file = parseEndpointFile("# public list\nhttps://a.example/eth\n\n  b=https://b.example  # second\r\nhttps://c.example/x#frag\n");
    ok(file.length === 3 && file[0].name === "a.example/eth" && file[1].name === "b" && file[2].url === "https://c.example/x#frag", "an endpoint file: comments and blank lines skipped, a # inside a URL kept");
    ok(throwsUsage(() => parseEndpointFile("https://a.example\nnonsense\n")) !== null, "one bad line fails the whole endpoint file");

    ok(JSON.stringify(parseSocks("127.0.0.1:9050")) === '{"host":"127.0.0.1","port":9050}' && parseSocks("socks5h://localhost:9150/").host === "localhost" && parseSocks("socks5://[::1]:9050").host === "::1", "--socks takes host:port, with or without a socks5 scheme, IPv6 in brackets");
    ok(["", "9050", "host", "host:0", "host:65536", "host:99999", "host:-1", "http://host:9050", "host:9050/path", "a b:9050", "host:90x"].every((b) => throwsUsage(() => parseSocks(b)) !== null), "malformed --socks values are refused");

    ok(paddedSlot(3) === "0x" + "0".repeat(63) + "3" && paddedSlot("0x3") === paddedSlot(3n) && paddedSlot("255").endsWith("ff") && paddedSlot(0).length === 66, "a slot number becomes the 32-byte key (0x + 64 hex)");
    ok(["x", "-1", "1.5", "", {}, "0x" + "f".repeat(65)].every((b) => throwsUsage(() => paddedSlot(b)) !== null) && paddedSlot("0x" + "f".repeat(64)).length === 66, "a slot outside 0..2^256-1 or not a number is refused");

    const defaults = parseArgs(["https://rpc.example.com"]);
    ok(defaults.tries === 1 && defaults.socks === null && defaults.head === null && defaults.back === 2_628_000 && defaults.timeoutMs === 30_000 && defaults.json === false && defaults.out === null, "defaults: one direct try, head looked up, one year back, 30 s");
    ok(defaults.address === "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2" && defaults.topics.length === 2 && defaults.callData === "0x18160ddd" && defaults.slotKey === paddedSlot(3), "with no --address the stand-in is read: WETH, a two-topic filter, totalSupply(), slot 3");
    const custom = parseArgs(["--address", "0x" + "AB".repeat(20), "https://rpc.example.com"]);
    ok(custom.address === "0x" + "ab".repeat(20) && custom.topics === null && custom.callData === "0xfc7e9c6f", "with --address the defaults are a set's: no topics filter and nextIndex()");
    const full = parseArgs(["--socks=127.0.0.1:9050", "--exit-ip-url", "https://check.example/api/ip", "--tries", "5", "--head", "100", "--back", "7", "--topics", '[null,["0x' + "11".repeat(32) + '"]]', "--slot", "9", "--call-data", "0xABCD", "--expect-chain-id", "1", "--concurrency", "2", "--out", "rows.jsonl", "--json", "a=https://a.example"]);
    ok(full.socks.port === 9050 && full.tries === 5 && full.head === 100 && full.back === 7 && full.topics[0] === null && full.slotKey === paddedSlot(9) && full.callData === "0xabcd" && full.expectChainId === 1 && full.concurrency === 2 && full.out === "rows.jsonl" && full.json === true && full.exitIpUrl === "https://check.example/api/ip", "every option is read, in --flag value and --flag=value form");
    ok(parseArgs(["--socks", "127.0.0.1:9050", "https://a.example"]).tries === 3, "with --socks the default is three passes (three circuits)");
    ok(parseArgs(["--endpoints", "list.txt"], { readFile: () => "https://a.example\nb=https://b.example\n" }).endpoints.length === 2, "--endpoints reads the file");
    ok(parseArgs(["--help"]).help === true, "--help is recognised");

    const refused = [
      [], ["--json"], ["--tries", "3"], ["--nope", "https://a.example"], ["--tries"], ["https://a.example", "--tries", "0"],
      ["https://a.example", "--tries", "21"], ["https://a.example", "--tries", "two"], ["https://a.example", "--tries", "1e3"],
      ["https://a.example", "--tries", "1", "--tries", "2"], ["https://a.example", "--head", "-5"], ["https://a.example", "--head", "99999999999999999"],
      ["https://a.example", "--address", "0x1234"], ["https://a.example", "--address", "c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2"],
      ["https://a.example", "--call-data", "0xabc"], ["https://a.example", "--call-data", "18160ddd"],
      ["https://a.example", "--topics", "{}"], ["https://a.example", "--topics", "[1]"], ["https://a.example", "--topics", '["0x12"]'],
      ["https://a.example", "--topics", "[[]]"], ["https://a.example", "--topics", "[null,null,null,null,null]"], ["https://a.example", "--topics", "not json"],
      ["https://a.example", "--slot", "three"], ["https://a.example", "--socks", "nowhere"], ["https://a.example", "--exit-ip-url", "https://check.example"],
      ["https://a.example", "--socks", "127.0.0.1:9050", "--exit-ip-url", "ftp://check.example"], ["https://a.example", "--timeout-ms", "0"],
      ["https://a.example", "--max-bytes", "0"], ["https://a.example", "--concurrency", "0"], ["https://a.example", "--expect-chain-id", "0"],
      ["https://a.example", "not-a-url"], ["--endpoints", "missing.txt"],
    ];
    const outcomes = refused.map((argv) => throwsUsage(() => parseArgs(argv, { readFile: () => { throw new Error("ENOENT /secret/path"); } })));
    ok(outcomes.every((e) => e && e.constructor.name === "UsageError"), `${refused.length} bad argument lists are each a usage error, never a crash`);
    ok(!/secret/.test(outcomes[outcomes.length - 1].message), "an unreadable --endpoints file is reported without its path or the OS error");
  }

  // ---- the calls ------------------------------------------------------------------
  console.log("the calls:");
  {
    const w = logWindows(HEAD, BACK);
    const span = (p) => p.to - p.from + 1;
    ok(span(w.logs_1k_head) === 1_000 && span(w.logs_10k_head) === 10_000 && span(w.logs_1k_back) === 1_000 && span(w.logs_10k_back) === 10_000, "the four log pages are exactly 1,000 and 10,000 blocks wide");
    ok(w.logs_1k_head.to === HEAD - 101 && w.logs_10k_head.to === HEAD - 101 && w.logs_1k_back.to === HEAD - BACK - 1 && w.logs_10k_back.to === HEAD - BACK - 1, "near-head pages end 101 blocks behind the head, far-back pages one year behind it");
    const tiny = logWindows(500, BACK);
    ok(Object.values(tiny).every((p) => p.from >= 0 && p.to >= p.from) && tiny.logs_10k_head.from === 0 && tiny.logs_1k_back.to === 0, "on a short chain the pages are clamped at genesis, never negative");

    const calls = buildCalls({ head: HEAD, back: BACK, address: "0x" + "ab".repeat(20), topics: null, slotKey: paddedSlot(3), callData: "0xfc7e9c6f" });
    ok(JSON.stringify(calls.map((c) => c.name)) === JSON.stringify(CALL_NAMES) && calls[0].method === "eth_chainId", "the calls run in the documented order, chain id first");
    const proof = calls.find((c) => c.name === "proof_finalized");
    ok(/^0x0{63}3$/.test(proof.params[1][0]) && proof.params[2] === "finalized", "eth_getProof is sent the padded 32-byte slot key at finalized");
    ok(calls.find((c) => c.name === "finalized_block").params[0] === "finalized" && calls.find((c) => c.name === "call_finalized").params[1] === "finalized", "the block and the eth_call are read at finalized");
    ok(calls.filter((c) => c.method === "eth_getLogs").every((c) => !("topics" in c.params[0]) && /^0x[0-9a-f]+$/.test(c.params[0].fromBlock)), "with no topics the filter carries none, and block numbers are hex");
  }

  // ---- classify (the other parse surface: whatever an endpoint sent) --------------
  console.log("classify:");
  {
    const E = (message, code = -32000) => JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code, message } });
    const R = (result) => JSON.stringify({ jsonrpc: "2.0", id: 1, result });
    // [who, method, HTTP status, body, expected status]: answers measured on mainnet 2026-12-11.
    const measured = [
      ["dRPC cap, HTTP 400", "eth_getLogs", 400, JSON.stringify({ jsonrpc: "2.0", id: 1, error: { message: "ranges over 100 blocks are not supported on free plan", code: 35 } }), "range_cap"],
      ["1RPC cap", "eth_getLogs", 200, E("eth_getLogs is limited to 0 - 50 blocks range"), "range_cap"],
      ["Tatum cap", "eth_getLogs", 200, E("Requested range is over limit of 100"), "range_cap"],
      ["MEV Blocker width cap", "eth_getLogs", 200, E("range 49999 exceeds limit of 10000"), "range_cap"],
      ["MEV Blocker result cap", "eth_getLogs", 200, E("query returned more than 10000 results"), "range_cap"],
      ["Blast API cap, HTTP 400", "eth_getLogs", 400, E("You can make eth_getLogs requests with up to a 10 block range. Based on your parameters, this block range should work: [0x195fee8, 0x195fef1]"), "range_cap"],
      ["Nodies cap", "eth_getLogs", 200, E("Block range too large: maximum allowed is 50 blocks on your current plan. Upgrade your subscription at https://nodies.app/pricing for larger ranges."), "range_cap"],
      ["cloudflare-eth cap", "eth_getLogs", 200, E("Invalid eth_getLogs request. 'fromBlock'-'toBlock' range too large. Max range: 800"), "range_cap"],
      ["Flashbots cap, HTTP 400", "eth_getLogs", 400, E("block range greater than 2000 max"), "range_cap"],
      ["merkle 429 on logs (a quota, not a cap)", "eth_getLogs", 429, E("Rate limit exceeded"), "rate_limited"],
      ["Ankr (key required, not rate limited: 'generate' contains 'rate')", "eth_chainId", 200, E("Unauthorized: You must authenticate your request with an API key. Create an account on https://www.ankr.com/rpc/ and generate your personal API key for free."), "key_required"],
      ["ZAN proof burst limit, error as a bare string", "eth_getProof", 200, JSON.stringify({ jsonrpc: "2.0", id: 1, error: "cu limit exceeded; Request too fast per second. Please visit https://zan.top/ and register to unlock more." }), "rate_limited"],
      ["ZAN logs refused, error as a bare string", "eth_getLogs", 200, JSON.stringify({ jsonrpc: "2.0", id: 1, error: "Method \"eth_getLogs\" is not available for unregistered accounts. Please visit https://zan.top/ and register to unlock more." }), "method_refused"],
      ["meowrpc logs refused", "eth_getLogs", 200, E("The method eth_getLogs is not supported."), "method_refused"],
      ["1RPC quota over Tor", "eth_getLogs", 200, E("You've reached the usage limit for your current plan. To continue with higher limits and uninterrupted access, please upgrade here: https://www.1rpc.io/#pricing"), "rate_limited"],
      ["publicnode archive, HTTP 403", "eth_getLogs", 403, E("Archive requests require a personal token. Get one at: https://www.allnodes.com/publicnode"), "archive_refused"],
      ["Flashbots pruned", "eth_getLogs", 200, E("pruned history unavailable", 4444), "archive_refused"],
      ["proof window", "eth_getProof", 200, E("distance to target block exceeds maximum proof window", 4444), "proof_window"],
      ["Flashbots eth_call, HTTP 403", "eth_call", 403, E("rpc method is not whitelisted"), "method_refused"],
      ["Nodies proof", "eth_getProof", 200, E("Method not available on this plan: eth_getProof. Upgrade your subscription at https://nodies.app/pricing for full method access."), "method_refused"],
      ["cloudflare-eth", "eth_call", 200, E("Cannot fulfill request", -32046), "rpc_error"],
      ["Tatum, short slot key", "eth_getProof", 200, E("invalid argument 1: json: cannot unmarshal hex string of odd length into Go value of type hexutil.Bytes"), "rpc_error"],
      ["Tenderly, short slot key", "eth_getProof", 200, E("invalid params", -32602), "rpc_error"],
      ["gateway.fm, HTTP 402", "eth_chainId", 402, E("This endpoint is no longer available. Contact sales@gateway.fm for Ethereum RPC access."), "gone"],
      ["lava, HTTP 410, error as a bare string", "eth_chainId", 410, JSON.stringify({ jsonrpc: "2.0", id: 1, error: "This endpoint has been discontinued." }), "gone"],
      ["BlockPI, HTTP 503", "eth_chainId", 503, E("Apikey not found", 1), "key_required"],
      ["OnFinality, HTTP 429", "eth_chainId", 429, E("Too Many Requests, Please apply an OnFinality API key or contact us to receive a higher rate limit"), "rate_limited"],
      ["dRPC, HTTP 429", "eth_call", 429, JSON.stringify({ error: { message: "You reached Public endpoint rate limit, please upgrade to paid plan", code: 15 } }), "rate_limited"],
      ["Blast API, HTTP 429", "eth_chainId", 429, E("Your app has exceeded its compute units per second capacity. If you have retries enabled, you can safely ignore this message. If not, check out https://docs.alchemy.com/reference/throughput", 429), "rate_limited"],
      ["Tatum, HTTP 429, not JSON-RPC", "eth_call", 429, JSON.stringify({ statusCode: 429, message: "You have exceeded your limit of 5 requests per minute." }), "rate_limited"],
      ["Tenderly over Tor, HTML", "eth_chainId", 403, html403, "blocked"],
      ["a challenge page served with 200", "eth_chainId", 200, "<html><title>Just a moment...</title></html>", "blocked"],
      ["merkle, HTTP 429, plain text", "eth_call", 429, "error code: 1015\n", "rate_limited"],
      ["meowrpc, HTTP 429, plain text", "eth_getBlockByNumber", 429, "Too Many Requests", "rate_limited"],
      ["llamarpc, HTTP 525", "eth_chainId", 525, "error code: 525\n", "http_error"],
      ["a redirect page (1rpc.io answered eth_call with one, direct, 2026-12-11)", "eth_call", 301, "<html>\r\n<head><title>301 Moved Permanently</title></head>\r\n</html>", "http_error"],
      ["a plain-text quota served with 200", "eth_chainId", 200, "rate limit reached", "rate_limited"],
      ["method missing", "eth_getProof", 200, E("the method eth_getProof does not exist/is not available", -32601), "method_refused"],
      ["a refusal with only an HTTP status", "eth_chainId", 401, E("nope"), "blocked"],
      ["a JSON refusal that is not JSON-RPC", "eth_chainId", 500, JSON.stringify({ message: "internal" }), "http_error"],
      ["JSON with neither result nor error", "eth_chainId", 200, "{}", "bad_response"],
    ];
    const wrong = measured.filter(([, method, status, body, expected]) => classify(method, status, body).status !== expected)
      .map(([who, method, status, body]) => `${who} -> ${classify(method, status, body).status}`);
    ok(wrong.length === 0, `${measured.length} measured answers each land in their status${wrong.length ? ` (wrong: ${wrong.join("; ")})` : ""}`);

    const cap = (status, body) => classify("eth_getLogs", status, body);
    ok(cap(200, E("eth_getLogs is limited to 0 - 50 blocks range")).clientMatcher === true && cap(200, E("eth_getLogs is limited to 0 - 50 blocks range")).bodyReadByClient === true, "a known cap sent with HTTP 200: the client's matcher knows it and the client reads it");
    ok(cap(400, E("block range greater than 2000 max")).clientMatcher === true && cap(400, E("block range greater than 2000 max")).bodyReadByClient === false, "a known cap sent with HTTP 400 is flagged: the client never reads that body");
    const unknown = cap(200, E("window wider than 64 blocks; narrow the range"));
    ok(unknown.status === "range_cap" && unknown.clientMatcher === false, "a cap text the client does not know yet is still a cap, flagged as not recognised");
    ok(classify("eth_call", 200, E("block range greater than 2000 max")).status === "rpc_error", "a range text only counts as a cap on eth_getLogs");
    ok(classify("eth_getLogs", 200, E("The method eth_getLogs is not supported.")).clientMatcher === undefined, "only a cap carries the client flags");

    const proofOk = { accountProof: ["0xaa"], storageProof: [{ key: "0x3", value: "0x0", proof: [] }] };
    const shapes = [
      ["eth_chainId", 200, R("0x1"), "ok", 1], ["eth_chainId", 200, R("0xaa36a7"), "ok", 11155111],
      ["eth_chainId", 200, R("1"), "bad_response", null], ["eth_chainId", 200, R(1), "bad_response", null], ["eth_chainId", 200, R("0x"), "bad_response", null],
      ["eth_chainId", 200, R("0xzz"), "bad_response", null], ["eth_chainId", 200, R("0x" + "f".repeat(60)), "bad_response", null],
      ["eth_blockNumber", 200, R("0x1c9c380"), "ok", HEAD], ["eth_blockNumber", 200, R({}), "bad_response", null],
      ["eth_getBlockByNumber", 200, R({ number: "0x10" }), "ok", 16], ["eth_getBlockByNumber", 200, R({}), "bad_response", null],
      ["eth_getBlockByNumber", 200, R("0x10"), "bad_response", null], ["eth_getBlockByNumber", 200, R({ number: {} }), "bad_response", null],
      ["eth_getBlockByNumber", 200, R([]), "bad_response", null],
      ["eth_getLogs", 200, R([]), "ok", 0], ["eth_getLogs", 200, R([{}, {}, {}]), "ok", 3], ["eth_getLogs", 200, R({}), "bad_response", null], ["eth_getLogs", 200, R("0x"), "bad_response", null],
      ["eth_getProof", 200, R(proofOk), "ok", "account 1 nodes, storage 0 nodes"],
      ["eth_getProof", 200, R({ accountProof: [], storageProof: [{ proof: ["0x1"] }] }), "bad_proof", null],
      ["eth_getProof", 200, R({ accountProof: ["0xaa"] }), "bad_proof", null], ["eth_getProof", 200, R({ accountProof: "0xaa", storageProof: [null] }), "bad_proof", null],
      ["eth_getProof", 200, R({ accountProof: ["0xaa"], storageProof: [null] }), "bad_proof", null], ["eth_getProof", 200, R("0x"), "bad_proof", null], ["eth_getProof", 200, R([]), "bad_proof", null],
      ["eth_call", 200, R("0x"), "ok", "0x"], ["eth_call", 200, R("0x" + "00".repeat(32)), "ok", "0x0000000000000000..."], ["eth_call", 200, R(5), "bad_response", null], ["eth_call", 200, R("zz"), "bad_response", null],
      ["eth_call", 200, R(null), "null_result", null], ["eth_getLogs", 200, R(null), "null_result", null],
      ["eth_chainId", 500, R("0x1"), "http_error", null], ["eth_unknown", 200, R("anything"), "ok", null],
    ];
    const off = shapes.filter(([method, status, body, expected, summary]) => { const c = classify(method, status, body); return c.status !== expected || c.summary !== summary; })
      .map(([method, , body]) => `${method} ${body.slice(0, 60)} -> ${JSON.stringify(classify(method, 200, body))}`);
    ok(off.length === 0, `${shapes.length} result shapes: ok only when the client could use the answer${off.length ? ` (off: ${off.join("; ")})` : ""}`);
    ok(classify("eth_chainId", 200, R("0xaa36a7"), { expectChainId: 1 }).status === "wrong_chain" && classify("eth_chainId", 200, R("0x1"), { expectChainId: 1 }).status === "ok", "--expect-chain-id turns another chain's answer into wrong_chain");

    // Hostile and broken bodies: a status from the known set, a bounded printable detail, no throw.
    const KNOWN = new Set(["ok", "range_cap", "archive_refused", "proof_window", "rate_limited", "key_required", "method_refused", "gone", "blocked", "wrong_chain", "bad_proof", "null_result", "bad_response", "http_error", "rpc_error"]);
    const deep = (n, open, close, core) => open.repeat(n) + core + close.repeat(n);
    const hostile = [
      "", " ", "null", "true", "42", "\"text\"", "[]", "[1,2,3]", "{", "}{", "{\"error\":null}", "{\"error\":false}", "{\"error\":true}", "{\"error\":{}}", "{\"error\":[]}", "{\"error\":0}",
      "{\"error\":\"\"}", "{\"error\":{\"message\":{}}}", "{\"error\":{\"message\":null,\"code\":{}}}", "{\"error\":{\"message\":[\"range\"],\"code\":\"x\"}}", "{\"error\":{\"code\":-32601}}",
      "{\"result\":{\"accountProof\":\"x\",\"storageProof\":[null]}}", "{\"result\":{\"number\":{}}}", "{\"result\":[],\"error\":{\"message\":\"both\"}}", "{\"result\":{\"__proto__\":{\"number\":\"0x1\"}}}",
      "{\"__proto__\":{\"result\":\"0x1\"}}", "{\"result\":\"0x1\",\"result\":null}", "A".repeat(1_000_000), "{\"error\":{\"message\":\"" + "range ".repeat(100_000) + "\"}}",
      deep(100_000, "[", "]", ""), "{\"error\":" + deep(3_000, "[", "]", "1") + "}", "{\"error\":" + deep(3_000, "{\"a\":", "}", "1") + "}",
      "{\"error\":{\"message\":\"\\u001b[31mred\\u001b[0m \\u0007bell\\r\\nnext line \\u009b2J\"}}", "\u001b]0;title\u0007<html>forbidden</html>", "\ufeff{\"result\":\"0x1\"}",
    ];
    const methods = ["eth_chainId", "eth_blockNumber", "eth_getBlockByNumber", "eth_getLogs", "eth_getProof", "eth_call", "eth_unknown", "", undefined];
    const statuses = [0, 200, 204, 301, 400, 401, 402, 403, 410, 429, 500, 525, NaN, -1, undefined];
    const control = /[\u0000-\u001f\u007f-\u009f]/;
    let checked = 0;
    const broken = [];
    for (const body of [...hostile, undefined, null, 7, {}, [], Buffer.from("{}")]) {
      for (const method of methods) {
        for (const status of statuses) {
          checked++;
          try {
            const c = classify(method, status, body);
            if (!KNOWN.has(c.status) || typeof c.detail !== "string" || c.detail.length > 300 || control.test(c.detail) || typeof c.text !== "string" || control.test(c.text)) broken.push(`${method}/${status}/${String(body).slice(0, 30)} -> ${JSON.stringify(c).slice(0, 120)}`);
          } catch (e) {
            broken.push(`${method}/${status}/${String(body).slice(0, 30)} threw ${e.message}`);
          }
        }
      }
    }
    ok(broken.length === 0, `${checked} hostile (body, method, status) combinations: a known status, a bounded detail without control characters, never a throw${broken.length ? ` (first: ${broken[0]})` : ""}`);
    ok(classify("eth_getLogs", 200, "{\"result\":{\"__proto__\":{\"length\":3}}}").status === "bad_response" && classify("eth_chainId", 200, "{\"__proto__\":{\"result\":\"0x1\"}}").status === "bad_response", "a __proto__ key in the body does not smuggle in a result");
    ok(classify("eth_chainId", 200, "\u001b[31m<html>").detail === "HTTP 200: [31m<html>" && clip("a\u0000b\tc\n\nd  e") === "a b c d e" && clip("x".repeat(500)).length === 203, "terminal escapes are stripped from printed text and long text is cut");
  }

  // ---- a direct run against the stubs ---------------------------------------------
  console.log("direct run:");
  {
    const names = ["full", "drpc", "onerpc", "newcap", "publicnode", "flashbots", "tenderly", "ankr", "merkle", "garbage", "huge", "badproof", "nullcall", "flaky"];
    const rows = [];
    const options = baseOptions([...names.map((n) => `${n}=${local(n)}`), `dead=http://127.0.0.1:${closedPort}/full`, "--tries", "2", "--concurrency", "6"]);
    const report = await runProbe(options, { onRow: (row) => rows.push(row) });
    const all = (e, list, pred) => list.every((c) => pred(e.calls[c]));
    const LOGS = ["logs_1k_head", "logs_10k_head", "logs_1k_back", "logs_10k_back"];

    ok(report.endpoints.length === 15 && report.rows.length === 15 * 8 * 2 && rows.length === report.rows.length && report.head === HEAD && report.headFrom === "--head" && report.via === "direct" && report.tries === 2, "one summary per endpoint and one row per call per pass (15 endpoints, 8 calls, 2 passes)");

    const full = byName(report, "full");
    ok(full.verdict === "ok" && full.failing.length === 0 && all(full, CALL_NAMES, (c) => c.ok === 2 && c.tries === 2) && full.caps.length === 0 && full.errors.length === 0 && typeof full.medianMs === "number", "an endpoint that serves everything: verdict ok, 2/2 on all eight calls");
    ok(full.calls.chain_id.summaries[0] === 1 && full.calls.finalized_block.summaries[0] === HEAD - 70 && full.calls.logs_1k_head.summaries[0] === 10 && full.calls.logs_10k_back.summaries[0] === 100 && full.calls.proof_finalized.summaries[0] === "account 2 nodes, storage 1 nodes", "the summary carries what was read: chain id, finalized block, log counts, proof size");

    const asked = seenRpc.filter((r) => r.route === "full");
    const pages = asked.filter((r) => r.method === "eth_getLogs").map((r) => [Number(BigInt(r.params[0].fromBlock)), Number(BigInt(r.params[0].toBlock))]);
    ok(pages.length === 8 && pages.filter(([from, to]) => to - from + 1 === 1_000).length === 4 && pages.filter(([from, to]) => to - from + 1 === 10_000).length === 4 && pages.filter(([, to]) => to === HEAD - 101).length === 4 && pages.filter(([, to]) => to === HEAD - BACK - 1).length === 4, "the endpoint was asked for 1,000 and 10,000 block pages, near the head and a year back");
    ok(asked.filter((r) => r.method === "eth_getLogs").every((r) => r.params[0].address === options.address && r.params[0].topics.length === 2) && asked.filter((r) => r.method === "eth_getProof").every((r) => /^0x0{63}3$/.test(r.params[1][0]) && r.params[2] === "finalized") && asked.filter((r) => r.method === "eth_call").every((r) => r.params[0].data === "0x18160ddd" && r.params[1] === "finalized"), "logs carry the address and topics, the proof the padded slot key, the call its data, all at finalized");
    ok(asked.every((r) => r.headers["content-type"] === "application/json" && r.headers.connection === "close") && asked[0].method === "eth_chainId", "each request is JSON on its own connection, chain id first");

    const drpc = byName(report, "drpc");
    ok(drpc.verdict === "partial" && all(drpc, LOGS, (c) => c.ok === 0 && c.failed.range_cap === 2) && all(drpc, ["chain_id", "finalized_block", "proof_finalized", "call_finalized"], (c) => c.ok === 2), "a 100 block cap: every log page is a range_cap, the rest is served, verdict partial");
    ok(drpc.caps.length === 1 && drpc.caps[0].text === "ranges over 100 blocks are not supported on free plan" && drpc.caps[0].http === 400 && drpc.caps[0].clientMatcher === true && drpc.caps[0].bodyReadByClient === false && drpc.failing.length === 4, "the cap text is reported once, with its HTTP 400 and the note that the client never reads it");
    const onerpc = byName(report, "onerpc");
    ok(onerpc.caps.length === 1 && onerpc.caps[0].text === "eth_getLogs is limited to 0 - 50 blocks range" && onerpc.caps[0].clientMatcher === true && onerpc.caps[0].bodyReadByClient === true, "a cap sent with HTTP 200 in a text the matcher knows: the client would halve the page");
    ok(byName(report, "newcap").caps[0].clientMatcher === false, "a cap in a text the matcher does not know is reported as such");

    const publicnode = byName(report, "publicnode");
    ok(all(publicnode, ["logs_1k_head", "logs_10k_head"], (c) => c.ok === 2) && all(publicnode, ["logs_1k_back", "logs_10k_back"], (c) => c.failed.archive_refused === 2) && publicnode.calls.proof_finalized.failed.proof_window === 2 && publicnode.caps.length === 0 && publicnode.errors.some((e) => e.status === "archive_refused" && e.http === 403), "recent logs served, old logs archive_refused, proof outside the proof window: three different refusals on one endpoint");
    const flashbots = byName(report, "flashbots");
    ok(flashbots.verdict === "partial" && flashbots.calls.call_finalized.failed.method_refused === 2 && flashbots.failing.length === 1 && flashbots.failing[0].call === "call_finalized", "eth_call refused with the logs working is partial, and names the call");

    ok(byName(report, "tenderly").verdict === "blocked" && all(byName(report, "tenderly"), CALL_NAMES, (c) => c.ok === 0 && c.failed.blocked === 2), "a 403 page on every call: verdict blocked");
    ok(byName(report, "ankr").verdict === "key_required" && byName(report, "merkle").verdict === "rate_limited" && byName(report, "garbage").verdict === "bad_response", "key required, rate limited and not-JSON endpoints are each named for what they are");
    ok(byName(report, "huge").calls.logs_1k_head.failed.too_large === 2 && byName(report, "huge").calls.chain_id.ok === 2, "a body over --max-bytes is cut off as too_large, not read to the end");
    const slowReport = await runProbe(baseOptions([`slow=${local("slow")}`, "--tries", "2"], { timeoutMs: 300 }));
    const slow = byName(slowReport, "slow");
    ok(slow.verdict === "timeout" && slow.calls.chain_id.failed.timeout === 2 && all(slow, CALL_NAMES.slice(1), (c) => c.failed.skipped === 2) && !seenRpc.some((r) => r.route === "slow" && r.method !== "eth_chainId"), "an endpoint that never answers chain id times out and is not asked the other seven calls");
    const dead = byName(report, "dead");
    ok(dead.verdict === "conn_error" && dead.calls.chain_id.failed.conn_error === 2 && dead.calls.call_finalized.failed.skipped === 2, "a closed port is a conn_error, the rest skipped");
    ok(byName(report, "badproof").calls.proof_finalized.failed.bad_proof === 2 && byName(report, "nullcall").calls.call_finalized.failed.null_result === 2, "an empty proof and a null eth_call result are not counted as served");
    const flaky = byName(report, "flaky");
    ok(flaky.verdict === "partial" && flaky.calls.chain_id.ok === 1 && flaky.calls.chain_id.failed.rate_limited === 1 && flaky.calls.call_finalized.ok === 2, "one 429 in two passes shows as 1/2, not as a dead endpoint");
    ok(report.rows.every((row) => !("body" in row) && JSON.stringify(row).length < 1_000), "no row carries a response body");

    const table = renderTable(report);
    ok(table.includes(`Head ${HEAD} (from --head); 2 tries per endpoint, direct;`) && table.includes(`far-back pages at ${HEAD - BACK - 1} (${BACK} blocks behind the head)`), "the table starts with the head, the tries, the path and where the pages sit");
    ok(/\| full \| ok \| 2\/2 \| 2\/2 \| 2\/2 \| 2\/2 \| 2\/2 \| 2\/2 \| 2\/2 \| 2\/2 \| \d+ \| none \|/.test(table), "a clean endpoint is one row of 2/2");
    ok(table.includes("| drpc | partial | 2/2 | 2/2 | 0/2 range_cap | 0/2 range_cap | 0/2 range_cap | 0/2 range_cap | 2/2 | 2/2 |") && table.includes("ranges over 100 blocks are not supported on free plan (recognised, but sent with HTTP 400: the client drops that body and fails the endpoint)"), "a hidden cap is spelled out in the table");
    ok(table.includes("eth_getLogs is limited to 0 - 50 blocks range (recognised: the client halves the page)") && table.includes("window wider than 64 blocks; narrow the range (NOT recognised by the client's range matcher)"), "a readable cap and an unknown cap each get their note");
    ok(renderTable(slowReport).includes("| slow | timeout | 0/2 timeout | 0/2 skipped |") && table.includes("| tenderly | blocked | 0/2 blocked |") && table.includes("| n/a |"), "refused endpoints show the reason in every cell and no latency");
    ok(table.split("\n").filter((l) => l.startsWith("|")).every((l) => l.split(/(?<!\\)\|/).length === 14), "every table row has the same twelve columns");

    // A cell cannot break out of the table, and --expect-chain-id reaches the verdict.
    const piped = renderTable({ ...report, endpoints: [summarize("a|b", [{ call: "chain_id", status: "rpc_error", text: "x | y", http: 200, ms: 1 }])] });
    ok(piped.includes("| a\\|b | rpc_error |") && piped.includes("x \\| y (rpc_error)"), "a | in a name or a provider text is escaped in the table");
    const mixed = renderTable({ ...report, endpoints: [summarize("mixed", [
      { call: "logs_1k_head", status: "range_cap", text: "Requested range is over limit of 100", http: 200, clientMatcher: true, bodyReadByClient: true, ms: 5 },
      { call: "logs_1k_head", status: "blocked", text: "403 Forbidden", http: 403, ms: 5 },
      { call: "logs_1k_head", status: "blocked", text: "403 Forbidden", http: 403, ms: 5 },
    ])] });
    ok(mixed.includes("| 0/3 blocked, range_cap |") && mixed.includes("Requested range is over limit of 100 (recognised: the client halves the page); 403 Forbidden (blocked)"), "a call refused for different reasons on different passes lists every reason, most frequent first");
    const sepolia = await runProbe(baseOptions([`sepolia=${local("sepolia")}`, "--expect-chain-id", "1"]));
    ok(byName(sepolia, "sepolia").verdict === "wrong_chain" && byName(sepolia, "sepolia").errors[0].text === "chain id 11155111, expected 1", "an endpoint on another chain is wrong_chain when a chain id is expected");
    ok(byName(await runProbe(baseOptions([`sepolia=${local("sepolia")}`])), "sepolia").verdict === "ok", "and is not judged when none is expected");

    // The head is looked up when not given, from the first endpoint that answers.
    const looked = await runProbe({ ...baseOptions([`nohead=${local("nohead")}`, `full=${local("full")}`]), head: null });
    ok(looked.head === HEAD && looked.headFrom === "full", "with no --head the head comes from the first endpoint that answers eth_blockNumber");
    let headless = null;
    try { await runProbe({ ...baseOptions([`nohead=${local("nohead")}`, `dead=http://127.0.0.1:${closedPort}/x`]), head: null }); } catch (e) { headless = e; }
    ok(headless && headless.exitCode === 1 && /--head/.test(headless.message), "when no endpoint gives a head the run stops and says to pass --head");
  }

  // ---- through the SOCKS stub -----------------------------------------------------
  console.log("SOCKS run:");
  {
    seenSocks.length = 0;
    const stub = `http://rpc.stub.test:${RPC_PORT}/full`;
    const options = baseOptions([`viaproxy=${stub}`, `http://gone.refused.test:${RPC_PORT}/full`, "--socks", `${SOCKS.host}:${SOCKS.port}`, "--exit-ip-url", `http://exit.stub.test:${RPC_PORT}/exit-ip`]);
    const report = await runProbe(options);
    const via = byName(report, "viaproxy");
    ok(report.via === `socks5 127.0.0.1:${SOCKS.port}` && report.tries === 3 && via.verdict === "ok" && CALL_NAMES.every((c) => via.calls[c].ok === 3), "through the proxy the same eight calls are served, three passes by default");
    const toStub = seenSocks.filter((s) => s.host === "rpc.stub.test");
    ok(seenSocks.length > 0 && seenSocks.every((s) => s.atyp === 3) && toStub.length === 24 && toStub.every((s) => s.port === RPC_PORT), "every destination reaches the proxy as a NAME (never resolved locally): 24 connections for 3 passes of 8 calls");
    const users = [...new Set(toStub.map((s) => s.user))];
    ok(users.length === 3 && users.every((u) => /^probe-[0-9a-f]{16}$/.test(u)) && users.every((u) => toStub.filter((s) => s.user === u).length === 8), "each pass has its own SOCKS credentials and keeps them for its eight calls (one circuit per pass on Tor)");
    ok(via.exits.length === 3 && via.exits.every((ip) => /^203\.0\.113\.\d+$/.test(ip)) && seenSocks.filter((s) => s.host === "exit.stub.test" && users.includes(s.user)).length === 3 && report.rows.filter((r) => r.endpoint === "viaproxy").every((r) => r.via === "socks" && net.isIP(r.exit) === 4), "the exit address is looked up once per pass and recorded on every row: three exits for three passes");
    ok(renderTable(report).includes("distinct exit addresses seen."), "the table counts the distinct exits");
    const gone = byName(report, `gone.refused.test:${RPC_PORT}/full`);
    ok(gone.verdict === "conn_error" && gone.calls.chain_id.failed.conn_error === 3 && gone.calls.finalized_block.failed.skipped === 3 && gone.errors[0].text.startsWith("socks: "), "a destination the proxy cannot reach is a conn_error marked as the proxy's answer, the rest skipped");

    const hung = await runProbe(baseOptions([`http://stuck.hang.test:${RPC_PORT}/full`, "--socks", `${SOCKS.host}:${SOCKS.port}`, "--tries", "1"], { timeoutMs: 300 }));
    ok(hung.endpoints[0].verdict === "timeout" && hung.endpoints[0].exits.length === 0, "a proxy that never completes the connection is a timeout");

    // The exit lookup is untrusted too: only an IP address is recorded.
    const plain = await runProbe(baseOptions([`p=${stub}`, "--socks", `${SOCKS.host}:${SOCKS.port}`, "--tries", "1", "--exit-ip-url", `http://exit.stub.test:${RPC_PORT}/exit-ip-plain`]));
    const scripted = await runProbe(baseOptions([`p=${stub}`, "--socks", `${SOCKS.host}:${SOCKS.port}`, "--tries", "1", "--exit-ip-url", `http://exit.stub.test:${RPC_PORT}/exit-ip-evil`]));
    const unreachable = await runProbe(baseOptions([`p=${stub}`, "--socks", `${SOCKS.host}:${SOCKS.port}`, "--tries", "1", "--exit-ip-url", `http://exit.refused.test:${RPC_PORT}/exit-ip`]));
    ok(plain.endpoints[0].exits[0] === "198.51.100.9" && scripted.endpoints[0].exits.length === 0 && unreachable.endpoints[0].exits.length === 0 && scripted.endpoints[0].verdict === "ok" && unreachable.endpoints[0].verdict === "ok", "an exit lookup that answers plain text works; one that answers markup or fails records nothing and does not fail the pass");

    // httpExchange on its own: a GET, a size cap, and a hard deadline that includes the body.
    const got = await httpExchange(`http://127.0.0.1:${RPC_PORT}/exit-ip-plain`, { method: "GET", timeoutMs: 5000, maxBytes: 100 });
    ok(got.http === 200 && got.body === "198.51.100.9\n" && got.bytes === 13 && typeof got.ms === "number", "httpExchange returns status, body, size and time");
    let kind = null;
    try { await httpExchange(`http://127.0.0.1:${RPC_PORT}/exit-ip`, { method: "GET", timeoutMs: 5000, maxBytes: 5 }); } catch (e) { kind = e.kind; }
    ok(kind === "too_large", "httpExchange stops reading at maxBytes");
  }

  // ---- the command line -------------------------------------------------------------
  console.log("CLI:");
  {
    const dir = mkdtempSync(join(tmpdir(), "rpc-endpoint-probe-"));
    try {
      const capture = () => { const lines = []; return { lines, write: (text) => lines.push(String(text)) }; };
      const inProcess = async (argv) => { const out = capture(), err = capture(); const code = await main(argv, { stdout: out.write, stderr: err.write }); return { code, out: out.lines.join("\n"), err: err.lines.join("\n") }; };

      const usage = await inProcess([]);
      ok(usage.code === 2 && usage.out === "" && /no endpoint given/.test(usage.err) && /usage: node scripts\/rpc-endpoint-probe\.mjs/.test(usage.err), "no endpoint: exit 2 with the reason and the usage on stderr");
      const help = await inProcess(["--help"]);
      ok(help.code === 0 && /usage:/.test(help.out) && help.err === "", "--help prints the usage and exits 0");
      const noProxy = await inProcess(["--socks", `127.0.0.1:${closedPort}`, local("full")]);
      ok(noProxy.code === 3 && /SOCKS proxy at 127\.0\.0\.1:\d+ is not reachable; nothing was probed/.test(noProxy.err) && noProxy.out === "", "a closed SOCKS port: exit 3 before anything is probed, so it is not read as 26 dead endpoints");
      const noHead = await inProcess(["--delay-ms", "0", "--timeout-ms", "400", `http://127.0.0.1:${closedPort}/x`]);
      ok(noHead.code === 1 && /pass --head/.test(noHead.err), "no head from any endpoint and no --head: exit 1");

      const rowsFile = join(dir, "rows.jsonl");
      const keyed = `http://127.0.0.1:${RPC_PORT}/full/v2/SUPERSECRETKEY0123456789abcdef?apikey=ALSOSECRET`;
      const asJson = await inProcess(["--json", "--delay-ms", "0", "--timeout-ms", "5000", "--out", rowsFile, keyed, `cap=${local("onerpc")}`]);
      const summary = JSON.parse(asJson.out);
      ok(asJson.code === 0 && summary.head === HEAD && summary.headFrom === `127.0.0.1:${RPC_PORT}/full/v2/<redacted>?<redacted>` && summary.endpoints.length === 2 && !("rows" in summary) && summary.endpoints[1].caps[0].clientMatcher === true, "--json prints the summary (no rows), with the head looked up from the first endpoint");
      const lines = readFileSync(rowsFile, "utf8").trim().split("\n").map((l) => JSON.parse(l));
      ok(lines.length === 16 && lines.every((r) => r.endpoint && r.call && r.status && r.via === "direct" && !("body" in r)) && lines.filter((r) => r.status === "range_cap").length === 4, "--out appends one JSON line per call: 16 rows, four of them the cap, none with a body");
      ok(!/SUPERSECRET|ALSOSECRET/.test(asJson.out + asJson.err + readFileSync(rowsFile, "utf8")), "a keyed URL given without a label is in neither the summary nor the rows file");
      const unwritable = await inProcess(["--head", String(HEAD), "--delay-ms", "0", "--out", join(dir, "missing-dir", "rows.jsonl"), local("full")]);
      ok(unwritable.code === 2 && unwritable.out === "", "an unwritable --out file fails the run with exit 2, not a silent loss of rows");

      // The real process: exit codes and streams as a caller sees them.
      const run = (args) => new Promise((resolve) => {
        const child = spawn(process.execPath, [PROBE, ...args], { stdio: ["ignore", "pipe", "pipe"] });
        let out = "", err = "";
        child.stdout.on("data", (d) => { out += d; });
        child.stderr.on("data", (d) => { err += d; });
        child.on("close", (code) => resolve({ code, out, err }));
      });
      const listFile = join(dir, "endpoints.txt");
      writeFileSync(listFile, `# stubs\nfull=${local("full")}\ndrpc=${local("drpc")}\n`);
      const [table, badFlag, viaSocks] = await Promise.all([
        run(["--endpoints", listFile, "--delay-ms", "0", "--timeout-ms", "10000"]),
        run(["--bogus", local("full")]),
        run(["--socks", `${SOCKS.host}:${SOCKS.port}`, "--tries", "1", "--delay-ms", "0", "--timeout-ms", "10000", `viaproxy=http://rpc.stub.test:${RPC_PORT}/full`]),
      ]);
      ok(table.code === 0 && table.err === "" && /\| full \| ok \| 1\/1 \|/.test(table.out) && table.out.includes("| drpc | partial |") && table.out.includes(`Head ${HEAD} (from full); 1 try per endpoint, direct;`), "the script run as a process prints the table and exits 0 although an endpoint is capped (it measures, it does not gate)");
      ok(badFlag.code === 2 && badFlag.out === "" && /unknown option --bogus/.test(badFlag.err), "an unknown option is exit 2 with the reason on stderr");
      ok(viaSocks.code === 0 && /\| viaproxy \| ok \| 1\/1 \|/.test(viaSocks.out) && viaSocks.out.includes(`socks5 127.0.0.1:${SOCKS.port}`), "the script run as a process works through the SOCKS proxy");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
} finally {
  for (const res of hanging) res.destroy();
  for (const client of socksClients) client.destroy();
  rpcServer.closeAllConnections?.();
  rpcServer.close();
  socksServer.close();
}

console.log(failures === 0 ? "\nrpc-endpoint-probe selftest: all invariants held" : `\nrpc-endpoint-probe selftest: ${failures} FAILED`);
process.exit(failures === 0 ? 0 : 1);

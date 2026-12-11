// The directory size budget in the Node Elder (WIRE-SPEC 4.5, #411): the announces one directory
// lists stay within MAX_LISTED_ANNOUNCES_TOTAL_BYTES together, smallest first, and within the room
// the entries leave under the client's 2 MiB response cap, which counts the status line and headers
// too. Also pins the registry count cap across admissions whose verification overlaps.
//
//   node packages/node/bootnode/directory-budget.selftest.mjs
//
// Exit 0 = every invariant held; nonzero = a check failed (prints which).

import net from "node:net";
import { generateKeyPairSync } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildAnnounce } from "./announce.mjs";
import { parseHttp } from "./fetch.mjs";
import { makeRegistry, makeServer, loadOrMintSigner, listedWithin, MAX_LISTED_ANNOUNCES_TOTAL_BYTES, MAX_DIRECTORY_RESPONSE_BYTES } from "./server.mjs";
import { MockStakeVerifier } from "../lib/gateway-registry.mjs";
import { pubkeyToOnion, verifyDirectory } from "../lib/directory.mjs";

let failures = 0;
const ok = (cond, msg) => { if (cond) console.log(`  ok   ${msg}`); else { console.log(`  FAIL ${msg}`); failures++; } };

function node() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = publicKey.export({ format: "der", type: "spki" });
  const priv = privateKey.export({ format: "der", type: "pkcs8" });
  const pubHex = pub.subarray(pub.length - 32).toString("hex");
  return { onion: pubkeyToOnion(pubHex), seed: priv.subarray(priv.length - 32).toString("hex") };
}

// One GET over a raw socket: every byte the client would count against its cap.
function rawGet(port, path) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    const s = net.connect(port, "127.0.0.1", () => s.write(`GET ${path} HTTP/1.1\r\nHost: elder\r\nConnection: close\r\nAccept: application/json\r\n\r\n`));
    s.on("data", (c) => chunks.push(c));
    s.on("end", () => resolve(Buffer.concat(chunks)));
    s.on("error", reject);
  });
}

async function main() {
  const work = await mkdtemp(join(tmpdir(), "shade-tree-dir-budget-"));
  let server;
  try {
    const signer = await loadOrMintSigner(join(work, "signer.key"));
    const clock = Math.floor(Date.now() / 1000);
    const open = (extra = {}) => makeRegistry({ signer, stake: MockStakeVerifier({}), admission: "open", ttlSec: 900, minReannounceSec: 0, maxEntries: 100000, announceRate: 1e6, announceBurst: 1e6, now: () => clock, persistPath: null, ...extra });

    console.log("selection rule:");
    const fake = (n) => ({ listed: { pad: "x".repeat(n) } });
    const picked = listedWithin([["c", fake(10)], ["a", fake(30)], ["b", fake(10)], ["d", { listed: null }]], 2 * (Buffer.byteLength(JSON.stringify(fake(10).listed)) + 12));
    ok(picked.size === 2 && picked.has("b") && picked.has("c"), "the smallest copies are listed first and an exact fit is admitted");
    ok(listedWithin([["a", fake(10)]], 0).size === 0, "a zero budget lists nothing");
    // Two equal-size copies across the cutoff: the budget holds one, and the ASCII-lower onion
    // takes it whatever order the registry holds them in.
    const one = Buffer.byteLength(JSON.stringify(fake(10).listed)) + 12;
    for (const order of [[["n", fake(10)], ["m", fake(10)]], [["m", fake(10)], ["n", fake(10)]]]) {
      const tie = listedWithin(order, 2 * one - 1);
      ok(tie.size === 1 && tie.has("m"), `a tie at the cutoff goes to the ASCII-lower onion (${order.map(([o]) => o).join(",")})`);
    }
    const upper = listedWithin([["b", fake(10)], ["B", fake(10)]], one);
    ok(upper.size === 1 && upper.has("B"), "the tie-break is byte order, not locale order");
    // Copies are sized in emitted UTF-8 bytes, escapes included, not in JS string length.
    const wide = { listed: { pad: "\u00e9\u4e2d\u{1f600}" } }; // 2 + 3 + 4 bytes, 4 code units
    const escaped = { listed: { pad: "\"\\\n" } }; // three characters emitted as six bytes
    // Literal sizes, worked by hand: `{"pad":""}` is 10 bytes and `,"announce":` is 12.
    const wideCost = 10 + 9 + 12;
    const escapedCost = 10 + 6 + 12;
    ok(JSON.stringify(wide.listed).length === 14, "the multibyte fixture is 14 UTF-16 code units, fewer than its 19 bytes");
    ok(listedWithin([["w", wide]], wideCost).has("w"), "a multibyte copy fits a budget of exactly its UTF-8 size");
    ok(listedWithin([["w", wide]], wideCost - 1).size === 0, "and not one byte less, though its code-unit length is smaller");
    ok(listedWithin([["e", escaped]], escapedCost).has("e") && listedWithin([["e", escaped]], escapedCost - 1).size === 0, "an escaped copy is charged its escaped bytes");

    console.log("\ntotal budget:");
    const padded = open();
    const plain = [];
    for (let i = 0; i < 300; i++) {
      const n = node();
      const rec = buildAnnounce({ onion: n.onion, weight: 100, onionSeedHex: n.seed, ts: clock, nonce: "p".repeat(3700) });
      if (!(await padded.announce(rec)).ok) throw new Error("padded announce refused");
    }
    for (let i = 0; i < 5; i++) {
      const n = node();
      plain.push(n.onion);
      if (!(await padded.announce(buildAnnounce({ onion: n.onion, weight: 100, onionSeedHex: n.seed, ts: clock }))).ok) throw new Error("plain announce refused");
    }
    const dir = padded.directory();
    const copies = dir.gateways.filter((g) => g.announce);
    const copyBytes = copies.reduce((sum, g) => sum + Buffer.byteLength(JSON.stringify(g.announce)) + 12, 0);
    ok(dir.gateways.length === 305, "every node is still listed");
    ok(copyBytes <= MAX_LISTED_ANNOUNCES_TOTAL_BYTES && copyBytes > MAX_LISTED_ANNOUNCES_TOTAL_BYTES - 8192, `the copies spend the total budget and no more (${copyBytes} bytes)`);
    ok(plain.every((o) => dir.gateways.find((g) => g.onion === o)?.announce?.onion === o), "an unpadded announce keeps its copy");
    ok(verifyDirectory(dir, signer.pub).ok, "the budgeted directory verifies");

    console.log("\nresponse cap through HTTP:");
    const many = open();
    for (let i = 0; i < 6000; i++) {
      const n = node();
      if (!(await many.announce(buildAnnounce({ onion: n.onion, weight: 100, onionSeedHex: n.seed, ts: clock }))).ok) throw new Error("announce refused");
    }
    server = makeServer(many, { signerPub: signer.pub });
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    const raw = await rawGet(server.address().port, "/directory");
    ok(raw.length <= MAX_DIRECTORY_RESPONSE_BYTES, `the whole response, headers included, fits the client cap (${raw.length} bytes)`);
    const served = parseHttp(raw);
    const bodyBytes = raw.length - raw.indexOf("\r\n\r\n") - 4;
    ok(bodyBytes > MAX_DIRECTORY_RESPONSE_BYTES - 2048, `the response room binds near the cap (${bodyBytes} body bytes)`);
    const listedCount = served.gateways.filter((g) => g.announce).length;
    ok(served.gateways.length === 6000 && listedCount > 0 && listedCount < 6000, `every node is listed, ${listedCount} with a copy`);
    ok(verifyDirectory(served, signer.pub).ok, "the served directory verifies");

    console.log("\ncount cap across overlapping verification:");
    let releaseVerify;
    const gate = new Promise((r) => { releaseVerify = r; });
    let waiting = 0;
    const capped = open({ maxEntries: 1, verify: async (rec, opts) => { waiting++; await gate; const { verifyAnnounce } = await import("./announce.mjs"); return verifyAnnounce(rec, opts); } });
    const [g1, g2] = [node(), node()];
    const both = [capped.announce(buildAnnounce({ onion: g1.onion, weight: 100, onionSeedHex: g1.seed, ts: clock })), capped.announce(buildAnnounce({ onion: g2.onion, weight: 100, onionSeedHex: g2.seed, ts: clock }))];
    await new Promise((r) => setImmediate(r));
    ok(waiting === 2, "both announces passed the early capacity check");
    releaseVerify();
    const results = await Promise.all(both);
    ok(results.filter((r) => r.ok).length === 1 && results.some((r) => r.reason === "registry-full"), "only one is admitted; the other is refused registry-full at insert");
    ok(capped.size() === 1, "maxEntries is a hard cap");
  } finally {
    if (server) await new Promise((r) => server.close(r));
    await rm(work, { recursive: true, force: true });
  }
  console.log(`\n${failures === 0 ? "PASS" : "FAIL"}: directory budget selftest (${failures} failure${failures === 1 ? "" : "s"})`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });

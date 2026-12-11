// The site's one chain table (site-src/chains.mjs): what the Get access page says about the chain
// the network record names. The lookup takes a value out of a record, so it is fed hostile ids
// here as well as the two real ones.
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { KNOWN_CHAIN_IDS, chainFor } from "../site-src/chains.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const checks = [];
const check = (name, condition) => {
  assert.ok(condition, name);
  checks.push(name);
  console.log(`  ok   ${name}`);
};
const httpsUrl = (text) => {
  try { return new URL(text).protocol === "https:" && !/[\s"<>]/.test(text); } catch { return false; }
};

const sepolia = chainFor(11155111);
const mainnet = chainFor(1);
check("Sepolia's row names test ether as Sepolia ETH and carries its explorer and faucets", sepolia.known && sepolia.id === 11155111n
  && sepolia.name === "Sepolia" && sepolia.nativeLabel === "Sepolia ETH" && sepolia.currencyName === "Sepolia Ether"
  && sepolia.explorerUrl === "https://sepolia.etherscan.io" && sepolia.faucets.length === 3);
check("mainnet's row prints plain ETH, links to the mainnet explorer and lists no faucet", mainnet.known && mainnet.id === 1n
  && mainnet.name === "Ethereum mainnet" && mainnet.nativeLabel === "ETH" && mainnet.currencyName === "Ether"
  && mainnet.explorerUrl === "https://etherscan.io" && mainnet.faucets.length === 0);
check("a chain id reads the same as a number, a bigint and a canonical decimal string", [11155111, 11155111n, "11155111"].every((id) => chainFor(id).name === "Sepolia")
  && [1, 1n, "1"].every((id) => chainFor(id).name === "Ethereum mainnet"));

check("every row is well formed: a name, a label that ends in ETH, an https explorer with no trailing slash, https faucets", KNOWN_CHAIN_IDS.length >= 2
  && new Set(KNOWN_CHAIN_IDS).size === KNOWN_CHAIN_IDS.length
  && KNOWN_CHAIN_IDS.every((id) => {
    const chain = chainFor(id);
    return chain.known && chain.id === id && typeof chain.name === "string" && chain.name.length > 0
      && /(^| )ETH$/.test(chain.nativeLabel) && /Ether$/.test(chain.currencyName)
      && httpsUrl(chain.explorerUrl) && !chain.explorerUrl.endsWith("/")
      && chain.faucets.every((faucet) => httpsUrl(faucet.url) && faucet.label.length > 0 && faucet.note.length > 0 && !/[.<>&"]/.test(faucet.note + faucet.label));
  }));
check("no faucet is listed for a chain whose ether costs money, and no row borrows another's explorer", KNOWN_CHAIN_IDS.every((id) => {
  const chain = chainFor(id);
  const others = KNOWN_CHAIN_IDS.filter((other) => other !== id).map((other) => chainFor(other).explorerUrl);
  return !others.includes(chain.explorerUrl) && (chain.nativeLabel !== "ETH" || chain.faucets.length === 0);
}));

// A chain the table has no row for gets a neutral row: nothing on the page may be another chain's.
const holesky = chainFor(17000);
check("an unknown chain is named by its number, prints plain ETH and has no explorer or faucets", !holesky.known && holesky.id === 17000n
  && holesky.name === "chain 17000" && holesky.nativeLabel === "ETH" && holesky.currencyName === "Ether"
  && holesky.explorerUrl === null && holesky.faucets.length === 0);
check("the currency label never repeats the chain's number (the old 'chain 1 ETH')", [2, 5, 17000, 31337, 2n ** 64n].every((id) => chainFor(id).nativeLabel === "ETH"));

// Hostile and malformed ids: never a throw, never a known row, never a value from the prototype.
const hostile = [
  undefined, null, "", " ", "0", 0, 0n, -1, -1n, "-1", 1.5, "1.5", "1.0", "01", " 1", "1 ", "1\n", "0x1", "0xaa36a7", "1e0", "１",
  NaN, Infinity, -Infinity, Number.MAX_SAFE_INTEGER + 1, true, false, [], [1], {}, { valueOf: () => 1 }, { toString: () => "1" },
  Symbol("1"), () => 1, "__proto__", "constructor", "toString", "hasOwnProperty", "sepolia", "Sepolia", "mainnet", "9".repeat(200),
];
check("a malformed or hostile chain id never throws and never resolves to a real chain", hostile.every((id) => {
  let chain;
  try { chain = chainFor(id); } catch { return false; }
  return chain.known === false && chain.id === null && chain.name === "an unknown chain" && chain.nativeLabel === "ETH"
    && chain.explorerUrl === null && Array.isArray(chain.faucets) && chain.faucets.length === 0;
}));
check("a look-alike id does not borrow a neighbour's row", [11155110, 11155112, "111551110", 2, 10, 11, "11155111 "].every((id) => !chainFor(id).known));

check("rows cannot be edited by a caller: the table, a row and its faucets are frozen", Object.isFrozen(KNOWN_CHAIN_IDS) && Object.isFrozen(sepolia)
  && Object.isFrozen(sepolia.faucets) && sepolia.faucets.every(Object.isFrozen) && Object.isFrozen(holesky) && Object.isFrozen(holesky.faucets)
  && (() => { try { sepolia.faucets.push({}); } catch { return chainFor(11155111).faucets.length === 3; } return false; })()
  && (() => { try { chainFor(1).faucets.push({}); } catch { return chainFor(1).faucets.length === 0; } return false; })());

// The table is the only place in the site sources that knows a chain by id, an explorer or a faucet.
const others = readdirSync(join(ROOT, "site-src")).filter((name) => name.endsWith(".mjs") && name !== "chains.mjs");
check("no other site source tests a chain id or carries an explorer or faucet address", others.length >= 6 && others.every((name) => {
  const text = readFileSync(join(ROOT, "site-src", name), "utf8");
  return !/11155111|etherscan|https?:\/\/[^\s"'`]*faucet|CHAIN_ID\s*===/.test(text);
}));

console.log(`PASS: site chain table selftest (${checks.length} checks)`);

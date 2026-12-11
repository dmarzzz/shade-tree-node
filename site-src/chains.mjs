// What the site says about a chain, in one table. The network record names the chain by id
// (admission.roots.staked.chainId); everything a reader sees about that chain comes from the row
// with that id: its name, the label of its native currency, its block explorer and its faucets.
// profile.mjs reads the row for the record the page is built from, so the page for a second
// network is a second row here and a rebuild, with no chain test anywhere else in site-src.
//
// The currency label is its own field because it is not "<name> ETH" on every chain: test ether
// is worth nothing and is called "Sepolia ETH" so nobody mistakes it for the real thing, while on
// Ethereum mainnet the currency is just "ETH".
//
// `faucets` is empty on a chain whose ether costs money. The page shows its faucet section and
// its faucet hints only when the list has entries (stake-page.mjs, stake-errors.mjs).

const row = ({ id, name, nativeLabel, currencyName, explorerUrl, faucets = [] }) => Object.freeze({
  id,
  name,
  nativeLabel,
  currencyName,
  explorerUrl,
  faucets: Object.freeze(faucets.map((faucet) => Object.freeze({ ...faucet }))),
});

const TABLE = new Map([
  row({
    id: 11155111n,
    name: "Sepolia",
    nativeLabel: "Sepolia ETH",
    currencyName: "Sepolia Ether",
    explorerUrl: "https://sepolia.etherscan.io",
    faucets: [
      { url: "https://sepolia-faucet.pk910.de/", label: "pk910 proof-of-work faucet", note: "no account" },
      { url: "https://cloud.google.com/application/web3/faucet/ethereum/sepolia", label: "Google Cloud Web3 faucet", note: "needs a Google account" },
      { url: "https://www.alchemy.com/faucets/ethereum-sepolia", label: "Alchemy faucet", note: "may ask for a small mainnet balance" },
    ],
  }),
  row({
    id: 1n,
    name: "Ethereum mainnet",
    nativeLabel: "ETH",
    currencyName: "Ether",
    explorerUrl: "https://etherscan.io",
  }),
].map((chain) => [chain.id, chain]));

// The chain ids the table has a row for, in table order.
export const KNOWN_CHAIN_IDS = Object.freeze([...TABLE.keys()]);

// A chain id as a positive bigint, or null when the value is not one. Only a canonical decimal
// string, a safe integer or a bigint counts: "0x1", "1.0", " 1" and 1.5 are not chain ids, and a
// lookup that guessed at them could show one chain's explorer and faucets for another.
function chainIdOf(value) {
  if (typeof value === "bigint") return value > 0n ? value : null;
  if (typeof value === "number") return Number.isSafeInteger(value) && value > 0 ? BigInt(value) : null;
  if (typeof value === "string" && /^[1-9][0-9]{0,77}$/.test(value)) return BigInt(value);
  return null;
}

// The row for a chain id. Total: it never throws. A chain the table does not know gets a neutral
// row (its number as its name, plain "ETH", no explorer and no faucets), so a build for it shows
// nothing that belongs to another chain. `known` says which case this is.
export function chainFor(chainId) {
  const id = chainIdOf(chainId);
  const found = id === null ? null : TABLE.get(id);
  if (found) return Object.freeze({ ...found, known: true });
  return Object.freeze({
    id,
    name: id === null ? "an unknown chain" : `chain ${id}`,
    nativeLabel: "ETH",
    currencyName: "Ether",
    explorerUrl: null,
    faucets: Object.freeze([]),
    known: false,
  });
}

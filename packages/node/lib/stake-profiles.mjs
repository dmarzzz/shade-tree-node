// Which chains a staked-admission profile may live on, and where its linked libraries are on
// each of them. This is the one table every deploy-side check reads: the record validator
// (network-record.mjs), the controller preflight (deploy/v4/preflight.mjs), the deploy script
// (scripts/deploy-contracts.mjs) and the bytecode manifest check
// (deploy/v4/check-bytecode-manifest.mjs). contracts/script/DeployRegistry.s.sol cannot import
// it, so it carries the same list in Solidity and stake-profiles.selftest.mjs holds the two equal.
//
// Why a table and not "any chain": a record is public input. A chain id nobody reviewed (a
// private chain, an L2 with one sequencer, a typo) must fail the shape check before a node or a
// deploy acts on it. Adding a chain is a reviewed one-line change here.
//
// This module imports nothing: the Foundry CI job runs the manifest check without `npm ci`.
//
//   node packages/node/lib/stake-profiles.selftest.mjs

const freeze = (table) => Object.freeze(Object.fromEntries(Object.entries(table).map(([k, v]) => [k, Object.freeze(v)])));

// Order matters only as a default: the first chain with a pinned library pair is the one the
// manifest check links against when no --chain-id is given.
export const STAKE_PROFILE_CHAINS = freeze({
  "public-stake-v1": [11155111, 1],
});

// One row per chain a profile may live on: what the chain is, apart from being allowed.
// `realValue` says whether ETH there has a price. It decides two things in the deploy script:
//   - a rehearsal network (economics.json "rehearsal": true, which lets it broadcast from
//     placeholder economics) may only sit on a chain where realValue is false;
//   - on a chain where it is true, a broadcast also needs the network's recorded launch approval
//     (network/<net>/launch-approval.json): final economics and ceremony keys say the numbers and
//     the keys are decided, not that anyone decided to spend real ETH.
// A chain with no row, or a row that does not say `realValue: false`, counts as real value.
export const STAKE_CHAINS = freeze({
  11155111: { network: "sepolia", name: "Sepolia", realValue: false },
  1: { network: "mainnet", name: "Ethereum mainnet", realValue: true },
});

// Chains where a network may be marked as a rehearsal. Testnets only: on a chain where the bond
// has a price, every broadcast passes the production gate whatever the file says about itself.
export const REHEARSAL_CHAINS = Object.freeze(Object.keys(STAKE_CHAINS).map(Number).filter((chainId) => STAKE_CHAINS[chainId].realValue === false));

const own = (object, key) => Object.prototype.hasOwnProperty.call(object, key);
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const LIBRARY_NAMES = Object.freeze(["PoseidonT2", "PoseidonT3"]);
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const isLibraryAddress = (v) => typeof v === "string" && ADDRESS_RE.test(v) && !/^0x0{40}$/.test(v);

// The chain ids a profile allows, [] for a profile this table does not know. `own` keeps
// "constructor" or "__proto__" (a profile name is a string from a record) from reaching
// Object.prototype.
export function stakeProfileChains(profile) {
  return typeof profile === "string" && own(STAKE_PROFILE_CHAINS, profile) ? STAKE_PROFILE_CHAINS[profile] : [];
}

// Strict on the type: a record carries chainId as a JSON number. "1", 1.0000001, true and 1n are
// all refused, so two readers of one record cannot disagree about which chain it names.
export function stakeProfileAllowsChain(profile, chainId) {
  return Number.isSafeInteger(chainId) && stakeProfileChains(profile).includes(chainId);
}

export function isRehearsalChain(chainId) {
  return Number.isSafeInteger(chainId) && REHEARSAL_CHAINS.includes(chainId);
}

// Whether a broadcast on this chain spends something with a price. Closed by default: only a
// chain whose row says `realValue: false` is not one, so a chain added to the allowlist without
// a row, or a chain id of the wrong type, is treated as real value.
export function isRealValueChain(chainId) {
  return !(Number.isSafeInteger(chainId) && own(STAKE_CHAINS, String(chainId)) && STAKE_CHAINS[String(chainId)].realValue === false);
}

// A chain id typed by a person (--chain-id) or used as a JSON object key (the manifest's
// libraryAddresses): canonical decimal only. Returns the integer, or null. Hex, signs, spaces,
// leading zeros and exponents are refused instead of being read as some other chain.
export function parseChainId(value) {
  if (Number.isSafeInteger(value)) return value > 0 ? value : null;
  if (typeof value !== "string" || !/^[1-9][0-9]{0,15}$/.test(value)) return null;
  const n = Number(value);
  return Number.isSafeInteger(n) ? n : null;
}

// ---- library addresses in the bytecode manifest ---------------------------------------------
//
// deploy/v4/public-stake-v1-bytecode.json pins what the contracts are (normalized runtime
// hashes, the same on every chain because link references are zeroed before hashing) and where
// the two Poseidon libraries they link are. The second part is per chain:
//
//   "libraryAddresses": { "11155111": { "PoseidonT2": "0x..", "PoseidonT3": "0x.." } }
//
// The manifest stays schemaVersion 1. The preflight loads it from the commit a record pins
// (preflight.mjs loadPinnedPublicBytecodeManifest), so a manifest written before this change must
// still read: that older shape is one flat pair, { "PoseidonT2": .., "PoseidonT3": .. }, and it
// was only ever Sepolia's.
const LEGACY_LIBRARY_CHAIN = 11155111;
const isLegacyPair = (addresses) => isObject(addresses) && LIBRARY_NAMES.some((name) => own(addresses, name));

function pairProblems(pair, where) {
  if (!isObject(pair)) return [`${where} must be { PoseidonT2, PoseidonT3 }`];
  const problems = [];
  if (Object.keys(pair).sort().join(",") !== LIBRARY_NAMES.join(",")) problems.push(`${where} must name exactly PoseidonT2 and PoseidonT3`);
  for (const name of LIBRARY_NAMES) {
    if (own(pair, name) && !isLibraryAddress(pair[name])) problems.push(`${where}.${name} must be a nonzero 20-byte hex address`);
  }
  return problems;
}

// Every problem with manifest.libraryAddresses, [] when it is well formed. An entry for a chain
// the profile does not allow is a problem, not something to skip: a pinned pair on an unreviewed
// chain is how a deploy to that chain would start.
export function libraryAddressProblems(manifest) {
  const addresses = manifest?.libraryAddresses;
  if (!isObject(addresses)) return ["libraryAddresses must be an object keyed by chain id"];
  if (isLegacyPair(addresses)) return pairProblems(addresses, "libraryAddresses");
  const problems = [];
  for (const key of Object.keys(addresses)) {
    const chainId = parseChainId(key);
    if (chainId === null) { problems.push(`libraryAddresses key ${JSON.stringify(key)} is not a decimal chain id`); continue; }
    if (!stakeProfileAllowsChain(manifest.profile, chainId)) { problems.push(`libraryAddresses.${key}: chain ${key} is not allowed for ${manifest.profile}`); continue; }
    problems.push(...pairProblems(addresses[key], `libraryAddresses.${key}`));
  }
  return problems;
}

// The pinned pair for one chain, or null when the manifest pins none there (the libraries are
// not deployed on that chain yet, or the manifest is malformed: check libraryAddressProblems
// first to tell the two apart).
export function libraryAddressesFor(manifest, chainId) {
  const addresses = manifest?.libraryAddresses;
  if (!isObject(addresses) || !stakeProfileAllowsChain(manifest.profile, chainId)) return null;
  const pair = isLegacyPair(addresses)
    ? (chainId === LEGACY_LIBRARY_CHAIN ? addresses : null)
    : (own(addresses, String(chainId)) ? addresses[String(chainId)] : null);
  if (pair === null || pairProblems(pair, "pair").length) return null;
  return { PoseidonT2: pair.PoseidonT2, PoseidonT3: pair.PoseidonT3 };
}

// A copy of the manifest with one chain's pair set, in the per-chain shape (a legacy flat pair is
// moved under its chain first). Throws on anything that would write a malformed manifest.
export function withLibraryAddresses(manifest, chainId, pair) {
  if (!stakeProfileAllowsChain(manifest?.profile, chainId)) throw new Error(`chain ${chainId} is not allowed for ${manifest?.profile}`);
  const problems = pairProblems(pair, `libraryAddresses.${chainId}`);
  if (problems.length) throw new Error(problems.join("; "));
  const current = isObject(manifest.libraryAddresses) ? manifest.libraryAddresses : {};
  const byChain = isLegacyPair(current) ? { [String(LEGACY_LIBRARY_CHAIN)]: current } : { ...current };
  byChain[String(chainId)] = { PoseidonT2: pair.PoseidonT2, PoseidonT3: pair.PoseidonT3 };
  const next = { ...manifest, libraryAddresses: byChain };
  const after = libraryAddressProblems(next);
  if (after.length) throw new Error(after.join("; "));
  return next;
}

// The first allowed chain that has a pinned pair: what the build-time manifest check links with.
export function defaultLibraryChain(manifest) {
  return stakeProfileChains(manifest?.profile).find((chainId) => libraryAddressesFor(manifest, chainId) !== null) ?? null;
}

// forge's --libraries arguments for one pair.
export function forgeLibraryArgs(pair) {
  return LIBRARY_NAMES.flatMap((name) => ["--libraries", `contracts/${name}.sol:${name}:${pair[name]}`]);
}

// The manifest file's text: JSON with the range and compiler objects on one line each, the
// layout the committed file has. Both writers (check-bytecode-manifest.mjs --write and
// deploy-contracts.mjs --deploy-libraries) use this, so a write changes only what it means to.
export function manifestText(manifest) {
  return JSON.stringify(manifest, null, 2)
    .replace(/\{\s+"start": (\d+),\s+"length": (\d+)\s+\}/g, '{ "start": $1, "length": $2 }')
    .replace(/\{\s+"solc": ("[^"]+"),\s+"optimizer": (\w+),\s+"runs": (\d+)\s+\}/, '{ "solc": $1, "optimizer": $2, "runs": $3 }') + "\n";
}

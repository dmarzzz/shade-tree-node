// Selftest for packages/node/lib/stake-profiles.mjs: the per-profile chain allowlist and the
// per-chain library addresses of the bytecode manifest.
//
// Covers: public-stake-v1 allows Sepolia and Ethereum mainnet and nothing else; a chain id of
// the wrong type is refused; hostile profile names do not reach Object.prototype; the committed
// manifest reads in the per-chain shape and the pre-change flat shape still reads as Sepolia;
// malformed library entries are named, never returned; the Solidity deploy script and the
// Ansible role do not carry a second copy of the list that could drift; among the committed
// networks only the staging one is marked as a rehearsal.
//
//   node packages/node/lib/stake-profiles.selftest.mjs

import { existsSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  REHEARSAL_CHAINS, STAKE_CHAINS, STAKE_PROFILE_CHAINS, defaultLibraryChain, forgeLibraryArgs, isRealValueChain, isRehearsalChain,
  libraryAddressProblems, libraryAddressesFor, manifestText, parseChainId, stakeProfileAllowsChain, stakeProfileChains, withLibraryAddresses,
} from "./stake-profiles.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../../..");
let failures = 0;
const ok = (cond, msg) => { if (cond) console.log(`  ok   ${msg}`); else { console.log(`  FAIL ${msg}`); failures++; } };
const throws = (fn) => { try { fn(); return false; } catch { return true; } };
const copy = (v) => JSON.parse(JSON.stringify(v));
const P = "public-stake-v1";
const A = "0x" + "a1".repeat(20);
const B = "0x" + "b2".repeat(20);

console.log("chain allowlist:");
ok(stakeProfileAllowsChain(P, 11155111) && stakeProfileAllowsChain(P, 1), "public-stake-v1 allows Sepolia (11155111) and Ethereum mainnet (1)");
ok(stakeProfileChains(P).join(",") === "11155111,1", "the list is exactly those two");
for (const chainId of [0, 5, 10, 137, 8453, 17000, 31337, 42161, 11155112, -1]) {
  ok(!stakeProfileAllowsChain(P, chainId), `chain ${chainId} is refused`);
}
for (const value of ["1", "11155111", 1.5, 1n, true, null, undefined, NaN, Infinity, [1], { valueOf: () => 1 }, "0x1"]) {
  ok(!stakeProfileAllowsChain(P, value), `a chain id of the wrong type is refused (${typeof value} ${String(value)})`);
}
for (const profile of ["constructor", "__proto__", "toString", "hasOwnProperty", "", "public-stake-v2", null, undefined, 1, {}, []]) {
  ok(stakeProfileChains(profile).length === 0 && !stakeProfileAllowsChain(profile, 1), `an unknown profile allows no chain (${JSON.stringify(profile) ?? String(profile)})`);
}
ok(Object.isFrozen(STAKE_PROFILE_CHAINS) && Object.isFrozen(STAKE_PROFILE_CHAINS[P]) && throws(() => { "use strict"; STAKE_PROFILE_CHAINS[P].push(5); }), "the table cannot be widened at run time");

console.log("rehearsal chains:");
ok(isRehearsalChain(11155111) && !isRehearsalChain(1) && !isRehearsalChain("11155111") && !isRehearsalChain(31337), "a rehearsal network may sit on Sepolia, never on mainnet");
ok(REHEARSAL_CHAINS.every((chainId) => stakeProfileAllowsChain(P, chainId)) && Object.isFrozen(REHEARSAL_CHAINS), "every rehearsal chain is an allowed chain");

// Real value is a property of the chain's row. The deploy script asks for a recorded launch
// approval on such a chain, so a chain is real value unless its row says otherwise.
console.log("real-value chains:");
ok(Object.values(STAKE_PROFILE_CHAINS).flat().every((chainId) => Object.hasOwn(STAKE_CHAINS, String(chainId)) && typeof STAKE_CHAINS[chainId].realValue === "boolean" && typeof STAKE_CHAINS[chainId].name === "string"), "every allowed chain has a row that says what it is");
ok(isRealValueChain(1) && STAKE_CHAINS[1].realValue === true, "Ethereum mainnet is a real-value chain");
ok(!isRealValueChain(11155111) && STAKE_CHAINS[11155111].realValue === false, "Sepolia is not");
for (const value of [0, 5, 17000, 31337, 8453, "11155111", "1", 11155111n, null, undefined, NaN, 1.5, [11155111], {}]) {
  ok(isRealValueChain(value), `a chain with no row, or an id of the wrong type, counts as real value (${typeof value} ${String(value)})`);
}
ok(Object.values(STAKE_PROFILE_CHAINS).flat().every((chainId) => isRealValueChain(chainId) !== isRehearsalChain(chainId)) && REHEARSAL_CHAINS.join(",") === "11155111", "a rehearsal may sit exactly on the allowed chains that are not real value");
ok(Object.isFrozen(STAKE_CHAINS) && Object.isFrozen(STAKE_CHAINS[1]) && throws(() => { "use strict"; STAKE_CHAINS[1].realValue = false; }), "a row cannot be changed at run time");
// The production gate in scripts/deploy-contracts.mjs exempts a network by the "rehearsal" field
// of its economics.json and by nothing else: the name "sepolia" no longer gates anything by
// itself. So which committed networks carry the field is part of the gate. Marking another
// network fails here and has to be a reviewed change to this list.
const MARKED_REHEARSAL = ["sepolia-staging"];
const committed = readdirSync(join(ROOT, "network"), { withFileTypes: true })
  .filter((entry) => entry.isDirectory() && existsSync(join(ROOT, "network", entry.name, "economics.json")))
  .map((entry) => [entry.name, JSON.parse(readFileSync(join(ROOT, "network", entry.name, "economics.json"), "utf8"))]);
ok(["sepolia", "sepolia-staging", "mainnet"].every((name) => committed.some(([network]) => network === name)), "the committed networks with economics include sepolia, sepolia-staging and mainnet");
ok(committed.filter(([, econ]) => Object.hasOwn(econ, "rehearsal")).map(([network]) => network).sort().join(",") === MARKED_REHEARSAL.join(","), `only ${MARKED_REHEARSAL.join(", ")} carries a rehearsal field: the production networks stay behind the gate`);
ok(committed.filter(([network]) => MARKED_REHEARSAL.includes(network)).every(([, econ]) => econ.rehearsal === true && isRehearsalChain(econ.chainId)), "a marked network is marked with exactly true and sits on a rehearsal chain");

console.log("chain id parsing:");
ok(parseChainId("1") === 1 && parseChainId("11155111") === 11155111 && parseChainId(1) === 1, "a canonical decimal chain id parses");
for (const value of ["", "0", "01", "0x1", "1e3", " 1", "1 ", "+1", "-1", "1.0", "１", "1\n", "9".repeat(17), "99999999999999999", 0, -1, 1.5, 2 ** 53, null, undefined, true, {}, []]) {
  ok(parseChainId(value) === null, `parseChainId refuses ${JSON.stringify(value) ?? String(value)}`);
}

console.log("library addresses in the bytecode manifest:");
const manifestFile = readFileSync(join(ROOT, "deploy/v4/public-stake-v1-bytecode.json"), "utf8");
const manifest = JSON.parse(manifestFile);
ok(manifestText(manifest) === manifestFile, "writing the manifest back unchanged reproduces the committed file byte for byte");
ok(manifest.schemaVersion === 1, "the committed manifest is still schemaVersion 1 (the preflight reads it from pinned commits)");
ok(libraryAddressProblems(manifest).length === 0, "the committed manifest's library addresses are well formed");
const sepolia = libraryAddressesFor(manifest, 11155111);
ok(sepolia !== null && sepolia.PoseidonT2 === "0xB511DF6e75870247911cbd2EFC5830928AE49152" && sepolia.PoseidonT3 === "0x16d11F36b218eb7CfC5f087d9910AC35C8089aff", "the Sepolia pair is the one the live set links");
ok(libraryAddressesFor(manifest, 1) === null, "no pair is pinned for mainnet until the libraries are deployed there");
ok(defaultLibraryChain(manifest) === 11155111, "the manifest check links with the first allowed chain that has a pair");
ok(forgeLibraryArgs(sepolia).join(" ") === `--libraries contracts/PoseidonT2.sol:PoseidonT2:${sepolia.PoseidonT2} --libraries contracts/PoseidonT3.sol:PoseidonT3:${sepolia.PoseidonT3}`, "forge link arguments are built from the pair");

// The shape every manifest had before this change, still found at the commits live records pin.
const legacy = { ...copy(manifest), libraryAddresses: { PoseidonT2: sepolia.PoseidonT2, PoseidonT3: sepolia.PoseidonT3 } };
ok(libraryAddressProblems(legacy).length === 0 && libraryAddressesFor(legacy, 11155111)?.PoseidonT3 === sepolia.PoseidonT3, "the flat pre-change shape still reads as Sepolia's pair");
ok(libraryAddressesFor(legacy, 1) === null, "the flat shape never answers for another chain");
ok(defaultLibraryChain(legacy) === 11155111, "the flat shape still has a default link chain");

const withMainnet = withLibraryAddresses(manifest, 1, { PoseidonT2: A, PoseidonT3: B });
ok(libraryAddressesFor(withMainnet, 1)?.PoseidonT2 === A && libraryAddressesFor(withMainnet, 11155111)?.PoseidonT2 === sepolia.PoseidonT2 && libraryAddressesFor(manifest, 1) === null, "pinning mainnet keeps Sepolia and does not mutate the input");
ok(JSON.stringify(withMainnet.contracts) === JSON.stringify(manifest.contracts) && JSON.stringify(withMainnet.libraries) === JSON.stringify(manifest.libraries) && withMainnet.schemaVersion === 1, "pinning a chain changes no bytecode identity and no schema version");
const upgraded = withLibraryAddresses(legacy, 1, { PoseidonT2: A, PoseidonT3: B });
ok(libraryAddressesFor(upgraded, 11155111)?.PoseidonT2 === sepolia.PoseidonT2 && libraryAddressesFor(upgraded, 1)?.PoseidonT3 === B && libraryAddressProblems(upgraded).length === 0, "pinning onto a flat manifest moves the old pair under Sepolia");
ok(throws(() => withLibraryAddresses(manifest, 31337, { PoseidonT2: A, PoseidonT3: B })), "a pair cannot be pinned for a chain the profile does not allow");
ok(throws(() => withLibraryAddresses(manifest, 1, { PoseidonT2: A })) && throws(() => withLibraryAddresses(manifest, 1, { PoseidonT2: A, PoseidonT3: "0x" + "0".repeat(40) })) && throws(() => withLibraryAddresses(manifest, 1, { PoseidonT2: A, PoseidonT3: B, PoseidonT4: B })), "an incomplete, zero or over-long pair cannot be pinned");
ok(throws(() => withLibraryAddresses({ ...copy(manifest), profile: "constructor" }, 1, { PoseidonT2: A, PoseidonT3: B })), "a manifest for an unknown profile cannot be pinned");

// Adversarial manifests: each must be named as a problem and must never yield a pair.
const bad = (mutate) => { const m = copy(manifest); mutate(m); return m; };
const hostile = [
  ["a missing libraryAddresses", bad((m) => { delete m.libraryAddresses; }), 11155111],
  ["an array", bad((m) => { m.libraryAddresses = [sepolia]; }), 0],
  ["a string", bad((m) => { m.libraryAddresses = "0x00"; }), 11155111],
  ["a hex chain key", bad((m) => { m.libraryAddresses = { "0xaa36a7": sepolia }; }), 11155111],
  ["a padded chain key", bad((m) => { m.libraryAddresses = { "011155111": sepolia }; }), 11155111],
  ["an unlisted chain", bad((m) => { m.libraryAddresses["31337"] = sepolia; }), 31337],
  ["a zero address", bad((m) => { m.libraryAddresses["1"] = { PoseidonT2: "0x" + "0".repeat(40), PoseidonT3: B }; }), 1],
  ["a short address", bad((m) => { m.libraryAddresses["1"] = { PoseidonT2: "0x1234", PoseidonT3: B }; }), 1],
  ["a non-string address", bad((m) => { m.libraryAddresses["1"] = { PoseidonT2: 1, PoseidonT3: B }; }), 1],
  ["one library missing", bad((m) => { m.libraryAddresses["1"] = { PoseidonT3: B }; }), 1],
  ["an extra library", bad((m) => { m.libraryAddresses["1"] = { PoseidonT2: A, PoseidonT3: B, Evil: A }; }), 1],
  ["a null entry", bad((m) => { m.libraryAddresses["1"] = null; }), 1],
  ["a nested array entry", bad((m) => { m.libraryAddresses["1"] = [A, B]; }), 1],
  ["a flat pair with a chain entry beside it", bad((m) => { m.libraryAddresses = { ...sepolia, 1: { PoseidonT2: A, PoseidonT3: B } }; }), 1],
  ["an unknown profile", bad((m) => { m.profile = "__proto__"; }), 11155111],
];
for (const [name, m, chainId] of hostile) {
  ok(libraryAddressProblems(m).length > 0 && libraryAddressesFor(m, chainId) === null, `${name} is reported and yields no pair`);
}
ok(libraryAddressesFor(manifest, "11155111") === null && libraryAddressesFor(manifest, "__proto__") === null && libraryAddressesFor(null, 1) === null && libraryAddressesFor(manifest, NaN) === null, "a chain id of the wrong type yields no pair");
const protoKeyed = JSON.parse('{"schemaVersion":1,"profile":"public-stake-v1","libraryAddresses":{"__proto__":{"PoseidonT2":"' + A + '","PoseidonT3":"' + B + '"}}}');
ok(libraryAddressProblems(protoKeyed).length > 0 && libraryAddressesFor(protoKeyed, 1) === null, "a __proto__ key is a problem, not a chain");

console.log("no second copy of the list:");
// DeployRegistry.s.sol cannot import this module. Its allowlist is one function; hold it equal.
const sol = readFileSync(join(ROOT, "contracts/script/DeployRegistry.s.sol"), "utf8");
const fn = /function _publicStakeChainAllowed\(uint256 id\) internal pure returns \(bool\) \{\s*return ([^;]+);\s*\}/.exec(sol);
const solChains = fn ? [...fn[1].matchAll(/id == (\d+)/g)].map((m) => Number(m[1])) : [];
ok(fn !== null && fn[1].replace(/id == \d+/g, "").replace(/[\s|]/g, "") === "" && solChains.join(",") === stakeProfileChains(P).join(","), "DeployRegistry.s.sol allows exactly the chains of this table, in the same order");
ok(!/block\.chainid\s*==\s*\d/.test(sol), "DeployRegistry.s.sol compares block.chainid with no literal outside that function");
const tasks = readFileSync(join(ROOT, "deploy/v4/ansible/roles/shade_tree_v4/tasks/main.yml"), "utf8");
ok(stakeProfileChains(P).every((chainId) => !new RegExp(`chainId[^\\n]*\\b${chainId}\\b`).test(tasks)), "the Ansible role asserts no chain id literal (the preflight task owns that check)");
for (const file of ["package.json", "scripts/test-all.mjs", ".github/workflows/ci.yml"]) {
  ok(!/0x[0-9a-fA-F]{40}/.test(readFileSync(join(ROOT, file), "utf8").split("\n").filter((line) => /--libraries|Poseidon/.test(line)).join("\n")), `${file} carries no copy of a library address`);
}

if (failures) { console.log(`\nFAIL: ${failures} stake-profiles check(s)`); process.exit(1); }
console.log("\nPASS: stake-profiles selftest");

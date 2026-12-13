#!/usr/bin/env node
// Recompute the normalized public-stake-v1 runtime identities from Foundry artifacts.
// Run after `forge build` or `forge test`; CI fails if source/compiler output drifts without
// an explicitly reviewed manifest update.
//
//   node deploy/v4/check-bytecode-manifest.mjs           check the artifacts already built (CI)
//   node deploy/v4/check-bytecode-manifest.mjs --build   first `forge build --force`, linked with
//                                                        the manifest's library pair, then check
//   node deploy/v4/check-bytecode-manifest.mjs --write   rewrite zeroRanges/runtimeBytes/sha256
//                                                        after a reviewed contract change
//   --chain-id <id>    which chain's library pair the build is linked with (default: the first
//                      allowed chain the manifest pins a pair for)
//
// The library addresses are per chain (manifest.libraryAddresses, keyed by chain id). The hashes
// are not: every link reference is zeroed before hashing, so one linked build proves the source
// for all chains, and the address pair of each chain is checked against the chain itself when
// scripts/deploy-contracts.mjs deploys there. `--build` takes the pair from the manifest, so no
// package script, workflow or runner carries a second copy of an address.
//
// No npm dependency on purpose: the Foundry CI job runs this without `npm ci`.

import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { defaultLibraryChain, forgeLibraryArgs, libraryAddressProblems, libraryAddressesFor, manifestText, parseChainId } from "../../packages/node/lib/stake-profiles.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const MANIFEST_PATH = join(ROOT, "deploy/v4/public-stake-v1-bytecode.json");
// forge reads FOUNDRY_OUT; read the artifacts from wherever it wrote them.
const OUT = resolve(ROOT, process.env.FOUNDRY_OUT || "out");
const manifest = JSON.parse(readFileSync(MANIFEST_PATH, "utf8"));
const args = process.argv.slice(2);
const write = args.includes("--write");
const build = args.includes("--build");
const fail = (message) => { throw new Error(`public-stake-v1 bytecode manifest: ${message}`); };
const cleanRanges = (ranges) => ranges.map(({ start, length }) => ({ start, length })).sort((a, b) => a.start - b.start || a.length - b.length);

if (manifest.schemaVersion !== 1 || manifest.profile !== "public-stake-v1") fail("wrong schema/profile");
if (JSON.stringify(manifest.compiler) !== JSON.stringify({ solc: "0.8.24", optimizer: true, runs: 200 })) fail("compiler pin drifted from foundry.toml");
if (Object.keys(manifest.contracts || {}).sort().join(",") !== "groth16,hasher,staking,withdrawVerifier") fail("contract graph is incomplete or has unknown entries");
if (Object.keys(manifest.libraries || {}).sort().join(",") !== "PoseidonT2,PoseidonT3") fail("linked-library graph is incomplete or has unknown entries");
const addressProblems = libraryAddressProblems(manifest);
if (addressProblems.length) fail(`linked-library addresses: ${addressProblems.join("; ")}`);

const chainFlag = args.indexOf("--chain-id");
const chainId = chainFlag === -1 ? defaultLibraryChain(manifest) : parseChainId(args[chainFlag + 1]);
if (chainId === null) fail(chainFlag === -1 ? "pins no library pair for any allowed chain" : "--chain-id needs a decimal chain id");
const libraryAddresses = libraryAddressesFor(manifest, chainId);
if (!libraryAddresses) fail(`pins no library pair for chain ${chainId}`);

if (build) {
  // forge's output is kept for the failure message only: scripts/test-all.mjs prints this
  // script's stdout as its one-line PASS.
  const forge = spawnSync("forge", ["build", "--force", ...forgeLibraryArgs(libraryAddresses)], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 << 20 });
  if (forge.error) fail(`could not run forge build (${forge.error.message})`);
  if (forge.status !== 0) fail(`forge build failed with status ${forge.status}\n${forge.stdout || ""}${forge.stderr || ""}`);
}

for (const section of ["contracts", "libraries"]) {
  for (const [name, spec] of Object.entries(manifest[section] || {})) {
    const artifact = JSON.parse(readFileSync(join(OUT, spec.artifact), "utf8"));
    const bytecode = artifact?.deployedBytecode?.object;
    if (typeof bytecode !== "string") fail(`${name}: missing Foundry deployedBytecode`);
    let normalized = bytecode.replace(/^0x/, "");
    if (write && spec.links) {
      // The build links the pinned library addresses (--build, or test:bytecode-manifest); find them.
      for (const library of Object.keys(spec.links)) {
        const needle = libraryAddresses[library].toLowerCase().replace(/^0x/, "");
        const hay = normalized.toLowerCase();
        const found = [];
        for (let i = hay.indexOf(needle); i !== -1; i = hay.indexOf(needle, i + 2)) {
          if (i % 2 === 0) found.push({ start: i / 2, length: 20 });
        }
        spec.links[library] = found;
      }
    }
    const metadataLength = Number.parseInt(normalized.slice(-4), 16) + 2;
    const metadataRange = { start: normalized.length / 2 - metadataLength, length: metadataLength };
    const requiredRanges = cleanRanges([
      ...Object.values(artifact.deployedBytecode.immutableReferences || {}).flat(),
      ...Object.values(spec.links || {}).flat(),
      ...(section === "libraries" ? [{ start: 1, length: 20 }] : []),
      metadataRange,
    ]);
    if (write) spec.zeroRanges = requiredRanges;
    const zeroRanges = cleanRanges(spec.zeroRanges);
    if (JSON.stringify(zeroRanges) !== JSON.stringify(requiredRanges)) fail(`${name}.zeroRanges does not cover exactly its immutables, links, library self-address, and metadata`);
    for (const [library, ranges] of Object.entries(spec.links || {})) {
      const expected = libraryAddresses[library]?.toLowerCase().replace(/^0x/, "");
      if (!expected || ranges.some(({ start, length }) => length !== 20 || normalized.slice(start * 2, (start + length) * 2).toLowerCase() !== expected)) {
        fail(`${name}: compiled link does not equal the ${library} address pinned for chain ${chainId} (build with --build, or link that pair)`);
      }
    }
    for (const { start, length } of zeroRanges) {
      normalized = normalized.slice(0, start * 2) + "0".repeat(length * 2) + normalized.slice((start + length) * 2);
    }
    if (!/^[0-9a-f]*$/i.test(normalized)) fail(`${name}: unresolved bytecode placeholders remain`);
    const actual = {
      runtimeBytes: normalized.length / 2,
      normalizedSha256: createHash("sha256").update(Buffer.from(normalized, "hex")).digest("hex"),
      zeroRanges,
    };
    if (write) Object.assign(spec, { runtimeBytes: actual.runtimeBytes, normalizedSha256: actual.normalizedSha256 });
    for (const field of ["runtimeBytes", "normalizedSha256"]) {
      if (JSON.stringify(actual[field] ?? null) !== JSON.stringify(spec[field] ?? null)) fail(`${name}.${field} does not match current Foundry output`);
    }
  }
}

if (write) {
  writeFileSync(MANIFEST_PATH, manifestText(manifest));
  console.log("public-stake-v1 bytecode manifest rewritten from current Foundry output; review the diff");
} else {
  console.log(`public-stake-v1 bytecode manifest matches current Foundry output (linked with the chain ${chainId} library pair)`);
}

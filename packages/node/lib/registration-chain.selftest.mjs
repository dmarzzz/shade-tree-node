// registration-chain selftest: which chain a registration may sign for (#478 MN1). Pure: no
// network, no key, no signing. The records are the committed network/sepolia one and a copy of
// it moved to chain 1 in a scratch directory.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { NETWORK_ROOT } from "./network-record.mjs";
import { namedRegistrationChain, recordChainId, requireRegistrationChain } from "./registration-chain.mjs";

const LOOPBACK = "http://127.0.0.1:8545";
const REMOTE = "https://rpc.example";
const SEPOLIA = 11155111n;

// A scratch network root: `mainnet` (the Sepolia record moved to chain 1) and `broken` (not JSON).
const root = mkdtempSync(join(tmpdir(), "shade-tree-regchain-"));
const empty = mkdtempSync(join(tmpdir(), "shade-tree-regchain-empty-"));
try {
  const record = JSON.parse(readFileSync(join(NETWORK_ROOT, "sepolia", "deployment.json"), "utf8"));
  record.network = "mainnet";
  record.admission.roots.staked.chainId = 1;
  delete record.admission.roots.staked.profile; // the Sepolia-only profile check is not what is under test
  mkdirSync(join(root, "mainnet"));
  writeFileSync(join(root, "mainnet", "deployment.json"), JSON.stringify(record));
  mkdirSync(join(root, "broken"));
  writeFileSync(join(root, "broken", "deployment.json"), "{ not json");

  // ---- recordChainId: a record's chain, or null; never a throw
  assert.equal(recordChainId("sepolia"), "11155111");
  assert.equal(recordChainId("mainnet", { root }), "1");
  for (const name of ["broken", "absent", "../sepolia", "", null, undefined, "UPPER"]) {
    assert.equal(recordChainId(name, { root }), null, `record ${String(name)} names no chain`);
  }
  assert.equal(recordChainId("sepolia", { root: empty }), null);

  // ---- namedRegistrationChain: SHADE_TREE_CHAIN_ID, then the selected network, then a local deploy
  assert.equal(namedRegistrationChain({ env: {} }), null);
  assert.deepEqual(namedRegistrationChain({ env: { SHADE_TREE_CHAIN_ID: "1", SHADE_TREE_NETWORK: "sepolia" }, deployedChainId: 31337 }), { chainId: "1", source: "SHADE_TREE_CHAIN_ID" });
  assert.equal(namedRegistrationChain({ env: { SHADE_TREE_NETWORK: "sepolia" }, deployedChainId: 31337 }).chainId, "11155111");
  assert.equal(namedRegistrationChain({ env: { SHADE_TREE_NETWORK: "mainnet" }, root }).chainId, "1");
  // A selected network whose record names no chain does not hide a local deploy's.
  assert.deepEqual(namedRegistrationChain({ env: { SHADE_TREE_NETWORK: "broken" }, deployedChainId: 31337, root }), { chainId: 31337, source: "contracts/deployed.local.json" });
  assert.equal(namedRegistrationChain({ env: { SHADE_TREE_CHAIN_ID: "  ", SHADE_TREE_NETWORK: "" }, deployedChainId: "" }), null);

  const accept = (args) => requireRegistrationChain({ env: {}, label: "staking RPC", ...args });

  // ---- 1. SHADE_TREE_CHAIN_ID names the chain, on any host
  assert.equal(accept({ rpcUrl: REMOTE, actual: 1n, env: { SHADE_TREE_CHAIN_ID: "1" } }), 1n);
  assert.equal(accept({ rpcUrl: LOOPBACK, actual: "0x1", env: { SHADE_TREE_CHAIN_ID: "1" } }), 1n);
  assert.throws(
    () => accept({ rpcUrl: REMOTE, actual: 1n, env: { SHADE_TREE_CHAIN_ID: "11155111" } }),
    /staking RPC chainId 1 does not match chainId 11155111 from SHADE_TREE_CHAIN_ID; refusing to sign/,
  );
  // A named chain also binds a development chain: 31337 is refused when Sepolia was asked for.
  assert.throws(() => accept({ rpcUrl: LOOPBACK, actual: 31337n, env: { SHADE_TREE_CHAIN_ID: "11155111" } }), /chainId 31337 does not match chainId 11155111/);
  for (const bad of ["0", "-1", "sepolia", "1.5", "0x"]) {
    assert.throws(() => accept({ rpcUrl: REMOTE, actual: 1n, env: { SHADE_TREE_CHAIN_ID: bad } }), /chainId from SHADE_TREE_CHAIN_ID is invalid; refusing to sign/, `SHADE_TREE_CHAIN_ID=${bad}`);
  }

  // ---- 2. the selected network record
  assert.equal(accept({ rpcUrl: REMOTE, actual: 1n, env: { SHADE_TREE_NETWORK: "mainnet" }, root }), 1n);
  assert.throws(
    () => accept({ rpcUrl: LOOPBACK, actual: SEPOLIA, env: { SHADE_TREE_NETWORK: "mainnet" }, root }),
    /chainId 11155111 does not match chainId 1 from the mainnet network record/,
  );
  assert.throws(() => accept({ rpcUrl: LOOPBACK, actual: 31337n, env: { SHADE_TREE_NETWORK: "mainnet" }, root }), /does not match chainId 1 from the mainnet network record/);

  // ---- 3. a local deploy file
  assert.equal(accept({ rpcUrl: LOOPBACK, actual: 31337n, deployedChainId: 31337 }), 31337n);
  assert.throws(() => accept({ rpcUrl: LOOPBACK, actual: 1n, deployedChainId: 31337 }), /chainId 1 does not match chainId 31337 from contracts\/deployed\.local\.json/);

  // ---- 4. nothing named: a local development chain passes as it is
  assert.equal(accept({ rpcUrl: LOOPBACK, actual: 31337n }), 31337n);
  assert.equal(accept({ rpcUrl: "http://localhost:8545,http://[::1]:8546", actual: "0x7a69" }), 31337n);

  // ---- 5. nothing named, not a development chain: the default network record's chain
  assert.equal(accept({ rpcUrl: REMOTE, actual: SEPOLIA }), SEPOLIA);
  assert.equal(accept({ rpcUrl: LOOPBACK, actual: SEPOLIA }), SEPOLIA, "a Sepolia node of one's own on loopback");
  // The trap this closes: a contract and an RPC with no network used to sign on any chain.
  for (const rpcUrl of [REMOTE, LOOPBACK]) {
    assert.throws(
      () => accept({ rpcUrl, actual: 1n }),
      /staking RPC chainId 1 does not match chainId 11155111 from the sepolia network record, used because no chain was named \(set SHADE_TREE_CHAIN_ID or SHADE_TREE_NETWORK to sign for another chain\); refusing to sign/,
    );
  }
  // 31337 from a remote endpoint is not a development chain.
  assert.throws(() => accept({ rpcUrl: REMOTE, actual: 31337n }), /chainId 31337 does not match chainId 11155111/);
  assert.equal(accept({ rpcUrl: REMOTE, actual: 1n, defaultNetwork: "mainnet", root }), 1n);

  // ---- a selected network whose record names no chain is not replaced by the default network's:
  // the RPC here reports the default network's own chain and is still refused
  for (const name of ["broken", "absent", "../sepolia"]) {
    for (const rpcUrl of [REMOTE, LOOPBACK]) {
      assert.throws(
        () => accept({ rpcUrl, actual: SEPOLIA, env: { SHADE_TREE_NETWORK: name }, root }),
        /staking RPC reports chainId 11155111, and the selected network record \(SHADE_TREE_NETWORK\) names no chain; set SHADE_TREE_CHAIN_ID to the chain you mean; refusing to sign/,
        `SHADE_TREE_NETWORK=${name} on ${rpcUrl}`,
      );
    }
    // What does name a chain still decides: SHADE_TREE_CHAIN_ID, a local deploy file, a development chain.
    assert.equal(accept({ rpcUrl: REMOTE, actual: SEPOLIA, env: { SHADE_TREE_NETWORK: name, SHADE_TREE_CHAIN_ID: "11155111" }, root }), SEPOLIA);
    assert.equal(accept({ rpcUrl: LOOPBACK, actual: 31337n, env: { SHADE_TREE_NETWORK: name }, deployedChainId: 31337, root }), 31337n);
    assert.equal(accept({ rpcUrl: LOOPBACK, actual: 31337n, env: { SHADE_TREE_NETWORK: name }, root }), 31337n);
  }
  // The unselected case above (step 5) is unchanged: an empty SHADE_TREE_NETWORK selects nothing.
  assert.equal(accept({ rpcUrl: REMOTE, actual: SEPOLIA, env: { SHADE_TREE_NETWORK: "  " } }), SEPOLIA);

  // ---- nothing names a chain at all: refused, except the development chain
  assert.throws(
    () => accept({ rpcUrl: REMOTE, actual: 1n, root: empty }),
    /staking RPC reports chainId 1, and neither SHADE_TREE_CHAIN_ID nor a network record names a chain; refusing to sign/,
  );
  assert.equal(accept({ rpcUrl: LOOPBACK, actual: 31337n, root: empty }), 31337n);

  // ---- what the RPC reported is untrusted: anything but a positive integer is refused first
  for (const actual of [undefined, null, "", "0x", "sepolia", 0, 0n, -1n, 1.5, NaN, {}, [], ["1"], true]) {
    for (const env of [{}, { SHADE_TREE_CHAIN_ID: "1" }]) {
      assert.throws(() => accept({ rpcUrl: LOOPBACK, actual, env }), /staking RPC returned an invalid chainId; refusing to sign/, `actual ${String(actual)}`);
    }
  }
  assert.throws(() => requireRegistrationChain(), /RPC returned an invalid chainId/);
} finally {
  rmSync(root, { recursive: true, force: true });
  rmSync(empty, { recursive: true, force: true });
}

console.log("PASS: registration-chain selftest");

// registration-chain: which chain a registration command may sign for (#478 MN1).
//
// `shade-tree register-member` and `shade-tree register-gateway` sign a bond transaction through
// whatever RPC they were handed, and an address says nothing about the chain: the same deployer
// and nonce give the same address on two chains. So the chain has to be named by something other
// than the RPC, and the RPC's eth_chainId has to agree with it before a key is chosen. In order:
//
//   1. SHADE_TREE_CHAIN_ID. The `shade-tree` router fills it from the selected network record
//      when the contract is the record's.
//   2. The record of an explicitly selected network (SHADE_TREE_NETWORK).
//   3. The chainId a local deploy wrote to contracts/deployed.local.json.
//   4. Nothing above names a chain: a local development chain (a loopback RPC that reports chain
//      id 31337) is accepted as it is. No record describes it and it holds nothing of value.
//   5. Otherwise, with no network selected, the bundled default network's chain. This is the
//      case of a contract and an RPC given with no network, which used to carry no expectation
//      at all: the command signed for whatever chain the RPC reported.
//
// A network that was selected but whose record names no chain (a typo, a retired record, one
// that is not live yet) never falls back to the default network's chain: another network's
// chain is not what was asked for, so the command refuses and asks for SHADE_TREE_CHAIN_ID.
//
// A chain that nothing names is refused. Nothing here signs or sends.

import { DEFAULT_CLIENT_NETWORK, networkEnvDefaults } from "./network-record.mjs";
import { isDevChain } from "./rpc-safety.mjs";

const isSet = (value) => value !== undefined && value !== null && String(value).trim() !== "";

// A chain id as a positive bigint, or null for anything else (a string, a number or a bigint
// only: an object that happens to coerce is not a chain id).
function chainIdOrNull(value) {
  if (!["bigint", "number", "string"].includes(typeof value) || !isSet(value)) return null;
  try {
    const id = BigInt(value);
    return id > 0n ? id : null;
  } catch {
    return null;
  }
}

// The staking chain a network record names, as a decimal string, or null when the record is
// missing, invalid, retired or names none. Never throws: the caller treats null as "not named".
export function recordChainId(name, { root } = {}) {
  if (!isSet(name)) return null;
  try {
    return networkEnvDefaults(name, root ? { root } : {}).SHADE_TREE_CHAIN_ID ?? null;
  } catch {
    return null;
  }
}

// What names the chain for this registration: { chainId, source }, or null when nothing does.
// The development-chain case is not decided here because it depends on what the RPC reports.
export function namedRegistrationChain({ env = process.env, deployedChainId = null, root } = {}) {
  if (isSet(env.SHADE_TREE_CHAIN_ID)) return { chainId: env.SHADE_TREE_CHAIN_ID, source: "SHADE_TREE_CHAIN_ID" };
  if (isSet(env.SHADE_TREE_NETWORK)) {
    const chainId = recordChainId(env.SHADE_TREE_NETWORK, { root });
    if (chainId) return { chainId, source: `the ${env.SHADE_TREE_NETWORK} network record` };
  }
  if (isSet(deployedChainId)) return { chainId: deployedChainId, source: "contracts/deployed.local.json" };
  return null;
}

// Refuse unless the chain the RPC reported (`actual`) is the one named for this registration.
// Returns the accepted chain id as a bigint; throws with a reason that says what named the chain.
export function requireRegistrationChain({
  rpcUrl,
  actual,
  env = process.env,
  deployedChainId = null,
  label = "RPC",
  defaultNetwork = DEFAULT_CLIENT_NETWORK,
  root,
} = {}) {
  const got = chainIdOrNull(actual);
  if (got === null) throw new Error(`${label} returned an invalid chainId; refusing to sign`);
  let named = namedRegistrationChain({ env, deployedChainId, root });
  if (!named) {
    if (isDevChain(rpcUrl, got)) return got;
    if (isSet(env.SHADE_TREE_NETWORK)) {
      throw new Error(`${label} reports chainId ${got}, and the selected network record (SHADE_TREE_NETWORK) names no chain; set SHADE_TREE_CHAIN_ID to the chain you mean; refusing to sign`);
    }
    const chainId = recordChainId(defaultNetwork, { root });
    if (!chainId) {
      throw new Error(`${label} reports chainId ${got}, and neither SHADE_TREE_CHAIN_ID nor a network record names a chain; refusing to sign`);
    }
    named = { chainId, source: `the ${defaultNetwork} network record, used because no chain was named (set SHADE_TREE_CHAIN_ID or SHADE_TREE_NETWORK to sign for another chain)` };
  }
  const want = chainIdOrNull(named.chainId);
  if (want === null) throw new Error(`the chainId from ${named.source} is invalid; refusing to sign`);
  if (got !== want) throw new Error(`${label} chainId ${got} does not match chainId ${want} from ${named.source}; refusing to sign`);
  return got;
}

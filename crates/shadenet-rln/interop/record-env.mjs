// The SHADE_TREE_* settings a node takes from a deployment record, one KEY=VALUE a line, for a
// harness that runs the Rust node without Tor.
//
// `shadenet-node` started with SHADENET_RECORD derives these itself (crates/shadenet-node/src/
// record.rs, record_defaults), but that front door also starts Tor and the heartbeat. This
// prints what the same record gives through envDefaultsFromRecords (packages/node/lib/
// network-record.mjs, which record_defaults mirrors), and keeps only what names the staking
// set, its chain and the rate policy. The Elder, the heartbeat and the client's own settings are
// left out; so is the session ticket switch, which binds a book to the node's onion.
//
// Usage: node record-env.mjs <deployment.json>
import { readFileSync } from "node:fs";
import { envDefaultsFromRecords } from "../../../packages/node/lib/network-record.mjs";

const KEEP = [
  "SHADE_TREE_GROUP_CONTRACT", "SHADE_TREE_RPC_URL", "SHADE_TREE_CHAIN_ID", "SHADE_TREE_FROM_BLOCK", "SHADE_TREE_FROM_BLOCKS",
  "SHADE_TREE_TIERS", "SHADE_TREE_EPOCH_SECONDS", "SHADE_TREE_ROOT_FRESHNESS_SECONDS", "SHADE_TREE_TUNNEL_MAX_PAYLOAD_BYTES",
];
const REQUIRED = ["SHADE_TREE_GROUP_CONTRACT", "SHADE_TREE_RPC_URL", "SHADE_TREE_CHAIN_ID", "SHADE_TREE_FROM_BLOCK", "SHADE_TREE_EPOCH_SECONDS"];

const path = process.argv[2];
if (!path) { console.error("usage: node record-env.mjs <deployment.json>"); process.exit(2); }
const derived = envDefaultsFromRecords({ deployment: JSON.parse(readFileSync(path, "utf8")) });
const missing = REQUIRED.filter((name) => !derived[name]);
if (missing.length) { console.error(`record-env: ${path} gives a node no ${missing.join(", ")} (a record must be live, on protocol 4, with a staked root that names its contract, chain, RPC and deploy block)`); process.exit(1); }
for (const name of KEEP) {
  const value = derived[name];
  if (value === undefined) continue;
  // One word each: the caller passes these lines to env(1) unquoted.
  if (!/^[A-Za-z0-9_.:\/,=-]+$/.test(value)) { console.error(`record-env: ${name} is not one plain word: ${JSON.stringify(value)}`); process.exit(1); }
  console.log(`${name}=${value}`);
}

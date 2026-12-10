// The RPC half of `shade-tree-node doctor`: find the Ethereum JSON-RPC endpoints this machine is
// configured to use and test those, in failover order. An operator who points the software at
// their own node gets that node tested; the network record's public list is tested only when it
// is the list in use. Read-only: eth_chainId, eth_blockNumber, eth_getBlockByNumber and, for the
// light root provider, eth_getProof.

export const MAX_RPC_URLS = 5;
// StakedReputationSet.ROOT_STORAGE_SLOT (currentRoot), the slot the light root provider proves.
const ROOT_SLOT = "0x" + "3".padStart(64, "0");

const set = (value) => value !== undefined && value !== null && String(value).trim() !== "";
const list = (value) => String(value ?? "").split(",").map((v) => v.trim()).filter(Boolean).slice(0, MAX_RPC_URLS);

// A URL can carry an API key in its path or query: print the origin only.
export function rpcOrigin(url) {
  try { return new URL(url).origin; } catch { return "[configured RPC]"; }
}

function flagValue(argv, name) {
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === `--${name}` && argv[i + 1] !== undefined) return argv[i + 1];
    if (argv[i].startsWith(`--${name}=`)) return argv[i].slice(name.length + 3);
  }
  return undefined;
}

// One setting under either prefix, the way the Rust binaries read it: SHADENET_<name>, else
// SHADE_TREE_<name>; both set to different values is a conflict the operator must resolve.
function setting(env, name) {
  const current = set(env[`SHADENET_${name}`]) ? String(env[`SHADENET_${name}`]).trim() : undefined;
  const legacy = set(env[`SHADE_TREE_${name}`]) ? String(env[`SHADE_TREE_${name}`]).trim() : undefined;
  if (current !== undefined && legacy !== undefined && current !== legacy) {
    return { conflict: `SHADENET_${name} and SHADE_TREE_${name} are both set to different values; unset one` };
  }
  if (current !== undefined) return { value: current, source: `SHADENET_${name}` };
  if (legacy !== undefined) return { value: legacy, source: `SHADE_TREE_${name}` };
  return {};
}

// rpcsInUse({ env, argv, recordDefaults }) -> { urls, source, chainId, contract, light, finalized, error }
// Precedence, the same as every reader of the setting: --rpc-url, then SHADENET_RPC_URL /
// SHADE_TREE_RPC_URL, then the record SHADENET_NETWORK / SHADE_TREE_NETWORK names. `recordDefaults`
// is (name) => the record's SHADE_TREE_* defaults (networkEnvDefaults); it is only called when a
// network is named, and its RPC list is only used when nothing overrides it.
export function rpcsInUse({ env = process.env, argv = [], recordDefaults } = {}) {
  const out = { urls: [], source: null, chainId: null, contract: null, light: false, finalized: true, error: null };
  const network = setting(env, "NETWORK");
  let defaults = {};
  if (network.conflict) out.error = network.conflict;
  else if (network.value && recordDefaults) {
    try { defaults = recordDefaults(network.value) || {}; }
    catch (e) { out.error = `${network.source}=${network.value}: ${e.message}`; }
  }
  const pick = (name) => {
    const own = setting(env, name);
    return own.value ?? defaults[`SHADE_TREE_${name}`];
  };
  const chain = Number(pick("CHAIN_ID"));
  if (Number.isInteger(chain) && chain > 0) out.chainId = chain;
  const contract = list(pick("GROUP_CONTRACT"))[0];
  if (/^0x[0-9a-fA-F]{40}$/.test(contract || "")) out.contract = contract;
  out.light = pick("ROOT_PROVIDER") === "light" && pick("LIGHT_MODE") !== "storageat";
  out.finalized = !(Number(pick("CONFIRMATIONS")) > 0);

  const flag = flagValue(argv, "rpc-url");
  // `shade-tree-node doctor` runs behind a launcher that copies the named record's list into an
  // unset SHADE_TREE_RPC_URL. That copy is the record, not an operator override, and it does not
  // conflict with an operator's own SHADENET_RPC_URL.
  const recordList = set(defaults.SHADE_TREE_RPC_URL) ? String(defaults.SHADE_TREE_RPC_URL).trim() : undefined;
  const scoped = { ...env };
  if (recordList !== undefined && String(env.SHADE_TREE_RPC_URL ?? "").trim() === recordList) delete scoped.SHADE_TREE_RPC_URL;
  const own = setting(scoped, "RPC_URL");
  if (set(flag)) { out.urls = list(flag); out.source = "--rpc-url"; }
  else if (own.conflict) out.error = own.conflict;
  else if (own.value) { out.urls = list(own.value); out.source = own.source; }
  else if (recordList !== undefined) { out.urls = list(recordList); out.source = `record ${network.value}`; }
  return out;
}

async function call(url, method, params, { fetchImpl, timeoutMs }) {
  const response = await fetchImpl(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (response.ok === false) throw new Error(`HTTP ${response.status}`);
  const json = await response.json();
  if (json?.error) throw new Error(json.error.message || "JSON-RPC error");
  return json?.result ?? null;
}

// Probe one endpoint for what the software reads from it. -> { level: "ok"|"warn"|"fail", what }[]
// plus `usable`: whether a node or client could work through this endpoint alone.
export async function probeRpc(url, plan, { fetchImpl = globalThis.fetch, timeoutMs = 10_000 } = {}) {
  const shown = rpcOrigin(url);
  const lines = [];
  const opts = { fetchImpl, timeoutMs };
  let chain, head;
  try {
    chain = Number(BigInt(await call(url, "eth_chainId", [], opts)));
    head = Number(BigInt(await call(url, "eth_blockNumber", [], opts)));
  } catch (e) {
    lines.push({ level: "warn", what: `rpc ${shown}: ${e.message} (readers fail over to the next endpoint)` });
    return { usable: false, lines };
  }
  if (plan.chainId && plan.chainId !== chain) {
    lines.push({ level: "fail", what: `rpc ${shown}: chain ${chain}, expected ${plan.chainId}` });
    return { usable: false, lines };
  }
  let block = head;
  let tag = `block ${head}`;
  if (plan.finalized) {
    let found;
    try { found = await call(url, "eth_getBlockByNumber", ["finalized", false], opts); }
    catch (e) { found = { error: e.message }; }
    if (!found || found.error || typeof found.number !== "string") {
      lines.push({ level: "warn", what: `rpc ${shown}: no \`finalized\` block${found?.error ? `: ${found.error}` : ""} (the member set is read at the finalized tag; use an endpoint that serves it)` });
      return { usable: false, lines };
    }
    block = Number(BigInt(found.number));
    tag = `finalized block ${block}`;
    lines.push({ level: "ok", what: `rpc ${shown}: chain ${chain}, head ${head}, finalized ${block}` });
  } else {
    lines.push({ level: "ok", what: `rpc ${shown}: chain ${chain}, head ${head}` });
  }
  if (plan.light && plan.contract) {
    try {
      const proof = await call(url, "eth_getProof", [plan.contract, [ROOT_SLOT], "0x" + block.toString(16)], opts);
      if (!proof || !Array.isArray(proof.storageProof)) throw new Error("the reply carries no storage proof");
      lines.push({ level: "ok", what: `rpc ${shown}: serves eth_getProof at ${tag}` });
    } catch (e) {
      lines.push({ level: "warn", what: `rpc ${shown}: no eth_getProof at ${tag}: ${e.message} (the light root provider needs it; use your own node or an archive-capable endpoint)` });
      return { usable: false, lines };
    }
  }
  return { usable: true, lines };
}

// Test every endpoint in use. -> { level, what }[]; a `fail` line means nothing in the list works.
export async function checkRpcs(plan, opts = {}) {
  if (plan.error) return [{ level: "fail", what: `rpc: ${plan.error}` }];
  if (plan.urls.length === 0) {
    return [{ level: "ok", what: "rpc: none configured, nothing to test (set SHADENET_RPC_URL or pass --rpc-url; SHADENET_NETWORK=<name> uses that record's list)" }];
  }
  const lines = [{ level: "ok", what: `rpc: testing ${plan.urls.length} endpoint${plan.urls.length === 1 ? "" : "s"} from ${plan.source}, the list in use` }];
  let usable = 0;
  for (const url of plan.urls) {
    const result = await probeRpc(url, plan, opts);
    lines.push(...result.lines);
    if (result.usable) usable++;
  }
  if (usable === 0) lines.push({ level: "fail", what: `rpc: no usable endpoint in ${plan.source}; the member set cannot be read` });
  return lines;
}

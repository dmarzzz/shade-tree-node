// Readiness probes are diagnostic reads, not verification of chain state.
export const MAX_RPC_URLS = 5;
const ROOT_SLOT = "0x" + "3".padStart(64, "0");

export function rpcOrigin(url) {
  try { return new URL(url).origin; } catch { return "[configured RPC]"; }
}

function setting(env, name) {
  const current = env[`SHADENET_${name}`], legacy = env[`SHADE_TREE_${name}`];
  if (current !== undefined && legacy !== undefined && current !== legacy) {
    throw new Error(`SHADENET_${name} and SHADE_TREE_${name} are both set to different values; unset one`);
  }
  return current ?? legacy;
}

function urls(raw) {
  const seen = new Set(), result = [];
  for (const value of raw.flatMap(v => v.split(",")).map(v => v.trim())) {
    let url;
    try { url = new URL(value); } catch { /* classified below */ }
    if (!url?.hostname || !/^https?:\/\/[^/]/i.test(value) || /[#\\\s]/.test(value)) throw new Error("invalid HTTP(S) RPC entry");
    if (!seen.has(url.href)) result.push(value);
    seen.add(url.href);
  }
  if (result.length > MAX_RPC_URLS) throw new Error("at most five RPC endpoints are allowed");
  return result;
}

export function rpcsInUse({ env = process.env, argv = [], recordDefaults } = {}) {
  const out = { urls: [], source: null, chainId: null, contracts: [], light: false, confirmations: 0, error: null };
  try {
    const network = setting(env, "NETWORK");
    let defaults = {};
    if (network && recordDefaults) {
      try { defaults = recordDefaults(network) || {}; } catch { throw new Error("invalid network record"); }
    }
    const pick = name => setting(env, name) ?? defaults[`SHADE_TREE_${name}`];
    const chain = Number(pick("CHAIN_ID"));
    if (Number.isSafeInteger(chain) && chain > 0) out.chainId = chain;
    out.light = pick("ROOT_PROVIDER") === "light" && pick("LIGHT_MODE") !== "storageat";
    const roots = pick("ROOTS");
    const admit = (pick("ADMIT") ?? (roots === "static" ? "invited" : roots === "onchain" ? "staked,paid" : "staked")).split(",").map(s => s.trim());
    for (const [kind, key] of [["staked", "GROUP_CONTRACT"], ["paid", "PAID_ACCESS_CONTRACT"]]) {
      if (!out.light || !admit.includes(kind)) continue;
      for (const address of (pick(key) ?? "").split(",").map(s => s.trim())) {
        if (!/^0x[\da-f]{40}$/i.test(address)) throw new Error(`invalid ${key}`);
        if (!out.contracts.includes(address)) out.contracts.push(address);
      }
    }
    out.confirmations = Number(pick("CONFIRMATIONS") ?? 0);
    if (!Number.isSafeInteger(out.confirmations) || out.confirmations < 0) throw new Error("invalid confirmation depth");
    const flags = [];
    for (let i = 0; i < argv.length; i++) {
      if (argv[i] === "--rpc-url") flags.push(argv[i + 1]?.startsWith("--") ? "" : argv[++i] ?? "");
      else if (argv[i].startsWith("--rpc-url=")) flags.push(argv[i].slice(10));
    }
    if (flags.length) { out.source = "--rpc-url"; out.urls = urls(flags); }
    else {
      const raw = setting(env, "RPC_URL");
      if (raw !== undefined) { out.source = env.SHADENET_RPC_URL !== undefined ? "SHADENET_RPC_URL" : "SHADE_TREE_RPC_URL"; out.urls = urls([raw]); }
      else if (defaults.SHADE_TREE_RPC_URL !== undefined) { out.source = `record ${network}`; out.urls = urls([defaults.SHADE_TREE_RPC_URL]); }
    }
  } catch (e) { out.error = e.message; }
  return out;
}

function quantity(value) {
  if (typeof value !== "string" || !/^0x(?:0|[1-9a-fA-F][0-9a-fA-F]{0,15})$/.test(value)) throw new Error();
  return BigInt(value);
}

export async function probeRpc(url, plan, { fetchImpl = globalThis.fetch, timeoutMs = 10_000 } = {}) {
  const shown = rpcOrigin(url), lines = [];
  async function call(method, params) {
    const endpoint = new URL(url);
    const headers = { "content-type": "application/json" };
    // Fetch refuses credentials embedded in the URL. Send Basic auth to the configured
    // origin without putting userinfo in a request URL or a diagnostic string.
    if (endpoint.username || endpoint.password) {
      const auth = `${decodeURIComponent(endpoint.username)}:${decodeURIComponent(endpoint.password)}`;
      headers.authorization = `Basic ${Buffer.from(auth).toString("base64")}`;
      endpoint.username = endpoint.password = "";
    }
    const response = await fetchImpl(endpoint.href, { method: "POST", headers,
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }), signal: AbortSignal.timeout(timeoutMs) });
    if (response.ok === false) throw new Error();
    const json = await response.json();
    if (json?.error) throw new Error();
    return json?.result;
  }
  let failure = "request failed or invalid quantity";
  try {
    const chain = quantity(await call("eth_chainId", [])), head = quantity(await call("eth_blockNumber", []));
    if (plan.chainId && BigInt(plan.chainId) !== chain) return { usable: false, lines: [{ level: "fail", what: `rpc ${shown}: chain ${chain}, expected ${plan.chainId}` }] };
    let block = head - BigInt(plan.confirmations);
    if (block < 0n) block = 0n;
    if (!plan.confirmations) {
      failure = "no `finalized` block";
      block = quantity((await call("eth_getBlockByNumber", ["finalized", false]))?.number);
    }
    lines.push({ level: "ok", what: `rpc ${shown}: chain ${chain}, head ${head}${plan.confirmations ? "" : `, finalized ${block}`}` });
    const tag = `${plan.confirmations ? "" : "finalized "}block ${block}`;
    for (const contract of plan.contracts) {
      failure = `no eth_getProof at ${tag}: invalid or unavailable proof`;
      const proof = await call("eth_getProof", [contract, [ROOT_SLOT], "0x" + block.toString(16)]);
      const entry = Array.isArray(proof?.storageProof) && proof.storageProof[0];
      if (![ROOT_SLOT, "0x3"].includes(entry?.key) || !Array.isArray(entry.proof) || !entry.proof.length || !entry.proof.every(n => typeof n === "string" && /^0x(?:[\da-f]{2})+$/i.test(n))) throw new Error();
      lines.push({ level: "ok", what: `rpc ${shown}: serves eth_getProof at ${tag}` });
    }
  } catch {
    lines.push({ level: "warn", what: `rpc ${shown}: ${failure}` });
    return { usable: false, lines };
  }
  return { usable: true, lines };
}

export async function checkRpcs(plan, opts = {}) {
  if (plan.error) return [{ level: "fail", what: `rpc: ${plan.error}` }];
  if (!plan.urls.length) return [{ level: "ok", what: "rpc: none configured, nothing to test (set SHADENET_RPC_URL or pass --rpc-url; SHADENET_NETWORK=<name> uses that record's list)" }];
  const lines = [{ level: "ok", what: `rpc: testing ${plan.urls.length} endpoint${plan.urls.length === 1 ? "" : "s"} from ${plan.source}, the list in use` }];
  let usable = false;
  for (const url of plan.urls) {
    const result = await probeRpc(url, plan, opts);
    lines.push(...result.lines);
    usable ||= result.usable;
  }
  if (!usable) lines.push({ level: "fail", what: `rpc: no usable endpoint in ${plan.source}; the member set cannot be read` });
  return lines;
}

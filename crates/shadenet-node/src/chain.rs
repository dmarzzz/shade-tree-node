//! On-chain admission roots (`packages/node/lib/root-provider.mjs` `NodeRootProvider`,
//! `makeFreshRootRing`, `withCache`, `replayVerified`): every contract's membership events are
//! replayed into the tree, checked against the contract's own counters, and kept as a
//! time-bounded set of recent roots so a proof against a just-superseded root still verifies.
//!
//! Which chain the events come from is settled before the first read: the client is bound to
//! the chain the deployment record names, or the one `SHADE_TREE_CHAIN_ID` names for a node
//! with no record (`shadenet_service::rpc` `bind_chain`), and an endpoint that reports another
//! chain is refused. No block, log page or counter is taken from it.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use shadenet_rln::replay::{
    is_incomplete, range_error, reconstruct, ACTIVE_COUNT_SELECTOR, ALL_TOPICS, NEXT_INDEX_SELECTOR,
};

use crate::light::Light;
use shadenet_service::metrics::Registry;
use shadenet_service::rpc::{self, Rpc};

const POLL_INTERVAL: Duration = Duration::from_secs(12);
const MIN_CHUNK: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Staked,
    Paid,
}

impl Kind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Staked => "staked",
            Self::Paid => "paid",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Contract {
    pub(crate) address: String,
    pub(crate) kind: Kind,
    pub(crate) from_block: u64,
}

/// The current root plus the roots it superseded within the freshness window.
struct Ring {
    initialized: bool,
    current: Option<String>,
    retired: Vec<(String, Instant)>,
}

impl Ring {
    fn new() -> Self {
        Self {
            initialized: false,
            current: None,
            retired: Vec::new(),
        }
    }

    fn push(&mut self, root: Option<String>, freshness: Duration, now: Instant) -> Vec<String> {
        if !self.initialized {
            self.initialized = true;
            self.current = root;
        } else if root != self.current {
            if let Some(previous) = self.current.take() {
                self.retired.insert(0, (previous, now));
            }
            self.current = root;
        }
        self.retired
            .retain(|(_, retired_at)| now.duration_since(*retired_at) <= freshness);
        let mut roots: Vec<String> = self.current.iter().cloned().collect();
        for (root, _) in &self.retired {
            if !roots.contains(root) {
                roots.push(root.clone());
            }
        }
        roots
    }
}

struct Snapshot {
    roots: Vec<String>,
    block: u64,
    /// Live leaves; unknown to the light provider, which proves the root alone.
    leaves: Option<usize>,
}

/// How a source reads its roots.
pub(crate) enum Provider {
    /// Replay the member events into the tree (`SHADE_TREE_ROOT_PROVIDER=node`).
    Node,
    /// Prove the root slot against the state root (`SHADE_TREE_ROOT_PROVIDER=light`).
    Light(Light),
}

struct Source {
    contract: Contract,
    paid_warned: bool,
    ring: Ring,
    scanned: Option<(u64, Vec<Value>)>,
    last_success: Option<Instant>,
    snapshot: Option<Snapshot>,
    stale: bool,
}

/// What a `wrong-group-root` refusal advertises about the primary source.
pub(crate) struct Advert {
    pub(crate) block: Option<u64>,
    pub(crate) leaves: Option<usize>,
}

pub(crate) struct ChainSource {
    rpc: Arc<Rpc>,
    freshness: Duration,
    confirmations: u64,
    chunk: u64,
    rln_identifier: u64,
    provider: Provider,
    paid_floor: usize,
    sources: Mutex<Vec<Source>>,
    registry: Option<Arc<Registry>>,
    /// Set once every endpoint has been asked for its chain id, before the first root read.
    endpoints_checked: AtomicBool,
}

fn hex_block(value: u64) -> String {
    format!("0x{value:x}")
}

fn parse_hex(value: &Value) -> Option<u64> {
    let text = value.as_str()?;
    u64::from_str_radix(text.trim_start_matches("0x"), 16).ok()
}

impl ChainSource {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        rpc: Arc<Rpc>,
        contracts: Vec<Contract>,
        freshness: Duration,
        confirmations: u64,
        chunk: u64,
        rln_identifier: u64,
        provider: Provider,
        paid_floor: usize,
        registry: Option<Arc<Registry>>,
    ) -> Self {
        Self {
            rpc,
            freshness,
            confirmations,
            chunk: chunk.max(MIN_CHUNK),
            rln_identifier,
            provider,
            paid_floor,
            registry,
            endpoints_checked: AtomicBool::new(false),
            sources: Mutex::new(
                contracts
                    .into_iter()
                    .map(|contract| Source {
                        contract,
                        paid_warned: false,
                        ring: Ring::new(),
                        scanned: None,
                        last_success: None,
                        snapshot: None,
                        stale: false,
                    })
                    .collect(),
            ),
        }
    }

    /// The per-source gauges: distinct trusted roots and the degraded flag per kind, and the
    /// paid set's live leaf count (its anonymity set).
    fn publish(&self, sources: &[Source]) {
        let Some(registry) = &self.registry else {
            return;
        };
        let now = Instant::now();
        for kind in [Kind::Staked, Kind::Paid] {
            let of_kind: Vec<&Source> =
                sources.iter().filter(|s| s.contract.kind == kind).collect();
            if of_kind.is_empty() {
                continue;
            }
            let roots: HashSet<&String> = of_kind
                .iter()
                .filter(|s| {
                    s.last_success
                        .is_some_and(|at| now.duration_since(at) <= self.freshness)
                })
                .filter_map(|s| s.snapshot.as_ref())
                .flat_map(|snapshot| snapshot.roots.iter())
                .collect();
            registry.gauge(
                "shade_tree_gateway_trusted_roots",
                &[("source", kind.label())],
                roots.len() as f64,
            );
            registry.gauge(
                "shade_tree_gateway_root_source_degraded",
                &[("source", kind.label())],
                if of_kind.iter().any(|s| s.stale) {
                    1.0
                } else {
                    0.0
                },
            );
            if kind == Kind::Paid {
                if let Some(leaves) = of_kind
                    .iter()
                    .filter_map(|s| s.snapshot.as_ref())
                    .find_map(|s| s.leaves)
                {
                    registry.gauge("shade_tree_gateway_paid_access_leaves", &[], leaves as f64);
                }
            }
        }
    }

    pub(crate) fn contracts(&self) -> Vec<Contract> {
        self.sources
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|s| s.contract.clone())
            .collect()
    }

    /// The roots every source currently vouches for. A source past the freshness window
    /// contributes nothing: on-chain admission fails closed rather than serving stale roots.
    pub(crate) fn roots(&self) -> HashSet<String> {
        let now = Instant::now();
        self.sources
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|s| {
                s.last_success
                    .is_some_and(|at| now.duration_since(at) <= self.freshness)
            })
            .filter_map(|s| s.snapshot.as_ref())
            .flat_map(|snapshot| snapshot.roots.iter().cloned())
            .collect()
    }

    pub(crate) fn advert(&self) -> Advert {
        let sources = self.sources.lock().unwrap_or_else(|e| e.into_inner());
        match sources.first().and_then(|s| s.snapshot.as_ref()) {
            Some(snapshot) => Advert {
                block: Some(snapshot.block),
                leaves: snapshot.leaves,
            },
            None => Advert {
                block: None,
                leaves: None,
            },
        }
    }

    /// Once, before the first root read: ask every endpoint for its chain id, all at the same
    /// time. The client would ask each endpoint anyway before using it, but only the one it is
    /// about to use; asked up front, a backup endpoint on another chain is named in the startup
    /// log and not during the outage that first needs it. An endpoint that does not answer
    /// here is asked again when a read falls to it.
    async fn check_endpoints(&self) {
        let endpoints = self.rpc.endpoints();
        let Some(chain) = self.rpc.bound_chain() else {
            tracing::warn!(
                endpoints,
                "RPC endpoints are not bound to a chain: no deployment record names one and SHADE_TREE_CHAIN_ID is unset, so the roots are read from whichever chain the endpoints serve"
            );
            return;
        };
        let mut checks = Vec::with_capacity(endpoints);
        for index in 0..endpoints {
            let rpc = Arc::clone(&self.rpc);
            checks.push(tokio::spawn(async move { rpc.check_endpoint(index).await }));
        }
        let mut on_chain = 0_usize;
        for (index, check) in checks.into_iter().enumerate() {
            match check.await {
                Ok(Ok(())) => on_chain += 1,
                Ok(Err(e)) => tracing::debug!(endpoint = index, "RPC endpoint not usable yet: {e}"),
                Err(e) => {
                    tracing::debug!(endpoint = index, "RPC endpoint check did not finish: {e}")
                }
            }
        }
        if on_chain == endpoints {
            tracing::info!(
                chain,
                endpoints,
                "every RPC endpoint reports the chain this node is bound to"
            );
        } else {
            tracing::warn!(
                chain,
                endpoints,
                on_chain,
                "{} of {endpoints} RPC endpoints did not show chain {chain}, the one this node is bound to; they serve nothing until they do",
                endpoints - on_chain
            );
        }
    }

    /// Refresh every source once. Returns how many answered.
    pub(crate) async fn refresh(&self) -> usize {
        if !self.endpoints_checked.swap(true, Ordering::Relaxed) {
            self.check_endpoints().await;
        }
        let contracts = self.contracts();
        let mut healthy = 0;
        for (index, contract) in contracts.iter().enumerate() {
            let started = Instant::now();
            let scanned = {
                let mut sources = self.sources.lock().unwrap_or_else(|e| e.into_inner());
                sources[index].scanned.take()
            };
            let read = self.read(contract, scanned).await;
            let scan = match &read {
                Ok(_) if matches!(self.provider, Provider::Light(_)) => "proof",
                Ok(read) if read.incremental => "incremental",
                Ok(_) => "full",
                Err(_) => "unknown",
            };
            let result = if read.is_ok() { "ok" } else { "failed" };
            let took = started.elapsed();
            if let Some(registry) = &self.registry {
                registry.observe_with(
                    "shade_tree_gateway_root_refresh_seconds",
                    &[("result", result), ("scan", scan)],
                    took.as_secs_f64(),
                );
            }
            tracing::debug!(
                source = contract.kind.label(),
                result,
                scan,
                ms = took.as_millis() as u64,
                "admission root read"
            );
            match read {
                Ok(read) => {
                    healthy += 1;
                    self.record(index, read, started);
                }
                Err(e) => self.fail(index, &e, started),
            }
        }
        healthy
    }

    pub(crate) async fn poll(self: Arc<Self>) {
        loop {
            tokio::time::sleep(POLL_INTERVAL).await;
            self.refresh().await;
        }
    }

    fn record(&self, index: usize, read: Read, started: Instant) {
        let mut sources = self.sources.lock().unwrap_or_else(|e| e.into_inner());
        let source = &mut sources[index];
        let now = Instant::now();
        let stale_gap = source
            .last_success
            .is_some_and(|at| started.duration_since(at) > self.freshness);
        let invalidated = source.last_success.is_some() && read.finalized && !read.incremental;
        if stale_gap || invalidated {
            source.ring = Ring::new();
        }
        let mut roots = None;
        if !(stale_gap || invalidated) {
            for transition in &read.transitions {
                roots = Some(source.ring.push(transition.clone(), self.freshness, now));
            }
        }
        let roots =
            roots.unwrap_or_else(|| source.ring.push(read.root.clone(), self.freshness, now));
        let changed = source
            .snapshot
            .as_ref()
            .is_none_or(|s| s.roots != roots || s.block != read.block);
        if changed {
            tracing::info!(
                source = source.contract.kind.label(),
                block = read.block,
                leaves = read.leaves.map_or("unknown".to_string(), |n| n.to_string()),
                roots = roots.len(),
                "admission roots refreshed"
            );
        }
        source.snapshot = Some(Snapshot {
            roots,
            block: read.block,
            leaves: read.leaves,
        });
        source.scanned = read.scanned;
        if source.contract.kind == Kind::Paid {
            let first = source.last_success.is_none();
            match read.leaves {
                None if first => tracing::warn!(
                    contract = %source.contract.address,
                    "paid-access anonymity set: leafCount() unreadable"
                ),
                None => {}
                Some(leaves) if leaves < self.paid_floor => {
                    if first || !source.paid_warned {
                        tracing::warn!(
                            contract = %source.contract.address,
                            leaves,
                            floor = self.paid_floor,
                            "paid-access anonymity set: {leaves} leaves (floor K={}) -- BELOW the floor: paid members are thinly hidden among each other (still admitted; the floor is a warning, not a gate)",
                            self.paid_floor
                        );
                    }
                    source.paid_warned = true;
                }
                Some(leaves) => {
                    if first || source.paid_warned {
                        tracing::info!(
                            contract = %source.contract.address,
                            leaves,
                            floor = self.paid_floor,
                            "paid-access anonymity set: {leaves} leaves (floor K={})",
                            self.paid_floor
                        );
                    }
                    source.paid_warned = false;
                }
            }
        }
        source.last_success = Some(now);
        if source.stale {
            tracing::info!(
                source = source.contract.kind.label(),
                "root source recovered"
            );
        }
        source.stale = false;
        self.publish(&sources);
    }

    fn fail(&self, index: usize, error: &rpc::Error, started: Instant) {
        let mut sources = self.sources.lock().unwrap_or_else(|e| e.into_inner());
        let source = &mut sources[index];
        source.scanned = None;
        let within = source
            .last_success
            .is_some_and(|at| started.duration_since(at) <= self.freshness);
        if within {
            if let Some(snapshot) = source.snapshot.as_mut() {
                snapshot.roots.truncate(1);
            }
            if !source.stale {
                tracing::warn!(
                    source = source.contract.kind.label(),
                    "root source degraded; serving its last-known-good root: {error}"
                );
            }
        } else {
            tracing::warn!(
                source = source.contract.kind.label(),
                "root freshness window expired; rejecting on-chain admission from this source until it reads again: {error}"
            );
        }
        source.stale = true;
        self.publish(&sources);
    }

    async fn block_tag(&self) -> Result<String, rpc::Error> {
        if self.confirmations == 0 {
            return Ok("finalized".into());
        }
        let head = self
            .rpc
            .call("eth_getBlockByNumber", json!(["latest", false]))
            .await?;
        Ok(parse_hex(&head["number"])
            .map(|n| hex_block(n.saturating_sub(self.confirmations)))
            .unwrap_or_else(|| "latest".into()))
    }

    async fn read(
        &self,
        contract: &Contract,
        scanned: Option<(u64, Vec<Value>)>,
    ) -> Result<Read, rpc::Error> {
        let tag = self.block_tag().await?;
        let finalized = tag == "finalized";
        if let Provider::Light(light) = &self.provider {
            let proven = light.read(&self.rpc, &contract.address, &tag).await?;
            return Ok(Read {
                root: proven.root,
                transitions: Vec::new(),
                block: proven.block,
                leaves: None,
                finalized,
                incremental: false,
                scanned: None,
            });
        }
        let block = self
            .rpc
            .call("eth_getBlockByNumber", json!([tag, false]))
            .await?;
        let observed = parse_hex(&block["number"]).ok_or_else(|| rpc::Error::Transport {
            method: "eth_getBlockByNumber".into(),
            message: format!("{tag} returned no block number"),
        })?;
        let to_hex = hex_block(observed);
        let counters = self.counters(&contract.address, &to_hex).await?;
        let incremental = finalized && scanned.as_ref().is_some_and(|(to, _)| observed >= *to);
        let mut chunk = self.chunk;
        let mut previous: Option<(u64, Vec<Value>)> = if incremental { scanned } else { None };
        loop {
            let (logs, old_count) = match previous.take() {
                Some((to, mut old)) => {
                    let old_count = old.len();
                    if observed > to {
                        let mut fresh = self
                            .scan(&contract.address, to + 1, observed, &mut chunk)
                            .await?;
                        old.append(&mut fresh);
                    }
                    (old, old_count)
                }
                None => (
                    self.scan(&contract.address, contract.from_block, observed, &mut chunk)
                        .await?,
                    usize::MAX,
                ),
            };
            let outcome = reconstruct(&logs, self.rln_identifier).and_then(|set| match counters {
                Some((next_index, active))
                    if set.document.members.len() as u64 != next_index
                        || set.live_count as u64 != active =>
                {
                    Err(format!(
                        "incomplete member log: {} slots and {} live members replayed, but the contract reports nextIndex {next_index} and activeCount {active} at block {observed} (the RPC dropped logs)",
                        set.document.members.len(),
                        set.live_count
                    ))
                }
                _ => Ok(set),
            });
            match outcome {
                Ok(set) => {
                    let root = (set.live_count > 0).then(|| set.root.clone());
                    let mut transitions = Vec::new();
                    if old_count < logs.len() {
                        for end in old_count + 1..=logs.len() {
                            let step =
                                reconstruct(&logs[..end], self.rln_identifier).map_err(|e| {
                                    rpc::Error::Transport {
                                        method: "eth_getLogs".into(),
                                        message: e,
                                    }
                                })?;
                            transitions.push((step.live_count > 0).then_some(step.root));
                        }
                    }
                    return Ok(Read {
                        root,
                        transitions,
                        block: observed,
                        leaves: Some(set.live_count),
                        finalized,
                        incremental: old_count != usize::MAX,
                        scanned: finalized.then_some((observed, logs)),
                    });
                }
                Err(e) if is_incomplete(&e) && chunk > MIN_CHUNK => {
                    chunk = (chunk / 2).max(MIN_CHUNK);
                }
                Err(e) => {
                    return Err(rpc::Error::Transport {
                        method: "eth_getLogs".into(),
                        message: if is_incomplete(&e) {
                            format!("{e}; partial history even in {chunk}-block pages")
                        } else {
                            e
                        },
                    })
                }
            }
        }
    }

    /// `(nextIndex, activeCount)` at `block`, or `None` for a set without those views.
    async fn counters(&self, address: &str, block: &str) -> Result<Option<(u64, u64)>, rpc::Error> {
        let mut out = [0_u64; 2];
        for (slot, selector) in [NEXT_INDEX_SELECTOR, ACTIVE_COUNT_SELECTOR]
            .iter()
            .enumerate()
        {
            let word = match self
                .rpc
                .call(
                    "eth_call",
                    json!([{"to": address, "data": selector}, block]),
                )
                .await
            {
                Ok(Value::String(word)) => word,
                Ok(_) => return Ok(None),
                Err(e) if e.is_revert() => return Ok(None),
                Err(e) => return Err(e),
            };
            let raw = word.trim_start_matches("0x");
            if raw.len() != 64 {
                return Ok(None);
            }
            match u64::from_str_radix(raw.trim_start_matches('0'), 16) {
                Ok(value) => out[slot] = value,
                Err(_) if raw.bytes().all(|b| b == b'0') => out[slot] = 0,
                Err(_) => return Ok(None),
            }
        }
        Ok(Some((out[0], out[1])))
    }

    async fn scan(
        &self,
        address: &str,
        from: u64,
        to: u64,
        chunk: &mut u64,
    ) -> Result<Vec<Value>, rpc::Error> {
        let mut cursor = from;
        let mut logs = Vec::new();
        while cursor <= to {
            let end = to.min(cursor.saturating_add(*chunk - 1));
            let filter = json!({
                "address": address,
                "topics": [ALL_TOPICS],
                "fromBlock": hex_block(cursor),
                "toBlock": hex_block(end),
            });
            let page = self.rpc.call("eth_getLogs", json!([filter])).await;
            if let Some(registry) = &self.registry {
                let result = if page.is_ok() { "ok" } else { "failed" };
                registry.counter(
                    "shade_tree_gateway_root_log_pages_total",
                    &[("result", result)],
                );
            }
            match page {
                Ok(Value::Array(mut page)) => {
                    logs.append(&mut page);
                    cursor = end.saturating_add(1);
                }
                Ok(_) => {
                    return Err(rpc::Error::Transport {
                        method: "eth_getLogs".into(),
                        message: "returned a non-array result".into(),
                    })
                }
                Err(e) if range_error(&e.to_string()) && *chunk > MIN_CHUNK => {
                    *chunk = (*chunk / 2).max(MIN_CHUNK);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(logs)
    }
}

struct Read {
    root: Option<String>,
    transitions: Vec<Option<String>>,
    block: u64,
    leaves: Option<usize>,
    finalized: bool,
    incremental: bool,
    scanned: Option<(u64, Vec<Value>)>,
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use shadenet_rln::replay::REGISTERED;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const SET: &str = "0x00000000000000000000000000000000000000aa";

    /// A stub JSON-RPC endpoint on a loopback port. `answer` gives the `result` or `error`
    /// member for a method and its params; the returned list is every method the endpoint was
    /// asked, in order.
    pub(crate) async fn stub_rpc(
        answer: impl Fn(&str, &Value) -> Value + Send + Sync + 'static,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let asked = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&asked);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut raw = Vec::new();
                let mut chunk = [0_u8; 4096];
                // the body is one JSON object, so it has all arrived once it parses
                let request: Value = loop {
                    let Ok(n) = socket.read(&mut chunk).await else {
                        break Value::Null;
                    };
                    if n == 0 {
                        break Value::Null;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        if let Ok(request) = serde_json::from_slice::<Value>(&raw[at + 4..]) {
                            break request;
                        }
                    }
                };
                if request.is_null() {
                    continue;
                }
                let method = request["method"].as_str().unwrap_or("").to_string();
                let mut reply = answer(&method, &request["params"]);
                reply["jsonrpc"] = json!("2.0");
                reply["id"] = request["id"].clone();
                log.lock().unwrap().push(method);
                let body = reply.to_string();
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(format!("{head}{body}").as_bytes()).await;
            }
        });
        (url, asked)
    }

    pub(crate) fn asked(log: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
        log.lock().unwrap().clone()
    }

    /// An endpoint on chain `chain_id` (the raw `eth_chainId` result) serving a staked set with
    /// one live member at block 16.
    fn one_member_set(
        chain_id: &'static str,
    ) -> impl Fn(&str, &Value) -> Value + Send + Sync + 'static {
        move |method, _| match method {
            "eth_chainId" => json!({ "result": chain_id }),
            "eth_getBlockByNumber" => json!({ "result": { "number": "0x10" } }),
            "eth_call" => json!({ "result": format!("0x{:064x}", 1) }),
            "eth_getLogs" => json!({ "result": [{
                "blockNumber": "0x1",
                "logIndex": "0x0",
                "topics": [REGISTERED[0], format!("0x{:064x}", 111)],
            }] }),
            _ => json!({ "error": { "code": -32601, "message": "method not found" } }),
        }
    }

    fn reader(urls: Vec<String>, chain: Option<u64>) -> ChainSource {
        let rpc = Rpc::new(urls, Duration::from_secs(5), 0, None)
            .expect("urls")
            .bind_chain(chain);
        ChainSource::new(
            Arc::new(rpc),
            vec![Contract {
                address: SET.into(),
                kind: Kind::Staked,
                from_block: 0,
            }],
            Duration::from_secs(60),
            0,
            1_000,
            1,
            Provider::Node,
            8,
            None,
        )
    }

    #[tokio::test]
    async fn the_root_reader_takes_nothing_from_an_endpoint_on_another_chain() {
        // the record names chain 1; the only endpoint serves the same set from Sepolia
        let (sepolia, sepolia_log) = stub_rpc(one_member_set("0xaa36a7")).await;
        let source = reader(vec![sepolia], Some(1));
        assert_eq!(source.refresh().await, 0, "no source reads");
        assert_eq!(source.refresh().await, 0);
        assert!(source.roots().is_empty(), "no root from the other chain");
        assert!(source.advert().block.is_none());
        assert_eq!(
            asked(&sepolia_log),
            ["eth_chainId"],
            "asked for its chain once, and never for a block, a counter or a log"
        );

        // the same endpoint with no chain named reads as it always did
        let (unbound, unbound_log) = stub_rpc(one_member_set("0xaa36a7")).await;
        let source = reader(vec![unbound], None);
        assert_eq!(source.refresh().await, 1);
        assert_eq!(source.roots().len(), 1);
        assert!(!asked(&unbound_log).contains(&"eth_chainId".to_string()));
    }

    #[tokio::test]
    async fn a_window_refused_with_the_cap_in_the_errors_data_is_paged_smaller() {
        // Tenderly's public gateway, measured 2026-12-20: a wide eth_getLogs is answered
        // `invalid params`, and the block-range cap is named only in the error's data.
        let capped = |method: &str, params: &Value| match method {
            "eth_getBlockByNumber" => json!({ "result": { "number": "0x1000" } }),
            "eth_call" => json!({ "result": format!("0x{:064x}", 1) }),
            "eth_getLogs" => {
                let from = parse_hex(&params[0]["fromBlock"]).unwrap_or(0);
                let to = parse_hex(&params[0]["toBlock"]).unwrap_or(0);
                if to - from + 1 > 140 {
                    json!({ "error": {
                        "code": -32602,
                        "message": "invalid params",
                        "data": "Block range too large: maximum 140 blocks without an access key. Try [0x0, 0x8b], or use an access key for larger ranges.",
                    } })
                } else if from <= 1 {
                    json!({ "result": [{
                        "blockNumber": "0x1",
                        "logIndex": "0x0",
                        "topics": [REGISTERED[0], format!("0x{:064x}", 111)],
                    }] })
                } else {
                    json!({ "result": [] })
                }
            }
            _ => json!({ "error": { "code": -32601, "message": "method not found" } }),
        };
        let (url, log) = stub_rpc(capped).await;
        let source = reader(vec![url], None);
        assert_eq!(
            source.refresh().await,
            1,
            "the read completes in smaller pages"
        );
        assert_eq!(source.roots().len(), 1);
        assert_eq!(source.advert().leaves, Some(1));
        let pages = asked(&log)
            .iter()
            .filter(|method| method.as_str() == "eth_getLogs")
            .count();
        // 1,000 -> 500 -> 250 -> 125 blocks: three refusals, then 4,097 blocks in 125-block pages
        assert_eq!(pages, 3 + 33, "{:?}", asked(&log));
    }

    #[tokio::test]
    async fn the_root_reader_checks_every_endpoint_before_its_first_read() {
        let (sepolia, sepolia_log) = stub_rpc(one_member_set("0xaa36a7")).await;
        let (mainnet, mainnet_log) = stub_rpc(one_member_set("0x1")).await;
        // the endpoint in use is the last one: the two before it are refused or down
        let down = "http://127.0.0.1:1".to_string();
        let source = reader(vec![sepolia, down, mainnet], Some(1));
        assert_eq!(source.refresh().await, 1);
        assert_eq!(source.refresh().await, 1);
        assert_eq!(source.roots().len(), 1);
        assert_eq!(source.advert().block, Some(16));
        assert_eq!(source.advert().leaves, Some(1));
        assert_eq!(asked(&sepolia_log), ["eth_chainId"]);
        let mainnet_asked = asked(&mainnet_log);
        assert_eq!(mainnet_asked[0], "eth_chainId", "{mainnet_asked:?}");
        assert_eq!(
            mainnet_asked
                .iter()
                .filter(|method| method.as_str() == "eth_chainId")
                .count(),
            1,
            "{mainnet_asked:?}"
        );
        assert!(
            mainnet_asked.contains(&"eth_getLogs".to_string()),
            "{mainnet_asked:?}"
        );
    }

    #[tokio::test]
    async fn a_backup_endpoint_is_asked_for_its_chain_before_any_read_falls_to_it() {
        // the endpoint in use is on the record's chain and never fails, so no read falls over
        // to the two behind it; they are asked for their chain all the same, at startup
        let (mainnet, mainnet_log) = stub_rpc(one_member_set("0x1")).await;
        let (sepolia, sepolia_log) = stub_rpc(one_member_set("0xaa36a7")).await;
        let (spare, spare_log) = stub_rpc(one_member_set("0x1")).await;
        let source = reader(vec![mainnet, sepolia, spare], Some(1));
        assert_eq!(source.refresh().await, 1);
        assert_eq!(asked(&sepolia_log), ["eth_chainId"]);
        assert_eq!(asked(&spare_log), ["eth_chainId"]);
        assert_eq!(source.refresh().await, 1);
        assert_eq!(asked(&sepolia_log), ["eth_chainId"], "asked once");
        assert_eq!(asked(&spare_log), ["eth_chainId"], "asked once");
        let mainnet_asked = asked(&mainnet_log);
        assert_eq!(mainnet_asked[0], "eth_chainId", "{mainnet_asked:?}");
        assert!(
            mainnet_asked.contains(&"eth_getLogs".to_string()),
            "{mainnet_asked:?}"
        );
    }

    #[test]
    fn the_ring_keeps_superseded_roots_for_the_freshness_window() {
        let mut ring = Ring::new();
        let fresh = Duration::from_millis(50);
        let t0 = Instant::now();
        assert_eq!(ring.push(Some("a".into()), fresh, t0), ["a"]);
        assert_eq!(ring.push(Some("a".into()), fresh, t0), ["a"]);
        assert_eq!(
            ring.push(Some("b".into()), fresh, t0 + Duration::from_millis(10)),
            ["b", "a"]
        );
        assert_eq!(
            ring.push(Some("c".into()), fresh, t0 + Duration::from_millis(20)),
            ["c", "b", "a"]
        );
        assert_eq!(
            ring.push(Some("c".into()), fresh, t0 + Duration::from_millis(61)),
            ["c", "b"],
            "a retired at t0+10 is older than the window"
        );
        assert_eq!(
            ring.push(None, fresh, t0 + Duration::from_millis(62)),
            ["c", "b"],
            "an empty set retires the current root but names no new one"
        );
    }

    #[test]
    fn the_paid_floor_warns_while_the_set_is_thin_and_clears_once_it_grows() {
        let rpc = Rpc::new(
            vec!["http://127.0.0.1:1".into()],
            Duration::from_secs(1),
            0,
            None,
        )
        .expect("one url");
        let source = ChainSource::new(
            Arc::new(rpc),
            vec![Contract {
                address: "0x00000000000000000000000000000000000000aa".into(),
                kind: Kind::Paid,
                from_block: 0,
            }],
            Duration::from_secs(60),
            0,
            1_000,
            1,
            Provider::Node,
            8,
            None,
        );
        let read = |leaves| Read {
            root: Some("1".into()),
            transitions: Vec::new(),
            block: 1,
            leaves,
            finalized: true,
            incremental: false,
            scanned: None,
        };
        let warned = || source.sources.lock().unwrap()[0].paid_warned;
        source.record(0, read(Some(3)), Instant::now());
        assert!(warned(), "three leaves are below the floor of eight");
        source.record(0, read(Some(8)), Instant::now());
        assert!(!warned(), "eight leaves meet the floor");
        source.record(0, read(None), Instant::now());
        assert!(!warned(), "an unreadable count neither warns nor clears");
    }
}

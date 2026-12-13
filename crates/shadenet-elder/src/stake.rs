//! The stake verifier (`packages/node/lib/gateway-registry.mjs`): is this operator address
//! staked in `GatewayRegistry` right now? On chain through `eth_call isStaked(address)`, over
//! the configured RPC list with failover to the next endpoint when one is down, at
//! `latest` or at head minus the configured confirmations, with a short cache so a heartbeat
//! storm is cheap; or the chainless mock for development.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use shadenet::eth::{calldata, Address, Token};
use shadenet_service::metrics::Registry;
use shadenet_service::rpc::{self, Rpc};

use crate::config::StakeSource;

const RPC_TIMEOUT: Duration = Duration::from_secs(15);
// Bound how far a stalled backup can roll admission back, including confirmation depth.
pub(crate) const MAX_STAKE_BLOCK_AGE_SECS: u64 = 300;
// How far a header may lead the Elder's clock: the skew a live announce may have
// (`registry::LIVE_SKEW`), so a clock that announces accept still reads a current head.
const MAX_HEADER_LEAD_SECS: u64 = crate::registry::LIVE_SKEW;
// The deepest confirmation depth whose block can be inside the age limit at 12 s Ethereum
// slots, with one slot left for the age of the head itself: 300 / 12 - 1 = 24.
pub(crate) const MAX_CONFIRMATIONS: u64 = MAX_STAKE_BLOCK_AGE_SECS / 12 - 1;

fn fresh(stamp: u64, now: u64) -> bool {
    stamp <= now.saturating_add(MAX_HEADER_LEAD_SECS)
        && now.saturating_sub(stamp) <= MAX_STAKE_BLOCK_AGE_SECS
}

/// Why one endpoint's stake read was not taken as a verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Drop {
    Unreachable,
    WrongChain,
    BadHeader,
    Stale,
    Future,
    BadAnswer,
}

impl Drop {
    fn label(self) -> &'static str {
        match self {
            Self::Unreachable => "RPC call failed",
            Self::WrongChain => "another chain",
            Self::BadHeader => "unusable header",
            Self::Stale => "stale header",
            Self::Future => "header ahead of the clock",
            Self::BadAnswer => "unusable isStaked answer",
        }
    }
}

pub(crate) struct Onchain {
    providers: Vec<Rpc>,
    metrics: Arc<Registry>,
    sticky: std::sync::atomic::AtomicUsize,
    /// The last reason each endpoint was dropped, so a failing endpoint logs once per change.
    dropped: Mutex<Vec<Option<Drop>>>,
    chain_id: u64,
    contract: String,
    confirmations: u64,
    cache_for: Duration,
    cache: Mutex<HashMap<String, (bool, Instant)>>,
}

pub(crate) struct Mock {
    allowlist: Option<Vec<String>>,
}

pub(crate) enum Verifier {
    Onchain(Onchain),
    Mock(Mock),
}

impl Verifier {
    pub(crate) fn new(source: &StakeSource, metrics: Arc<Registry>) -> Result<Self, String> {
        Ok(match source {
            StakeSource::Onchain {
                registry,
                rpc_urls,
                chain_id,
                confirmations,
                cache,
                ..
            } => Self::Onchain(Onchain {
                providers: rpc_urls
                    .iter()
                    .map(|url| Rpc::new(vec![url.clone()], RPC_TIMEOUT, 0, None))
                    .collect::<Result<_, _>>()?,
                metrics,
                sticky: 0.into(),
                dropped: Mutex::new(vec![None; rpc_urls.len()]),
                chain_id: *chain_id,
                contract: registry.clone(),
                confirmations: *confirmations,
                cache_for: *cache,
                cache: Mutex::new(HashMap::new()),
            }),
            StakeSource::Mock { allowlist } => Self::Mock(Mock {
                allowlist: allowlist.clone(),
            }),
        })
    }

    /// What the ready line reports.
    pub(crate) fn mode(&self) -> String {
        match self {
            Self::Onchain(_) => "onchain".into(),
            Self::Mock(Mock { allowlist: None }) => "mock:open".into(),
            Self::Mock(Mock {
                allowlist: Some(list),
            }) => format!("mock:allowlist({})", list.len()),
        }
    }

    /// Whether `operator` holds a live bond; an unreachable chain is an error, never a verdict.
    pub(crate) async fn is_staked(&self, operator: &str) -> Result<bool, String> {
        let key = operator.to_ascii_lowercase();
        match self {
            Self::Mock(mock) => Ok(mock
                .allowlist
                .as_ref()
                .is_none_or(|list| list.contains(&key))),
            Self::Onchain(chain) => chain.is_staked(&key).await,
        }
    }
}

impl Onchain {
    async fn is_staked(&self, operator: &str) -> Result<bool, String> {
        let now = Instant::now();
        if let Some((value, at)) = self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(operator)
        {
            if now.duration_since(*at) < self.cache_for {
                return Ok(*value);
            }
        }
        let address: Address = operator.parse().map_err(|e| format!("bad address: {e}"))?;
        let data = format!(
            "0x{}",
            hex::encode(calldata("isStaked(address)", &[Token::Address(address)]))
        );
        let start = self.sticky.load(std::sync::atomic::Ordering::Relaxed);
        for step in 0..self.providers.len() {
            let i = (start + step) % self.providers.len();
            match self.read(i, &data).await {
                Ok(value) => {
                    self.dropped.lock().unwrap_or_else(|e| e.into_inner())[i] = None;
                    if self.sticky.swap(i, std::sync::atomic::Ordering::Relaxed) != i {
                        tracing::warn!(
                            endpoint = i,
                            origin = %self.providers[i].primary_origin(),
                            "stake RPC now answered by endpoint {i} ({})",
                            self.providers[i].primary_origin()
                        );
                    }
                    self.cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(operator.to_string(), (value, now));
                    return Ok(value);
                }
                Err(reason) => self.dropped(i, reason),
            }
        }
        Err("no usable stake provider".into())
    }

    /// Count a dropped read under the endpoint's real list index (each endpoint is its own
    /// one-URL client, so the shared client never sees a failover), and log the reason when it
    /// changes so a down endpoint does not log once per announce.
    fn dropped(&self, index: usize, reason: Drop) {
        let label = index.to_string();
        self.metrics
            .counter("shade_tree_rpc_failovers_total", &[("endpoint", &label)]);
        let changed = {
            let mut last = self.dropped.lock().unwrap_or_else(|e| e.into_inner());
            last[index].replace(reason) != Some(reason)
        };
        if changed {
            if reason == Drop::WrongChain {
                self.metrics.counter(
                    "shade_tree_rpc_wrong_chain_endpoints_total",
                    &[("endpoint", &label)],
                );
            }
            tracing::warn!(
                endpoint = index,
                origin = %self.providers[index].primary_origin(),
                reason = reason.label(),
                "stake RPC endpoint {index} dropped: {}",
                reason.label()
            );
        }
    }

    async fn read(&self, index: usize, data: &str) -> Result<bool, Drop> {
        let provider = &self.providers[index];
        // the error carries the provider's bounded message and the origin, never the URL
        let call = |method: &'static str, params| async move {
            provider.call(method, params).await.map_err(|e| {
                tracing::debug!(endpoint = index, "stake RPC call failed: {e}");
                Drop::Unreachable
            })
        };
        let chain = call("eth_chainId", json!([])).await?;
        if rpc::quantity(&chain).ok_or(Drop::BadHeader)? != self.chain_id {
            return Err(Drop::WrongChain);
        }
        let head = call("eth_blockNumber", json!([])).await?;
        let head = rpc::quantity(&head).ok_or(Drop::BadHeader)?;
        let block = head
            .checked_sub(self.confirmations)
            .ok_or(Drop::BadHeader)?;
        let tag = format!("0x{block:x}");
        let header = call("eth_getBlockByNumber", json!([tag.clone(), false])).await?;
        let stamp = rpc::quantity(&header["timestamp"]).ok_or(Drop::BadHeader)?;
        if rpc::quantity(&header["number"]) != Some(block) {
            return Err(Drop::BadHeader);
        }
        let now = shadenet_service::clock::now_secs();
        if !fresh(stamp, now) {
            if stamp > now {
                return Err(Drop::Future);
            }
            if self.confirmations > 0 {
                self.explain_age(provider, index, head, now - stamp, now)
                    .await;
            }
            return Err(Drop::Stale);
        }
        let result = call(
            "eth_call",
            json!([{ "to": self.contract, "data": data }, tag]),
        )
        .await?;
        abi_bool(&result).ok_or(Drop::BadAnswer)
    }

    /// The block at head minus the confirmation depth was too old. If the head itself is
    /// fresh, the depth is what rules every read out, so say so with the numbers.
    async fn explain_age(&self, provider: &Rpc, index: usize, head: u64, age: u64, now: u64) {
        let head_stamp = provider
            .call(
                "eth_getBlockByNumber",
                json!([format!("0x{head:x}"), false]),
            )
            .await
            .ok()
            .and_then(|header| rpc::quantity(&header["timestamp"]));
        if head_stamp.is_some_and(|stamp| fresh(stamp, now)) {
            tracing::error!(
                endpoint = index,
                confirmations = self.confirmations,
                "stake read dropped: the block at confirmation depth {} is {age}s old, over the {MAX_STAKE_BLOCK_AGE_SECS}s limit, while the head is fresh; lower SHADE_TREE_CONFIRMATIONS",
                self.confirmations
            );
        }
    }
}

fn abi_bool(result: &Value) -> Option<bool> {
    let word = result.as_str()?.strip_prefix("0x")?.as_bytes();
    if word.len() != 64 || word[..63].iter().any(|&b| b != b'0') {
        return None;
    }
    match word[63] {
        b'0' => Some(false),
        b'1' => Some(true),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_freshness_allows_the_announce_clock_skew() {
        // an Elder whose clock runs 15 s slow sees the head 15 s in the future
        assert!(fresh(1015, 1000));
        assert!(fresh(1000 + MAX_HEADER_LEAD_SECS, 1000));
        assert!(!fresh(1001 + MAX_HEADER_LEAD_SECS, 1000));
        assert!(fresh(1000 - MAX_STAKE_BLOCK_AGE_SECS, 1000));
        assert!(!fresh(999 - MAX_STAKE_BLOCK_AGE_SECS, 1000));
        assert_eq!(MAX_CONFIRMATIONS, 24);
    }

    #[test]
    fn only_canonical_abi_booleans_are_verdicts() {
        for n in [0, 1] {
            assert_eq!(abi_bool(&json!(format!("0x{n:064x}"))), Some(n == 1));
        }
        for raw in ["0x", "0x1", "0x01", "bad"] {
            assert_eq!(abi_bool(&json!(raw)), None);
        }
    }

    #[tokio::test]
    async fn the_mock_is_open_or_an_allowlist() {
        let open = Verifier::Mock(Mock { allowlist: None });
        assert!(open.is_staked("0xABC").await.unwrap());
        assert_eq!(open.mode(), "mock:open");
        let listed = Verifier::Mock(Mock {
            allowlist: Some(vec!["0xabc".into()]),
        });
        assert!(listed.is_staked("0xABC").await.unwrap());
        assert!(!listed.is_staked("0xdef").await.unwrap());
        assert_eq!(listed.mode(), "mock:allowlist(1)");
    }

    /// A one-URL stake endpoint on `chain` whose header is `lead` seconds from now (negative:
    /// in the past).
    async fn endpoint(
        chain: &'static str,
        lead: i64,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = vec![0_u8; 8192];
                let n = socket.read(&mut buf).await.unwrap();
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                let result = if text.contains("eth_chainId") {
                    json!(chain)
                } else if text.contains("eth_blockNumber") {
                    json!("0x20")
                } else if text.contains("eth_getBlockByNumber") {
                    json!({"number":"0x20", "timestamp":format!("0x{:x}", shadenet_service::clock::now_secs().saturating_add_signed(lead))})
                } else {
                    assert!(text.contains("eth_call"), "{text}");
                    assert!(text.contains(&format!(
                        "0x{}",
                        hex::encode(shadenet::eth::selector("isStaked(address)"))
                    )));
                    seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    json!(format!("0x{:064x}", 1))
                };
                let body = json!({"jsonrpc":"2.0", "id":1,"result":result}).to_string();
                let reply = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                socket.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        (format!("http://{addr}"), calls)
    }

    #[tokio::test]
    async fn the_chain_read_is_an_eth_call_cached_per_operator() {
        let (wrong, _) = endpoint("0x2", 0).await;
        let (stale, _) = endpoint("0x1", -400).await;
        let (future, _) = endpoint("0x1", 3600).await;
        // a header a few seconds ahead of this clock is still a verdict
        let (healthy, calls) = endpoint("0x1", 5).await;
        let registry = Arc::new(Registry::new(
            "elder",
            "0",
            "0",
            crate::metrics::DEFINITIONS,
        ));
        let verifier = Verifier::new(
            &StakeSource::Onchain {
                registry: "0x94eced0c1c7a8793a5c901c8c1995c8e7039a868".into(),
                rpc_urls: vec![wrong, stale, future, healthy],
                rpc_source: "the default".into(),
                chain_id: 1,
                confirmations: 0,
                cache: Duration::from_secs(60),
            },
            registry.clone(),
        )
        .unwrap();
        let operator = "0x7564105E977516C53bE337314c7E53838967bDaC";
        assert!(verifier.is_staked(operator).await.unwrap());
        assert!(verifier.is_staked(operator).await.unwrap());
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "the second read is cached"
        );
        let metrics = registry.render();
        // every dropped endpoint is counted under its own list index, the answering one is not
        for i in [0, 1, 2] {
            assert!(
                metrics.contains(&format!(
                    r#"shade_tree_rpc_failovers_total{{endpoint="{i}"}} 1"#
                )),
                "{metrics}"
            );
        }
        assert!(!metrics.contains(r#"endpoint="3""#), "{metrics}");
        assert!(
            metrics.contains(r#"shade_tree_rpc_wrong_chain_endpoints_total{endpoint="0"} 1"#),
            "{metrics}"
        );
        assert!(
            !metrics.contains(r#"shade_tree_rpc_wrong_chain_endpoints_total{endpoint="1"}"#),
            "{metrics}"
        );
        let Verifier::Onchain(chain) = &verifier else {
            unreachable!()
        };
        assert_eq!(
            chain.sticky.load(std::sync::atomic::Ordering::Relaxed),
            3,
            "the answering endpoint is remembered"
        );
        assert_eq!(
            *chain.dropped.lock().unwrap(),
            [
                Some(Drop::WrongChain),
                Some(Drop::Stale),
                Some(Drop::Future),
                None
            ]
        );
        assert!(verifier.is_staked("nope").await.is_err());
    }
}

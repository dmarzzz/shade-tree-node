//! A client bound to one chain. A deployment record names the chain its contracts live on; an
//! RPC endpoint is only a URL, and nothing in a block, a log page or an `eth_call` answer says
//! which chain it came from. A bound client asks each endpoint for `eth_chainId` before it sends
//! that endpoint anything else. An endpoint that reports another chain is refused for the life
//! of the process: no read is taken from it and no transaction is handed to it, and the caller
//! fails over to the next endpoint. An endpoint that gives no chain id stays unproven: it serves
//! nothing, and it is asked again the next time it is tried.

use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};

use super::{origin, Error, Rpc};

/// What a bound client holds: the chain, and for each endpoint the chain id it reported (0
/// until it has reported one; no chain has id 0).
pub(super) struct Binding {
    expected: u64,
    reported: Vec<AtomicU64>,
}

/// A chain id as `eth_chainId` returns it: a `0x` hex quantity, not zero, within 64 bits.
/// Anything else is no answer. A sign, a decimal string or a JSON number is not read leniently:
/// a value this code misread would bind the node to a chain nobody named.
fn reported_id(value: &Value) -> Option<u64> {
    let digits = value.as_str()?.strip_prefix("0x")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(digits, 16).ok().filter(|id| *id != 0)
}

/// A JSON-RPC error to `eth_chainId` says nothing about the chain, so it is a failure of that
/// endpoint and the caller moves to the next one. Left as an answer, `call` would return it at
/// once, as it does a revert, and never try the endpoints behind it.
fn unread(error: Error) -> Error {
    match error {
        Error::Answer { message, .. } => Error::Transport {
            method: "eth_chainId".into(),
            message: format!("no chain id: {message}"),
        },
        other => other,
    }
}

impl Rpc {
    /// Bind the client to `chain_id`. `None` (or 0, which names no chain) leaves it unbound:
    /// every endpoint is used as it was before.
    #[must_use]
    pub fn bind_chain(mut self, chain_id: Option<u64>) -> Self {
        let endpoints = self.urls.len();
        self.chain = chain_id.filter(|id| *id != 0).map(|expected| Binding {
            expected,
            reported: (0..endpoints).map(|_| AtomicU64::new(0)).collect(),
        });
        self
    }

    /// The chain this client is bound to.
    pub fn bound_chain(&self) -> Option<u64> {
        self.chain.as_ref().map(|binding| binding.expected)
    }

    /// How many endpoints the client holds.
    pub fn endpoints(&self) -> usize {
        self.urls.len()
    }

    /// Whether endpoint `index` has reported another chain than the bound one. It serves nothing
    /// until restart, so `call` does not count it as an endpoint left to try. An endpoint that
    /// has not answered yet is not refused, and an unbound client refuses none.
    pub(super) fn refused(&self, index: usize) -> bool {
        self.chain.as_ref().is_some_and(|binding| {
            binding.reported.get(index).is_some_and(|slot| {
                let reported = slot.load(Ordering::Relaxed);
                reported != 0 && reported != binding.expected
            })
        })
    }

    /// Whether endpoint `index` has shown the bound chain, asking it now if it has not answered
    /// before. For a caller that wants every endpoint looked at up front; `call` checks the
    /// endpoint it is about to use on its own.
    pub async fn check_endpoint(&self, index: usize) -> Result<(), Error> {
        self.admit(index, 0).await
    }

    /// `Ok` when the client is unbound or endpoint `index` reported the bound chain. The first
    /// chain id an endpoint reports is kept, so each endpoint is asked once.
    pub(super) async fn admit(&self, index: usize, retries: u64) -> Result<(), Error> {
        let Some(binding) = &self.chain else {
            return Ok(());
        };
        let refusal = |message: String| Error::Transport {
            method: "eth_chainId".into(),
            message,
        };
        let (Some(slot), Some(url)) = (binding.reported.get(index), self.urls.get(index)) else {
            return Err(refusal(format!("no RPC endpoint {index}")));
        };
        let mut reported = slot.load(Ordering::Relaxed);
        if reported == 0 {
            let answer = self
                .call_one(url, "eth_chainId", json!([]), retries)
                .await
                .map_err(unread)?;
            let id = reported_id(&answer)
                .ok_or_else(|| refusal(format!("RPC endpoint {index} returned no chain id")))?;
            // the first answer stands, so two callers racing on a fresh endpoint agree
            reported = match slot.compare_exchange(0, id, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => {
                    if id != binding.expected {
                        // the URL's origin goes to the log only; the error and the metric
                        // carry the list index, as the failover counter does
                        tracing::error!(
                            endpoint = index,
                            origin = %origin(url),
                            reported = id,
                            expected = binding.expected,
                            "RPC endpoint refused: it is on another chain than the one this node is bound to"
                        );
                        if let Some(registry) = &self.registry {
                            registry.counter(
                                "shade_tree_rpc_wrong_chain_endpoints_total",
                                &[("endpoint", &index.to_string())],
                            );
                        }
                    }
                    id
                }
                Err(first) => first,
            };
        }
        if reported == binding.expected {
            Ok(())
        } else {
            Err(refusal(format!(
                "RPC endpoint {index} is on chain {reported}, not chain {}; it is refused",
                binding.expected
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::metrics::Registry;

    const WRONG_CHAIN: &str = "shade_tree_rpc_wrong_chain_endpoints_total";

    /// A stub JSON-RPC endpoint on a loopback port. `answer` gives the `result` or `error`
    /// member for a method, or an `http` member with the status line to answer with in place of
    /// `200 OK`; the returned list is every method the endpoint was asked, in order.
    async fn stub(
        answer: impl Fn(&str) -> Value + Send + Sync + 'static,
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
                let mut reply = answer(&method);
                let status = reply["http"].as_str().unwrap_or("200 OK").to_string();
                reply["jsonrpc"] = json!("2.0");
                reply["id"] = request["id"].clone();
                log.lock().unwrap().push(method);
                let body = reply.to_string();
                let head = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(format!("{head}{body}").as_bytes()).await;
            }
        });
        (url, asked)
    }

    /// An endpoint on chain `id` (the raw `eth_chainId` result) that answers every other method.
    fn on_chain(id: &'static str) -> impl Fn(&str) -> Value + Send + Sync + 'static {
        move |method| {
            if method == "eth_chainId" {
                json!({ "result": id })
            } else {
                json!({ "result": "0x10" })
            }
        }
    }

    fn client(urls: Vec<String>, registry: Option<Arc<Registry>>) -> Rpc {
        Rpc::new(urls, Duration::from_secs(5), 0, registry).unwrap()
    }

    fn asked(log: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
        log.lock().unwrap().clone()
    }

    #[test]
    fn only_a_nonzero_hex_quantity_is_a_chain_id() {
        assert_eq!(reported_id(&json!("0x1")), Some(1));
        assert_eq!(reported_id(&json!("0xaa36a7")), Some(11_155_111));
        assert_eq!(reported_id(&json!("0xAA36A7")), Some(11_155_111));
        assert_eq!(reported_id(&json!("0x01")), Some(1));
        assert_eq!(reported_id(&json!("0xffffffffffffffff")), Some(u64::MAX));
        for hostile in [
            json!("0x"),
            json!("0x0"),
            json!("0x0000"),
            json!(""),
            json!("1"),
            json!("11155111"),
            json!("0X1"),
            json!("+0x1"),
            json!("0x+1"),
            json!("0x-1"),
            json!("0x1g"),
            json!(" 0x1"),
            json!("0x1 "),
            json!("0x1\n"),
            json!("0x10000000000000000"),
            json!(1),
            json!(1.0),
            json!(true),
            json!(null),
            json!(["0x1"]),
            json!({ "chainId": "0x1" }),
        ] {
            assert_eq!(reported_id(&hostile), None, "{hostile}");
        }
    }

    #[tokio::test]
    async fn an_unbound_client_asks_no_endpoint_for_its_chain() {
        let (url, log) = stub(on_chain("0xaa36a7")).await;
        for rpc in [
            client(vec![url.clone()], None),
            client(vec![url.clone()], None).bind_chain(None),
            client(vec![url.clone()], None).bind_chain(Some(0)),
        ] {
            assert_eq!(rpc.bound_chain(), None);
            assert_eq!(rpc.endpoints(), 1);
            assert!(rpc.check_endpoint(0).await.is_ok());
            assert_eq!(
                rpc.call("eth_blockNumber", json!([])).await.unwrap(),
                json!("0x10")
            );
        }
        assert_eq!(asked(&log), ["eth_blockNumber"; 3]);
    }

    #[tokio::test]
    async fn an_endpoint_on_another_chain_is_refused_before_it_is_sent_a_read() {
        let registry = Arc::new(Registry::new("node", "0.0.0", "test", &[]));
        let (wrong, wrong_log) = stub(on_chain("0xaa36a7")).await;
        let rpc = client(vec![wrong], Some(Arc::clone(&registry))).bind_chain(Some(1));
        assert_eq!(rpc.bound_chain(), Some(1));
        for _ in 0..3 {
            let error = rpc.call("eth_getLogs", json!([{}])).await.unwrap_err();
            assert!(
                matches!(error, Error::AllFailed { count: 1, .. }),
                "{error:?}"
            );
            assert!(
                error
                    .to_string()
                    .contains("RPC endpoint 0 is on chain 11155111, not chain 1"),
                "{error}"
            );
            assert!(!error.to_string().contains("127.0.0.1"), "{error}");
        }
        assert!(rpc.check_endpoint(0).await.is_err());
        // asked for its chain once, and never sent the read
        assert_eq!(asked(&wrong_log), ["eth_chainId"]);
        let refused = registry.values(WRONG_CHAIN);
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].label("endpoint"), Some("0"));
        assert_eq!(refused[0].value, 1.0);
        assert!(
            rpc.check_endpoint(1).await.is_err(),
            "there is no endpoint 1"
        );
    }

    #[tokio::test]
    async fn a_call_fails_over_from_a_refused_endpoint_to_one_on_the_bound_chain() {
        let registry = Arc::new(Registry::new("node", "0.0.0", "test", &[]));
        let (wrong, wrong_log) = stub(on_chain("0xaa36a7")).await;
        let (right, right_log) = stub(on_chain("0x1")).await;
        let rpc = client(vec![wrong, right], Some(Arc::clone(&registry))).bind_chain(Some(1));
        for _ in 0..2 {
            assert_eq!(
                rpc.call("eth_getLogs", json!([{}])).await.unwrap(),
                json!("0x10")
            );
        }
        assert_eq!(asked(&wrong_log), ["eth_chainId"]);
        assert_eq!(
            asked(&right_log),
            ["eth_chainId", "eth_getLogs", "eth_getLogs"],
            "the endpoint on the bound chain is asked for its chain once"
        );
        assert_eq!(registry.values(WRONG_CHAIN).len(), 1);
        assert_eq!(
            registry.values("shade_tree_rpc_failovers_total")[0].label("endpoint"),
            Some("0"),
            "a refusal is a failover like any other"
        );
        assert!(rpc.check_endpoint(0).await.is_err());
        assert!(rpc.check_endpoint(1).await.is_ok());
    }

    #[tokio::test]
    async fn a_throttle_is_waited_out_when_every_endpoint_after_it_is_refused() {
        // the endpoint on the bound chain answers its first read with HTTP 429, and the only
        // endpoint behind it is refused for its chain: there is nowhere to fail over to, so the
        // throttle is waited out here as it is on the last endpoint of any list
        let reads = AtomicUsize::new(0);
        let (right, right_log) = stub(move |method| {
            if method == "eth_chainId" {
                json!({ "result": "0x1" })
            } else if reads.fetch_add(1, Ordering::Relaxed) == 0 {
                json!({ "http": "429 Too Many Requests" })
            } else {
                json!({ "result": "0x10" })
            }
        })
        .await;
        let (wrong, wrong_log) = stub(on_chain("0xaa36a7")).await;
        let rpc = Rpc::new(vec![right, wrong], Duration::from_secs(5), 2, None)
            .unwrap()
            .bind_chain(Some(1));
        // both endpoints have answered for their chain, as after the root reader's startup check
        assert!(rpc.check_endpoint(0).await.is_ok());
        assert!(rpc.check_endpoint(1).await.is_err());
        assert_eq!(
            rpc.call("eth_getLogs", json!([{}])).await.unwrap(),
            json!("0x10")
        );
        assert_eq!(
            asked(&right_log),
            ["eth_chainId", "eth_getLogs", "eth_getLogs"],
            "the throttled read is sent again to the same endpoint"
        );
        assert_eq!(asked(&wrong_log), ["eth_chainId"]);

        // an endpoint that has not shown another chain is still somewhere to fail over to: the
        // throttled one is not waited on, as before
        let reads = AtomicUsize::new(0);
        let (throttled, throttled_log) = stub(move |method| {
            if method == "eth_chainId" {
                json!({ "result": "0x1" })
            } else if reads.fetch_add(1, Ordering::Relaxed) == 0 {
                json!({ "http": "429 Too Many Requests" })
            } else {
                json!({ "result": "0x10" })
            }
        })
        .await;
        let (spare, spare_log) = stub(on_chain("0x1")).await;
        let rpc = Rpc::new(vec![throttled, spare], Duration::from_secs(5), 2, None)
            .unwrap()
            .bind_chain(Some(1));
        assert_eq!(
            rpc.call("eth_getLogs", json!([{}])).await.unwrap(),
            json!("0x10")
        );
        assert_eq!(asked(&throttled_log), ["eth_chainId", "eth_getLogs"]);
        assert_eq!(asked(&spare_log), ["eth_chainId", "eth_getLogs"]);
    }

    #[tokio::test]
    async fn chain_probe_and_history_failures_keep_the_provider_reason() {
        let (url, _) = stub(|method| match method {
            "eth_chainId" => json!({"error":{"code":-32601,"message":"chain lookup disabled"}}),
            _ => json!({"error":{"code":-32000,"message":"history pruned before block 123"}}),
        })
        .await;
        let rpc = client(vec![url], None);
        let error = rpc.call("eth_getLogs", json!([{}])).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("history pruned before block 123"),
            "{error}"
        );
        let bound = rpc.bind_chain(Some(1));
        let error = bound.call("eth_getLogs", json!([{}])).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("no chain id: chain lookup disabled"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn an_endpoint_that_gives_no_chain_id_serves_nothing_and_is_asked_again() {
        let registry = Arc::new(Registry::new("node", "0.0.0", "test", &[]));
        // a JSON-RPC error no endpoint would retry, then garbage, then the bound chain
        let calls = AtomicUsize::new(0);
        let (flaky, flaky_log) = stub(move |method| {
            if method != "eth_chainId" {
                return json!({ "result": "0x10" });
            }
            match calls.fetch_add(1, Ordering::Relaxed) {
                0 => json!({
                    "error": { "code": -32601, "message": "the method eth_chainId does not exist" }
                }),
                1 => json!({ "result": "mainnet" }),
                2 => json!({ "result": 1 }),
                _ => json!({ "result": "0x1" }),
            }
        })
        .await;
        let (right, right_log) = stub(on_chain("0x1")).await;

        // the error is not returned as the chain's answer: the call moves to the next endpoint
        let pair =
            client(vec![flaky.clone(), right], Some(Arc::clone(&registry))).bind_chain(Some(1));
        assert_eq!(
            pair.call("eth_getLogs", json!([{}])).await.unwrap(),
            json!("0x10")
        );
        assert_eq!(asked(&flaky_log), ["eth_chainId"]);
        assert_eq!(asked(&right_log), ["eth_chainId", "eth_getLogs"]);

        let alone = client(vec![flaky], Some(Arc::clone(&registry))).bind_chain(Some(1));
        for _ in 0..2 {
            let error = alone.call("eth_getLogs", json!([{}])).await.unwrap_err();
            assert!(
                error.to_string().contains("returned no chain id"),
                "{error}"
            );
        }
        assert_eq!(
            alone.call("eth_getLogs", json!([{}])).await.unwrap(),
            json!("0x10"),
            "the fourth answer is the bound chain"
        );
        assert_eq!(
            asked(&flaky_log),
            [
                "eth_chainId",
                "eth_chainId",
                "eth_chainId",
                "eth_chainId",
                "eth_getLogs"
            ]
        );
        assert!(
            registry.values(WRONG_CHAIN).is_empty(),
            "no chain id is not another chain"
        );
    }
}

//! JSON-RPC over HTTP with the failover and throttle rules of `packages/node/lib/rpc-safety.mjs`:
//! a list of endpoints tried from the last one that worked, a transport failure or a retryable
//! JSON-RPC error moving to the next, a real answer (a revert, bad params) returned at once, and
//! HTTP 429 (or 503 with `Retry-After`) waited on only when no other endpoint is left to try.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::metrics::Registry;

mod chain;

pub const MAX_URLS: usize = 5;
pub const DEFAULT_TIMEOUT_MS: u64 = 15_000;
pub const DEFAULT_RETRIES: u64 = 6;
pub const MAX_RETRIES: u64 = 10;
const RETRY_BASE_MS: u64 = 400;
const RETRY_DELAY_CAP_MS: u64 = 10_000;
const RETRY_BUDGET_MS: u64 = 30_000;
/// A reply larger than this is refused before it is buffered: a member-event page of the
/// largest chunk is a few MiB, a proof a few KiB, so a bigger body is an RPC gone wrong.
const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// How much of a provider's JSON-RPC error message an error keeps. Enough for "insufficient
/// funds for gas * price + value: address 0x.. have .. want ..", a nonce or a pruning refusal;
/// a provider that echoes a whole request back is cut here. Callers that show an error to
/// someone else redact it themselves (the Elder's announce reply carries a fixed reason).
const MAX_PROVIDER_MESSAGE_CHARS: usize = 240;
/// A hex run longer than one 32-byte word is calldata or a raw transaction, not an address,
/// hash or amount. A slash transaction carries the reconstructed member secret, and the
/// failover debug line and every caller's log would otherwise print it.
const MAX_KEPT_HEX_DIGITS: usize = 64;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The chain answered: an execution revert, bad params, or any other JSON-RPC error that
    /// would be the same on every endpoint.
    #[error("{method}: {message}")]
    Answer {
        method: String,
        code: i64,
        retryable: bool,
        message: String,
    },
    #[error("{method}: {message}")]
    Transport { method: String, message: String },
    #[error("{method}: all {count} RPC endpoints failed; last: {last}")]
    AllFailed {
        method: String,
        count: usize,
        last: String,
    },
    #[error("{method}: RPC response missing result")]
    MissingResult { method: String },
}

impl Error {
    pub fn is_revert(&self) -> bool {
        matches!(self, Self::Answer { message, .. } if message.to_ascii_lowercase().contains("revert"))
    }
}

pub struct Rpc {
    urls: Vec<String>,
    client: reqwest::Client,
    retries: u64,
    sticky: AtomicUsize,
    next_id: AtomicU64,
    registry: Option<Arc<Registry>>,
    /// Set by `bind_chain`: the chain every endpoint must report before it is sent anything else.
    chain: Option<chain::Binding>,
}

/// The origin of an RPC URL for logs; paths often hold API keys.
pub fn origin(url: &str) -> String {
    reqwest::Url::parse(url)
        .ok()
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_else(|| "[configured RPC]".into())
}

/// Parse the list before dialing anything. Keep the first spelling of each endpoint.
pub fn parse_urls<'a>(
    raw: impl Iterator<Item = &'a str>,
    source: &str,
) -> Result<Vec<String>, String> {
    let mut urls = Vec::new();
    let mut seen = Vec::new();
    for (index, text) in raw.flat_map(|s| s.split(',')).map(str::trim).enumerate() {
        let parsed = reqwest::Url::parse(text)
            .ok()
            .filter(|u| {
                matches!(u.scheme(), "http" | "https")
                    && u.has_host()
                    && u.fragment().is_none()
                    && text
                        .split_once("://")
                        .is_some_and(|(_, rest)| !rest.starts_with('/'))
                    && !text.contains(['\\', '\r', '\n', '\t', ' '])
            })
            .ok_or_else(|| format!("{source}: entry {} is not an http(s) URL", index + 1))?;
        if !seen.contains(&parsed) {
            seen.push(parsed);
            urls.push(text.to_string());
        }
    }
    if urls.is_empty() {
        return Err(format!("{source}: empty RPC list"));
    }
    if urls.len() > MAX_URLS {
        return Err(format!(
            "{source}: {} endpoints listed; at most {MAX_URLS} are tried",
            urls.len()
        ));
    }
    Ok(urls)
}

/// A provider's error message as an error keeps it: hex runs longer than one word replaced by
/// their length, control characters folded to spaces so it stays one log line, and at most
/// `MAX_PROVIDER_MESSAGE_CHARS` characters in total. A cut message ends in a truncation marker,
/// which counts toward that limit.
fn provider_message(raw: &str) -> String {
    let mut redacted = String::with_capacity(raw.len().min(4 * MAX_PROVIDER_MESSAGE_CHARS));
    let mut rest = raw;
    while !rest.is_empty() {
        let digits = rest.bytes().take_while(u8::is_ascii_hexdigit).count();
        if digits > MAX_KEPT_HEX_DIGITS {
            redacted.push_str(&format!("[{digits} hex digits]"));
            rest = &rest[digits..];
        } else if digits > 0 {
            redacted.push_str(&rest[..digits]);
            rest = &rest[digits..];
        } else {
            let c = rest.chars().next().unwrap_or(' ');
            redacted.push(if c.is_control() { ' ' } else { c });
            rest = &rest[c.len_utf8()..];
        }
    }
    const MARKER: &str = "... [truncated]";
    let out: String = if redacted.chars().nth(MAX_PROVIDER_MESSAGE_CHARS).is_some() {
        let kept: String = redacted
            .chars()
            .take(MAX_PROVIDER_MESSAGE_CHARS - MARKER.len())
            .collect();
        kept + MARKER
    } else {
        redacted
    };
    let out = out.trim().to_string();
    if out.is_empty() {
        "JSON-RPC error".into()
    } else {
        out
    }
}

pub fn quantity(value: &Value) -> Option<u64> {
    let digits = value.as_str()?.strip_prefix("0x")?;
    if digits != "0" && digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

fn retryable(code: i64, message: &str) -> bool {
    if matches!(code, -32005 | -32603 | 429) {
        return true;
    }
    let lower = message.to_ascii_lowercase();
    [
        "rate",
        "limit",
        "too many",
        "unavailable",
        "header not found",
        "timeout",
        "busy",
        "overload",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn jitter_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::from(d.subsec_nanos()) % 300)
}

fn retry_after_ms(header: Option<&str>) -> Option<u64> {
    let text = header?.trim();
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        return text.parse::<u64>().ok().map(|s| s.saturating_mul(1000));
    }
    None
}

/// The wait before retry `attempt` (0-based): the server's `Retry-After` when given, else
/// 400 ms doubling to 6.4 s; either capped at 10 s, plus up to 300 ms of jitter.
fn retry_delay(attempt: u32, retry_after: Option<u64>) -> Duration {
    let base = retry_after.unwrap_or(RETRY_BASE_MS << attempt.min(4));
    Duration::from_millis(base.min(RETRY_DELAY_CAP_MS) + jitter_ms())
}

impl Rpc {
    pub fn new(
        urls: Vec<String>,
        timeout: Duration,
        retries: u64,
        registry: Option<Arc<Registry>>,
    ) -> Result<Self, String> {
        if urls.is_empty() {
            return Err("no RPC URL".into());
        }
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|_| "RPC client unavailable".to_string())?;
        Ok(Self {
            urls,
            client,
            retries: retries.min(MAX_RETRIES),
            sticky: AtomicUsize::new(0),
            next_id: AtomicU64::new(1),
            registry,
            chain: None,
        })
    }

    /// The origin of the endpoint currently in use, for error text (paths often hold keys).
    pub fn primary_origin(&self) -> String {
        origin(&self.urls[self.sticky.load(Ordering::Relaxed) % self.urls.len()])
    }

    pub async fn call(&self, method: &str, params: Value) -> Result<Value, Error> {
        let count = self.urls.len();
        let start = self.sticky.load(Ordering::Relaxed) % count;
        let mut last = String::new();
        for step in 0..count {
            let index = (start + step) % count;
            // a throttle is waited out only where there is nowhere left to fail over to, and an
            // endpoint refused for its chain (rpc/chain.rs) is not somewhere to fail over to
            let none_left = (step + 1..count).all(|later| self.refused((start + later) % count));
            let retries = if none_left { self.retries } else { 0 };
            // a bound client sends an endpoint nothing until it has shown the chain (rpc/chain.rs)
            let attempt = match self.admit(index, retries).await {
                Ok(()) => {
                    self.call_one(&self.urls[index], method, params.clone(), retries)
                        .await
                }
                Err(refused) => Err(refused),
            };
            match attempt {
                Ok(result) => {
                    self.sticky.store(index, Ordering::Relaxed);
                    return Ok(result);
                }
                Err(
                    e @ Error::Answer {
                        retryable: false, ..
                    },
                ) => return Err(e),
                Err(e) => {
                    if count > 1 {
                        tracing::debug!(endpoint = index, "RPC failover: {e}");
                    }
                    if let Some(registry) = &self.registry {
                        registry.counter(
                            "shade_tree_rpc_failovers_total",
                            &[("endpoint", &index.to_string())],
                        );
                    }
                    last = e.to_string();
                }
            }
        }
        Err(Error::AllFailed {
            method: method.to_string(),
            count,
            last,
        })
    }

    async fn call_one(
        &self,
        url: &str,
        method: &str,
        params: Value,
        retries: u64,
    ) -> Result<Value, Error> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let transport = |message: String| Error::Transport {
            method: method.to_string(),
            message,
        };
        let mut waited = 0_u64;
        let mut attempt: u32 = 0;
        let mut response = loop {
            let response = self
                .client
                .post(url)
                .json(&body)
                .send()
                .await
                .map_err(|e| {
                    // the origin has no userinfo, path or query, and `without_url` drops the
                    // full URL reqwest would otherwise print
                    transport(if e.is_timeout() {
                        format!("RPC request timed out at {}", origin(url))
                    } else {
                        format!("RPC request failed at {}: {}", origin(url), e.without_url())
                    })
                })?;
            let status = response.status();
            if status.is_success() {
                break response;
            }
            let retry_after = retry_after_ms(
                response
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()),
            );
            let throttled =
                status.as_u16() == 429 || (status.as_u16() == 503 && retry_after.is_some());
            if throttled && u64::from(attempt) < retries {
                let delay = retry_delay(attempt, retry_after);
                let delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
                if waited + delay_ms <= RETRY_BUDGET_MS {
                    waited += delay_ms;
                    attempt += 1;
                    if let Some(registry) = &self.registry {
                        registry.counter(
                            "shade_tree_rpc_throttle_retries_total",
                            &[("status", &status.as_u16().to_string())],
                        );
                    }
                    tokio::time::sleep(delay).await;
                    continue;
                }
            }
            return Err(transport(if throttled && attempt > 0 {
                format!(
                    "HTTP {status} at {} (still throttled after {attempt} retries)",
                    origin(url)
                )
            } else {
                format!("HTTP {status} at {}", origin(url))
            }));
        };
        let too_large = || {
            transport(format!(
                "RPC response over {} MiB at {}",
                MAX_RESPONSE_BYTES / (1024 * 1024),
                origin(url)
            ))
        };
        if response
            .content_length()
            .is_some_and(|len| len > MAX_RESPONSE_BYTES as u64)
        {
            return Err(too_large());
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| {
            transport(format!(
                "RPC response failed at {}: {}",
                origin(url),
                e.without_url()
            ))
        })? {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(too_large());
            }
            body.extend_from_slice(&chunk);
        }
        let json: Value = serde_json::from_slice(&body)
            .map_err(|e| transport(format!("invalid RPC JSON at {}: {e}", origin(url))))?;
        if let Some(error) = json.get("error") {
            let code = error["code"].as_i64().unwrap_or(0);
            let raw = error["message"].as_str().unwrap_or("");
            // The provider's own words are what tell an operator why a slash was refused
            // (funds, nonce) or why a pruned node will not serve a range; they are kept,
            // bounded, and classified from the full text.
            return Err(Error::Answer {
                method: method.to_string(),
                code,
                retryable: retryable(code, raw),
                message: provider_message(raw),
            });
        }
        json.get("result")
            .cloned()
            .ok_or_else(|| Error::MissingResult {
                method: method.to_string(),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retryable_errors_are_rate_limits_and_outages_not_answers() {
        assert!(retryable(-32005, ""));
        assert!(retryable(0, "Too Many Requests"));
        assert!(retryable(0, "header not found"));
        assert!(!retryable(3, "execution reverted: NotMember"));
        assert!(!retryable(-32602, "invalid params"));
    }

    #[test]
    fn retry_delays_follow_the_server_or_double_under_the_cap() {
        assert!(retry_delay(0, None) >= Duration::from_millis(400));
        assert!(retry_delay(0, None) < Duration::from_millis(700));
        assert!(retry_delay(4, None) >= Duration::from_millis(6400));
        assert!(retry_delay(9, None) <= Duration::from_millis(10_300));
        assert!(retry_delay(0, Some(2000)) >= Duration::from_millis(2000));
        assert!(retry_delay(0, Some(60_000)) <= Duration::from_millis(10_300));
        assert_eq!(retry_after_ms(Some("3")), Some(3000));
        assert_eq!(retry_after_ms(Some("Wed, 21 Oct 2015 07:28:00 GMT")), None);
    }

    #[test]
    fn origins_hide_paths() {
        assert_eq!(
            origin("https://rpc.example/v2/secret-key"),
            "https://rpc.example"
        );
        assert_eq!(origin("not a url"), "[configured RPC]");
    }

    #[test]
    fn a_provider_message_is_kept_on_one_line_and_bounded() {
        assert_eq!(
            provider_message("insufficient funds for gas * price + value"),
            "insufficient funds for gas * price + value"
        );
        assert_eq!(
            provider_message("nonce too low\nnext"),
            "nonce too low next"
        );
        assert_eq!(provider_message(""), "JSON-RPC error");
        // an address and a 32-byte word are kept, so the funds message still says whose
        let funds = format!(
            "insufficient funds for gas * price + value: address 0x{} have 1 want 2",
            "ab".repeat(20)
        );
        assert_eq!(provider_message(&funds), funds);
        let hash = format!("known transaction: 0x{}", "cd".repeat(32));
        assert_eq!(provider_message(&hash), hash);
        // an echoed transaction or calldata is cut down to its length
        let echoed = format!("rlp: bad input 0x{}SECRETWORD", "ab".repeat(4096));
        assert_eq!(
            provider_message(&echoed),
            "rlp: bad input 0x[8192 hex digits]SECRETWORD"
        );
        // the limit is the whole message, the truncation marker included
        let long = "x".repeat(4 * MAX_PROVIDER_MESSAGE_CHARS);
        let kept = provider_message(&long);
        assert!(kept.ends_with("... [truncated]"), "{kept}");
        assert_eq!(kept.chars().count(), MAX_PROVIDER_MESSAGE_CHARS);
        let exact = "y".repeat(MAX_PROVIDER_MESSAGE_CHARS);
        assert_eq!(provider_message(&exact), exact);
        let over = "z".repeat(MAX_PROVIDER_MESSAGE_CHARS + 1);
        let cut = provider_message(&over);
        assert!(cut.ends_with("... [truncated]"), "{cut}");
        assert_eq!(cut.chars().count(), MAX_PROVIDER_MESSAGE_CHARS);
        // multi-byte characters count as characters, not bytes
        let wide = "\u{e9}".repeat(2 * MAX_PROVIDER_MESSAGE_CHARS);
        assert_eq!(
            provider_message(&wide).chars().count(),
            MAX_PROVIDER_MESSAGE_CHARS
        );
    }

    #[tokio::test]
    async fn transport_errors_name_only_the_origin() {
        // nothing listens here: the error says where, by origin only
        let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let rpc = Rpc::new(
            vec![format!(
                "http://user:SENTINEL_PASS@{dead_addr}/SENTINEL_PATH?q=SENTINEL_QUERY"
            )],
            Duration::from_secs(5),
            0,
            None,
        )
        .unwrap();
        let failed = rpc.call("eth_chainId", json!([])).await.unwrap_err();
        let shown = format!("{failed} {failed:?}");
        assert!(
            shown.contains(&format!("RPC request failed at http://{dead_addr}")),
            "{shown}"
        );
        assert!(!shown.contains("SENTINEL"), "{shown}");
    }

    #[tokio::test]
    async fn a_reply_announced_over_the_size_cap_is_refused_before_it_is_read() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0_u8; 4096];
            let _ = socket.read(&mut buf).await;
            let reply = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x1\"}}",
                MAX_RESPONSE_BYTES + 1
            );
            let _ = socket.write_all(reply.as_bytes()).await;
        });
        let rpc = Rpc::new(
            vec![format!("http://{addr}")],
            Duration::from_secs(5),
            0,
            None,
        )
        .unwrap();
        let err = rpc.call("eth_chainId", json!([])).await.unwrap_err();
        assert!(err.to_string().contains("over 64 MiB"), "{err}");
    }

    #[tokio::test]
    async fn a_revert_is_returned_at_once_and_outages_fail_over() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        async fn serve(body: &'static str, status: &'static str) -> String {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let mut buf = vec![0_u8; 4096];
                    let _ = socket.read(&mut buf).await;
                    let reply = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(reply.as_bytes()).await;
                }
            });
            format!("http://{addr}")
        }
        let revert = serve(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":3,\"message\":\"execution reverted\"}}",
            "200 OK",
        )
        .await;
        let down = serve("", "502 Bad Gateway").await;
        let ok = serve(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x1\"}",
            "200 OK",
        )
        .await;

        let rpc = Rpc::new(
            vec![down.clone(), ok.clone()],
            Duration::from_secs(5),
            0,
            None,
        )
        .unwrap();
        assert_eq!(
            rpc.call("eth_chainId", json!([])).await.unwrap(),
            json!("0x1")
        );
        assert_eq!(
            rpc.sticky.load(Ordering::Relaxed),
            1,
            "the working endpoint is remembered"
        );

        let outage = serve(
            r#"{"error":{"code":-32005,"message":"SENTINEL_PROVIDER"}}"#,
            "200 OK",
        )
        .await;
        let url = format!(
            "{}/SENTINEL_PATH?q=SENTINEL_QUERY",
            outage.replace("http://", "http://test:SENTINEL_PASS@")
        );
        let failed = Rpc::new(vec![down.clone(), url], Duration::from_secs(5), 0, None)
            .unwrap()
            .call("eth_call", json!([]))
            .await
            .unwrap_err();
        let shown = format!("{failed:?} {failed}");
        // the provider's message is kept; the URL's userinfo, path and query are not
        assert!(shown.contains("SENTINEL_PROVIDER"), "{shown}");
        for secret in ["SENTINEL_PASS", "SENTINEL_PATH", "SENTINEL_QUERY"] {
            assert!(!shown.contains(secret), "{shown}");
        }

        let rpc = Rpc::new(vec![revert, ok], Duration::from_secs(5), 0, None).unwrap();
        let error = rpc.call("eth_call", json!([])).await.unwrap_err();
        assert!(error.is_revert(), "{error}");

        let rpc = Rpc::new(vec![down], Duration::from_secs(5), 0, None).unwrap();
        assert!(matches!(
            rpc.call("eth_chainId", json!([])).await,
            Err(Error::AllFailed { count: 1, .. })
        ));
    }
}

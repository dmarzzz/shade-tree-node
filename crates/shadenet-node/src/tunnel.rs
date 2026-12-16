//! The relay after the acknowledgement (`gateway.mjs` `establishTunnel`, `makePayloadBudget`,
//! `payloadTransform`): both directions share one combined byte allowance per admitted
//! `(externalNullifier, nullifier)` slot, one idle timer covers both, and the boundary chunk
//! is delivered before the tunnel closes at the limit.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::telemetry::{self, Traffic};

const CHUNK: usize = 16 * 1024;

struct Allowance {
    left: Arc<AtomicU64>,
    active: usize,
    idle_since: Instant,
}

/// Combined payload allowance per slot. Entries outlive their last tunnel by `ttl` so a retry
/// on the same slot shares what remains.
pub(crate) struct Budget {
    max_bytes: u64,
    ttl: Duration,
    entries: Mutex<HashMap<String, Allowance>>,
}

/// Holds one slot's allowance open for the life of a tunnel.
pub(crate) struct Hold {
    budget: Arc<Budget>,
    key: String,
    left: Arc<AtomicU64>,
}

impl Drop for Hold {
    fn drop(&mut self) {
        let mut entries = self
            .budget
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = entries.get_mut(&self.key) {
            entry.active = entry.active.saturating_sub(1);
            if entry.active == 0 {
                entry.idle_since = Instant::now();
            }
        }
    }
}

impl Budget {
    /// `max_bytes == 0` means unlimited.
    pub(crate) fn new(max_bytes: u64, epoch_seconds: u64) -> Self {
        Self {
            max_bytes,
            ttl: Duration::from_secs(2 * epoch_seconds),
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn key(external_nullifier: &str, nullifier: &str) -> String {
        format!("{external_nullifier}\0{nullifier}")
    }

    /// Open the slot for one more tunnel. `None` when the allowance is already spent.
    pub(crate) fn acquire(self: &Arc<Self>, key: String) -> Option<Hold> {
        if self.max_bytes == 0 {
            return Some(Hold {
                budget: Arc::clone(self),
                left: Arc::default(),
                key,
            });
        }
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        entries.retain(|_, e| e.active > 0 || now.duration_since(e.idle_since) < self.ttl);
        let entry = entries.entry(key.clone()).or_insert_with(|| Allowance {
            left: Arc::new(AtomicU64::new(self.max_bytes)),
            active: 0,
            idle_since: now,
        });
        if entry.left.load(Ordering::Relaxed) == 0 {
            if entry.active == 0 {
                entry.idle_since = now;
            }
            return None;
        }
        entry.active += 1;
        Some(Hold {
            budget: Arc::clone(self),
            key,
            left: entry.left.clone(),
        })
    }
}

impl Hold {
    fn take(&self, requested: usize) -> (usize, bool) {
        if self.budget.max_bytes == 0 {
            return (requested, false);
        }
        // Only this counter participates in the reservation, no data is published.
        let n = requested as u64;
        let before = self
            .left
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                Some(left.saturating_sub(n))
            })
            .expect("update always returns Some");
        (before.min(n) as usize, before <= n)
    }
}

/// A token bucket: `take(n)` is how long `n` bytes must wait before they may pass.
struct TokenBucket {
    tokens: f64,
    at: Instant,
    rate: f64,
    burst: f64,
}

impl TokenBucket {
    fn new(bytes_per_second: u64, burst_bytes: u64) -> Self {
        Self {
            tokens: burst_bytes as f64,
            at: Instant::now(),
            rate: bytes_per_second as f64,
            burst: burst_bytes as f64,
        }
    }

    fn take(&mut self, n: usize) -> Duration {
        let now = Instant::now();
        self.tokens =
            (self.tokens + now.duration_since(self.at).as_secs_f64() * self.rate).min(self.burst);
        self.at = now;
        self.tokens -= n as f64;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-self.tokens / self.rate)
        }
    }
}

/// One bucket for every byte the node relays in either direction: the operator's ceiling on
/// what the node draws from the host's connection (`SHADE_TREE_BANDWIDTH_BYTES_PER_SECOND`).
pub(crate) struct Cap {
    bucket: Mutex<TokenBucket>,
}

impl Cap {
    /// `bytes_per_second`, with one second's worth of burst.
    pub(crate) fn new(bytes_per_second: u64) -> Self {
        Self {
            bucket: Mutex::new(TokenBucket::new(bytes_per_second, bytes_per_second)),
        }
    }

    fn delay(&self, bytes: usize) -> Duration {
        self.bucket
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take(bytes)
    }
}

/// Per-book shaping (ADR 0011): one bucket per direction shared by every stream of the book,
/// so opening six streams never multiplies the advertised rate, plus the book's payload clock.
pub(crate) struct Shaping {
    up: Mutex<TokenBucket>,
    down: Mutex<TokenBucket>,
    // Payload time on the book's clock, so idle time is measured on one timeline.
    clock: Arc<dyn shadenet_service::clock::Clock>,
    last_payload: AtomicU64,
}

impl Shaping {
    pub(crate) fn new(
        up_rate: u64,
        up_burst: u64,
        down_rate: u64,
        down_burst: u64,
        clock: Arc<dyn shadenet_service::clock::Clock>,
    ) -> Self {
        Self {
            up: Mutex::new(TokenBucket::new(up_rate, up_burst)),
            down: Mutex::new(TokenBucket::new(down_rate, down_burst)),
            last_payload: AtomicU64::new(clock.monotonic_ms()),
            clock,
        }
    }

    fn delay(&self, direction: Direction, bytes: usize) -> Duration {
        let bucket = match direction {
            Direction::AgentToDestination => &self.up,
            Direction::DestinationToAgent => &self.down,
        };
        bucket.lock().unwrap_or_else(|e| e.into_inner()).take(bytes)
    }

    pub(crate) fn touch(&self) {
        let now = self.clock.monotonic_ms();
        self.last_payload.fetch_max(now, Ordering::Relaxed);
    }

    /// The last payload, in milliseconds on the book's monotonic clock.
    pub(crate) fn last_payload(&self) -> u64 {
        self.last_payload.load(Ordering::Relaxed)
    }
}

/// How an established tunnel ended, for the close log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Close {
    /// A side reached end of stream. Neither socket allows half-open: like the JavaScript
    /// node's, a FIN from either peer ends the whole tunnel.
    Peer,
    IdleTimeout,
    PayloadLimit,
    UpstreamError,
    ClientError,
    /// The session book closed or the stream hit its hard cap.
    Session,
}

impl Close {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Peer => "peer",
            Self::IdleTimeout => "idle-timeout",
            Self::PayloadLimit => "payload-limit",
            Self::UpstreamError => "upstream-error",
            Self::ClientError => "client-error",
            Self::Session => "session",
        }
    }
}

enum Pump {
    Eof,
    Limit,
    Failed,
}

#[derive(Clone, Copy)]
enum Direction {
    AgentToDestination,
    DestinationToAgent,
}

struct Activity(AtomicU64, Instant);

impl Activity {
    fn touch(&self) {
        let elapsed = u64::try_from(self.1.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.0.store(elapsed, Ordering::Relaxed);
    }

    fn since_last(&self) -> Duration {
        let last = Duration::from_millis(self.0.load(Ordering::Relaxed));
        self.1.elapsed().saturating_sub(last)
    }
}

/// One random wait per tunnel, drawn uniformly from zero up to `max` (the operator's
/// `SHADENET_EGRESS_JITTER_MS`) and held before the tunnel's first response bytes return to the
/// client. It moves the time to the first byte and nothing after it.
///
/// The bound is kept one second under the idle timeout, and the pump counts the start of the
/// wait as activity, so a wait cannot idle out the tunnel it delays. An idle timeout of a second
/// or less leaves no room and the tunnel gets no wait.
pub(crate) fn draw_response_jitter(
    max: Option<Duration>,
    idle_timeout: Option<Duration>,
) -> Duration {
    let Some(max) = max.filter(|max| !max.is_zero()) else {
        return Duration::ZERO;
    };
    let bound = match idle_timeout {
        Some(limit) => match limit.checked_sub(Duration::from_secs(1)) {
            Some(room) if !room.is_zero() => max.min(room),
            _ => return Duration::ZERO,
        },
        None => max,
    };
    let mut bytes = [0_u8; 8];
    if getrandom::fill(&mut bytes).is_err() {
        tracing::warn!("egress response jitter: OS randomness failed, this tunnel gets no wait");
        return Duration::ZERO;
    }
    let random = u64::from_le_bytes(bytes);
    let bound_ms = u64::try_from(bound.as_millis()).unwrap_or(u64::MAX);
    // `bound_ms + 1` outcomes; when that does not fit a u64, every u64 is already in range.
    let draw = bound_ms
        .checked_add(1)
        .map_or(random, |outcomes| random % outcomes);
    Duration::from_millis(draw)
}

/// Relay until a side ends, the idle timer fires, or the allowance runs out. `early` is the
/// client data that arrived with the envelope and goes to the destination first. `pre_response`
/// is the wait from [`draw_response_jitter`], held before the first bytes back to the client.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay(
    client: TcpStream,
    upstream: TcpStream,
    early: Vec<u8>,
    hold: Hold,
    idle_timeout: Option<Duration>,
    shaping: Option<Arc<Shaping>>,
    cap: Option<Arc<Cap>>,
    cancel: Option<Arc<tokio::sync::Notify>>,
    traffic: Arc<Traffic>,
    pre_response: Duration,
) -> Close {
    let hold = Arc::new(hold);
    let activity = Arc::new(Activity(AtomicU64::new(0), Instant::now()));
    let (client_read, client_write) = client.into_split();
    let (upstream_read, upstream_write) = upstream.into_split();
    let mut pumps = JoinSet::new();
    pumps.spawn(pump(
        Direction::AgentToDestination,
        client_read,
        upstream_write,
        early,
        hold.clone(),
        Arc::clone(&activity),
        shaping.clone(),
        cap.clone(),
        Arc::clone(&traffic),
        Duration::ZERO,
    ));
    pumps.spawn(pump(
        Direction::DestinationToAgent,
        upstream_read,
        client_write,
        Vec::new(),
        hold.clone(),
        Arc::clone(&activity),
        shaping,
        cap,
        traffic,
        pre_response,
    ));
    let idle = async {
        match idle_timeout {
            Some(limit) => loop {
                let since = activity.since_last();
                if since >= limit {
                    break;
                }
                tokio::time::sleep(limit - since).await;
            },
            None => std::future::pending().await,
        }
    };
    let cancelled = async {
        match &cancel {
            Some(notify) => notify.notified().await,
            None => std::future::pending().await,
        }
    };
    let close = tokio::select! {
        joined = pumps.join_next() => match joined {
            None | Some(Ok((_, Pump::Eof))) => Close::Peer,
            Some(Ok((_, Pump::Limit))) => Close::PayloadLimit,
            Some(Ok((Direction::AgentToDestination, Pump::Failed))) => Close::ClientError,
            Some(Ok((Direction::DestinationToAgent, Pump::Failed))) => Close::UpstreamError,
            Some(Err(_)) => Close::ClientError,
        },
        () = idle => Close::IdleTimeout,
        () = cancelled => Close::Session,
    };
    // The caller may immediately re-admit or sweep this slot. Wait for both
    // pumps to drop their hold clones before reporting the close.
    pumps.shutdown().await;
    drop(hold);
    close
}

#[allow(clippy::too_many_arguments)]
async fn pump(
    direction: Direction,
    mut reader: OwnedReadHalf,
    mut writer: OwnedWriteHalf,
    early: Vec<u8>,
    hold: Arc<Hold>,
    activity: Arc<Activity>,
    shaping: Option<Arc<Shaping>>,
    cap: Option<Arc<Cap>>,
    traffic: Arc<Traffic>,
    mut pre_response: Duration,
) -> (Direction, Pump) {
    let counted = match direction {
        Direction::AgentToDestination => telemetry::Direction::AgentToDestination,
        Direction::DestinationToAgent => telemetry::Direction::DestinationToAgent,
    };
    let mut chunk = vec![0_u8; CHUNK];
    let mut pending = early;
    loop {
        if !pending.is_empty() {
            let (allowed, exhausted) = hold.take(pending.len());
            if allowed > 0 {
                let mut delay = Duration::ZERO;
                if let Some(shaping) = &shaping {
                    delay = shaping.delay(direction, allowed);
                }
                if let Some(cap) = &cap {
                    delay = delay.max(cap.delay(allowed));
                }
                // The first-response wait goes on top of any shaping or cap delay, once. The
                // response has arrived, so the idle clock restarts where the wait begins.
                let wait = std::mem::take(&mut pre_response);
                if !wait.is_zero() {
                    delay = delay.saturating_add(wait);
                    activity.touch();
                }
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                if writer.write_all(&pending[..allowed]).await.is_err() {
                    return (direction, Pump::Failed);
                }
                traffic.add(counted, allowed);
                activity.touch();
                if let Some(shaping) = &shaping {
                    shaping.touch();
                }
            }
            if exhausted {
                let _ = writer.flush().await;
                return (direction, Pump::Limit);
            }
            pending.clear();
        }
        match reader.read(&mut chunk).await {
            Ok(0) => {
                let _ = writer.shutdown().await;
                return (direction, Pump::Eof);
            }
            Ok(n) => pending.extend_from_slice(&chunk[..n]),
            Err(_) => return (direction, Pump::Failed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_allowance_is_shared_and_remembered_until_the_ttl() {
        let budget = Arc::new(Budget::new(10, 1));
        let key = Budget::key("e", "n");
        let hold = budget.acquire(key.clone()).unwrap();
        assert_eq!(hold.take(6), (6, false));
        assert_eq!(hold.take(6), (4, true));
        assert_eq!(hold.take(1), (0, true));
        drop(hold);
        assert!(
            budget.acquire(key.clone()).is_none(),
            "spent slots stay spent"
        );
        std::thread::sleep(Duration::from_millis(2100));
        assert!(
            budget.acquire(key).is_some(),
            "the slot is forgotten after two epochs"
        );
    }

    #[test]
    fn concurrent_holds_share_one_ceiling() {
        let budget = Arc::new(Budget::new(1_000_003, 60));
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let workers: Vec<_> = (1..=8)
            .map(|size| {
                let hold = budget.acquire("slot".into()).unwrap();
                let start = barrier.clone();
                std::thread::spawn(move || {
                    start.wait();
                    let mut total = 0;
                    loop {
                        let (n, done) = hold.take(size);
                        total += n;
                        if done {
                            return total;
                        }
                    }
                })
            })
            .collect();
        assert_eq!(
            workers
                .into_iter()
                .map(|w| w.join().unwrap())
                .sum::<usize>(),
            1_000_003
        );
        assert!(budget.acquire("slot".into()).is_none());
    }

    #[test]
    fn exact_limit_signals_close_without_an_extra_read() {
        let budget = Arc::new(Budget::new(10, 60));
        let hold = budget.acquire("slot".into()).unwrap();
        assert_eq!(hold.take(10), (10, true));
        assert_eq!(hold.take(1), (0, true));
    }

    #[test]
    fn the_node_wide_cap_delays_once_its_second_of_burst_is_spent() {
        let cap = Cap::new(1000);
        assert_eq!(cap.delay(1000), Duration::ZERO);
        let wait = cap.delay(500);
        assert!(
            wait >= Duration::from_millis(400) && wait <= Duration::from_millis(600),
            "{wait:?}"
        );
    }

    #[test]
    fn an_unlimited_budget_never_exhausts() {
        let budget = Arc::new(Budget::new(0, 1));
        let key = Budget::key("e", "n");
        let hold = budget.acquire(key.clone()).unwrap();
        assert_eq!(hold.take(usize::MAX), (usize::MAX, false));
    }

    #[test]
    fn a_response_jitter_draw_stays_within_the_operator_bound() {
        let max = Duration::from_millis(500);
        for _ in 0..64 {
            let drawn = draw_response_jitter(Some(max), None);
            assert!(drawn <= max, "drawn {drawn:?} exceeds the {max:?} bound");
        }
        // Zero (unset) and the clamps are exact.
        assert_eq!(draw_response_jitter(None, None), Duration::ZERO);
        assert_eq!(
            draw_response_jitter(Some(Duration::ZERO), None),
            Duration::ZERO
        );
        for _ in 0..64 {
            let drawn = draw_response_jitter(
                Some(Duration::from_millis(50)),
                Some(Duration::from_secs(1)),
            );
            assert!(drawn <= Duration::from_millis(50), "drawn {drawn:?}");
        }
        // With a roomy idle timeout the bound is the operator's max; with a tight
        // one every draw stays one second under it.
        for _ in 0..64 {
            let drawn = draw_response_jitter(
                Some(Duration::from_secs(90)),
                Some(Duration::from_secs(300)),
            );
            assert!(
                drawn <= Duration::from_secs(299) && drawn <= Duration::from_secs(90),
                "drawn {drawn:?}"
            );
        }
        assert_eq!(
            draw_response_jitter(
                Some(Duration::from_secs(90)),
                Some(Duration::from_millis(500))
            ),
            Duration::ZERO,
            "an idle timeout too short for jitter skips the wait"
        );
        // A bound above the idle timeout is drawn from the room under the timeout, not drawn
        // from the whole bound and then pinned onto the limit (which half of these would be).
        let mut at_the_limit = 0;
        for _ in 0..64 {
            let drawn = draw_response_jitter(
                Some(Duration::from_secs(600)),
                Some(Duration::from_secs(300)),
            );
            assert!(drawn <= Duration::from_secs(299), "drawn {drawn:?}");
            if drawn == Duration::from_secs(299) {
                at_the_limit += 1;
            }
        }
        assert!(
            at_the_limit <= 8,
            "{at_the_limit} of 64 draws sit on the limit"
        );
        // The largest value a variable can carry does not overflow the draw.
        let _ = draw_response_jitter(Some(Duration::from_millis(u64::MAX)), None);
    }

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (accepted, connected) = tokio::join!(
            listener.accept(),
            TcpStream::connect(listener.local_addr().unwrap())
        );
        (accepted.unwrap().0, connected.unwrap())
    }

    #[tokio::test]
    async fn idle_delayed_reply_and_reset_release_every_hold_before_return() {
        let budget = Arc::new(Budget::new(1024, 0));
        let traffic = Arc::new(Traffic::new(
            Arc::new(shadenet_service::metrics::Registry::new(
                "node",
                "0",
                "0",
                crate::metrics::DEFINITIONS,
            )),
            None,
        ));
        for fault in ["idle", "delayed", "reset"] {
            let (client, mut agent) = pair().await;
            let (upstream, mut peer) = pair().await;
            let hold = budget.acquire(fault.into()).unwrap();
            assert_eq!(budget.entries.lock().unwrap().len(), 1);
            let reset = fault == "reset";
            let idle = if reset {
                None
            } else {
                Some(Duration::from_millis(50))
            };
            let task = tokio::spawn(relay(
                client,
                upstream,
                vec![],
                hold,
                idle,
                None,
                None,
                None,
                traffic.clone(),
                Duration::from_secs(10),
            ));
            if reset {
                agent.write_all(b"a").await.unwrap();
                let mut byte = [0];
                tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut byte))
                    .await
                    .unwrap()
                    .unwrap();
                peer.set_zero_linger().unwrap();
                drop(peer);
            } else if fault == "delayed" {
                peer.write_all(b"b").await.unwrap();
            }
            let close = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                close,
                if reset {
                    Close::UpstreamError
                } else {
                    Close::IdleTimeout
                }
            );
            let entries = budget.entries.lock().unwrap();
            assert_eq!(entries[fault].active, 0);
            if fault == "delayed" {
                assert_eq!(entries[fault].left.load(Ordering::Relaxed), 1023);
            }
        }
    }

    #[tokio::test]
    async fn bytes_flow_both_ways_and_the_limit_closes_the_tunnel() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = listener.local_addr().unwrap();
        let sink = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            let mut buf = [0_u8; 64];
            // the relay closes the upstream with "pong" bytes still unread, which a loopback
            // peer may report as a reset rather than an orderly end
            loop {
                match socket.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
                if socket.write_all(b"pong").await.is_err() {
                    break;
                }
            }
            got
        });
        let (client, mut agent) = tokio::io::duplex(1024);
        let client = {
            let agent_side = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = agent_side.local_addr().unwrap();
            let connect = TcpStream::connect(addr);
            let (accepted, connected) = tokio::join!(agent_side.accept(), connect);
            let (server_end, _) = accepted.unwrap();
            let client_end = connected.unwrap();
            tokio::spawn(async move {
                let (mut cr, mut cw) = client_end.into_split();
                let (mut dr, mut dw) = tokio::io::split(client);
                tokio::join!(
                    async {
                        let _ = tokio::io::copy(&mut dr, &mut cw).await;
                        let _ = cw.shutdown().await;
                    },
                    async {
                        let _ = tokio::io::copy(&mut cr, &mut dw).await;
                        let _ = dw.shutdown().await;
                    }
                );
            });
            server_end
        };
        let upstream = TcpStream::connect(sink_addr).await.unwrap();
        let budget = Arc::new(Budget::new(12, 60));
        let hold = budget.acquire(Budget::key("e", "n")).unwrap();
        let registry = Arc::new(shadenet_service::metrics::Registry::new(
            "node",
            "0",
            "0",
            crate::metrics::DEFINITIONS,
        ));
        let traffic = Arc::new(Traffic::new(Arc::clone(&registry), None));
        let relay = tokio::spawn(relay(
            client,
            upstream,
            b"early".to_vec(),
            hold,
            None,
            None,
            None,
            None,
            traffic,
            Duration::ZERO,
        ));
        let mut reply = [0_u8; 4];
        agent.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
        agent.write_all(b"more-than-the-limit").await.unwrap();
        assert_eq!(relay.await.unwrap(), Close::PayloadLimit);
        let got = sink.await.unwrap();
        assert_eq!(got, b"earlymor", "5 early + 4 pong + 3 more = 12 bytes");
        let text = registry.render();
        assert!(
            text.contains("shade_tree_gateway_agent_to_destination_payload_bytes_total 8\n"),
            "{text}"
        );
        assert!(
            text.contains("shade_tree_gateway_destination_to_agent_payload_bytes_total 4\n"),
            "{text}"
        );
    }

    /// One "ping" through a relay to a destination that answers `reply_after` later with the
    /// same bytes. Returns how long the reply took to reach the agent; a tunnel that closes
    /// before delivering it fails the read.
    async fn first_reply_through_a_tunnel(
        reply_after: Duration,
        idle_timeout: Option<Duration>,
        shaping: Option<Arc<Shaping>>,
        pre_response: Duration,
    ) -> Duration {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0_u8; 64];
            loop {
                match socket.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => {
                        tokio::time::sleep(reply_after).await;
                        if socket.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });
        let (duplex_client, agent) = tokio::io::duplex(1024);
        let client = {
            let agent_side = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let side_addr = agent_side.local_addr().unwrap();
            let connect = TcpStream::connect(side_addr);
            let (accepted, connected) = tokio::join!(agent_side.accept(), connect);
            let (server_end, _) = accepted.unwrap();
            let client_end = connected.unwrap();
            tokio::spawn(async move {
                let (mut cr, mut cw) = client_end.into_split();
                let (mut dr, mut dw) = tokio::io::split(duplex_client);
                tokio::join!(
                    async {
                        let _ = tokio::io::copy(&mut dr, &mut cw).await;
                        let _ = cw.shutdown().await;
                    },
                    async {
                        let _ = tokio::io::copy(&mut cr, &mut dw).await;
                        let _ = dw.shutdown().await;
                    }
                );
            });
            server_end
        };
        let upstream = TcpStream::connect(addr).await.unwrap();
        // an unlimited allowance: this test is about timing
        let budget = Arc::new(Budget::new(0, 1));
        let hold = budget.acquire(Budget::key("e", "n")).unwrap();
        let registry = Arc::new(shadenet_service::metrics::Registry::new(
            "node",
            "0",
            "0",
            crate::metrics::DEFINITIONS,
        ));
        let traffic = Arc::new(Traffic::new(Arc::clone(&registry), None));
        let started = Instant::now();
        let relay = tokio::spawn(relay(
            client,
            upstream,
            Vec::new(),
            hold,
            idle_timeout,
            shaping,
            None,
            None,
            traffic,
            pre_response,
        ));
        let (mut agent_read, mut agent_write) = tokio::io::split(agent);
        agent_write.write_all(b"ping").await.unwrap();
        let mut reply = [0_u8; 4];
        agent_read
            .read_exact(&mut reply)
            .await
            .expect("the tunnel delivers the reply");
        let elapsed = started.elapsed();
        assert_eq!(&reply, b"ping");
        relay.abort();
        elapsed
    }

    #[tokio::test]
    async fn a_response_jitter_delays_the_first_reply_but_delivers_it_whole() {
        let wait = Duration::from_millis(150);
        let elapsed = first_reply_through_a_tunnel(Duration::ZERO, None, None, wait).await;
        assert!(
            elapsed >= wait,
            "the first reply waits out the drawn jitter (took {elapsed:?})"
        );
        assert!(elapsed < Duration::from_secs(5), "took {elapsed:?}");
    }

    #[tokio::test]
    async fn a_response_jitter_holds_on_a_session_book_tunnel_too() {
        // A book's shaping with room to spare asks for no delay of its own; the wait still applies.
        let clock = Arc::new(shadenet_service::clock::SystemClock);
        let shaping = Arc::new(Shaping::new(1 << 20, 1 << 20, 1 << 20, 1 << 20, clock));
        let wait = Duration::from_millis(150);
        let elapsed = first_reply_through_a_tunnel(Duration::ZERO, None, Some(shaping), wait).await;
        assert!(
            elapsed >= wait,
            "a shaped tunnel waits out the drawn jitter (took {elapsed:?})"
        );
        assert!(elapsed < Duration::from_secs(5), "took {elapsed:?}");
    }

    #[tokio::test]
    async fn a_response_jitter_does_not_idle_out_a_slow_destination() {
        // The destination answers 1.5 s into a 2 s idle window and the tunnel then holds the
        // reply for the longest wait that window allows (one second under it). The idle clock
        // restarts when the wait begins, so the reply is delivered at about 2.5 s.
        let idle = Duration::from_secs(2);
        let wait = Duration::from_secs(1);
        let elapsed =
            first_reply_through_a_tunnel(Duration::from_millis(1500), Some(idle), None, wait).await;
        assert!(elapsed >= Duration::from_millis(2500), "took {elapsed:?}");
    }
}

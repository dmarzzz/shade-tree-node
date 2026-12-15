//! Client-side session-ticket books (ADR 0011). A [`SessionPool`] keeps one active and at most one standby
//! book per node onion; [`Client::connect`](crate::Client::connect) spends a ticket from a
//! live book before it proves anything, and initializes a new book (one RLN slot) only when
//! no usable ticket is left. Secrets are zeroized when a book is dropped.
//!
//! Linkability is explicit: every tunnel of one book is linkable to the serving node as the
//! same book (the RLN proof still hides the member). Per-tunnel gateway rotation is traded
//! for cheap tunnels; the flag stays off unless the deployment record or the operator says so.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use shadenet_proto::session::{self as st, ClassPolicy};
use zeroize::Zeroizing;

use crate::isolation::CircuitIsolation;

/// A book with less life left than this opens no new tunnel; the pool opens a new book instead.
/// A long response (an LLM stream, a large download) started late in a book must not run into
/// the node's lifetime: nodes before the drain change (#379) destroy every stream of a book when
/// it expires, and later ones still refuse its spends. Matches the JS client.
pub const NEW_STREAM_HEADROOM: Duration = Duration::from_secs(45);

/// The ticket the pool hands out for one spend.
pub struct Ticket {
    pub onion: String,
    pub ticket_book_digest: String,
    pub index: u16,
    pub secret: [u8; 32],
    pub request_nonce: String,
    // Dropped on completion or future cancellation. Only explicit refunds restore a ticket.
    lease: Arc<()>,
    /// The book's circuit isolation group (ADR 0011).
    pub isolation: CircuitIsolation,
}

/// One live book at one node.
pub struct LiveBook {
    pub onion: String,
    pub class: &'static ClassPolicy,
    pub nonce: String,
    pub commitments: Vec<String>,
    pub ticket_book_digest: String,
    pub isolation: CircuitIsolation,
    secrets: Vec<Zeroizing<[u8; 32]>>,
    unused: Vec<u16>,
    started: bool,
    opened_at: Duration,
    outstanding: HashMap<u16, (String, std::sync::Weak<()>)>,
    last_use: Duration,
}

impl LiveBook {
    fn expired(&self, now: Duration) -> bool {
        // Leave a margin under the node's clocks: a stream needs `NEW_STREAM_HEADROOM` of the
        // lifetime to finish, and an idle book closes on the node first.
        let lifetime =
            Duration::from_millis(self.class.lifetime_ms).saturating_sub(NEW_STREAM_HEADROOM);
        let idle = Duration::from_millis(self.class.idle_timeout_ms.saturating_sub(1_000));
        now.saturating_sub(self.opened_at) >= lifetime || now.saturating_sub(self.last_use) >= idle
    }

    pub fn tickets_left(&self) -> usize {
        self.unused.len()
    }
}

/// A book under construction: secrets drawn, commitments and digest computed, not yet proved.
pub struct PendingBook {
    pub onion: String,
    pub class: &'static ClassPolicy,
    pub nonce: String,
    pub commitments: Vec<String>,
    pub ticket_book_digest: String,
    /// Drawn with the book; its initialization and every ticket spend dial with it.
    pub isolation: CircuitIsolation,
    secrets: Vec<Zeroizing<[u8; 32]>>,
}

impl PendingBook {
    /// Draw `class.tickets` fresh secrets from the OS CSPRNG and commit to them.
    pub fn draw(onion: &str, class: &'static ClassPolicy) -> Result<Self, String> {
        Self::draw_with_rng(onion, class, os_random)
    }

    /// Supply a cryptographically secure byte source in production. Predictable
    /// generators are only suitable for offline simulation.
    pub fn draw_with_rng(
        onion: &str,
        class: &'static ClassPolicy,
        mut fill: impl FnMut(&mut [u8]) -> Result<(), String>,
    ) -> Result<Self, String> {
        if !(1..=st::MAX_TICKETS as u64).contains(&class.tickets) {
            return Err("invalid ticket count".into());
        }
        let mut secrets = Vec::with_capacity(class.tickets as usize);
        let mut raw = Zeroizing::new(Vec::with_capacity(class.tickets as usize));
        for _ in 0..class.tickets {
            let mut s = [0u8; 32];
            fill(&mut s).map_err(|e| format!("ticket randomness: {e}"))?;
            raw.push(s);
            secrets.push(Zeroizing::new(s));
        }
        let book = st::build_ticket_book(&raw)?;

        let mut n = [0u8; 16];
        fill(&mut n).map_err(|e| format!("session nonce: {e}"))?;
        Ok(Self {
            onion: st::normalize_onion(onion),
            class,
            nonce: hex::encode(n),
            commitments: book.commitments,
            ticket_book_digest: book.ticket_book_digest,
            isolation: CircuitIsolation::new(),
            secrets,
        })
    }
}

/// Verify the node's policy echo against the class table; a difference fails closed.
pub fn policy_matches(echo: &serde_json::Value, class: &ClassPolicy) -> bool {
    let u = |k: &str| echo.get(k).and_then(serde_json::Value::as_u64);
    echo.get("class").and_then(serde_json::Value::as_str) == Some(class.class)
        && u("tickets") == Some(class.tickets)
        && u("maxPayloadBytes") == Some(class.max_payload_bytes)
        && u("lifetimeMs") == Some(class.lifetime_ms)
        && u("idleTimeoutMs") == Some(class.idle_timeout_ms)
        && u("maxConcurrentStreams") == Some(class.max_concurrent_streams)
}

fn os_random(bytes: &mut [u8]) -> Result<(), String> {
    getrandom::fill(bytes).map_err(|e| e.to_string())
}

/// Monotonic time since an arbitrary fixed origin.
pub trait SessionClock: Send + Sync {
    fn now(&self) -> Duration;
}
struct SystemClock(Instant);
impl SessionClock for SystemClock {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
}
#[derive(Default)]
pub struct ManualClock(Mutex<Duration>);
impl ManualClock {
    pub fn advance(&self, by: Duration) {
        let mut t = self.0.lock().unwrap_or_else(|p| p.into_inner());
        *t = t.saturating_add(by);
    }
}
impl SessionClock for ManualClock {
    fn now(&self) -> Duration {
        *self.0.lock().unwrap_or_else(|p| p.into_inner())
    }
}
impl Default for SessionPool {
    fn default() -> Self {
        Self::with_clock(Arc::new(SystemClock(Instant::now())))
    }
}

// Bound retained secrets even if callers hold every spend until expiry.
#[cfg(any(feature = "live", test))]
pub(crate) const MAX_GENERATIONS: usize = 64;

pub struct SessionPool {
    clock: Arc<dyn SessionClock>,
    books: Mutex<HashMap<String, Vec<LiveBook>>>,
}

impl SessionPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_clock(clock: Arc<dyn SessionClock>) -> Self {
        Self {
            clock,
            books: Mutex::default(),
        }
    }

    /// Check under the initialization gate before reserving a proof slot.
    #[cfg(any(feature = "live", test))]
    pub(crate) fn can_install(&self, onion: &str) -> bool {
        let mut books = self.books.lock().unwrap_or_else(|p| p.into_inner());
        Self::prune(&mut books, self.clock.now());
        books
            .get(&st::normalize_onion(onion))
            .is_none_or(|g| g.len() < MAX_GENERATIONS)
    }

    /// Replace all books for this onion with the accepted book.
    pub fn install(&self, pending: PendingBook) {
        let now = self.clock.now();
        let book = Self::live_book(pending, now);
        let mut books = self.books.lock().unwrap_or_else(|p| p.into_inner());
        Self::prune(&mut books, now);
        books.insert(book.onion.clone(), vec![book]);
    }

    #[cfg(any(feature = "live", test))]
    pub(crate) fn install_active(&self, pending: PendingBook) {
        self.store(pending, false);
    }

    fn live_book(pending: PendingBook, now: Duration) -> LiveBook {
        let unused = (0..pending.secrets.len() as u16).collect();
        LiveBook {
            onion: pending.onion,
            class: pending.class,
            nonce: pending.nonce,
            commitments: pending.commitments,
            ticket_book_digest: pending.ticket_book_digest,
            isolation: pending.isolation,
            secrets: pending.secrets,
            unused,
            started: false,
            opened_at: now,
            outstanding: HashMap::new(),
            last_use: now,
        }
    }

    #[cfg(any(feature = "live", test))]
    fn store(&self, pending: PendingBook, standby: bool) {
        let now = self.clock.now();
        let book = Self::live_book(pending, now);
        let mut books = self.books.lock().unwrap_or_else(|p| p.into_inner());
        Self::prune(&mut books, now);
        let generations = books.entry(book.onion.clone()).or_default();
        if !standby {
            // Replace unused inventory, but keep pending refunds and refunds that
            // raced the proof. A never-spent standby has no outstanding spends.
            generations.retain(|b| b.started);
        }
        if generations.len() < MAX_GENERATIONS {
            generations.push(book);
        }
    }

    // Oldest usable generation wins. Exhausted generations cost at most one
    // entry per live spend, and expire even if the caller keeps the handle.
    fn prune(books: &mut HashMap<String, Vec<LiveBook>>, now: Duration) {
        books.retain(|_, generations| {
            generations.retain_mut(|book| {
                book.outstanding
                    .retain(|_, (_, lease)| lease.strong_count() != 0);
                !book.expired(now) && (!book.unused.is_empty() || !book.outstanding.is_empty())
            });
            !generations.is_empty()
        });
    }

    #[cfg(any(feature = "live", test))]
    pub(crate) fn needs_refill(&self) -> bool {
        let mut books = self.books.lock().unwrap_or_else(|p| p.into_inner());
        let now = self.clock.now();
        Self::prune(&mut books, now);
        books.values().all(|generations| {
            let mut usable = generations.iter().filter(|b| !b.unused.is_empty());
            let Some(b) = usable.next() else { return true };
            usable.next().is_none()
                && (b.tickets_left() <= 2 || b.expired(now.saturating_add(Duration::from_secs(10))))
        })
    }

    #[cfg(feature = "live")]
    pub(crate) fn preinstall(&self, pending: PendingBook) {
        self.store(pending, true);
    }

    /// Take one unused ticket from a live, unexpired book at one of `onions` (in order).
    pub fn take(&self, onions: &[String]) -> Option<Ticket> {
        self.take_with_rng(onions, os_random)
    }

    /// Like `take` with an injected request nonce source. Use a CSPRNG outside tests.
    /// The callback runs under the book lock and must not reenter this pool.
    pub fn take_with_rng(
        &self,
        onions: &[String],
        mut fill: impl FnMut(&mut [u8]) -> Result<(), String>,
    ) -> Option<Ticket> {
        let mut books = self.books.lock().unwrap_or_else(|p| p.into_inner());
        let now = self.clock.now();
        Self::prune(&mut books, now);
        for onion in onions {
            let key = st::normalize_onion(onion);
            let Some(book) = books
                .get_mut(&key)
                .and_then(|g| g.iter_mut().find(|b| !b.unused.is_empty()))
            else {
                continue;
            };

            let mut n = [0u8; 16];
            if fill(&mut n).is_err() {
                return None;
            }
            // Entropy acquisition can block across an expiry boundary.
            let now = self.clock.now();
            if book.expired(now) {
                continue;
            }
            let index = book.unused.remove(0);
            book.started = true;
            book.last_use = now;
            let request_nonce = hex::encode(n);
            let lease = Arc::new(());
            book.outstanding
                .insert(index, (request_nonce.clone(), Arc::downgrade(&lease)));
            return Some(Ticket {
                lease,
                onion: key,
                ticket_book_digest: book.ticket_book_digest.clone(),
                index,
                secret: *book.secrets[index as usize],
                request_nonce,
                isolation: book.isolation,
            });
        }
        None
    }

    /// A definite pre-connect refusal that the node refunded (`upstream:*`, `bad-target*`):
    /// the ticket may be tried again.
    pub fn refund(&self, ticket: &Ticket) {
        let mut books = self.books.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(book) = books
            .get_mut(&ticket.onion)
            .and_then(|g| g.iter_mut().find(|b| b.isolation == ticket.isolation))
        {
            // A delayed callback for an earlier spend must not release its retry.
            if !book.expired(self.clock.now())
                && book.ticket_book_digest == ticket.ticket_book_digest
                && book.isolation == ticket.isolation
                && book
                    .outstanding
                    .get(&ticket.index)
                    .is_some_and(|(nonce, lease)| {
                        nonce == &ticket.request_nonce
                            && lease.ptr_eq(&Arc::downgrade(&ticket.lease))
                    })
                && book
                    .secrets
                    .get(ticket.index as usize)
                    .is_some_and(|s| **s == ticket.secret)
            {
                book.outstanding.remove(&ticket.index);
                book.unused.insert(0, ticket.index);
            }
        }
    }

    // A late refusal must not evict the successor of the rejected book.
    #[cfg(feature = "live")]
    pub(crate) fn forget_ticket_book(&self, ticket: &Ticket) -> bool {
        let mut books = self.books.lock().unwrap_or_else(|p| p.into_inner());
        let now = self.clock.now();
        Self::prune(&mut books, now);
        let Some(generations) = books.get_mut(&ticket.onion) else {
            return false;
        };
        generations.retain(|b| {
            b.isolation != ticket.isolation || b.ticket_book_digest != ticket.ticket_book_digest
        });
        generations.iter().any(|b| !b.unused.is_empty())
    }

    /// The node no longer knows the book (expired, idle, conflict): drop it.
    pub fn forget(&self, onion: &str) {
        self.books
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&st::normalize_onion(onion));
    }

    /// Live books and their remaining tickets, for `status`.
    pub fn summary(&self) -> Vec<(String, usize)> {
        let books = self.books.lock().unwrap_or_else(|p| p.into_inner());
        let now = self.clock.now();
        let mut summary: Vec<_> = books
            .values()
            .filter_map(|g| {
                let mut live = g.iter().filter(|b| !b.expired(now));
                live.clone()
                    .find(|b| !b.unused.is_empty())
                    .or_else(|| live.next())
            })
            .map(|b| (b.onion.clone(), b.tickets_left()))
            .collect();
        summary.sort_unstable();
        summary
    }
}

/// Whether a session refusal means the whole book is gone (vs. one ticket).
pub fn refusal_drops_book(reason: &str) -> bool {
    matches!(
        reason,
        "session-unknown"
            | "session-expired"
            | "session-idle"
            | "session-conflict"
            | "session-unsupported"
    )
}

/// Whether a refusal left the ticket unused on the node (definite pre-connect failure).
pub fn refusal_refunds_ticket(reason: &str) -> bool {
    reason.starts_with("upstream:") && !reason.contains("ETIMEDOUT")
        || reason.starts_with("bad-target")
        || reason == "session-streams"
        || reason == "session-pending"
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONION: &str = "ucnkl5d2m5myal7zkx4nyljkcss4thjdx2l7qzasp74tqncvutypp3ad.onion";

    #[test]
    fn standby_preserves_remaining_tickets_and_rotates_on_idle_expiry() {
        let clock = Arc::new(ManualClock::default());
        let pool = SessionPool::with_clock(clock.clone());
        let draw = |mut seed: u8| {
            PendingBook::draw_with_rng(ONION, &st::RESEARCH_V1, |buf| {
                seed += 1;
                buf.fill(seed);
                Ok(())
            })
            .unwrap()
        };
        let take = || {
            pool.take_with_rng(&[ONION.into()], |buf| {
                buf.fill(7);
                Ok(())
            })
            .unwrap()
        };
        pool.install(draw(0));
        for _ in 0..4 {
            assert!(!pool.needs_refill());
            take();
        }
        assert!(pool.needs_refill());
        clock.advance(Duration::from_secs(5));
        let next = draw(20);
        let digest = next.ticket_book_digest.clone();
        pool.store(next, true);
        assert!(!pool.needs_refill());
        clock.advance(Duration::from_millis(
            st::RESEARCH_V1.idle_timeout_ms - 5000,
        ));
        assert_eq!(take().ticket_book_digest, digest);
    }

    #[test]
    fn last_spend_can_refund_across_rotation() {
        for late in [false, true] {
            let pool = SessionPool::with_clock(Arc::new(ManualClock::default()));
            let draw = || PendingBook::draw(ONION, &st::RESEARCH_V1).unwrap();
            let take = || pool.take(&[ONION.into()]).unwrap();
            pool.install(draw());
            for _ in 0..5 {
                take();
            }
            if !late {
                pool.store(draw(), true);
            }
            let last = take();
            if late {
                pool.store(draw(), true);
            }
            assert_eq!(pool.summary()[0].1, 6);
            assert!(!pool.needs_refill());
            pool.refund(&last);
            let retry = take();
            assert_eq!(retry.isolation, last.isolation);
            assert_eq!(retry.index, last.index);
            drop(retry);
            assert_eq!(pool.summary()[0].1, 6);
            assert_ne!(take().isolation, last.isolation);
            assert_eq!(pool.books.lock().unwrap()[ONION].len(), 1);
        }
    }

    #[test]
    fn only_active_install_preserves_pending_refunds() {
        for active in [false, true] {
            let pool = SessionPool::with_clock(Arc::new(ManualClock::default()));
            let draw = || PendingBook::draw(ONION, &st::RESEARCH_V1).unwrap();
            let take = || pool.take(&[ONION.into()]).unwrap();
            pool.install(draw());
            for _ in 0..5 {
                take();
            }
            let last = take();
            if active {
                pool.install_active(draw());
            } else {
                pool.install(draw());
            }
            pool.refund(&last);
            assert_eq!(take().isolation == last.isolation, active);
        }
    }

    #[test]
    fn stalled_generations_are_bounded_and_cancel_or_expire() {
        let clock = Arc::new(ManualClock::default());
        let pool = SessionPool::with_clock(clock.clone());
        let mut held = Vec::new();
        for _ in 0..MAX_GENERATIONS {
            pool.install_active(PendingBook::draw(ONION, &st::RESEARCH_V1).unwrap());
            for _ in 0..5 {
                pool.take(&[ONION.into()]).unwrap();
            }
            held.push(pool.take(&[ONION.into()]).unwrap());
        }
        assert!(!pool.can_install(ONION));
        held.pop();
        assert!(pool.can_install(ONION));
        clock.advance(Duration::from_secs(90));
        pool.refund(&held[0]);
        assert!(pool.take(&[ONION.into()]).is_none());
        assert!(pool.books.lock().unwrap().is_empty());
    }

    #[test]
    fn near_idle_expiry_alone_triggers_refill() {
        let clock = Arc::new(ManualClock::default());
        let pool = SessionPool::with_clock(clock.clone());
        pool.install(PendingBook::draw(ONION, &st::RESEARCH_V1).unwrap());
        clock.advance(Duration::from_millis(
            st::RESEARCH_V1.idle_timeout_ms - 11001,
        ));
        assert!(!pool.needs_refill());
        clock.advance(Duration::from_millis(1));
        assert!(pool.needs_refill());
        assert_eq!(pool.summary()[0].1, 6);
    }

    #[test]
    fn a_book_hands_out_each_ticket_once_and_refunds_only_definite_failures() {
        let pool = SessionPool::new();
        let pending = PendingBook::draw(ONION, &st::RESEARCH_V1).unwrap();
        assert_eq!(pending.commitments.len(), 6);
        assert_eq!(
            st::ticket_book_digest(&pending.commitments).unwrap(),
            pending.ticket_book_digest
        );
        let commitments = pending.commitments.clone();
        pool.install(pending);
        let onions = vec![ONION.to_string()];
        let mut seen = Vec::new();
        for _ in 0..6 {
            let t = pool.take(&onions).expect("a ticket");
            assert_eq!(t.onion, ONION);
            seen.push(t);
        }
        assert!(pool.take(&onions).is_none(), "six tickets, no more");
        let indices: Vec<u16> = seen.iter().map(|t| t.index).collect();
        assert_eq!(indices, vec![0, 1, 2, 3, 4, 5]);
        // Each ticket's secret commits to its index.
        for t in &seen {
            assert_eq!(
                st::ticket_commitment(t.index, &t.secret),
                commitments[t.index as usize]
            );
        }
        pool.refund(&seen[2]);
        let again = pool.take(&onions).unwrap();
        assert_eq!(again.index, 2);
        pool.refund(&again);
        pool.refund(&again);
        assert_eq!(pool.summary(), vec![(ONION.to_string(), 1)]);
        pool.forget(ONION);
        assert!(pool.take(&onions).is_none());
    }

    #[test]
    fn a_book_without_headroom_for_a_new_stream_is_not_spent() {
        let clock = Arc::new(ManualClock::default());
        let pool = SessionPool::with_clock(clock.clone());
        pool.install(PendingBook::draw(ONION, &st::RESEARCH_V2).unwrap());
        let onions = vec![ONION.to_string()];
        // 90 s lifetime, 45 s headroom: second 44 still spends; from second 45 a new book opens.
        clock.advance(Duration::from_secs(44));
        assert!(
            pool.take(&onions).is_some(),
            "46 s of life left: still spent"
        );
        clock.advance(Duration::from_secs(1));
        assert!(pool.take(&onions).is_none(), "45 s left: no new tunnel");
        assert!(
            pool.summary().is_empty(),
            "the book is dropped, not kept for later"
        );
    }

    #[test]
    fn policy_echo_must_match_the_class_exactly() {
        let good = serde_json::json!({
            "class": "research-v1", "tickets": 6, "maxPayloadBytes": 41943040,
            "lifetimeMs": 90000, "idleTimeoutMs": 15000, "maxConcurrentStreams": 4
        });
        assert!(policy_matches(&good, &st::RESEARCH_V1));
        // `streamMaxMs` (#379) is advisory and additive: present or absent, the class matches.
        let mut with_cap = good.clone();
        with_cap["streamMaxMs"] = serde_json::json!(900000);
        assert!(policy_matches(&with_cap, &st::RESEARCH_V1));
        let mut bad = good.clone();
        bad["tickets"] = serde_json::json!(7);
        assert!(!policy_matches(&bad, &st::RESEARCH_V1));
        assert!(!policy_matches(&serde_json::json!({}), &st::RESEARCH_V1));
    }

    #[test]
    fn refusal_classification() {
        assert!(refusal_drops_book("session-expired"));
        assert!(!refusal_drops_book("ticket-spent"));
        assert!(refusal_refunds_ticket("upstream:ECONNREFUSED"));
        assert!(!refusal_refunds_ticket("upstream:ETIMEDOUT"));
        assert!(refusal_refunds_ticket("bad-target-dns"));
        assert!(!refusal_refunds_ticket("ticket-mismatch"));
    }
}

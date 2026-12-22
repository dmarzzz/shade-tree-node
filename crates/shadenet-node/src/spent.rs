//! Nullifier spent set (`gateway.mjs` `makeSpentSet`, `makeSpentStatePersister`): one proof
//! share per nullifier, an honest-retry window for an exact replay, over-spend detection on a
//! second distinct share, and a restart snapshot that keeps budgets closed across a restart.
//!
//! Durability boundary: [`SpentSet::admit`] changes memory only and queues the change. A
//! change is durable once a checked flush that captured it ([`SpentSet::flush_checked`] or
//! [`SpentSet::compact`]) returns `Ok`; a failed call keeps the pending batch for the next
//! attempt. [`SpentSet::commit`] is the write-before-ack barrier: it returns `Ok` only after
//! a flush that captured every change queued before the call (its own admission included)
//! has appended and synced the journal. Concurrent callers share that work (group commit):
//! one caller leads a single append and fsync on the blocking pool while the others wait on
//! the leader lock, then return without touching the disk if the leader's batch covered
//! them. A flush that captured its batch before a change was queued never releases that
//! change's waiter. The node awaits `commit` after every admission that queued a change (and
//! after a replay while changes are pending) before it acknowledges, opens a tunnel or book,
//! records the tally or answers an over-spend, and refuses with `spent-unavailable` when the
//! barrier fails. A refused admission stays queued, so a later flush may still make it
//! durable: the failure mode is a consumed but unacknowledged budget, never an acknowledged
//! one that a crash reopens. [`SpentSet::flush_periodically`] remains the backstop for sweep
//! records, for callers without a barrier and for compaction. With no state file the barrier
//! is a no-op and nothing is durable.
//!
//! Capacity: one limit bounds both the live nullifiers and the live envelope fingerprints.
//! Admission refuses a new nullifier at the limit after expiring what it can, replay enforces
//! the same limit, compaction refuses to install a snapshot the loader would reject, and the
//! loader applies the limit to live entries only, so a snapshot whose entries have expired
//! always reopens. Recovery reads the snapshot under a byte ceiling derived from the limit and
//! streams the journal one bounded frame at a time.

use sha3::{Digest, Sha3_256};

use std::collections::BTreeMap;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use shadenet_rln::tree::{fr_to_dec, parse_fr};

/// The spent set could not make an admission durable; the request is refused, not acked.
pub const REASON_SPENT_UNAVAILABLE: &str = "spent-unavailable";
const FLUSH_INTERVAL: Duration = Duration::from_secs(2);
/// Live nullifiers (and live envelope fingerprints) held at once.
const MAX_LIVE: usize = 1_000_000;
/// Snapshot bytes allowed per unit of capacity, checked before reading or installing one.
const SNAPSHOT_BYTES_PER_ENTRY: u64 = 2048;
/// Encoded bytes of one new admission's nullifier, share and fingerprint. Verified fields are
/// short decimals and a bounded nonce, so only a hostile encoding comes near this.
const MAX_ADMISSION_BYTES: usize = 1536;
/// Longest journal frame, newline included. Larger is corruption, never a torn append.
const MAX_FRAME: usize = 4096;
/// The refusal when the set is full or an admission is too large to journal.
const REASON_CAPACITY: &str = "spent-capacity";
#[derive(Debug, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub struct Share {
    pub x: String,
    pub y: String,
}

#[derive(Serialize, Deserialize)]
struct Entry {
    n: String,
    xs: Vec<String>,
    first: Share,
    slashed: bool,
    at: u64,
}

// Snapshot-only readers ignore extra fields but reject any version other than 1.
const WAL_VERSION: u32 = 2;

#[derive(Serialize, Deserialize)]
struct Snapshot {
    version: u32,
    entries: Vec<Entry>,
    envs: Vec<(String, u64)>,
    // A renamed snapshot can coexist with all or part of the previous log.
    // Only a legacy snapshot may omit the replay boundary.
    #[serde(skip_serializing_if = "Option::is_none")]
    through: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    wal: bool,
}

impl Snapshot {
    fn encode(&self, limit: usize) -> io::Result<Vec<u8>> {
        let body = serde_json::to_vec(self)?;
        // Never install what the loader would refuse: keep the journal and fail instead.
        if self.entries.len() > limit
            || self.envs.len() > limit
            || body.len() as u64 > max_snapshot_bytes(limit)
        {
            return Err(io::Error::other(
                "snapshot would exceed the spent set capacity; journal kept",
            ));
        }
        Ok(body)
    }
}

struct Seen {
    xs: HashSet<String>,
    first: Share,
    slashed: bool,
    at: u64,
}

#[derive(Serialize, Deserialize)]
enum Change {
    Put(String, Share, String, u64),
    Slash(String),
    Sweep(u64),
}

#[derive(Default)]
struct Disk {
    snapshot_exists: bool,
    // Live baseline captured before any new admission can enter the journal.
    upgrade: Option<Snapshot>,
    wal_exists: bool,
    sequence: u64,
    offset: u64,
    retry: Vec<Change>,
    /// Successful journal appends (each one write plus one fsync of the journal).
    #[cfg(test)]
    appends: u64,
    #[cfg(test)]
    fault: Option<Fault>,
    #[cfg(test)]
    stop: Option<Stop>,
    #[cfg(test)]
    skip_first: bool,
    /// Runs once after a flush captures its batch, before the append.
    #[cfg(test)]
    hook: Option<Box<dyn FnOnce() + Send>>,
}

/// A one-shot journal fault for tests: the next append fails after the real file has been
/// opened and truncated to the committed offset.
#[cfg(test)]
#[derive(Clone, Copy)]
enum Fault {
    /// Write only this many bytes of the batch, then fail.
    PartialWrite(usize),
    /// Write the whole batch, then fail the sync.
    Sync,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq)]
enum Stop {
    TempWritten,
    TempSynced,
    Renamed,
    Published,
    Created,
    WalSynced,
    WalPublished,
    Appended,
    Truncated,
    ResetSynced,
}

#[cfg(test)]
impl Disk {
    fn stop_at(&mut self, point: Stop) -> io::Result<()> {
        if self.stop == Some(point) {
            if std::mem::take(&mut self.skip_first) {
                return Ok(());
            }
            self.stop = None;
            return Err(io::Error::other("simulated crash"));
        }
        Ok(())
    }
}

#[derive(Default)]
struct Inner {
    dirty: Vec<Change>,
    expiry: BTreeMap<u64, Vec<(bool, String)>>,
    seen: HashMap<String, Seen>,
    seen_envelopes: HashMap<String, u64>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Admission {
    /// The nullifier's first share on this node.
    First,
    /// An exact replay inside the honest-retry window.
    Replay,
    /// Refused with this wire reason.
    Refused(&'static str),
    /// A second distinct share: the member over-spent. The caller slashes.
    OverSpend { first: Share, second: Share },
}

pub struct SpentSet {
    _lock: Option<File>,
    inner: Mutex<Inner>,
    /// Changes ever queued in `inner.dirty`. Written only under the `inner` lock.
    queued: AtomicU64,
    /// Every change up to this count is in the synced journal or snapshot.
    durable: AtomicU64,
    /// Held by the one waiter that flushes for a group commit.
    committer: tokio::sync::Mutex<()>,
    // Serializes snapshot capture and replacement across the timer and shutdown.
    disk: Mutex<Disk>,
    clock: Arc<dyn Clock>,
    ttl: Duration,
    replay_window: Duration,
    path: Option<PathBuf>,
    limit: usize,
}

fn legacy_field(value: &str) -> Option<String> {
    parse_fr(value).ok().map(|n| fr_to_dec(&n))
}

impl Inner {
    fn snapshot(&self) -> Snapshot {
        Snapshot {
            wal: true,
            through: Some(0),
            version: WAL_VERSION,
            entries: self
                .seen
                .iter()
                .map(|(n, seen)| Entry {
                    n: n.clone(),
                    xs: seen.xs.iter().cloned().collect(),
                    first: seen.first.clone(),
                    slashed: seen.slashed,
                    at: seen.at,
                })
                .collect(),
            envs: self
                .seen_envelopes
                .iter()
                .map(|(k, at)| (k.clone(), *at))
                .collect(),
        }
    }

    fn put(&mut self, n: String, share: Share, key: String, at: u64) {
        self.expiry
            .entry(at)
            .or_default()
            .extend([(false, n.clone()), (true, key.clone())]);
        self.seen.insert(
            n,
            Seen {
                xs: HashSet::from([share.x.clone()]),
                first: share,
                slashed: false,
                at,
            },
        );
        self.seen_envelopes.insert(key, at);
    }
    fn full(&self, limit: usize) -> bool {
        self.seen.len() >= limit || self.seen_envelopes.len() >= limit
    }
}

impl SpentSet {
    pub fn new(
        epoch_seconds: u64,
        replay_window: Duration,
        path: Option<PathBuf>,
    ) -> Result<Self, String> {
        Self::new_with_clock(epoch_seconds, replay_window, path, Arc::new(SystemClock))
    }
    fn new_with_clock(
        epoch_seconds: u64,
        replay_window: Duration,
        path: Option<PathBuf>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, String> {
        Self::open(epoch_seconds, replay_window, path, clock, MAX_LIVE)
    }
    fn open(
        epoch_seconds: u64,
        replay_window: Duration,
        path: Option<PathBuf>,
        clock: Arc<dyn Clock>,
        limit: usize,
    ) -> Result<Self, String> {
        Self::open_with_sync(
            epoch_seconds,
            replay_window,
            path,
            clock,
            limit,
            File::sync_all,
        )
    }

    fn open_with_sync(
        epoch_seconds: u64,
        replay_window: Duration,
        path: Option<PathBuf>,
        clock: Arc<dyn Clock>,
        limit: usize,
        sync: impl FnMut(&File) -> io::Result<()>,
    ) -> Result<Self, String> {
        let lock = path
            .as_deref()
            .map(lock_state)
            .transpose()
            .map_err(|e| format!("cannot lock spent state: {e}"))?;
        let set = Self {
            _lock: lock,
            inner: Mutex::default(),
            queued: AtomicU64::new(0),
            durable: AtomicU64::new(0),
            committer: tokio::sync::Mutex::new(()),
            disk: Mutex::default(),
            clock,
            ttl: Duration::from_secs(epoch_seconds.saturating_mul(2)),
            replay_window,
            path,
            limit,
        };
        set.load(sync).map_err(|e| {
            let file = set
                .path
                .as_ref()
                .map_or_else(String::new, |p| format!(" {}", p.display()));
            format!(
                "cannot restore spent snapshot{file}: {e} (do not delete spent state; move the \
                 snapshot and its .wal aside together only after two full epochs offline)"
            )
        })?;
        Ok(set)
    }

    /// Has this node seen the nullifier already (its first share is held here)?
    pub fn is_known(&self, nullifier: &str) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .seen
            .contains_key(nullifier)
    }

    pub fn admit(&self, nullifier: &str, share: Share, nonce: Option<&str>) -> Admission {
        let envelope_key = format!("{nullifier}|{}|{}", share.x, nonce.unwrap_or(""));
        let now = self.clock.now_ms();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(seen) = inner.seen.get_mut(nullifier) else {
            let encoded = serde_json::to_vec(&(nullifier, &share, &envelope_key))
                .map_or(usize::MAX, |b| b.len());
            if encoded > MAX_ADMISSION_BYTES {
                return Admission::Refused(REASON_CAPACITY);
            }
            if inner.full(self.limit) {
                if self.backlog_full() {
                    return Admission::Refused(REASON_SPENT_UNAVAILABLE);
                }
                self.expire(&mut inner);
                if inner.full(self.limit) {
                    tracing::warn!(limit = self.limit, "spent set full, admission refused");
                    return Admission::Refused(REASON_CAPACITY);
                }
            }
            if self.path.is_some() {
                if self.backlog_full() {
                    return Admission::Refused(REASON_SPENT_UNAVAILABLE);
                }
                self.record(
                    &mut inner,
                    Change::Put(nullifier.into(), share.clone(), envelope_key.clone(), now),
                );
            }
            inner.put(nullifier.into(), share, envelope_key, now);
            return Admission::First;
        };
        if seen.slashed {
            return Admission::Refused("rate-slashed");
        }
        if seen.xs.contains(&share.x) {
            let window = u64::try_from(self.replay_window.as_millis()).unwrap_or(u64::MAX);
            return match inner.seen_envelopes.get(&envelope_key) {
                Some(first_at) if now.saturating_sub(*first_at) <= window => Admission::Replay,
                first_at => {
                    tracing::debug!(
                        age_ms = first_at.map(|at| now.saturating_sub(*at)),
                        window_ms = window,
                        "replayed envelope rejected"
                    );
                    Admission::Refused("replayed-envelope")
                }
            };
        }
        // Never suppress evidence under backpressure. Each live nullifier can
        // queue just one slash, so at most `limit` extra changes can accumulate.
        seen.slashed = true;
        let first = seen.first.clone();
        if self.path.is_some() {
            self.record(&mut inner, Change::Slash(nullifier.into()));
        }
        Admission::OverSpend {
            first,
            second: share,
        }
    }

    // Includes batches already moved into disk.retry or in flight.
    fn backlog_full(&self) -> bool {
        self.queued
            .load(Ordering::Acquire)
            .saturating_sub(self.durable.load(Ordering::Acquire))
            >= self.limit.saturating_mul(2).max(4096) as u64
    }

    /// Queue a journal change. The caller holds the `inner` lock, so a flush that captures
    /// `dirty` under that lock reads a matching `queued`.
    fn record(&self, inner: &mut Inner, change: Change) {
        inner.dirty.push(change);
        self.queued.fetch_add(1, Ordering::AcqRel);
    }

    fn sweep(inner: &mut Inner, cutoff: u64) {
        while inner
            .expiry
            .first_key_value()
            .is_some_and(|(at, _)| *at < cutoff)
        {
            let (at, keys) = inner.expiry.pop_first().unwrap();
            for (env, key) in keys {
                if env {
                    if inner.seen_envelopes.get(&key) == Some(&at) {
                        inner.seen_envelopes.remove(&key);
                    }
                } else if inner.seen.get(&key).is_some_and(|v| v.at == at) {
                    inner.seen.remove(&key);
                }
            }
        }
    }
    fn expire(&self, inner: &mut Inner) {
        let cutoff = self.cutoff();
        if inner
            .expiry
            .first_key_value()
            .is_some_and(|(at, _)| *at < cutoff)
        {
            if self.path.is_some() {
                if let Some(Change::Sweep(previous)) = inner.dirty.last_mut() {
                    *previous = (*previous).max(cutoff);
                } else if self.backlog_full() {
                    return;
                } else {
                    self.record(inner, Change::Sweep(cutoff));
                }
            }
            Self::sweep(inner, cutoff);
        }
    }
    fn cutoff(&self) -> u64 {
        self.clock
            .now_ms()
            .saturating_sub(u64::try_from(self.ttl.as_millis()).unwrap_or(u64::MAX))
    }

    // Snapshot         absent WAL      empty WAL         WAL with frames
    // absent           fresh           reject            reject
    // v1               load            resume upgrade    reject
    // v2               reject          load              replay past through
    // First publish an empty legacy baseline so even an empty orphan WAL is
    // unambiguously missing its snapshot. No frame precedes the durable marker.
    fn load(&self, sync: impl FnMut(&File) -> io::Result<()>) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let (snapshot, snapshot_exists): (Snapshot, bool) =
            match read_bounded(path, max_snapshot_bytes(self.limit)) {
                Ok(bytes) => (
                    serde_json::from_slice(&bytes).map_err(|e| e.to_string())?,
                    true,
                ),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (
                    Snapshot {
                        wal: false,
                        through: None,
                        version: 1,
                        entries: vec![],
                        envs: vec![],
                    },
                    false,
                ),
                Err(e) => return Err(e.to_string()),
            };

        // Reject contradictory metadata before recovery can alter the journal.
        let (wal_required, through) = match (snapshot.version, snapshot.wal, snapshot.through) {
            (1, false, None | Some(0)) => (false, 0),
            (WAL_VERSION, true, Some(through)) => (true, through),
            _ => return Err("unsupported snapshot version or WAL metadata".into()),
        };
        let cutoff = self.cutoff();
        // The limit applies to live entries: expired ones are dropped, not counted.
        if snapshot.entries.iter().filter(|e| e.at >= cutoff).count() > self.limit
            || snapshot.envs.iter().filter(|(_, at)| *at >= cutoff).count() > self.limit
        {
            return Err(format!(
                "snapshot holds more than {} live entries",
                self.limit
            ));
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut restored = 0;
        if snapshot.entries.iter().any(|e| e.at < cutoff)
            || snapshot.envs.iter().any(|(_, at)| *at < cutoff)
        {
            inner.dirty.push(Change::Sweep(cutoff));
        }
        for entry in snapshot.entries {
            if entry.at < cutoff {
                continue;
            }
            let (Some(n), Some(x), Some(y)) = (
                legacy_field(&entry.n),
                legacy_field(&entry.first.x),
                legacy_field(&entry.first.y),
            ) else {
                return Err("invalid live entry".into());
            };
            let first = Share { x, y };
            let mut xs: HashSet<_> = entry
                .xs
                .iter()
                .map(|s| legacy_field(s))
                .collect::<Option<_>>()
                .ok_or("invalid live share")?;
            xs.insert(first.x.clone());
            let slashed = entry.slashed || xs.len() > 1;
            if let Some(previous) = inner.seen.get_mut(&n) {
                previous.slashed |=
                    slashed || previous.first.x != first.x || previous.first.y != first.y;
                previous.xs.extend(xs);
                previous.at = previous.at.max(entry.at);
            } else {
                inner.seen.insert(
                    n,
                    Seen {
                        xs,
                        first,
                        slashed,
                        at: entry.at,
                    },
                );
                restored += 1;
            }
        }
        for (key, at) in snapshot.envs {
            if at < cutoff {
                continue;
            }
            let mut parts = key.splitn(3, '|');
            let (Some(n), Some(x), Some(nonce)) = (
                parts.next().and_then(legacy_field),
                parts.next().and_then(legacy_field),
                parts.next(),
            ) else {
                return Err("invalid live fingerprint".into());
            };
            if inner.seen.get(&n).is_some_and(|seen| seen.xs.contains(&x)) {
                inner
                    .seen_envelopes
                    .entry(format!("{n}|{x}|{nonce}"))
                    .and_modify(|t| *t = (*t).min(at))
                    .or_insert(at);
            }
        }
        tracing::info!("spent set restored: {restored} nullifiers");
        let mut index = BTreeMap::<_, Vec<_>>::new();
        for (n, v) in &inner.seen {
            index.entry(v.at).or_default().push((false, n.clone()));
        }
        for (key, at) in &inner.seen_envelopes {
            index.entry(*at).or_default().push((true, key.clone()));
        }
        inner.expiry = index;
        let mut disk = self.disk.lock().unwrap();
        disk.sequence = through;
        let replay = Replay {
            limit: self.limit,
            cutoff,
        };
        // Without a marked snapshot no valid journal holds even a partial frame. Refuse before
        // recovery could repair (truncate) the tail, so the original bytes are preserved.
        if !wal_required {
            match open_regular(&wal(path), File::options().read(true)) {
                Ok(file) => {
                    if !snapshot_exists {
                        return Err("spent snapshot missing while WAL exists".into());
                    }
                    if file.metadata().map_err(|e| e.to_string())?.len() != 0 {
                        return Err("spent WAL frames without snapshot marker".into());
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        let offset = recover(&wal(path), &mut inner, &mut disk.sequence, replay, sync)
            .map_err(|e| e.to_string())?;
        if !snapshot_exists && offset.is_some() {
            return Err("spent snapshot missing while WAL exists".into());
        }
        if snapshot_exists && wal_required && offset.is_none() {
            return Err("spent WAL missing".into());
        }
        if !wal_required {
            if offset.is_some_and(|len| len != 0) {
                return Err("spent WAL frames without snapshot marker".into());
            }
            disk.upgrade = Some(inner.snapshot());
        }
        disk.snapshot_exists = snapshot_exists;
        disk.wal_exists = offset.is_some();
        disk.offset = offset.unwrap_or(0);
        self.expire(&mut inner);
        // Recovery may queue sweeps directly in `dirty`: queued, not yet durable.
        self.queued
            .store(inner.dirty.len() as u64, Ordering::Release);
        Ok(())
    }

    /// Make every admission so far durable. Call before acknowledging a persistent admission;
    /// on error the batch stays pending and the next call retries it from the last commit.
    pub fn flush_checked(&self) -> io::Result<()> {
        let mut disk = self.disk.lock().unwrap();
        let (taken, cutoff) = {
            let mut inner = self.inner.lock().unwrap();
            self.expire(&mut inner);
            disk.retry.append(&mut inner.dirty);
            (self.queued.load(Ordering::Acquire), self.cutoff())
        };
        let Some(path) = &self.path else {
            return Ok(());
        };
        #[cfg(test)]
        if let Some(hook) = disk.hook.take() {
            hook();
        }
        if !disk.retry.is_empty() {
            Self::append(path, &mut disk, self.limit, cutoff)?;
        }
        // Only what this flush captured is durable, never a change queued during the sync.
        self.durable.fetch_max(taken, Ordering::AcqRel);
        Ok(())
    }

    /// The write-before-ack barrier: return once every change queued before this call is in
    /// the synced journal. Concurrent callers coalesce: one leads a single `flush_checked`
    /// on the blocking pool, the rest reuse its result when it covered them. An error means
    /// this caller's changes may not be durable and it must not acknowledge them; they stay
    /// queued for the next flush. A no-op without a state file.
    pub async fn commit(self: &Arc<Self>) -> io::Result<()> {
        if self.path.is_none() {
            return Ok(());
        }
        let target = self.queued.load(Ordering::Acquire);
        if self.durable.load(Ordering::Acquire) >= target {
            return Ok(());
        }
        let _leader = self.committer.lock().await;
        // A leader that finished while we waited may already have captured our change.
        if self.durable.load(Ordering::Acquire) >= target {
            return Ok(());
        }
        let set = Arc::clone(self);
        tokio::task::spawn_blocking(move || set.flush_checked())
            .await
            .map_err(io::Error::other)??;
        debug_assert!(self.durable.load(Ordering::Acquire) >= target);
        Ok(())
    }

    /// Are changes queued that no checked flush has made durable yet?
    #[cfg(test)]
    fn pending(&self) -> bool {
        self.durable.load(Ordering::Acquire) < self.queued.load(Ordering::Acquire)
    }

    /// Successful journal appends so far; each is one write and one fsync of the journal.
    #[cfg(test)]
    fn journal_appends(&self) -> u64 {
        self.disk.lock().unwrap_or_else(|e| e.into_inner()).appends
    }
    fn check_snapshot(path: &Path, disk: &Disk) -> io::Result<()> {
        if disk.snapshot_exists && !path.try_exists()? {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "spent snapshot missing",
            ));
        }
        Ok(())
    }
    fn append(path: &Path, disk: &mut Disk, limit: usize, cutoff: u64) -> io::Result<()> {
        Self::check_snapshot(path, disk)?;
        // Keep the baseline on failure, including a failed directory sync.
        if !disk.snapshot_exists {
            write_private(
                path,
                br#"{"version":1,"entries":[],"envs":[]}"#,
                File::sync_all,
                disk,
            )?;
            disk.snapshot_exists = true;
        } else if !disk.wal_exists {
            // A previous process may have exited between baseline rename and dir sync.
            #[cfg(unix)]
            File::open(parent(path))?.sync_all()?;
        }
        let mut file = open_regular(
            &wal(path),
            File::options().create(!disk.wal_exists).append(true),
        )?;
        if disk.upgrade.is_some() && file.metadata()?.len() != 0 {
            return Err(io::Error::other("unexpected spent WAL contents"));
        }
        if !disk.wal_exists {
            #[cfg(test)]
            disk.stop_at(Stop::Created)?;
            file.sync_all()?;
            #[cfg(test)]
            disk.stop_at(Stop::WalSynced)?;
            #[cfg(unix)]
            File::open(parent(path))?.sync_all()?;
            #[cfg(test)]
            disk.stop_at(Stop::WalPublished)?;
            disk.wal_exists = true;
        }
        if let Some(snapshot) = &mut disk.upgrade {
            snapshot.entries.retain(|e| e.at >= cutoff);
            snapshot.envs.retain(|(_, at)| *at >= cutoff);
        }
        if let Some(body) = disk
            .upgrade
            .as_ref()
            .map(|snapshot| snapshot.encode(limit))
            .transpose()?
        {
            // The empty WAL is durable. Publish v2 before writing even the first frame.
            write_private(path, &body, File::sync_all, disk)?;
            disk.upgrade = None;
        }
        if disk.retry.is_empty() {
            return Ok(());
        }
        let mut bytes = Vec::new();
        let mut sequence = disk.sequence;
        for op in &disk.retry {
            sequence = sequence
                .checked_add(1)
                .ok_or_else(|| io::Error::other("WAL sequence exhausted"))?;
            bytes.push(0x1e); // JSON cannot contain a raw record separator.
            let start = bytes.len();
            serde_json::to_writer(&mut bytes, &(sequence, op))?;
            let tag = Sha3_256::digest(&bytes[start..]);
            writeln!(bytes, " {}", hex::encode(tag))?;
        }
        // Roll back any partial batch from a failed write or sync before retrying.
        if file.metadata()?.len() < disk.offset {
            return Err(io::Error::other("short WAL"));
        }
        file.set_len(disk.offset)?;
        #[cfg(test)]
        if let Some(fault) = disk.fault.take() {
            let written = match fault {
                Fault::PartialWrite(n) => n.min(bytes.len()),
                Fault::Sync => bytes.len(),
            };
            file.write_all(&bytes[..written])?;
            return Err(io::Error::other("injected journal fault"));
        }
        file.write_all(&bytes)?;
        file.sync_all()?;
        #[cfg(test)]
        disk.stop_at(Stop::Appended)?;
        disk.offset += bytes.len() as u64;
        disk.sequence = sequence;
        disk.retry.clear();
        #[cfg(test)]
        {
            disk.appends += 1;
        }
        Ok(())
    }
    pub fn compact(&self) -> io::Result<()> {
        self.compact_with(File::sync_all)
    }
    fn compact_with(&self, sync: impl FnMut(&File) -> io::Result<()>) -> io::Result<()> {
        let mut disk = self.disk.lock().unwrap();
        let mut inner = self.inner.lock().unwrap();
        self.expire(&mut inner);
        let Some(path) = &self.path else {
            return Ok(());
        };
        // Capture the same prefix in both formats before replacing the snapshot.
        disk.retry.append(&mut inner.dirty);
        let taken = self.queued.load(Ordering::Acquire);
        let cutoff = self.cutoff();
        let mut snapshot = inner.snapshot();
        drop(inner);
        // Even an empty compaction installs a snapshot that requires a WAL.
        if !disk.retry.is_empty() || disk.upgrade.is_some() {
            Self::append(path, &mut disk, self.limit, cutoff)?;
        }
        self.durable.fetch_max(taken, Ordering::AcqRel);
        snapshot.through = Some(disk.sequence);
        let body = snapshot.encode(self.limit)?;
        // Validate even an empty journal before replacing its snapshot.
        let file = open_regular(&wal(path), File::options().write(true))?;
        if file.metadata()?.len() < disk.offset {
            return Err(io::Error::other("short WAL"));
        }
        Self::check_snapshot(path, &disk)?;
        write_private(path, &body, sync, &mut disk)?;
        if disk.offset != 0 {
            file.set_len(0)?;
            disk.offset = 0;
            #[cfg(test)]
            disk.stop_at(Stop::Truncated)?;
            file.sync_all()?;
            #[cfg(test)]
            disk.stop_at(Stop::ResetSynced)?;
        }
        Ok(())
    }
    pub async fn flush(self: &Arc<Self>) {
        let spent = Arc::clone(self);
        if let Err(e) = tokio::task::spawn_blocking(move || {
            if let Err(e) = spent.flush_checked() {
                tracing::warn!("spent flush failed: {e}");
            }
        })
        .await
        {
            tracing::warn!("spent set flush worker failed: {e}");
        }
    }

    pub async fn flush_periodically(self: Arc<Self>) {
        loop {
            tokio::time::sleep(FLUSH_INTERVAL).await;
            self.flush().await;
            // A concurrent commit may be syncing; never wait for disk I/O on a runtime worker.
            if self
                .disk
                .try_lock()
                .is_ok_and(|disk| disk.offset >= 16 * 1024 * 1024)
            {
                let set = self.clone();
                if let Err(error) = tokio::task::spawn_blocking(move || set.compact())
                    .await
                    .map_err(io::Error::other)
                    .and_then(|result| result)
                {
                    tracing::warn!(%error, "spent compaction failed");
                }
            }
        }
    }
}

fn open_regular(path: &Path, opts: &mut std::fs::OpenOptions) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // POSIX ignores O_NONBLOCK for regular files; FIFOs must not stall open.
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("expected a regular spent state file"));
    }
    Ok(file)
}

fn lock_state(path: &Path) -> io::Result<File> {
    let lock = open_regular(
        &path.with_added_extension("lock"),
        File::options().create(true).write(true).truncate(false),
    )?;
    lock.try_lock().map_err(|e| match e {
        std::fs::TryLockError::WouldBlock => io::Error::new(
            io::ErrorKind::WouldBlock,
            format!("{} already has a writer", path.display()),
        ),
        std::fs::TryLockError::Error(e) => e,
    })?;
    Ok(lock)
}

fn wal(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".wal");
    name.into()
}
fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}
/// The largest snapshot the loader reads, and so the largest compaction installs.
fn max_snapshot_bytes(limit: usize) -> u64 {
    (limit as u64)
        .saturating_mul(SNAPSHOT_BYTES_PER_ENTRY)
        .saturating_add(4096)
}

/// Read a whole file only if it is at most `max` bytes; refuse before allocating otherwise.
fn read_bounded(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let file = open_regular(path, File::options().read(true))?;
    let len = file.metadata()?.len();
    if len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file is {len} bytes, over the {max} byte limit"),
        ));
    }
    let mut bytes = Vec::with_capacity(len as usize);
    // The file may grow after the size check; never read past the limit.
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file is over the {max} byte limit"),
        ));
    }
    Ok(bytes)
}

#[derive(Clone, Copy)]
struct Replay {
    limit: usize,
    cutoff: u64,
}

/// Replay the journal one bounded frame at a time; memory never holds more than one frame.
fn recover(
    path: &Path,
    inner: &mut Inner,
    sequence: &mut u64,
    replay: Replay,
    mut sync: impl FnMut(&File) -> io::Result<()>,
) -> io::Result<Option<u64>> {
    let file = match open_regular(path, File::options().read(true).write(true)) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut reader = io::BufReader::new(file);
    let mut offset = 0u64;
    let mut line = Vec::new();
    loop {
        line.clear();
        (&mut reader)
            .take(MAX_FRAME as u64 + 1)
            .read_until(b'\n', &mut line)?;
        if line.is_empty() {
            break;
        }
        if line.len() > MAX_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("oversized WAL frame (over {MAX_FRAME} bytes)"),
            ));
        }
        let valid = line.strip_suffix(b"\n").and_then(|l| {
            let i = l.iter().rposition(|b| *b == b' ')?;
            let body = l[..i].strip_prefix(&[0x1e])?;
            (hex::encode(Sha3_256::digest(body)).as_bytes() == &l[i + 1..]).then_some(body)
        });
        let Some(body) = valid else {
            if line.ends_with(b"\n") || line[1..].contains(&0x1e) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "corrupt WAL frame",
                ));
            }
            reader.get_ref().set_len(offset)?;
            break;
        };
        offset += line.len() as u64;
        let (id, op): (u64, Change) = serde_json::from_slice(body)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "corrupt WAL frame"))?;
        if id <= *sequence {
            continue;
        }
        if id != *sequence + 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WAL sequence gap",
            ));
        }
        *sequence = id;
        match op {
            Change::Put(n, share, key, at) => {
                if at < replay.cutoff {
                    // Only sweeps are queued during recovery.
                    if inner.dirty.is_empty() {
                        inner.dirty.push(Change::Sweep(replay.cutoff));
                    }
                    continue;
                }
                // Admission applied the same limit, so this only trips on a lowered limit.
                if !inner.seen.contains_key(&n) && inner.full(replay.limit) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("WAL holds more than {} live entries", replay.limit),
                    ));
                }
                inner.put(n, share, key, at);
            }
            Change::Slash(n) => {
                if let Some(v) = inner.seen.get_mut(&n) {
                    v.slashed = true;
                }
            }
            Change::Sweep(c) => SpentSet::sweep(inner, c),
        }
    }
    // Even complete frames may only be visible in page cache after a failed
    // append. A nonzero offset lets future appends skip the directory sync,
    // and an exact replay may not append at all. Publish neither until synced.
    sync(reader.get_ref())?;
    #[cfg(unix)]
    sync(&File::open(parent(path))?)?;
    Ok(Some(offset))
}
fn write_private(
    path: &Path,
    body: &[u8],
    mut sync: impl FnMut(&File) -> io::Result<()>,
    _disk: &mut Disk,
) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::Builder::new()
        .prefix(".spent-")
        .suffix(".tmp")
        .tempfile_in(parent)?;
    tmp.write_all(body)?;
    #[cfg(test)]
    _disk.stop_at(Stop::TempWritten)?;
    sync(tmp.as_file())?;
    #[cfg(test)]
    _disk.stop_at(Stop::TempSynced)?;
    tmp.persist(path)?;
    #[cfg(test)]
    _disk.stop_at(Stop::Renamed)?;
    // On Unix, the directory sync commits the rename after the contents reach disk.
    #[cfg(unix)]
    sync(&File::open(parent)?)?;
    #[cfg(test)]
    _disk.stop_at(Stop::Published)?;
    Ok(())
}

/// Injectable Unix time for spent-set expiry and replay decisions.
trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

struct SystemClock;
impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        shadenet_service::clock::now_ms()
    }
}

#[cfg(test)]
/// A test clock that can also simulate wall-clock corrections.
struct ManualClock(std::sync::atomic::AtomicU64);
#[cfg(test)]
impl ManualClock {
    fn new(ms: u64) -> Self {
        Self(ms.into())
    }
    fn advance_ms(&self, ms: u64) {
        use std::sync::atomic::Ordering::SeqCst;
        let _ = self
            .0
            .fetch_update(SeqCst, SeqCst, |v| Some(v.saturating_add(ms)));
    }
    fn set_wall_ms(&self, ms: u64) {
        self.0.store(ms, std::sync::atomic::Ordering::SeqCst);
    }
}
#[cfg(test)]
impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[cfg(test)]
mod spent_wal_det;

#[cfg(test)]
mod tests {
    use super::*;

    fn set_for_test(epoch: u64, window: Duration, path: Option<PathBuf>) -> SpentSet {
        SpentSet::new(epoch, window, path).unwrap()
    }

    #[test]
    fn state_path_has_one_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent");
        let clock = Arc::new(ManualClock::new(0));
        let first = limited(&path, &clock, 1).unwrap();
        assert!(refused(&path, &clock, 1).contains("already has a writer"));
        drop(first);
        limited(&path, &clock, 1).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_wal_is_never_opened() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent");
        let target = dir.path().join("target");
        std::fs::write(&target, b"untouched").unwrap();
        let clock = Arc::new(ManualClock::new(0));
        let set = limited(&path, &clock, 1).unwrap();
        std::os::unix::fs::symlink(&target, wal(&path)).unwrap();
        set.admit("1", share("1"), None);
        assert!(set.flush_checked().is_err());
        drop(set);
        assert!(limited(&path, &clock, 1).is_err());
        assert_eq!(std::fs::read(target).unwrap(), b"untouched");
    }

    #[test]
    fn failed_appends_bound_pending_changes_across_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent");
        let clock = Arc::new(ManualClock::new(0));
        let set = limited(&path, &clock, 1).unwrap();
        std::fs::create_dir(wal(&path)).unwrap();
        for i in 0..2048 {
            assert_eq!(
                set.admit(&i.to_string(), share("1"), None),
                Admission::First
            );
            clock.advance_ms(2001);
            if i % 512 == 0 {
                assert!(set.flush_checked().is_err());
            }
        }
        for _ in 0..3 {
            assert_eq!(
                set.admit("2048", share("1"), None),
                Admission::Refused(REASON_SPENT_UNAVAILABLE)
            );
            assert!(!set.is_known("2048"));
            assert!(set.flush_checked().is_err());
            assert_eq!(set.disk.lock().unwrap().retry.len(), 4096);
        }
        std::fs::remove_dir(wal(&path)).unwrap();
        set.flush_checked().unwrap();
        assert_eq!(set.admit("2048", share("1"), None), Admission::First);
    }

    fn limited(path: &Path, clock: &Arc<ManualClock>, limit: usize) -> Result<SpentSet, String> {
        SpentSet::open(1, Duration::ZERO, Some(path.into()), clock.clone(), limit)
    }

    fn refused(path: &Path, clock: &Arc<ManualClock>, limit: usize) -> String {
        limited(path, clock, limit).err().expect("open must fail")
    }

    #[test]
    fn capacity_is_one_limit_for_admission_compaction_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent");
        let clock = Arc::new(ManualClock::new(10_000));
        let set = limited(&path, &clock, 3).unwrap();
        for n in ["1", "2", "3"] {
            assert_eq!(set.admit(n, share("1"), None), Admission::First);
        }
        assert_eq!(
            set.admit("4", share("1"), None),
            Admission::Refused(REASON_CAPACITY),
            "one admission over the limit"
        );
        assert_eq!(set.admit("1", share("1"), None), Admission::Replay);
        set.compact().unwrap();
        drop(set);
        let set = limited(&path, &clock, 3).expect("a full snapshot reopens");
        assert!(set.is_known("3") && !set.is_known("4"));
        drop(set);

        // A lowered limit refuses the live snapshot, but not once its entries have expired.
        assert!(refused(&path, &clock, 2).contains("live entries"));
        clock.advance_ms(2_001);
        let set = limited(&path, &clock, 2).expect("an expired snapshot reopens");
        assert!(!set.is_known("1"));
        // Expiry frees capacity for new admissions too.
        for n in ["4", "5"] {
            assert_eq!(set.admit(n, share("1"), None), Admission::First);
        }
        assert_eq!(
            set.admit("6", share("1"), None),
            Admission::Refused(REASON_CAPACITY)
        );
        set.compact().unwrap();
    }

    #[test]
    fn compaction_never_installs_a_snapshot_the_loader_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent");
        let clock = Arc::new(ManualClock::new(10_000));
        let set = limited(&path, &clock, 3).unwrap();
        set.admit("1", share("1"), None);
        set.compact().unwrap();
        let snapshot = std::fs::read(&path).unwrap();
        set.admit("2", share("1"), None);
        set.admit("3", share("1"), None);
        set.flush_checked().unwrap();
        let journal = std::fs::read(wal(&path)).unwrap();
        // Past the limit in memory (as a lowered limit or a bug would leave it).
        set.inner
            .lock()
            .unwrap()
            .put("4".into(), share("1"), "4|1|".into(), 10_000);
        let error = set.compact().unwrap_err();
        assert!(error.to_string().contains("journal kept"), "{error}");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            snapshot,
            "snapshot untouched"
        );
        assert!(
            std::fs::read(wal(&path)).unwrap().starts_with(&journal),
            "journal not truncated"
        );
        drop(set);
        let set = limited(&path, &clock, 3).expect("still reopens");
        assert!(set.is_known("3") && !set.is_known("4"));
    }

    #[test]
    fn full_backlog_still_collects_slash_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent");
        let clock = Arc::new(ManualClock::new(0));
        let set = limited(&path, &clock, 2).unwrap();
        std::fs::create_dir(wal(&path)).unwrap();
        // 2731 puts plus a sweep after each pair fill the 4096-change backlog.
        for i in 0..2731 {
            if i % 2 == 0 {
                clock.advance_ms(2001);
            }
            assert_eq!(
                set.admit(&i.to_string(), share("1"), None),
                Admission::First
            );
        }
        assert!(set.flush_checked().is_err());
        assert!(set.backlog_full());
        assert_eq!(
            set.admit("2730", share("2"), None),
            Admission::OverSpend {
                first: share("1"),
                second: share("2")
            }
        );
        assert_eq!(
            set.admit("2730", share("3"), None),
            Admission::Refused("rate-slashed")
        );
        assert!(
            matches!(set.inner.lock().unwrap().dirty.as_slice(), [Change::Slash(n)] if n == "2730")
        );
    }

    const LEGACY: &str = r#"{"version":1,"entries":[{"n":"9","xs":["1"],"first":{"x":"1","y":"9"},"slashed":false,"at":10000}],"envs":[["9|1|",10000]]}"#;

    #[test]
    fn v1_upgrade_fences_snapshot_only_readers_before_compaction() {
        // The old Rust reader ignored unknown fields and checked the version and sizes.
        #[derive(Deserialize)]
        struct V1 {
            version: u32,
            entries: Vec<Entry>,
            envs: Vec<(String, u64)>,
        }
        let rejects = |text: &str| {
            let s: V1 = serde_json::from_str(text).unwrap();
            s.version != 1 || s.entries.len() > 1_000_000 || s.envs.len() > 1_000_000
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent");
        let clock = Arc::new(ManualClock::new(10_000));
        assert!(!rejects(LEGACY));
        std::fs::write(&path, LEGACY).unwrap();
        let set = Arc::new(limited(&path, &clock, 2).unwrap());
        assert_eq!(set.admit("1", share("1"), None), Admission::First);
        runtime().block_on(set.commit()).unwrap();
        drop(set);

        // The gateway selftest loads these exact bytes. Only the WAL contains "1".
        let snapshot = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            snapshot,
            include_str!("../../../testdata/spent-v2.json").trim_end()
        );
        assert!(rejects(&snapshot));
        assert!(wal(&path).metadata().unwrap().len() > 0);
        let reopened = limited(&path, &clock, 2).unwrap();
        for n in ["9", "1"] {
            assert_eq!(reopened.admit(n, share("1"), None), Admission::Replay);
        }
    }

    #[test]
    fn inconsistent_snapshot_metadata_is_rejected_before_wal_repair() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent");
        let clock = Arc::new(ManualClock::new(10_000));
        let torn = b"\x1e[1,";
        std::fs::write(wal(&path), torn).unwrap();
        for header in [
            r#""version":1,"wal":true,"through":0"#,
            r#""version":1,"through":1"#,
            r#""version":2,"through":0"#,
            r#""version":2,"wal":false,"through":1"#,
            r#""version":2,"wal":true"#,
            r#""version":3,"wal":true,"through":0"#,
        ] {
            let body = format!(r#"{{{header},"entries":[],"envs":[]}}"#);
            std::fs::write(&path, body).unwrap();
            assert!(
                refused(&path, &clock, 2).contains("unsupported snapshot"),
                "{header}"
            );
            assert_eq!(std::fs::read(wal(&path)).unwrap(), torn);
        }
    }

    #[test]
    fn restart_at_each_publication_boundary() {
        use Stop::*;
        let publication = [TempWritten, TempSynced, Renamed, Published];
        let clock = Arc::new(ManualClock::new(10_000));
        for (legacy, compact) in [(false, false), (true, false), (false, true)] {
            let mut stops = publication.to_vec();
            if compact {
                stops.extend([Truncated, ResetSynced]);
            } else {
                stops.extend([Created, WalSynced, WalPublished]);
                if !legacy {
                    // Both the unmarked baseline and the marker use atomic replacement.
                    stops.extend(publication);
                }
            }
            stops.push(Appended);
            for (i, stop) in stops.into_iter().enumerate() {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("spent");
                if legacy {
                    std::fs::write(&path, LEGACY).unwrap();
                }
                let set = limited(&path, &clock, 3).unwrap();
                if compact {
                    set.admit("9", share("1"), None);
                    set.flush_checked().unwrap();
                }
                set.admit("1", share("1"), None);
                {
                    let mut disk = set.disk.lock().unwrap();
                    disk.stop = Some(stop);
                    disk.skip_first = i >= publication.len() && publication.contains(&stop);
                }
                let result = if compact {
                    set.compact()
                } else {
                    set.flush_checked()
                };
                assert_eq!(
                    result.unwrap_err().to_string(),
                    "simulated crash",
                    "{stop:?}"
                );
                drop(set);
                if legacy {
                    let snapshot: Snapshot =
                        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                    let upgraded = matches!(stop, Renamed | Published | Appended);
                    assert_eq!(snapshot.version, if upgraded { 2 } else { 1 }, "{stop:?}");
                    if upgraded {
                        assert!(wal(&path).exists());
                    }
                }
                let set = limited(&path, &clock, 3).unwrap();
                assert_eq!(set.is_known("9"), legacy || compact, "{stop:?}");
                assert_eq!(set.is_known("1"), compact || stop == Appended, "{stop:?}");
                set.admit("2", share("1"), None);
                set.flush_checked().unwrap();
                drop(set);
                let set = limited(&path, &clock, 3).unwrap();
                assert!(set.is_known("2"));
                assert_eq!(set.is_known("9"), legacy || compact);
            }
        }
    }

    #[test]
    fn restart_during_batch_write_or_sync() {
        let clock = Arc::new(ManualClock::new(10_000));
        for (legacy, compact) in [(false, false), (true, false), (false, true)] {
            for fault in [Fault::PartialWrite(0), Fault::PartialWrite(7), Fault::Sync] {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("spent");
                if legacy {
                    std::fs::write(&path, LEGACY).unwrap();
                }
                let set = limited(&path, &clock, 2).unwrap();
                if compact {
                    set.admit("9", share("1"), None);
                    set.flush_checked().unwrap();
                }
                set.admit("1", share("1"), None);
                set.disk.lock().unwrap().fault = Some(fault);
                let result = if compact {
                    set.compact()
                } else {
                    set.flush_checked()
                };
                assert!(result.is_err());
                drop(set);
                let set = limited(&path, &clock, 2).unwrap();
                assert_eq!(set.is_known("9"), legacy || compact);
                assert_eq!(set.is_known("1"), matches!(fault, Fault::Sync));
            }
        }
    }

    #[test]
    fn legacy_at_byte_limit_upgrades_only_live_entries() {
        for compact in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("spent");
            let clock = Arc::new(ManualClock::new(10_000));
            let mut legacy = LEGACY.replace("]]", r#"],["9|1|",0]]"#);
            legacy.insert_str(
                legacy.rfind("|\"").unwrap() + 1,
                &"x".repeat(max_snapshot_bytes(2) as usize - legacy.len()),
            );
            assert_eq!(legacy.len() as u64, max_snapshot_bytes(2));
            std::fs::write(&path, legacy).unwrap();
            let set = limited(&path, &clock, 2).unwrap();
            set.admit("1", share("1"), None);
            if compact {
                set.compact().unwrap()
            } else {
                set.flush_checked().unwrap()
            }
            drop(set);
            let set = limited(&path, &clock, 2).unwrap();
            assert!(set.is_known("1") && set.is_known("9"));
        }
    }

    #[test]
    fn legacy_live_at_byte_limit_unblocks_after_expiry() {
        for compact in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("spent");
            let clock = Arc::new(ManualClock::new(10_000));
            let mut legacy = LEGACY.to_string();
            legacy.insert_str(
                legacy.rfind("|\"").unwrap() + 1,
                &"x".repeat(max_snapshot_bytes(2) as usize - legacy.len()),
            );
            assert_eq!(legacy.len() as u64, max_snapshot_bytes(2));
            std::fs::write(&path, legacy).unwrap();
            let set = limited(&path, &clock, 2).unwrap();
            set.admit("1", share("1"), None);
            // Adding the WAL marker to a compact live-only file at the byte ceiling fails closed.
            assert!(if compact {
                set.compact()
            } else {
                set.flush_checked()
            }
            .is_err());
            // Once the oversized legacy entry expires, the cached upgrade drops it and unblocks.
            clock.advance_ms(2_001);
            set.admit("2", share("1"), None);
            if compact {
                set.compact().unwrap()
            } else {
                set.flush_checked().unwrap()
            }
            drop(set);
            let set = limited(&path, &clock, 2).unwrap();
            assert!(set.is_known("2") && !set.is_known("9"));
        }
    }

    #[test]
    fn unmarked_pairings_with_any_journal_bytes_are_refused_untouched() {
        for legacy in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("spent");
            let clock = Arc::new(ManualClock::new(10_000));
            if legacy {
                std::fs::write(&path, LEGACY).unwrap();
            }
            // An incomplete first frame: recovery alone would truncate it as a torn tail.
            let torn = b"\x1e[1,{\"Sweep\":1}]";
            std::fs::write(wal(&path), torn).unwrap();
            let error = refused(&path, &clock, 2);
            let expected = if legacy {
                "spent WAL frames without snapshot marker"
            } else {
                "spent snapshot missing while WAL exists"
            };
            assert!(error.contains(expected), "{error}");
            assert_eq!(
                std::fs::read(wal(&path)).unwrap(),
                torn,
                "journal preserved"
            );
            assert_eq!(path.exists(), legacy, "no snapshot created");
        }
    }

    #[test]
    fn no_op_compaction_requires_empty_journal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent");
        let clock = Arc::new(ManualClock::new(0));
        let set = limited(&path, &clock, 2).unwrap();
        set.admit("1", share("1"), None);
        set.compact().unwrap();
        assert_eq!(wal(&path).metadata().unwrap().len(), 0);
        std::fs::remove_file(wal(&path)).unwrap();
        assert_eq!(set.compact().unwrap_err().kind(), io::ErrorKind::NotFound);
        drop(set);
        assert!(refused(&path, &clock, 2).contains("spent WAL missing"));
    }

    #[test]
    fn missing_snapshot_blocks_append_compaction_and_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent");
        let clock = Arc::new(ManualClock::new(0));
        let set = limited(&path, &clock, 2).unwrap();
        set.admit("1", share("1"), None);
        set.compact().unwrap();
        std::fs::remove_file(&path).unwrap();
        set.admit("2", share("1"), None);
        assert_eq!(
            set.flush_checked().unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(set.compact().unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(!path.exists());
        drop(set);
        assert!(refused(&path, &clock, 2).contains("spent snapshot missing while WAL exists"));
    }

    #[test]
    fn empty_compaction_leaves_a_reopenable_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent");
        let clock = Arc::new(ManualClock::new(0));
        limited(&path, &clock, 2).unwrap().compact().unwrap();
        limited(&path, &clock, 2).unwrap();
    }

    #[test]
    fn restart_requires_wal_after_first_flush_compaction_or_legacy_upgrade() {
        for (legacy, compact) in [(false, false), (false, true), (true, false)] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("spent");
            let clock = Arc::new(ManualClock::new(0));
            if legacy {
                std::fs::write(&path, br#"{"version":1,"entries":[],"envs":[]}"#).unwrap();
            }
            let set = limited(&path, &clock, 2).unwrap();
            set.admit("1", share("1"), None);
            set.flush_checked().unwrap();
            if compact {
                set.compact().unwrap();
            }
            drop(set);
            let snapshot: Snapshot =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            assert_eq!(snapshot.version, 2);
            assert!(snapshot.wal);
            assert_eq!(snapshot.through.unwrap() > 0, compact);
            std::fs::remove_file(wal(&path)).unwrap();
            assert!(refused(&path, &clock, 2).contains("spent WAL missing"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn fifo_state_files_are_refused_without_blocking() {
        use std::os::unix::ffi::OsStrExt;

        for name in ["spent.lock", "spent", "spent.wal"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("spent");
            if name == "spent.wal" {
                std::fs::write(&path, br#"{"version":1,"entries":[],"envs":[]}"#).unwrap();
            }
            let fifo =
                std::ffi::CString::new(dir.path().join(name).as_os_str().as_bytes()).unwrap();
            // SAFETY: fifo owns the NUL-terminated path for the duration of the call.
            assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let clock = Arc::new(ManualClock::new(0));
                tx.send(limited(&path, &clock, 2).is_err()).unwrap();
            });
            assert!(
                rx.recv_timeout(Duration::from_secs(2)).unwrap(),
                "accepted {name}"
            );
        }
    }

    #[test]
    fn missing_wal_is_not_recreated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent");
        let clock = Arc::new(ManualClock::new(0));
        let set = limited(&path, &clock, 2).unwrap();
        set.admit("1", share("1"), None);
        set.flush_checked().unwrap();
        std::fs::remove_file(wal(&path)).unwrap();
        set.admit("2", share("1"), None);
        assert_eq!(
            set.flush_checked().unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(!wal(&path).exists());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_snapshot_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent");
        let clock = Arc::new(ManualClock::new(0));
        limited(&path, &clock, 2).unwrap().compact().unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(path, &link).unwrap();
        assert!(limited(&link, &clock, 2).is_err());
    }

    #[test]
    fn expired_wal_tail_does_not_exceed_lowered_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent");
        let clock = Arc::new(ManualClock::new(10_000));
        let set = limited(&path, &clock, 2).unwrap();
        set.admit("1", share("1"), None);
        clock.set_wall_ms(0);
        set.admit("2", share("1"), None);
        set.flush_checked().unwrap();
        drop(set);
        clock.set_wall_ms(10_000);
        let set = limited(&path, &clock, 1).unwrap();
        assert!(set.is_known("1"));
        assert!(!set.is_known("2"));
        assert!(matches!(
            set.inner.lock().unwrap().dirty.as_slice(),
            [Change::Sweep(_)]
        ));
    }

    #[test]
    fn replay_applies_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent");
        let clock = Arc::new(ManualClock::new(10_000));
        let set = limited(&path, &clock, 3).unwrap();
        for n in ["1", "2", "3"] {
            set.admit(n, share("1"), None);
        }
        set.flush_checked().unwrap();
        drop(set);
        assert!(refused(&path, &clock, 2).contains("live entries"));
        clock.advance_ms(2_001);
        let set = limited(&path, &clock, 2).expect("expired journal entries do not count");
        assert!(!set.is_known("1"));
    }

    #[test]
    fn oversized_files_and_frames_fail_closed_before_allocation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent");
        let clock = Arc::new(ManualClock::new(10_000));
        let max = max_snapshot_bytes(1);
        let padding = " ".repeat(max as usize);
        std::fs::write(
            &path,
            format!("{{\"version\":1,\"entries\":[],\"envs\":[]}}{padding}"),
        )
        .unwrap();
        let error = refused(&path, &clock, 1);
        assert!(error.contains("byte limit"), "{error}");
        assert!(
            limited(&path, &clock, 4).is_ok(),
            "the same file fits a larger limit"
        );

        std::fs::remove_file(&path).unwrap();
        let set = limited(&path, &clock, 4).unwrap();
        set.admit("1", share("1"), None);
        set.flush_checked().unwrap();
        drop(set);
        let good = std::fs::read(wal(&path)).unwrap();
        // A frame longer than any append can write is corruption, even as the last frame.
        for tail in [vec![b'x'; MAX_FRAME + 1], vec![0x1e; 10 * MAX_FRAME]] {
            std::fs::write(wal(&path), [good.as_slice(), &tail].concat()).unwrap();
            let error = refused(&path, &clock, 4);
            assert!(error.contains("oversized WAL frame"), "{error}");
        }
        // A torn frame below the bound is still a disposable tail.
        std::fs::write(wal(&path), [good.as_slice(), &[b'x'; MAX_FRAME]].concat()).unwrap();
        assert!(limited(&path, &clock, 4).unwrap().is_known("1"));
        assert_eq!(std::fs::read(wal(&path)).unwrap(), good);
    }

    #[test]
    fn an_oversized_admission_is_refused_before_it_reaches_the_journal() {
        let set = set_for_test(120, Duration::ZERO, None);
        let nonce = "x".repeat(MAX_ADMISSION_BYTES);
        assert_eq!(
            set.admit("1", share("1"), Some(&nonce)),
            Admission::Refused(REASON_CAPACITY)
        );
        assert_eq!(set.admit("1", share("1"), Some("ok")), Admission::First);
    }

    #[test]
    fn journal_write_and_sync_faults_retry_from_the_committed_prefix() {
        for fault in [
            Fault::PartialWrite(0),
            Fault::PartialWrite(7),
            Fault::PartialWrite(usize::MAX),
            Fault::Sync,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("spent");
            let clock = Arc::new(ManualClock::new(10_000));
            let set = limited(&path, &clock, 100).unwrap();
            set.admit("1", share("1"), None);
            set.admit("2", share("1"), None);
            set.flush_checked().unwrap();
            let committed = std::fs::read(wal(&path)).unwrap();
            assert_eq!(set.disk.lock().unwrap().sequence, 2);

            set.admit("3", share("1"), None);
            set.admit("1", share("2"), None);
            set.disk.lock().unwrap().fault = Some(fault);
            assert!(set.flush_checked().is_err());
            assert!(std::fs::read(wal(&path)).unwrap().starts_with(&committed));
            assert_eq!(set.disk.lock().unwrap().sequence, 2, "no sequence consumed");
            set.admit("4", share("1"), None);
            set.flush_checked().unwrap();
            assert_eq!(set.disk.lock().unwrap().sequence, 5);
            drop(set);

            let journal = std::fs::read(wal(&path)).unwrap();
            assert!(
                journal.starts_with(&committed),
                "the committed prefix is kept"
            );
            let ids: Vec<u64> = journal
                .split(|b| *b == b'\n')
                .filter(|l| !l.is_empty())
                .map(|l| {
                    let body = &l[1..l.iter().rposition(|b| *b == b' ').unwrap()];
                    serde_json::from_slice::<(u64, Change)>(body).unwrap().0
                })
                .collect();
            assert_eq!(ids, [1, 2, 3, 4, 5], "one contiguous sequence");
            let set = limited(&path, &clock, 100).unwrap();
            assert_eq!(
                set.admit("1", share("1"), None),
                Admission::Refused("rate-slashed")
            );
            for n in ["2", "3", "4"] {
                assert!(set.is_known(n));
            }
        }
    }

    fn share(x: &str) -> Share {
        Share {
            x: x.into(),
            y: "9".into(),
        }
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap()
    }

    /// Reopen a copy of the files on disk, as a crash would leave them: no flush, no
    /// shutdown hook, only what an earlier checked flush synced.
    fn crash_copy(dir: &Path, clock: &Arc<ManualClock>) -> (SpentSet, tempfile::TempDir) {
        let copy = tempfile::tempdir().unwrap();
        for file in std::fs::read_dir(dir).unwrap() {
            let file = file.unwrap();
            std::fs::copy(file.path(), copy.path().join(file.file_name())).unwrap();
        }
        (
            limited(&copy.path().join("spent"), clock, 1000).unwrap(),
            copy,
        )
    }

    #[test]
    fn an_acknowledged_admission_survives_a_crash() {
        let rt = runtime();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent");
        let clock = Arc::new(ManualClock::new(10_000));
        let set = Arc::new(limited(&path, &clock, 1000).unwrap());
        assert_eq!(set.admit("1", share("1"), None), Admission::First);
        // Not committed yet: a crash here reopens the budget, which is why the node waits.
        assert!(set.pending());
        assert!(!crash_copy(dir.path(), &clock).0.is_known("1"));
        rt.block_on(set.commit()).unwrap();
        assert!(!set.pending());
        assert!(matches!(
            set.admit("1", share("2"), None),
            Admission::OverSpend { .. }
        ));
        rt.block_on(set.commit()).unwrap();
        // Drop without any flush or compaction: only the committed journal remains.
        drop(set);
        let reopened = limited(&path, &clock, 1000).unwrap();
        assert_eq!(
            reopened.admit("1", share("1"), None),
            Admission::Refused("rate-slashed"),
            "the acknowledged first share and slash survived the crash"
        );
    }

    #[test]
    fn a_failed_commit_is_an_error_and_the_change_stays_pending() {
        let rt = runtime();
        for fault in [Fault::PartialWrite(3), Fault::Sync] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("spent");
            let clock = Arc::new(ManualClock::new(10_000));
            let set = Arc::new(limited(&path, &clock, 1000).unwrap());
            assert_eq!(set.admit("1", share("1"), None), Admission::First);
            set.disk.lock().unwrap().fault = Some(fault);
            assert!(rt.block_on(set.commit()).is_err(), "the caller must refuse");
            assert!(set.pending());
            assert_eq!(set.journal_appends(), 0);
            // A torn write leaves no valid frame. After a failed sync the bytes may still
            // reach disk: a consumed but unacknowledged budget, the fail-closed direction.
            if let Fault::PartialWrite(_) = fault {
                assert!(!crash_copy(dir.path(), &clock).0.is_known("1"));
            }
            // The next barrier retries the same change from the committed prefix.
            rt.block_on(set.commit()).unwrap();
            assert!(!set.pending());
            assert!(crash_copy(dir.path(), &clock).0.is_known("1"));
        }
    }

    #[test]
    fn concurrent_commits_coalesce_into_few_appends() {
        const N: u64 = 64;
        let rt = runtime();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent");
        let clock = Arc::new(ManualClock::new(10_000));
        let set = Arc::new(limited(&path, &clock, 1000).unwrap());
        // Hold the first flush after it captured its batch until every admission is queued,
        // so the schedule is deterministic: one leader, then one follower flush for the rest.
        let gate = Arc::clone(&set);
        set.disk.lock().unwrap().hook = Some(Box::new(move || {
            while gate.queued.load(Ordering::Acquire) < N {
                std::thread::yield_now();
            }
        }));
        let tasks: Vec<_> = (0..N)
            .map(|i| {
                let set = Arc::clone(&set);
                rt.spawn(async move {
                    assert_eq!(
                        set.admit(&i.to_string(), share("1"), None),
                        Admission::First
                    );
                    set.commit().await
                })
            })
            .collect();
        for task in tasks {
            rt.block_on(task).unwrap().unwrap();
        }
        let appends = set.journal_appends();
        assert!(appends <= 2, "{N} admissions took {appends} appends");
        let (crashed, _copy) = crash_copy(dir.path(), &clock);
        assert!((0..N).all(|i| crashed.is_known(&i.to_string())));
    }

    #[test]
    fn recovery_syncs_complete_frames_before_replay() {
        let clock = Arc::new(ManualClock::new(10_000));
        let window = Duration::from_secs(5);
        let rt = runtime();
        for failure in [
            None,
            Some(false),
            #[cfg(unix)]
            Some(true),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("spent");
            let open = || SpentSet::open(120, window, Some(path.clone()), clock.clone(), 100);
            let set = Arc::new(open().unwrap());
            assert_eq!(set.admit("a", share("1"), Some("x")), Admission::First);
            set.disk.lock().unwrap().fault = Some(Fault::Sync);
            assert!(rt.block_on(set.commit()).is_err());
            drop(set);
            let bytes = std::fs::read(wal(&path)).unwrap();
            let mut calls = Vec::new();
            let result = SpentSet::open_with_sync(
                120,
                window,
                Some(path.clone()),
                clock.clone(),
                100,
                |file| {
                    let directory = file.metadata()?.is_dir();
                    calls.push(directory);
                    if failure == Some(directory) {
                        return Err(io::Error::other("recovery sync failure"));
                    }
                    file.sync_all()
                },
            );
            assert_eq!(
                calls,
                if cfg!(unix) && failure != Some(false) {
                    vec![false, true]
                } else {
                    vec![false]
                }
            );
            let recovered = Arc::new(if failure.is_some() {
                assert!(result.err().unwrap().contains("recovery sync failure"));
                open().unwrap()
            } else {
                result.unwrap()
            });
            assert_eq!(
                recovered.admit("a", share("1"), Some("x")),
                Admission::Replay
            );
            rt.block_on(recovered.commit()).unwrap();
            assert_eq!(recovered.journal_appends(), 0);
            assert_eq!(std::fs::read(wal(&path)).unwrap(), bytes);
        }
    }

    fn pause_flush(set: &SpentSet) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (entered, paused) = std::sync::mpsc::channel();
        let (release, resume) = std::sync::mpsc::channel();
        set.disk.lock().unwrap().hook = Some(Box::new(move || {
            entered.send(()).unwrap();
            let _ = resume.recv();
        }));
        (paused, release)
    }

    #[test]
    fn cancelled_leader_keeps_followers_pending() {
        use std::{
            future::Future,
            task::{Context, Waker},
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent");
        let clock = Arc::new(ManualClock::new(10_000));
        let open = || {
            Arc::new(
                SpentSet::open(
                    120,
                    Duration::from_secs(5),
                    Some(path.clone()),
                    clock.clone(),
                    100,
                )
                .unwrap(),
            )
        };
        let set = open();
        runtime().block_on(async {
            let mut cx = Context::from_waker(Waker::noop());
            let (paused, release) = pause_flush(&set);
            assert_eq!(set.admit("a", share("1"), Some("x")), Admission::First);
            let mut leader = Box::pin(set.commit());
            assert!(leader.as_mut().poll(&mut cx).is_pending());
            paused.recv_timeout(Duration::from_secs(10)).unwrap();
            assert_eq!(set.admit("b", share("2"), Some("y")), Admission::First);
            let mut follower = Box::pin(set.commit());
            assert!(follower.as_mut().poll(&mut cx).is_pending());
            assert_eq!(set.admit("b", share("2"), Some("y")), Admission::Replay);
            let mut replay = Box::pin(set.commit());
            assert!(replay.as_mut().poll(&mut cx).is_pending());
            drop(leader);
            assert!(follower.as_mut().poll(&mut cx).is_pending());
            assert!(replay.as_mut().poll(&mut cx).is_pending());
            release.send(()).unwrap();
            follower.await.unwrap();
            assert_eq!(set.durable.load(Ordering::Acquire), 2);
            replay.await.unwrap();
            assert_eq!(set.journal_appends(), 2);
        });
        drop(set);
        let recovered = open();
        assert!(recovered.is_known("a") && recovered.is_known("b"));
    }

    #[test]
    fn slash_handoff_precedes_cancellable_flush() {
        use std::{
            future::Future,
            task::{Context, Waker},
        };
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock::new(10_000));
        let set = Arc::new(limited(&dir.path().join("spent"), &clock, 100).unwrap());
        assert_eq!(set.admit("a", share("1"), None), Admission::First);
        let (paused, release) = pause_flush(&set);
        let submitted = std::cell::Cell::new(false);
        runtime().block_on(async {
            let admission = set.admit("a", share("2"), None);
            let mut reply = Box::pin(crate::node::finish_admission(&set, admission, |a, b| {
                assert_eq!((a.x.as_str(), b.x.as_str()), ("1", "2"));
                submitted.set(true);
            }));
            assert!(reply
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending());
            paused.recv_timeout(Duration::from_secs(10)).unwrap();
            assert!(submitted.get());
            drop(reply);
            release.send(()).unwrap();
        });
        assert!(!set.pending());
    }

    #[test]
    fn a_waiter_is_never_released_by_an_older_flush() {
        let rt = runtime();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent");
        let clock = Arc::new(ManualClock::new(10_000));
        let set = Arc::new(limited(&path, &clock, 1000).unwrap());
        assert_eq!(set.admit("a", share("1"), None), Admission::First);
        // B is admitted after A's flush captured its batch but before that flush syncs.
        let late = Arc::clone(&set);
        set.disk.lock().unwrap().hook = Some(Box::new(move || {
            assert_eq!(late.admit("b", share("1"), None), Admission::First);
        }));
        rt.block_on(set.commit()).unwrap();
        assert_eq!(set.journal_appends(), 1);
        let (crashed, _copy) = crash_copy(dir.path(), &clock);
        assert!(crashed.is_known("a") && !crashed.is_known("b"));
        // A's flush completed, but it does not cover B: B's barrier must flush again.
        assert!(set.pending());
        rt.block_on(set.commit()).unwrap();
        assert_eq!(set.journal_appends(), 2);
        assert!(crash_copy(dir.path(), &clock).0.is_known("b"));
        // Nothing pending: a replay or a second barrier returns without touching the disk.
        rt.block_on(set.commit()).unwrap();
        assert_eq!(set.journal_appends(), 2);
    }

    #[test]
    fn without_a_state_file_the_barrier_is_a_no_op() {
        let set = Arc::new(set_for_test(120, Duration::ZERO, None));
        assert_eq!(set.admit("1", share("1"), None), Admission::First);
        assert!(!set.pending());
        runtime().block_on(set.commit()).unwrap();
        assert_eq!(set.journal_appends(), 0);
    }

    #[test]
    fn first_then_replay_then_over_spend() {
        let set = set_for_test(120, Duration::from_secs(5), None);
        assert!(matches!(
            set.admit("n1", share("1"), Some("a")),
            Admission::First
        ));
        assert!(matches!(
            set.admit("n1", share("1"), Some("a")),
            Admission::Replay
        ));
        assert!(matches!(
            set.admit("n1", share("1"), Some("other")),
            Admission::Refused("replayed-envelope")
        ));
        match set.admit("n1", share("2"), Some("b")) {
            Admission::OverSpend { first, second } => {
                assert_eq!(first.x, "1");
                assert_eq!(second.x, "2");
            }
            _ => panic!("a second distinct share is an over-spend"),
        }
        assert!(matches!(
            set.admit("n1", share("3"), None),
            Admission::Refused("rate-slashed")
        ));
        assert!(matches!(
            set.admit("n2", share("1"), None),
            Admission::First
        ));
    }

    #[test]
    fn a_replay_outside_the_window_is_refused() {
        let set = set_for_test(120, Duration::ZERO, None);
        assert!(matches!(set.admit("n", share("1"), None), Admission::First));
        std::thread::sleep(Duration::from_millis(2));
        assert!(matches!(
            set.admit("n", share("1"), None),
            Admission::Refused("replayed-envelope")
        ));
    }

    #[test]
    fn shared_v1_admission() {
        let path = std::env::temp_dir().join(format!("spent-v1-{}.json", std::process::id()));
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../testdata/spent-v1.json")).unwrap();
        let now = SystemClock.now_ms();
        for e in &mut snapshot.entries {
            e.at = now - e.at;
        }
        for (_, at) in &mut snapshot.envs {
            *at = now - *at;
        }
        std::fs::write(&path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
        let set = set_for_test(120, Duration::from_secs(5), Some(path.clone()));
        assert!(matches!(
            set.admit("11", share("1"), Some("a|b")),
            Admission::Replay
        ));
        // The fixture holds each retry twice, in both orders, so only the earliest time wins.
        for nonce in ["late|retry", "early|retry"] {
            assert!(matches!(
                set.admit("11", share("1"), Some(nonce)),
                Admission::Refused("replayed-envelope")
            ));
        }
        for n in ["12", "13"] {
            assert!(matches!(
                set.admit(n, share("3"), None),
                Admission::Refused("rate-slashed")
            ));
        }
        drop(set);
        snapshot.entries[3].n = "invalid".into();
        std::fs::write(&path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
        let error = SpentSet::new(120, Duration::from_secs(5), Some(path.clone()))
            .err()
            .unwrap();
        assert!(error.contains(&path.display().to_string()), "{error}");
        assert!(error.contains("do not delete"), "{error}");
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn sync_failures_release_admission_and_leave_the_snapshot_dirty() {
        for failure in [
            "file",
            #[cfg(unix)]
            "directory",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("spent-set.json");
            let set = set_for_test(120, Duration::ZERO, Some(path.clone()));
            let _ = set.compact();
            let previous = std::fs::read(&path).unwrap();
            set.admit("11", share("1"), None);

            let mut calls = Vec::new();
            let _ = set.compact_with(|fd| {
                assert!(
                    set.inner.try_lock().is_ok(),
                    "disk I/O held the admission lock"
                );
                let stage = if fd.metadata()?.is_dir() {
                    "directory"
                } else {
                    "file"
                };
                calls.push(stage);
                if stage == failure {
                    return Err(io::Error::other("injected sync failure"));
                }
                fd.sync_all()
            });

            let installed = std::fs::read(&path).unwrap();
            if failure == "file" {
                assert_eq!(calls, ["file"]);
                assert_eq!(installed, previous);
                // The changed state must be retried even without a new admission.
                let _ = set.compact();
                assert_ne!(std::fs::read(&path).unwrap(), previous);
            } else {
                assert_eq!(calls, ["file", "directory"]);
                assert_ne!(installed, previous, "rename must precede directory sync");
                // Expire the new entry. The desired state now matches the last successful
                // flush, but the rename installed different bytes before the sync failed.
                SpentSet::sweep(&mut set.inner.lock().unwrap(), u64::MAX);
                let _ = set.compact();
                assert!(
                    serde_json::from_slice::<Snapshot>(&std::fs::read(&path).unwrap())
                        .unwrap()
                        .entries
                        .is_empty()
                );
            }
            assert!(std::fs::read_dir(dir.path()).unwrap().count() <= 3);
        }
    }

    #[test]
    fn failed_snapshot_replacement_cleans_up_and_retries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent-set.json");
        let set = set_for_test(120, Duration::ZERO, Some(path.clone()));
        std::fs::create_dir(&path).unwrap();
        let _ = set.compact();
        assert!(path.is_dir());
        assert!(std::fs::read_dir(dir.path()).unwrap().count() <= 3);

        std::fs::remove_dir(&path).unwrap();
        let _ = set.compact();
        let snapshot: Snapshot = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(snapshot.version, 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn the_snapshot_round_trips_live_entries_only() {
        let dir = std::env::temp_dir().join(format!("shadenet-node-spent-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("spent-set.json");
        let set = set_for_test(120, Duration::from_secs(5), Some(path.clone()));
        assert!(matches!(
            set.admit("11", share("1"), Some("a")),
            Admission::First
        ));
        let _ = set.compact();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("{\"version\":2,\"entries\":[{\"n\":\"11\",\"xs\":[\"1\"],\"first\":{\"x\":\"1\",\"y\":\"9\"},\"slashed\":false,\"at\":"));
        assert!(text.contains("\"envs\":[[\"11|1|a\","));

        std::fs::write(&path, text.replace("\"11", "\"0x0b")).unwrap();
        drop(set);
        let restored = set_for_test(120, Duration::from_secs(5), Some(path.clone()));
        assert!(matches!(
            restored.admit("11", share("1"), Some("a")),
            Admission::Replay
        ));

        std::thread::sleep(Duration::from_millis(2));
        drop(restored);
        let expired = set_for_test(0, Duration::from_secs(5), Some(path));
        assert!(matches!(
            expired.admit("11", share("1"), Some("a")),
            Admission::First
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

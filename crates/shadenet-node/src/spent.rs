//! Nullifier spent set (`gateway.mjs` `makeSpentSet`, `makeSpentStatePersister`): one proof
//! share per nullifier, an honest-retry window for an exact replay, over-spend detection on a
//! second distinct share, and a restart snapshot that keeps budgets closed across a restart.
//!
//! Durability boundary: [`SpentSet::admit`] changes memory only. A change is durable once a
//! later [`SpentSet::flush_checked`] (or [`SpentSet::compact`]) returns `Ok`; a failed call
//! keeps the pending batch for the next attempt. A caller that acknowledges an admission
//! before a checked flush accepts losing it on a crash: with [`SpentSet::flush_periodically`]
//! that loss window is the flush interval (two seconds) plus any run of failed flushes. A
//! caller that needs durable acknowledgements awaits `flush_checked` (batched if it likes)
//! before it answers.
//!
//! Capacity: one limit bounds both the live nullifiers and the live envelope fingerprints.
//! Admission refuses a new nullifier at the limit after expiring what it can, replay enforces
//! the same limit, compaction refuses to install a snapshot the loader would reject, and the
//! loader applies the limit to live entries only, so a snapshot whose entries have expired
//! always reopens. Recovery reads the snapshot under a byte ceiling derived from the limit and
//! streams the journal one bounded frame at a time.

use sha3::{Digest, Sha3_256};
use shadenet_service::clock::{Clock, SystemClock};
use std::collections::BTreeMap;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use shadenet_rln::tree::{fr_to_dec, parse_fr};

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

#[derive(Serialize, Deserialize)]
struct Snapshot {
    version: u32,
    entries: Vec<Entry>,
    envs: Vec<(String, u64)>,
    // A renamed snapshot can coexist with all or part of the previous log.
    #[serde(default)]
    through: u64,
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
    sequence: u64,
    offset: u64,
    retry: Vec<Change>,
    #[cfg(test)]
    fault: Option<Fault>,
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
    inner: Mutex<Inner>,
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
    pub fn new_with_clock(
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
        let set = Self {
            inner: Mutex::default(),
            disk: Mutex::default(),
            clock,
            ttl: Duration::from_secs(epoch_seconds.saturating_mul(2)),
            replay_window,
            path,
            limit,
        };
        set.load().map_err(|e| {
            let file = set
                .path
                .as_ref()
                .map_or_else(String::new, |p| format!(" {}", p.display()));
            format!(
                "cannot restore spent snapshot{file}: {e} (do not delete it; move it aside only \
                 if you accept reopening budgets for up to two epochs)"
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
                self.expire(&mut inner);
                if inner.full(self.limit) {
                    tracing::warn!(limit = self.limit, "spent set full, admission refused");
                    return Admission::Refused(REASON_CAPACITY);
                }
            }
            if self.path.is_some() {
                inner.dirty.push(Change::Put(
                    nullifier.into(),
                    share.clone(),
                    envelope_key.clone(),
                    now,
                ));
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
        seen.slashed = true;
        let first = seen.first.clone();
        if self.path.is_some() {
            inner.dirty.push(Change::Slash(nullifier.into()));
        }
        Admission::OverSpend {
            first,
            second: share,
        }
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
            Self::sweep(inner, cutoff);
            if self.path.is_some() {
                inner.dirty.push(Change::Sweep(cutoff));
            }
        }
    }
    fn cutoff(&self) -> u64 {
        self.clock
            .now_ms()
            .saturating_sub(u64::try_from(self.ttl.as_millis()).unwrap_or(u64::MAX))
    }

    fn load(&self) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let snapshot: Snapshot = match read_bounded(path, max_snapshot_bytes(self.limit)) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| e.to_string())?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Snapshot {
                through: 0,
                version: 1,
                entries: vec![],
                envs: vec![],
            },
            Err(e) => return Err(e.to_string()),
        };

        if snapshot.version != 1 {
            return Err("unsupported snapshot".into());
        }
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
        disk.sequence = snapshot.through;
        let replay = Replay {
            limit: self.limit,
            cutoff,
        };
        disk.offset = recover(&wal(path), &mut inner, &mut disk.sequence, replay)
            .map_err(|e| e.to_string())?;
        self.expire(&mut inner);
        Ok(())
    }

    /// Make every admission so far durable. Call before acknowledging a persistent admission;
    /// on error the batch stays pending and the next call retries it from the last commit.
    pub fn flush_checked(&self) -> io::Result<()> {
        let mut disk = self.disk.lock().unwrap();
        {
            let mut inner = self.inner.lock().unwrap();
            self.expire(&mut inner);
            disk.retry.append(&mut inner.dirty);
        }
        let Some(path) = &self.path else {
            return Ok(());
        };
        Self::append(path, &mut disk)
    }
    fn append(path: &Path, disk: &mut Disk) -> io::Result<()> {
        if disk.retry.is_empty() {
            return Ok(());
        }
        if !path.try_exists()? {
            write_private(
                path,
                br#"{"version":1,"entries":[],"envs":[]}"#,
                File::sync_all,
            )?;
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
        let mut opts = File::options();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(wal(path))?;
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
        #[cfg(unix)]
        if disk.offset == 0 {
            File::open(parent(path))?.sync_all()?;
        }
        disk.offset += bytes.len() as u64;
        disk.sequence = sequence;
        disk.retry.clear();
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
        let mut snapshot = Snapshot {
            through: 0,
            version: 1,
            entries: inner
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
            envs: inner
                .seen_envelopes
                .iter()
                .map(|(k, at)| (k.clone(), *at))
                .collect(),
        };
        drop(inner);
        Self::append(path, &mut disk)?;
        snapshot.through = disk.sequence;
        let body = serde_json::to_vec(&snapshot)?;
        // Never install what the loader would refuse: keep the journal and fail instead.
        if snapshot.entries.len() > self.limit
            || snapshot.envs.len() > self.limit
            || body.len() as u64 > max_snapshot_bytes(self.limit)
        {
            return Err(io::Error::other(
                "snapshot would exceed the spent set capacity; journal kept",
            ));
        }
        write_private(path, &body, sync)?;
        if disk.offset != 0 {
            let file = File::options().write(true).open(wal(path))?;
            file.set_len(0)?;
            disk.offset = 0;
            file.sync_all()?;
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
            if self.disk.lock().unwrap().offset >= 16 * 1024 * 1024 {
                let set = self.clone();
                if !matches!(
                    tokio::task::spawn_blocking(move || set.compact()).await,
                    Ok(Ok(()))
                ) {
                    tracing::warn!("spent compaction failed");
                }
            }
        }
    }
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
    let file = File::open(path)?;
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
fn recover(path: &Path, inner: &mut Inner, sequence: &mut u64, replay: Replay) -> io::Result<u64> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let mut reader = io::BufReader::new(file);
    let mut offset = 0;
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
            let last = reader.fill_buf()?.is_empty();
            if !last || line[1..].contains(&0x1e) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "corrupt interior WAL frame",
                ));
            }
            let f = File::options().write(true).open(path)?;
            f.set_len(offset as u64)?;
            f.sync_all()?;
            break;
        };
        offset += line.len();
        let (id, op): (u64, Change) = serde_json::from_slice(body)?;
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
                // Admission applied the same limit, so this only trips on a lowered limit.
                if !inner.seen.contains_key(&n) && inner.full(replay.limit) {
                    SpentSet::sweep(inner, replay.cutoff);
                    inner.dirty.push(Change::Sweep(replay.cutoff));
                    if inner.full(replay.limit) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("WAL holds more than {} live entries", replay.limit),
                        ));
                    }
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
    Ok(offset as u64)
}
fn write_private(
    path: &Path,
    body: &[u8],
    mut sync: impl FnMut(&File) -> io::Result<()>,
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
    sync(tmp.as_file())?;
    tmp.persist(path)?;
    // On Unix, the directory sync commits the rename after the contents reach disk.
    #[cfg(unix)]
    sync(&File::open(parent)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_for_test(epoch: u64, window: Duration, path: Option<PathBuf>) -> SpentSet {
        SpentSet::new(epoch, window, path).unwrap()
    }

    fn limited(path: &Path, clock: &Arc<ManualClock>, limit: usize) -> Result<SpentSet, String> {
        SpentSet::open(1, Duration::ZERO, Some(path.into()), clock.clone(), limit)
    }

    fn refused(path: &Path, clock: &Arc<ManualClock>, limit: usize) -> String {
        limited(path, clock, limit).err().expect("open must fail")
    }

    use shadenet_service::clock::ManualClock;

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
        for failure in ["file", "directory"] {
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
            assert!(std::fs::read_dir(dir.path()).unwrap().count() <= 2);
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
        assert!(std::fs::read_dir(dir.path()).unwrap().count() <= 2);

        std::fs::remove_dir(&path).unwrap();
        let _ = set.compact();
        let snapshot: Snapshot = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(snapshot.version, 1);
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
        assert!(text.starts_with("{\"version\":1,\"entries\":[{\"n\":\"11\",\"xs\":[\"1\"],\"first\":{\"x\":\"1\",\"y\":\"9\"},\"slashed\":false,\"at\":"));
        assert!(text.contains("\"envs\":[[\"11|1|a\","));

        std::fs::write(&path, text.replace("\"11", "\"0x0b")).unwrap();
        let restored = set_for_test(120, Duration::from_secs(5), Some(path.clone()));
        assert!(matches!(
            restored.admit("11", share("1"), Some("a")),
            Admission::Replay
        ));

        std::thread::sleep(Duration::from_millis(2));
        let expired = set_for_test(0, Duration::from_secs(5), Some(path));
        assert!(matches!(
            expired.admit("11", share("1"), Some("a")),
            Admission::First
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

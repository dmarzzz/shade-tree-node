//! Nullifier spent set (`gateway.mjs` `makeSpentSet`, `makeSpentStatePersister`): one proof
//! share per nullifier, an honest-retry window for an exact replay, over-spend detection on a
//! second distinct share, and a restart snapshot that keeps budgets closed across a restart.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use shadenet_rln::tree::{fr_to_dec, parse_fr};

const FLUSH_INTERVAL: Duration = Duration::from_secs(2);
const MAX_IMPORTED: usize = 1_000_000;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Share {
    pub(crate) x: String,
    pub(crate) y: String,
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
}

struct Seen {
    xs: HashSet<String>,
    first: Share,
    slashed: bool,
    at: u64,
}

struct Inner {
    seen: HashMap<String, Seen>,
    seen_envelopes: HashMap<String, u64>,
}

pub(crate) enum Admission {
    /// The nullifier's first share on this node.
    First,
    /// An exact replay inside the honest-retry window.
    Replay,
    /// Refused with this wire reason.
    Refused(&'static str),
    /// A second distinct share: the member over-spent. The caller slashes.
    OverSpend { first: Share, second: Share },
}

pub(crate) struct SpentSet {
    inner: Mutex<Inner>,
    // Serializes snapshot capture and replacement across the timer and shutdown.
    last_written: Mutex<String>,
    ttl: Duration,
    replay_window: Duration,
    path: Option<PathBuf>,
}

fn legacy_field(value: &str) -> Option<String> {
    parse_fr(value).ok().map(|n| fr_to_dec(&n))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl SpentSet {
    pub(crate) fn new(
        epoch_seconds: u64,
        replay_window: Duration,
        path: Option<PathBuf>,
    ) -> Result<Self, String> {
        let set = Self {
            inner: Mutex::new(Inner {
                seen: HashMap::new(),
                seen_envelopes: HashMap::new(),
            }),
            last_written: Mutex::new(String::new()),
            ttl: Duration::from_secs(2 * epoch_seconds),
            replay_window,
            path,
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
    pub(crate) fn is_known(&self, nullifier: &str) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .seen
            .contains_key(nullifier)
    }

    pub(crate) fn admit(&self, nullifier: &str, share: Share, nonce: Option<&str>) -> Admission {
        let envelope_key = format!("{nullifier}|{}|{}", share.x, nonce.unwrap_or(""));
        let now = now_ms();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(seen) = inner.seen.get_mut(nullifier) else {
            inner.seen.insert(
                nullifier.to_string(),
                Seen {
                    xs: HashSet::from([share.x.clone()]),
                    first: share,
                    slashed: false,
                    at: now,
                },
            );
            inner.seen_envelopes.insert(envelope_key, now);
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
        Admission::OverSpend {
            first: seen.first.clone(),
            second: share,
        }
    }

    fn sweep(inner: &mut Inner, cutoff: u64) {
        inner.seen.retain(|_, seen| seen.at >= cutoff);
        inner.seen_envelopes.retain(|_, at| *at >= cutoff);
    }

    fn cutoff(&self) -> u64 {
        now_ms().saturating_sub(u64::try_from(self.ttl.as_millis()).unwrap_or(u64::MAX))
    }

    fn load(&self) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.to_string()),
        };
        let snapshot: Snapshot = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if snapshot.version != 1
            || snapshot.entries.len() > MAX_IMPORTED
            || snapshot.envs.len() > MAX_IMPORTED
        {
            return Err("unsupported or oversized snapshot".into());
        }
        let cutoff = self.cutoff();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut restored = 0;
        for entry in snapshot.entries.into_iter().take(MAX_IMPORTED) {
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
        for (key, at) in snapshot.envs.into_iter().take(MAX_IMPORTED) {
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
        Ok(())
    }

    /// Sweep expired entries and write the snapshot when it changed.
    fn flush_with(&self, sync: impl FnMut(&File) -> io::Result<()>) {
        let mut last_written = self.last_written.lock().unwrap_or_else(|e| e.into_inner());
        let cutoff = self.cutoff();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::sweep(&mut inner, cutoff);
        let Some(path) = &self.path else {
            return;
        };
        let snapshot = Snapshot {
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
        let body = match serde_json::to_string(&snapshot) {
            Ok(body) => body,
            Err(e) => {
                tracing::warn!("spent set snapshot not serialised: {e}");
                return;
            }
        };
        if body == *last_written {
            return;
        }
        if let Err(e) = write_private(path, body.as_bytes(), sync) {
            last_written.clear();
            tracing::warn!("spent set snapshot write failed: {e}");
            return;
        }
        *last_written = body;
    }

    pub(crate) async fn flush(self: &Arc<Self>) {
        let spent = Arc::clone(self);
        if let Err(e) = tokio::task::spawn_blocking(move || spent.flush_with(File::sync_all)).await
        {
            tracing::warn!("spent set flush worker failed: {e}");
        }
    }

    pub(crate) async fn flush_periodically(self: Arc<Self>) {
        loop {
            tokio::time::sleep(FLUSH_INTERVAL).await;
            self.flush().await;
        }
    }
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
        let now = now_ms();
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
            set.flush_with(File::sync_all);
            let previous = std::fs::read(&path).unwrap();
            set.admit("11", share("1"), None);

            let mut calls = Vec::new();
            set.flush_with(|fd| {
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
                set.flush_with(File::sync_all);
                assert_ne!(std::fs::read(&path).unwrap(), previous);
            } else {
                assert_eq!(calls, ["file", "directory"]);
                assert_ne!(installed, previous, "rename must precede directory sync");
                // Expire the new entry. The desired state now matches the last successful
                // flush, but the rename installed different bytes before the sync failed.
                SpentSet::sweep(&mut set.inner.lock().unwrap(), u64::MAX);
                set.flush_with(File::sync_all);
                assert_eq!(std::fs::read(&path).unwrap(), previous);
            }
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        }
    }

    #[test]
    fn failed_snapshot_replacement_cleans_up_and_retries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spent-set.json");
        let set = set_for_test(120, Duration::ZERO, Some(path.clone()));
        std::fs::create_dir(&path).unwrap();
        set.flush_with(File::sync_all);
        assert!(path.is_dir());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);

        std::fs::remove_dir(&path).unwrap();
        set.flush_with(File::sync_all);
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
        set.flush_with(File::sync_all);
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

#[cfg(test)]
mod bounded;

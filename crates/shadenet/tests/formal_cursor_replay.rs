//! Quint ITF trace replay against the real Rust RLN slot cursor (`shadenet::slot::allocate` and
//! `shadenet::slot::peek`, `crates/shadenet/src/slot.rs`).
//!
//! Traces are generated deterministically from `specs/formal/client_slot_cursor.qnt` (the exact
//! commands are in that file's header) and checked into `specs/formal/traces/client_cursor_*`.
//! This test parses those JSON files directly with `serde_json` and has zero runtime dependency
//! on Quint.
//!
//! Every step drives the real allocator on a real cursor file, one per modelled network, and
//! compares two things with the model: the exact outcome of the call, and the persisted state as
//! `slot::peek` reads it back from disk afterwards. The outcome is always computed from what the
//! Rust code returned, never copied from the trace.
//!
//! Mutant kill-gate:
//!   `SHADENET_REPLAY_MUTANT=1 cargo test -p shadenet --test formal_cursor_replay`
//! swaps `slot::allocate` for a deliberately unsafe allocator (no lock, no rollback refusal, a
//! reissued slot instead of exhaustion) and MUST exit non-zero, proving the replay is not vacuous.
//! `mutant_kill_gate_rejects_injected_safety_faults` runs the same check in process, one fault at
//! a time, on every ordinary `cargo test`.
//!
//! Unix only, because a waiting allocation is watched through a named pipe (see `Network::trap`).
//! Elsewhere this whole file is skipped, the uncontended traces included.
#![cfg(unix)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use shadenet::slot;

/// The networks of the model. Both use the same identity commitment as the file name, so the only
/// thing separating their cursors is the per-network directory.
const NETWORKS: [&str; 2] = ["netA", "netB"];
const COMMITMENT: &str = "42";
/// Epochs probed with `slot::peek` after every step: the model's domain 1..=8 plus one on each side.
const PROBE_EPOCHS: std::ops::RangeInclusive<u64> = 0..=9;
/// How long a started allocation is watched before the replay moves on. This only reports a faulty
/// allocator early: one that is slower than this is still caught when the lock is released.
const BLOCKED_OBSERVATION: Duration = Duration::from_millis(300);
/// Upper bound on a waiter finishing once the lock is released (it polls every 5ms).
const RELEASE_DEADLINE: Duration = Duration::from_secs(8);

static SCRATCH_ID: AtomicU64 = AtomicU64::new(0);

type AllocResult = Result<u64, slot::Error>;

fn traces_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../specs/formal/traces")
}

fn mutant_env_enabled() -> bool {
    std::env::var("SHADENET_REPLAY_MUTANT").ok().as_deref() == Some("1")
}

fn itf_int(value: &Value) -> i64 {
    if let Some(n) = value.as_i64() {
        return n;
    }
    value
        .get("#bigint")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or_else(|| panic!("expected ITF #bigint, got {value}"))
}

fn itf_u64(value: &Value) -> u64 {
    u64::try_from(itf_int(value)).unwrap_or_else(|_| panic!("expected a non-negative int: {value}"))
}

/// The value of `net` in an ITF `#map` keyed by network name.
fn itf_net<'a>(map: &'a Value, net: &str) -> &'a Value {
    map.get("#map")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("expected ITF #map, got {map}"))
        .iter()
        .map(|pair| pair.as_array().expect("map entry pair"))
        .find(|pair| pair[0].as_str() == Some(net))
        .map(|pair| &pair[1])
        .unwrap_or_else(|| panic!("network {net} missing from {map}"))
}

/// The model's ghost history for `net`: every `(epoch, slot)` ever issued.
fn itf_issued(state: &Value, net: &str) -> BTreeSet<(u64, u64)> {
    itf_net(&state["issued"], net)
        .get("#set")
        .and_then(Value::as_array)
        .expect("issued is an ITF #set")
        .iter()
        .map(|pair| {
            let pair = pair
                .get("#tup")
                .and_then(Value::as_array)
                .expect("issued entry is an ITF #tup");
            (itf_u64(&pair[0]), itf_u64(&pair[1]))
        })
        .collect()
}

/// What the model says `slot::peek(path, epoch)` reads for `net` in `state`.
fn model_peek(state: &Value, net: &str, epoch: u64) -> u64 {
    let cursor = itf_net(&state["cursors"], net);
    if cursor["present"].as_bool().expect("present") && itf_u64(&cursor["epoch"]) == epoch {
        itf_u64(&cursor["nextSlot"])
    } else {
        0
    }
}

/// The outcome the model gives an allocation that decides from `cursor`, for a valid limit.
fn decide(cursor: &Value, epoch: u64, limit: u64) -> String {
    let present = cursor["present"].as_bool().expect("present");
    let (saved, next) = (itf_u64(&cursor["epoch"]), itf_u64(&cursor["nextSlot"]));
    if present && saved > epoch {
        return format!("rollback:{saved}:{epoch}");
    }
    let next = if present && saved == epoch { next } else { 0 };
    if next >= limit {
        format!("exhausted:{epoch}:{limit}")
    } else {
        format!("ok:{next}")
    }
}

/// The outcome of an allocation in the vocabulary of the model's `lastOutcome`.
fn describe(result: &AllocResult) -> String {
    match result {
        Ok(slot) => format!("ok:{slot}"),
        Err(slot::Error::EpochRollback { saved, current }) => format!("rollback:{saved}:{current}"),
        Err(slot::Error::Exhausted { epoch, limit }) => format!("exhausted:{epoch}:{limit}"),
        Err(slot::Error::InvalidLimit(limit)) => format!("invalid_limit:{limit}"),
        Err(other) => format!("error:{other}"),
    }
}

/// The model's `lastOutcome` in the same vocabulary.
fn expected_outcome(outcome: &Value) -> String {
    let kind = outcome["kind"].as_str().expect("outcome kind");
    let (a, b) = (itf_int(&outcome["a"]), itf_int(&outcome["b"]));
    match kind {
        "ok" | "peek" | "invalid_limit" => format!("{kind}:{a}"),
        "rollback" | "exhausted" => format!("{kind}:{a}:{b}"),
        "held" | "blocked" | "released" => kind.to_string(),
        other => panic!("unexpected outcome kind in ITF trace: {other}"),
    }
}

/// Which safety property the mutant allocator drops. The mutant bypasses `slot::allocate`
/// entirely and never takes the cursor lock; the flags add the other faults on top, except that
/// `stale_read` does wait for a held lock and is wrong only in when it reads the cursor.
#[derive(Clone, Copy)]
struct Fault {
    /// At the limit, hand out the last slot again instead of refusing with `Exhausted`.
    reuse_slot: bool,
    /// Let an older epoch restart the cursor at slot 0 instead of refusing with `EpochRollback`.
    allow_rollback: bool,
    /// Wait for the lock, but decide from the cursor as it was read before the wait.
    stale_read: bool,
    /// Wait for the lock to go away, then read the cursor without having taken the lock.
    late_read: bool,
}

const FAULT_REUSE_SLOT: Fault = Fault {
    reuse_slot: true,
    allow_rollback: false,
    stale_read: false,
    late_read: false,
};
const FAULT_ALLOW_ROLLBACK: Fault = Fault {
    reuse_slot: false,
    allow_rollback: true,
    stale_read: false,
    late_read: false,
};
const FAULT_IGNORE_LOCK: Fault = Fault {
    reuse_slot: false,
    allow_rollback: false,
    stale_read: false,
    late_read: false,
};
const FAULT_STALE_READ: Fault = Fault {
    reuse_slot: false,
    allow_rollback: false,
    stale_read: true,
    late_read: false,
};
const FAULT_LATE_READ: Fault = Fault {
    reuse_slot: false,
    allow_rollback: false,
    stale_read: false,
    late_read: true,
};
const FAULT_ALL: Fault = Fault {
    reuse_slot: true,
    allow_rollback: true,
    stale_read: false,
    late_read: false,
};

/// The injected fault: an allocator that keeps the on-disk format of `slot.rs` but mutates the
/// allocation itself according to `fault`.
fn mutant_allocate(fault: Fault, path: &Path, epoch: u64, limit: u64) -> AllocResult {
    if !(1..=slot::MAX_LIMIT).contains(&limit) {
        return Err(slot::Error::InvalidLimit(limit));
    }
    if fault.late_read {
        wait_while_locked(path);
    }
    let saved = fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .map(|state| {
            (
                state["epoch"].as_u64().expect("epoch"),
                state["nextSlot"].as_u64().expect("nextSlot"),
            )
        });
    if fault.stale_read {
        wait_while_locked(path);
    }
    if let Some((saved_epoch, _)) = saved {
        if saved_epoch > epoch && !fault.allow_rollback {
            return Err(slot::Error::EpochRollback {
                saved: saved_epoch,
                current: epoch,
            });
        }
    }
    let next = match saved {
        Some((saved_epoch, next)) if saved_epoch == epoch => next,
        _ => 0,
    };
    if next >= limit {
        if fault.reuse_slot {
            return Ok(next - 1);
        }
        return Err(slot::Error::Exhausted { epoch, limit });
    }
    fs::create_dir_all(path.parent().expect("cursor parent")).expect("create cursor directory");
    let body = json!({ "version": 1, "epoch": epoch, "nextSlot": next + 1 });
    // Replace the file, as `slot.rs` does. Writing into a trapped cursor would block for good.
    let temp = path.with_extension("mutant.tmp");
    fs::write(&temp, format!("{body:#}\n")).expect("write mutant cursor");
    fs::rename(&temp, path).expect("replace mutant cursor");
    Ok(next)
}

fn wait_while_locked(path: &Path) {
    let mut lock = path.as_os_str().to_os_string();
    lock.push(".lock");
    let started = Instant::now();
    while Path::new(&lock).exists() && started.elapsed() < RELEASE_DEADLINE {
        thread::sleep(Duration::from_millis(1));
    }
}

/// Create a named pipe only this user can open, whatever the umask.
fn make_fifo(path: &Path) -> io::Result<()> {
    let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: `name` is a valid NUL-terminated string for the duration of the call.
    if unsafe { libc::mkfifo(name.as_ptr(), 0o600) } != 0 {
        return Err(io::Error::last_os_error());
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

/// The writing end of the pipe at `path` if somebody is reading it, without ever blocking.
fn waiting_reader(path: &Path) -> io::Result<Option<fs::File>> {
    let opened = fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path);
    match opened {
        Ok(file) => Ok(file.metadata()?.file_type().is_fifo().then_some(file)),
        Err(e) if e.raw_os_error() == Some(libc::ENXIO) => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// One modelled network: a real cursor file, the lock another holder may own, and the allocation
/// that may be waiting on it.
struct Network {
    path: PathBuf,
    lock: PathBuf,
    waiter: Option<JoinHandle<AllocResult>>,
    /// Where the cursor file is kept while `path` is a trap.
    parked: PathBuf,
    /// Whether `path` is currently a named pipe instead of the cursor file.
    trapped: bool,
    /// Every `(epoch, slot)` the allocator under test actually returned.
    issued: BTreeSet<(u64, u64)>,
}

struct Harness {
    root: PathBuf,
    networks: BTreeMap<&'static str, Network>,
    mutant: Option<Fault>,
}

impl Harness {
    fn new(tag: &str, mutant: Option<Fault>) -> Self {
        let root = std::env::temp_dir().join(format!(
            "shadenet-formal-cursor-{}-{}-{tag}",
            std::process::id(),
            SCRATCH_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let networks = NETWORKS
            .into_iter()
            .map(|net| {
                let dir = root.join(net).join("rln-slots");
                fs::create_dir_all(&dir).expect("create network cursor directory");
                let path = dir.join(format!("{COMMITMENT}.json"));
                let lock = dir.join(format!("{COMMITMENT}.json.lock"));
                let network = Network {
                    parked: path.with_extension("parked"),
                    trapped: false,
                    path,
                    lock,
                    waiter: None,
                    issued: BTreeSet::new(),
                };
                (net, network)
            })
            .collect();
        Self {
            root,
            networks,
            mutant,
        }
    }

    fn network(&mut self, net: &str) -> &mut Network {
        self.networks
            .get_mut(net)
            .unwrap_or_else(|| panic!("unexpected network in ITF trace: {net}"))
    }

    /// The allocator under test: the real one, or the mutant that replaces it.
    fn run(mutant: Option<Fault>, path: &Path, epoch: u64, limit: u64) -> AllocResult {
        match mutant {
            Some(fault) => mutant_allocate(fault, path, epoch, limit),
            None => slot::allocate(path, epoch, limit),
        }
    }

    /// Run the allocator under test and remember what it issued.
    fn allocate(&mut self, net: &str, epoch: u64, limit: u64) -> AllocResult {
        let mutant = self.mutant;
        let network = self.network(net);
        let result = Self::run(mutant, &network.path, epoch, limit);
        network.note(epoch, &result);
        result
    }

    /// Another holder takes the lock, the way `slot.rs` and the JavaScript client do: an exclusive
    /// directory next to the cursor. The owner record names this process, which is alive, so the
    /// allocator never judges the lock stale.
    fn hold_lock(&mut self, net: &str) -> Result<String, String> {
        let network = self.network(net);
        fs::create_dir(&network.lock)
            .map_err(|e| format!("lock of {net} is not free for another holder: {e}"))?;
        fs::write(network.lock.join("owner"), std::process::id().to_string())
            .map_err(|e| format!("cannot write the lock owner of {net}: {e}"))?;
        Ok("held".into())
    }

    /// Start an allocation while the lock is held and report whether it waits. The cursor is
    /// trapped first, so a read before the lock is owned is caught whenever it happens.
    fn allocate_blocked(&mut self, net: &str, epoch: u64, limit: u64) -> Result<String, String> {
        let mutant = self.mutant;
        let network = self.network(net);
        network
            .trap()
            .map_err(|e| format!("cannot trap the cursor of {net}: {e}"))?;
        let path = network.path.clone();
        let handle = network.waiter.insert(thread::spawn(move || {
            Self::run(mutant, &path, epoch, limit)
        }));
        let started = Instant::now();
        while started.elapsed() < BLOCKED_OBSERVATION {
            if waiting_reader(&network.path)
                .map_err(|e| format!("cannot watch the cursor of {net}: {e}"))?
                .is_some()
            {
                return Ok("unlocked_read".into());
            }
            if handle.is_finished() {
                // It did not wait for the lock: report what it did instead.
                let handle = network.waiter.take().expect("the waiter just started");
                let result = handle.join().expect("allocation thread");
                network.note(epoch, &result);
                return Ok(describe(&result));
            }
            thread::sleep(Duration::from_millis(1));
        }
        Ok("blocked".into())
    }

    /// The lock holder itself advances the persisted cursor while its lock remains held,
    /// before releasing any waiting allocator.
    fn holder_advance(&mut self, net: &str, epoch: u64, limit: u64) -> Result<String, String> {
        let network = self.network(net);
        if !network.lock.exists() {
            return Err(format!("holder_advance on {net} without a held lock"));
        }
        let cursor = network.cursor().to_path_buf();
        if limit == 0 || limit > slot::MAX_LIMIT {
            return Ok(describe(&Err(slot::Error::InvalidLimit(limit))));
        }
        let existing: Option<(u64, u64)> = if cursor.exists() {
            let raw = fs::read_to_string(&cursor).map_err(|e| format!("read cursor {net}: {e}"))?;
            let v: Value =
                serde_json::from_str(&raw).map_err(|e| format!("parse cursor {net}: {e}"))?;
            let saved_epoch = v["epoch"].as_u64().ok_or("missing epoch in cursor")?;
            let saved_next = v["nextSlot"].as_u64().ok_or("missing nextSlot in cursor")?;
            Some((saved_epoch, saved_next))
        } else {
            None
        };
        let result: AllocResult = match existing {
            Some((saved, _)) if epoch < saved => Err(slot::Error::EpochRollback {
                saved,
                current: epoch,
            }),
            Some((saved, next)) if epoch == saved => {
                if next >= limit {
                    Err(slot::Error::Exhausted { epoch, limit })
                } else {
                    Ok(next)
                }
            }
            _ => Ok(0),
        };
        if let Ok(issued_slot) = result {
            let body = format!(
                "{{\"version\":1,\"epoch\":{epoch},\"nextSlot\":{}}}\n",
                issued_slot + 1
            );
            let tmp = network.path.with_extension("holder.tmp");
            fs::write(&tmp, body).map_err(|e| format!("write holder tmp: {e}"))?;
            fs::rename(&tmp, &cursor).map_err(|e| format!("rename holder tmp: {e}"))?;
        }
        network.note(epoch, &result);
        Ok(describe(&result))
    }

    /// The holder releases the lock; a waiting allocation then completes. It must read the cursor
    /// exactly where the lock protects it: after our lock is gone, a lock directory can only be
    /// the waiter's own, and the waiter cannot get past the trapped read until it is answered.
    fn release_lock(&mut self, net: &str, epoch: i64) -> Result<String, String> {
        let network = self.network(net);
        let failed = |what: &str, e: io::Error| format!("cannot {what} of {net}: {e}");
        let unlocked = || format!("the waiter on {net} read the cursor without holding the lock");
        if let Some(waiter) = &network.waiter {
            if waiter.is_finished() {
                return Err(format!(
                    "the waiter on {net} finished while the lock was still held"
                ));
            }
            if !network.parked.exists() {
                return Err(format!(
                    "{net} has no cursor to read at the release; use a trace where it has one"
                ));
            }
            if waiting_reader(&network.path)
                .map_err(|e| failed("watch the cursor", e))?
                .is_some()
            {
                return Err(unlocked());
            }
        }
        fs::remove_file(network.lock.join("owner"))
            .and_then(|()| fs::remove_dir(&network.lock))
            .map_err(|e| failed("release the lock", e))?;
        if network.waiter.is_none() {
            return Ok("released".into());
        }
        let started = Instant::now();
        while !network.waiter.as_ref().is_some_and(JoinHandle::is_finished) {
            if network.trapped {
                let reader =
                    waiting_reader(&network.path).map_err(|e| failed("watch the cursor", e))?;
                if let Some(mut reader) = reader {
                    if !network.lock.exists() {
                        return Err(unlocked());
                    }
                    // Put the file back before answering: the waiter may replace it right after.
                    let state =
                        fs::read(&network.parked).map_err(|e| failed("read the cursor", e))?;
                    fs::rename(&network.parked, &network.path)
                        .map_err(|e| failed("restore the cursor", e))?;
                    network.trapped = false;
                    reader
                        .write_all(&state)
                        .map_err(|e| failed("answer the reader", e))?;
                }
            }
            if started.elapsed() >= RELEASE_DEADLINE {
                return Err(format!(
                    "the waiter on {net} did not finish after the release"
                ));
            }
            thread::sleep(Duration::from_millis(1));
        }
        if network.trapped {
            return Err(format!(
                "the waiter on {net} decided without reading the cursor under the lock"
            ));
        }
        let waiter = network.waiter.take().expect("checked above");
        let result = waiter.join().expect("allocation thread");
        let epoch = u64::try_from(epoch).map_err(|_| "a waiter needs an epoch".to_string())?;
        network.note(epoch, &result);
        Ok(describe(&result))
    }
}

impl Network {
    /// Move the cursor file aside and put a named pipe in its place. Whoever opens the pipe to
    /// read stops there until the replay answers, so the replay sees every read of the cursor
    /// and can check, while the reader stands still, whether it owns the lock.
    fn trap(&mut self) -> io::Result<()> {
        let fifo = self.path.with_extension("trap");
        make_fifo(&fifo)?;
        if self.path.exists() {
            fs::rename(&self.path, &self.parked)?;
        }
        self.trapped = true;
        fs::rename(&fifo, &self.path)
    }

    /// The file that holds this network's cursor right now.
    fn cursor(&self) -> &Path {
        if self.trapped {
            &self.parked
        } else {
            &self.path
        }
    }

    /// Record a slot the allocator under test returned.
    fn note(&mut self, epoch: u64, result: &AllocResult) {
        if let Ok(slot) = result {
            self.issued.insert((epoch, *slot));
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        // Let a waiter left over from a failed replay run to its end: free the lock, and move the
        // trap off the cursor path so that it is only ever read, then end that read. A thread
        // that still does not return is left behind; the test has failed by then.
        for network in self.networks.values_mut() {
            let _ = fs::remove_file(network.lock.join("owner"));
            let _ = fs::remove_dir(&network.lock);
            let Some(waiter) = network.waiter.take() else {
                continue;
            };
            let drained = network.path.with_extension("drained");
            if network.trapped {
                let _ = fs::rename(&network.path, &drained);
            }
            let started = Instant::now();
            while !waiter.is_finished() && started.elapsed() < RELEASE_DEADLINE {
                drop(waiting_reader(&drained));
                thread::sleep(Duration::from_millis(1));
            }
            if waiter.is_finished() {
                let _ = waiter.join();
            }
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Outcome kinds seen per op, for the non-vacuity assertions of each trace.
type Coverage = BTreeMap<String, usize>;

fn replay_itf_trace(name: &str, mutant: Option<Fault>) -> Result<Coverage, String> {
    let trace_path = traces_dir().join(name);
    let raw = fs::read_to_string(&trace_path)
        .map_err(|e| format!("failed to read {}: {e}", trace_path.display()))?;
    let doc: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse {}: {e}", trace_path.display()))?;
    let states = doc["states"]
        .as_array()
        .ok_or_else(|| format!("{name}: no states array"))?;
    if states.len() < 2 {
        return Err(format!("{name}: trace has no transitions"));
    }
    if states[0]["lastAction"]["op"].as_str() != Some("init") {
        return Err(format!("{name}: state 0 is not the init state"));
    }

    let mut harness = Harness::new(name.trim_end_matches(".itf.json"), mutant);
    let mut coverage = Coverage::new();
    // Per network, what the waiting allocation would return if it used the cursor it arrived at.
    let mut stale: BTreeMap<String, String> = BTreeMap::new();

    for (step, state) in states.iter().enumerate() {
        let action = &state["lastAction"];
        let op = action["op"].as_str().expect("action op");
        let net = action["net"].as_str().expect("action net");
        let epoch = itf_int(&action["epoch"]);
        let limit = itf_int(&action["limit"]);
        let as_u64 = |value: i64, what: &str| {
            u64::try_from(value).map_err(|_| format!("{name} step {step} ({op}): bad {what}"))
        };

        let harness_error = |error: String| format!("{name} step {step} ({op}): {error}");
        let actual = match op {
            "init" => None,
            "allocate" => {
                let (epoch, limit) = (as_u64(epoch, "epoch")?, as_u64(limit, "limit")?);
                Some(describe(&harness.allocate(net, epoch, limit)))
            }
            "peek" => {
                let path = harness.network(net).cursor().to_path_buf();
                let used = slot::peek(&path, as_u64(epoch, "epoch")?)
                    .map_err(|e| harness_error(format!("peek failed: {e}")))?;
                Some(format!("peek:{used}"))
            }
            "hold_lock" => Some(harness.hold_lock(net).map_err(harness_error)?),
            "allocate_blocked" => {
                let (epoch, limit) = (as_u64(epoch, "epoch")?, as_u64(limit, "limit")?);
                let cursor = itf_net(&state["cursors"], net);
                stale.insert(net.to_string(), decide(cursor, epoch, limit));
                Some(
                    harness
                        .allocate_blocked(net, epoch, limit)
                        .map_err(harness_error)?,
                )
            }
            "holder_advance" => {
                let (epoch, limit) = (as_u64(epoch, "epoch")?, as_u64(limit, "limit")?);
                Some(
                    harness
                        .holder_advance(net, epoch, limit)
                        .map_err(harness_error)?,
                )
            }
            "release_lock" => Some(harness.release_lock(net, epoch).map_err(harness_error)?),
            other => return Err(format!("{name} step {step}: unexpected op {other}")),
        };

        if let Some(actual) = actual {
            let expected = expected_outcome(&state["lastOutcome"]);
            if actual != expected {
                return Err(format!(
                    "{name} step {step} ({op}): outcome mismatch: actual={actual}, expected={expected}"
                ));
            }
            let kind = actual.split(':').next().unwrap_or_default();
            *coverage.entry(format!("{op}:{kind}")).or_default() += 1;
            *coverage.entry(format!("{op}:{kind}:{net}")).or_default() += 1;
            // Only a step where a read from before the wait predicts another outcome can tell a
            // stale allocator from a correct one.
            if op == "release_lock" && stale.remove(net).is_some_and(|stale| stale != actual) {
                *coverage
                    .entry(format!("{op}:{kind}:rejects_stale_read"))
                    .or_default() += 1;
            }
            if actual == "ok:0" {
                let before = &states[step - 1];
                let cursor = itf_net(&before["cursors"], net);
                if cursor["present"].as_bool() == Some(true) {
                    *coverage.entry("rollover".into()).or_default() += 1;
                }
            }
        }

        // The persisted state, read back from the real files, must equal the model state for
        // every network (the one acted on and the ones that must not have moved).
        for (net, network) in &harness.networks {
            let present = itf_net(&state["cursors"], net)["present"]
                .as_bool()
                .expect("present");
            if network.cursor().exists() != present {
                return Err(format!(
                    "{name} step {step} ({op}): cursor file of {net} mismatch: actual exists={}, expected exists={present}",
                    network.cursor().exists()
                ));
            }
            for probe in PROBE_EPOCHS {
                let actual = slot::peek(network.cursor(), probe)
                    .map_err(|e| format!("{name} step {step} ({op}): peek({net}) failed: {e}"))?;
                let expected = model_peek(state, net, probe);
                if actual != expected {
                    return Err(format!(
                        "{name} step {step} ({op}): slot::peek({net}, epoch {probe}) mismatch: actual={actual}, expected={expected}"
                    ));
                }
            }
            let expected_issued = itf_issued(state, net);
            if network.issued != expected_issued {
                return Err(format!(
                    "{name} step {step} ({op}): issued slots of {net} mismatch: actual={:?}, expected={expected_issued:?}",
                    network.issued
                ));
            }
            let held = itf_net(&state["lockHeld"], net).as_bool().expect("held");
            if network.lock.exists() != held {
                return Err(format!(
                    "{name} step {step} ({op}): lock of {net} mismatch: actual held={}, expected held={held}",
                    network.lock.exists()
                ));
            }
            let pending = itf_net(&state["pending"], net)["active"]
                .as_bool()
                .expect("pending");
            if network.waiter.is_some() != pending {
                return Err(format!(
                    "{name} step {step} ({op}): waiter on {net} mismatch: actual={}, expected={pending}",
                    network.waiter.is_some()
                ));
            }
        }
    }
    Ok(coverage)
}

/// Replay `name` with the real allocator (or the mutant when the kill-gate variable is set) and
/// require that the trace exercised every listed outcome at least once.
fn replay_and_require(name: &str, required: &[&str]) {
    let mutant = mutant_env_enabled().then_some(FAULT_ALL);
    let coverage = replay_itf_trace(name, mutant).unwrap_or_else(|e| panic!("{e}"));
    for key in required {
        assert!(
            coverage.get(*key).copied().unwrap_or(0) > 0,
            "{name} never exercised {key}; coverage: {coverage:?}"
        );
    }
}

const ROLLOVER: &str = "client_cursor_rollover.itf.json";
const ROLLBACK_EXHAUST: &str = "client_cursor_rollback_exhaust.itf.json";
const CROSS_NETWORK: &str = "client_cursor_cross_network.itf.json";
const LOCK_CONTENTION: &str = "client_cursor_lock_contention.itf.json";

#[test]
fn replay_client_cursor_rollover_trace() {
    replay_and_require(
        ROLLOVER,
        &["allocate:ok", "allocate:exhausted", "peek:peek", "rollover"],
    );
}

#[test]
fn replay_client_cursor_rollback_exhaust_trace() {
    replay_and_require(
        ROLLBACK_EXHAUST,
        &[
            "allocate:ok",
            "allocate:rollback",
            "allocate:exhausted",
            "allocate:invalid_limit",
            "rollover",
        ],
    );
}

#[test]
fn replay_client_cursor_cross_network_trace() {
    replay_and_require(
        CROSS_NETWORK,
        &[
            "allocate:ok",
            "allocate:ok:netA",
            "allocate:ok:netB",
            "allocate:rollback",
            "allocate:exhausted",
            "rollover",
        ],
    );
}

#[test]
fn replay_client_cursor_lock_contention_trace() {
    replay_and_require(
        LOCK_CONTENTION,
        &[
            "allocate:ok",
            "hold_lock:held",
            "allocate_blocked:blocked",
            "holder_advance:ok",
            "release_lock:released",
            "release_lock:ok",
            "release_lock:exhausted",
            "release_lock:rollback",
            // The waiter must act on the cursor the holder left, not on one read before the wait.
            "release_lock:ok:rejects_stale_read",
            "release_lock:exhausted:rejects_stale_read",
            "release_lock:rollback:rejects_stale_read",
        ],
    );
}

/// The same replay must reject every mutant allocator, at the first step where its fault is
/// observable and with the exact outcome it produces there: a reissued slot instead of
/// exhaustion, a restart at slot 0 instead of a rollback refusal, an allocation that completes
/// while another holder owns the lock, and a waiter that reissues the slot the holder just took.
#[test]
fn mutant_kill_gate_rejects_injected_safety_faults() {
    let cases = [
        (
            ROLLOVER,
            FAULT_REUSE_SLOT,
            "step 4 (allocate): outcome mismatch: actual=ok:1, expected=exhausted:1:1",
        ),
        (
            ROLLBACK_EXHAUST,
            FAULT_REUSE_SLOT,
            "step 11 (allocate): outcome mismatch: actual=ok:0, expected=exhausted:2:1",
        ),
        (
            ROLLBACK_EXHAUST,
            FAULT_ALLOW_ROLLBACK,
            "step 17 (allocate): outcome mismatch: actual=ok:0, expected=rollback:3:2",
        ),
        (
            CROSS_NETWORK,
            FAULT_REUSE_SLOT,
            "step 5 (allocate): outcome mismatch: actual=ok:0, expected=exhausted:1:1",
        ),
        (
            CROSS_NETWORK,
            FAULT_ALLOW_ROLLBACK,
            "step 30 (allocate): outcome mismatch: actual=ok:0, expected=rollback:3:2",
        ),
        // The combined mutant that `SHADENET_REPLAY_MUTANT=1` runs, on every trace.
        (
            ROLLOVER,
            FAULT_ALL,
            "step 4 (allocate): outcome mismatch: actual=ok:1, expected=exhausted:1:1",
        ),
        (
            ROLLBACK_EXHAUST,
            FAULT_ALL,
            "step 11 (allocate): outcome mismatch: actual=ok:0, expected=exhausted:2:1",
        ),
        (
            CROSS_NETWORK,
            FAULT_ALL,
            "step 5 (allocate): outcome mismatch: actual=ok:0, expected=exhausted:1:1",
        ),
    ];
    for (name, fault, expected_suffix) in cases {
        let err = replay_itf_trace(name, Some(fault))
            .expect_err("a mutant allocator must not survive the replay");
        assert!(
            err.ends_with(expected_suffix),
            "mutant kill-gate on {name} failed with unexpected mismatch (wanted suffix {expected_suffix:?}): {err}"
        );
    }
    // Reads without the lock are caught as soon as they happen: while the lock is held, or, for a
    // thread that was slow to start or that waited first, right after the release.
    let at_once =
        "step 4 (allocate_blocked): outcome mismatch: actual=unlocked_read, expected=blocked";
    let at_release =
        "step 8 (release_lock): the waiter on netA read the cursor without holding the lock";
    for (fault, accepted) in [
        (FAULT_IGNORE_LOCK, &[at_once, at_release][..]),
        (FAULT_STALE_READ, &[at_once, at_release][..]),
        (FAULT_ALL, &[at_once, at_release][..]),
        (FAULT_LATE_READ, &[at_release][..]),
    ] {
        let err = replay_itf_trace(LOCK_CONTENTION, Some(fault))
            .expect_err("an allocator that reads without the lock must not survive the replay");
        assert!(
            accepted.iter().any(|suffix| err.ends_with(suffix)),
            "lock mutant failed for an unexpected reason (wanted one of {accepted:?}): {err}"
        );
    }
    // The lock mutants are otherwise faithful allocators: without lock contention they are
    // indistinguishable from the real one, so only the lock trace can kill them.
    for name in [ROLLOVER, ROLLBACK_EXHAUST, CROSS_NETWORK] {
        for fault in [FAULT_IGNORE_LOCK, FAULT_STALE_READ, FAULT_LATE_READ] {
            replay_itf_trace(name, Some(fault)).unwrap_or_else(|e| panic!("{e}"));
        }
    }
}

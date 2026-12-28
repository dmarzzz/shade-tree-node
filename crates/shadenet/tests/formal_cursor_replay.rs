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
//! Unix only: a blocked allocation is detected through a named pipe (see `allocate_blocked`).
#![cfg(unix)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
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
/// How long an allocation that has reached the held lock is watched for returning anyway.
const BLOCKED_OBSERVATION: Duration = Duration::from_millis(300);
/// Upper bound on an allocation either reaching the held lock or returning.
const ARRIVAL_DEADLINE: Duration = Duration::from_secs(8);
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
}

const FAULT_REUSE_SLOT: Fault = Fault {
    reuse_slot: true,
    allow_rollback: false,
    stale_read: false,
};
const FAULT_ALLOW_ROLLBACK: Fault = Fault {
    reuse_slot: false,
    allow_rollback: true,
    stale_read: false,
};
const FAULT_IGNORE_LOCK: Fault = Fault {
    reuse_slot: false,
    allow_rollback: false,
    stale_read: false,
};
const FAULT_STALE_READ: Fault = Fault {
    reuse_slot: false,
    allow_rollback: false,
    stale_read: true,
};
const FAULT_ALL: Fault = Fault {
    reuse_slot: true,
    allow_rollback: true,
    stale_read: false,
};

/// The injected fault: an allocator that keeps the on-disk format of `slot.rs` but mutates the
/// allocation itself according to `fault`.
fn mutant_allocate(fault: Fault, path: &Path, epoch: u64, limit: u64) -> AllocResult {
    if !(1..=slot::MAX_LIMIT).contains(&limit) {
        return Err(slot::Error::InvalidLimit(limit));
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
        let mut lock = path.as_os_str().to_os_string();
        lock.push(".lock");
        let started = Instant::now();
        while Path::new(&lock).exists() && started.elapsed() < RELEASE_DEADLINE {
            // Look at the owner record on every poll, as the real allocator does.
            let _ = fs::read_to_string(Path::new(&lock).join("owner"));
            thread::sleep(Duration::from_millis(1));
        }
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
    fs::write(path, format!("{body:#}\n")).expect("write mutant cursor");
    Ok(next)
}

/// One modelled network: a real cursor file, the lock another holder may own, and the allocation
/// that may be waiting on it.
struct Network {
    path: PathBuf,
    lock: PathBuf,
    waiter: Option<JoinHandle<AllocResult>>,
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

    /// Start an allocation while the lock is held and report whether it waits.
    ///
    /// Elapsed time cannot show that the allocator reached the lock: a descheduled thread looks
    /// the same, and would then read the cursor only after the holder moved it. The allocator
    /// looks at the lock's owner record while it waits, so the record is a named pipe here:
    /// opening it for writing completes only once the allocator has opened it for reading, which
    /// is after anything it does before the lock. The ordinary record is back in place before
    /// the allocator gets its answer, so later polls read a plain file.
    fn allocate_blocked(&mut self, net: &str, epoch: u64, limit: u64) -> Result<String, String> {
        let mutant = self.mutant;
        let network = self.network(net);
        let owner = network.lock.join("owner");
        let record = network.path.with_extension("owner.tmp");
        let pid = std::process::id().to_string();
        let restore = || {
            fs::write(&record, &pid)
                .and_then(|()| fs::rename(&record, &owner))
                .map_err(|e| format!("cannot restore the lock owner of {net}: {e}"))
        };

        let pipe = network.path.with_extension("owner.pipe");
        let made = Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .map_err(|e| format!("cannot run mkfifo: {e}"))?;
        if !made.success() {
            return Err(format!("mkfifo failed: {made}"));
        }
        fs::rename(&pipe, &owner).map_err(|e| format!("cannot place the owner pipe: {e}"))?;
        let (arrived, arrival) = mpsc::channel();
        let pipe_path = owner.clone();
        let watcher = thread::spawn(move || {
            let _ = arrived.send(fs::OpenOptions::new().write(true).open(pipe_path));
        });

        let path = network.path.clone();
        let handle = thread::spawn(move || Self::run(mutant, &path, epoch, limit));
        let started = Instant::now();
        let writer = loop {
            match arrival.recv_timeout(Duration::from_millis(1)) {
                Ok(writer) => break Some(writer.map_err(|e| format!("owner pipe: {e}"))?),
                Err(_) if handle.is_finished() || started.elapsed() >= ARRIVAL_DEADLINE => {
                    break None;
                }
                Err(_) => {}
            }
        };
        let Some(mut writer) = writer else {
            // Nobody read the record. Open it ourselves so the watcher can finish.
            drop(fs::File::open(&owner));
            let _ = watcher.join();
            restore()?;
            if !handle.is_finished() {
                network.waiter = Some(handle);
                return Err(format!(
                    "the allocation on {net} never reached the held lock"
                ));
            }
            // It did not wait for the lock: report what it did instead.
            let result = handle.join().expect("allocation thread");
            network.note(epoch, &result);
            return Ok(describe(&result));
        };
        let _ = watcher.join();
        restore()?;
        writer
            .write_all(pid.as_bytes())
            .map_err(|e| format!("cannot answer the waiter on {net}: {e}"))?;
        drop(writer);

        let arrived_at = Instant::now();
        while !handle.is_finished() && arrived_at.elapsed() < BLOCKED_OBSERVATION {
            thread::sleep(Duration::from_millis(1));
        }
        if handle.is_finished() {
            let result = handle.join().expect("allocation thread");
            network.note(epoch, &result);
            return Ok(describe(&result));
        }
        network.waiter = Some(handle);
        Ok("blocked".into())
    }

    /// The lock holder itself advances the persisted cursor while its lock remains held,
    /// before releasing any waiting allocator.
    fn holder_advance(&mut self, net: &str, epoch: u64, limit: u64) -> Result<String, String> {
        let network = self.network(net);
        if !network.lock.exists() {
            return Err(format!("holder_advance on {net} without a held lock"));
        }
        if limit == 0 || limit > slot::MAX_LIMIT {
            return Ok(describe(&Err(slot::Error::InvalidLimit(limit))));
        }
        let existing: Option<(u64, u64)> = if network.path.exists() {
            let raw =
                fs::read_to_string(&network.path).map_err(|e| format!("read cursor {net}: {e}"))?;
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
            fs::rename(&tmp, &network.path).map_err(|e| format!("rename holder tmp: {e}"))?;
        }
        network.note(epoch, &result);
        Ok(describe(&result))
    }

    /// The holder releases the lock; a waiting allocation then completes.
    fn release_lock(&mut self, net: &str, epoch: i64) -> Result<String, String> {
        let network = self.network(net);
        if network.waiter.as_ref().is_some_and(JoinHandle::is_finished) {
            return Err(format!(
                "the waiter on {net} finished while the lock was still held"
            ));
        }
        fs::remove_file(network.lock.join("owner"))
            .and_then(|()| fs::remove_dir(&network.lock))
            .map_err(|e| format!("cannot release the lock of {net}: {e}"))?;
        let Some(waiter) = network.waiter.take() else {
            return Ok("released".into());
        };
        let started = Instant::now();
        while !waiter.is_finished() {
            if started.elapsed() >= RELEASE_DEADLINE {
                return Err(format!(
                    "the waiter on {net} did not finish after the release"
                ));
            }
            thread::sleep(Duration::from_millis(1));
        }
        let result = waiter.join().expect("allocation thread");
        let epoch = u64::try_from(epoch).map_err(|_| "a waiter needs an epoch".to_string())?;
        network.note(epoch, &result);
        Ok(describe(&result))
    }
}

impl Network {
    /// Record a slot the allocator under test returned.
    fn note(&mut self, epoch: u64, result: &AllocResult) {
        if let Ok(slot) = result {
            self.issued.insert((epoch, *slot));
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        // Free every lock first so a waiter left over from a failed replay returns promptly.
        for network in self.networks.values_mut() {
            let _ = fs::remove_file(network.lock.join("owner"));
            let _ = fs::remove_dir(&network.lock);
            if let Some(waiter) = network.waiter.take() {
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
                let path = harness.network(net).path.clone();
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
            if network.path.exists() != present {
                return Err(format!(
                    "{name} step {step} ({op}): cursor file of {net} mismatch: actual exists={}, expected exists={present}",
                    network.path.exists()
                ));
            }
            for probe in PROBE_EPOCHS {
                let actual = slot::peek(&network.path, probe)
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
        (
            LOCK_CONTENTION,
            FAULT_IGNORE_LOCK,
            "step 4 (allocate_blocked): outcome mismatch: actual=ok:0, expected=blocked",
        ),
        (
            LOCK_CONTENTION,
            FAULT_STALE_READ,
            "step 8 (release_lock): outcome mismatch: actual=ok:0, expected=ok:1",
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
        (
            LOCK_CONTENTION,
            FAULT_ALL,
            "step 4 (allocate_blocked): outcome mismatch: actual=ok:0, expected=blocked",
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
    // The two lock mutants are otherwise faithful allocators: without lock contention they are
    // indistinguishable from the real one, so only the lock trace can kill them.
    for name in [ROLLOVER, ROLLBACK_EXHAUST, CROSS_NETWORK] {
        for fault in [FAULT_IGNORE_LOCK, FAULT_STALE_READ] {
            replay_itf_trace(name, Some(fault)).unwrap_or_else(|e| panic!("{e}"));
        }
    }
}

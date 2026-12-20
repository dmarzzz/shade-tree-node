//! Offline state-machine replay. Only lock contention uses a private scratch directory.
use sha2::{Digest, Sha256};
use shadenet::{
    dircache::{self, DirCacheStore, MaxAge, Source},
    scheduler::{self, Budget},
    session::{self, ManualClock, PendingBook, SessionPool, Ticket},
    slot::{self, Error, SlotStore},
};
use shadenet_proto::session as wire;
use std::{
    cell::Cell,
    collections::{BTreeSet, VecDeque},
    fs, io,
    sync::Arc,
    time::{Duration, SystemTime},
};

struct Seed(u64);
impl Seed {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn fill(&mut self, b: &mut [u8]) -> Result<(), String> {
        for x in b {
            *x = self.next() as u8;
        }
        Ok(())
    }
}
#[derive(Default)]
struct Disk {
    committed: Option<Vec<u8>>,
    scratch: Vec<u8>,
    fault: u64,
}
impl SlotStore for Disk {
    fn read(&self) -> Result<Option<Vec<u8>>, Error> {
        if self.fault == 4 {
            return Err(Error::Unavailable("read".into()));
        }
        Ok(self.committed.clone())
    }
    fn replace(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.scratch = bytes.to_vec();
        if self.fault == 1 {
            self.scratch.truncate(bytes.len() / 2);
        }
        if matches!(self.fault, 1 | 2) {
            return Err(Error::Unavailable("before rename".into()));
        }
        self.committed = Some(std::mem::take(&mut self.scratch));
        if self.fault == 3 {
            return Err(Error::Unavailable("lost reply".into()));
        }
        Ok(())
    }
}
fn slots(seed: &mut Seed, trace: &mut Sha256) {
    let mut old = Disk::default();
    let mut disk = Disk::default();
    let mut burns = BTreeSet::new();
    for i in 0..2 {
        assert_eq!(slot::allocate_with(&mut old, 1, 3), Ok(i));
        burns.insert((1, i));
    }
    slot::migrate_with(&mut disk, &old).unwrap();
    for _ in 0..1600 {
        let last = burns.last().unwrap().0;
        let epoch = match seed.next() % 7 {
            0 => last - 1,
            1 | 2 => last + 1,
            _ => last,
        };
        let limit = [0, 1, 3, 8, 65535, u64::MAX][(seed.next() % 6) as usize];
        let next = burns.range((epoch, 0)..=(epoch, u64::MAX)).count() as u64;
        disk.fault = seed.next() % 10;
        let saved = disk.committed.clone();
        if disk.fault == 5 {
            disk.committed = Some(b"{\"version\":".to_vec());
        }
        let result = slot::allocate_with(&mut disk, epoch, limit);
        trace.update(format!("{epoch}:{limit}:{}:{result:?};", disk.fault));
        if !(1..=65535).contains(&limit) {
            assert_eq!(result, Err(Error::InvalidLimit(limit)));
        } else if disk.fault == 5 {
            assert!(matches!(result, Err(Error::Corrupt(_))));
        } else if disk.fault == 4 {
            assert!(matches!(result, Err(Error::Unavailable(_))));
        } else if epoch < last {
            assert_eq!(
                result,
                Err(Error::EpochRollback {
                    saved: last,
                    current: epoch
                })
            );
        } else if next >= limit {
            assert_eq!(result, Err(Error::Exhausted { epoch, limit }));
        } else {
            if matches!(disk.fault, 1..=3) {
                assert!(matches!(result, Err(Error::Unavailable(_))));
            } else {
                assert_eq!(result, Ok(next));
            }
            if !matches!(disk.fault, 1 | 2) {
                assert!(burns.insert((epoch, next)));
            }
        }
        if disk.fault == 5 {
            assert_eq!(disk.committed.as_deref(), Some(&b"{\"version\":"[..]));
            disk.committed = saved;
        }
        // Restart from just the published bytes, then retry the idempotent migration.
        disk = Disk {
            committed: disk.committed,
            ..Disk::default()
        };
        slot::migrate_with(&mut disk, &old).unwrap();
        let &(e, i) = burns.last().unwrap();
        assert_eq!(slot::peek_with(&disk, e), Ok(i + 1));
        assert_eq!(slot::peek_with(&disk, e + 1), Ok(0));
    }
}
#[test]
fn corrupt_legacy_and_old_epochs_fail_closed() {
    for raw in [
        "",
        "{}",
        "[1,1,0]",
        r#"{"version":1,"epoch":1,"nextSlot":65536}"#,
        r#"{"version":2,"epoch":1,"nextSlot":0}"#,
    ] {
        let mut disk = Disk {
            committed: Some(raw.as_bytes().to_vec()),
            ..Disk::default()
        };
        assert!(matches!(
            slot::migrate_with(&mut Disk::default(), &disk),
            Err(Error::Corrupt(_))
        ));
        assert!(matches!(
            slot::allocate_with(&mut disk, 2, 8),
            Err(Error::Corrupt(_))
        ));
    }
}
#[test]
fn legacy_lock_never_expires_with_virtual_wait() {
    struct Clock(SystemTime, Cell<Duration>);
    impl slot::LockClock for Clock {
        fn elapsed(&self) -> Duration {
            self.1.get()
        }
        fn wall(&self) -> SystemTime {
            self.0 + self.1.get()
        }
        fn wait(&self, d: Duration) {
            self.1.set(self.1.get() + d)
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = loop {
        let dir = std::env::temp_dir().join(format!(
            "slot-sim-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        match fs::create_dir(&dir) {
            Ok(()) => break dir,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => panic!("cannot create scratch directory: {e}"),
        }
    };
    let path = dir.join("state");
    let lock = dir.join("state.lock");
    fs::create_dir(&lock).unwrap();
    let clock = Clock(
        fs::metadata(&lock).unwrap().modified().unwrap(),
        Cell::default(),
    );
    assert!(matches!(
        slot::allocate_with_clock(&path, 3, 2, &clock),
        Err(Error::Locked(_))
    ));
    assert_eq!(clock.1.get(), Duration::from_secs(10));
    clock.1.set(Duration::from_secs(3600));
    assert!(matches!(
        slot::allocate_with_clock(&path, 3, 2, &clock),
        Err(Error::Locked(_))
    ));
    assert_eq!(clock.1.get(), Duration::from_secs(3610));
    fs::remove_dir(lock).unwrap();
    assert_eq!(slot::allocate_with_clock(&path, 3, 2, &clock), Ok(0));
    fs::remove_dir_all(dir).unwrap();
}

const NODE: &str = "ucnkl5d2m5myal7zkx4nyljkcss4thjdx2l7qzasp74tqncvutypp3ad.onion";
struct Model {
    ttl: u64,
    idle: u64,
    free: VecDeque<u16>,
    handles: [Option<usize>; 6],
    commitments: Vec<String>,
}
fn sessions(seed: &mut Seed, trace: &mut Sha256) {
    let clock = Arc::new(ManualClock::default());
    let pool = SessionPool::with_clock(clock.clone());
    let onions = [NODE.to_owned()];
    let mut now = 0;
    let mut history: Vec<Ticket> = vec![];
    let mut model: Option<Model> = None;
    for _ in 0..2000 {
        let op = seed.next() % 16;
        trace.update([op as u8]);
        match op {
            0 | 1 => {
                let p =
                    PendingBook::draw_with_rng(NODE, &wire::RESEARCH_V1, |b| seed.fill(b)).unwrap();
                trace.update(&p.nonce);
                trace.update(&p.ticket_book_digest);
                model = Some(Model {
                    ttl: now + 45000,
                    idle: now + 14000,
                    free: (0..6).collect(),
                    handles: [None; 6],
                    commitments: p.commitments.clone(),
                });
                pool.install(p);
            }
            2..=8 => {
                let actual = pool.take_with_rng(&onions, |b| seed.fill(b));
                let expected = model.as_mut().and_then(|m| m.free.pop_front());
                assert_eq!(actual.as_ref().map(|t| t.index), expected);
                if let Some(t) = actual {
                    let m = model.as_mut().unwrap();
                    let i = t.index as usize;
                    assert_eq!(m.handles[i].replace(history.len()), None);
                    assert_eq!(
                        wire::ticket_commitment(t.index, &t.secret),
                        m.commitments[i]
                    );
                    m.idle = now + 14000;
                    trace.update(t.secret);
                    trace.update(&t.request_nonce);
                    history.push(t);
                }
            }
            9..=11 if !history.is_empty() => {
                let id = if op == 9 {
                    (seed.next() % history.len() as u64) as usize
                } else {
                    history.len() - 1
                };
                let t = &history[id];
                let reason = if op == 11 {
                    "upstream:ETIMEDOUT"
                } else {
                    "bad-target-dns"
                };
                if session::refusal_refunds_ticket(reason) {
                    pool.refund(t);
                }
                if op != 11 {
                    if let Some(m) = &mut model {
                        let i = t.index as usize;
                        if m.handles[i] == Some(id) {
                            m.handles[i] = None;
                            m.free.push_front(t.index);
                        }
                    }
                }
            }
            12 => {
                assert!(session::refusal_drops_book("session-idle"));
                pool.forget(NODE);
                model = None;
            }
            _ => {
                let ms = [1, 13999, 14000, 45000, 3000][(seed.next() % 5) as usize];
                now += ms;
                clock.advance(Duration::from_millis(ms));
                if model
                    .as_ref()
                    .is_some_and(|m| now >= m.ttl || now >= m.idle)
                {
                    model = None;
                }
            }
        }
        let summary = pool.summary();
        assert_eq!(
            summary,
            model
                .iter()
                .map(|m| (NODE.to_owned(), m.free.len()))
                .collect::<Vec<_>>()
        );
        trace.update(format!("{now}:{summary:?}"));
    }
    clock.advance(Duration::MAX);
    clock.advance(Duration::MAX);
    assert!(pool.summary().is_empty());
}
#[test]
fn stale_callback_cannot_release_retry() {
    let mut seed = Seed(77);
    let clock = Arc::new(ManualClock::default());
    let pool = SessionPool::with_clock(clock.clone());
    let onions = [NODE.to_string()];
    pool.install(PendingBook::draw_with_rng(NODE, &wire::RESEARCH_V1, |b| seed.fill(b)).unwrap());
    assert!(pool
        .take_with_rng(&onions, |_| Err("no entropy".into()))
        .is_none());
    let mut take = || pool.take_with_rng(&onions, |b| seed.fill(b));
    let first = take().unwrap();
    pool.refund(&first);
    assert_eq!(take().unwrap().index, 0);
    pool.refund(&first);
    for i in 1..6 {
        assert_eq!(take().unwrap().index, i);
    }
    assert!(take().is_none());
    clock.advance(Duration::from_secs(14));
    pool.refund(&first);
    assert!(pool.summary().is_empty());
}
fn scheduler_cases(trace: &mut Sha256) {
    let extremes = [0, 1, 8, u64::MAX];
    for tier in extremes {
        for slots_left in extremes {
            for epoch_seconds in extremes {
                for tickets_per_book in extremes {
                    for session_tickets in [true, false] {
                        let b = Budget {
                            tier,
                            slots_left,
                            epoch_seconds,
                            resets_in_seconds: epoch_seconds,
                            tickets_per_book,
                            session_tickets,
                            tickets_open: slots_left,
                        };
                        let factor = if session_tickets {
                            tickets_per_book.max(1)
                        } else {
                            1
                        };
                        assert_eq!(b.capacity_per_epoch(), tier.saturating_mul(factor));
                        assert_eq!(
                            b.available_now(),
                            slots_left
                                .min(tier)
                                .saturating_mul(factor)
                                .saturating_add(if session_tickets { slots_left } else { 0 })
                        );
                        let mut last = 0;
                        for depth in extremes {
                            let eta = scheduler::queue_eta_seconds(&b, depth);
                            assert!(eta >= last);
                            last = eta;
                            for n in extremes {
                                let plan = scheduler::plan(&b, n, depth);
                                assert_eq!(
                                    plan.fits_now,
                                    n == 0
                                        || u128::from(n) + u128::from(depth)
                                            <= u128::from(b.available_now())
                                );
                                trace.update(plan.waits.to_le_bytes());
                                trace.update(plan.completes_in_seconds.to_le_bytes());
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(scheduler::default_max_wait_seconds(u64::MAX), u64::MAX);
}
#[derive(Default)]
struct Cache(Option<String>, bool);
impl DirCacheStore for Cache {
    fn read(&self) -> io::Result<String> {
        self.0.clone().ok_or(io::ErrorKind::NotFound.into())
    }
    fn write(&mut self, raw: &str) -> io::Result<()> {
        if self.1 {
            return Err(io::Error::other("full"));
        }
        self.0 = Some(raw.into());
        Ok(())
    }
}
fn directory(trace: &mut Sha256) {
    const OLD: &str = include_str!("../src/testdata/lkg_dir_100.json");
    const NEW: &str = include_str!("../src/testdata/lkg_dir_200.json");
    const PIN: &str = include_str!("../src/testdata/lkg_signer.txt");
    let mut cache = Cache::default();
    let now = Cell::new(100000);
    let resolve = |cache: &mut Cache, raw: Option<&str>| {
        dircache::resolve_directory_with(
            raw.map(str::to_owned).ok_or_else(|| "offline".into()),
            cache,
            PIN.trim(),
            MaxAge {
                max_age_ms: Some(10000),
                skew_ms: 0,
            },
            now.get(),
        )
    };
    let forged = OLD.replace("\"issued\":100", "\"issued\":101");
    for invalid in ["{", &forged] {
        cache.0 = Some(invalid.into());
        assert!(resolve(&mut cache, None).is_err());
        assert!(resolve(&mut cache, Some(&forged)).is_err());
    }
    for (time, raw, source, issued, fail) in [
        (100000, Some(OLD), Source::Fresh, 100, false),
        (101000, None, Source::Cache, 100, false),
        (200000, Some(OLD), Source::Cache, 100, false),
        (200000, None, Source::Cache, 100, false),
        (200000, Some(NEW), Source::Fresh, 200, true),
        (200000, None, Source::Cache, 100, false),
        (200000, Some(NEW), Source::Fresh, 200, false),
        (200000, Some(&forged), Source::Cache, 200, false),
        (200000, Some(OLD), Source::Cache, 200, false),
    ] {
        now.set(time);
        cache.1 = fail;
        let out = resolve(&mut cache, raw).unwrap();
        assert_eq!((out.source, out.dir.issued), (source, issued));
        trace.update(format!("{:?}:{issued}:{:?}", out.source, out.fresh_error));
    }
    assert!(dircache::resolve_directory_with(
        Ok(NEW.into()),
        &mut Cache::default(),
        PIN,
        MaxAge {
            max_age_ms: Some(u64::MAX),
            skew_ms: 1
        },
        u64::MAX
    )
    .is_ok());
}
fn simulate(initial: u64) -> Vec<u8> {
    let mut seed = Seed(initial);
    let mut trace = Sha256::new();
    slots(&mut seed, &mut trace);
    sessions(&mut seed, &mut trace);
    scheduler_cases(&mut trace);
    directory(&mut trace);
    trace.finalize().to_vec()
}
#[test]
fn deterministic_trace() {
    let a = simulate(42);
    assert_eq!(a, simulate(42));
    assert_ne!(a, simulate(1337));
}

/// Replay the reservation projection only; membership checkpoint folding is independent.
#[test]
fn quint_cursor_traces() {
    fn number(v: &serde_json::Value) -> u64 {
        v["#bigint"].as_str().unwrap().parse().unwrap()
    }
    let mut outcomes = BTreeSet::new();
    for (raw, expected_count) in [
        (
            include_str!("../../../specs/formal/itf/client_slot_sync-42.itf.json"),
            21,
        ),
        (
            include_str!("../../../specs/formal/itf/client_slot_sync-1337.itf.json"),
            29,
        ),
    ] {
        let trace: serde_json::Value = serde_json::from_str(raw).unwrap();
        let mut disk = Disk::default();
        let mut burned = BTreeSet::new();
        let mut reservations = 0;
        for state in trace["states"].as_array().unwrap() {
            let event = &state["event"];
            if event["op"] != "reserve" {
                continue;
            }
            let epoch = number(&event["epoch"]);
            let result = event["result"].as_str().unwrap();
            reservations += 1;
            outcomes.insert(result.to_owned());
            disk.fault = match result {
                "CrashBeforeSave" => 2,
                "CrashAfterSave" => 3,
                _ => 0,
            };
            let got = slot::allocate_with(&mut disk, epoch, 3);
            match result {
                "Allocated" => assert_eq!(got, Ok(number(&event["slot"]))),
                "CrashBeforeSave" | "CrashAfterSave" => {
                    assert!(matches!(got, Err(Error::Unavailable(_))))
                }
                "Exhausted" => assert_eq!(got, Err(Error::Exhausted { epoch, limit: 3 })),
                "EpochRollback" => assert!(matches!(got, Err(Error::EpochRollback { .. }))),
                other => panic!("unexpected result: {other}"),
            }
            if matches!(result, "Allocated" | "CrashAfterSave") {
                assert!(burned.insert((epoch, number(&event["slot"]))));
            }
            let expected = &state["disk"];
            let durable: serde_json::Value = disk
                .committed
                .as_deref()
                .map(|b| serde_json::from_slice(b).unwrap())
                .unwrap_or_else(|| serde_json::json!({"epoch":0,"nextSlot":0}));
            for key in ["epoch", "nextSlot"] {
                assert_eq!(durable[key], number(&expected[key]));
            }
        }
        assert_eq!(reservations, expected_count);
    }
    assert_eq!(
        outcomes,
        [
            "Allocated",
            "CrashBeforeSave",
            "CrashAfterSave",
            "EpochRollback",
            "Exhausted"
        ]
        .map(String::from)
        .into_iter()
        .collect::<BTreeSet<_>>()
    );
}

use serde_json::{json, Value};
use std::{collections::BTreeSet, fs, path::Path};

fn trace(name: &str) -> Vec<Value> {
    fn decode(v: &mut Value) {
        match v {
            Value::Object(m) if m.contains_key("#bigint") => {
                *v = json!(m["#bigint"].as_str().unwrap().parse::<i64>().unwrap())
            }
            Value::Object(m) => m.values_mut().for_each(decode),
            Value::Array(a) => a.iter_mut().for_each(decode),
            _ => (),
        }
    }
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../specs/formal/itf/{name}.itf.json"));
    let mut doc: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    decode(&mut doc);
    let states = doc["states"].as_array().unwrap();
    assert_eq!(states.len(), 41);
    states.clone()
}
fn num(v: &Value) -> u64 {
    v.as_u64().unwrap()
}
use shadenet_node::det::*;
use shadenet_proto::session::build_ticket_book;
use std::{collections::HashMap, io::Write, sync::Arc, time::Duration};
const SECOND: Duration = Duration::from_secs(1);
fn check_snapshot(path: &Path, state: &Value) {
    let snapshot: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(snapshot["version"], 1);
    let entries = snapshot["entries"].as_array().unwrap();
    let envs = snapshot["envs"].as_array().unwrap();
    let mut count = 0;
    for (i, row) in state["seen"].as_array().unwrap().iter().enumerate() {
        let x = num(&row["x"]);
        if x == 0 || num(&state["now"]) - num(&row["at"]) > 8 {
            continue;
        }
        count += 1;
        let at = 100_000 + num(&row["at"]) * 1000;
        let nonce = num(&row["nonce"]);
        let key = i.to_string();
        let entry = entries.iter().find(|e| e["n"] == key).unwrap();
        assert_eq!(entry["first"]["x"], x.to_string());
        assert_eq!(entry["slashed"], row["slashed"]);
        assert_eq!(entry["at"], at);
        assert!(envs.contains(&json!([format!("{i}|{x}|{nonce}"), at])));
    }
    assert_eq!((entries.len(), envs.len()), (count, count));
    let wal = path.with_extension("wal");
    assert!(!wal.try_exists().unwrap() || fs::metadata(wal).unwrap().len() == 0);
}

fn check_recovery(dir: &Path, clock: &Arc<ManualClock>, state: &Value) {
    let copy = tempfile::tempdir().unwrap();
    for file in fs::read_dir(dir).unwrap() {
        let file = file.unwrap();
        fs::copy(file.path(), copy.path().join(file.file_name())).unwrap();
    }
    let path = copy.path().join("spent");
    let recovered =
        SpentSet::new_with_clock(4, SECOND * 2, Some(path.clone()), clock.clone()).unwrap();
    for i in 0..2 {
        let key = i.to_string();
        let row = &state["seen"][i];
        let x = num(&row["x"]);
        let age = num(&state["now"]) - num(&row["at"]);
        // Restart sweeps stale rows even on ticks where the live set hasn't swept yet.
        if x == 0 || age > 8 {
            assert!(!recovered.is_known(&key));
            continue;
        }
        let nonce = num(&row["nonce"]);
        let probe = |x: u64, nonce: u64| {
            recovered.admit(
                &key,
                Share {
                    x: x.to_string(),
                    y: "9".into(),
                },
                Some(&nonce.to_string()),
            )
        };
        let exact = probe(x, nonce);
        if row["slashed"] == true {
            assert!(
                matches!(exact, Admission::Refused("rate-slashed")),
                "recovered slash for {key}"
            );
        } else if age <= 2 {
            assert!(
                matches!(exact, Admission::Replay),
                "{key} {exact:?} {state}"
            );
        } else {
            assert!(matches!(exact, Admission::Refused("replayed-envelope")));
        }
    }
    // Materialize the recovered rows before the destructive, distinct-share probes.
    recovered.compact().unwrap();
    check_snapshot(&path, state);
    for (i, row) in state["seen"].as_array().unwrap().iter().enumerate() {
        let x = num(&row["x"]);
        if x != 0 && row["slashed"] == false && num(&state["now"]) - num(&row["at"]) <= 8 {
            let other = Share {
                x: (x + 1).to_string(),
                y: "9".into(),
            };
            let result = recovered.admit(
                &i.to_string(),
                other,
                Some(&(num(&row["nonce"]) + 1).to_string()),
            );
            assert!(
                matches!(result, Admission::OverSpend { first, .. } if first.x == x.to_string())
            );
        }
    }
}

// The durable rows Quint says a crash right now would restore: snapshot plus synced WAL.
fn durable(state: &Value) -> Value {
    let mut rows = state["snapshot"].clone();
    for frame in state["wal"].as_array().unwrap() {
        assert_eq!(frame["complete"], true);
        rows[num(&frame["n"]) as usize] = frame["entry"].clone();
    }
    let mut out = state.clone();
    out["seen"] = rows;
    out
}

// Drive each Quint step against the real SpentSet and its barrier. After every
// admission that is not refused, the driver does what node.rs does: start
// `SpentSet::commit`. Schedule playback defers a waiting task's first poll
// until `flush` or `compact`; a crash cancels it unpolled. For in-flight
// cancellation see `cancelled_leader_keeps_followers_pending` in spent.rs.
// A replay with nothing queued must complete without an append.
fn admissions(seed: u32, states: &[Value], hits: &mut BTreeSet<String>) {
    type Barrier = tokio::task::JoinHandle<std::io::Result<()>>;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("spent");
    let clock = Arc::new(ManualClock::new(100_000));
    let open = || {
        Arc::new(
            SpentSet::new_with_clock(4, SECOND * 2, Some(path.clone()), clock.clone()).unwrap(),
        )
    };
    let mut spent = open();
    let empty = json!(vec![json!({"at":0,"x":0,"nonce":0,"slashed":false}); 2]);
    let mut previous = &empty;
    let mut waiters: Vec<(usize, Barrier)> = Vec::new();
    let mut acked = empty.clone();
    for (step, s) in states.iter().enumerate() {
        let e = &s["event"];
        let op = e["op"].as_str().unwrap();
        assert_eq!(step == 0, op == "init");
        assert_eq!(&s["before"], previous, "before {seed}:{step}");
        previous = &s["seen"];
        if step == 0 {
            assert_eq!(previous, &empty);
        }
        let mut variant = "none";
        let mut result = "ok";
        let release = |acked: &mut Value, waiters: &mut Vec<(usize, Barrier)>| {
            for (n, task) in waiters.drain(..) {
                rt.block_on(task).unwrap().unwrap();
                acked[n] = s["before"][n].clone();
            }
        };
        match op {
            "init" => (),
            "tick" => clock.advance(SECOND),
            "flush" => {
                assert!(
                    spent.pending(),
                    "Quint flushes only queued frames {seed}:{step}"
                );
                let appends = spent.journal_appends();
                if waiters.is_empty() {
                    spent.flush_checked().unwrap();
                } else {
                    hits.insert(format!("group:{}", waiters.len().min(2)));
                }
                release(&mut acked, &mut waiters);
                assert!(!spent.pending());
                // Every waiting barrier was released by one shared append and fsync.
                assert_eq!(spent.journal_appends(), appends + 1, "group {seed}:{step}");
            }
            "compact" => {
                spent.compact().unwrap();
                let appends = spent.journal_appends();
                release(&mut acked, &mut waiters);
                assert_eq!(spent.journal_appends(), appends, "compaction covered them");
            }
            "crash" => {
                // Unreleased barriers die with the process: never acknowledged. Abort all
                // before driving the runtime, so none of them starts a flush.
                for (_, task) in &waiters {
                    task.abort();
                }
                for (_, task) in waiters.drain(..) {
                    assert!(rt.block_on(task).unwrap_err().is_cancelled());
                    hits.insert("crash-drops-waiter".into());
                }
                drop(spent);
                let torn = e["torn"].as_bool().unwrap();
                hits.insert(format!("crash:{torn}"));
                if torn {
                    let mut f = fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(path.with_extension("wal"))
                        .unwrap();
                    f.write_all(&[1, 2]).unwrap();
                    f.sync_all().unwrap();
                }
                spent = open();
            }
            "admit" => {
                let n = num(&e["n"]) as usize;
                let x = num(&e["x"]).to_string();
                let nonce = num(&e["nonce"]).to_string();
                let a = spent.admit(
                    &n.to_string(),
                    Share {
                        x: x.clone(),
                        y: "9".into(),
                    },
                    Some(&nonce),
                );
                (variant, result) = match a {
                    Admission::First => ("First", "First"),
                    Admission::Replay => ("Replay", "Replay"),
                    Admission::Refused(reason) => ("Refused", reason),
                    Admission::OverSpend { first, second } => {
                        assert_eq!(first.x, num(&s["before"][n]["x"]).to_string());
                        assert_eq!(second.x, x);
                        assert_eq!(first.y, "9");
                        assert_eq!(second.y, "9");
                        ("OverSpend", "OverSpend")
                    }
                };
                let waits = s["waiting"]["#set"].as_array().unwrap().contains(&json!(n));
                if variant != "Refused" {
                    let set = Arc::clone(&spent);
                    let task = rt.spawn(async move { set.commit().await });
                    if waits {
                        // Not durable yet: a crash now would reopen it, so no ack.
                        assert!(spent.pending(), "nothing to wait for {seed}:{step}");
                        waiters.push((n, task));
                        hits.insert("barrier-waits".into());
                    } else {
                        assert_eq!(variant, "Replay");
                        rt.block_on(task).unwrap().unwrap();
                        acked[n] = s["seen"][n].clone();
                        hits.insert("replay-no-wait".into());
                    }
                }
            }
            _ => panic!("{op}"),
        }
        assert_eq!(e["admission"], variant, "admission at state {step}");
        assert_eq!(e["result"], result, "result at state {step}");
        assert_eq!(acked, s["acked"], "acked at state {seed}:{step}");
        hits.insert(result.into());
        hits.insert(op.into());
        assert_eq!(clock.monotonic_ms(), num(&s["now"]) * 1000);
        if op == "compact" {
            check_snapshot(&path, s);
        }
        // Reopen a copy of the files as a crash now would: exactly Quint's durable rows,
        // which include every acknowledged admission.
        let on_disk = durable(s);
        for i in 0..2 {
            let row = &acked[i];
            if num(&row["x"]) != 0 && num(&s["now"]) - num(&row["at"]) <= 8 {
                assert_eq!(
                    on_disk["seen"][i]["x"], row["x"],
                    "acked lost {seed}:{step}"
                );
            }
        }
        check_recovery(dir.path(), &clock, &on_disk);
        for i in 0..2 {
            assert_eq!(
                spent.is_known(&i.to_string()),
                num(&s["seen"][i]["x"]) != 0,
                "state {seed}:{step}"
            )
        }
    }
}
#[test]
fn node_traces() {
    let mut hits = BTreeSet::new();
    for seed in [42, 1337] {
        admissions(seed, &trace(&format!("node_admission-{seed}")), &mut hits)
    }
    for w in [
        "First",
        "Replay",
        "OverSpend",
        "rate-slashed",
        "replayed-envelope",
        "compact",
        "flush",
        "barrier-waits",
        "replay-no-wait",
        "crash-drops-waiter",
        "crash:true",
        "crash:false",
    ] {
        assert!(hits.contains(w), "missing {w}")
    }
}
#[test]
#[should_panic(expected = "admission at state")]
fn rejects_wrong_admission() {
    let mut states = trace("node_admission-42");
    states
        .iter_mut()
        .find(|s| s["event"]["op"] == "admit")
        .unwrap()["event"]["admission"] = json!("Refused");
    admissions(42, &states, &mut BTreeSet::new())
}

const fn policy(limit: u64) -> Policy {
    Policy {
        class: "scaled",
        tickets: 4,
        max_payload_bytes: limit,
        lifetime: Duration::from_secs(6),
        idle_timeout: Duration::from_secs(5),
        max_concurrent_streams: 3,
        max_pending_connects: 2,
        up_bytes_per_second: 0,
        up_burst_bytes: 0,
        down_bytes_per_second: 0,
        down_burst_bytes: 0,
    }
}
static POLICIES: [Policy; 3] = [policy(0), policy(8), policy(16)];
fn init(limit: u64) -> Init {
    let built = build_ticket_book(&[[1; 32], [2; 32], [3; 32], [4; 32]]).unwrap();
    Init {
        policy: POLICIES
            .iter()
            .find(|p| p.max_payload_bytes == limit)
            .unwrap(),
        class: "scaled".into(),
        gateway: format!("{}.onion", "a".repeat(56)),
        nonce: "0".repeat(32),
        commitments: built.commitments,
        digest: built.ticket_book_digest,
    }
}
fn ticket(b: &Init, i: usize, tag: u64) -> Ticket {
    Ticket {
        book: b.digest.clone(),
        index: i as u16,
        secret: [i as u8 + 1; 32],
        request_nonce: format!("{tag:032x}"),
    }
}
fn notified(r: &Reservation) -> bool {
    use std::{
        future::Future,
        task::{Context, Waker},
    };
    std::pin::pin!(r.cancel.notified())
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_ready()
}
// Books exposes no ticket snapshot. Track the Quint ghost slots separately
// from native return values; probe phase via idempotent open or unknown-book
// reserve and consume each stream's notification permit after every step.
fn sessions(seed: u32, states: &[Value], hits: &mut BTreeSet<String>) {
    let clock = Arc::new(ManualClock::new(0));
    let books = Books::new_with_clock(1, None, clock.clone());
    let b = init(num(&states[1]["event"]["arg"]));
    let mut handles: HashMap<u64, Reservation> = HashMap::new();
    let unused = json!({"state":"UNUSED","stream":0,"digest":0,"commits":0,"since":0});
    let mut slots = vec![unused.clone(); 4];
    let mut phase = "none";
    let (mut serial, mut limit, mut used, mut last, mut first) = (0u64, 0u64, 0u64, 0u64, -1i64);
    for (step, s) in states.iter().enumerate() {
        let e = &s["event"];
        let op = e["op"].as_str().unwrap();
        let i = num(&e["i"]) as usize;
        let arg = num(&e["arg"]);
        let now = clock.monotonic_ms() / 1000;
        let mut result = "ok";
        let mut forwarded = 0;
        let prior = phase;
        let before = slots.clone();
        // The init book is independently checked against the empty projection below.
        assert_eq!(
            s["before"],
            states[step.saturating_sub(1)]["book"],
            "before {seed}:{step}"
        );
        assert_eq!(step == 0, op == "init");
        match op {
            "init" => (),
            "init_book" => {
                assert_eq!(step, 1);
                assert!(matches!(books.open(&b, "0", "0"), Ok(Opened::New)));
                phase = "live";
                limit = arg;
                result = "New"
            }
            "tick_advance" => clock.advance(SECOND),
            "reserve" => {
                serial += 1;
                match books.reserve(&ticket(&b, i, arg), "example.test:80") {
                    Ok(r) => {
                        assert_eq!(r.stream, serial);
                        assert_eq!(r.index as usize, i);
                        assert_eq!(r.book, b.digest);
                        assert_eq!(slots[i], unused);
                        handles.insert(serial, r);
                        slots[i] = json!({"state":"RESERVED","stream":serial,"digest":arg,"commits":0,"since":now});
                        if serial == 1 {
                            first = i as i64
                        }
                    }
                    Err(reason) => {
                        result = reason;
                        if reason == "session-expired" {
                            phase = "draining"
                        }
                    }
                }
            }
            "release" | "commit" | "close_stream" => {
                let r = &handles[&arg];
                assert_eq!(r.index as usize, i);
                let current = slots[i]["stream"] == arg;
                let pending = current && slots[i]["state"] == "RESERVED";
                match op {
                    "release" => {
                        books.release(r);
                        if pending {
                            slots[i] = unused.clone()
                        } else {
                            result = "ignored"
                        }
                    }
                    "commit" => {
                        let committed = books.spend(r);
                        // The pinned model predates the native expiry fence. Require the precise
                        // counterexample, not a blanket allowance for late or failed spends.
                        if (seed, step) == (42, 16) {
                            assert_eq!((now, phase, arg, pending), (7, "draining", 2, true));
                            assert!(!committed);
                            hits.insert("raced".into());
                        } else {
                            assert_eq!(committed, pending, "commit {seed}:{step}");
                        }
                        if pending {
                            slots[i]["state"] = json!("SPENT");
                            slots[i]["commits"] = json!(1)
                        } else {
                            result = "ignored"
                        }
                    }
                    _ => {
                        books.stream_closed(r);
                        if current {
                            slots[i]["stream"] = json!(0);
                            slots[i]["state"] = json!("SPENT");
                            if phase == "draining"
                                && !slots
                                    .iter()
                                    .any(|t| t["state"] == "SPENT" && t["stream"] != 0)
                            {
                                phase = "closed"
                            }
                        } else {
                            result = "ignored"
                        }
                    }
                }
            }
            "add_bytes" => {
                let r = &handles[&num(&slots[i]["stream"])];
                assert_eq!(slots[i]["state"], "SPENT");
                // tunnel::Budget::take is pub(crate), so allowance is ghost-checked;
                // record_payload and close_book("payload-limit") exercise native Books.
                r.record_payload();
                last = now;
                forwarded = if limit == 0 {
                    arg
                } else {
                    arg.min(limit - used)
                };
                used += forwarded;
                if limit != 0 && used == limit {
                    books.close_book(&b.digest, "payload-limit");
                    phase = "closed";
                    result = "payload-limit"
                }
            }
            "sweep_expired" => {
                books.sweep_once();
                if phase != "closed" {
                    if now - last >= 5 {
                        hits.insert("idle".into());
                        phase = "closed"
                    } else if now >= 6 {
                        phase = if slots
                            .iter()
                            .any(|t| t["state"] == "SPENT" && t["stream"] != 0)
                        {
                            "draining"
                        } else {
                            "closed"
                        }
                    }
                }
            }
            _ => panic!("{op}"),
        }
        if phase == "closed" {
            for t in &mut slots {
                t["stream"] = json!(0);
                if t["state"] == "RESERVED" {
                    t["state"] = json!("SPENT")
                }
            }
            assert!(matches!(
                books.reserve(&ticket(&b, 0, 1), "example.test:80"),
                Err("session-unknown")
            ));
        } else if phase == "live" {
            assert!(matches!(books.open(&b, "0", "0"), Ok(Opened::Replay)))
        } else if phase == "draining" {
            assert!(matches!(books.open(&b, "0", "0"), Err("session-expired")))
        }
        for (&id, r) in &handles {
            let old = &before[r.index as usize];
            let expected = old["stream"] == id
                && prior != phase
                && (phase == "closed" || phase == "draining" && old["state"] == "RESERVED");
            assert_eq!(notified(r), expected, "cancel {seed}:{step} stream {id}");
        }
        assert_eq!(e["result"], result, "session result {seed}:{step}");
        hits.insert(result.into());
        assert_eq!(e["forwarded"], forwarded);
        assert_eq!(
            s["book"],
            json!({"slots":slots,"phase":phase,"now":clock.monotonic_ms()/1000,"lastPayload":last,"used":used,"limit":limit,"serial":serial,"firstTicket":first}),
            "model projection {seed}:{step}"
        );
    }
}
#[test]
fn session_traces() {
    let mut hits = BTreeSet::new();
    for seed in [1, 2, 42, 1337] {
        sessions(seed, &trace(&format!("session_tickets-{seed}")), &mut hits)
    }
    for w in [
        "raced",
        "ticket-conflict",
        "ticket-inflight",
        "ticket-spent",
        "session-pending",
        "payload-limit",
        "session-expired",
        "idle",
        "session-unknown",
    ] {
        assert!(hits.contains(w), "missing {w}")
    }
}
#[test]
#[should_panic(expected = "session result")]
fn rejects_wrong_refusal() {
    let mut states = trace("session_tickets-1");
    states
        .iter_mut()
        .find(|s| s["event"]["result"] == "session-pending")
        .unwrap()["event"]["result"] = json!("session-streams");
    sessions(1, &states, &mut BTreeSet::new())
}
// The four sampled traces never hit the concurrent cap. Exercise it directly,
// then distinguish expiry from idle closure with a recent payload.
#[test]
fn stream_cap_and_expiry() {
    let c = Arc::new(ManualClock::new(0));
    let books = Books::new_with_clock(1, None, c.clone());
    let b = init(0);
    assert!(matches!(books.open(&b, "0", "0"), Ok(Opened::New)));
    let reserve = |i| books.reserve(&ticket(&b, i, 1), "example.test:80");
    let r = reserve(0).unwrap();
    assert!(books.spend(&r));
    let a = reserve(1).unwrap();
    let d = reserve(2).unwrap();
    assert!(matches!(reserve(3), Err("session-streams")));
    c.advance(SECOND * 4);
    r.record_payload();
    books.stream_closed(&r);
    c.advance(SECOND * 2);
    books.sweep_once();
    assert!(notified(&a) && notified(&d));
    assert!(matches!(reserve(3), Err("session-unknown")));
}

// Isolate the idle boundary from lifetime expiry, which coincides with
// inactivity in the sampled closure. Payload must reset the idle timer.
#[test]
fn payload_delays_idle_closure() {
    let c = Arc::new(ManualClock::new(0));
    let books = Books::new_with_clock(1, None, c.clone());
    let b = init(0);
    assert!(matches!(books.open(&b, "0", "0"), Ok(Opened::New)));
    let r = books.reserve(&ticket(&b, 0, 1), "example.test:80").unwrap();
    assert!(books.spend(&r));
    c.advance(SECOND);
    r.record_payload();
    c.advance(SECOND * 4);
    books.sweep_once();
    assert!(!notified(&r));
    c.advance(SECOND);
    books.sweep_once();
    assert!(notified(&r));
    assert!(matches!(
        books.reserve(&ticket(&b, 1, 1), "example.test:80"),
        Err("session-unknown")
    ));
}

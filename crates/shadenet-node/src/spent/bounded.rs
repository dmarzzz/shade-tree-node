//! Exhaustive small-domain check of the real `SpentSet` (issue #477, `docs/FORMAL.md`).
//!
//! Every state reachable with two nullifiers, three envelopes each and six half-epoch ticks is
//! visited, and from every one of them every event is applied to the production code and to the
//! reference model below: admission, a tick, a flush, a crash. After each event the two must agree
//! on the answer and on the whole state, so agreement holds for every history in the domain, not
//! for sampled ones. `SpentSet::admit` runs under one lock, so concurrent admissions are some order
//! of these events.
//!
//! The set reads the wall clock. Time passes here by making the stored times older, which is the
//! same thing to code that only ever looks at differences.

use std::collections::{BTreeMap, HashSet, VecDeque};

use super::*;
use crate::slash::reconstruct_secret;

/// Half an epoch. No comparison in the code falls within minutes of its boundary at these values,
/// except the sweep at exactly two epochs, where elapsed test time only makes entries older.
const TICK_MS: u64 = 500_000;
const EPOCH_SECONDS: u64 = 1_000;
const TICKS_PER_EPOCH: u8 = 2;
/// One tick old is inside the retry window, two ticks old is outside.
const WINDOW: Duration = Duration::from_secs(700);
const LAST_TICK: u8 = 5;

/// (x, nonce): one envelope, the same share under another nonce, and a second distinct share.
const ENVELOPES: [(u8, &str); 3] = [(1, "a"), (1, "b"), (2, "a")];

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Slot {
    envelope: u8,
    slashed: bool,
    at: u8,
}

/// What the node remembers, per nullifier. Nullifier `i` belongs to epoch `i`.
type Memory = [Option<Slot>; 2];

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct Model {
    now: u8,
    live: Memory,
    disk: Memory,
    /// Ghost: which shares were ever let through, as a bit per x.
    accepted: [u8; 2],
    /// Ghost: a crash dropped this nullifier while it was still fresh.
    forgotten: [bool; 2],
}

#[derive(Clone, PartialEq, Eq, Debug)]
enum Answer {
    First,
    Replay,
    Refused(&'static str),
    OverSpend(u8, u8),
}

impl Model {
    fn fresh(&self, n: usize) -> bool {
        let epoch = usize::from(self.now / TICKS_PER_EPOCH);
        n == epoch || n + 1 == epoch
    }

    fn admit(&mut self, n: usize, envelope: u8) -> Answer {
        let x = ENVELOPES[usize::from(envelope)].0;
        let answer = match &mut self.live[n] {
            slot @ None => {
                *slot = Some(Slot {
                    envelope,
                    slashed: false,
                    at: self.now,
                });
                Answer::First
            }
            Some(slot) if slot.slashed => Answer::Refused("rate-slashed"),
            Some(slot) => {
                let first = ENVELOPES[usize::from(slot.envelope)].0;
                if first != x {
                    slot.slashed = true;
                    Answer::OverSpend(first, x)
                } else if slot.envelope == envelope && self.now - slot.at <= 1 {
                    Answer::Replay
                } else {
                    Answer::Refused("replayed-envelope")
                }
            }
        };
        if matches!(answer, Answer::First | Answer::Replay) {
            self.accepted[n] |= 1 << x;
        }
        answer
    }
}

fn nullifier(n: usize) -> String {
    (100 + n).to_string()
}

fn share_of(x: u8) -> Share {
    Share {
        x: x.to_string(),
        y: (x * 10).to_string(),
    }
}

fn number(s: &str) -> u8 {
    s.parse().unwrap()
}

fn admit(set: &SpentSet, n: usize, envelope: u8) -> Answer {
    let (x, nonce) = ENVELOPES[usize::from(envelope)];
    match set.admit(&nullifier(n), share_of(x), Some(nonce)) {
        Admission::First => Answer::First,
        Admission::Replay => Answer::Replay,
        Admission::Refused(reason) => Answer::Refused(reason),
        Admission::OverSpend { first, second } => {
            // The evidence is the two shares as sent, each with its own y.
            let (a, b) = (number(&first.x), number(&second.x));
            assert_eq!((number(&first.y), number(&second.y)), (a * 10, b * 10));
            Answer::OverSpend(a, b)
        }
    }
}

/// An independent copy, so that every event can be tried from the same state.
fn fork(set: &SpentSet) -> SpentSet {
    let inner = set.inner.lock().unwrap();
    let copy = |s: &Seen| Seen {
        xs: s.xs.clone(),
        first: s.first.clone(),
        slashed: s.slashed,
        at: s.at,
    };
    SpentSet {
        inner: Mutex::new(Inner {
            seen: inner
                .seen
                .iter()
                .map(|(n, s)| (n.clone(), copy(s)))
                .collect(),
            seen_envelopes: inner.seen_envelopes.clone(),
        }),
        last_written: Mutex::new(String::new()),
        ttl: set.ttl,
        replay_window: set.replay_window,
        path: set.path.clone(),
    }
}

fn age(set: &SpentSet) {
    let mut inner = set.inner.lock().unwrap();
    inner.seen.values_mut().for_each(|s| s.at -= TICK_MS);
    inner
        .seen_envelopes
        .values_mut()
        .for_each(|at| *at -= TICK_MS);
}

fn age_file(bytes: &[u8]) -> Vec<u8> {
    let mut snapshot: Snapshot = serde_json::from_slice(bytes).unwrap();
    snapshot.entries.iter_mut().for_each(|e| e.at -= TICK_MS);
    snapshot.envs.iter_mut().for_each(|(_, at)| *at -= TICK_MS);
    serde_json::to_vec(&snapshot).unwrap()
}

/// The production state read back as the model's, checking on the way that its two maps agree.
fn observe(set: &SpentSet, now: u8) -> Memory {
    let inner = set.inner.lock().unwrap();
    let wall = now_ms();
    let tick = |at: u64| now - u8::try_from((wall - at + TICK_MS / 2) / TICK_MS).unwrap();
    let mut memory = [None; 2];
    for (key, seen) in &inner.seen {
        assert_eq!(seen.xs, HashSet::from([seen.first.x.clone()]));
        let known: Vec<_> = (0_u8..)
            .zip(ENVELOPES)
            .filter_map(|(i, (x, nonce))| {
                let at = inner.seen_envelopes.get(&format!("{key}|{x}|{nonce}"))?;
                Some((i, x, *at))
            })
            .collect();
        let [(envelope, x, at)] = known[..] else {
            panic!("one remembered envelope per nullifier, got {known:?}");
        };
        assert_eq!((&seen.first.x, seen.at), (&x.to_string(), at));
        memory[usize::from(number(key) - 100)] = Some(Slot {
            envelope,
            slashed: seen.slashed,
            at: tick(at),
        });
    }
    assert_eq!(inner.seen.len(), inner.seen_envelopes.len());
    memory
}

/// The sweep forgets a nullifier once it is two epochs old.
fn sweep_model(memory: &mut Memory, now: u8) {
    for slot in memory {
        if slot.is_some_and(|s| now - s.at >= 2 * TICKS_PER_EPOCH) {
            *slot = None;
        }
    }
}

#[test]
fn every_reachable_state_agrees_with_the_model() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("spent.json");
    let open = || SpentSet::new(EPOCH_SECONDS, WINDOW, Some(path.clone())).unwrap();

    let start = Model {
        now: 0,
        live: [None; 2],
        disk: [None; 2],
        accepted: [0; 2],
        forgotten: [false; 2],
    };
    let mut visited = HashSet::from([start.clone()]);
    let mut queue = VecDeque::from([(start, open(), None::<Vec<u8>>)]);
    let mut transitions = 0_u64;
    let mut witnessed = BTreeMap::<&str, u64>::new();

    while let Some((model, set, disk)) = queue.pop_front() {
        let mut successors = Vec::new();

        // The verifier lets through only the current and the previous epoch's nullifiers.
        for n in (0..2).filter(|n| model.fresh(*n)) {
            for envelope in 0..3 {
                let (mut next, real) = (model.clone(), fork(&set));
                let answer = admit(&real, n, envelope);
                assert_eq!(
                    answer,
                    next.admit(n, envelope),
                    "{model:?} n{n} e{envelope}"
                );
                let label = match answer {
                    Answer::First => "first",
                    Answer::Replay => "replay",
                    Answer::Refused(reason) => reason,
                    Answer::OverSpend(..) => "over-spend",
                };
                *witnessed.entry(label).or_default() += 1;
                successors.push((next, real, disk.clone()));
            }
        }

        if model.now < LAST_TICK {
            let (mut next, real) = (model.clone(), fork(&set));
            next.now += 1;
            age(&real);
            successors.push((next, real, disk.as_deref().map(age_file)));
        }

        // A flush: sweep, then install the snapshot.
        let (mut next, real) = (model.clone(), fork(&set));
        real.flush_with(|_| Ok(()));
        sweep_model(&mut next.live, next.now);
        next.disk = next.live;
        successors.push((next, real, Some(std::fs::read(&path).unwrap())));

        // A crash: memory is gone, the last installed snapshot is what the node starts from.
        let mut next = model.clone();
        match &disk {
            Some(bytes) => std::fs::write(&path, bytes).unwrap(),
            None => drop(std::fs::remove_file(&path)),
        }
        let real = open();
        next.live = next.disk;
        sweep_model(&mut next.live, next.now);
        for n in 0..2 {
            let lost = model.live[n].is_some() && next.live[n].is_none();
            next.forgotten[n] |= lost && model.fresh(n);
        }
        successors.push((next, real, disk.clone()));

        for (next, real, disk) in successors {
            transitions += 1;
            assert_eq!(observe(&real, next.now), next.live, "after {model:?}");
            for n in 0..2 {
                // Safety: two distinct shares of one nullifier are never both let through, across
                // sweeps and restarts, unless a crash lost the first before it was flushed.
                if next.accepted[n].count_ones() > 1 {
                    assert!(next.forgotten[n], "{next:?}");
                    *witnessed.entry("double-after-crash").or_default() += 1;
                }
            }
            if visited.insert(next.clone()) {
                queue.push_back((next, real, disk));
            }
        }
    }
    eprintln!(
        "spent set: {} states, {transitions} transitions, {witnessed:?}",
        visited.len()
    );
    // Not vacuous: every answer, and the known crash window, is reached.
    for outcome in [
        "first",
        "replay",
        "replayed-envelope",
        "over-spend",
        "rate-slashed",
        "double-after-crash",
    ] {
        assert!(
            witnessed.contains_key(outcome),
            "{outcome} was never reached"
        );
    }
}

/// The shortest history in which the node lets two distinct shares of one nullifier through: a
/// crash inside the flush interval. Issue #502; when it is fixed, invert this test and remove the
/// `forgotten` exception above.
#[test]
fn known_issue_502_a_crash_before_the_flush_reopens_the_slot() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("spent.json");
    let set = SpentSet::new(EPOCH_SECONDS, WINDOW, Some(path.clone())).unwrap();
    assert_eq!(admit(&set, 0, 0), Answer::First);
    drop(set); // killed before the 2 s timer fired
    let set = SpentSet::new(EPOCH_SECONDS, WINDOW, Some(path)).unwrap();
    assert_eq!(admit(&set, 0, 2), Answer::First, "no over-spend is noticed");
}

/// The documented fleet limitation (`specs/protocol.md`, "Rate limiting and retries"): each node
/// answers from its own set, so two shares sent to two nodes are two first shares.
#[test]
fn known_limit_an_over_spend_split_across_two_nodes_is_not_seen() {
    let node = || SpentSet::new(EPOCH_SECONDS, WINDOW, None).unwrap();
    let (a, b) = (node(), node());
    assert_eq!(admit(&a, 0, 0), Answer::First);
    assert_eq!(admit(&b, 0, 2), Answer::First);
    assert_eq!(
        admit(&a, 0, 2),
        Answer::OverSpend(1, 2),
        "one node sees both"
    );
}

/// A member of limit L gets at most L distinct shares through one epoch, and the first attempt at
/// more hands the slasher its secret. All schedules of five sends over L slots and two signals.
/// Assumed of the circuit: it yields one nullifier per slot below L, and shares on the line
/// `y = secret + slope * x`.
#[test]
fn a_member_never_exceeds_its_limit_without_revealing_its_secret() {
    let field = |n: u32| parse_fr(&n.to_string()).unwrap();
    let secret = field(424_242);
    let mut over_spends = 0;
    for limit in 1..=3_u32 {
        let choices = limit * 2;
        for schedule in 0..choices.pow(5) {
            let set = SpentSet::new(EPOCH_SECONDS, WINDOW, None).unwrap();
            let mut accepted = HashSet::new();
            let mut sent = HashSet::new();
            let mut revealed = HashSet::new();
            let mut code = schedule;
            for _ in 0..5 {
                let (slot, x) = ((code % choices) / 2, code % 2 + 1);
                code /= choices;
                sent.insert((slot, x));
                let share = Share {
                    x: x.to_string(),
                    y: fr_to_dec(&(secret + field(77 + slot) * field(x))),
                };
                match set.admit(&slot.to_string(), share, Some("n")) {
                    Admission::First | Admission::Replay => {
                        accepted.insert((slot, x));
                    }
                    Admission::OverSpend { first, second } => {
                        assert_eq!(reconstruct_secret(&first, &second), Ok(secret));
                        assert!(revealed.insert(slot), "one slash per slot");
                    }
                    Admission::Refused(_) => assert!(revealed.contains(&slot)),
                }
            }
            assert!(accepted.len() <= limit as usize);
            let reused = (0..limit)
                .filter(|s| sent.contains(&(*s, 1)) && sent.contains(&(*s, 2)))
                .count();
            assert_eq!(
                revealed.len(),
                reused,
                "slashed exactly when a slot is reused"
            );
            over_spends += reused;
        }
    }
    assert!(over_spends > 0);
}

/// The envelope key joins its fields with '|' and the nonce is the client's own text, so a nonce
/// must not be able to spell another envelope.
#[test]
fn a_nonce_cannot_forge_another_envelopes_key() {
    let nonces = ["", "|", "a", "1|a", "|a", "2|1|a", "a|"];
    for first in nonces {
        for second in nonces {
            let set = SpentSet::new(EPOCH_SECONDS, WINDOW, None).unwrap();
            assert!(matches!(
                set.admit("1", share_of(1), Some(first)),
                Admission::First
            ));
            let replay = matches!(set.admit("1", share_of(1), Some(second)), Admission::Replay);
            assert_eq!(replay, first == second, "{first:?} {second:?}");
        }
    }
}

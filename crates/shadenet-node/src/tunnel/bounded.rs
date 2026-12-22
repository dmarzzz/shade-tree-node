//! Exhaustive small-domain check of the real `Budget` (issue #477, `docs/FORMAL.md`): every
//! sequence of six events on one slot, checked against a reference model after each event.

use super::*;

const TTL: Duration = Duration::from_secs(2_000);

fn age(budget: &Budget, by: Duration) {
    for entry in budget.entries.lock().unwrap().values_mut() {
        entry.idle_since = entry.idle_since.checked_sub(by).unwrap();
    }
}

/// Events: open a tunnel, close the oldest, relay 0, 1, 2 or 5 bytes, let two epochs pass.
#[test]
fn a_slot_never_relays_more_than_its_allowance() {
    const EVENTS: usize = 7;
    const DEPTH: u32 = 6;
    let key = Budget::key("e", "n");
    let (mut exhausted, mut refused, mut forgotten) = (0, 0, 0);
    for max in [1_u64, 3, 4] {
        for schedule in 0..EVENTS.pow(DEPTH) {
            let budget = Arc::new(Budget::new(max, TTL.as_secs() / 2));
            // The model: bytes relayed since the slot was last forgotten.
            let mut used = 0_u64;
            let mut holds = Vec::new();
            let mut code = schedule;
            for _ in 0..DEPTH {
                let event = code % EVENTS;
                code /= EVENTS;
                match event {
                    0 => match budget.acquire(key.clone()) {
                        Some(hold) => {
                            assert!(used < max, "a spent slot opens no tunnel");
                            holds.push(hold);
                        }
                        None => {
                            assert_eq!(used, max);
                            refused += 1;
                        }
                    },
                    1 if !holds.is_empty() => drop(holds.remove(0)),
                    // Bytes only move on an open tunnel.
                    2..=5 if !holds.is_empty() => {
                        let requested = [0, 1, 2, 5][event - 2];
                        let (allowed, done) = budget.take(&key, requested);
                        assert_eq!(allowed as u64, (max - used).min(requested as u64));
                        used += allowed as u64;
                        assert!(used <= max);
                        assert_eq!(done, used == max);
                        exhausted += u32::from(done);
                    }
                    6 => {
                        age(&budget, TTL);
                        // Forgotten at the next open, and only if no tunnel holds it.
                        if holds.is_empty() {
                            forgotten += u32::from(used > 0);
                            used = 0;
                        }
                    }
                    _ => {}
                }
                let entries = budget.entries.lock().unwrap();
                let active = entries.get(&key).map_or(0, |e| e.active);
                assert_eq!(active, holds.len(), "every hold is counted once");
            }
        }
    }
    assert!(exhausted > 0 && refused > 0 && forgotten > 0);
}

/// `max_bytes == 0` is the operator's opt-out: no cap at all, by design.
#[test]
fn zero_means_unlimited() {
    let budget = Arc::new(Budget::new(0, 1));
    let _hold = budget.acquire("k".into()).unwrap();
    for n in [0, 1, usize::MAX] {
        assert_eq!(budget.take("k", n), (n, false));
    }
}

/// No arithmetic wraps at the top of the range.
#[test]
fn the_largest_allowance_saturates() {
    let budget = Arc::new(Budget::new(u64::MAX, 1));
    let _hold = budget.acquire("k".into()).unwrap();
    assert_eq!(budget.take("k", usize::MAX), (usize::MAX, true));
    assert_eq!(budget.take("k", usize::MAX), (0, true));
}

/// The allowance is forgotten two epochs after the slot's last tunnel, but a session book lives
/// until its lifetime or idle timeout ends it. With an epoch shorter than half the idle timeout, a
/// book that pauses for two epochs gets a second allowance. The shipped epochs are far from it.
#[test]
fn known_edge_a_short_epoch_refills_a_live_books_allowance() {
    let longest_idle = crate::session::CLASSES
        .iter()
        .map(|class| class.idle_timeout)
        .max()
        .unwrap();
    let ttl = |epoch: u64| Duration::from_secs(2 * epoch);
    // The default epoch and the public profile's.
    for shipped in [120, 60] {
        assert!(ttl(shipped) >= longest_idle);
    }

    let epoch = 20;
    let budget = Arc::new(Budget::new(10, epoch));
    let hold = budget.acquire("k".into()).unwrap();
    assert_eq!(budget.take("k", 9), (9, false));
    drop(hold);
    age(&budget, ttl(epoch));
    assert!(ttl(epoch) < longest_idle, "the book can still be open");
    let _hold = budget.acquire("k".into()).unwrap();
    assert_eq!(
        budget.take("k", 10),
        (10, true),
        "19 bytes on a 10 byte allowance"
    );
}

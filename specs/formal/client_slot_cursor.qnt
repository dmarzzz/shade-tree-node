// Formal specification of the ShadeNet Rust client RLN slot cursor
// (crates/shadenet/src/slot.rs: slot::allocate, slot::peek, slot::Error).
//
// The cursor is the only thing between a member and a slash: issuing the same
// (epoch, messageId) twice reuses an RLN nullifier and reveals the identity
// secret. This spec models:
// - slot allocation: nextSlot is strictly monotonic within an epoch and no
//   (epoch, slot) pair is ever issued twice;
// - epoch rollover: a newer epoch resets nextSlot to 0 and issues slot 0;
// - epoch rollback refusal: an older epoch fails closed (EpochRollback) and
//   never mutates the persisted state;
// - per-epoch limit exhaustion: allocation refuses once nextSlot >= limit
//   (Exhausted), including a lower tier reading a cursor a higher tier
//   advanced;
// - limit validation: a limit outside 1..=65535 is refused (InvalidLimit);
// - lock-safe serialization: while another holder owns the cursor lock an
//   allocation blocks and changes nothing. The holder itself may advance the
//   cursor meanwhile (holder_advance), and the blocked allocation completes
//   against the state it finds after the release;
// - cross-network isolation: each network has its own cursor path, and an
//   action on one network never changes the other.
//
// Every invariant compares the post-state against the recorded pre-state
// (prevCursors, prevIssued, prevLockHeld, prevPending) and the last action,
// so a transition that violates safety is caught even when the resulting
// state looks well formed on its own.
//
// Out of scope (covered by the unit tests in slot.rs): stale-lock recovery,
// the 10 second lock timeout (Error::Locked), corrupt or unreadable state
// files, and the leaf-to-commitment cursor migration.
//
// Verified with:
//   quint typecheck specs/formal/client_slot_cursor.qnt
//   quint run --invariant=inv_all --max-samples=200 --max-steps=30 specs/formal/client_slot_cursor.qnt
//
// Checked-in deterministic ITF traces are regenerated with:
//   quint run --step=stepRollover --seed=0x482a --max-steps=30 --invariant=inv_all --out-itf=specs/formal/traces/client_cursor_rollover.itf.json specs/formal/client_slot_cursor.qnt
//   quint run --step=stepRollbackExhaust --seed=0x482b --max-steps=30 --invariant=inv_all --out-itf=specs/formal/traces/client_cursor_rollback_exhaust.itf.json specs/formal/client_slot_cursor.qnt
//   quint run --step=stepCrossNetwork --seed=0x482c --max-steps=40 --invariant=inv_all --out-itf=specs/formal/traces/client_cursor_cross_network.itf.json specs/formal/client_slot_cursor.qnt
//   quint run --step=stepLockContention --seed=0x48a3 --max-steps=45 --invariant=inv_all --out-itf=specs/formal/traces/client_cursor_lock_contention.itf.json specs/formal/client_slot_cursor.qnt
//
// The traces are replayed against the real Rust implementation by
// crates/shadenet/tests/formal_cursor_replay.rs, which needs no Quint at
// test time.

module client_slot_cursor {
  // slot::MAX_LIMIT in crates/shadenet/src/slot.rs.
  pure val MAX_LIMIT: int = 65535

  // Finite domains for bounded exploration.
  pure val NETWORKS: Set[str] = Set("netA", "netB")
  pure val MIN_EPOCH: int = 1
  pure val MAX_EPOCH: int = 8
  // Small per-epoch limits (several tiers of one identity share one cursor).
  pure val VALID_LIMITS: Set[int] = Set(1, 2, 3)
  // Both ends of the refused range.
  pure val INVALID_LIMITS: Set[int] = Set(0, 65536)
  pure val LIMITS: Set[int] = VALID_LIMITS.union(INVALID_LIMITS)
  pure val MAX_VALID_LIMIT: int = 3

  // The persisted state file: absent until the first successful allocation.
  type Cursor = { present: bool, epoch: int, nextSlot: int }

  // kind is one of:
  //   "init"
  //   "ok"            a = issued slot
  //   "rollback"      a = saved epoch, b = requested epoch
  //   "exhausted"     a = epoch, b = limit
  //   "invalid_limit" a = limit
  //   "peek"          a = slots used in the peeked epoch
  //   "held"          another holder took the lock
  //   "blocked"       an allocation is waiting on the held lock
  //   "released"      the holder released the lock with nobody waiting
  type Outcome = { kind: str, a: int, b: int }

  // op is one of "init", "allocate", "peek", "hold_lock", "allocate_blocked",
  // "holder_advance", "release_lock". epoch and limit are -1 when the op does not carry them.
  type Action = { op: str, net: str, epoch: int, limit: int }

  // An allocation call that is waiting for the cursor lock.
  type Pending = { active: bool, epoch: int, limit: int }

  pure val NO_CURSOR: Cursor = { present: false, epoch: 0, nextSlot: 0 }
  pure val NO_PENDING: Pending = { active: false, epoch: -1, limit: -1 }

  // The critical section of slot::allocate, as a pure function of the state
  // it loads under the lock.
  pure def allocResult(c: Cursor, epoch: int, limit: int): { cursor: Cursor, outcome: Outcome } =
    if (limit < 1 or limit > MAX_LIMIT) {
      { cursor: c, outcome: { kind: "invalid_limit", a: limit, b: 0 } }
    } else if (c.present and c.epoch > epoch) {
      { cursor: c, outcome: { kind: "rollback", a: c.epoch, b: epoch } }
    } else {
      val nextSlotIdx = if (c.present and c.epoch == epoch) c.nextSlot else 0
      if (nextSlotIdx >= limit) {
        { cursor: c, outcome: { kind: "exhausted", a: epoch, b: limit } }
      } else {
        {
          cursor: { present: true, epoch: epoch, nextSlot: nextSlotIdx + 1 },
          outcome: { kind: "ok", a: nextSlotIdx, b: 0 },
        }
      }
    }

  // slot::peek: slots already used in `epoch`.
  pure def peekResult(c: Cursor, epoch: int): int =
    if (c.present and c.epoch == epoch) c.nextSlot else 0

  // Persisted state per network.
  var cursors: str -> Cursor
  // The cursor lock is owned by another holder (another process or the JS client).
  var lockHeld: str -> bool
  // An allocation waiting on that lock.
  var pending: str -> Pending
  // Ghost history: every (epoch, slot) ever returned to a caller, per network.
  var issued: str -> Set[(int, int)]

  // Pre-state of the last transition, and what the transition was.
  var prevCursors: str -> Cursor
  var prevLockHeld: str -> bool
  var prevPending: str -> Pending
  var prevIssued: str -> Set[(int, int)]
  var lastAction: Action
  var lastOutcome: Outcome

  action init = all {
    cursors' = NETWORKS.mapBy(_ => NO_CURSOR),
    lockHeld' = NETWORKS.mapBy(_ => false),
    pending' = NETWORKS.mapBy(_ => NO_PENDING),
    issued' = NETWORKS.mapBy(_ => Set()),
    prevCursors' = NETWORKS.mapBy(_ => NO_CURSOR),
    prevLockHeld' = NETWORKS.mapBy(_ => false),
    prevPending' = NETWORKS.mapBy(_ => NO_PENDING),
    prevIssued' = NETWORKS.mapBy(_ => Set()),
    lastAction' = { op: "init", net: "", epoch: -1, limit: -1 },
    lastOutcome' = { kind: "init", a: 0, b: 0 },
  }

  // Snapshot the pre-state and record the transition.
  action record(a: Action, o: Outcome): bool = all {
    prevCursors' = cursors,
    prevLockHeld' = lockHeld,
    prevPending' = pending,
    prevIssued' = issued,
    lastAction' = a,
    lastOutcome' = o,
  }

  // Apply one run of the allocation critical section to network `n`.
  action commit(n: str, epoch: int, limit: int, a: Action): bool = {
    val r = allocResult(cursors.get(n), epoch, limit)
    all {
      cursors' = cursors.set(n, r.cursor),
      issued' = if (r.outcome.kind == "ok")
        issued.set(n, issued.get(n).union(Set((epoch, r.outcome.a))))
      else
        issued,
      record(a, r.outcome),
    }
  }

  // An uncontended slot::allocate: acquire, load, check, save, release, atomically.
  action Allocate(n: str, epoch: int, limit: int): bool = all {
    not(lockHeld.get(n)),
    not(pending.get(n).active),
    lockHeld' = lockHeld,
    pending' = pending,
    commit(n, epoch, limit, { op: "allocate", net: n, epoch: epoch, limit: limit }),
  }

  // slot::peek takes no lock, so it is enabled whatever the lock state.
  action Peek(n: str, epoch: int): bool = all {
    cursors' = cursors,
    lockHeld' = lockHeld,
    pending' = pending,
    issued' = issued,
    record(
      { op: "peek", net: n, epoch: epoch, limit: -1 },
      { kind: "peek", a: peekResult(cursors.get(n), epoch), b: 0 }
    ),
  }

  // Another holder takes the cursor lock of network `n`.
  action HoldLock(n: str): bool = all {
    not(lockHeld.get(n)),
    cursors' = cursors,
    lockHeld' = lockHeld.set(n, true),
    pending' = pending,
    issued' = issued,
    record(
      { op: "hold_lock", net: n, epoch: -1, limit: -1 },
      { kind: "held", a: 0, b: 0 }
    ),
  }

  // A slot::allocate call arrives while the lock is held: it waits and changes nothing.
  // (An invalid limit is refused before the lock is touched, so only valid limits wait.)
  action AllocateBlocked(n: str, epoch: int, limit: int): bool = all {
    lockHeld.get(n),
    not(pending.get(n).active),
    VALID_LIMITS.contains(limit),
    cursors' = cursors,
    lockHeld' = lockHeld,
    pending' = pending.set(n, { active: true, epoch: epoch, limit: limit }),
    issued' = issued,
    record(
      { op: "allocate_blocked", net: n, epoch: epoch, limit: limit },
      { kind: "blocked", a: 0, b: 0 }
    ),
  }

  // While holding the lock, the holder itself advances the cursor before releasing
  // any blocked waiter. Proves a waiter reads the post-lock cursor rather than a
  // stale pre-lock snapshot.
  action HolderAdvance(n: str, epoch: int, limit: int): bool = all {
    lockHeld.get(n),
    VALID_LIMITS.contains(limit),
    lockHeld' = lockHeld,
    pending' = pending,
    commit(n, epoch, limit, { op: "holder_advance", net: n, epoch: epoch, limit: limit }),
  }

  // The holder releases the lock. A waiting allocation then runs its critical
  // section against the state it finds now, not the state when it arrived.
  action ReleaseLock(n: str): bool = {
    val p = pending.get(n)
    all {
      lockHeld.get(n),
      lockHeld' = lockHeld.set(n, false),
      pending' = pending.set(n, NO_PENDING),
      if (p.active) {
        commit(n, p.epoch, p.limit, { op: "release_lock", net: n, epoch: p.epoch, limit: p.limit })
      } else all {
        cursors' = cursors,
        issued' = issued,
        record(
          { op: "release_lock", net: n, epoch: -1, limit: -1 },
          { kind: "released", a: 0, b: 0 }
        ),
      },
    }
  }

  // The epoch a caller asks for, relative to the persisted one: `drift` is -1
  // (a clock that went backwards), 0 (same epoch) or +1 (the next epoch).
  // Random epochs would pin the cursor at the top of the domain within a few
  // steps and leave nothing but rollback refusals to explore.
  def epochNear(n: str, drift: int): int = {
    val c = cursors.get(n)
    val wanted = (if (c.present) c.epoch else MIN_EPOCH) + drift
    if (wanted < MIN_EPOCH) MIN_EPOCH else if (wanted > MAX_EPOCH) MAX_EPOCH else wanted
  }

  // Full model: every action, every limit, epochs drifting both ways.
  action step = {
    nondet n = NETWORKS.oneOf()
    nondet k = 0.to(5).oneOf()
    nondet limit = LIMITS.oneOf()
    val epoch = epochNear(n, if (k == 0) -1 else if (k == 1) 1 else 0)
    any {
      Allocate(n, epoch, limit),
      Peek(n, epoch),
      HoldLock(n),
      AllocateBlocked(n, epoch, limit),
      HolderAdvance(n, epoch, limit),
      ReleaseLock(n),
    }
  }

  // One network, epochs only move forward: allocation, exhaustion and rollover.
  action stepRollover = {
    nondet k = 0.to(3).oneOf()
    nondet limit = VALID_LIMITS.oneOf()
    val epoch = epochNear("netA", if (k == 0) 1 else 0)
    any {
      Allocate("netA", epoch, limit),
      Allocate("netA", epoch, limit),
      Peek("netA", epoch),
    }
  }

  // One network, every limit including the refused ones, epochs drifting both
  // ways: rollback refusal and exhaustion.
  action stepRollbackExhaust = {
    nondet k = 0.to(4).oneOf()
    nondet limit = LIMITS.oneOf()
    val epoch = epochNear("netA", if (k <= 1) -1 else if (k == 2) 1 else 0)
    any {
      Allocate("netA", epoch, limit),
      Allocate("netA", epoch, limit),
      Allocate("netA", epoch, limit),
      Peek("netA", epoch),
    }
  }

  // Two networks, no lock contention: isolation between cursor paths.
  action stepCrossNetwork = {
    nondet n = NETWORKS.oneOf()
    nondet k = 0.to(5).oneOf()
    nondet limit = VALID_LIMITS.oneOf()
    val epoch = epochNear(n, if (k == 0) -1 else if (k == 1) 1 else 0)
    any {
      Allocate(n, epoch, limit),
      Allocate(n, epoch, limit),
      Peek(n, epoch),
    }
  }

  // Two networks under lock contention: allocations queue behind a held lock
  // and complete on release.
  action stepLockContention = {
    nondet n = NETWORKS.oneOf()
    nondet k = 0.to(5).oneOf()
    nondet limit = VALID_LIMITS.oneOf()
    val epoch = epochNear(n, if (k == 0) -1 else if (k == 1) 1 else 0)
    any {
      Allocate(n, epoch, limit),
      Peek(n, epoch),
      HoldLock(n),
      AllocateBlocked(n, epoch, limit),
      AllocateBlocked(n, epoch, limit),
      HolderAdvance(n, epoch, limit),
      HolderAdvance(n, epoch, limit),
      ReleaseLock(n),
    }
  }

  // ---------------------------------------------------------------- invariants

  val actedNet: str = lastAction.net
  // The last transition ran an allocation critical section to completion.
  val lastRanAllocation: bool =
    lastOutcome.kind == "ok" or lastOutcome.kind == "rollback" or
    lastOutcome.kind == "exhausted" or lastOutcome.kind == "invalid_limit"

  // No (epoch, slot) is ever handed out twice, and the slots issued in the
  // cursor's epoch are exactly 0..nextSlot-1.
  val inv_no_slot_reuse: bool = and {
    NETWORKS.forall(n => and {
      val c = cursors.get(n)
      and {
        c.present iff issued.get(n) != Set(),
        c.present implies c.nextSlot >= 1,
        c.present implies
          issued.get(n).filter(p => p._1 == c.epoch) ==
            0.to(c.nextSlot - 1).map(s => (c.epoch, s)),
      },
      // The history only grows.
      prevIssued.get(n).subseteq(issued.get(n)),
    }),
    lastOutcome.kind == "ok" implies and {
      // The issued pair is fresh with respect to the pre-state history.
      not(prevIssued.get(actedNet).contains((lastAction.epoch, lastOutcome.a))),
      issued.get(actedNet) ==
        prevIssued.get(actedNet).union(Set((lastAction.epoch, lastOutcome.a))),
      // It is exactly what the pre-state cursor said was next.
      lastOutcome.a == peekResult(prevCursors.get(actedNet), lastAction.epoch),
      cursors.get(actedNet) ==
        { present: true, epoch: lastAction.epoch, nextSlot: lastOutcome.a + 1 },
    },
    // Without a successful allocation nothing is issued and nothing is persisted.
    lastOutcome.kind != "ok" implies and {
      issued == prevIssued,
      cursors == prevCursors,
    },
  }

  // The persisted epoch never moves backwards, a rollback attempt is refused
  // without mutation, and a newer epoch restarts at slot 0.
  val inv_monotonic_epoch: bool = and {
    NETWORKS.forall(n => and {
      val c = cursors.get(n)
      val pc = prevCursors.get(n)
      and {
        pc.present implies (c.present and c.epoch >= pc.epoch),
        (pc.present and c.epoch == pc.epoch) implies c.nextSlot >= pc.nextSlot,
        // Nothing was ever issued for an epoch after the persisted one.
        issued.get(n).forall(p => c.present and p._1 <= c.epoch),
      },
    }),
    lastOutcome.kind == "rollback" implies and {
      prevCursors.get(actedNet).present,
      lastAction.epoch < prevCursors.get(actedNet).epoch,
      lastOutcome.a == prevCursors.get(actedNet).epoch,
      lastOutcome.b == lastAction.epoch,
      cursors == prevCursors,
      issued == prevIssued,
    },
    // An older epoch can never succeed.
    (lastRanAllocation and prevCursors.get(actedNet).present and
      lastAction.epoch < prevCursors.get(actedNet).epoch and
      lastOutcome.kind != "invalid_limit") implies lastOutcome.kind == "rollback",
    // A newer (or first) epoch issues slot 0.
    (lastOutcome.kind == "ok" and
      (not(prevCursors.get(actedNet).present) or
        lastAction.epoch > prevCursors.get(actedNet).epoch)) implies and {
      lastOutcome.a == 0,
      cursors.get(actedNet).nextSlot == 1,
    },
  }

  // A slot is only issued below the caller's limit; at or past the limit the
  // call is refused without mutation; an out-of-range limit never allocates.
  val inv_bounded_by_limit: bool = and {
    NETWORKS.forall(n => and {
      cursors.get(n).nextSlot <= MAX_VALID_LIMIT,
      issued.get(n).forall(p => p._2 >= 0 and p._2 < MAX_VALID_LIMIT),
    }),
    lastOutcome.kind == "ok" implies and {
      lastAction.limit >= 1,
      lastAction.limit <= MAX_LIMIT,
      lastOutcome.a < lastAction.limit,
    },
    lastOutcome.kind == "exhausted" implies and {
      peekResult(prevCursors.get(actedNet), lastAction.epoch) >= lastAction.limit,
      lastOutcome.a == lastAction.epoch,
      lastOutcome.b == lastAction.limit,
      cursors == prevCursors,
      issued == prevIssued,
    },
    lastOutcome.kind == "invalid_limit" implies and {
      lastAction.limit < 1 or lastAction.limit > MAX_LIMIT,
      lastOutcome.a == lastAction.limit,
      cursors == prevCursors,
      issued == prevIssued,
    },
    (lastRanAllocation and (lastAction.limit < 1 or lastAction.limit > MAX_LIMIT))
      implies lastOutcome.kind == "invalid_limit",
    // A valid call at or past the limit in the current epoch is always refused.
    (lastRanAllocation and lastAction.limit >= 1 and lastAction.limit <= MAX_LIMIT and
      prevCursors.get(actedNet).present and
      prevCursors.get(actedNet).epoch == lastAction.epoch and
      prevCursors.get(actedNet).nextSlot >= lastAction.limit)
      implies lastOutcome.kind == "exhausted",
  }

  // An action on one network leaves every other network exactly as it was.
  val inv_cross_network_isolation: bool =
    NETWORKS.forall(n => (n != actedNet) implies and {
      cursors.get(n) == prevCursors.get(n),
      issued.get(n) == prevIssued.get(n),
      lockHeld.get(n) == prevLockHeld.get(n),
      pending.get(n) == prevPending.get(n),
    })

  // The lock serializes allocation: while a network's lock stays held only its
  // holder issues or persists anything, a waiter exists only behind a held
  // lock, and a waiter changes nothing until the release.
  val inv_lock_serialization: bool = and {
    NETWORKS.forall(n => and {
      pending.get(n).active implies lockHeld.get(n),
      (prevLockHeld.get(n) and lockHeld.get(n) and
        not(lastAction.op == "holder_advance" and actedNet == n)) implies and {
        cursors.get(n) == prevCursors.get(n),
        issued.get(n) == prevIssued.get(n),
      },
    }),
    // An allocation only completes on a free lock and leaves it free.
    lastAction.op == "allocate" implies and {
      not(prevLockHeld.get(actedNet)),
      not(lockHeld.get(actedNet)),
      lastRanAllocation,
    },
    lastAction.op == "holder_advance" implies and {
      prevLockHeld.get(actedNet),
      lockHeld.get(actedNet),
      // The waiter keeps the arguments it arrived with.
      pending.get(actedNet) == prevPending.get(actedNet),
      lastRanAllocation,
    },
    lastAction.op == "allocate_blocked" implies and {
      prevLockHeld.get(actedNet),
      lockHeld.get(actedNet),
      lastOutcome.kind == "blocked",
      pending.get(actedNet) ==
        { active: true, epoch: lastAction.epoch, limit: lastAction.limit },
    },
    lastAction.op == "release_lock" implies and {
      prevLockHeld.get(actedNet),
      not(lockHeld.get(actedNet)),
      not(pending.get(actedNet).active),
      // The waiter, if any, ran with the arguments it arrived with.
      if (prevPending.get(actedNet).active) and {
        lastRanAllocation,
        lastAction.epoch == prevPending.get(actedNet).epoch,
        lastAction.limit == prevPending.get(actedNet).limit,
      } else lastOutcome.kind == "released",
    },
    lastAction.op == "peek" implies and {
      lastOutcome.a == peekResult(prevCursors.get(actedNet), lastAction.epoch),
      lockHeld == prevLockHeld,
      pending == prevPending,
    },
  }

  val inv_all: bool = and {
    inv_no_slot_reuse,
    inv_monotonic_epoch,
    inv_bounded_by_limit,
    inv_cross_network_isolation,
    inv_lock_serialization,
  }
}

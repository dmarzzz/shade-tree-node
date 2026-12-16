// SpentSet::admit on two independent keys. Verified shares: y is fixed by
// (n,x). Admission changes memory and queues a frame in `dirty`; `flush` is
// the group commit that appends and syncs every queued frame in one step and
// only then acknowledges the admissions waiting on it (write before ack).
// A crash keeps the snapshot and the synced WAL and drops `dirty` and the
// unacknowledged waiters with it.
module node_admission {
  type Entry = { x:int, nonce:int, at:int, slashed:bool }
  type Frame = { n:int, entry:Entry, complete:bool }
  pure val empty = { x:0, nonce:0, at:0, slashed:false }
  pure val ttl = 8
  pure val window = 2
  pure def sweep(rows:List[Entry], t:int):List[Entry] =
    rows.foldl([], (l, e) => l.append(if (t - e.at > ttl) empty else e))
  pure def restore(base:List[Entry], log:List[Frame]):List[Entry] =
    log.foldl(base, (rows, f) => if (f.complete) rows.replaceAt(f.n, f.entry) else rows)
  pure def ackAll(rows:List[Entry], who:Set[int], state:List[Entry]):List[Entry] =
    Set(0,1).fold(rows, (a, i) => if (who.contains(i)) a.replaceAt(i, state[i]) else a)

  var now: int
  var seen: List[Entry]
  var before: List[Entry]
  var snapshot: List[Entry]
  var wal: List[Frame]
  // Queued in memory, not yet synced; lost on crash.
  var dirty: List[Frame]
  // Nullifiers whose admission waits for the next flush before its ack.
  var waiting: Set[int]
  // Ghost: per nullifier, the entry the node last acknowledged to a client.
  var acked: List[Entry]
  var event: { op:str, n:int, x:int, nonce:int, result:str, admission:str, torn:bool }

  pure def maintenance(name, tornTail) =
    { op:name, n:0, x:0, nonce:0, result:"ok", admission:"none", torn:tornTail }
  action init = all {
    now' = 0, seen' = [empty,empty], before' = [empty,empty],
    snapshot' = [empty,empty], wal' = [], dirty' = [], waiting' = Set(),
    acked' = [empty,empty], event' = maintenance("init",false)
  }
  action admit(n:int, x:int, nonce:int):bool = {
    val old = seen[n]
    val result = if (old.x == 0) "First"
      else if (old.slashed) "rate-slashed"
      else if (old.x != x) "OverSpend"
      else if (old.nonce == nonce and now-old.at <= window) "Replay"
      else "replayed-envelope"
    val updated = if (result == "First") { x:x, nonce:nonce, at:now, slashed:false }
      else if (result == "OverSpend") old.with("slashed",true) else old
    val refused = result == "rate-slashed" or result == "replayed-envelope"
    // Only a replay with nothing pending is answered at once; a changing
    // admission, or a replay of a still pending one, waits for the flush.
    val ackNow = result == "Replay" and dirty.length() == 0
    all {
      event' = { op:"admit", n:n, x:x, nonce:nonce, result:result, torn:false,
        admission:if (refused) "Refused" else result },
      now' = now, before' = seen, seen' = seen.replaceAt(n,updated),
      snapshot' = snapshot, wal' = wal,
      dirty' = if (old == updated) dirty else dirty.append({ n:n, entry:updated, complete:true }),
      waiting' = if (refused or ackNow) waiting else waiting.union(Set(n)),
      acked' = if (ackNow) acked.replaceAt(n,updated) else acked
    }
  }
  // One append and sync covers every queued frame and releases every waiter.
  // Like SpentSet::flush_checked it also sweeps expired rows from memory.
  action flush = all {
    dirty.length() > 0,
    now' = now, before' = seen, seen' = sweep(seen,now), snapshot' = snapshot,
    wal' = wal.concat(dirty), dirty' = [], waiting' = Set(),
    acked' = ackAll(acked, waiting, seen), event' = maintenance("flush",false)
  }
  action crash(torn:bool):bool = {
    val disk = if (torn) wal.append({ n:0, entry:empty, complete:false }) else wal
    all {
      now' = now, before' = seen, seen' = sweep(restore(snapshot,disk),now),
      snapshot' = snapshot, wal' = wal, dirty' = [], waiting' = Set(), acked' = acked,
      event' = maintenance("crash",torn)
    }
  }
  // Compaction captures the queued frames too, so it also releases waiters.
  action compact = all {
    now' = now, before' = seen, seen' = sweep(seen,now),
    snapshot' = sweep(seen,now), wal' = [], dirty' = [], waiting' = Set(),
    acked' = ackAll(acked, waiting, seen), event' = maintenance("compact",false)
  }
  action tick = all {
    now' = now+1, before' = seen, seen' = seen, snapshot' = snapshot,
    wal' = wal, dirty' = dirty, waiting' = waiting, acked' = acked,
    event' = maintenance("tick",false)
  }
  action step = any {
    { nondet n = Set(0,1).oneOf()
      nondet x = Set(1,2).oneOf()
      nondet nonce = Set(0,1).oneOf()
      admit(n,x,nonce) },
    { nondet n = Set(0,1).oneOf()
      admit(n,1,0) },
    { nondet torn = Set(false,true).oneOf()
      crash(torn) },
    flush, flush, compact, tick, tick
  }

  val prior = before[event.n]
  val inv_no_unslashed_double_spend = event.op != "admit" or and {
    (event.result == "First") == (prior.x == 0),
    (event.result == "First") implies (seen[event.n].x == event.x and seen[event.n].at == now),
    (event.result == "Replay" or event.admission == "Refused") implies seen == before,
    prior.slashed implies event.result == "rate-slashed",
    (prior.x != 0 and prior.x != event.x and not(prior.slashed)) implies
      (event.result == "OverSpend" and seen[event.n].slashed)
  }
  val inv_slashed_monotonic = Set(0,1).forall(i =>
    (before[i].slashed and now-before[i].at <= ttl and event.op != "crash") implies seen[i].slashed)
  // Memory always equals what the durable state plus the queue would restore.
  val inv_wal_crash_no_budget_reopen = and {
    sweep(restore(snapshot,wal.concat(dirty)),now) == sweep(seen,now),
    event.op == "compact" implies seen == sweep(before,now),
    event.op == "crash" implies seen == sweep(restore(snapshot,wal),now)
  }
  // No acknowledged admission's budget reopens, across any crash.
  val inv_acked_admission_survives_crash = Set(0,1).forall(i =>
    (acked[i].x != 0 and now-acked[i].at <= ttl) implies and {
      seen[i].x == acked[i].x,
      acked[i].slashed implies seen[i].slashed
    })
  val inv_replay_only_within_window_and_same_share = event.op != "admit" or
    ((event.result == "Replay") == (not(prior.slashed) and prior.x == event.x and
      prior.nonce == event.nonce and now-prior.at <= window))
  val replayed = event.result == "Replay"
  val late = event.result == "replayed-envelope" and prior.nonce == event.nonce and now-prior.at > window
  val conflict = event.result == "OverSpend"
  val expired = before != seen and event.op == "compact"
  val tornReload = event.torn and wal.length() > 0
  // A crash dropped a queued, never acknowledged change.
  val dropped = event.op == "crash" and sweep(before,now) != seen
  // A replay arrived while its first share was still queued, so it waits too.
  val replayWaits = event.result == "Replay" and dirty.length() > 0
}

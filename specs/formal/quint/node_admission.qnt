// SpentSet::admit on two independent keys. Verified shares: y is fixed by
// (n,x). The WAL is a write-before-ack requirement, not the baseline timer.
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

  var now: int
  var seen: List[Entry]
  var before: List[Entry]
  var snapshot: List[Entry]
  var wal: List[Frame]
  var event: { op:str, n:int, x:int, nonce:int, result:str, admission:str, torn:bool }

  pure def maintenance(name, tornTail) =
    { op:name, n:0, x:0, nonce:0, result:"ok", admission:"none", torn:tornTail }
  action init = all {
    now' = 0, seen' = [empty,empty], before' = [empty,empty],
    snapshot' = [empty,empty], wal' = [], event' = maintenance("init",false)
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
    all {
      event' = { op:"admit", n:n, x:x, nonce:nonce, result:result, torn:false,
        admission:if (result == "rate-slashed" or result == "replayed-envelope") "Refused" else result },
      now' = now, before' = seen, seen' = seen.replaceAt(n,updated), snapshot' = snapshot,
      wal' = if (old == updated) wal else wal.append({ n:n, entry:updated, complete:true })
    }
  }
  action crash(torn:bool):bool = {
    val disk = if (torn) wal.append({ n:0, entry:empty, complete:false }) else wal
    all {
      now' = now, before' = seen, seen' = sweep(restore(snapshot,disk),now),
      snapshot' = snapshot, wal' = wal, event' = maintenance("crash",torn)
    }
  }
  action compact = all {
    now' = now, before' = seen, seen' = sweep(seen,now),
    snapshot' = sweep(seen,now), wal' = [], event' = maintenance("compact",false)
  }
  action tick = all {
    now' = now+1, before' = seen, seen' = seen, snapshot' = snapshot,
    wal' = wal, event' = maintenance("tick",false)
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
    compact, tick, tick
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
    (before[i].slashed and now-before[i].at <= ttl) implies seen[i].slashed)
  val inv_wal_crash_no_budget_reopen = and {
    sweep(restore(snapshot,wal),now) == sweep(seen,now),
    (event.op == "crash" or event.op == "compact") implies seen == sweep(before,now)
  }
  val inv_replay_only_within_window_and_same_share = event.op != "admit" or
    ((event.result == "Replay") == (not(prior.slashed) and prior.x == event.x and
      prior.nonce == event.nonce and now-prior.at <= window))
  val replayed = event.result == "Replay"
  val late = event.result == "replayed-envelope" and prior.nonce == event.nonce and now-prior.at > window
  val conflict = event.result == "OverSpend"
  val expired = before != seen and event.op == "compact"
  val tornReload = event.torn and wal.length() > 0
}

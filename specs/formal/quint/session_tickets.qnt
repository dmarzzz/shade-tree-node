// One verified book generation. Logical ticks; scaled policy, no stream hard cap.
// Books::reserve opens the stream slot. Books::spend establishes that stream
// atomically. Expiry stops new reservations, NOT necessarily a racing callback.
module session_tickets {
  pure val cap = 3
  pure val pendingCap = 2
  pure val lifetime = 6
  pure val idle = 5
  pure val tickets = 0.to(3)
  type Ticket = { state:str, stream:int, digest:int, commits:int, since:int }
  pure val unused = { state:"UNUSED", stream:0, digest:0, commits:0, since:0 }
  type Book = { phase:str, slots:List[Ticket], now:int, lastPayload:int,
                serial:int, firstTicket:int, used:int, limit:int }
  pure def pending(b) = tickets.filter(i => b.slots[i].state == "RESERVED")
  pure def opened(b) = tickets.filter(i => b.slots[i].stream != 0)
  pure def active(b) = opened(b).exclude(pending(b))
  pure def shut(b) = { ...b, phase:"closed", slots:b.slots.foldl([], (l,t) =>
    l.append({ ...t, stream:0, state:if (t.state == "RESERVED") "SPENT" else t.state })) }
  var book: Book
  var before: Book
  var event: { op:str, i:int, arg:int, result:str, forwarded:int }
  pure val blank = { phase:"none", slots:[unused,unused,unused,unused], now:0,
                     lastPayload:0, serial:0, firstTicket:-1, used:0, limit:0 }
  action init = all {
    before' = blank, book' = blank,
    event' = { op:"init", i:0, arg:0, result:"ok", forwarded:0 }
  }
  action record(op, i, arg, result, forwarded, b) = all {
    before' = book, book' = b,
    event' = { op:op, i:i, arg:arg, result:result, forwarded:forwarded }
  }
  action init_book = {
    nondet limit = Set(0,8,16).oneOf()
    record("init_book",0,limit,"New",0,{ ...blank, phase:"live", limit:limit })
  }
  pure def open_stream(b,i,digest) = {
    val t = { ...b.slots[i], state:"RESERVED", stream:b.serial, digest:digest, since:b.now }
    // Retain a real handle for duplicate/stale callbacks after release.
    { ...b, slots:b.slots.replaceAt(i,t), firstTicket:if (b.serial == 1) i else b.firstTicket }
  }
  action reserve(i,digest) = {
    val t = book.slots[i]
    val expire = book.phase == "live" and book.now >= lifetime
    val b = { ...book, phase:if (expire) "draining" else book.phase, serial:book.serial+1 }
    val result = if (b.phase == "closed") "session-unknown"
      else if (b.phase == "draining") "session-expired"
      else if (t.state == "SPENT") "ticket-spent"
      else if (t.state == "RESERVED") (if (t.digest == digest) "ticket-inflight" else "ticket-conflict")
      else if (opened(b).size() >= cap) "session-streams"
      else if (pending(b).size() >= pendingCap) "session-pending" else "ok"
    record("reserve",i,digest,result,0,if (result == "ok") open_stream(b,i,digest) else b)
  }
  action callback(op,i,id) = {
    val t = book.slots[i]
    val matches = t.stream == id and id > 0
    val valid = matches and (op == "close_stream" or t.state == "RESERVED")
    val changed = if (op == "release") unused
      else if (op == "commit") { ...t, state:"SPENT", commits:t.commits+1 }
      else { ...t, state:"SPENT", stream:0 }
    val b = book.with("slots",book.slots.replaceAt(i,changed))
    val last = op == "close_stream" and b.phase == "draining" and active(b).size() == 0
    record(op,i,id,if (valid) "ok" else "ignored",0,
      if (not(valid)) book else if (last) shut(b) else b)
  }
  action add_bytes(i,amount) = {
    val allowed = if (book.limit == 0 or book.used+amount <= book.limit) amount else book.limit-book.used
    val b = { ...book, used:book.used+allowed, lastPayload:book.now }
    val exhausted = b.limit > 0 and b.used >= b.limit
    record("add_bytes",i,amount,if (exhausted) "payload-limit" else "ok",allowed,
      if (exhausted) shut(b) else b)
  }
  action tick_advance = record("tick_advance",0,1,"ok",0,book.with("now",book.now+1))
  action sweep_expired = {
    val expire = book.phase == "live" and book.now >= lifetime
    val close = (expire and active(book).size() == 0) or book.now-book.lastPayload >= idle
    record("sweep_expired",0,0,"ok",0,if (close) shut(book)
      else if (expire) book.with("phase","draining") else book)
  }
  action step = if (book.phase == "none") init_book else any {
    { nondet i = tickets.oneOf()
      nondet d = Set(1,2).oneOf()
      reserve(i,d) },
    { nondet i = tickets.oneOf()
      reserve(i,1) },
    { nondet i = opened(book).oneOf()
      nondet op = Set("commit","release","close_stream").oneOf()
      callback(op,i,book.slots[i].stream) },
    { nondet i = pending(book).oneOf()
      callback("commit",i,book.slots[i].stream) },
    { nondet i = Set(book.firstTicket).filter(j => j >= 0).oneOf()
      callback("release",i,1) },
    { nondet i = active(book).oneOf()
      nondet amount = Set(1,4,9).oneOf()
      add_bytes(i,amount) },
    tick_advance, tick_advance, sweep_expired
  }
  val inv_single_use_tickets = tickets.forall(i => and {
    (event.result == "ignored") implies book == before,
    (event.op == "release" and event.result == "ok") implies
      (before.slots[event.i].state == "RESERVED" and before.slots[event.i].stream == event.arg),
    (event.op == "close_stream" and event.result == "ok") implies book.slots[event.i].state == "SPENT",
    book.slots[i].commits <= 1,
    before.slots[i].state == "SPENT" implies book.slots[i].state == "SPENT",
    book.slots[i].commits >= before.slots[i].commits
  })
  val inv_no_new_spend_after_expiry = and {
    (event.op == "reserve" and event.result == "ok") implies book.now < lifetime,
    opened(book).forall(i => book.slots[i].since < lifetime)
  }
  val inv_concurrent_stream_cap = opened(book).size() <= cap
  val inv_pending_connect_cap = pending(book).size() <= pendingCap and pending(book).subseteq(opened(book))
  val inv_byte_ceiling = and {
    book.used == before.used + event.forwarded,
    book.limit == 0 or book.used <= book.limit,
    event.op == "add_bytes" implies (event.forwarded >= 0 and event.forwarded <= event.arg),
    event.op == "add_bytes" implies (event.forwarded == event.arg or
        (book.limit > 0 and book.used == book.limit and book.phase == "closed"))
  }
  val inv_active_streams_drain_after_expiry = and {
    before.now >= lifetime implies opened(book).subseteq(opened(before)),
    (event.op == "sweep_expired" and book.now >= lifetime and book.now-book.lastPayload < idle)
      implies (book.phase != "live" and active(book) == active(before)),
    book.phase == "closed" implies opened(book).size() == 0
  }
  val raced = event.op == "commit" and event.result == "ok" and book.now >= lifetime
  val notifiedRace = raced and before.phase == "draining"
  val ticketConflict = event.result == "ticket-conflict"
  val spent = event.op == "commit" and event.result == "ok"
  val released = event.op == "release" and event.result == "ok"
  val drained = book.now >= lifetime and event.op == "add_bytes"
  val limited = event.result == "payload-limit"
  val full = event.result == "session-streams"
  val busy = event.result == "session-pending"
  val denied = event.result == "session-expired"
}

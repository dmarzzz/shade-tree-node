// One independently deployed contract per run. Gateway leaves are a ghost
// active roster. Paid activeCount denotes liveCount. Bond unit = 10.
module contracts_lifecycle {
  type Member = { key:int, index:int, exitAt:int, settlements:int }
  type Registry = { members:List[Member], leaves:List[int], nextIndex:int,
                    activeCount:int, balance:int, burned:Set[int] }
  var kind: str
  var now: int
  var reg: Registry
  var prior: Registry
  var event: { op:str, key:int, index:int, ok:bool, authorized:bool,
               distinct:bool, recovered:bool, payout:int, burn:int }
  pure val blank = { members:[], leaves:[], nextIndex:0, activeCount:0, balance:0, burned:Set() }
  pure val candidates = 1.to(6)
  // Two consecutive keys stand for the two allowed tiers of a paid identity.
  pure def identity(key) = (key-1)/2
  val paid = kind == "PaidAccessSet"
  val gateway = kind == "GatewayRegistry"
  val bond = if (paid) 0 else 10
  val live = reg.members.indices().filter(i => reg.members[i].settlements == 0)
  val outstanding = live.map(i => reg.members[i].key)
  // Calls name a key. A re-registration supersedes its old index; keep the
  // newest retired index addressable to test duplicate settlement attempts.
  val latest = reg.members.indices().filter(i => reg.members.indices().forall(j =>
    j <= i or reg.members[i].key != reg.members[j].key))
  action start(name) = all {
    kind' = name, reg' = blank, prior' = blank, now' = 1,
    event' = { op:"init", key:0, index:-1, ok:true, authorized:false,
               distinct:false, recovered:false, payout:0, burn:0 }
  }
  action initPaid = start("PaidAccessSet")
  action init = { nondet name = Set("StakedReputationSet","GatewayRegistry","PaidAccessSet").oneOf()
                  start(name) }
  action tick = all {
    now' = now+1, kind' = kind, prior' = reg, reg' = reg,
    event' = { op:"tick", key:0, index:-1, ok:true, authorized:false,
               distinct:false, recovered:false, payout:0, burn:0 }
  }
  action join(key,auth) = {
    val ok = not(outstanding.contains(key)) and auth and
             (not(paid) or not(reg.burned.contains(identity(key))))
    val member = { key:key, index:reg.nextIndex, exitAt:0, settlements:0 }
    all {
      now' = now, kind' = kind, prior' = reg,
      event' = { op:"join", key:key, index:reg.nextIndex, ok:ok, authorized:auth,
                 distinct:false, recovered:false, payout:0, burn:0 },
      reg' = if (ok) { ...reg, members:reg.members.append(member), leaves:reg.leaves.append(key),
        nextIndex:reg.nextIndex+1, activeCount:reg.activeCount+1, balance:reg.balance+bond } else reg
    }
  }
  // auth abstracts proof / caller checks or a correct stake. RLN slash is
  // the gateway evidence route; contracts themselves check secret and tier,
  // not the provenance of the secret. Registry slash is owner-only instead.
  action transition(op,i,auth,distinct,recovered) = {
    val m = reg.members[i]
    val active = m.exitAt == 0
    val allowed = if (op == "slash") (if (gateway) auth else distinct and recovered)
      else not(paid) and auth and (if (op == "exit") active else not(active) and now >= m.exitAt+2)
    val ok = allowed and m.settlements == 0
    val terminal = op != "exit"
    val updated = if (terminal) m.with("settlements",m.settlements+1) else m.with("exitAt",now)
    val amount = if (terminal and ok) bond else 0
    val burn = if (op == "slash" and not(gateway)) amount - amount/10 else 0
    all {
      now' = now, kind' = kind, prior' = reg,
      event' = { op:op, key:m.key, index:i, ok:ok, authorized:auth,
                 distinct:distinct, recovered:recovered, payout:amount-burn, burn:burn },
      reg' = if (not(ok)) reg else { ...reg,
        members:reg.members.replaceAt(i,updated),
        leaves:if (active) reg.leaves.replaceAt(i,0) else reg.leaves,
        activeCount:if (active) reg.activeCount-1 else reg.activeCount,
        balance:reg.balance-amount,
        burned:if (paid) reg.burned.union(Set(identity(m.key))) else reg.burned }
    }
  }
  action step = any {
    tick,
    { nondet key = candidates.oneOf()
      nondet auth = Set(true,false).oneOf()
      join(key,auth) },
    { nondet key = candidates.oneOf()
      join(key,true) },
    { nondet i = live.oneOf()
      transition("exit",i,true,false,false) },
    { nondet i = live.oneOf()
      transition("slash",i,true,true,true) },
    { nondet i = latest.oneOf()
      transition("withdraw",i,true,false,false) },
    { nondet i = latest.oneOf()
      nondet op = Set("exit","withdraw","slash").oneOf()
      nondet distinct = Set(true,false).oneOf()
      nondet recovered = Set(true,false).oneOf()
      transition(op,i,false,distinct,recovered) }
  }
  val added = event.op == "join" and event.ok
  val removed = event.ok and (event.op == "exit" or event.op == "slash" or event.op == "withdraw")
  val inv_append_only_indices = and {
    reg.nextIndex == prior.nextIndex+(if (added) 1 else 0),
    reg.nextIndex == reg.members.length() and reg.nextIndex == reg.leaves.length(),
    reg.members.indices().forall(i => reg.members[i].index == i),
    prior.members.indices().forall(i => reg.members[i].key == prior.members[i].key),
    added implies (reg.leaves[prior.nextIndex] == event.key and event.authorized and
      not(prior.burned.contains(identity(event.key))))
  }
  val inv_zero_in_place_preserves_other_indices = prior.leaves.indices().forall(i =>
    reg.leaves[i] == (if (removed and i == event.index) 0 else prior.leaves[i]))
  val inv_active_count_exact = and {
    reg.activeCount == reg.leaves.select(v => v != 0).length(), reg.activeCount <= reg.nextIndex,
    reg.activeCount == live.filter(i => reg.members[i].exitAt == 0).size(),
    outstanding.size() == live.size(), reg.balance == bond*live.size()
  }
  val inv_no_double_withdraw_or_slash = and {
    reg.members.indices().forall(i => reg.members[i].settlements <= 1),
    not(event.ok) implies reg == prior,
    reg.balance+event.payout+event.burn == prior.balance+(if (added) bond else 0),
    (event.ok and event.op == "withdraw") implies (not(paid) and event.authorized and
      prior.members[event.index].exitAt > 0 and now >= prior.members[event.index].exitAt+2),
    (event.ok and event.op == "slash") implies (if (gateway) event.authorized else
      event.distinct and event.recovered and (paid or event.burn == 9))
  }
  val withdrew = event.ok and event.op == "withdraw"
  val slashed = event.ok and event.op == "slash"
  val midExit = slashed and prior.members[event.index].exitAt > 0
  val registrySlash = gateway and slashed
  val paidSlash = paid and slashed
  val stakedSlash = event.burn == 9
}

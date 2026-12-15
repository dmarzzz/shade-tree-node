module client_slot_sync {
  // One commitment and one serialized lock holder. A crash before atomic
  // save publishes nothing; one after save consumes a slot even without a reply.
  pure val k = 3
  type Cursor = { epoch:int, nextSlot:int }
  type Block = { hash:int, leaf:int, index:int, remove:bool }
  type Checkpoint = { lastBlock:int, blockHash:int, members:List[int], nextIndex:int, activeCount:int }
  pure val genesis = { lastBlock:0, blockHash:0, members:[], nextIndex:0, activeCount:0 }
  var disk: Cursor
  var previous: Cursor
  var burns: List[int]
  var chain: List[Block]
  var serial: int
  var checkpoint: Checkpoint
  var event: { op:str, epoch:int, slot:int, result:str, keep:int, rollback:bool }

  // Reference reconstruct: registration appends; removal finds a commitment
  // by value. The zero sentinel denotes the group-specific empty leaf.
  pure def fullScan(blocks:List[Block]):List[int] =
    blocks.foldl([], (xs,b) => if (b.remove)
      xs.foldl([], (out,v) => out.append(if (v == b.leaf) 0 else v)) else xs.append(b.leaf))
  pure def applyBlock(cp:Checkpoint, b:Block):Checkpoint = {
    lastBlock:cp.lastBlock+1, blockHash:b.hash,
    members:if (b.remove) cp.members.replaceAt(b.index,0) else cp.members.append(b.leaf),
    nextIndex:cp.nextIndex+(if (b.remove) 0 else 1),
    activeCount:cp.activeCount+(if (b.remove) -1 else 1)
  }
  action init = all {
    disk' = { epoch:0, nextSlot:0 }, previous' = { epoch:0, nextSlot:0 }, burns' = [],
    chain' = [], serial' = 0, checkpoint' = genesis,
    event' = { op:"init", epoch:0, slot:-1, result:"ok", keep:0, rollback:false }
  }
  action reserve(epoch, mode) = {
    val slot = if (epoch == disk.epoch) disk.nextSlot else 0
    val result = if (epoch < disk.epoch) "EpochRollback"
      else if (slot >= k) "Exhausted" else mode
    val saved = result == "Allocated" or result == "CrashAfterSave"
    all {
      event' = { op:"reserve", epoch:epoch, slot:if (saved) slot else -1,
                 result:result, keep:0, rollback:false },
      previous' = disk, disk' = if (saved) { epoch:epoch, nextSlot:slot+1 } else disk,
      burns' = if (saved) burns.append(epoch*k+slot) else burns,
      chain' = chain, serial' = serial, checkpoint' = checkpoint
    }
  }
  // Replace any suffix with one new block. A mismatched anchor (including a
  // shorter head) discards the cache. Only the unseen suffix is folded normally.
  action sync(keep, remove, index) = {
    val b = { hash:serial+1, leaf:if (remove) checkpoint.members[index] else serial+1,
              index:index, remove:remove }
    val blocks = chain.slice(0,keep).append(b)
    val height = checkpoint.lastBlock
    val mismatch = if (height == 0) false else if (height > blocks.length()) true
      else blocks[height-1].hash != checkpoint.blockHash
    val base = if (mismatch) genesis else checkpoint
    val suffix = blocks.slice(base.lastBlock,blocks.length())
    all {
      serial' = serial+1, chain' = blocks,
      checkpoint' = suffix.foldl(base,(cp,block) => applyBlock(cp,block)),
      event' = { op:if (remove) "remove" else "register", epoch:0, slot:-1,
                 result:"ok", keep:keep, rollback:mismatch },
      previous' = disk, disk' = disk, burns' = burns
    }
  }
  action step = any {
    { nondet mode = Set("Allocated","CrashBeforeSave","CrashAfterSave").oneOf()
      reserve(disk.epoch,mode) },
    reserve(disk.epoch,"Allocated"), reserve(disk.epoch+1,"Allocated"),
    reserve(if (disk.epoch == 0) 0 else disk.epoch-1,"Allocated"),
    sync(chain.length(),false,checkpoint.nextIndex),
    { nondet i = checkpoint.members.indices().filter(j => checkpoint.members[j] != 0).oneOf()
      sync(chain.length(),true,i) },
    { nondet keep = chain.indices().oneOf()
      sync(keep,false,fullScan(chain.slice(0,keep)).length()) }
  }
  val inv_slot_never_reused = burns.indices().map(i => burns[i]).size() == burns.length()
  val inv_epoch_monotonic = disk.epoch >= previous.epoch and
    (disk.epoch == previous.epoch implies disk.nextSlot >= previous.nextSlot)
  val inv_slot_within_limit = and {
    disk.nextSlot >= 0 and disk.nextSlot <= k,
    (event.result == "Allocated" or event.result == "CrashAfterSave") implies
      (event.slot >= 0 and event.slot < k and disk.nextSlot == event.slot+1)
  }
  val inv_checkpoint_equals_full_scan = and {
    checkpoint.lastBlock == chain.length(),
    checkpoint.blockHash == (if (chain.length() == 0) 0 else chain[chain.length()-1].hash),
    checkpoint.members == fullScan(chain), checkpoint.nextIndex == checkpoint.members.length(),
    checkpoint.activeCount == checkpoint.members.select(v => v != 0).length()
  }
  val rolled = event.rollback
  val removed = event.op == "remove"
  val rejected = event.result == "EpochRollback"
  val exhausted = event.result == "Exhausted"
  val crashed = event.result == "CrashAfterSave"
}

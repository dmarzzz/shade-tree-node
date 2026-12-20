# Local state-machine and algebra checks (#477, #482)

```sh
npm ci --prefix specs/formal/tools
PATH="$PWD/specs/formal/tools/node_modules/.bin:$PATH" python3 -B scripts/perf_formal_gate.py
```

Tested with Quint 0.33.1 (Rust simulator), Dafny 4.11.0 and Z3 4.12.6.
The gate selects Z3 from PATH explicitly rather than using Dafny's bundled solver.
Latest rerun (`e2114f240b858ed17ca68348677b54e59e841788`): 33/33 checks passed, including 9/9 mutants killed; 19 invariants and 27 observed witness categories across four models.
The gate writes JSON to stdout and progress to stderr. Each baseline simulation checks
the conjunction of the named invariants for **2,000 sampled traces of 40 steps**
(simulation seed 42, one thread), not exhaustive model checking. Fixture generation
uses seeds 1, 2, 3, 42 and 1337. Each listed witness must
occur at least once. The Dafny lemmas are universal over their stated domains.
Neither result verifies compiled Rust, Solidity, circuits, filesystem behavior
or network-wide enforcement. Native replay is a separate refinement check.

`mutants/substitutions.json` stores executable mutations rather than source forks. The runner materializes each in a temporary
directory. A Quint mutant must typecheck and violate the specified invariant;
a Dafny arithmetic or recovery mutant must fail a postcondition in the named
lemma. The SameSlot control requires the scanner to reject a false, bodyless
`SameSlot` both with `@Axiom` and without it. Both the scanner and `dafny audit` must
independently reject an assumption between quote characters. The scanner distinguishes set displays
in contracts and frames from declaration bodies. Unexpected
failures, missing tools, timeouts and surviving mutants fail the gate.

## ITF handoff and scope

The default gate regenerates traces in scratch space and checks the committed
bytes. Use `--update-itf` for an intentional refresh and review the diff. Only
wall-clock metadata and JSON layout are normalized; seed and initializer are
recorded. `itf/<module>-{42,1337}.itf.json` each contain 41 states. A separate
`contracts_lifecycle-paid-42.itf.json` selects the third contract explicitly.
Contract seed 3 requires a successful withdrawal. Session seed 1 requires a
pending-cap refusal; seed 2 requires both finite byte exhaustion and a ticket
conflict. These additional fixtures use `init` and the same 40-step bound.
Read integers from `{"#bigint":"..."}` (including negative sentinels), sets
from `#set`, lists as arrays. State 0 is initial. For each following state,
drive its `event` against the previous state and compare the result and current
projection. `before`, `prior`, `previous`, history and counters used solely to
check properties need not exist in the target. The fixtures are examples;
witness coverage is measured over the larger simulation, not just the fixtures.

Source baseline: `36d0032d2cd78951f85d8b133cc4b8d7208df990`.

* **node_admission**: `crates/shadenet-node/src/spent.rs`, `SpentSet::{admit,
  sweep,load,flush_with}`. One node, canonical verified shares, two nullifiers
  `n=0,1`, two x values and two nonce tags. Encode n and x as decimal strings;
  use one deterministic y per (n,x), e.g. `9`, and stringify nonce tags. `x=0`
  means absent. Rust checks x, not y. `event.admission` is the variant;
  `result` gives the wire reason on `Refused`. `tick` advances one second,
  epoch 4 s, window 2 s inclusive, TTL 8 s inclusive. Only restart and
  compaction sweep. A `Replay` is permitted to open another tunnel. No claim
  about asynchronous fleet tally, byte budget persistence or actual slash
  delivery. `slashed` is the local marker, monotonic for a live generation across non-crash steps (an unacknowledged slash dropped on crash is not preserved).
  **Write before ack (#502):** a changing admission queues one full-entry
  upsert in `dirty` and its nullifier in `waiting`; a replay waits too while
  anything is queued. `flush` (`SpentSet::commit`, a group commit) appends
  all of `dirty` to `wal` in one step and only then copies the waiting rows
  into the ghost `acked`. `crash` keeps the snapshot and `wal`, drops `dirty`
  and `waiting`, optionally ignoring an extra incomplete frame (`torn`);
  `compact` captures `dirty` too, atomically snapshots and resets the log.
  `inv_acked_admission_survives_crash`: every live acknowledged row stays in
  memory across any crash. The extra mutant `node_admission_ack_before_flush`
  acks at admission and must violate it. ITF schedule playback against `SpentSet`
  defers the first poll until `flush` or `compact`, cancelling unpolled tasks
  on `crash`. The native `cancelled_leader_keeps_followers_pending` test
  observes in-flight waiting and leader cancellation with a paused worker. These guarantees
  require durable writes and an atomic handoff.
* **session_tickets**: `crates/shadenet-node/src/session.rs`, `Books::{open,
  reserve,spend,release,stream_closed,sweep}`, and `tunnel.rs` `Budget::take`.
  One verified book generation, scaled test policy: four tickets, three open,
  two pending, lifetime six ticks, idle five, optional stream hard cap off.
  `init_book.arg` selects shared bytes (0 unlimited; `used` then tracks ghost
  forwarded bytes). `reserve(i,arg)` uses arg as a spend digest tag, increments
  serial even on failure and atomically opens a stream slot on success.
  `commit`, `release`, `close_stream` use arg as reservation stream id. Keep
  old handles for stale callbacks. Commit establishes the stream; close burns
  a pending ticket while definite pre-connect failure releases it. `add_bytes`
  takes arg bytes, reports `forwarded`, and combines exhaustion and book close.
  Closed books retain ghost records only. Tick and sweep are separate actions.
  **Expiry nuance:** `inv_no_new_spend_after_expiry` means no new *reservation*
  at or after expiry. Baseline `spend` checks the matching reservation, not
  time. Cancellation is a notification, not a synchronous revocation. The
  mandatory `raced` witness demonstrates a pre-expiry reservation committing
  late. A strict ban on late commits would be a different implementation.
  Drain is safety (no new stream slots; established streams survive expiry
  alone), not eventual closure without scheduling or idle assumptions.
* **client_slot_sync**: `crates/shadenet/src/slot.rs` `allocate`/`save`, one
  locked commitment, K=3, monotone durable epoch. `reserve` takes `epoch`;
  `CrashBeforeSave` publishes nothing, `CrashAfterSave` burns `slot` without
  delivering it. `-1` indicates no burn. `burns` encodes epoch*K+slot.
  **Target extension:** `leaves.rs` scans logs and checks available counters;
  `crates/shadenet-rln/src/replay.rs` `reconstruct` is the full-scan reference.
  For `register`/`remove`, keep `event.keep` blocks and append the last block
  of the new `chain`. One ordered event per block, fresh nonzero commitments,
  unique synthetic hashes, no missing/malformed logs. On anchor mismatch
  roll back to genesis and replay; otherwise fold only the delta. `checkpoint`
  uses index-based removal, checked against value-based full reconstruction.
  Replace sentinel 0 with `MerkleTree::zero_value()` in a native comparison.
* **contracts_lifecycle**: the three contracts under `contracts/`, `kind`
  selected per trace. `join` represents `registerIdentity`, `register` or
  `insert`. Six abstract keys, two paid tiers per identity, bond 10 for
  staked/gateway, unbonding two ticks. `authorized` abstracts proof, caller
  or bond checks. Exit zeroes a live leaf immediately; withdrawal settles
  the bond later without a second removal. Staked slash splits 9 burn/1
  bounty; gateway slash is owner-only, with no RLN check or real leaf tree.
  Paid uses `liveCount`, no exit/payout, and burns future insertions across
  tiers without removing other existing leaves. `distinct` and `recovered`
  describe the gateway evidence path. On-chain membership slash checks only
  the secret and tier, not share provenance. No self-slash path, reentrant
  transfers, failed payouts, forced ETH, batch calls or role changes modeled.

### Foundry replay boundary

* For `PaidAccessSet` exit and withdrawal, assert unsupported in preflight,
  make **no call**, and check unchanged state. Neither selector exists, so
  these refusals are not Solidity reverts.
* On a failed `join`, `index` is the candidate next index before the attempt.
  Assert no insertion event and no index advance, not an emitted leaf index.
* For staked and paid slashes, `distinct` means distinct share x coordinates
  and `recovered` represents successful secret recovery in the off-chain
  evidence path. Require both before submitting `slash`. In particular,
  `distinct=false, recovered=true` is a preflight rejection, not a valid
  submission. With both true, call with the recovered secret and applicable
  tier, even for an already settled entry, and compare against `ok`.
  `authorized` is irrelevant to this evidence path.
* For the owner-only registry slash (the AccessRegistry adapter role,
  `GatewayRegistry.sol` here), ignore both share flags. Call as owner for
  `authorized=true`; for `authorized=false` call as a non-owner and expect
  an authorization revert. Do not substitute a no-call preflight rejection.

## Mathematical boundary

* `incremental_merkle.dfy`: arbitrary total ordered pair hash, stronger than
  requiring associativity (not a Poseidon assumption). The full tree is
  padded to 2^depth with a parameterized group zero. `PaddingRoot` relates
  padding to the zero chain. Structural tree equality includes every internal
  digest. `UpdatePath` reuses the untouched subtree and makes one hash call
  per level. See `tree.rs` `MerkleTree::new` and Solidity `_updateLeaf`.
* `rln_shamir.dfy`: integer arithmetic modulo `p` for `slash.rs`
  `reconstruct_secret`. `PrimeField(p)` requires every nonzero residue to
  have an inverse. `FieldWitness` proves this holds for `p = 2`.
  `Recover` and `Unique` use canonical coefficients and
  distinct residues for x. `SameSlot` takes two possibly different slopes,
  equal nullifiers and the same secret. Only `NullifierBindsSlope` is an
  axiom: the gate pins its declaration and the single audit warning, and
  requires exactly one call inside `SameSlot` and none elsewhere. This
  idealizes hash binding; no proof of BN254 primality, field implementation,
  circuit correctness or recovery across slots.
* `wal_recovery.dfy`: ordered full-entry upserts, arbitrary snapshot and
  compaction split, independent forward application and last-record replay.
  A validated frame end carries its decoded record. Arbitrary retained bytes
  of an unfinished suffix contain no such marker. Conservation concerns keys
  before TTL eviction; it does not cover silent corruption, loss of committed
  bytes, decoder correctness or storage ordering.

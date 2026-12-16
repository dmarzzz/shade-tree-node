# #477: Property-to-code assurance matrix

Original evidence revision `985f4c6c456baf64e897ef937859add683e0ec10`. Previous formal gate rerun (32/32 checks, 8/8 controls): `cc69c388727975bfc89b1f84941daa2b0e90a870`. The strongest claims here are about mathematical models. Replaying selected state transitions and comparing independent implementations tests the connection to production code; it does not prove refinement. [Release performance](../perf/RESULTS-perf-formal.md) is a separate measurement.

## Verification ledger

| Layer | Passing evidence |
|---|---|
| `scripts/perf_formal_gate.py` | Rerun at `e2114f240b858ed17ca68348677b54e59e841788`: exit 0, 33/33: one anti-vacuity inventory, four typechecks, four simulations, three verification runs, twelve ITF fixture checks and nine negative controls (9/9 killed, included in 33) |
| Quint 0.33.1 | 19 invariants across four models; all 27 required witness categories observed. Each model: 2,000 sampled traces × 40 steps, simulation seed 42, one thread. Each ITF fixture: 41 states. |
| Dafny 4.11.0+fcb2042d6d043a2634f0854338c08feeaaaf4ae2, Z3 4.12.6 | Merkle 12 verified, Shamir 16, WAL 14; zero errors. Audit: one allowed finding, `NullifierBindsSlope`. These are verifier counts, not distinct named lemmas. |
| Forge 1.5.1-stable (`b0a9dd9ceda36f63e2326ce530c10e6916f4b8a2`), configured solc 0.8.24 | 187/187 across 20 suites; `scripts/foundry_invariant_gate.py` baseline true, 6/6 compiled mutants killed |
| rustc 1.98.0 (`88d9e12ae`), Cargo 1.98.0 (`797e8a9bc`) | Clippy (`shadenet`, `shadenet-node`) clean with warnings denied, default and `--no-default-features` builds; `rustfmt --check` clean |
| `shadenet` | Default / no-default: lib 177/177 and 87/87; `client_det_sim` 5/5 each; `itf_replay` 2/2 each. Default `leaves_sync_oracle` 6/6. |
| `shadenet-node` | Lib 106/106; `itf_replay` 6/6; `session` 10/10; `multiplex_tunnel` 5/5; `verify_oracle` 6/6 |
| `shadenet-proto`, `shadenet-service` | Protocol 93/93 (14 + 52 + 27); service 23/23 |
| `shadenet-rln` | `prove,embedded-artifacts` 39/39 (18 + 1 + 1 + 3 + 7 + 7 + 2); no-default 28/28 (13 + 1 + 7 + 7). Witness suite runs only in the former. |
| Node.js v24.14.0 | 2/2 targeted selftests: four parity groups including live Rust proof verification, seven removal assertions, zero failures. Not a full npm run. |

The formal gate, including its controls, was rerun on the revised proofs with an explicit Z3 solver path. Other rows retain the results from the original evidence revision using the commands in [Reproduce](#reproduce). Counts overlap across configurations; do not sum them as unique properties.

## Property-to-code matrix

Model paths below are relative to `specs/formal/quint/` or `specs/formal/dafny/`; Rust paths are relative to `crates/`. For transition semantics and fixture projections see the [formal README](../../specs/formal/README.md).

### 1. Node RLN admission and spent-set WAL

| Property | Implementation and evidence |
|---|---|
| `node_admission.qnt`: no unslashed double spend; slashing is monotone for retained entries across non-crash steps (only acknowledged slashes survive a crash); replay requires matching share and window | `shadenet-node/src/spent.rs` (`SpentSet::admit`, `sweep`); `shadenet-node/tests/itf_replay.rs::node_traces` seeds 42 and 1337; `spent.rs::first_then_replay_then_over_spend`, `spent.rs::a_replay_outside_the_window_is_refused` |
| Restart does not reopen committed budget. `wal_recovery.dfy`: `IgnoreTail`, `Split`, `ReplayCorrect`, `Conservation`, `Recovery`, `Crash` | `spent.rs` (`load`, `flush_checked`, `append`, `compact`); `spent.rs::journal_write_and_sync_faults_retry_from_the_committed_prefix` and `spent.rs::compaction_never_installs_a_snapshot_the_loader_refuses`. The abstract result concerns complete ordered upserts plus an incomplete suffix, before TTL eviction. |
| Restart does not reopen an acknowledged admission (write before ack, #502). `node_admission.qnt`: `inv_acked_admission_survives_crash`; admission queues to `dirty`, `flush` syncs and only then acks, `crash` drops `dirty` and unacknowledged waiters; mutant `node_admission_ack_before_flush` (ack at admit) is killed | `spent.rs` `SpentSet::commit` (group commit: one leader `flush_checked` on the blocking pool per batch; a waiter is released only by a flush that captured its change); `node.rs` `admit` awaits it after `First`, `OverSpend`, and a `Replay` while changes are pending, before any ack, tunnel, book, tally record or over-spend reply, and refuses with `spent-unavailable` when it fails. Tests: `spent.rs::an_acknowledged_admission_survives_a_crash`, `a_failed_commit_is_an_error_and_the_change_stays_pending`, `concurrent_commits_coalesce_into_few_appends`, `a_waiter_is_never_released_by_an_older_flush`; `tests/egress.rs::an_admission_that_cannot_be_made_durable_is_refused_not_acked` (real node, unwritable journal, then SIGKILL and restart); `tests/itf_replay.rs::node_traces` plays schedules against `SpentSet` (deferred first poll until `flush` or `compact`, cancellation before polling on `crash`) and checks every acknowledged row in a reopened copy of the files. `cancelled_leader_keeps_followers_pending` polls both waiters during a paused flush and cancels the leader; `recovery_syncs_complete_frames_before_replay` checks startup barriers. Not covered: storage that acknowledges fsync without persisting, and the window between a failed fsync and a later retry (the change stays queued and may become durable unacknowledged, a consumed rather than reopened budget). |

### 2. Session tickets and multiplexed tunnel

| Property | Implementation and evidence |
|---|---|
| `session_tickets.qnt`: single use, pending and concurrent caps, no new spend after expiry, bounded bytes and draining of existing streams | `shadenet-node/src/session.rs` and `tunnel.rs`; `tests/itf_replay.rs::session_traces` seeds 1, 2, 42, 1337. `stream_cap_and_expiry` directly covers the concurrent cap missed by those fixtures; `payload_delays_idle_closure` distinguishes idle time from expiry. |
| Combined accounting across streams; release on termination | `shadenet-node/tests/session.rs` covers cheap initialization checks, reuse, idle closure, lifetime extremes and drain. `tests/multiplex_tunnel.rs`: `four_streams_spend_one_combined_allowance`, `simultaneous_duplicates_admit_once`, `fin_releases_a_full_book_slot`, `reset_releases_a_full_book_slot`, `silent_destination_times_out`. These are concrete schedules, not a proof of all interleavings. |

### 3. Client slot cursor, session pool and directory cache

| Property | Implementation and evidence |
|---|---|
| `client_slot_sync.qnt`: no slot reuse, monotone epoch, bounded allocation, checkpoint equals full scan | `shadenet/src/slot.rs` and `client.rs`; `shadenet/tests/itf_replay.rs::client_traces` seeds 42 and 1337; `client_det_sim.rs::quint_cursor_traces`, `corrupt_legacy_and_old_epochs_fail_closed`, `legacy_lock_never_expires_with_virtual_wait`. See also the sync oracle below. |
| Stale callbacks cannot release a retry; verified directory fallback preserves the rollback floor | `shadenet/src/session.rs`, `client.rs`, `dircache.rs`; `client_det_sim.rs::stale_callback_cannot_release_retry` and `deterministic_trace`; `rollback_fresh_is_refused_cache_kept`, `interrupted_cache_write_keeps_verified_floor`, `fresh_failure_falls_back_to_verified_cache`. Simulation and unit evidence only for pool and cache. |

### 4. RLN algebra, incremental Merkle, native witness and wire parity

| Property | Implementation and evidence |
|---|---|
| `incremental_merkle.dfy`: `PaddingRoot`, `PathEquivalence`, `Remove`, `Insert` relate path updates to full padded trees for an arbitrary ordered pair hash | `shadenet-rln/src/tree.rs`; `shadenet/tests/leaves_sync_oracle.rs` compares canonical state after sync, paid suffix recovery, rejected unverifiable sets, bounded reorg retries, sibling tips and missing hashes. |
| `rln_shamir.dfy`: `Recover` reconstructs canonical slope and intercept modulo `p`; `Unique` proves uniqueness for two points distinct in x modulo `p`. `SameSlot` starts with two slopes, a common secret and equal nullifiers. | `shadenet-node/src/slash.rs::reconstruct_secret`. Integer residue arithmetic under the field and binding assumptions below, not a proof of the Rust implementation or of cross-slot recovery. |
| Native assignment agrees with WASM and satisfies the constraints | `shadenet-rln/tests/native_witness_oracle.rs`: 34 cases comparing all wires and checking 5,820 constraints per case; `resident_reuses_keys_and_native_envelope_cross_verifies` and `invalid_slot_limit_or_path_fails_before_assignment` |
| Wire decoding, proof coordinates, batch behavior, reload and receipt handling | `shadenet-node/tests/verify_oracle.rs`: `wire`, `coordinates`, `batches`, `reload`, `receipts`, `sparse_regrowth_and_concurrent_publication`. `shadenet-proto/tests/proto_formal.rs` checks canonical encodings, digest and signal binding against oracles and altered inputs. |

### 5. On-chain membership and slashing

| Property | Implementation and evidence |
|---|---|
| `contracts_lifecycle.qnt`: append-only indices, zero in place without changing neighbors, exact active count, no repeated settlement | `contracts/{StakedReputationSet,PaidAccessSet,GatewayRegistry}.sol`; `test/invariants/ContractsLifecycleItf.t.sol` replays seeds 42, 1337, 3 and paid 42. `ContractsLifecycleInvariant.t.sol::invariant_lifecycle` and `Lifecycle.sol` compare history, escrow, payouts and burn against expected state. |
| Authorization and settlement boundaries | Registry slashing uses owner authorization; share evidence preflight is distinct from a contract revert. `scripts/foundry_invariant_gate.py` requires named test failures on compiled substitutions, not just failed builds. |

### 6. JS and Rust parity

| Property | Implementation and evidence |
|---|---|
| Commitment, tiers, sparse root/path, file fencing, incremental versus cold recovery and reorg | `packages/node/lib/rust-js-parity.selftest.mjs` checks vectors and `packages/node/client/slot-state.mjs`. `lib/parity-oracle.rs` checks the JS proof in Rust, including root, external nullifier, signal and changed-nonce mismatch. |
| Middle removal preserves survivor indices | `packages/node/lib/rln-removal-parity.selftest.mjs` compares a three-member reconstruction with the zero-in-place oracle and pinned root, excluding the old renumbered result. |

## Mutant kill-gate ledger

[`substitutions.json`](../../specs/formal/mutants/substitutions.json) defines the nine gate controls. Quint mutants typechecked then exited 1 on the specified invariant. Dafny postcondition failures exited 4; the trust control is intentionally different.

| Control / source | Injected change and observed detector |
|---|---|
| `node_admission` / `node_admission.qnt` | Drop committed WAL on restart: `inv_wal_crash_no_budget_reopen` |
| `node_admission_ack_before_flush` / `node_admission.qnt` | Acknowledge at admission before flush: `inv_acked_admission_survives_crash` |
| `session_tickets` / `session_tickets.qnt` | Commit an established stream again: `inv_single_use_tickets` |
| `client_slot_sync` / `client_slot_sync.qnt` | Reset on older epoch: `inv_epoch_monotonic` |
| `contracts_lifecycle` / `contracts_lifecycle.qnt` | Repeat withdrawal: `inv_no_double_withdraw_or_slash` |
| `incremental_merkle` / `incremental_merkle.dfy` | Skip replacement: `PathEquivalence`, line 56 |
| `rln_shamir` / `rln_shamir.dfy` | Reverse slope numerator: `Recover`, line 60 |
| `same_slot_axiom` / `rln_shamir.dfy` | False bodyless `SameSlot` rejected with and without `@Axiom`; scanner and audit also reject a quoted assumption |
| `wal_recovery` / `wal_recovery.dfy` | Publish stale snapshot: `Recovery`, line 92 |

| Solidity control / file under `contracts/` | Required failing test and diagnostic |
|---|---|
| `wrong-active-count` / `StakedReputationSet.sol` | `test_staked42`: active count exact |
| `retain-withdrawn-stake` / `GatewayRegistry.sol` | `test_gatewayBoundary3`: repeat withdrawal |
| `retain-slashed-stake` / `GatewayRegistry.sol` | `test_gateway1337`: bond finality |
| `zero-neighbor` / `PaidAccessSet.sol` | `test_paid42`: zero in place / neighbor |
| `early-staked-withdraw` / `StakedReputationSet.sol` | `test_unbondingBoundaries`: invalid withdrawal accepted |
| `staked-slash-split` / `StakedReputationSet.sol` | `test_staked42`: ITF settlement |

Rust controls below are passing tests that detect changed expectations, witnesses or inputs, not additional compiled source mutants. There is no combined Rust mutation score.

| Test file and exact control | Detection |
|---|---|
| `shadenet-node/tests/itf_replay.rs::rejects_wrong_admission` | Injected `Refused` disagrees with admission replay |
| `shadenet-node/tests/itf_replay.rs::rejects_wrong_refusal` | `session-streams` substituted for `session-pending` fails reason comparison |
| `shadenet/tests/itf_replay.rs::rejects_wrong_burn` | Allocated slot changed to 99 fails cursor replay |
| `shadenet-rln/tests/native_witness_oracle.rs::all_wires_and_constraints_match_and_a_mutant_fails` | Add one to wire 190: first unsatisfied constraint 61; bad proof fails verification |
| `shadenet-proto/tests/proto_formal.rs::signal_hash_oracle_catches_broken_shift_mutants` | `shift by 7`, `unshifted`, `shift by 9` each disagree on first input |
| Same file: `spend_digest_is_sensitive_to_every_field`, `ticket_book_digest_is_sensitive_to_every_commitment` | Field or commitment edits and book reorder/drop/append change digest |
| Same file: `strict_validators_reject_non_canonical_spellings`, `onion_binding_rejects_every_single_bit_flip` | Alternate spellings and changed key, checksum or version fail validation |
| Same file: `signed_records_reject_single_field_mutations`, `operator_auth_rejects_single_bit_and_field_mutations` | Changed signed content or authentication bits fail checks |
| Same file: `request_signal_binding_is_injective_under_the_field_guard`, `request_and_session_fields_bind_the_signal_hash` | Guarded signal encodings and tested field changes remain distinguishable |

## Assumptions, scope boundaries and non-goals

Quint samples bounded executions; witness coverage rules out some vacuous passes, not all missed behaviors. ITF fixtures check selected projections, not equivalence of every implementation transition. Dafny establishes universal statements only under the encoded preconditions. No proof covers compiler behavior, OS scheduling, filesystem ordering, actual fsync durability, corruption of committed bytes, clocks, chain finality, RPC honesty, Tor/Arti transport, anonymity or network-wide enforcement.

Shamir assumptions:

- `PrimeField(p)` is a precondition: `p > 1` and every nonzero residue has a multiplicative inverse. `FieldWitness` proves `PrimeField(2)`, so the precondition is satisfiable. `Inv` selects such an inverse only for nonzero differences. This does not certify BN254 primality, concrete field operations or circuit constraints.
- `NullifierBindsSlope` is the **only** `{:axiom}`. It models the abstract nullifier as injective on slopes, stronger than computational collision resistance. The scanner requires exactly one invocation, inside `SameSlot`. A shared secret and valid evaluations are still premises, not consequences of a matching nullifier. The scanner pins the exact declaration, and the auditor must report exactly this finding for Shamir and none for Merkle or WAL.

The contract checks rely on the EVM, solc, Forge and harness adapters. They do not verify deployed bytecode or all economic outcomes. Cryptographic claims depend on the circuit specification, trusted setup ceremony, keys, libraries, randomness and hash assumptions. Differential tests cannot exclude shared mistakes. Neither a performance guarantee nor a general security certification follows from these results.

## Reproduce

Use this checkout for the revised formal gate, or the original revision for historical counts, with pinned artifacts, submodules, installed root npm dependencies and the listed tools on PATH. The gate passes the PATH-resolved Z3 to Dafny explicitly. Run from the repository root. Keep fixture regeneration in check mode.

```sh
python3 -B scripts/perf_formal_gate.py
forge test
python3 -B scripts/foundry_invariant_gate.py
cargo fmt --check
cargo test -p shadenet-proto
cargo test -p shadenet-service
cargo test -p shadenet-rln --features prove,embedded-artifacts
cargo test -p shadenet-rln --no-default-features
for flags in '' '--no-default-features'; do
  cargo test -p shadenet $flags --lib --test client_det_sim --test itf_replay
  cargo clippy -p shadenet -p shadenet-node $flags -- -D warnings
done
cargo test -p shadenet --test leaves_sync_oracle
cargo test -p shadenet-node --lib --test itf_replay --test session --test multiplex_tunnel --test verify_oracle
```

For live parity, use matching rlibs from a single build. Without the oracle the proof group may skip. The recorded run used an isolated export of the revision with installed dependencies and the checkout's circuits.

```sh
(
set -e
export CARGO_TARGET_DIR=$(mktemp -d)
cargo build --locked -p shadenet-rln -p shadenet-proto --features prove,embedded-artifacts
D=$CARGO_TARGET_DIR/debug
rustc --edition=2021 -L dependency="$D/deps" \
  --extern shadenet_rln="$D/libshadenet_rln.rlib" \
  --extern shadenet_proto="$D/libshadenet_proto.rlib" \
  --extern serde_json="$(find "$D/deps" -name 'libserde_json-*.rlib' -print -quit)" \
  packages/node/lib/parity-oracle.rs -o "$D/oracle"
SHADENET_PARITY_ORACLE="$D/oracle" SHADENET_PARITY_REQUIRE_ORACLE=1 \
  node packages/node/lib/rust-js-parity.selftest.mjs
node packages/node/lib/rln-removal-parity.selftest.mjs
)
```

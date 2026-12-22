# Scoped proofs and exhaustive checks

What has been machine-checked for issue #477, by which tool, over what domain, and what has not.
Everything here runs against the shipped source, not against a separate model of it.

| Evidence | Meaning | Run it |
| --- | --- | --- |
| **Proved** | Halmos found no counterexample within the symbolic domain given below for each contract. For `GatewayRegistry` that is one call from arbitrary storage; for `StakedReputationSet` it is one call from a fixed slice of its states, which is not an induction over registration histories | `npm run test:symbolic` |
| **Exhausted** | Every case in a stated finite domain was run | `cargo test -p shadenet-node --lib bounded::` and `cargo test -p shadenet-proto --test bounded` |
| **Sampled** | Foundry's fuzzer ran random call sequences against a reference model | `forge test --match-path 'test/formal/*'` |

`npm run test:symbolic` needs `forge`, `halmos` 0.3.3 and `z3`. It fails if Halmos did not finish
normally, or if a proof did not run or was cut short by a loop bound.

It also fails unless Halmos finds an input for every `check_REACHABLE_*` function. Each of those shows
that one operation, or one operation under a named extra premise, can succeed under the shared
assumptions: every entry point, an ownership transfer that changes the owner, an owner that slashes
itself, and the payouts to a fixed account, with the slash both before and during an exit. They do not
show that every assertion or every combination of premises in the proofs is exercised.

`node scripts/symbolic.mjs --mutants` breaks the contracts in 12 ways and requires the check named for
each break to be the one that fails.

## Contracts: proved

`GatewayRegistry` (`test/formal/GatewayRegistry.symbolic.t.sol`) and `StakedReputationSet`
(`test/formal/StakedReputationSet.symbolic.t.sol`), for a symbolic caller, arguments, clock and
balance, within the domains below:

1. ETH held moves by exactly what the touched record moves by, and so does `activeCount`.
2. No call changes a third party's record.
3. A held bond is always the configured price (`BOND`, or the price of the recorded tier).
4. `nextIndex` rises by one per registration and never otherwise; a live record keeps its index.
5. A bond leaves only by a matured withdrawal or a slash. In the staked set a withdrawal needs a
   proof bound to that recipient, and a slash needs a secret for the leaf at its recorded tier.
6. After any payout, both a withdrawal and a slash of the same record fail.
7. A slash works for as long as the bond is held, a matured but unclaimed exit included.
8. The staked set's slash pays `floor(bond / 10)` and burns the rest; a withdrawal pays in full.
9. A started exit clock is never reset. Only the owner changes the registry's owner.

`GatewayRegistry.payout.t.sol` checks, for any bond below 2^96, that a recipient which calls back
into the registry is paid once, and that one which refuses the money leaves the bond owed.

The domains differ:

- **`GatewayRegistry`: all storage is symbolic.** The proofs start from any record, counter and owner,
  so a property that one call preserves holds over every call history, under the assumptions below.
- **`StakedReputationSet`: a fixed slice of states.** Two records are seeded, at the concrete indices
  0 and 1, and `nextIndex` is 2, so a new leaf takes index 2. No tree node is written yet. Bonds,
  tiers, exit clocks, commitments and `activeCount` are symbolic. An exit proof is one ABI-encoded
  32-byte word. Other indices, tree contents and proof lengths are not covered, so this is not an
  induction over arbitrary registration histories. The fuzz suite below samples real
  histories.

Assumptions for both: amounts are below 2^128 and the clock is nonzero and below 2^64. The registry's
`nextIndex` has not reached its uint64 maximum. Item 7 also assumes the contract holds at least the
bond and counts an active record in `activeCount`, which item 1 maintains. That a slash succeeds
(item 7) and the exact amounts paid (item 8) are proved for one fixed recipient without code; for the
withdrawal the caller is also someone else. Elsewhere the recipient is symbolic, but it is either an
account without code or a contract already in the test, not arbitrary code.

In the staked set the hasher is an arbitrary function and the proof verifier an arbitrary predicate;
Poseidon is replaced by a constant, and the tier table is limits 1 and 8 with divisor 10. So nothing
is proved about `currentRoot` or Groth16. The exit and withdraw contexts are recomputed in the proofs
from their specified fields, not read back from the contract.

## Contracts: sampled

`StakedReputationSet.lifecycle.t.sol` uses real Poseidon. The handler attempts calls that should
fail as well as ones that should succeed, and compares each outcome with a model: wrong price, wrong
secret, wrong tier, a proof for another recipient, a replayed exit proof, one second before maturity,
and a recipient that tries to take a second payout from inside the first. `currentRoot` must equal a
tree rebuilt from the leaves by separate code.

## Node: exhausted

| Code | Domain | Property |
| --- | --- | --- |
| `SpentSet` | every state reachable with 2 nullifiers, 3 envelopes, 6 half-epoch ticks, flushes and crashes: 63,934 states, 414,069 transitions | Answers and state match the model. Two distinct shares of one nullifier are never both let through, except after a crash that lost an unflushed admission (#502) |
| `SpentSet` with `reconstruct_secret` | every schedule of 5 sends, limits 1 to 3, 2 signals | At most `limit` distinct shares pass; reusing a slot reveals the secret, once |
| Ticket `Books` | one book of 3 tickets, limits of 2 streams and 1 pending connect, sequences of up to 6 events from 13: reserve each ticket; release, spend or close each of the first three reservations granted, late and repeated callbacks included; expire the book. Callbacks on a reservation not yet granted and a second expiry are skipped: 75,322 histories. With one pending connect a fourth reservation needs a seventh event, so it and its callbacks are outside the bound | A ticket is spent at most once; stream and pending limits hold; counters never drift |
| Payload `Budget` | every sequence of 6 events, allowances 1, 3 and 4 | A slot never relays more than its allowance before it is forgotten |
| Envelope reader | every input of up to 5 bytes over 7 symbols, under every split into reads | The result depends on the bytes, not the split. The 64 KiB limit is exact and at most one 4 KiB chunk is read past it |
| Onions, ticket secrets | every ASCII byte at every position of sample values | No change to an onion survives except letter case; a secret has one spelling |
| Request signal | all pairs of safe fields up to 3 characters over 5 symbols | Distinct (target, nonce) pairs give distinct signals |
| Version negotiation | all pairs of ranges within 0 to 5 | The highest common version, or a refusal |

A bounded result says nothing outside its domain. The circuit is assumed to give one nullifier per
slot and shares on a line.

## Findings

Each has a test that pins today's behaviour, named `known_*`. None is fixed here.

- **#502, already open: a crash inside the 2 s flush interval reopens a slot.** Shortest history:
  admit share 1, crash, restart, admit share 2. Both pass and nothing is slashed.
  `known_issue_502_a_crash_before_the_flush_reopens_the_slot`.
- **One onion key can hold many Elder entries.** `onion_to_pubkey` ignores case, but the registry
  keys on the string as sent. The same key can announce itself in many spellings, each its own
  entry, which sidesteps the per-onion re-announce limit and uses up `max_entries`.
  `known_edge_one_key_holds_an_entry_per_spelling_of_its_onion`. Fix: refuse an onion that is not
  the canonical spelling of its key, in Rust and JavaScript together.
- **A non-ASCII onion is accepted.** Lowercasing is Unicode-aware, so U+212A KELVIN SIGN reads as
  `k`, in both languages. The same fix covers it.
- **Rust and JavaScript bound a nonce differently.** `WIRE-SPEC.md` 6.3 counts UTF-16 units; Rust
  counts characters. A nonce of 128 emoji passes in Rust and is refused in JavaScript.
- **A short epoch refills a live book's allowance.** The payload budget is forgotten two epochs after
  the slot's last tunnel. If two epochs are shorter than a book's idle timeout (epoch under 30 s
  with `research-v2`), a paused book gets a second allowance. The default 120 s and public 60 s
  epochs are not affected.

Two limits already documented are pinned too: an over-spend split across two nodes is not seen
(`specs/protocol.md`), and the tree has no capacity check (`test/MainnetPins.t.sol`).

## Not covered

The RLN circuit and trusted setup, Groth16 verification, `PaidAccessSet` beyond its existing
invariant tests, fleet-wide replay, Tor, and task scheduling in the node outside the locked
structures above.

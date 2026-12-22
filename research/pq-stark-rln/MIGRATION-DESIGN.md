# Issue #476: Post-Quantum ZK-STARK RLN Prototype and Migration Design

Status: Research prototype and engineering migration specification (unaudited, not wired into production nodes or contracts).
Baseline repo revision: `b3e9e41` on `dmarzzz/shade-tree-node` (branch `research/476-pq-stark-rln`).

## 1. Executive Summary

ShadeNet currently relies on Groth16 over BN254 for both RLN session/tunnel admission (`crates/shadenet-rln/`, `crates/shadenet-node/src/verify.rs`) and on-chain exit/withdrawal authorization (`contracts/StakedReputationSet.sol`, `contracts/WithdrawVerifier.sol`). Following the Ethereum Foundation's December 6, 2026 BN254 security warning, BN254 must be treated as insecure against classical attackers today, not only future quantum adversaries. A trusted setup ceremony (#6) cannot fix an underlying pairing-curve break.

This directory (`research/pq-stark-rln/`) contains a standalone, reproducible Rust prototype using Plonky3 (`0.8.0`, pinned) over KoalaBear + Poseidon2 + hiding Keccak-256 FRI, plus Foundry EVM gas benchmarks (`evm/SlashGas.t.sol`, `evm/WotsGas.t.sol`), comparing the hash-based replacement directly against ShadeNet's shipping BN254 Groth16 artifacts.

Key measured findings:

1. **Client proving is faster and uses 18.4x less memory than shipping Groth16.**
   - `STARK COMPACT` (128-bit conjectured / 73-bit proven classical): **137.0 ms p50** multi-thread (**359.9 ms p50** single-thread), **38.8 MiB peak RSS**.
   - `STARK PROVEN` (128-bit conjectured / 128-bit proven classical): **179.4 ms p50** multi-thread (**613.4 ms p50** single-thread), **38.7 MiB peak RSS**.
   - Shipping BN254 Groth16 (`build_envelope`, cold zkey/wasmer load): **1,248.1 ms p50** multi-thread (**2,185.6 ms p50** single-thread), **712.6 MiB peak RSS**. Even with warm preloaded keys (`207.2 ms p50` multi-thread, `531.9 ms p50` single-thread), `STARK COMPACT` is faster on both thread counts.
2. **Gateway verification stays fast enough for admission amortization.**
   - `STARK COMPACT` admission verify: **5.27 ms p50** (16 threads) / **4.72 ms p50** (1 thread) vs **1.88 ms / 1.94 ms p50** for warm Groth16 (~2.4x to 2.8x slower; ~150 to 210 verifications/sec per core).
   - `STARK PROVEN` admission verify: **6.58 ms p50** (16 threads) / **6.16 ms p50** (1 thread).
3. **Wire proof size breaks the current 64 KiB envelope cap and requires binary framing + session amortization.**
   - `STARK COMPACT` admission proof: **70.2 KiB mean** (72.6 KiB max in 16t run; 73.5 KiB max in 1t run) = **150 to 152 Tor cells** raw (75.3 to 76.3 KiB on the wire), vs **1,192 bytes (3 Tor cells)** for JSON Groth16 today.
   - `STARK PROVEN` admission proof: **126.1 KiB mean** (129.3 KiB max) = **266 Tor cells** raw (133.5 KiB on the wire).
   - Both exceed `MAX_ENVELOPE = 64 * 1024` in `crates/shadenet-node/src/envelope.rs`. Base64 inside JSON adds 33% overhead (50 to 89 extra Tor cells) and must be avoided in favor of length-prefixed binary framing. Amortized over the existing `session-v1` 6-ticket book (`40 MiB` payload budget), a single `PROVEN` admission is 0.32% of the session bandwidth budget.
4. **On-chain exit/withdrawal does NOT need an EVM STARK verifier.**
   - `StakedReputationSet.initiateExit` and `withdraw` already name the exiting `commitment` on-chain; they need post-quantum proof of key possession bound to the action context without revealing `identitySecret` (which would enable front-run slashing).
   - A Winternitz one-time signature (`WOTS+`, `w = 16`, Keccak-256, 67 chains) verified in `evm/WotsGas.t.sol` costs **218,495 execution gas + 35,820 calldata gas (2,244 bytes) = ~254.3k gas total**, matching current BN254 `WithdrawVerifier.verify` (`202,720` median / `236,355` max execution gas) with zero elliptic curves, zero trusted setup, and zero recursive SNARK wrappers.
   - Committing a tiny 2-leaf (or 4-leaf) Keccak-256 Merkle root of WOTS+ public keys (`exitKeyRoot`) alongside the RLN leaf at registration cleanly authorizes `initiateExit` and `withdraw` independently of `identitySecret`.
5. **On-chain slashing is cheap (~341k gas), while on-chain depth-20 KoalaBear Poseidon2 tree updates are expensive (~3.41M gas).**
   - `evm/SlashGas.t.sol` reproduces the exact Rust `src/hash.rs` leaf vector (`leaf = H(H(secret), limit)`): **340,867 gas** for the 2-permutation slashing check, but **3,413,434 gas** (hashing alone) for a depth-20 width-24 Poseidon2 Merkle path update vs `1,317,674` gas total for current BN254 `registerIdentity`. Section 5 analyzes concrete ways to keep on-chain tree gas bounded (width-16 Poseidon2 compression, Keccak-256 membership tree, batched root checkpoints, or L2 deployment).

---

## 2. Prototype Architecture and Cryptographic Specification

All prototype code lives isolated in `research/pq-stark-rln/` with its own `[workspace]` table so the root `Cargo.toml` and `Cargo.lock` remain untouched.

### 2.1 Field, Hash, and Extension Choices

| Primitive | Choice in Prototype | Rationale |
| --- | --- | --- |
| Base field `F` | KoalaBear, `p = 2^31 - 2^24 + 1 = 2,130,706,433` | 31-bit prime with high 2-adicity (`2^24`), fast SIMD/CPU arithmetic, cubic S-box `x^3` (low AIR degree = 4). |
| In-circuit hash | Poseidon2 over KoalaBear, width 24 (`rate = 16`, `capacity = 8`), 32 rows/permutation (initial linear layer + 4 external + 23 internal + 4 external rounds) | One permutation absorbs two 8-element digests (`left`, `right`) plus `[tag, tweak, 0..0]` in capacity. Digest = 8 `F` elements (~248 bits; ~124-bit classical collision resistance). |
| Domain separation | `Tag` enum in `state[16]`, optional `tweak` in `state[17]`, zeros in `state[18..24]` | Distinct tags: `Identity=1`, `Leaf=2`, `Node=3`, `Slope=4`, `Nullifier=5`, `ExternalNullifier=6`. Prevents cross-role hash collisions. |
| Share / secret field | `BinomialExtensionField<F, 8>` = `F[u] / (u^8 - 3)` (~248 bits) | A 31-bit signal hash `x` would let an overspender grind two signals with the same `x` to evade slashing. In `F^8`, `x` is 248 bits (derived via counter-mode Keccak-256 with `< 2^-32` per-limb reduction bias), making `x` collisions infeasible. |
| FRI / STARK challenge field | `Ext5 = QuinticTrinomialExtensionField<F>` (~155 bits) | Gives >= 128-bit classical soundness without bloating proof size to `Ext8`. It is too small for a proven 100-bit QROM bound (Section 2.3). |
| PCS & transcript hash | Keccak-256 (`p3-keccak`) | Standard hash function with well-studied classical and quantum margins, natively cheap on EVM and hardware. |
| Zero-knowledge hiding | `MerkleTreeHidingMmcs` (`SALT = 4` field elements, ~124 bits/leaf) + `HidingFriPcs` (doubled masked domain) + fresh OS-seeded `StdRng` per proof (`rand::make_rng`) | Guarantees randomized proofs (`proofs_of_one_statement_are_randomized` test) and prevents Merkle/opening leakage of witness rows. |
| Proof encoding | Canonical `postcard` with pre-decode ceiling `MAX_PROOF_BYTES = 256 KiB`, exact `degree_bits` check, and re-encode round-trip equality check | Rejects oversized payloads before allocation, prevents non-canonical malleability, and rejects wrong-height traces (`Error::Shape`, `Error::Encoding`, `Error::TooLarge`). |

### 2.2 RLN Relations Enforced by the AIRs (`src/air.rs`)

1. **`AdmissionAir` (1,024 rows = 32 permutations x 32 rows; 36 main columns; max constraint degree 4; 40 public field elements: `root`, `external_nullifier`, `x`, `y`, `nullifier`)**
   - Permutation 0 (`SLOPE`): proves `a1 = H(Tag::Slope, tweak = message_id, a0, external_nullifier)`.
   - Range check over rows `0..32`: decomposes `message_id` (16 bits) and `slack = limit - 1 - message_id` (16 bits) with boolean bit constraints and accumulator constraints, proving `0 <= message_id < 2^16` and `0 <= message_id < limit <= 2^17 - 1` over the integers. The sum cannot wrap, since `131,071 << p`. The AIR does not prove `limit < 2^16` by itself: `1 <= limit < 2^16` MUST be enforced as an integer check at leaf registration (contract V2, not built here), and the prototype enforces it in withdrawal verification (`System::verify_withdrawal`) and slashing (`slash_is_valid`). Once registration enforces it, every member leaf is in the `RLN(20, 16)` range.
   - Share constraint at end of `SLOPE`: constrains `y = a0 + a1 * x` in `F[u] / (u^8 - 3)` directly against the public `x` and `y` digests.
   - Permutation 1 (`NULLIFIER`): proves `nullifier = H(Tag::Nullifier, 0, a1, 0)` equals the public `nullifier`.
   - Permutation 2 (`IDENTITY`): proves `id_commitment = H(Tag::Identity, 0, a0, 0)`.
   - Permutation 3 (`LEAF`): proves `leaf = H(Tag::Leaf, 0, id_commitment, scalar(limit))`, binding the rate limit used in the range check to the member's registered tier leaf.
   - Permutations 4..23 (`FIRST_NODE..LAST_NODE`): depth-20 Merkle path using boolean path bits (`BIT`), linking the final output to the public `root`.
   - Permutations 24..31: zero-input padding permutations (power-of-two height 1,024).
   - Double-spend recovery (`src/rln.rs::recover_secret`): given two valid admissions with identical `nullifier` and `external_nullifier` and distinct `x1 != x2`, computes `a1 = (y1 - y2) * (x1 - x2)^(-1)` and `a0 = y1 - a1 * x1` in `F^8`, then verifies `H(Tag::Leaf, 0, H(Tag::Identity, 0, a0, 0), scalar(limit)) == leaf`.

2. **`WithdrawalAir` (256 rows = 8 permutations x 32 rows; 24 main columns; max constraint degree 4; 25 public field elements: `leaf[8]`, `limit[1]`, `context[16]` as 16-bit limbs)**
   - Proves knowledge of `a0` such that `H(Tag::Leaf, 0, H(Tag::Identity, 0, a0, 0), scalar(limit)) == leaf`.
   - Unlike BN254 `WithdrawVerifier.sol`, never reveals the inner `id_commitment = H(a0)`.
   - Absorbs all 16 limbs of the 32-byte `context` into the Fiat-Shamir transcript prior to challenges, binding the proof to `(tag, chainId, contract, leaf, index, recipient)`.

### 2.3 Security Accounting: Classical vs. Post-Quantum

Issue #476 requires stating classical and quantum security targets separately rather than relabeling a classical bit estimate as post-quantum.

| Component | `COMPACT` profile | `PROVEN` profile | Classical bound | Post-quantum note |
| --- | --- | --- | --- | --- |
| FRI parameters | `log_blowup=4`, `log_final_poly_len=4`, `max_log_arity=3`, `num_queries=29`, PoW `(batch=10, commit=10, query=16, ood=10)` | `num_queries=58`, `query_pow_bits=20`, rest identical | `128` conjectured / `73` proven (`COMPACT`); `128` conjectured / `128` proven (`PROVEN`), computed by `p3-uni-stark` / `p3-security` | Fiat-Shamir (BCS) in the QROM loses `O(Q^2 * eps_rbr)`, where `eps_rbr` is the worst round-by-round error. This halves the bits of EVERY round, not only the PoW: FRI queries, folding, batching and the out-of-domain challenge. Proven QROM: ~37 bits (`COMPACT`), ~64 bits (`PROVEN`). See below. |
| Keccak-256 commitments & transcript | 256-bit output | 256-bit output | 128-bit collision, 256-bit preimage | ~85-bit BHT quantum collision (or ~128-bit realistic memory-constrained quantum collision), 128-bit Grover preimage. |
| Poseidon2 digest (`8 x KoalaBear`) | 248 bits | 248 bits | ~124-bit collision, ~248-bit preimage | ~82-bit BHT quantum collision (~124-bit classical/realistic), ~124-bit Grover preimage. |
| Merkle leaf salt (`4 x KoalaBear`) | ~124 bits | ~124 bits | ~124-bit hiding against leaf-guessing | For strict 128-bit PQ hiding, raise `SALT` from 4 to 9 elements (adds ~20 bytes per opened leaf, negligible overhead). |

**Proven QROM soundness.** A quantum prover making `Q` hash queries succeeds with probability `O(Q^2 * eps_rbr + Q^3 / 2^h)` for an `h`-bit hash. The first term means `b` classical round-by-round bits give about `b / 2` quantum bits (constants dropped):

| Round (`PROVEN`, admission) | Classical bits | Proven QROM bits |
| --- | --- | --- |
| FRI query phase, ideal Johnson rate: `58 * 4 / 2 + 20` PoW | ~136 | ~68 |
| FRI low-degree test and batching, as `p3-security` computes them | ~129 | ~64 (binding) |
| Out-of-domain challenge in `Ext5` (`p^5 ~ 2^154.9`), charging ~12 bits for polynomial degree, plus 10 PoW bits | ~153 (~143 without PoW) | ~76.5 (~71.5 without PoW) |
| Out-of-domain challenge as `p3-security` computes it, with the list size and full degree factor | ~146 (~136 without PoW) | ~73 (~68 without PoW) |

Consequences:
- `PROVEN` is a 128-bit classical profile. It is NOT a 100-bit proven QROM profile, and a few extra queries cannot make it one: `Ext5` alone caps the out-of-domain round below 80 bits.
- `>= 100` proven QROM bits without conjectures needs `eps_rbr <= 2^-200` in every round, for example `Ext8` with ~100 queries at `log_blowup = 4`. With `p3-security` 0.8.0 and no PoW, 100 queries give 199.3 bits and 102 give 202.6.
- That is necessary, not sufficient. The `Q^3 / 2^h` collision term limits Keccak-256 to ~85 bits, so a full 100-bit claim also needs a transcript and commitment hash of at least 300 bits (such as Keccak-384), and a wider Poseidon2 digest than 248 bits.
- Cost: `Ext8` with 102 queries and no PoW produced 253,751 to 257,047 byte admission proofs (5 samples, still Keccak-256), about 251 KiB at the largest. That is close to the 256 KiB `MAX_PROOF_BYTES` ceiling, and a wider hash would exceed it.

**Production parameter recommendation:**
- `PROVEN` is a reasonable first admission profile against today's classical BN254 threat, stated as 128-bit classical and ~64-bit proven QROM. Do not describe it as 100-bit post-quantum.
- If a proven 100-bit QROM target is required, lock an `Ext8` profile and a wider hash at Decision Gate 1, then re-measure size, latency and the wire caps.
- For `COMPACT`, note explicitly that its 128-bit figure relies on the random-words conjecture (eprint 2025/2010), while its proven round-by-round bound is 73 bits.

---

## 3. Reproducible Benchmark Results

### 3.1 Verification & Test Results

Commands run inside `research/pq-stark-rln/`:
- `cargo fmt --check`: pass
- `cargo clippy --all-targets -- -D warnings`: pass (0 warnings)
- `cargo test --release`: **20 passed, 0 failed** (3 unit tests in `src/hash.rs` and `src/air.rs` including the 5,000-cell random trace mutation check `every_sampled_cell_is_constrained` + 17 end-to-end positive/negative tests in `tests/rln.rs`)
- `cargo test --release --no-default-features`: **20 passed, 0 failed** (confirms zero BN254/wasmer dependency in the STARK crate)
- `forge test --root . --contracts evm -vv`: **2 passed, 0 failed** (`evm/WotsGas.t.sol` and `evm/SlashGas.t.sol`, matching the Rust `src/hash.rs` leaf test vector bit-for-bit)

Negative tests verified (`tests/rln.rs`, all malicious-prover tests run the real prover with `debug-assertions = false` and assert verifier rejection):
- Wrong root, wrong share `y` (every lane), wrong nullifier, changing any public input lane
- Out-of-range slots (`limit`, `limit + 1`, `0xffff`, `0x10000`, `0x10001`, `0x7f000000`)
- Inflated tier claim (`limit = 1024` against a tier-8 leaf)
- Non-member secret, wrong Merkle path bit, wrong Merkle sibling
- Bit-flips across head/tail/strided proof bytes, truncation, trailing byte (non-canonical), empty proof, oversized proof (`> 256 KiB`)
- Cross-profile proof replay (`PROVEN` proof submitted to `COMPACT` verifier)
- Non-canonical `limit` in withdrawal verification and `slash_is_valid`: `limit + p`, `0`, `2^16`, `2^17 - 1`, `p - 1`, `p`, `2^32 - 1`
- Withdrawal context bit-flip (all 32 bytes), wrong tier, wrong leaf, thief secret, tampered withdrawal bytes
- End-to-end double-spend recovery and slashing validity (plus non-recovery on distinct slots and identical-signal replays)

### 3.2 Measured Proving, Verification, Size, and Memory (Local Machine)

Hardware: `AMD EPYC-Rome Processor`, 16 hardware threads, Linux `6.8.0-100-generic`, Rust `1.98.0`, `--release`, 30 measured samples after 1 cold sample (`prove first`). Host had concurrent background CI load (`loadavg` ~10 to 12); `prove min` indicates unloaded floor.

#### Multi-threaded (`RAYON_NUM_THREADS` unset, 16 threads, 30 samples)

| System | Prove first | Prove min | Prove p50 | Prove p95 | Verify p50 | Verify p95 | Proof bytes, mean (min to max) | Isolated peak RSS (`VmHWM`) | Security bits (conjectured / proven) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Groth16, admission (as shipped) | 1,354 ms | 1,224.7 ms | 1,248.1 ms | 1,309.4 ms | in prove | in prove | 128 (128 to 128) | 712.6 MiB (`729,696 kB`) | none claimed (EF, 2026-12-06) |
| Groth16, admission (keys loaded) | 212 ms | 183.7 ms | 207.2 ms | 223.9 ms | 1.88 ms | 2.74 ms | 128 (128 to 128) | (shared above) | none claimed (EF, 2026-12-06) |
| Groth16, withdrawal (as shipped) | 289 ms | 251.4 ms | 273.7 ms | 291.1 ms | in prove | in prove | 288 (288 to 288) | (shared above) | none claimed (EF, 2026-12-06) |
| Groth16, withdrawal (keys loaded) | 13 ms | 11.6 ms | 13.0 ms | 16.7 ms | 1.52 ms | 1.81 ms | 128 (128 to 128) | (shared above) | none claimed (EF, 2026-12-06) |
| **STARK COMPACT, admission** | **164 ms** | **119.5 ms** | **137.0 ms** | **158.2 ms** | **5.27 ms** | **6.25 ms** | **71,863 (69,235 to 74,291)** | **38.8 MiB (`39,764 kB`)** | **128 / 73** |
| **STARK COMPACT, withdrawal** | **87 ms** | **56.3 ms** | **70.5 ms** | **85.6 ms** | **3.86 ms** | **5.98 ms** | **56,452 (53,663 to 58,304)** | (shared above) | **128 / 73** |
| **STARK PROVEN, admission** | **145 ms** | **146.5 ms** | **179.4 ms** | **243.4 ms** | **6.58 ms** | **8.75 ms** | **129,153 (125,971 to 132,403)** | **38.7 MiB (`39,664 kB`)** | **128 / 128** |
| **STARK PROVEN, withdrawal** | **90 ms** | **74.0 ms** | **108.7 ms** | **197.0 ms** | **5.15 ms** | **6.82 ms** | **99,630 (97,012 to 101,748)** | (shared above) | **128 / 128** |

#### Single-threaded (`RAYON_NUM_THREADS=1`, 30 samples)

| System | Prove first | Prove min | Prove p50 | Prove p95 | Verify p50 | Verify p95 | Proof bytes, mean (min to max) | Security bits (conjectured / proven) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Groth16, admission (as shipped) | 2,231 ms | 2,139.0 ms | 2,185.6 ms | 2,318.4 ms | in prove | in prove | 128 (128 to 128) | none claimed (EF, 2026-12-06) |
| Groth16, admission (keys loaded) | 526 ms | 514.1 ms | 531.9 ms | 578.0 ms | 1.94 ms | 2.74 ms | 128 (128 to 128) | none claimed (EF, 2026-12-06) |
| Groth16, withdrawal (as shipped) | 527 ms | 505.9 ms | 523.5 ms | 556.8 ms | in prove | in prove | 288 (288 to 288) | none claimed (EF, 2026-12-06) |
| Groth16, withdrawal (keys loaded) | 32 ms | 32.8 ms | 34.4 ms | 37.2 ms | 1.60 ms | 2.16 ms | 128 (128 to 128) | none claimed (EF, 2026-12-06) |
| **STARK COMPACT, admission** | **364 ms** | **337.0 ms** | **359.9 ms** | **439.5 ms** | **4.72 ms** | **6.54 ms** | **72,013 (69,459 to 75,251)** | **128 / 73** |
| **STARK COMPACT, withdrawal** | **110 ms** | **78.8 ms** | **107.6 ms** | **155.3 ms** | **3.70 ms** | **4.71 ms** | **55,935 (53,599 to 57,568)** | **128 / 73** |
| **STARK PROVEN, admission** | **380 ms** | **375.8 ms** | **613.4 ms** | **1,425.3 ms** | **6.16 ms** | **7.06 ms** | **129,443 (127,251 to 132,275)** | **128 / 128** |
| **STARK PROVEN, withdrawal** | **210 ms** | **108.4 ms** | **373.8 ms** | **1,613.9 ms** | **4.66 ms** | **5.76 ms** | **99,710 (97,332 to 102,356)** | **128 / 128** |

Note: single-thread verification is slightly faster than 16-thread verification (`4.72 ms` vs `5.27 ms` for `COMPACT`, `6.16 ms` vs `6.58 ms` for `PROVEN`) because Rayon work-stealing overhead outweighs parallelism on a 5 ms verifier. Production gateways should run STARK verification single-threaded per request inside the existing `Semaphore`-bounded blocking pool (`crates/shadenet-node/src/verify.rs`), letting concurrent admissions scale across cores linearly.

---

## 4. Wire Protocol, Tor Cell Impact, Gateway Throughput, and Embedded Targets

### 4.1 Tor Cell and Envelope Framing Impact

Each Tor v3 relay cell carries **498 bytes** of stream payload inside a **514-byte** cell frame.

| Wire format (largest proof observed) | Payload bytes | Tor relay cells | Wire cell bytes | Fits current 64 KiB `MAX_ENVELOPE`? |
| --- | --- | --- | --- | --- |
| Groth16 admission, JSON as today | 1,192 | 3 | 1,542 | Yes |
| STARK `COMPACT` admission, raw binary | 75,251 | 152 | 78,128 | **No (73.49 KiB, +9.5 KiB over cap)** |
| STARK `COMPACT` admission, base64 in JSON | 100,336 | 202 | 103,828 | **No (97.98 KiB, +34.0 KiB over cap)** |
| STARK `PROVEN` admission, raw binary | 132,403 | 266 | 136,724 | **No (129.30 KiB, +65.3 KiB over cap)** |
| STARK `PROVEN` admission, base64 in JSON | 176,540 | 355 | 182,470 | **No (172.40 KiB, +108.4 KiB over cap)** |

**Concrete wire changes (`docs/WIRE-SPEC.md`, `crates/shadenet-node/src/envelope.rs`):**

1. **Bump envelope protocol version (`v: 5`) and adopt binary proof attachment.**
   - Keep the newline-terminated JSON header small (capped at `<= 16 KiB`) carrying `{ v: 5, artifact, proofEncoding: "postcard-v1", proofBytes: <u32>, publicSignals, session, ... }` followed immediately by exactly `proofBytes` raw binary bytes, then early client stream data.
   - This saves **24.5 KiB (50 Tor cells)** on `COMPACT` and **43.1 KiB (89 Tor cells)** on `PROVEN` vs base64 JSON, and eliminates JSON-escaping and base64-decoding allocations on the node.
   - Enforce a hard pre-allocation cap per `artifact` (`<= 96 KiB` for `COMPACT`, `<= 160 KiB` for `PROVEN`, global ceiling `256 KiB`). Reject `proofBytes` outside `[min_bytes, max_bytes]` immediately after parsing the header, before reading the proof body.
2. **Pre-verify cheap metadata before reading or parsing the proof body.**
   - Because the JSON header arrives before the binary proof body, the node can validate `v`, `artifact`, `externalNullifier` freshness, `root` membership, `x` signal binding, `session` fields, and nullifier replay BEFORE spending CPU on `postcard` decoding or FRI verification. This preserves `crates/shadenet-node/src/verify.rs`'s "cheap checks first, crypto last" DoS defense.
3. **Amortize over the existing `session-v1` ticket book (`crates/shadenet-node/src/session.rs`).**
   - Today's `RESEARCH_V1` / `RESEARCH_V2` policies grant `tickets = 6` and `max_payload_bytes = 40 MiB` (`41,943,040` bytes) per initialized book, with subsequent ticket spends carrying only a tiny hash preimage (`spend_digest`, no ZK proof).
   - Over a 6-ticket book, a `COMPACT` proof amortizes to **12.2 KiB (~25 Tor cells) per tunnel**; a `PROVEN` proof amortizes to **21.5 KiB (~44 Tor cells) per tunnel**, or **0.18% to 0.32%** of the 40 MiB book budget.
   - Over a typical Tor hidden-service circuit (1 to 3 Mbps steady throughput, ~200 to 600 ms RTT), 73 to 129 KiB uploads in ~250 to 900 ms (typically 1 to 2 TCP/Tor SENDME windows, since Tor's stream window starts at 500 cells = 249,000 bytes = 243 KiB, meaning BOTH `COMPACT` and `PROVEN` fit completely inside the initial 500-cell stream window with zero extra SENDME round-trips!).
   - Keep `tickets = 6` and existing lifetime/concurrency caps initially; do NOT widen the ticket book without separate replay/revocation review.

### 4.2 Gateway Verification Throughput and Invalid-Proof DoS

- Single-thread verification runs at **4.72 ms p50** (`COMPACT`, ~212 verify/s/core) or **6.16 ms p50** (`PROVEN`, ~162 verify/s/core). On a 4-vCPU gateway, that is **~650 to 850 session admissions/sec** (~3,900 to 5,100 tunnels/sec at 6 tickets/book), far above Tor circuit capacity.
- Invalid-proof DoS: a malicious client can pass all cheap header checks (using a valid public `root` and fresh `externalNullifier`) and send random proof bytes. Two defenses bound this:
  1. `decode()` checks `MAX_PROOF_BYTES`, `postcard` syntax, `degree_bits`, and canonical re-encoding before FRI runs; most garbage fails in <100 microseconds.
  2. FRI PoW (`query_pow_bits` / `commit_pow_bits`) is checked early in `verify()` before full Merkle path hashing. Combined with the existing `Semaphore` (`available_parallelism`) and per-connection read deadline in `envelope.rs`, invalid-proof CPU load stays strictly bounded.
  3. **Zero trusted-setup binary bloat**: shipping `shadenet-rln` embeds `rln.wasm` + `rln_final.zkey` + `withdraw.wasm` + `withdraw_final.zkey` and requires `wasmer` + `ark-circom`, driving client RSS to **712.6 MiB**. The Plonky3 STARK prover/verifier needs **no `.zkey`, no `.wasm`, no Wasmer**, and peaks at **38.8 MiB RSS** (prover + verifier combined).

### 4.3 ESP32 Verifier Viability (Go / No-Go Gate)

We did not benchmark on physical ESP32 hardware in this repo (no ESP32 firmware source lives in `dmarzzz/shade-tree-node`). Based on the measured proof format and memory characteristics, ESP32 viability is a **hard Phase-1 hardware gate**:

- **RAM constraint:** An ESP32-S3 with 512 KiB internal SRAM (no PSRAM) cannot comfortably hold a ~129 KiB `PROVEN` proof buffer + `postcard`-deserialized `Vec` allocations (~200 to 300 KiB heap peak) + TLS/Tor networking buffers simultaneously. Even `COMPACT` (~73 KiB) is tight without PSRAM. An ESP32-S3 with **8 MiB PSRAM** can hold the proof and heap easily, provided the verifier is refactored to `no_std` / streaming deserialization (avoiding `p3-dft`'s prover buffers and `postcard` double-allocation).
- **CPU constraint:** At 240 MHz single-core Xtensa LX7 (no AVX2/NEON), Keccak-256 + KoalaBear `Ext5` FRI verification (~1,500 to 3,000 Keccak permutations + ~100k `F` ops) will take roughly **80 to 300 ms** per admission depending on hardware SHA/Keccak acceleration (ESP32 has hardware SHA-256, NOT hardware Keccak-256!).
  - **Actionable optimization if ESP32 is a mandatory verifier target:** switching the FRI PCS and transcript hash from Keccak-256 to **SHA-256** (or BLAKE3) unlocks ESP32 hardware SHA-256 acceleration while keeping EVM slashing/exit independent (since on-chain WOTS+ uses Keccak-256 independently of the off-chain admission STARK!).
- **Go / No-Go rule (per issue #476):** Benchmark a `no_std` verifier build on the actual target ESP32 board (with networking, concurrent sessions, watchdog, and invalid-proof flood) BEFORE locking the production admission hash/profile. If an un-PSRAM ESP32 cannot verify within watchdog and memory budgets, document the minimum hardware requirement (e.g., ESP32-S3 + PSRAM, or SHA-256 PCS) explicitly rather than silently offloading verification to a trusted proxy.

---

## 5. On-Chain EVM Verification Analysis (Withdrawal, Slashing, and Membership Tree)

### 5.1 Current BN254 Baseline (`StakedReputationSet.sol` + `WithdrawVerifier.sol`)

Measured via `forge test --gas-report` on `test/StakedReputationSet.t.sol` (real on-chain depth-20 BN254 Poseidon(2) tree, mock withdraw verifier) and `test/WithdrawVerifier.t.sol` (real `WithdrawVerifier` wrapping `WithdrawGroth16Verifier` + `PoseidonT3`):

| Current BN254 Operation | Measured Gas | Notes |
| --- | --- | --- |
| `WithdrawGroth16Verifier.verifyProof` | `195,613` | `ecPairing` precompile (`0x08`) |
| `WithdrawVerifier.verify` (Groth16 + `PoseidonT3` leaf check) | `202,720` median (`236,355` max) | Exposes `identityCommitment` in calldata |
| `StakedReputationSet.registerIdentity` | `1,317,674` | 20 BN254 Poseidon(2) tree hashes + storage writes |
| `StakedReputationSet.initiateExit` | `918,992` median (mock verifier) + `~203k` verify = **~1.12M** | Zeros leaf in on-chain tree |
| `StakedReputationSet.withdraw` | `90,964` median (mock verifier) + `~203k` verify = **~294k** | Pays bond to fresh `recipient` |
| `StakedReputationSet.slash` | `976,045` median | 2 BN254 Poseidon hashes + 20 tree hashes + burn/reward |

### 5.2 Measured PQ EVM Primitives (`evm/WotsGas.t.sol` and `evm/SlashGas.t.sol`)

| PQ EVM Operation | Measured Gas | Calldata | Notes |
| --- | --- | --- | --- |
| **WOTS+ exit/withdraw verify (`w=16`, Keccak-256, 67 chains)** | **`218,495` execution + `35,820` calldata = `254,315`** | **2,244 bytes** | Verified in `evm/WotsGas.t.sol` (`test_wots_gas`) |
| **PQ `slash` hash check (`leaf = H(H(secret), limit)`, 2 Poseidon2 width-24 KoalaBear perms)** | **`340,867`** | ~320 bytes | Verified bit-exact vs Rust `src/hash.rs` in `evm/SlashGas.t.sol` |
| **Depth-20 KoalaBear Poseidon2 width-24 tree path (20 perms, hashing only)** | **`3,413,434`** | n/a | ~170.7k gas/perm in Yul; 2.6x higher than current BN254 `registerIdentity` |

### 5.3 Comparing EVM Withdrawal Authorization Options

| Option | Gas (exec + calldata) | Security & Trust Properties | Verdict |
| --- | --- | --- | --- |
| **A. WOTS+ / 2-leaf (or 4-leaf) Merkle-OTS (`exitKeyRoot`) committed at registration** | **~255k gas** (`218.5k` exec + `35.8k` calldata + ~1k for 1 Merkle sibling) | Pure Keccak-256; 128-bit classical & PQ (second-preimage/target-collision resistant with per-key `seed` + chain/step tweak); zero trusted setup; zero elliptic curves; preserves fund-in / fund-out address unlinkability; completely decouples `identitySecret` from exit/withdraw! | **RECOMMENDED** |
| **B. Direct on-chain EVM STARK verifier (`WithdrawalAir`)** | **~6M to 15M+ gas** (55 to 97 KiB calldata = 0.9M to 1.6M gas alone + 29 to 58 FRI Merkle/Ext5 verifications) | Pure hash-based ZK, no extra registration field, but exceeds reasonable L1 transaction gas/cost by 25x to 60x. | Reject for L1 |
| **C. Recursive STARK-to-SNARK wrapper (Groth16/PLONK over BN254)** | ~250k to 350k gas | **DISQUALIFIED.** Reintroduces BN254 (classically broken per EF Dec 6, 2026 and non-PQ), directly violating issue #476. | Disqualified |
| **D. Optimistic commit-and-challenge withdrawal** | ~100k gas happy path; ~6M to 15M+ gas dispute path | Requires a withdrawer challenge bond, challenger liveness, longer exit delay, AND still requires implementing Option B on-chain for disputes. | Unnecessary given Option A |
| **E. Lattice SNARK / post-quantum signature precompile (e.g., Falcon / Dilithium / EIP)** | TBD (not yet live on Ethereum L1) | No L1 precompile exists today; Solidity lattice verification is >1M gas and far more complex to audit than 40 lines of Keccak-256 WOTS+. | Defer / re-evaluate if L1 adds PQ precompiles |

#### Why Option A (WOTS+ / Merkle-OTS) Works Without Sacrificing Anonymity

In `StakedReputationSet.sol`, `initiateExit(commitment, proof)` and `withdraw(commitment, recipient, proof)` **already reveal `commitment` (the member's leaf)** publicly on-chain so the contract can zero `commitment` in the Merkle tree and release its bond. Zero knowledge was only ever needed in `WithdrawVerifier` to avoid revealing `identitySecret` (which would let MEV searchers front-run `initiateExit` with `slash` and burn 90% of the member's bond!).

By registering `(idCommitment, exitKeyRoot, limit)` where `exitKeyRoot = keccak256(wotsPk_exit, wotsPk_withdraw)` (a 2-leaf Keccak Merkle tree of two independent WOTS+ public keys, or a 4-leaf tree, 1 exit + 3 withdrawal attempts, allowing 2 retries if a user needs to re-sign a withdrawal to a new recipient):
1. `registerIdentity(idCommitment, exitKeyRoot, limit)` requires `1 <= limit < 2^16` as an integer, computes `leaf = Poseidon2(Leaf, idCommitment, limit)` on-chain (preserving launch audit #113 item 2.1.4: tier is contract-derived, never self-declared!) and stores `m.exitKeyRoot = exitKeyRoot`.
2. `initiateExit(leaf, wotsSigExit, siblingPkWithdraw)` verifies `wotsSigExit` over `exitContext(chainId, contract, leaf, index)` against `wotsPk_exit` and `keccak256(wotsPk_exit, siblingPkWithdraw) == m.exitKeyRoot`, then marks slot 0 spent and starts `UNBONDING`.
3. `withdraw(leaf, recipient, wotsSigWithdraw, siblingPkExit)` verifies `wotsSigWithdraw` over `withdrawContext(chainId, contract, leaf, index, recipient)` against `wotsPk_withdraw`, then deletes `members[leaf]` and pays `recipient`.
4. **Security & anonymity preserved:**
   - Anyone (relayer, fresh wallet, gas station) can submit `initiateExit` and `withdraw` without linking `msg.sender` to the funding address (R1/R2 preserved).
   - `identitySecret` is NEVER touched during exit or withdrawal, so even a compromised/malformed exit call cannot leak `identitySecret` for slashing.
   - Unlike BN254 `WithdrawVerifier.sol`, the inner `idCommitment` is never re-exposed at exit/withdraw.
   - Context binding (`chainId`, `address(this)`, `leaf`, `index`, `recipient`) prevents cross-chain, cross-contract, and re-registration replays (#113 item 2.2.1).
   - **Important WOTS+ implementation note:** `evm/WotsGas.t.sol` is a gas harness, not a reviewed scheme. The production contract MUST use standard **WOTS+ (RFC 8391 / SPHINCS+)** randomization (bitmasks XORed per step or keyed tweakable hash `H(pkSeed || adrs || x)` with domain-separated 32-byte ADRS) and strict slot-spent tracking (each WOTS+ key is strictly one-time; never sign two different recipients with the same slot, which is why a 4-leaf OTS tree, 1 exit + 3 withdrawal attempts, gives 2 safe retries after the initial withdrawal if that tx is dropped/stuck).

### 5.4 Addressing the On-Chain Depth-20 Tree Gas Cost (`3.41M` gas)

Our Foundry benchmark (`evm/SlashGas.t.sol`) revealed a critical cost that would be easy to miss without measuring: width-24 KoalaBear Poseidon2 in EVM costs **~170.7k gas per permutation**, so updating a depth-20 on-chain tree costs **~3.41M gas** (hashing alone, before `SSTORE`s), compared to `1.32M` total for current BN254 `registerIdentity`.

Four concrete mitigations (in order of recommendation):

1. **Switch the membership tree + RLN hash from width-24 to width-16 KoalaBear Poseidon2 (`rate = 8`, `capacity = 8` via 2-to-1 compression mode or `t = 16` with 8-element digest):**
   - Width-16 cuts state size by 33% and external-layer work by ~40%, dropping EVM permutation cost from ~171k to **~95k to 110k gas** (depth-20 tree update ~1.9M to 2.2M gas, within reach of current `1.32M` on L1 and trivial on L2).
   - In the STARK AIR, width-16 also shrinks main trace width by 8 columns (~22% smaller trace commitment & slightly smaller proofs!).
2. **Deploy the PQ `StakedReputationSetV2` on an Ethereum L2 (e.g., Base / Arbitrum / Optimism) or keep L1 with batched root updates:**
   - On L2, `3.4M` execution gas costs pennies while preserving full `eth_getProof` light-client root verification (`ROOT_STORAGE_SLOT`).
   - On L1, if `StakedReputationSetV2` stays on mainnet, batching tree insertions/removals (`flushPendingTreeUpdates()`, updating shared upper internal nodes once for `N` registrations/exits) amortizes the upper ~14 tree levels across all actions in a batch.
3. **Alternative: Keccak-256 membership tree (with a Keccak AIR in Plonky3 `p3-keccak-air`):**
   - On EVM, 20 Keccak-256 hashes cost only **~2,000 gas** (1,700x cheaper than Poseidon2!).
   - Tradeoff: proving 20 Keccak-256 permutations inside a STARK increases trace height/width (each Keccak-f[1600] takes 24 rows x ~1,000+ columns in Plonky3's Keccak AIR, increasing proving time and proof size noticeably vs Poseidon2's 36 columns). Worth benchmarking only if L1 gas dominates over client/gateway proof size.

---

## 6. EF December 6, 2026 BN254 Threat Analysis: Asymmetric Urgency

The Ethereum Foundation's December 6, 2026 warning states BN254 must be treated as classically insecure. Critically, **soundness** and **zero-knowledge** fail asymmetrically under a BN254 curve/pairing break, and **withdrawal** and **admission** have different blast radii:

| Property / Surface | What breaks if BN254 discrete log / pairing is broken classically? | Urgency | Can node upgrade fix it alone? |
| --- | --- | --- | --- |
| **Withdrawal soundness (`WithdrawVerifier.sol`)** | **CATASTROPHIC (Direct Bond Theft).** An attacker who can forge BN254 Groth16 proofs (or extract the dev-setup toxic waste from `withdraw_final.zkey`!) can call `initiateExit(victimLeaf, forgedProof)` and `withdraw(victimLeaf, attackerAddr, forgedProof)` for **every staked member in `StakedReputationSet`**, draining all bonds permanently. | **P0 / Immediate** (before holding real mainnet value) | **NO.** `StakedReputationSet.withdrawVerifier` is `immutable`. Must deploy `StakedReputationSetV2` with PQ authorization and migrate/evacuate bonds. |
| **Admission soundness (`shadenet-node/src/verify.rs`)** | **HIGH (Sybil / Rate-Limit & Slashing Bypass).** An attacker can forge Groth16 admission proofs for arbitrary `(root, externalNullifier, x, y, nullifier)` without owning a staked leaf or matching `a1 = H(a0, extNull, msgId)`. They obtain unlimited free egress tickets and bogus `(x, y)` shares that cannot slash any real bond. | **P1 / High** | **YES** for admission proof backend once PQ leaves/roots exist (node + client upgrade, then retire BN254 artifact IDs). |
| **Past admission privacy (Zero-Knowledge)** | **LOW / Preserved.** Groth16 is perfectly zero-knowledge (simulated proofs are identically distributed to real proofs even against an unbounded adversary). Breaking BN254 does NOT de-anonymize past admission transcripts on its own. | Low | n/a |
| **Identity preimage / commitment privacy** | **BOUNDED BY POSEIDON, NOT BN254.** A BN254 pairing break does not invert `Poseidon(identitySecret)`. However, current `WithdrawVerifier.sol` exposes the inner `identityCommitment = Poseidon1(secret)` on-chain at exit/withdraw (allowing linkage if a user re-registers the same secret). Both our `WithdrawalAir` and Option A (`exitKeyRoot` WOTS+) eliminate this inner-commitment exposure. | Medium (architectural hygiene) | Fixed in V2 contract + client. |
| **Non-RLN crypto in ShadeNet** | **OUT OF SCOPE FOR #476 (Track Separately).** Directory/announce `ed25519` signatures (`docs/WIRE-SPEC.md`), Tor v3 `.onion` keys (curve25519/ed25519), operator `secp256k1` EIP-191 signatures, and Ethereum L1 consensus signatures remain classical ECC (safe against classical attackers today, vulnerable to future CRQCs). | Track separately | Separate issues required for full PQ transport/directory. |

### Reconciling Issues #6 and #113

- **Issue #6 (Trusted Setup Ceremony):** Superseded/closed for the PQ backend. Both Plonky3 FRI-STARKs and WOTS+ are completely **transparent** (zero ceremony, zero toxic waste). Do NOT invest in a BN254 Powers-of-Tau ceremony for mainnet; redirect that effort to auditing the PQ AIR + WOTS+ contract.
- **Issue #113 (Launch Audit Fixes):** Every invariant from #113 carries forward into the PQ design:
  - Canonical field elements (`< p`, rejecting aliased values and zero sentinel) checked on-chain and in wire decoding.
  - Contract-derived rate commitment leaf (`registerIdentity(idCommitment, exitKeyRoot, limit)`) so members cannot under-pay for a higher RLN tier.
  - Full context binding (`chainId`, `address(this)`, `leaf`, `index`, `action`, `recipient`) in both `WithdrawalAir` and WOTS+ exit/withdraw verification.
  - Exact canonical encoding check (`postcard` round-trip check + `degree_bits` check + pre-allocation length cap).

---

## 7. Phased Upstream PR Plan

Each PR is independently testable, keeps existing BN254 tests passing until the explicit cutover PR, and avoids a flag-day rewrite.

### Phase 0: Hardware & Parameter Lock (Decision Gate)
- **PR 0 (Research & Benchmarks):** Land this prototype (`research/pq-stark-rln/`) and `MIGRATION-DESIGN.md` as the engineering baseline.
- **Decision Gate 1 (ESP32):** Benchmark a `no_std` Plonky3 verifier on the physical ESP32 target (testing Keccak-256 vs SHA-256 PCS and PSRAM vs internal-SRAM memory footprint). Lock PCS hash (`Keccak-256` vs `SHA-256`), width (`16` vs `24` Poseidon2), and soundness target: `PROVEN` (128-bit classical, ~64-bit proven QROM) or an `Ext8` + wider-hash profile for 100-bit proven QROM (Section 2.3).
- **Decision Gate 2 (EVM Tree):** Decide between width-16 KoalaBear Poseidon2 on L2/L1 vs batched L1 tree updates vs Keccak-256 tree.

### Phase 1: Shared PQ RLN Crate & Golden Vectors
- **PR 1 (`crates/shadenet-rln-pq` + `testdata/pq-rln-vectors.json`):**
  - Promote the locked `hash`, `rln`, `air`, and `stark` modules from `research/pq-stark-rln/` into a workspace crate `crates/shadenet-rln-pq` with clean feature split (`verifier` feature with minimal deps for nodes/embedded; `prover` feature for clients).
  - Export deterministic cross-language golden vectors (Rust <-> Solidity <-> JS/WASM) for Poseidon2 digests, depth-20 Merkle roots, `external_nullifier`, `signal_hash`, `Ext8` Shamir share recovery, and canonical proof framing.

### Phase 2: On-Chain Contract V2 & Bond Migration Path (Highest Urgency)
- **PR 2 (`contracts/StakedReputationSetV2.sol`, `contracts/WotsExitVerifier.sol`, `contracts/Poseidon2KoalaBear.sol`):**
  - Implement audited RFC 8391 WOTS+ (4-leaf Merkle-OTS `exitKeyRoot` for `initiateExit` + up to 3 `withdraw` attempts, meaning 2 retries) and KoalaBear Poseidon2 slashing/tree verification.
  - Full Foundry unit, fuzz, invariant, and Rust-parity test suites (preserving all #113 invariants and R1 to R5 unbonding/slashing semantics).
  - Publish bond migration runbook: pause new registrations on V1 (or direct clients away via directory `caps.sets`), give existing V1 members a migration window to exit/withdraw cleanly and re-register on V2, and verify zero active V1 bonds before retiring V1.

### Phase 3: Wire Protocol v5 & Gateway Dual-Window Support
- **PR 3 (`crates/shadenet-proto`, `crates/shadenet-node`, `packages/node`):**
  - Implement envelope `v: 5` header + bounded binary proof framing (`envelope.rs`), artifact/backend version negotiation via signed `caps.artifacts` and `caps.sets` (`docs/WIRE-SPEC.md`), and single-threaded `Semaphore`-bounded STARK verification in `shadenet-node/src/verify.rs`.
  - Support a **time-bounded** dual-accept rollout window where gateways can advertise both a V2 PQ set/artifact and a legacy V1 BN254 set/artifact, with **strict non-downgrade**: a V2 PQ set MUST ONLY accept PQ STARK proofs (never BN254), and protected/production mode MUST refuse to start if any BN254 artifact ID is configured once the retirement date passes.

### Phase 4: Client Provers (Rust + JS/WASM) & Slashing Pipeline
- **PR 4 (`crates/shadenet-cli`, `packages/node/client`, `crates/shadenet-node/src/slash`):**
  - Wire `shadenet-rln-pq` into the Rust client (`--features live`) and compile a `wasm32` prover module for the JS client (replacing `snarkjs`/WASM circom + multi-hundred-MB zkeys with a ~200 KiB WASM prover and ~39 MiB RAM).
  - Update gateway double-spend detector & on-chain slasher to perform `Ext8` secret recovery and submit `StakedReputationSetV2.slash(leaf, secret[8], limit, receiver)`.
  - Run full adversarial, concurrency, soak, and real-Tor E2E suites (`test/real-tor-e2e.sh`) measuring end-to-end admission latency over real Tor circuits.

### Phase 5: Independent Audit, BN254 Retirement, and Cleanup
- **PR 5 (Cryptographic Review & Cutover):**
  - External cryptographic review of the AIR constraints (especially range-check soundness, periodic selector completeness, `Ext8` share arithmetic, and hiding FRI randomness) and WOTS+ contract.
  - Flip default protected mode to PQ-only, remove BN254 artifact IDs from `testdata/zk-artifacts.lock.json`, add a startup guardrail so rollback cannot silently re-enable BN254 in protected mode, and archive `circuits/rln/` + `ark-bn254` / `ark-circom` / `wasmer` dependencies.
  - Close #476 and reconcile #6 and roadmap docs.

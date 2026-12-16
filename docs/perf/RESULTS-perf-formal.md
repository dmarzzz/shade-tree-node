# Release benchmarks: proving, membership and node operations

At 1,024 leaves, warm envelope construction fell from 1.83 s to 165.44 ms. Of the **11.05×** total speedup, changing build settings gave **1.25×** and changing the implementation at those settings gave another **8.82×** on 8 pinned CPUs, including prover parallelism. Standalone verification was different: settings alone accounted for essentially all of its 1.47× gain. These are local operations, not network or admission throughput.

## Run provenance

| Capture | Source revision | Build | Stripped `shadenet-node` bytes |
|---|---|---|---:|
| [B: baseline](ABLATION-baseline.json) | `36d0032d2cd78951f85d8b133cc4b8d7208df990` | Size-optimized release | 4,395,544 |
| [P: profile only](ABLATION-profile.json) | `36d0032d2cd78951f85d8b133cc4b8d7208df990` | Baseline + release overrides and `asm` only | 4,645,736 |
| [A: after](ABLATION-after.json) | `9daafc1bbbec04b01d131fd955f90fe2551ad2e7` | Same settings + implementation and dependency changes | 4,730,600 |

The release default is `opt-level = "z"`, LTO, one codegen unit, `strip = true` and `panic = "abort"`. P and A set `opt-level = 3` for 15 packages including `shadenet-rln`, `shadenet-proto` and crypto dependencies, and enable `ark-ff/asm`. The settings cost **+250,192 bytes (+5.69%)**. A is **+335,056 bytes (+7.62%)** vs B, +84,864 vs P. These are verification-only node binaries, not clients embedding the prover. The `asm` feature alone does not imply use of ADX/BMI2 instructions: neither target feature was enabled by default. We do not separate individual package or assembly effects.

All three used the same harness at `985f4c6c456baf64e897ef937859add683e0ec10`, overlaid as untracked files on B and P. Only P has tracked edits (`Cargo.toml` and `crates/shadenet-rln/Cargo.toml`). B and P share `Cargo.lock` (`c685883ff03a…`); enabling `asm` required **no lock change**. A's lock (`3c5bb45fe2d2…`) adds RLN edges to `rayon` and `miniz_oxide`. The raw files include full SHA256 hashes of the binaries, manifests, harness and locks, including the common `testdata/zk-artifacts.lock.json` (`84899821f6d8…`). The older single-run [baseline](BASELINE-36d0032.json) and [after](RESULTS-perf-formal.json) are historical, not inputs to this table.

Runs started on 2026-12-16 between 00:35:30 and 00:47:18 UTC. AMD EPYC-Rome, Linux 6.8.0-100-generic x86_64, ext4 temporary storage, rustc 1.98.0 (`88d9e12ae`), Cargo 1.98.0 (`797e8a9bc`). Locked builds, no extra release profile environment variables, Rust flags or Rayon/Tokio thread overrides. All measurements used CPUs 2-9 of 16 (`taskset`), not exclusive CPU reservation. Each round ran all three builds sequentially, in each possible order once over six rounds. Values below are `uptime` one-minute loads before **RLN / node**. The runner waited for load below 2 for up to two minutes initially and ten seconds between arms. Load never fell below 2 at a recorded start (range 4.66 to 8.50). Other work on this shared host and the preceding measurements both contribute to load.

| Round | Order | Baseline | Profile only | After |
|---|---|---:|---:|---:|
| 1 | BPA | 5.57 / 5.62 | 5.24 / 5.72 | 5.66 / 6.00 |
| 2 | PAB | 4.66 / 5.61 | 5.55 / 5.19 | 5.07 / 5.06 |
| 3 | ABP | 5.34 / 5.79 | 5.58 / 7.07 | 5.45 / 5.50 |
| 4 | BAP | 6.72 / 7.67 | 7.97 / 8.50 | 8.15 / 8.46 |
| 5 | APB | 4.83 / 6.53 | 6.38 / 5.18 | 7.44 / 7.32 |
| 6 | PBA | 6.09 / 5.99 | 6.30 / 5.87 | 5.24 / 5.30 |

## All 34 operations

Each latency is the median of six process medians, in the unit beside the operation. **Settings = B/P; code = P/A; total = B/A.** Code includes feature and dependency changes, notably prover parallelism, and any interaction with the new settings. It is not the effect of changing code at the old profile. Ratios above 1 are faster. Ratios use unrounded times; columns multiply before rounding.

Brackets are paired percentile bootstrap 95% intervals. Resample six complete rounds with replacement, keeping all three arms together, recompute the three medians and their ratios for all 46,656 ordered draws, and take nearest-rank 2.5% and 97.5% quantiles. Six rounds give coarse intervals. These describe run variability, not per-call tails, cross-host variance or simultaneous coverage of 34 tests. Intervals spanning 1 leave the direction unclear. The raw JSON retains per-process iteration counts, warmups, means, minima, p95s and throughput.

| Operation | Baseline | Profile only | After | Settings × | Code × | Total × |
|---|---:|---:|---:|---:|---:|---:|
| `build_envelope.cold.1024` (ms) | 1842.65 [1809.65, 1875.82] | 1488.60 [1419.73, 1545.68] | 889.43 [877.78, 897.33] | 1.24 [1.19, 1.29] | 1.67 [1.59, 1.75] | 2.07 [2.04, 2.11] |
| `build_envelope.cold.64` (ms) | 1819.20 [1782.08, 1881.55] | 1421.34 [1364.17, 1462.58] | 898.07 [886.98, 924.04] | 1.28 [1.23, 1.35] | 1.58 [1.51, 1.63] | 2.03 [1.97, 2.05] |
| `build_envelope.warm.1024` (ms) | 1828.65 [1781.90, 1873.14] | 1458.37 [1417.97, 1475.48] | 165.44 [160.52, 175.41] | 1.25 [1.22, 1.31] | 8.82 [8.29, 9.15] | 11.05 [10.43, 11.43] |
| `build_envelope.warm.64` (ms) | 1767.31 [1732.27, 1792.29] | 1402.72 [1340.84, 1445.45] | 156.75 [155.02, 166.04] | 1.26 [1.23, 1.32] | 8.95 [8.50, 9.31] | 11.27 [10.69, 11.50] |
| `calculate_signal_hash` (µs) | 2.11 [2.10, 2.12] | 1.47 [1.47, 1.71] | 1.47 [1.47, 1.47] | 1.43 [1.23, 1.44] | 1.00 [1.00, 1.16] | 1.43 [1.43, 1.44] |
| `merkle.create_proof.4096` (ns) | 210.00 [201.00, 265.50] | 110.00 [110.00, 130.00] | 110.00 [110.00, 110.50] | 1.91 [1.62, 2.41] | 1.00 [1.00, 1.18] | 1.91 [1.83, 2.41] |
| `merkle.new.1024` (ms) | 60.51 [59.45, 62.06] | 46.66 [45.86, 46.81] | 4.97 [4.25, 6.56] | 1.30 [1.27, 1.33] | 9.38 [7.11, 11.00] | 12.16 [9.16, 14.00] |
| `merkle.new.4096` (ms) | 239.27 [236.35, 244.38] | 184.21 [180.15, 184.95] | 12.34 [11.02, 13.08] | 1.30 [1.28, 1.33] | 14.92 [14.11, 16.45] | 19.39 [18.20, 21.73] |
| `merkle.new.64` (ms) | 6.14 [5.52, 7.22] | 4.20 [4.09, 4.45] | 1.32 [1.30, 1.38] | 1.46 [1.32, 1.74] | 3.18 [3.04, 3.38] | 4.65 [4.13, 5.53] |
| `merkle.remove.1024` (µs) | 60609.67 [59728.12, 61766.83] | 45253.88 [44373.74, 48519.61] | 273.16 [266.29, 275.22] | 1.34 [1.23, 1.38] | 165.67 [161.23, 176.87] | 221.88 [217.73, 229.44] |
| `merkle.remove.4096` (µs) | 238854.12 [235401.33, 240941.76] | 184052.39 [177146.83, 190367.74] | 267.43 [264.99, 277.62] | 1.30 [1.26, 1.35] | 688.22 [662.95, 717.36] | 893.13 [856.17, 904.64] |
| `node.build_ticket_book.6` (µs) | 9.94 [9.52, 9.99] | 3.95 [3.94, 5.49] | 4.13 [4.11, 4.16] | 2.52 [1.79, 2.54] | 0.96 [0.95, 1.32] | 2.41 [2.31, 2.42] |
| `node.config_and_new` (ms) | 2.83 [2.79, 2.84] | 2.05 [1.99, 2.16] | 2.01 [1.97, 2.03] | 1.38 [1.32, 1.42] | 1.02 [1.00, 1.07] | 1.41 [1.38, 1.44] |
| `node.decode_bind_verify` (ms) | 3.01 [2.97, 3.32] | 2.19 [2.12, 2.22] | 2.12 [2.10, 2.17] | 1.37 [1.35, 1.51] | 1.03 [1.01, 1.05] | 1.41 [1.40, 1.58] |
| `node.parse_proof` (µs) | 244.12 [239.63, 292.69] | 163.36 [159.40, 220.98] | 154.74 [152.47, 159.95] | 1.49 [1.11, 1.66] | 1.06 [1.00, 1.44] | 1.58 [1.52, 1.85] |
| `node.session_signal_hash` (µs) | 3.64 [3.61, 3.65] | 2.52 [2.51, 3.38] | 2.54 [2.53, 2.54] | 1.44 [1.07, 1.45] | 0.99 [0.99, 1.33] | 1.43 [1.42, 1.44] |
| `node.sign_receipt` (µs) | 60.00 [59.84, 60.48] | 57.71 [57.22, 73.75] | 57.72 [57.18, 61.42] | 1.04 [0.82, 1.05] | 1.00 [0.99, 1.28] | 1.04 [0.97, 1.06] |
| `node.snapshot_flush_sim.1000` (ms) | 2.59 [2.41, 3.87] | 2.60 [2.51, 2.73] | 2.69 [2.50, 3.07] | 1.00 [0.91, 1.53] | 0.97 [0.83, 1.08] | 0.96 [0.87, 1.28] |
| `node.snapshot_flush_sim.10000` (ms) | 10.64 [10.17, 11.33] | 10.73 [10.36, 12.73] | 11.29 [10.58, 11.67] | 0.99 [0.83, 1.05] | 0.95 [0.89, 1.19] | 0.94 [0.87, 1.02] |
| `node.ticket_check_digest` (µs) | 2.78 [2.69, 2.79] | 1.27 [1.24, 1.74] | 1.29 [1.28, 1.30] | 2.18 [1.60, 2.23] | 0.99 [0.97, 1.36] | 2.16 [2.07, 2.18] |
| `node.verify_receipt` (ms) | 3.27 [3.25, 3.27] | 3.26 [3.25, 3.30] | 3.26 [3.24, 3.28] | 1.00 [0.99, 1.01] | 1.00 [1.00, 1.01] | 1.00 [0.99, 1.01] |
| `poseidon1` (µs) | 34.71 [34.55, 37.74] | 26.46 [26.25, 26.49] | 8.63 [8.59, 9.98] | 1.31 [1.31, 1.43] | 3.07 [2.65, 3.08] | 4.02 [3.47, 4.37] |
| `poseidon2` (µs) | 53.28 [53.06, 53.35] | 39.78 [39.33, 39.96] | 11.96 [11.95, 11.98] | 1.34 [1.33, 1.36] | 3.33 [3.29, 3.34] | 4.45 [4.44, 4.46] |
| `replay.reconstruct.1000` (ms) | 66.59 [65.64, 69.99] | 50.56 [50.04, 51.19] | 12.26 [12.03, 12.88] | 1.32 [1.29, 1.40] | 4.12 [3.89, 4.23] | 5.43 [5.36, 5.56] |
| `replay.reconstruct.10000` (ms) | 655.25 [650.46, 664.25] | 512.20 [499.45, 515.15] | 98.08 [93.73, 100.40] | 1.28 [1.27, 1.32] | 5.22 [5.03, 5.41] | 6.68 [6.51, 7.00] |
| `request_signal` (ns) | 130.00 [130.00, 130.00] | 120.00 [120.00, 125.50] | 120.00 [110.50, 130.00] | 1.08 [1.04, 1.08] | 1.00 [0.92, 1.13] | 1.08 [1.00, 1.18] |
| `service.atomic_write.4096_bytes` (µs) | 128.21 [125.29, 143.42] | 127.41 [123.89, 144.41] | 131.44 [116.04, 156.69] | 1.01 [0.90, 1.11] | 0.97 [0.80, 1.19] | 0.98 [0.81, 1.08] |
| `service.counter` (ns) | 431.00 [431.00, 440.50] | 446.00 [436.00, 451.50] | 446.00 [441.00, 451.00] | 0.97 [0.95, 1.01] | 1.00 [0.99, 1.00] | 0.97 [0.96, 1.00] |
| `service.observe` (ns) | 141.00 [141.00, 150.50] | 141.00 [140.50, 141.00] | 140.00 [140.00, 141.00] | 1.00 [1.00, 1.07] | 1.01 [1.00, 1.01] | 1.01 [1.00, 1.07] |
| `service.render` (µs) | 24.72 [24.64, 29.18] | 24.67 [24.46, 25.23] | 24.83 [24.62, 25.89] | 1.00 [0.98, 1.18] | 0.99 [0.95, 1.02] | 1.00 [0.95, 1.18] |
| `spend_digest` (ns) | 1858.50 [1763.00, 1863.00] | 691.00 [681.00, 932.00] | 701.50 [696.50, 702.00] | 2.69 [1.98, 2.74] | 0.99 [0.97, 1.33] | 2.65 [2.51, 2.67] |
| `ticket_book_digest.6` (µs) | 5.32 [5.19, 5.60] | 2.21 [2.04, 2.57] | 1.91 [1.91, 1.92] | 2.40 [2.06, 2.60] | 1.16 [1.07, 1.34] | 2.78 [2.71, 2.92] |
| `verify` (ms) | 2.79 [2.71, 2.83] | 1.90 [1.87, 2.02] | 1.90 [1.87, 1.92] | 1.47 [1.38, 1.49] | 1.00 [1.00, 1.05] | 1.47 [1.42, 1.50] |
| `verifying_key.parse` (ms) | 2.61 [2.59, 2.63] | 1.79 [1.73, 1.81] | 1.76 [1.73, 1.82] | 1.46 [1.43, 1.51] | 1.02 [0.97, 1.04] | 1.49 [1.44, 1.51] |

## Interpretation

- **Proving:** Each cold value measures the first call in a fresh process after fixture setup, not disk-cold startup. Each warm process median covers the next five calls. Both include prover self-verification. At 1,024 leaves the implementation accounts for 1.67× cold versus 8.82× warm, consistent with native witness generation and reuse of resident prover state. This test does not separate those changes.
- **Membership:** At 4,096 leaves, settings alone reduced removal from 238.85 ms to 184.05 ms. With path updates it took 267.43 µs (688.22× beyond settings, 893.13× overall). These are zero-in-place removals, excluding fixture construction. Building a 4,096-leaf tree gained 14.92× beyond settings; reconstructing 10,000 registrations gained 5.22× beyond settings.
- **Hashes and verification:** Poseidon1/2 gained 3.07×/3.33× beyond settings. In contrast, the `spend_digest` and six-ticket node book gains are consistent with settings alone. Decode/bind/verify gained 1.37× from settings and only 1.03× beyond that. This includes parsing and pairing, not queueing, policy, root lookup or admission. Standalone verification reuses a prepared key and parsed proof. Overlapping operations cannot be added.
- **Small or uncertain effects:** Receipt verification and service rendering stayed near 1×. The service counter took 15 ns longer in the after build. Nanosecond rows include timer overhead; repeated interval endpoints can reflect timer resolution. Neither snapshot simulation nor the atomic-write benchmark shows a clear gain.
- **Storage:** The snapshot rows replace pre-serialized data via temporary file, file sync, rename and directory sync. They exclude serialization and locking and do not exercise the `SpentSet` WAL. Do not infer durable admission performance from them.

## Outside the harness

Batch Groth16 verification is **library-only**. It is not wired into node admission and gets no credit here. Chain checkpoint reuse, asynchronous member reload, warm standby refresh, relay budget accounting and incremental JS state are also outside these measurements. See the [assurance matrix](../formal/ASSURANCE-MATRIX.md) for correctness evidence.

## Reproduce

From this checkout with locked artifacts and Rust 1.98.0, use fresh directories. Build the two examples separately as in `scripts/perf_bench.py`, then build the verification-only node separately so example dev-dependencies do not change its feature set. Save each executable before reusing the Cargo target. The frozen revisions deliberately predate subsequent changes to the node benchmark.

```sh
set -eu
base=36d0032d2cd78951f85d8b133cc4b8d7208df990
after=9daafc1bbbec04b01d131fd955f90fe2551ad2e7
harness=985f4c6c456baf64e897ef937859add683e0ec10
t=$(mktemp -d)
export CARGO_TARGET_DIR="$t/target"
for arm in baseline profile after; do
  rev=$base
  if [ "$arm" = after ]; then rev=$after; fi
  git worktree add --detach "$t/$arm" "$rev"
  (
    cd "$t/$arm"
    git restore --source="$harness" --worktree -- scripts/perf_bench.py \
      crates/shadenet-rln/examples/perf_bench.rs crates/shadenet-node/examples/node_perf_bench.rs
    if [ "$arm" = profile ]; then
      git restore --source="$after" --worktree -- Cargo.toml
      sed -i 's/^ark-ff = "0.5"$/ark-ff = { version = "0.5", features = ["asm"] }/' crates/shadenet-rln/Cargo.toml
    fi
    cargo build --locked --release -p shadenet-rln --features prove,embedded-artifacts --example perf_bench
    cp "$CARGO_TARGET_DIR/release/examples/perf_bench" .
    cargo build --locked --release -p shadenet-node --example node_perf_bench
    cp "$CARGO_TARGET_DIR/release/examples/node_perf_bench" .
    cargo build --locked --release -p shadenet-node --bin shadenet-node
    cp "$CARGO_TARGET_DIR/release/shadenet-node" .
    stat -c '%s' shadenet-node
  )
done
taskset -c 2-9 python3 -B scripts/perf_ablation.py "$t/data" --capture "$t"
# After reviewing the captures, remove only the disposable checkouts:
for arm in baseline profile after; do git worktree remove --force "$t/$arm"; done
```

To recompute the table from the checked-in captures without building or timing anything:

```sh
python3 -B scripts/perf_ablation.py docs/perf
```

## Durable admission (group commit)

Closes #502. Before this change an admission was acknowledged (tunnel opened, book opened, tally recorded, over-spend answered) from memory, and the spent-set journal was synced by a two-second timer, so a crash in that window reopened the nullifier budget. Now `node.rs` awaits `SpentSet::commit` after every admission that queued a journal change (and after a replay while changes are pending) before any of those steps, and refuses with `spent-unavailable` if the append or fsync fails. Concurrent admissions share one append and one fsync of the `.wal`: the first waiter leads a `flush_checked` on the blocking pool, later waiters queue on the leader lock and return without touching the disk if the leader's batch already captured their change. A flush that captured its batch before a change was queued never releases that change's waiter. Without a state file the barrier is a no-op.

### Method

`cargo run --locked --release -p shadenet-node --example node_perf_bench -- --spent [--window-us N]`, the real `SpentSet` on an ext4 temporary directory, canonical 76-digit decimal fields and a 32-character nonce. Five separate processes per configuration, each pinned with `taskset -c 2-9`, on a shared 16-CPU AMD EPYC-Rome host (rustc 1.98.0, Linux 6.8.0-100-generic). Each concurrent configuration runs about 4,000 admissions (`admitters` tasks on a default multi-thread Tokio runtime, each admitting then awaiting the barrier in a loop) and reports per-request latency percentiles (nearest rank), aggregate admissions per second over wall time and journal appends per admission (each append is one write plus one `fsync`). The tables give the median across the five processes; brackets give the range of the five per-process values. One-minute load during the zero-window runs was 4.0 to 5.7 and during the 1 ms runs 4.0 to 5.5. A raw Python `write`+`fsync` of 520 bytes on the same disk measured p50 0.71 ms, p95 1.05 ms.

### `SpentSet`-only results (shipped configuration: no coalescing window)

| Row | p50 (µs) | p95 (µs) | p99 (µs) | Admissions/s | fsyncs per admission |
|---|---:|---:|---:|---:|---:|
| `node.spent.admit_mem` (memory only) | 5.15 [4.98..6.35] | 8.43 | | | 0 |
| `node.spent.admit_commit.serial` | 838 [830..888] | 1,280 | | ≈1,030 (1/mean) | 1.000 |
| `node.spent.admit_commit.concurrent.1` | 866 [849..903] | 1,198 | 2,052 | 1,071 [1,019..1,117] | 1.000 |
| `node.spent.admit_commit.concurrent.4` | 1,018 [986..1,036] | 1,464 | 2,483 | 3,650 [3,572..3,750] | 0.250 |
| `node.spent.admit_commit.concurrent.16` | 1,296 [1,198..1,499] | 2,034 | 4,145 | 11,001 [10,096..12,621] | 0.063 |
| `node.spent.admit_commit.concurrent.64` | 2,439 [1,980..2,517] | 4,245 | 6,116 | 23,389 [14,126..30,250] | 0.016 |
| `node.spent.admit_commit.concurrent.128` | 3,099 [2,952..3,943] | 5,707 | 6,340 | 37,890 [28,639..38,268] | 0.008 |

| Recovery | Journal | Median (ms) | p95 (ms) |
|---|---|---:|---:|
| `node.spent.recover.1MiB` | 1,064,893 bytes, 2,000 frames | 13.9 [12.8..19.6] | 15.3 |
| `node.spent.recover.16MiB` | 16,809,894 bytes, 31,500 frames | 233.5 [230.0..242.8] | 247.6 |

The sampled median at 16 MiB was 233.5 ms, not a startup bound. The periodic timer checks this compaction threshold; continued appends or delayed or failed compaction can leave a larger journal. These samples predate the additional recovery file and directory syncs.

### Coalescing window

The same five-process runs with a 1 ms leader window (`--window-us 1000`) gave no fsync saving and were slower everywhere: serial 3,087 µs p50 (a Tokio 1 ms sleep costs about 2 ms), concurrency 4 at 3,254 µs and 1,182/s, 16 at 3,529 µs and 4,302/s, 128 at 5,533 µs and 20,816/s, with fsyncs per admission identical to the zero window (0.250, 0.063, 0.016, 0.008). Admissions arriving during an in-flight fsync batch together on the next flush, so `COALESCE_WINDOW` ships as zero (pure opportunistic batching).

### Cost and limits

- **Added latency per admission:** at queue depth 1 an admission now costs one append+fsync, about 0.84 ms median and 1.3 ms p95 on this disk, instead of about 5 µs. That is the price of the guarantee and it is dominated by the device's fsync latency; a slower disk or a network volume pays its own fsync time here.
- **`SpentSet` component throughput (not full node throughput):** one admitter is bounded at about 1,000 durable admissions per second. Group commit lifts the component to 3,650/s at 4 concurrent admitters and 37,900/s at 128, with one fsync per batch. Per-request latency grows with concurrency (3.1 ms p50 at 128) because a waiter that arrives during a flush waits for it and then for the next one, and the batch's serialization grows.
- **End to end (`scripts/lunarproxy_e2e.py`):** five interleaved before/after pairs at the same load (one-minute 5.9 to 7.3), swapping only the node binary (`9daafc1` versus this change): warm ticket p50 2.154 to 2.077 ms (-0.08), p95 3.256 to 3.194 ms; first proof CONNECT 1,366.8 to 1,400.3 ms (+33.5); CLI proof p50 203.0 to 213.2 ms (+10.2); rollover 1.74 to 1.40 ms; restart 207.1 to 206.8 ms. The sub-millisecond admission cost is inside run-to-run noise here: warm tickets do not admit a proof at all, and a proof-bearing CONNECT spends about 150 ms proving. The proof-CONNECT medians moved by +10 to +33 ms, larger than the barrier costs and inside the spread of the five runs (CLI p50 183 to 309 ms before, 188 to 219 ms after).
- **Fail closed, not exactly once:** a failed fsync refuses the request but keeps the change queued, so a later flush can still make it durable. The budget is then consumed without an acknowledgement, never acknowledged and reopened.

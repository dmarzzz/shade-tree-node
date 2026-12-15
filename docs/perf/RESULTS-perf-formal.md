# Release benchmarks: proving, membership and node operations

At 1,024 leaves, warm envelope construction fell from 1.805 s to 153 ms (11.793×). At 4,096 leaves, removal fell from 231 ms to 278 µs (832.944×). These are local operation medians, not end-to-end network speedups.

## Run provenance

| Capture | Git revision | UTC on 2026-12-15 | One-minute load samples |
|---|---|---|---|
| [Baseline](BASELINE-36d0032.json) | `36d0032d2cd78951f85d8b133cc4b8d7208df990` | 06:49:37 | 8.47, 8.06, 5.0 |
| [After](RESULTS-perf-formal.json) | `985f4c6c456baf64e897ef937859add683e0ec10` | 17:37:34 | 0.96, 2.35, 8.77 |

**Host load differed.** One-minute load at the start of proving and membership was 8.47 at baseline versus 0.96 after. This may inflate modest gains (1.4× to 2.2×), though the roughly 11×, 144× and 833× gains far exceed plausible load effects. During the after run's node section, load rose from 2.35 to 8.77.

Both runs report `tracked_changes: false`. This checks only tracked files (`git diff --name-only HEAD`). The three harness files were absent from Git at `36d0032` and overlaid as untracked files for the baseline capture. They were first committed in `ed7494c`.

Both runs report AMD EPYC-Rome Processor (16 available CPUs), Linux 6.8.0-100-generic x86_64, ext4 temporary storage, rustc 1.98.0 (88d9e12ae 2026-08-18), Cargo 1.98.0 (797e8a9bc 2026-08-05), locked release builds, no build overrides and no Rayon or Tokio thread overrides.

| Input | SHA256, identical in both captures |
|---|---|
| `scripts/perf_bench.py` | `c2c34c8d9ad4544226ef5c91b6155ef1595e67fe23da379454d4f6bd5c89f36d` |
| `crates/shadenet-rln/examples/perf_bench.rs` | `a15550e995068de310ac0dc55da2bc6357fc16e3a01fcbf0074a5162d99faedd` |
| `crates/shadenet-node/examples/node_perf_bench.rs` | `215b74aef9cc2962ccea3952a3e058224b1b3dbba5c10aa72e430a141cefd50f` |
| `testdata/zk-artifacts.lock.json` | `84899821f6d807974169799963af19b5bd92c5d572e0b16303cc0ae26db8d8fb` |

`Cargo.lock` changed with the native witness/prover dependencies (SHA256 prefixes `c685883ff03a` to `3c5bb45fe2d2`). The comparison includes dependency changes; it does not isolate their contribution.

## All 34 operations

Speedup is baseline median divided by after median, rounded once to three decimals. Below 1 means slower. Each p95 comes from its corresponding JSON capture. After throughput is the JSON `ops_per_sec` value: `1e6 / mean_us`, not `1e6 / median_us`.

| Operation | Baseline Median (µs) | After Median (µs) | Speedup | Baseline p95 (µs) | After p95 (µs) | After Ops/s (1/mean) |
|---|---:|---:|---:|---:|---:|---:|
| build_envelope.cold.1024 | 1878031.238 | 845660.069 | 2.221× | 1878031.238 | 845660.069 | 1.1825082401992897 |
| build_envelope.cold.64 | 1830587.105 | 853811.296 | 2.144× | 1830587.105 | 853811.296 | 1.1712189856059247 |
| build_envelope.warm.1024 | 1805029.37 | 153058.25 | 11.793× | 1879458.643 | 162010.257 | 6.511012754971112 |
| build_envelope.warm.64 | 1815747.422 | 156872.796 | 11.575× | 1886118.276 | 174134.279 | 6.223803497614751 |
| calculate_signal_hash | 2.114 | 0.792 | 2.669× | 2.144 | 0.802 | 1238060.3012124007 |
| merkle.create_proof.4096 | 0.201 | 0.11 | 1.827× | 0.22 | 0.22 | 8250573.208573315 |
| merkle.new.1024 | 59708.4455 | 4283.486999999999 | 13.939× | 62743.408 | 6857.905 | 212.11858506467527 |
| merkle.new.4096 | 235707.158 | 7607.655 | 30.983× | 256890.756 | 9993.999 | 125.59967722892546 |
| merkle.new.64 | 5670.7895 | 1413.268 | 4.013× | 7291.982 | 1685.576 | 678.6024697872607 |
| merkle.remove.1024 | 59347.519 | 411.83349999999996 | 144.106× | 68916.313 | 422.253 | 2430.6564109170504 |
| merkle.remove.4096 | 231327.383 | 277.72249999999997 | 832.944× | 236130.593 | 279.682 | 3627.7875466034657 |
| node.build_ticket_book.6 | 12.624 | 2.315 | 5.453× | 14.217 | 2.365 | 420630.1595020658 |
| node.config_and_new | 2785.891 | 1952.363 | 1.427× | 3051.271 | 2141.974 | 506.8653363874404 |
| node.decode_bind_verify | 3019.459 | 2119.636 | 1.425× | 3958.075 | 2859.399 | 454.8487021751947 |
| node.parse_proof | 243.238 | 152.4795 | 1.595× | 260.504 | 186.475 | 6298.635702909478 |
| node.session_signal_hash | 3.607 | 1.542 | 2.339× | 5.33 | 1.544 | 634279.2276027024 |
| node.sign_receipt | 59.984 | 57.42 | 1.045× | 78.179 | 76.876 | 16413.64863164501 |
| node.snapshot_flush_sim.1000 | 2620.2715 | 2146.3315000000002 | 1.221× | 2906.215 | 2477.812 | 458.8669487520642 |
| node.snapshot_flush_sim.10000 | 11343.864 | 11027.934 | 1.029× | 13175.936 | 18137.654 | 83.56022057040472 |
| node.ticket_check_digest | 2.595 | 0.732 | 3.545× | 3.507 | 0.891 | 1309055.2456657586 |
| node.verify_receipt | 3224.8154999999997 | 3241.054 | 0.995× | 3402.578 | 3434.482 | 306.19138287667175 |
| poseidon1 | 34.726 | 8.576 | 4.049× | 51.087 | 11.112 | 109913.6314072285 |
| poseidon2 | 52.981 | 12.554 | 4.220× | 71.444 | 16.852 | 75445.19492798163 |
| replay.reconstruct.1000 | 67146.1035 | 10451.5745 | 6.424× | 71123.22 | 12573.676 | 93.07958064930995 |
| replay.reconstruct.10000 | 643679.262 | 75294.5365 | 8.549× | 670822.993 | 83121.013 | 13.156983182961184 |
| request_signal | 0.13 | 0.05 | 2.600× | 0.131 | 0.17 | 15503323.137313923 |
| service.atomic_write.4096_bytes | 119.918 | 99.7345 | 1.202× | 325.539 | 173.851 | 9203.55389711605 |
| service.counter | 0.431 | 0.451 | 0.956× | 0.441 | 0.662 | 2045055.4342950745 |
| service.observe | 0.15 | 0.14 | 1.071× | 0.151 | 0.151 | 6725994.421460065 |
| service.render | 25.458 | 25.097 | 1.014× | 36.49 | 40.437 | 35654.3774465811 |
| spend_digest | 2.314 | 0.421 | 5.496× | 2.626 | 0.43 | 2335730.4156014863 |
| ticket_book_digest.6 | 5.621 | 0.992 | 5.666× | 7.954 | 1.011 | 991157.487590044 |
| verify | 2761.0585 | 1896.508 | 1.456× | 4037.164 | 2039.799 | 521.7006987857405 |
| verifying_key.parse | 2523.2709999999997 | 1776.5695 | 1.420× | 2624.459 | 2188.553 | 546.2974884388155 |

## Interpretation

- **Proving:** Native witness generation and a resident prover avoid repeated setup. Warm gains of 11.575× to 11.793× exceed cold gains of 2.144× to 2.221×. Each cold row has one observation, so its p95 is not a tail estimate.
- **Membership:** Construction improves from 4.013× at 64 leaves to 30.983× at 4,096. Updating only the affected path makes removal 144.106× faster at 1,024 and 832.944× at 4,096. The two after times do not establish that larger trees remove faster. Replay reconstruction improves 6.424× and 8.549× at 1,000 and 10,000 respectively.
- **Hashes and admission:** Poseidon1/2 improve 4.049×/4.220× and `calculate_signal_hash` 2.669×. Six-ticket book and spend digests improve 5.666× and 5.496×. Proof parsing improves 1.595×, decode/bind/verify 1.425× and configuration plus construction 1.427×. These overlapping measurements cannot be added.
- **Small or uncertain effects:** Receipt verification is slightly slower (0.995×), signing only 1.045× faster. Service render is nearly flat, counter 20 ns slower. `request_signal` saves 80 ns and `service.observe` 10 ns. Different host loads and timer noise limit inference at this scale. There are no independent run-level confidence intervals.
- **Storage:** Both `node.snapshot_flush_sim` sizes still write a pre-serialized snapshot to a temporary file and fsync. Neither measures the append-only `SpentSet` WAL. For `node.snapshot_flush_sim.10000`, p95 rose from 13.18 ms to 18.14 ms (0.726× baseline/after). Rising node-section load may have contributed. Neither these rows nor the atomic-write microbenchmark establish WAL durability or throughput.

## Outside the harness

Appending spends defers rewriting to bounded compaction and supports torn-tail recovery. Incremental chain sync reuses checkpoints with rollback on reorg. Batch Groth16 verification amortizes work, and non-blocking `MemberSet` reload keeps tree building off the reader path. Warm standby pre-refresh moves session setup ahead of demand; the relay uses lock-free atomic budget accounting. JS updates its Merkle state incrementally, with cross-runtime proof checks for compatibility. These mechanisms target latency or throughput but the table does not measure those deployment effects. See the [assurance matrix](../formal/ASSURANCE-MATRIX.md) for correctness evidence.

## Reproduce

From a clean checkout of the after revision with the locked artifacts available, use fresh output paths.

```sh
python3 scripts/perf_bench.py --out-json /tmp/release-after.json \
  --out-md /tmp/release-after.md --compare docs/perf/BASELINE-36d0032.json
```

For a new baseline, start at the root of a separate clean `36d0032` checkout with the locked artifacts available. Restore only the harness, leaving `Cargo.lock` and `zk-artifacts.lock.json` at baseline. Use fresh output paths and omit `--compare`:

```sh
git restore --source=985f4c6c456baf64e897ef937859add683e0ec10 --worktree -- scripts/perf_bench.py crates/shadenet-rln/examples/perf_bench.rs crates/shadenet-node/examples/node_perf_bench.rs
python3 scripts/perf_bench.py --out-json /tmp/release-baseline.json \
  --out-md /tmp/release-baseline.md
```

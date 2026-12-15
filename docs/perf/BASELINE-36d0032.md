# ShadeNet release benchmarks: 36d0032

- Revision: `36d0032d2cd78951f85d8b133cc4b8d7208df990` (tracked changes: False)
- Started: 2026-12-15T06:49:37+00:00 | Linux 6.8.0-100-generic x86_64 | rustc 1.98.0 (88d9e12ae 2026-08-18)
- CPU: AMD EPYC-Rome Processor, 16 physical cores, 16 logical, 16 available
- Temporary filesystem: ext4
- Host 1-minute load averages (before RLN, before node, after node): [8.47, 8.06, 5.0]

```sh
python3 scripts/perf_bench.py --out-json run.json --out-md run.md
# Add --compare <baseline.json> for baseline median / run median.
```

Use the same harness on both revisions. The JSON records the exact commands, harness hashes, lockfile hashes and build environment. The initial baseline runs the new examples against the indicated revision before committing the harness.

| Operation | Warmup | Calls | Min (us) | Median (us) | Mean (us) | p95 (us) | Ops/s |
|:---|---:|---:|---:|---:|---:|---:|---:|
| `build_envelope.cold.1024` | 0 | 1 | 1878031.238 | 1878031.2380 | 1878031.2380 | 1878031.238 | 0.532 |
| `build_envelope.cold.64` | 0 | 1 | 1830587.105 | 1830587.1050 | 1830587.1050 | 1830587.105 | 0.546 |
| `build_envelope.warm.1024` | 0 | 5 | 1742164.371 | 1805029.3700 | 1807075.1698 | 1879458.643 | 0.553 |
| `build_envelope.warm.64` | 0 | 5 | 1673341.631 | 1815747.4220 | 1797761.5624 | 1886118.276 | 0.556 |
| `calculate_signal_hash` | 100 | 10000 | 2.093 | 2.1140 | 2.1756 | 2.144 | 459635.056 |
| `merkle.create_proof.4096` | 100 | 10000 | 0.199 | 0.2010 | 0.2123 | 0.220 | 4710379.935 |
| `merkle.new.1024` | 1 | 10 | 58504.523 | 59708.4455 | 59999.7412 | 62743.408 | 16.667 |
| `merkle.new.4096` | 1 | 10 | 226099.394 | 235707.1580 | 238923.3262 | 256890.756 | 4.185 |
| `merkle.new.64` | 1 | 10 | 5533.278 | 5670.7895 | 6029.9674 | 7291.982 | 165.838 |
| `merkle.remove.1024` | 1 | 10 | 57610.222 | 59347.5190 | 61200.6450 | 68916.313 | 16.340 |
| `merkle.remove.4096` | 1 | 10 | 227333.390 | 231327.3830 | 231976.0087 | 236130.593 | 4.311 |
| `node.build_ticket_book.6` | 100 | 10000 | 9.849 | 12.6240 | 12.2289 | 14.217 | 81773.400 |
| `node.config_and_new` | 10 | 100 | 2703.500 | 2785.8910 | 2829.5273 | 3051.271 | 353.416 |
| `node.decode_bind_verify` | 5 | 50 | 2887.419 | 3019.4590 | 3164.1255 | 3958.075 | 316.043 |
| `node.parse_proof` | 5 | 50 | 235.067 | 243.2380 | 243.7706 | 260.504 | 4102.218 |
| `node.session_signal_hash` | 100 | 10000 | 3.536 | 3.6070 | 4.2535 | 5.330 | 235098.991 |
| `node.sign_receipt` | 100 | 1000 | 59.573 | 59.9840 | 63.7549 | 78.179 | 15685.066 |
| `node.snapshot_flush_sim.1000` | 2 | 20 | 2408.748 | 2620.2715 | 2626.5034 | 2906.215 | 380.734 |
| `node.snapshot_flush_sim.10000` | 2 | 20 | 10277.376 | 11343.8640 | 11656.0547 | 13175.936 | 85.792 |
| `node.ticket_check_digest` | 100 | 10000 | 2.554 | 2.5950 | 2.7674 | 3.507 | 361351.166 |
| `node.verify_receipt` | 100 | 1000 | 3166.540 | 3224.8155 | 3246.5813 | 3402.578 | 308.016 |
| `poseidon1` | 100 | 10000 | 34.076 | 34.7260 | 38.5946 | 51.087 | 25910.333 |
| `poseidon2` | 100 | 10000 | 52.259 | 52.9810 | 57.0633 | 71.444 | 17524.385 |
| `replay.reconstruct.1000` | 1 | 10 | 64864.693 | 67146.1035 | 67235.9297 | 71123.220 | 14.873 |
| `replay.reconstruct.10000` | 1 | 10 | 629681.416 | 643679.2620 | 647119.1835 | 670822.993 | 1.545 |
| `request_signal` | 100 | 10000 | 0.120 | 0.1300 | 0.1302 | 0.131 | 7682999.443 |
| `service.atomic_write.4096_bytes` | 5 | 50 | 58.592 | 119.9180 | 138.1529 | 325.539 | 7238.356 |
| `service.counter` | 100 | 10000 | 0.420 | 0.4310 | 0.4644 | 0.441 | 2153084.293 |
| `service.observe` | 100 | 10000 | 0.139 | 0.1500 | 0.1514 | 0.151 | 6604378.571 |
| `service.render` | 100 | 1000 | 24.988 | 25.4580 | 26.9051 | 36.490 | 37167.687 |
| `spend_digest` | 100 | 10000 | 1.813 | 2.3140 | 2.3078 | 2.626 | 433305.940 |
| `ticket_book_digest.6` | 100 | 10000 | 5.420 | 5.6210 | 6.5160 | 7.954 | 153469.309 |
| `verify` | 3 | 50 | 2634.077 | 2761.0585 | 2990.2420 | 4037.164 | 334.421 |
| `verifying_key.parse` | 3 | 50 | 2491.186 | 2523.2710 | 2538.7605 | 2624.459 | 393.893 |

## Scope

- Single-call wall time, nearest-rank p95, median of the middle pair for even counts. Ops/s is the reciprocal of mean latency, not concurrent capacity. Timer overhead is not subtracted. With fewer than 20 samples, p95 is the maximum.
- Each cold envelope is the first call in a distinct process, after fixture setup and embedded testnet artifact checks, not a disk-cold start. It warms the next five calls with the same input. One cold sample is descriptive only. Each call includes the prover self-check. Standalone verify reuses a prepared key and parsed proof.
- Tree sizes are leaf counts at depth 20. Each remove zeroes a different live leaf without timing reconstruction of the fixture. Replay uses ordered registrations; one operation processes the full log. Ticket books hold six tickets.
- Node configuration is isolated; no server, network or operator state is used. `node.decode_bind_verify` measures JSON decoding, target binding, field/proof parsing and pairing, not policy, root lookup, queueing or admission.
- `spent::SpentSet`, `session::Books` and `verify::Verifier` are crate-private at 36d0032. Snapshot simulations replace pre-serialized v1-shaped data via temporary file, file sync, rename and Unix directory sync. They exclude locking, serialization and async scheduling. They are **not** SpentSet or WAL measurements.
- Proposed S102 hook: feature-gated `shadenet_node::bench::Spent(Arc<SpentSet>)` wrapping `new(epoch_seconds, replay_window, path)`, `admit(nullifier, x, y, nonce)` and `async flush(&self)` with observable durability errors. Time unique admissions and dirty flushes separately, then reopen and check persistence before comparing WAL.

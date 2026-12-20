# Local CONNECT and session-ticket acceptance

From the workspace root, with Python 3.9+, the workspace Rust toolchain, native build dependencies, embedded proving artifacts and loopback sockets available:

```sh
python3 scripts/lunarproxy_e2e.py --json-out /tmp/lunarproxy.json
# Repeat against the same binaries:
python3 scripts/lunarproxy_e2e.py --skip-build
```

`--target-dir` overrides `CARGO_TARGET_DIR` (default `target`). The locked dev builds retain debug-only plain TCP and apply opt-level 3 to the workspace release package list. Allow about 10 GiB for a fresh build. The driver uses only the Python standard library and ephemeral files. The Rust example derives a deterministic test member; neither fixed test identity is suitable for deployment.

## What runs

* **CLI:** `shade-tree proxy --plain-tcp` connects to a real `shadenet-node`. Plain gateways have no onion identity to bind a book to, so each CONNECT requires a Groth16 proof. The suite checks health (204), JSON status, Prometheus counters, and missing and incorrect credentials (407).
* **SDK:** `lunarproxy_session_harness` supplies a `LoopbackOnionDialer` to `Client::with_transport` with `BlockingProver` and serves the same Rust proxy. Only the configured onion maps to the loopback node. The node uses `SHADE_TREE_SESSION_TICKETS=1` and a matching `SHADE_TREE_GW_IDENTITY`. `spawn_preopener` fills a six-ticket research-v1 book. After startup the harness stops the scheduler and awaits SDK `preopen_book()` refills directly because `session_books()` exposes only one book per gateway. At each of two boundaries the driver waits for a new successful refill and an SDK observation of two active tickets remaining before draining them. It then restarts the node without restarting the proxy.
* **Evidence:** Status reports `slotsUsed`, not live books; the example reports SDK `session_books()` changes separately. Proxy metrics count successful and failed tunnels, not proofs. The driver cross-checks the crash-safe `nextSlot` cursor against status and validates exact framing, sequence, checksums and Put counts (seven distinct before restart, nine distinct at completion) in the `.wal` beside `SHADE_TREE_SPENT_STATE_FILE` across restarts. A single tier-16 member and cursor span all runs.

Every tunnel sends 128 early bytes with CONNECT and the remainder after acceptance, checking the complete 16 KiB binary echo. Concurrent clients use independent CONNECT sockets, not HTTP/2 stream multiplexing. No external Tor circuit is built. Isolation checks cover the SDK's dial groups, not actual Arti circuit selection, anonymity or Internet latency.

## Observed local run

22/22 echoes matched, zero failed tunnels, nine durable proofs. Setup measures socket creation through the end of the CONNECT response headers, not payload transfer. Percentiles use nearest rank; these are small acceptance samples, not capacity estimates.

| Scenario | Result | Setup or observation |
| --- | --- | --- |
| CLI endpoints, auth, serial and concurrent proofs | Pass | First 1323.765 ms; four setups p50/p95 174.228/1323.765 ms |
| Startup pre-open | Pass | 6326.155 ms from readiness, including the five-second scheduler delay; one slot before traffic |
| Warm spends | Pass | 13 setups p50/p95 1.777/2.533 ms; three book proofs including refills |
| Three concurrent spends (subset) | Pass | p50/p95 1.777/2.533 ms |
| Warm rollover | Pass | First spend on standby 1.199 ms; two boundaries crossed |
| Book isolation | Pass | Three distinct groups, each shared by its initialization and all its spends |
| Node restart | Pass | `session-unknown`, fresh book and successful CONNECT in 153.991 ms after node readiness; next spend also succeeded |
| Per-tunnel mode | Pass | Four distinct groups for initialization and three spends |
| Persistence and shutdown | Pass | Nine distinct WAL nullifiers, all children reaped and echo server joined |

The CLI advanced the cursor from 0 to 4 for four tunnels. The long-lived SDK proxy advanced it from 4 to 8 for 15 tunnels including recovery. Strict isolation advanced it from 8 to 9 for three more. The warm median was about 98 times faster than the proof-bearing median on this host.

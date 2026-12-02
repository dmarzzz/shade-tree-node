# `shadenet-rln`

Rust RLN proving, verification, and Merkle-tree parity for Shade Tree.

This crate consumes the repository's Circom artifacts directly and produces
proofs that the JavaScript reference accepts. It is excluded from the Rust
workspace's `default-members` because its `ark-circom` and Wasmer dependency
tree is heavy. It is included when the distributable client is built with the
`live` feature:

```sh
cargo build -p shadenet-cli --features live
```

That live client combines this crate's prover and native tree with embedded
Arti Tor transport. The default client build keeps only deterministic
directory, selection, and receipt functions.

## Cost per proof

`build_envelope` keeps the parsed proving key, the constraint matrices, the compiled
`rln.wasm` and the parsed verifying key resident after the first proof, and reuses
them for every later proof over the same artifact bytes. The embedded set is loaded
once per process. A `circuits_dir` set is keyed by the sha256 of its three files,
which are read on every call, so a file changed on disk is loaded again rather than
served stale. Each proof still gets its own wasmer store and witness instance.
`release_resident_artifacts()` drops the set; `resident_artifact_loads()` counts loads.

Before this, every proof loaded all three artifacts again, and the load cost more
than the proof. `examples/prove_bench.rs` measures both behaviours from one binary
(`PROVE_BENCH_RELOAD=1` drops the set before every proof, which is the old path):

```sh
cargo build --release -p shadenet-rln --features embedded-artifacts --example prove_bench
RAYON_NUM_THREADS=4 target/release/examples/prove_bench 16 20
RAYON_NUM_THREADS=4 PROVE_BENCH_RELOAD=1 target/release/examples/prove_bench 16 20
```

For an arm64 phone, cross-build the same example for `aarch64-unknown-linux-musl`
with `cargo zigbuild` (the route `release.yml` uses for that target), push it with
`adb push` to `/data/local/tmp`, and run it from `adb shell`.

Measured with that example, release profile as shipped (`opt-level = "z"`, LTO),
group of 20, 3 processes per cell, 1 load-or-first proof and 15 warm proofs per
process, every proof verified in process. Warm median over the 45 warm proofs, and
peak RSS (`VmHWM`) median over the 3 processes:

| machine | threads | warm, load per proof | warm, resident | peak RSS, load per proof | peak RSS, resident |
|---|---|---|---|---|---|
| x86_64 server, AMD EPYC-Rome, shared host | 1 | 3.64 s | 0.73 s | 110 MiB | 73 MiB |
| x86_64 server, AMD EPYC-Rome, shared host | 4 | 2.07 s | 0.29 s | 246 MiB | 90 MiB |
| Pixel 10 Pro XL, Tensor G5, GrapheneOS, `adb shell` | 1 | 3.89 s | 1.75 s | 311 MiB | 105 MiB |
| Pixel 10 Pro XL, Tensor G5, GrapheneOS, `adb shell` | 4 | 2.28 s | 0.60 s | 343 MiB | 121 MiB |

The first proof in a process still pays the load: 2.5 to 3.7 s on both machines.
Peak memory falls rather than rises. The likely reason is that the old path built
a fresh copy of the key on every proof while the allocator still held pages from
the previous one; that reading was not tested separately.

What these numbers do not cover:

- The phone ran the binary as the Android `shell` user, on a charger, screen on.
  An app process gets a different scheduler and memory budget. Core placement was
  not controlled: `RAYON_NUM_THREADS=1` does not pin a core on a big.LITTLE SoC.
- Battery temperature stayed between 25.8 and 29.7 C across the phone run, so no
  throttling was seen, but a longer run was not tried.
- A 1 GB class device (a small board or an older phone) was not measured. On such
  a device the resident set (about 100 MiB at 1 thread here) is held for the life
  of the process; `release_resident_artifacts()` is the escape hatch.
- Only the proof is timed. Tor circuit and onion round trips are not part of it.
- The x86 host was shared with other work (load average about 20 on 16 vCPUs).
- The optimised harness used for earlier measurements (opt-level 3, no LTO) is
  faster than the shipped profile on both machines; the table uses the shipped one.

## Interoperability guarantees

The test harnesses establish that:

- Rust and JavaScript derive the same v4 request signal.
- Public signals use the same `[y, root, nullifier, x, externalNullifier]`
  order and values.
- Rust proofs verify with the checked-in `verification_key.json` and are
  accepted by `packages/node/lib/rln.mjs:verifyEnvelope`.
- Two Rust shares for one reused slot reconstruct the same `identitySecret`
  in JavaScript.
- The native depth-20 Poseidon tree produces the same roots and paths as the
  nested Semaphore-v3 group used by `rlnjs`.

Run the complete cross-language suite from the repository root:

```sh
bash crates/shadenet-rln/interop/run.sh
bash crates/shadenet-rln/interop/tree-run.sh
```

The harness requires the root npm dependencies and a Rust toolchain.

## Why `ark-circom`

The upstream Zerokit `rln` crate consumes its own `arkzkey` resources and does
not read this repository's snarkjs `.zkey` directly. `ark-circom` reads the
checked-in `rln_final.zkey` and `rln.wasm`, calculates the matching witness,
and lets `ark-groth16` emit a proof in the shape expected by the JavaScript
verifier. This avoids mixing a proving key and witness graph from different
artifact sets.

## Layout

- `src/lib.rs` — public crate surface.
- `src/prover.rs` — witness calculation and Groth16 proving, resident artifacts.
- `examples/prove_bench.rs` — time `build_envelope` per proof, resident or reloaded.
- `src/tree.rs` — native depth-20 Poseidon membership tree.
- `src/artifacts.rs` — embedded artifact lock and identifiers.
- `src/main.rs` — interoperability probe.
- `src/bin/tree.rs` — root/path helper used by the harness.
- `interop/` — JavaScript/Rust fixtures and end-to-end checks.

## Artifact warning

The bundled artifacts came from an untrusted testnet ceremony. Embedding and
hash-locking them prevents accidental drift; it does not establish production
provenance. Review [`../../circuits/rln/ARTIFACTS.md`](../../circuits/rln/ARTIFACTS.md)
and [`../../SECURITY.md`](../../SECURITY.md) before operating the live client.

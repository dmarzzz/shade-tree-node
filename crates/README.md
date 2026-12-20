# ShadeNet for Rust

The Rust workspace holds the `shadenet` SDK, the `shadenet` command-line
binary built on it, and the trust-critical protocol code behind both.

> Research preview. The proof keys come from the RLN trusted setup ceremony that
> Privacy & Scaling Explorations (PSE) ran in 2023, adopted and re-verified by this
> project, not run by it. See the [research preview statement](../SECURITY.md#status)
> for what that means and [`../circuits/rln/ARTIFACTS.md`](../circuits/rln/ARTIFACTS.md)
> for the artifacts.

The protocol spec, [`../docs/WIRE-SPEC.md`](../docs/WIRE-SPEC.md) and the golden
vectors in [`../testdata/vectors.json`](../testdata/vectors.json) are the
reference. The Rust SDK and the JavaScript SDK both test against them
([ADR 0010](../docs/adr/0010-two-sdks-one-spec.md)).

## Workspace

```text
crates/
├── shadenet/         THE RUST SDK: Client, config, status, connect, fetch, the local proxy
├── shadenet-cli/     the `shadenet` binary (also installed as `shade-tree` for one minor release)
├── shadenet-elder/   the `shadenet-elder` binary: the Elder Tree, the live node directory behind an onion (ADR 0015)
├── shadenet-node/    the `shadenet-node` binary: the egress node, its heartbeat and Tor supervisor (ADR 0014)
├── shadenet-proto/   canonical bytes, signatures, selection, receipts (no I/O)
├── shadenet-rln/     RLN proving (`prove` feature), verification, and artifact bindings
└── shadenet-service/ what the service binaries share: Tor HTTP, JSON-RPC, metrics, the onion identity, logging
```

A service binary (`shadenet-node`, `shadenet-elder`) has one entrypoint and keeps its modules private; `shadenet-service` is where the `pub`
items both need live, so no binary depends on another.

`shadenet-proto` owns every deterministic security decision and has no I/O or
JSON serializer dependency. The SDK parses untrusted input into local structures
and hands them to it. The CLI is a thin clap shell over the SDK.

## The SDK

```rust
use std::sync::Arc;

let config = shadenet::Config::builder()
    .identity_file("identity.json")      // from `shadenet init`
    .build()?;                           // bundled Sepolia network by default
let client = Arc::new(shadenet::Client::new(config)?);
client.spawn_canopy_refresh();           // keep the signed canopy fresh in the background

let status = client.status().await;      // admitted? finalized? tunnels left? resets when?
let page = client.fetch(shadenet::FetchRequest::get("https://example.com/")).await?;
let tunnel = client.connect("example.com:443").await?;   // raw stream; speak TLS over it

// The same proxy the CLI runs:
let proxy = shadenet::ProxyConfig::new("127.0.0.1:8118", token);
let listener = shadenet::proxy::bind(&proxy).await?;
shadenet::proxy::serve(client, listener, proxy).await?;
```

One `Client` serves many tunnels. It keeps the verified canopy in memory (with a
last-known-good copy on disk and a rollback floor), reuses the member set for 30
seconds instead of replaying chain logs per tunnel, remembers node health, and
shares one embedded Arti bootstrap and one bounded prover across tunnels.

Every failure is a typed `shadenet::Error` with a stable code, exit code and
HTTP status:

| Code | HTTP | Exit | Meaning |
|---|---|---|---|
| `not_admitted` | 403 | 2 | The leaf is not in the admission set |
| `not_finalized` | 403 | 2 | Registered, but the block is not final yet |
| `port_not_allowed` | 403 | 2 | No node egresses to this port (nodes serve 443) |
| `budget_exhausted` | 429 | 4 | This epoch's tunnels are used up; `Retry-After` says when it resets |
| `no_eligible_node` | 503 | 2 | No node fits the admission, rate or capability policy |
| `canopy` | 503 | 2 | The signed canopy is unavailable and no last-known-good copy exists |
| `rpc` | 503 | 2 | Member discovery over JSON-RPC failed |
| `transport` | 503 | 3 | Every candidate failed at the Tor or TCP level |
| `node_refused` | 502 | 1 | A node answered and refused |
| `config`, `artifact`, `slot_state`, `prove`, `internal` | 500 | 2–3 | Local problems; nothing was sent |

Without the default `live` feature the crate is the deterministic half only:
network profiles, canopy verification and caching, selection filters and the
health cache. The fast default CLI build links it that way.

The crate is not on crates.io yet (`publish = false`): its embedded circuit
artifacts and network record are read from the repository at build time. Use a
Git or path dependency.

## Build and test

```sh
cargo build --release -p shadenet-cli                   # deterministic commands only
cargo build --release -p shadenet-cli --features live   # the full client
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
bash shadenet-rln/interop/proxy-concurrency-run.sh      # 8 tunnels at once through the real Rust node
```

The binaries are `target/release/shadenet` and `target/release/shade-tree`.
Release binaries and checksums are attached to tagged GitHub releases; see
[`INSTALL.md`](INSTALL.md).

## Commands

```text
shadenet init                  # identity, proxy token, config file; then what is left to do
shadenet status [--json]       # admission, budget, canopy; --wait polls until ready
shadenet doctor [--json]       # every local problem at once
shadenet proxy                 # the local HTTP CONNECT proxy for agents and SearXNG
shadenet run -- <agent>        # run a command through that proxy
shadenet mcp                   # MCP tools shadenet_fetch, shadenet_fetch_fallback, shadenet_status, shadenet_search
shadenet fetch <https-url>     # one request through ShadeNet
shadenet register-member …     # stake an identity commitment on chain
shadenet member-status …       # read bond and exit state
shadenet exit-member …         # local ZK exit authorization
shadenet withdraw-member …     # private refund to a recipient
shadenet egress …              # one tunnel, for scripts and debugging
shadenet enroll | identity | proxy-token | leaves | migrate-state
shadenet verify-directory | fetch-directory | select | verify-receipt
```

`shadenet <command> --help` documents each one. Global flags: `--network
<name|deployment.json>` selects a network record (so a staging canopy needs no
new binary), `--config`, `--log-level`, `--log-format json`.

Configuration is read in this order: flags, then `SHADENET_*` environment
variables, then the selected network's `config.toml`, then the network record.
`SHADE_TREE_*` names still work for one minor release; setting both names of one
variable to different values is an error. `shadenet run` removes every
variable under either prefix from the child's environment.

### Local state and upgrades

Sepolia always keeps `config.toml`, `identity.json`, `proxy-token`, `funding.key` and
`registrations.json` in `$XDG_CONFIG_HOME/shadenet` (default `~/.config/shadenet`). Its
canopy and health caches use `$XDG_CACHE_HOME/shadenet` (default `~/.cache/shadenet`).
Only non-default networks add `networks/<key>/` to each root. A manual `networks/sepolia/`
directory does not change these paths. If the flat config selects a non-default network,
managed commands refuse its default paths for both Sepolia and that network. `version`
and offline verification still work. To upgrade a flat non-default `init` installation:

1. Stop clients, back up the flat files privately and verify they all belong to the
   selected deployment. Unset network and config overrides.
2. Run `shadenet migrate-state` (live build). Under the registration lock it moves the
   identity, proxy token, funding key and matching ledger when present, then `config.toml`.
   It expects the absolute deployment path and relative filenames written by `init` and
   refuses an existing destination. If interrupted, keep the partial destination and the
   remaining flat files. Compare both with your backup and verify the destination pin.
   Finish the move by hand without overwriting files, keeping `config.toml` until last.
   Restoring the flat files alone will not let you retry with an existing destination.
3. Run `shadenet --network network/sepolia-staging/deployment.json doctor --offline`
   with your original record. Continue passing that record, or set `SHADENET_NETWORK`
   to it, to select the network.

`staking-target.json` pins the chain and contract in each managed non-default config
and cache directory. Use a new network name for another deployment. A record named
`sepolia` must match the bundled pair. Non-default funding keys stay in the network
config directory even with an external identity. Overrides still allow the default wallet
when the resolved chain id and contract match the selected profile. If either differs,
pass `--key-file`, `SHADENET_REGISTER_KEY` or `--funding-key` explicitly. The automatic
development signer remains available on a loopback RPC reporting chain id 31337.

Do not move or reset the shared slot cursor. If you tested an unreleased build with namespaced cursors, stop all
clients and wait for a new protocol epoch before switching back to the shared cursor.

`shadenet register-member` takes a config-root `.registration.lock` and records the
commitment in `registrations.json` before broadcasting. A failed or abandoned attempt
can therefore block other networks. To clear a stale reservation, stop all registration
processes, verify on the recorded chain and contract that the commitment was never
registered and no pending transaction can still register it, back up the ledger privately,
and remove only the matching entry from its `registrations` array. If uncertain, keep the reservation and identity. Never delete slot cursors to clear a reservation.
A shared cursor without a matching target reservation is accepted only for Sepolia with no
other managed network state. With other network directories but no Sepolia ledger, registration
can only recover an already active leaf on the bundled contract. Otherwise check each
relevant chain with `shadenet member-status` before considering a fresh identity. Keep the identity for any live bond. There is no force
flag: restore a verified target ledger from backup, not a fabricated reservation. The guard scans managed local state, not arbitrary external
`--identity` or `--config` locations, and does not cover JS `group/register-onchain.mjs`.

## Safety notes

- RLN slot state lives in `…/shade-tree/rln-slots/<identity-commitment>.json`, shared with the
  JavaScript client. The directory keeps that name through the rename: a fresh
  directory mid-epoch would reuse a nullifier and get the member slashed.
- The slot file is written and fsynced before a proof is built, so a crash burns
  a slot rather than reusing one. A lock left by a dead process is recovered.
- The proxy binds loopback only unless `--allow-non-loopback` is given, and it
  always requires the token.
- `--plain-tcp` (no Tor) exists only in debug builds, for test harnesses.
- Identity secrets are never accepted on the command line and are zeroized in
  memory after use.
- `shadenet init --passphrase` (or `shadenet identity-lock` later) encrypts the
  identity secret with a scrypt-derived key and XChaCha20-Poly1305. The public
  leaf and tier stay readable, so `status` and the stake page need no passphrase;
  `register-member --identity`, tunnels, exit and withdraw do. Services read it from
  `SHADENET_PASSPHRASE_FILE`; interactive use prompts without echo.

## Protocol changes

ShadeNet speaks protocol v4. Signed, hashed and proved strings keep their
"Shade Tree" spelling until a versioned v5; `test/wire-freeze.selftest.mjs`
pins them. See [`../docs/MIGRATING-TO-SHADE-TREE.md`](../docs/history/MIGRATING-TO-SHADE-TREE.md)
for the v3 to v4 boundary.

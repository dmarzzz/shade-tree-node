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

### Conversation isolation (zkAPI transport, #441 Track A)

When session tickets are enabled, ordinary `Client::connect` calls may spend from the
same book at a node. Use one `IsolatedClient` handle per conversation to keep their
books and Tor isolation groups separate while sharing the client and its proof budget:

```rust
// `client` is the Arc<Client> above. Keep these handles for the conversations' lifetimes.
let conversation_a = client.isolated();
let conversation_b = client.isolated();
let a_worker = conversation_a.clone(); // clones share A's books, not B's

let a = a_worker.connect("example.com:443").await?;
let b = conversation_b.connect("example.com:443").await?;
// Speak TLS over each tunnel. The same node may serve both, but never in the same book.
let available = conversation_a.budget_snapshot(); // shared proof slots, only A's tickets
```

A handle offers `connect`, `preopen_book`, `budget_snapshot` and `session_books`.
`connect` honors the parent's budget queue and retry policy. Preopening is scoped to
that handle and retains the same shared last-proof-slot reserve as the ordinary client.
The parent client's ordinary connect, fetch, proxy and preopen paths stay in a separate
default context; they do not borrow a conversation's tickets. Parent budget, book and
plan views describe that default context, not the sum of all contexts. Proof slots,
queue counters, metrics, member discovery, node health, session-support refusal memory,
retry failure attribution, the bounded prover and embedded Arti bootstrap are shared.
Book initialization is serialized client-wide, so one conversation's book opening can delay
another's. A concurrent transport failure can also influence the node avoided on a retry;
the retry's budget checks and book pool remain context-scoped. Creating handles cannot
multiply the member's proof allowance.
With session tickets off, each connection already has a fresh Tor isolation group;
`circuit_per_tunnel` also continues to apply inside an isolated handle.

The caller authenticates its users, maps their isolation keys to handles, caps the number
of retained handles, and drops idle ones. No key string enters the SDK or the wire.
Dropping the last clone discards its unused ticket secrets; existing streams are not
closed. A new handle starts fresh. Expired books are pruned on the next spend, as in the
default pool; there is no background context registry or automatic idle eviction.

This is the Rust SDK prerequisite for the SOCKS username isolation in #369 M1 and #441
Z1, not completion of those milestones. The proxy does not yet accept isolation keys;
SOCKS5, background-connection classification, distinct-node preference, an unbound
preopened pool and zero-byte CONNECT accounting remain separate work. Frontend integration
also needs context-aware wait-before-setup and cancellation hooks; this handle currently
exposes only the combined `connect` operation. There is no new timing-analysis defense or
payment path. Track B's zkAPI credit proofs and vaults
are not used here; single-party zkAPI development keys are not production-safe, and
this change does not relax its review or multi-party setup gates.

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
shadenet enroll | identity | proxy-token | leaves
shadenet verify-directory | fetch-directory | select | verify-receipt
```

`shadenet <command> --help` documents each one. Global flags: `--network
<name|deployment.json>` selects a network record (so a staging canopy needs no
new binary), `--config`, `--log-level`, `--log-format json`.

Configuration is read in this order: flags, then `SHADENET_*` environment
variables, then `~/.config/shadenet/config.toml`, then the network record.
`SHADE_TREE_*` names still work for one minor release; setting both names of one
variable to different values is an error. `shadenet run` removes every
variable under either prefix from the child's environment.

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

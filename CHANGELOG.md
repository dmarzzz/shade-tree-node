# Changelog

ShadeNet was formerly Shade Tree Grove; entries below keep the names they shipped with.

## Unreleased

### The Rust client no longer retries tickets after an ambiguous failure

If a node spent a session ticket but its acknowledgement was lost, the Rust client could
send that ticket again. Two such retries could make it replace a book that still had usable
tickets, wasting another proof slot. The client now keeps the rest of the book and sets the
uncertain ticket aside. A failed dial or a definite refusal that leaves the ticket unused
still returns it to the book.

If the uncertain ticket was the last one and no proof slots remain, the client now returns
the transport error at once. Before, it reported `budget_exhausted` or, with the queue on,
held the request for the next epoch.

### A log window refused with its cap in the error's data is paged smaller

A member-set read asks for `eth_getLogs` in 10,000-block windows and halves the window when the
endpoint says it is too wide. The RPC clients kept only the `message` of a JSON-RPC error, and
Tenderly's public gateway answers a wide window with the message `invalid params` and names the
cap (1,400 blocks without a key, measured 2026-12-20) only in `data`. The read then failed
outright with `eth_getLogs: invalid params`: on a node it ends the read, and a node whose first
read fails exits. With the record's two Sepolia endpoints this happens whenever the first one
throttles a single page of the scan, because the call moves to Tenderly.

- The Rust RPC client (`crates/shadenet-service/src/rpc.rs`) and the JS one
  (`packages/node/lib/rpc-safety.mjs`) put a prose `data` after the message, up to 300
  characters. Revert data and structured data are left out.
- The range-cap list gains ethPandaOps' `getLogs request exceeded max allowed range` (30,000
  blocks, measured 2026-12-20), which neither matcher recognised.
- `testdata/log-range-errors.json` carries both texts for the Rust and JS matchers.

### The member lifecycle on a fork of mainnet, in CI (#478 MN1, the last exit criterion)

No contract source and no deployed bytecode changes. Nothing is sent to mainnet by anything here.

- `scripts/fork-lifecycle.mjs` runs stake, prove, slash, exit and withdraw on an Anvil fork of
  Ethereum mainnet with chain id 1 kept, from a record called `mainnet-fork`, with the Rust client
  (`shadenet --network <record>` on every call) and the Rust node. The mainnet endpoint is read
  through a loopback gate that passes on a fixed list of read methods, pins the chain at one
  finalized block and refuses and counts everything else. Any refused method fails the run,
  except three exact names a fork is known to ask and that change nothing (`anvil_metadata`,
  `anvil_nodeInfo`, `eth_getBlockAccessList`). `--work` is held to the rule of `--fork-out`. The
  endpoint is `MAINNET_FORK_RPC_URL`, or with `SHADENET_REQUIRE_FORK=1` also the keyless public
  endpoints `eth.drpc.org`, `eth-mainnet.public.blastapi.io` and `mainnet.gateway.tenderly.co`,
  each of which must report chain id 1 and serve state 1024 blocks behind its finalized block.
  With none named the run prints `SKIP`. Exit code 3 and `FORK SOURCE UNAVAILABLE` mean the
  endpoint, exit code 1 means the deploy or a step.
- `scripts/deploy-contracts.mjs --fork` takes `--fork-out <dir> -- <command>`: after the deploy,
  the read-back and the smoke it writes the record a real deploy would have written into `<dir>`
  (network `<name>-fork`, the fork's loopback URL as its only endpoint, with the audit file and
  the fork's library addresses), runs the command while the fork is up and exits with its code.
  The flags are a usage error with `--broadcast` or `--from-broadcast`, the directory may not lie
  in or around `network/`, `deploy/` or the bytecode manifest, and the fork must be the loopback
  Anvil the script started. Neither gate changed, and there is no `network/mainnet-fork/`. The
  directory is judged as the file system resolves it, so a symbolic link into one of those places
  is refused, and it is looked at again right before the files are written. The three files, and
  the driver's `template.json`, are written to a temp file and renamed over their names, so a
  symbolic link or a hard link already at one of those names is replaced and the file it pointed
  at is not written to. SIGINT and SIGTERM stop the fork and the command, in
  `deploy-contracts.mjs` and in the driver.
- The command of `--fork-out` does not inherit the caller's environment. It gets `PATH`, `HOME`,
  the temp directory, the locale, the Rust and Node toolchains' own variables, the four
  `SHADENET_FORK_*` names, and `SHADE_TREE_RPC_URL` and `SHADENET_RPC_URL` set to the fork. An
  endpoint, a key, a network name, a record or a contract exported in the caller's shell does not
  reach it: the Rust client prefers `SHADE_TREE_RPC_URL` to the record's endpoint, so an
  inherited one would have let a command sign for the chain the caller had named. `--fork-env
  NAME` hands one more variable on and refuses a name that can carry any of those; a value given
  on purpose goes in the command (`-- env NAME=value <command>`).
- `crates/shadenet-rln/interop/member-lifecycle-run.sh --record <deployment.json>` is the same
  lifecycle script the required Rust job runs on a plain Anvil, now also able to run from a
  record: it adds a second member, a Rust node that admits a real proof and relays a payload,
  an over-spend that the node slashes on chain (checked against the record's slash split from
  the `SlashPayout` event and two balances), and the withdrawal after the record's unbonding
  period. On the record's chain it also checks that the client offers a funding wallet and
  never Anvil's published key when no key is named. The run fails if any text file under its work
  directory names Sepolia or its chain id (11155111 or 0xaa36a7): its whole output, the node's log, the output of
  every client call, the identities, the node's settings and the client's config, state and
  cache. With `SHADENET_REQUIRE_NETNS=1` it runs in a network namespace with loopback only
  (`loopback-only.sh`), where a client with no record given must fail, and a run that does not
  end in such a namespace fails. The two proofs of the over-spend start at the beginning of an
  epoch, which leaves them 115 of the 120 seconds the node takes that epoch for.
- The Rust node reads `SHADE_TREE_CHAIN_ID` when it is started without a deployment record: every
  RPC endpoint must report that chain before it serves a block, a log or a slash. Before, only a
  node started from `SHADENET_RECORD` (which also starts Tor) was bound to a chain; a node given
  `SHADE_TREE_GROUP_CONTRACT` and `SHADE_TREE_RPC_URL` read whichever chain the RPC served and
  signed slashes for it. With a record the record's chain is used, as before, and a
  `SHADE_TREE_CHAIN_ID` that names another chain is now a startup error that names both.
  What this changes for an existing setup: `shade-tree node` with `SHADE_TREE_NETWORK` set gets
  `SHADE_TREE_CHAIN_ID` from that record and is now bound to its chain, so a node whose
  `SHADE_TREE_RPC_URL` or `SHADE_TREE_GROUP_CONTRACT` was overridden to another chain refuses its
  endpoints where it used to run; set `SHADE_TREE_CHAIN_ID` to the chain you mean. The units
  `bootstrap.sh` and the ansible role write never set the variable and are not affected. The
  node's on-chain test names the chain of its Anvil and checks both ways: the node says it is
  held to chain 31337, and the same node told chain 1 refuses the endpoint and stops before it
  listens. The log lines say "the chain this node is bound to" where they said "the record's
  chain", since the chain can now come from the variable.
- A new workflow, `mainnet fork lifecycle`, runs it on pull requests that touch its inputs, on
  main, daily and by hand, with the repository secret `MAINNET_FORK_RPC_URL` when there is one. It
  is not a required check: an outage of a mainnet endpoint must not block a merge. What needs no
  outside endpoint is in required checks: `scripts/fork-lifecycle.selftest.mjs` in the Node suite
  and `scripts/fork-lifecycle.anvil.selftest.mjs` (the driver against a local Anvil standing in
  for mainnet) in the Foundry job.
- Not covered: the onion path, Elder Trees and session tickets (the client dials the node over
  plain TCP), the node's own record reader (it starts Tor), finalized reads (an Anvil fork never
  finalizes a new block), and any decision about mainnet: the economics are the placeholder's,
  the Elder in the fork's record is a stand-in and the GatewayRegistry is one made on the fork.

### Where a request spends its time, on both ends

No wire or admission change. A client that does not know the new ack key ignores it.

- The Rust node times every admitted request step by step and reports it to
  `shade_tree_gateway_phase_seconds{path,phase}`: `read` (accept until the envelope has arrived),
  `checks`, `verify_wait` (waiting for a verifier slot), `verify`, `admit`, `dns`, `connect`,
  `ack`, and `total`. The two older histograms are unchanged; `verify_seconds` still includes
  the queue wait and `upstream_connect_seconds` still includes DNS on a ticket spend, which is
  why the new series splits them.
- `SHADE_TREE_TIMING_ECHO=1` (off by default) adds the same numbers to each success reply as
  `timing`, in milliseconds, so a measurement harness can set the node's clock beside the
  client's without access to the node.
- Admission-root reads are timed in `shade_tree_gateway_root_refresh_seconds{result,scan}`, where
  `scan=full` is a reread of every member log since the deploy block, and each `eth_getLogs` call
  is counted in `shade_tree_gateway_root_log_pages_total`. A read from a public endpoint takes
  seconds to a minute, so this histogram's buckets run from 0.5 s to 300 s (a new
  `Kind::SlowHistogram` in `crates/shadenet-service/src/metrics.rs`); every other histogram keeps
  its bounds.
- The Rust client logs one `admission timing` line per accepted tunnel, session book or ticket at
  debug level: slot allocation, proof, onion dial, the wait for the ack, and the node's `timing`
  when it sent one. `member set fetched` carries how long the read took.

### A random wait before each tunnel's first response bytes, off by default (#520)

- `SHADENET_EGRESS_JITTER_MS` / `egress_jitter_ms` (`SHADE_TREE_EGRESS_JITTER_MS`) on the Rust
  node: when set to N, each tunnel draws one wait between 0 and N ms from OS randomness and holds
  its first response bytes for that long. Proof tunnels and session-book tunnels both wait, on top
  of any session shaping or bandwidth-cap delay. The draw stays one second under the tunnel idle
  timeout and the idle clock restarts when the wait begins, so a wait does not close the tunnel it
  delays. A knob above 600000 is refused, and the variable is read as 600000 when larger.
- The wait blurs the time between a request and the start of its answer. The timing of the rest of
  the response passes through as the destination sent it, so a watermarked response still reaches
  the client's side as one; the shaped return path of `docs/design/RESPONSE-TIMING-AND-COVER.md`
  is not built. The client is not told that a node waits.

### Get access page: the chain comes from one table, so a second network is a row and a rebuild (#478, MN1)

- The page still builds from one record and still shows Sepolia. What it says about the record's
  chain now comes from one table, `site-src/chains.mjs`, keyed by the record's chain id: the chain's
  name, the label of its currency, its block explorer and its faucets. Before, `site-src/profile.mjs`
  compared the chain id with 11155111 and fell back to `chain N`, so a page built from a chain-1
  record priced the bond in "chain 1 ETH", had no explorer links and listed three Sepolia faucets.
- The table has two rows, Sepolia (unchanged output) and Ethereum mainnet (plain "ETH",
  `etherscan.io`, no faucets). A chain with no row gets a neutral one: its number as its name, plain
  "ETH", no explorer link, no faucets.
- The faucet section, and the "Faucets are under Leave and details" hint on the not-enough-ether
  error, appear only when the chain's row lists faucets. The error texts take the chain's name and
  currency label from the same row; two of them had "Sepolia" written in.
- The balance check prices registration at 1,800,000 gas, the ceiling `shadenet register-member`
  and `shade-tree register-member` already reserve (`REGISTER_GAS_CEILING`), in place of 200,000.
  Registrations measured on Sepolia cost 0.95M to 1.77M gas (`docs/ECONOMICS.md` records the first
  two, 1 317 674 and 956 445), so the old figure told a wallet it had "enough for the bond and gas"
  and the send path then refused it.
- A wallet that does not have the chain is offered it with the currency name from the chain's row
  ("Sepolia Ether", "Ether"). With no explorer for a chain the receipt is plain text; it was a dead
  `href="#"` link.
- Tests: `test/site-chains.selftest.mjs` covers the table and feeds the lookup malformed and hostile
  chain ids. `test/stake-site.selftest.mjs` and `test/site-browser/stake.spec.mjs` read the chain's
  wording from the table instead of writing "Sepolia" in, and both build the page from a chain-1
  fixture record (the committed record with its chain id and RPC swapped) to prove it shows ETH,
  mainnet explorer links and no faucets.
- Not changed: no sentence on the built Sepolia pages. The research preview statement and the
  banner still say Sepolia, the landing page's hero link still reads "Stake on Sepolia", and the
  live member count still reads the `sepolia` data route. These wait on decisions tracked in #478.
  "What each party learns" does not yet say that the page reads the member's leaf and the balance
  through the wallet's RPC, which therefore sees the visitor's IP address beside them; that row is
  proposed separately.

### Contract assurance prep for the mainnet review: Slither, behaviour pins, gas snapshot, audit scope (#478 MN3)

No contract source and no deployed bytecode changes.

- Slither now runs in CI in its own workflow (`contract assurance`, not a required check), pinned to
  slither-analyzer 0.11.4 and crytic-compile 0.3.11. `slither.config.json` also filters the generated
  `WithdrawGroth16Verifier.sol` and compiles the deploy scripts' imports (`foundry_compile_all`), without
  which Slither stopped with "Contract Cheats not found". The first run reported 31 findings (2 High,
  1 Medium, 12 Low, 15 Informational, 1 Optimization); every one is classified in
  `docs/CONTRACTS-AUDIT.md` section 6, which used to say Slither had never been run. Two are true
  issues, neither fixed here: `GatewayRegistry.transferOwnership` accepts `address(0)` (Low) and a
  storage array length read in a loop in `PaidAccessSet.slash` (gas only).
- `scripts/slither-gate.mjs` fails that workflow on a High or Medium finding that is not listed in
  `docs/audit/slither-triage.json`, and on nothing else. Source comments (`slither-disable`) are not
  used because a comment changes the metadata hash of the pinned bytecode.
- `test/MainnetPins.t.sol` pins two behaviours that had only been read from the source. Registration
  number 2^20 + 1 does not revert: it takes the bond and replaces the root with the root of a tree
  holding only the new leaf (index 2^20 is reached with `vm.store` on `nextIndex`). And a slash is
  authorized by the secret alone, so the calldata of a slash on one deployment slashes the same
  identity on another deployment or chain. Both tests assert today's behaviour and name the roadmap
  decision that would change them.
- `scripts/gas-snapshot.mjs` measures every step with real transactions on anvil (chain id 1, hard fork
  Osaka, real Groth16 proofs) and compares with `docs/audit/gas-snapshot.json`: libraries 2,323,240
  and 3,612,854, the four contracts 3,733,485, first registration 1,317,674, exit 1,105,193, withdraw
  305,147, slash 954,193. `docs/ECONOMICS.md` carries the table, dated 2026-12-11, in place of the
  lines that said the withdraw had only run on a fork and that left the libraries out. Sepolia has run
  newer gas rules since 2026-10-06, so these are mainnet's figures and no longer Sepolia's.
- `docs/audit/SCOPE-mainnet.md` is the skeleton of the audit scope: files and line counts, generated
  code and why it is left out, the two upstream circuit reviews and the 4-line delta to the ceremony
  commit, known issues, and open questions including the BN254 warning of 2026-12-06.

### Elder HTTP rate-limit test

The HTTP test now starts with one announce token and disables refills so a slow CI runner
still receives the expected 429 response. The bucket unit test checks the `Retry-After`
countdown against a controlled clock.

### Mainnet range-cap texts and an RPC endpoint probe (#478, MN2)

- The `eth_getLogs` range-error matchers recognise the cap texts measured on public mainnet
  endpoints on 2026-12-11: dRPC `ranges over 100 blocks are not supported on free plan`, 1RPC
  `limited to 0 - 50 blocks range`, Tatum `Requested range is over limit of 100`, MEV Blocker
  `range 49999 exceeds limit of 10000` and `query returned more than 10000 results`. The Rust
  matcher (`range_error`, `crates/shadenet-rln/src/replay.rs`) missed all five, and also two texts
  the JS list already had (QuickNode's `limited to a 10,000 blocks range` and
  `query exceeds max results`); the JS matcher (`isLogRangeError`) missed four. On an unrecognised text the client
  failed the endpoint in place of halving the page.
- A limit phrase counts only when the range is what is limited: `gas exceeds limit of 30000000`, a
  request quota, pruned history and a missing key are not taken for a cap.
- `testdata/log-range-errors.json` holds every cap text and every near miss. The Rust test and the
  JS selftest both read it, so the two lists cannot drift on a listed text. Outside the file they
  still differ, in both directions: JS takes any `exceeds max...` and `too many blocks`, Rust takes
  any `max results` and any `over limit` in a message that has the word range in it.
- Not changed: an endpoint that sends its cap with a non-2xx status (dRPC, Blast API and Flashbots
  use HTTP 400) still fails, because the Rust client, the Rust node and the JS provider read no
  body from such an answer.
- New `scripts/rpc-endpoint-probe.mjs`: asks a list of endpoints, directly or through a SOCKS proxy
  with new credentials per pass (a new Tor circuit), for what a client reads (chain id, finalized
  block, 1,000 and 10,000 block log pages near the head and far back, `eth_getProof` at finalized
  with the 32-byte slot key, `eth_call`) and prints a table with each cap text and whether the
  client would act on it. Its selftest runs against local stub servers; CI probes no live chain.
- `docs/OPERATOR.md` gains "Public mainnet endpoints, measured 2026-12-11": the result table for 26
  keyless endpoints, one 13 minute window with 3 Tor exits per endpoint. Through Tor one endpoint
  served everything a client reads.

### Grove on-chain activity for mainnet and Sepolia (#478 MN1)

The observer verifies the chain ID of every RPC before reading history and reads counters
at the same delayed block as its logs. A Sepolia snapshot can only include Sepolia activity.

### Durable spent-state snapshots (#502)

Both node runtimes sync the snapshot file before replacement and sync the parent directory
afterward on Unix. The Rust node writes on a blocking worker and releases the admission lock
before disk I/O. Operators can follow the [recovery procedure](docs/INCIDENT.md#recovering-an-unreadable-spent-snapshot)
when the node rejects a snapshot at startup.

### Dependencies: GHSA-w7p6-25gg-jppr, GHSA-rx28-c24h-x234

- `ws` override 8.23.1 -> 8.23.2, the override and its one lock entry only. Clears
  GHSA-w7p6-25gg-jppr (high, a peer crashes the process with an uncaught `TypeError` by timing
  frames against the parser) and GHSA-rx28-c24h-x234 (high, memory exhaustion through backing
  buffers retained for each fragment of an unfinished message). Both were published in the `ws`
  repository on 2026-12-09, list 8.0.0 up to but not including 8.23.2 as affected on the 8.x line,
  and are fixed in 8.23.2.
- `ws` arrives through `ethers` 6 (a direct dependency, and again under `rlnjs`), which pins 8.21.0,
  so only the override moves it. No code in this repository opens a WebSocket.
- On 2026-12-11 neither advisory was in the GitHub Advisory Database yet, so
  `npm audit --omit=dev --audit-level=high` was clean on 8.23.1 too. The bump lands before they are
  ingested, when the required supply-chain audit would otherwise turn red again.

### Rust CI requires Foundry for the node and member lifecycle tests (#511)

The Rust workspace job fails if the node on-chain test or the register, exit and withdraw
script cannot run its Foundry tools. Set `SHADENET_REQUIRE_FOUNDRY=1` locally for the same
check. Local runs with the flag unset print a skip when a prerequisite is missing.

### Node: canonical RLN signals and fail-closed spent snapshots (#444)

- Both node runtimes (Rust `shadenet-node` and the JS gateway) now refuse to start when the
  spent snapshot (`SHADE_TREE_SPENT_STATE_FILE`) is unreadable, corrupt, has an unknown version,
  repeats a snapshot field (for example a second `entries`), or holds an invalid live or slashed entry. Before, they logged a
  warning and started with an empty spent set. A missing file is still a first start. The error
  names the file.
- Recovery: keep the rejected snapshot file. Moving it aside or deleting it lets the node start,
  but reopens every live member budget for up to two epochs; do that only if you accept it.
- Tunnel and session proofs whose public signals are not canonical decimal strings (`01`,
  `0x..`, surrounding whitespace, JSON numbers) are refused with `invalid-proof` before pairing.
  Before, they reached admission. A client that sends those spellings must switch to canonical
  decimal strings.
- Version 1 snapshots that stored legacy spellings are still read and are migrated to canonical
  keys on restore.

### Deploy tooling accepts any allowed chain (#478 MN1; mainnet placeholder economics, MN0)

No contract changed and nothing was deployed. The public-stake-v1 deploy path no longer assumes
Sepolia; it takes the chain from the network and holds it to one allowlist.

- **One allowlist.** `packages/node/lib/stake-profiles.mjs` says which chains a staked-admission
  profile may live on: `public-stake-v1` allows Sepolia (11155111) and Ethereum mainnet (1). The
  record validator (`network-record.mjs`), the controller preflight (`deploy/v4/preflight.mjs`),
  the deploy script and the bytecode manifest check read it. A chain id of the wrong type (`"1"`)
  is refused. `packages/sdk` and the Rust crates still carry their own checks.
- **Preflight.** The shape check uses the allowlist, and the on-chain gate compares the RPC's
  `eth_chainId` with the record's `admission.roots.staked.chainId`, not with a constant: an RPC on
  the other allowed chain is still refused.
- **`scripts/deploy-contracts.mjs`.** The `SEPOLIA` constant is gone. A network names its chain in
  `network/<net>/economics.json` (`chainId`), or `--chain-id` does when the file names none; the
  two must agree. That id is what the RPC must report and what the forge run, the broadcast
  folder, the record, `contracts-deploy.json`, `forge verify-contract --chain` and the Sourcify
  URL use. Only Sepolia has default RPCs; any other chain needs `--rpc-url` (or
  `SHADE_TREE_RPC_URL`). `network/sepolia/economics.json` and
  `network/sepolia-staging/economics.json` gain `"chainId": 11155111`, so existing commands run
  unchanged. The added field changes the bytes of the live Sepolia file: `economicsSha256` in
  `network/sepolia/contracts-deploy.json` (it begins `82066bc3`) is the SHA-256 of
  `network/sepolia/economics.json` as it stood before this change (main at `d75a142`), no longer
  of the file at HEAD. No number in the file changed.
- **Production gate by field, not by name.** The gate (final economics, ceremony keys) used to
  apply only to a network called `sepolia`, so a network called `mainnet` would have broadcast from
  placeholder numbers. It now applies to every `--broadcast` and `--from-broadcast`. The one
  exemption is `"rehearsal": true` in the network's `economics.json`, honoured only on a chain that
  allows rehearsals (Sepolia). `network/sepolia-staging/economics.json` carries the marker.
- **Launch approval on a real-value chain.** Final economics and ceremony keys are not a decision
  to spend real ETH, and `testdata/zk-artifacts.lock.json` already records a complete ceremony, so
  the gate above alone would have let `--deploy-libraries --broadcast` send two mainnet creations
  the day the bond became final, before a record template or operator authorization is read.
  Each chain's row in `stake-profiles.mjs` now says whether ETH there has a price (`realValue`:
  true for Ethereum mainnet, false for Sepolia; no row counts as true). On such a chain every
  `--broadcast` and `--from-broadcast` also needs `network/<net>/launch-approval.json`:
  `schemaVersion` 1, `network`, `chainId` equal to the chain being deployed to, `status`
  `"approved"`, a non-empty `decisionRef`, and `covers`, the stages it approves (`"libraries"`,
  `"contracts"`), so the libraries can be approved on their own. A missing file, another network
  or chain, another status, an empty `decisionRef` or an uncovered stage is a refusal that says
  which, before any RPC call. Where the gate passes the run prints the status of the ceremony's
  independent verifier statement from the lock (`pending` today) and does not refuse on it. No
  approval is committed for `mainnet`. Sepolia networks and `--fork` runs are unchanged.
- **The record is built from the network's own inputs.** A new record was seeded from
  `network/sepolia/deployment.json`: its protocol, rate policy, artifacts and security block
  (scope `disposable-research`), a fixed staging sentence, an operator authorization naming a
  person, and Sepolia's GatewayRegistry as the default. Now the base is the network's own
  `deployment.json` or `--record-template <file>`, which must carry its own `security` block and
  `admission.operatorAuthorization`; with neither the script stops. The GatewayRegistry comes from
  the template or `--gateway-registry`, and an address with no code on the network's chain is
  refused.
- **The registry is asked the Elder's question.** Any address with code used to pass as the
  GatewayRegistry. When the template's `elder.admission` is `stake` the script now makes the
  Elder's own read before the staking deployment is sent: `eth_call isStaked(address)` about a
  fixed probe address through the deploy RPC, which must answer one 32-byte word that is 0 or 1.
  A revert, no data or any other shape is a refusal naming the address and the call. This checks
  the interface only: no committed file pins a GatewayRegistry runtime to compare against.
- **The record is checked before the spend.** The script builds the record with stand-in
  addresses and runs both validators on it before anything is sent. Before, a deploy through an
  own node (`http://127.0.0.1:8545`) mined four creations and then stopped on "record is invalid".
  `--record-rpc-url` names the public endpoints the record carries; on Sepolia it defaults to the
  deploy RPC, on any other chain a real deploy must pass it. Every endpoint the record will carry
  is asked for `eth_chainId` before anything is sent (another chain or no answer is a refusal that
  names the endpoint by origin, without its path or query), and the deployed set is read back
  through each one, with a bounded retry, before the record is written.
- **`contracts/script/DeployRegistry.s.sol`.** The public profile's `require(block.chainid ==
  11155111)` is now two checks before `startBroadcast()`: the chain is on the profile's allowlist
  (a Solidity copy of the table; `stake-profiles.selftest.mjs` fails if it differs), and it equals
  `SHADE_TREE_EXPECTED_CHAIN_ID`, which the wrapper sets from the network. The script is tooling,
  not deployed bytecode: the bytecode manifest is unchanged apart from its address table.
- **Ansible.** `deploy/v4/ansible` no longer asserts `chainId == 11155111`. The preflight task that
  runs before the first mutation owns the chain check.
- **Poseidon libraries per chain.** `deploy/v4/public-stake-v1-bytecode.json` keys
  `libraryAddresses` by chain id and stays `schemaVersion` 1 (the preflight reads the manifest from
  the commit a record pins, and never reads the addresses). The earlier flat pair still reads, as
  Sepolia's. `check-bytecode-manifest.mjs --build` links with the pair the manifest pins, so
  `package.json`, `scripts/test-all.mjs` and CI no longer repeat the two addresses.
- **`--deploy-libraries`** (with `--fork` or `--broadcast`) creates PoseidonT2 and PoseidonT3 on a
  chain that has none pinned, holds their runtime to the manifest's hashes, and on a broadcast
  writes the pair into the manifest and the transactions and gas into
  `network/<net>/libraries-deploy.json`. A contract deploy on a chain with no pinned pair is
  refused; a `--fork` rehearsal there creates them on the fork first.
- **A checkpoint written before each library creation is submitted.** The pair was written to the
  manifest only after both creations, so a run that stopped after the first left a paid creation
  that no file recorded, and the next run created it again. Each creation is now signed by the
  script (nonce, gas limit, fees and chain id fixed), and its hash and signed bytes are written to
  `network/<net>/libraries-checkpoint.json` before `eth_sendRawTransaction` is called, so a node
  that takes the transaction while its answer is lost still leaves a hash to look for. The next
  run settles every entry first: a mined creation is verified (receipt, and code against the
  manifest's hash) and adopted; a signed one the chain never got is submitted again as the same
  bytes; a failed one, or one whose nonce another transaction used, is a refusal. A fresh
  creation is never signed for a library that has an entry, and fees are never raised. A
  checkpoint that does not verify is a refusal with nothing sent. A rerun saves the checkpoint
  again itself before it submits saved bytes or waits for them, so nothing is submitted on top of
  a file an earlier run could not make durable. The four contracts still go through `forge
  script` and do not have this protection (see the runbook).
- **The library stage's files are durable.** The checkpoint, `libraries-deploy.json` and the
  manifest are written through one writer: a temp file created exclusively, every byte written,
  fsync, rename, then an fsync of the directory, which must succeed (only win32 skips it). A
  failure before a submission means the submission is not made. The checkpoint is mode 0600 and
  one that group or others can access is refused. The stage finishes in the order audit file,
  manifest pin, checkpoint removal, and a rerun handles a stop at each point: an audit file with
  no pin is kept and the pin is made from the verified checkpoint; a pin with a checkpoint still
  on disk is checked against the pair and the checkpoint removed.
- **Gas gate for all six creations.** `DEPLOY_GAS` (5,000,000) covers the four contracts only. The
  library broadcast now requires 8,000,000 for the libraries (or 1.3x the node's own estimate when
  higher) plus the 5,000,000, at four times the gas price. Measured on a chain id 1 Anvil
  (2026-12-11): libraries 5,936,094 gas, the four contracts 3,733,497, all six 9,669,591.
- **`network/mainnet/economics.json`** is a placeholder: `status: "placeholder"`, chain id 1, the
  Sepolia numbers, and a `decisionRef` that says nobody has decided them. The gate refuses to
  broadcast from it. There is no mainnet record.
- Tests: `stake-profiles.selftest.mjs` (new), `deploy-contracts.anvil.selftest.mjs` (new: the
  whole path on an Anvil with `--chain-id 1`, no fork, including the launch approval per stage,
  library runs stopped before a submission, after a lost answer (a proxy that drops it), after a
  failed directory sync and between the audit file and the pin, tampered and group-readable
  checkpoints, and a real GatewayRegistry beside contracts that are not one; it runs in the
  Foundry CI job),
  `test/DeployRegistry.profile.t.sol` (chain 1 deploys, every unlisted chain and the wrong allowed
  chain revert), and new cases in the deploy, preflight, record and Ansible selftests.

### CI enforces staked and paid over-spend tests (#439)

- The Foundry job runs both gateway selftests against local contracts. Set
  `SHADENET_REQUIRE_FOUNDRY=1` locally to fail instead of skipping unavailable prerequisites.

### Incident response for the immutable staking set

The [operator playbook](docs/INCIDENT.md#9-immutable-staking-contract-incident) covers
containment, member exits and announcing a replacement contract.

### Registration: the Anvil key needs chain id 31337, and the chain is checked everywhere (#478, MN1)

- The public Anvil development key was selected for any loopback RPC. A mainnet or Sepolia node of
  your own listens on `127.0.0.1` too, and there a stake would have been signed by a key everyone
  holds. It is now selected only when the loopback RPC also reports chain id 31337:
  `shadenet register-member`, `shade-tree-node register-member`, `register-gateway`,
  `exit-gateway` and `withdraw-gateway`. On any other chain a loopback RPC is treated like a remote
  one: `register-member` pays from its funding wallet, and the gateway commands ask for
  `SHADE_TREE_REGISTER_KEY` (or `--key-file` / `--account`). `exit-gateway --dry-run` against an
  RPC that is down no longer assumes the Anvil operator: pass `--operator` or a key.
- The Rust client asks each RPC for `eth_chainId` before it reads the record's member set and
  skips an endpoint on another chain, before any block or log read. The same set address can exist
  on two chains, and such an endpoint would have answered with that chain's members.
  `shadenet doctor --rpc` reports the endpoint as `wrong_chain`, and `shadenet leaves` checks the
  chain when the contract is the record's. A contract the record does not name is still read from
  whatever chain its RPC serves.
- `shadenet register-member`, `member-status`, `exit-member` and `withdraw-member` with
  `--contract` naming a set the record does not used to carry no chain expectation, so they signed
  for whatever chain the RPC reported. They now expect the network record's chain;
  `SHADENET_CHAIN_ID=<id>` names another. A loopback RPC that reports chain id 31337 is accepted
  for a `--contract` of your own without it, so local Anvil runs need no change.
- `shade-tree-node register-gateway` checked no chain at all, and `register-member` checked one
  only when the record or `SHADE_TREE_CHAIN_ID` supplied it. Both now refuse, before a key is
  chosen or a funding wallet is created, unless the RPC reports the chain named by
  `SHADE_TREE_CHAIN_ID`, the `SHADE_TREE_NETWORK` record or a local deploy file. With none of
  those, a loopback RPC on chain id 31337 is accepted and any other RPC must report the bundled
  network's chain (`packages/node/lib/registration-chain.mjs`). A `SHADE_TREE_NETWORK` whose
  record names no chain is refused instead of being held to the bundled network's chain, and
  `register-gateway` with no key on a non-loopback RPC still fails before any request to it.
- To update: a custom contract and RPC on a chain other than the bundled network's now needs
  `SHADENET_CHAIN_ID` / `SHADE_TREE_CHAIN_ID` set to that chain. A local fork that keeps a real
  chain id on `127.0.0.1` needs an explicit key, since it no longer gets the Anvil one.

### Dependencies: RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659, RUSTSEC-2026-0664

- `serde_json` 1.0.154 -> 1.0.157, lock only. Clears RUSTSEC-2026-0649 (deserializing `RawValue`
  from a map skipped JSON validation; `shadenet-elder` enables `raw_value`), RUSTSEC-2026-0650 (stack
  overflow parsing a `Value` from untrusted input) and RUSTSEC-2026-0659 (non-UTF-8 error message for
  a `bool` map key).
- `ark-crypto-primitives` 0.5.0 -> 0.5.1, lock only (RUSTSEC-2026-0664, `MultiPath::verify`
  accepted Merkle multi-proofs where only the first opening was valid). It arrives through
  `ark-circom` and `ark-groth16` under `shadenet-rln`.
- No new ignores. All four kept `cargo deny --locked check` and `cargo audit` red repo-wide (seen
  2026-12-10); both pass again.

### Keep automatic Anvil registrations on the local development chain

Rust `register-member` retains chain ID 31337 as a signing requirement whenever it selects the
automatic Anvil key. A conflicting configured chain stops registration before key selection.

### The Rust node binds to the chain its record names (#478 MN1)

- The node parsed `admission.roots.staked.chainId` from its record and never used it at run time:
  the root reader, the light provider and the slasher took whatever chain the RPC endpoints
  served. The node's RPC client is now bound to the record's chain. Each endpoint is asked for
  `eth_chainId` once before it serves anything, and the root reader asks all of them at startup
  before its first read. An endpoint that reports another chain is refused until restart: no
  block, log, proof or transaction passes through it, the call fails over to the next endpoint,
  and the log names the endpoint once. An endpoint that gives no chain id (an outage, a JSON-RPC
  error, a value that is not a hex quantity) serves nothing and is asked again when next tried.
  A refused endpoint is not one left to fail over to: a rate limit (HTTP 429) on the last
  endpoint that can still serve is waited out, as it is on the last endpoint of any list.
- New metric `shade_tree_rpc_wrong_chain_endpoints_total{endpoint}`: endpoints refused for
  reporting another chain, by list index. A refusal also counts in
  `shade_tree_rpc_failovers_total`.
- Light provider with a Helios anchor: Helios must report the record's chain. Before, with
  `SHADE_TREE_HELIOS_CHAIN_ID` unset, the expected chain was the upstream RPC's own answer, so an
  RPC and a Helios that agreed on the wrong chain passed. `SHADE_TREE_HELIOS_CHAIN_ID` is still
  checked when set and does not replace the record's chain. The upstream answer is used only by
  a node with no record.
- Slasher: the key signs for the record's chain, and the node does not start with a slash key
  when the RPC reports another one. Before each submission the slasher asks for the chain id
  again and for the code at the target contract, and does not submit if the chain differs or the
  address has no code. Before, `eth_estimateGas` was the only guard, and it passes against an
  address with no code, so a wrong RPC or address would have published the member's secret in
  calldata and slashed nobody.
- A node run without a record (the advanced layer alone) names no chain and is not bound; it
  logs one warning at startup. Fee caps, budgets and retries for the slasher are not part of
  this change.

### Dependencies: RUSTSEC-2026-0620, GHSA-37g9-w4hg-h9qr

- `curve25519-dalek` 5.0.0 -> 5.1.0 (RUSTSEC-2026-0620, wrong results from the AVX-512 backend on an
  attacker-chosen point), lock only. This is the copy ShadeNet signs with (`shadenet-proto` ->
  `ed25519-dalek` 3).
- The 4.1.3 copy arrives through arti (`tor-llcrypto` 0.46 -> `ed25519-dalek` 2 / `x25519-dalek` 2) and
  has no patched 4.x release; `tor-llcrypto` moves to ^5.0 at 0.48. On 4.x the AVX-512 backend is only
  selected when the crate is built with a nightly rustc, and every build here is on stable 1.98.0, so
  `deny.toml` and `.cargo/audit.toml` ignore it with the reason until an arti bump to 0.48 or later
  (#410 targets 0.47).
- `ws` override 8.21.3 -> 8.23.1 (GHSA-37g9-w4hg-h9qr, high, memory exhaustion through unbounded
  automatic pong replies). It arrives through `ethers` 6 under `rlnjs`; `npm audit fix` proposed
  ethers 5, which is a breaking downgrade. `npm audit --omit=dev --audit-level=high` is clean.
- Both advisories turned the scheduled supply-chain audit on main red (cargo from 2026-11-30, npm
  from 2026-12-02).

### `shadenet init --dir <relative path>` writes a config that loads (#436)

- `init` wrote the `--dir` value into `config.toml` as given, while the loader resolves relative
  paths against the config file's directory. After `shadenet init --dir .shadenet`, every command
  given `--config .shadenet/config.toml` failed with
  `read identity .shadenet/.shadenet/identity.json: No such file or directory`.
- `init` now records `identity` and `proxy_token_file` relative to the config file
  (`identity.json`, `proxy-token`), so the directory can also be moved. A `--network` deployment
  record given as a relative path is recorded as an absolute path.
- A config written by 0.7.5 or earlier with a relative `--dir` is not rewritten: edit the two
  paths to `identity.json` and `proxy-token`, or delete `config.toml` and run `init` again (it
  keeps the identity and the token).

### Test runner: suites that skip their checks show as SKIP, not PASS

- `scripts/test-all.mjs` (`npm test`, `test:node`, `test:fast`, `coverage`) now reports a suite
  that exits 0 but prints a line starting with `SKIP` as `SKIP <suite> (exit 0, not exercised:
  <reason>)` instead of `PASS`. The summary adds the count and names each one, for example
  `=== summary: 165/165 green, 3 of them SKIPPED ...`. Before, the anvil suites (`onchain-tiers`,
  `paid-access`, `registrar`) printed `SKIP anvil/forge not on PATH` in CI's Node job, the runner
  hid that line, and the run read as if they had passed.
- The exit code does not change: a SKIP is still green. The parser is `scripts/suite-skips.mjs`,
  with a selftest that also checks every SKIP message the repo's suites print today.

### Proxy budget queue integration test (#478)

The concurrency test starts its four-request batch in the first half of an epoch so it can
observe the two waiting requests before their slots become available.

### A node at home

- `SHADENET_PROFILE=home` (`profile` in `node.toml`) presets a node for a residential connection:
  `weight` 10, `conns` 32, `sessions` 4. A knob the operator sets keeps its value;
  `shadenet-node check` shows `profile home` as the source of the rest. `SHADENET_CONNS` and
  `SHADENET_SESSIONS` are new front-door knobs for `SHADE_TREE_MAX_CONNS` and
  `SHADE_TREE_SESSION_MAX`; unset, the node's own defaults apply as before.
- `SHADENET_BANDWIDTH` (`SHADE_TREE_BANDWIDTH_BYTES_PER_SECOND`): one token bucket over every byte
  the node relays, both directions, all tunnels, so the node has a ceiling on the host's
  connection; per-book session shaping still applies underneath. `k` and `m` suffixes.
- `SHADENET_CANARY=on` (`SHADE_TREE_CANARY=1`, `SHADE_TREE_CANARY_URLS`,
  `SHADE_TREE_CANARY_INTERVAL_SECONDS`): the reputation canary fetches pages behind anti-bot
  vendors from the node's own address every ten minutes. Two blocked or challenged rounds in a row
  set the drain flag (content `canary`), three clean rounds clear it; a flag the operator set is
  never touched. Three new series and two webhook events. The `home` profile turns it on and sets
  `bandwidth` `2m`.
- `SHADENET_DENY_FILE` (`SHADE_TREE_EGRESS_DENY_FILE`): a hosts-format or domain-list blocklist
  on the deny side, covering subdomains, re-read within a minute of a change;
  `shade_tree_gateway_blocklist_hosts` counts it.
- Both clients route around a `bad-target-policy` refusal: the node refused before any proof work
  and the envelope binds to no node, so the identical wire goes to the next candidate, as a root
  refusal already did (ADR 0013). The refused node is not marked down. The Rust client's
  retry-once path treats it like an `upstream:*` refusal.
- `docs/HOME-NODE.md`: what a node does to a home connection, network isolation, the deny list for
  the operator's own services, the blocklist file, the canary, pausing with the drain flag, the
  avoid-nodes entry for clients in the same house, and why the payload cap stays as the record
  sets it.

### The Elder Tree moves to Rust (ADR 0015)

- `shadenet-elder` (`crates/shadenet-elder`) is the Elder Tree: `run` serves `/announce`,
  `/directory`, `/directory/delta`, `/gateway/<onion>`, `/health`, `/incidents`,
  `/incidents/alertmanager`, `/telemetry/relay` and `/telemetry/aggregate` with the same bodies,
  status codes, headers, ETag and gzip behaviour as the JavaScript Elder; `check` prints the
  settings and whether the ports and the signer are usable; `identity <hs-dir>` mints the Elder's
  onion (`keygen.mjs`). Every `SHADE_TREE_BOOTNODE_*`, `SHADE_TREE_STAKE_*` and
  `SHADE_TREE_RELAY_*` knob keeps its name and default, read under the `SHADENET_` prefix too;
  the signer, the store and the two state files are the same files, so an existing Elder keeps
  its signer and its onion. The registry, the global announce bucket, the HTTP slow-client
  limits, write-through persistence with a re-verifying reload, the delta protocol, on-chain and
  mock stake, federation, active probing, the incident feed with the Alertmanager webhook, the
  relay telemetry aggregator and the registrar advert are all there, with the same
  `shade_tree_bootnode_*` series and the `bootnode up on 127.0.0.1:<port>` ready line.
  `shade-tree-node elder` (and `bootnode`) now runs this binary, like `node` runs
  `shadenet-node`; the release packages it beside the node and the node image carries it.
  The JavaScript Elder ships for one more release and goes with the JavaScript node.
- Small differences, on purpose: file defaults that pointed inside the npm checkout
  (`bootnode/bootnode-signer.key`, `incidents.local.json`, `relay-telemetry-state.local.json`)
  now default under `SHADENET_STATE`; the deploy sets them explicitly already.
  `SHADE_TREE_NETWORK` (a checkout's `network/<name>/`) is not read by the binary. With
  `SHADE_TREE_BOOTNODE_ADMISSION=stake` and neither `SHADE_TREE_GATEWAY_REGISTRY` nor an explicit
  `SHADE_TREE_STAKE_MODE`, the Rust Elder refuses to start: the JavaScript Elder found the
  registry in that record, and falling back to the mock would list unstaked nodes as staked. The Rust
  Elder waits for request headers with one timer, on a new connection and on an idle keep-alive
  one alike, set to the smaller of `SHADE_TREE_BOOTNODE_HEADERS_TIMEOUT_MS` and
  `SHADE_TREE_BOOTNODE_KEEPALIVE_TIMEOUT_MS`; its timers fire exactly, so
  `SHADE_TREE_BOOTNODE_CONN_CHECK_MS` has no meaning to it. An announce whose weight is not a
  non-negative integer is refused as unverifiable instead of being clamped to zero. A fixed
  JavaScript behaviour (ADR 0014's rule): the capabilities of a node that signed fields this
  build does not know are listed as the node signed them, so the entry still verifies.
- The conformance guard gains an Elder leg (`crates/shadenet-rln/interop/elder-run.sh`,
  blocking in `rust-verify`): with a SOCKS stand-in for Tor, the Rust node announces and
  reports relay telemetry to the Rust Elder, a JavaScript-built announce is accepted, the Rust
  and JavaScript Elders federate both ways, the prober reaches the node, and the JavaScript
  `verifyDirectory`, `verifyIncidents` and `verifyRelayAggregate` verify what the Rust Elder
  serves, fetched straight and through the SOCKS stand-in as a client would.
- `crates/shadenet-service` holds what every ShadeNet service binary needs: the Tor HTTP
  client, the JSON-RPC client with failover, the Prometheus registry and its loopback
  `/metrics`, `/livez` and `/readyz` listener, the onion identity, the clock, atomic files, the
  build commit and logging. They moved out of `shadenet-node` unchanged; the node's series,
  refusal labels and readiness stay in the node, and a service registers its own series on top
  of the process ones. The node's `--version` commit now comes from the shared crate's build
  script. A binary crate has one entrypoint and keeps everything else private; the shared crate
  is where the `pub` items live.

### The node moves to Rust: the operator process (ADR 0014)

- `shadenet-node` is now the whole node: the JavaScript supervisor, gateway and heartbeat became
  one Rust process. `shadenet-node run` takes `SHADENET_RECORD` (or `record` in
  `<state>/node.toml`) and the same knobs as before (`SHADENET_STATE`, `ADMIT`, `SETS`,
  `MEMBERS_FILE`, `ALLOW`, `DENY`, `WEIGHT`, `REGION`, `METRICS`, `LOG`, `OPERATOR_KEY_FILE`,
  `OPERATOR` + `OPERATOR_SIG`, `POW`), fetches and checks the record, derives the `SHADE_TREE_*`
  settings from both (an explicit `SHADE_TREE_*` still wins), mints the onion identity on first
  start (`hs-gateway/`, the same key files Tor and the JavaScript node used, so an existing node
  keeps its onion), adds its onion to the clients' avoid-nodes file, writes the same `torrc` and
  runs C Tor as a child until `Bootstrapped 100%`, then serves. A Tor that exits ends the node
  so the container restarts both. `status.json`, the record re-check every 15 minutes with the
  `recordDrift` warning, and the `check` (with `--probe` and `--json`), `identity`, `authorize`,
  `status` and `retire` commands behave as the JavaScript ones did; `retire` sends the running
  node SIGUSR1, which stops its heartbeat while open tunnels finish.
- The heartbeat announces to every Elder Tree of the record each interval over Tor's SOCKS port,
  gated on the local egress check, with the same signed capabilities (`ports`, `region`,
  `artifacts`, `admits`, `pay`, `rate`, `session`, `draining`, `sets`, `proto`) and the same
  operator authorization (a pre-computed pair verified at startup, or the key signing
  `operatorAuthMessage` once). Refusals carry the operator's fix (`not-staked`,
  `bad-operator-sig`); the announce bytes are pinned to `testdata/vectors.json`.
- Prometheus metrics on the loopback port (`SHADE_TREE_METRICS_PORT`, the `SHADENET_METRICS`
  knob): every `shade_tree_gateway_*`, `shade_tree_heartbeat_*`, `shade_tree_rpc_*`,
  `shade_tree_alert_webhook_total` and process series the JavaScript node and heartbeat exposed,
  with the same help text, bounded reason labels and exposition format, plus `/livez` and
  `/readyz` (503 while the drain flag is set). One port serves the node's and the heartbeat's
  series; `SHADE_TREE_HEARTBEAT_METRICS_PORT` is no longer listened on.
- The drain flag (`SHADE_TREE_DRAIN_FILE`, `<state>/draining` through the front door), webhook
  alerts (`SHADE_TREE_ALERT_WEBHOOK` with the generic, Slack, Discord and Matrix payloads and
  the gateway and heartbeat rules), the fleet tally (`SHADE_TREE_FLEET_TALLY_PEERS` with its
  bearer token: the authenticated one-hop push of `(nullifier, epoch)` between peers, fail-open),
  private relay telemetry (`SHADE_TREE_RELAY_TELEMETRY=1`: the counter file and the onion-signed
  report after an accepted announce) and systemd credentials (`CREDENTIALS_DIRECTORY`) are ported.
- `docker/shadenet-node.Dockerfile` builds the image from the Rust binary (cross-compiled with
  cargo-zigbuild, Tor from Debian); `docker exec shadenet-node shadenet-node status` replaces the
  `node packages/node/bin/...` spelling. The release workflow packages `shadenet-node` for the
  Linux and macOS targets.
- The light-client root provider (`SHADE_TREE_ROOT_PROVIDER=light`): the contract's `currentRoot`
  storage slot proven with `eth_getProof` against the block's state root by an in-crate EIP-1186
  verifier (RLP, keccak, secure-trie walk), with `SHADE_TREE_LIGHT_MODE=storageat` as the
  documented weaker fallback, and `SHADE_TREE_HELIOS_RPC_URL` (`SHADE_TREE_HELIOS_CHAIN_ID`)
  anchoring the state root to a local Helios sidecar with the RPC's header cross-checked by name.
  `testdata/light-root-proof.json` pins a real Sepolia proof of the staked set's root slot.
  The JavaScript node, supervisor and heartbeat are still in the tree for one release and are
  deleted next.
- `shadenet::eth::Wallet::sign_message` (EIP-191 `personal_sign`, pinned to the operator vector)
  and `shadenet_proto::canonical_caps_json_text` are new.
- Systemd socket activation (`LISTEN_FDS=1` addressed to the node's pid: the node serves the
  socket systemd hands over instead of binding, so a `SHADE_TREE_SOCKET_ACTIVATION=1` restart
  keeps queueing Tor's connects) and the paid set's anonymity-set floor
  (`SHADE_TREE_PAID_MIN_LEAVES`: the warning below K on startup and on every refresh that
  crosses it) are ported. With these every setting the JavaScript gateway and heartbeat read is
  read by the Rust node; `SHADE_TREE_NETWORK` is the one exception, replaced by
  `SHADENET_RECORD`.
- Everything that starts a node now starts the Rust one: the interop harnesses
  (`crates/shadenet-rln/interop/*.sh`, which build it from the checkout unless
  `SHADE_TREE_GATEWAY_CMD` names a binary) and the CI jobs that run them, the local real-Tor
  and Hermes end-to-end suites, `npm run dev:offline`, the `run-gateway.sh` / `run-all.sh` /
  `stop.sh` demo scripts, the compose fleet's `gateway` service (the `shadenet-node` image,
  admitting `group/members.json`), and `shade-tree-node node` (which runs a checkout build or
  the `shadenet-node` on `PATH`). `shade-tree-node heartbeat` and `npm run heartbeat` are
  retired: the node announces itself, and the `shadenet-node` npm bin that pointed at the
  JavaScript supervisor is gone so an installed CLI cannot shadow the Rust binary. The
  conformance guard keeps both clients on the Rust node: `js-client-run.sh` drives the
  JavaScript reference client through it in CI, and the Rust client still runs against the
  JavaScript gateway there for as long as that one ships. The systemd fleet (`bootstrap.sh`,
  the golden units, the Ansible role) and the JavaScript-internal selftests still use the
  JavaScript node until it is deleted.
- The light-client proof verifier refuses RLP nested deeper than 64 and the RPC client
  refuses a reply over 64 MiB, so a lying light-mode RPC gets an error instead of the node's
  stack.

### The node moves to Rust: foundations (ADR 0014)

- New crate `crates/shadenet-node` and binary `shadenet-node`. One entrypoint: `main.rs` resolves
  a `Config` from `SHADENET_*` / `SHADE_TREE_*` and hands it to `ShadeNode`. It serves the v4
  tunnel path end to end on an invited member set (`SHADE_TREE_MEMBERS_FILE`): connection cap,
  the 64 KiB envelope line with its deadline, the version gate, the egress target policy, the
  `verifyEnvelope` order (epoch, share binding, target binding, root, artifact set, Groth16), the
  spent set with its honest-retry window, over-spend detection (secret reconstruction and tier
  resolution; slashing logs as a dry run, on-chain submission comes with on-chain roots), the
  per-nullifier connection cap, the 40 MiB payload allowance per slot shared by both directions
  and by retries, public-address-only DNS, pinned sequential dial under one deadline, signed
  receipts (`SHADE_TREE_RECEIPTS=1`), the spent-set snapshot file, and the relay with one idle
  timer. Every acknowledgement and refusal is byte for byte what the JavaScript node sends.
  On-chain admission (`SHADE_TREE_ADMIT=staked,paid` with `SHADE_TREE_GROUP_CONTRACT` and
  `SHADE_TREE_PAID_ACCESS_CONTRACT`): the member events are replayed into the tree on the
  `finalized` tag (or head minus `SHADE_TREE_CONFIRMATIONS`), checked against the contract's
  `nextIndex`/`activeCount` with page halving on a partial log, scanned incrementally, and kept
  as a time-bounded set of recent roots (`SHADE_TREE_ROOT_FRESHNESS_SECONDS`), with the last
  known good root served through an RPC outage and admission failing closed past the window.
  `SHADE_TREE_RPC_URL` takes up to five endpoints with sticky failover, retryable JSON-RPC
  errors moving on, and 429 / 503 `Retry-After` backoff on the last one. With
  `SHADE_TREE_SLASH_KEY`, an over-spend is slashed on chain: the contracts are probed for the
  tiered ABI, the first one that holds a live leaf of the secret gets `slash(..)`, signed by
  `shadenet::eth`, and the reply to the client no longer waits for the transaction.
  Session tickets (`SHADE_TREE_SESSION_TICKETS=1` with the onion identity in
  `SHADE_TREE_GW_IDENTITY`): an initialization proof bound to this node's onion opens a book of
  `research-v1` or `research-v2` tickets; each ticket opens a tunnel with a proof-less envelope
  under the book's concurrency and pending-connect caps, two shared token buckets per direction,
  the proof slot's payload allowance, the book's idle clock and the per-stream hard cap
  (`SHADE_TREE_SESSION_MAX`, `SHADE_TREE_SESSION_STREAM_MAX_MS`). The lifetime ends spends, not
  streams. Unlike the JavaScript node, a session initialization refused at verification carries
  the same `gate:` prefix as a tunnel; clients already strip it.
  The light-client root provider landed with the operator process.
- `shadenet-rln` gains `replay`, the pure member-event replay the SDK's `leaves` module now
  re-exports, so the node and the client rebuild the same tree from the same code.
- The interop harness (`crates/shadenet-rln/interop/*.sh`) takes `SHADE_TREE_GATEWAY_CMD` and
  passes the member set through `SHADE_TREE_MEMBERS_FILE` instead of overwriting
  `group/members.json`; CI runs the four plain-TCP scripts against the Rust node.
- `shadenet-rln` gains a `verify` module (snarkjs key and proof parsing with curve and subgroup
  checks, Groth16 pairing check) that the prover and the withdraw builder now use for their
  self-checks, and a default-on `prove` feature. With `--no-default-features` the crate is the
  tree, the identity math and `verify`, with no witness calculator or wasmer, which is what a
  node links.
- Known JavaScript node behaviours the port will not copy are listed in the ADR.

### Public Sepolia staking guide (#478 MN0)

The guide and the client's identity diagnostic now point members to local identity setup and
explain which public value to share with a sponsor. Registration, admission, exit and withdrawal
examples use `shadenet`.

### Get access page: the terminal path is the keyless command

- The Get access page and the agent brief on the landing page now show
  `shadenet register-member --identity ~/.config/shadenet/identity.json` with no `--key-file`: the
  command prints an address and an amount, and stakes once the ETH arrives (the funding wallet from
  0.7.5). Both still showed the older `--key-file funded.key` form.
- The brief now says to keep `funding.key` private, next to `identity.json`.

### Clients check every canopy entry and union every Elder (discovery v1, step 3)

- The Rust client and the JS Proxy client check each entry that carries the node's announce
  (WIRE-SPEC 4.5) and rebuild its weight, capabilities and operator from it. An entry that fails,
  or whose announce is older than 900 s, is dropped and the rest of the list is kept. Entries
  without `announce` are still accepted from a pinned signer.
- When several Elders list the same node, both clients keep the entry with the newest announce.
- The JS client asks every Elder at once and unions every directory that verifies, instead of
  taking the first. The rollback floor and the optional max-age bound now apply per Elder, so a
  newer Elder going down is no longer read as a rollback. Its last-known-good file holds every
  Elder's directory (`{ "canopies": [...] }`); a file in the old single-directory shape still
  loads.
- A last-known-good copy skips the freshness check, so a client whose Elders are all down keeps
  its saved fleet as before.
- New `shadenet_proto::verify_listed_entry` and JS `verifyListedEntry`, both pinned to the
  `selfVerifyingEntry` vector.
- Once one Elder's canopy verifies, the JS client waits at most 3 s for the others before it
  builds the union; an Elder that misses the deadline is logged as unavailable and its late
  answer is dropped. Without the deadline one unreachable Elder held every fresh load for the
  whole Tor retry budget (about 86 s).
- `FUTURE_SKEW` is 600 s, no longer the Elder's 120 s admission skew: a client whose clock runs
  a couple of minutes slow kept dropping every fresh entry. A forward-dated announce now lives at
  most 1500 s on such a client instead of 1020 s.
- WIRE-SPEC 4.5 row 6 (the client-side stake read) is marked deferred to step 5 (mirrors):
  neither client does it yet, and every source is still a pinned Elder that checks stake at
  admission.

### Spec: self-verifying canopy entries (discovery v1, step 1)

- `docs/WIRE-SPEC.md` section 4.5 specifies an optional `announce` field on a canopy entry: the
  node's own signed announce, copied verbatim and kept outside the signed directory bytes. A
  client can check such an entry without trusting the directory signer, which is what lets
  unsigned mirrors serve the canopy later. Nothing emits or enforces the field yet; the wire bytes
  and every existing vector are unchanged.
- New golden vector `selfVerifyingEntry`. The JS vector test re-derives it, and a Rust test
  confirms today's parser accepts a directory carrying the field.

### Elder Tree: canopy entries carry the node's signed announce (discovery v1, step 2)

- `/directory` and `/directory/delta` now list each node's accepted announce under `announce`
  (WIRE-SPEC 4.5). The signed bytes are unchanged, so every client accepts the list as before;
  clients do not check the field yet.
- An announce over 4096 bytes is listed without its copy. Its signed `nonce` and `caps.ports` are
  unbounded, and a few padded announces would otherwise push the list past the 2 MiB response
  limit of the Rust client and the Elder's federation fetch.
- A node's re-announce now changes its entry, so `/directory/delta` re-ships it every heartbeat.
- Federation reads the listed announce instead of one `GET /gateway/<onion>` per node over Tor,
  and still re-verifies it through `admitGossip`.

### RPC: a rate-limited endpoint is waited on, not failed (roadmap #369 M0)

- HTTP 429, and 503 with `Retry-After`, are resent with bounded exponential backoff and jitter
  (`packages/node/lib/rpc-safety.mjs`): the server's `Retry-After` (delta-seconds or HTTP date,
  capped at 10 s) or 400 ms doubling to 6.4 s, at most `SHADE_TREE_RPC_RETRIES` times (default 6)
  and 30 s of total waiting per request. Every other HTTP status, transport error and JSON-RPC error
  is handled as before. The v4 record preflight hit the Tenderly Sepolia RPC's 20-request window on
  every try during fleet rolls and needed a `NODE_OPTIONS` fetch shim; it no longer does.
- With several `SHADE_TREE_RPC_URL` endpoints a throttled one still fails over at once; only the
  last endpoint in the rotation backs off.
- The ethers transport (registration, slashing, registrar settlement) uses the same schedule.
  ethers alone read a delta-seconds `Retry-After` as milliseconds.
- New metric `shade_tree_rpc_throttle_retries_total{status}`.

### Clients never exit through their own node (#369 M0)

- A node exits from its own public IP, so a client that picked its own node, or a node on the same
  home connection, showed destinations the user's own IP. This was seen live. Both clients now drop
  "own nodes" from the canopy before any other filter, including from the failover tail, and fail
  closed with `only-own-nodes` when no other node is left.
- Own nodes come from local sources only: `SHADENET_AVOID_NODES` (also `SHADE_TREE_AVOID_NODES`),
  the avoid-nodes file (`~/.config/shadenet/avoid-nodes`, or under `$XDG_CONFIG_HOME`), and
  `$SHADENET_STATE/hs-gateway/hostname`. The Rust client also takes `--avoid-nodes` and
  `avoid_nodes` in `config.toml`; the SDK has `Config::avoid_nodes` and `detect_own_nodes`.
- `shadenet-node run` adds its onion to the avoid-nodes file, so a client on the same machine and
  user account skips it with no setup (`SHADENET_REGISTER_OWN_NODE=0` turns this off).
- Limit: a node on another machine behind the same connection is skipped only once its onion is in
  the file. Detecting it automatically needs egress IPs, which the canopy does not publish on
  purpose. `docs/THREAT-MODEL.md` §4.18 and §5 have the details.
- The rule is pinned for both clients in `testdata/vectors.json` `ownNodes`.

### Dependencies: RUSTSEC-2026-0385, -0386, -0387, GHSA-mrwp-f3q8-3g9p

- `tokio` 1.53.1 -> 1.54.1 (RUSTSEC-2026-0386, `AsyncFd` constructors; ShadeNet does not call them),
  `ctutils` 0.4.2 -> 0.4.5 (RUSTSEC-2026-0385), `crypto-bigint` 0.7.5 -> 0.7.6 (RUSTSEC-2026-0387).
- The `crypto-bigint` 0.5.5 copy that ark-circom pulls in through ethers-core has no patched release;
  `deny.toml` ignores RUSTSEC-2026-0387 for it with the reason. ShadeNet's own signing is on 0.7.6.
- follow-redirects 1.16.1 -> 1.16.2 (GHSA-mrwp-f3q8-3g9p, high; it arrives through rlnjs and axios) and
  ip-address 10.7.2 -> 10.7.6 (GHSA-rxp7-6hxx-x8q5), `npm audit fix --omit=dev`, lock only. The high
  advisory turned the scheduled supply-chain audit on main red from 2026-10-31 and failed every PR,
  including #391. `npm audit --omit=dev --audit-level=high` is clean on the new lock; the six
  moderate minimatch findings under snarkjs have no fix and stay below the gate.
- RUSTSEC-2026-0459 (`libsqlite3-sys` 0.37, bundled SQLite CVE-2026-119375, published 2026-10-30)
  arrives through arti's directory cache (`tor-dirmgr` -> `rusqlite` 0.39). The bug needs a crafted
  database and `-wal` pair in a file the process opens; arti's cache is in the node user's own state
  directory and only arti writes it. The patched `rusqlite` 0.41 is not accepted by arti 0.46, so
  `deny.toml` and `.cargo/audit.toml` ignore it with the reason until the arti bump (#410).

### Rust proxy: a queued request whose client hangs up spends nothing

- The proxy watches the local connection while a CONNECT is held for budget or waits for a setup
  permit. A client that hangs up there leaves the queue at once: no proof, no slot, no onion dial.
  It used to stay queued for up to two epochs and then spend a slot on a tunnel nobody read, so an
  agent that timed out and retried burned one slot per abandoned attempt. An attempt that has
  started proving still runs to its end. Bytes a client sends ahead of the `200` are kept, and a
  client that sends them and then shuts its write side (`nc -N`) is still served, not dropped.
- The budget queue's depth no longer stays too high when a held request is cancelled (an SDK
  timeout around `connect_queued`, an aborted task). Queue positions, `X-ShadeNet-ETA`,
  `Status.queue.depth` and the `queue_depth` metric were inflated for the rest of the process.
- SDK: `Client::connect_after_wait` takes an `abandoned` future and returns `Option<Tunnel>`,
  `None` when it resolved while the request was held.

### `shadenet mcp`: `shadenet_fetch_fallback`

- A new MCP tool fetches an https URL over the machine's own connection and retries it through
  ShadeNet only when the site blocks it (403, 429, a CAPTCHA or a JavaScript challenge) or the
  connection never opened. Only GET, HEAD and OPTIONS are retried. The direct attempt sends no
  ShadeNet User-Agent, follows no redirects, honours `HTTPS_PROXY`/`ALL_PROXY` unless it is the
  ShadeNet proxy, and refuses local and private targets. It exposes the machine's IP to the site;
  `shadenet_fetch` remains the tool for requests that must not be linked to the machine.
- `shadenet::Block::classify` tells a refused response from a normal one. On a 2xx it needs a
  challenge-specific signal (the Cloudflare challenge page, Google's `/sorry/` page, a short
  CAPTCHA wall), so a page with a reCAPTCHA comment form is not a block.
- `crates/shadenet/examples/fallback_fetch.rs` shows the same pattern for an agent tool.

### Docs: response-timing watermark recorded as in scope, not fixed (#369)

- `docs/THREAT-MODEL.md` §5 now lists the active-destination response-timing watermark
  (destination plus a colluding guard or ISP; destination plus the agent's unprotected model call;
  response size; token-stream timing) as a residual risk that ShadeNet v0 does not defend.
- New design note `docs/design/RESPONSE-TIMING-AND-COVER.md`: constant-rate shaped tunnels with
  498-byte cells, rate classes fixed at open, doubling lifetimes, cover pipes that carry the real
  traffic, costs in rate and monthly volume, and staging pass bars. Analysis only; an ADR follows
  staging measurements.

### Session books: expiry ends spends, not streams (#379)

- A book's 90 s lifetime destroyed every stream of the book, so a response that started late
  (an LLM stream, a large download) was cut mid-TLS. The node now closes an expired book to new
  spends only (`session-expired`), resets connects still pending, and lets established streams
  drain until the session idle timeout, the byte ceiling or a new per-stream cap `streamMaxMs`
  (default 900 s, `SHADE_TREE_SESSION_STREAM_MAX_MS`), which the policy echo advertises. Older
  clients ignore the extra echo field and new clients do not require it. Takes effect after a
  fleet roll.
- Both clients (Rust `shadenet`, JS) open no new tunnel from a book with less than 45 s of life
  left and open a new book instead, which protects long responses on nodes that have not rolled.

### `register-member`: the leftover note reads the stake's block

- The first live v0.7.5 stake (2026-10-20, funding wallet `0xa94f…8790`, stake tx `0xcf11…c3f8`,
  block 11959428) printed `leftover: 0.012 Sepolia ETH`, the whole deposit; the wallet held 0.0019997.
  The RPC answered `latest` from a replica one block behind. The note now reads the balance at the
  block the stake was mined in (`member::balance_at`), retrying for a few seconds while a lagging
  replica lacks that block, and prints nothing rather than a stale figure.
- The JS `shade-tree register-member` had the same bug: it read `provider.getBalance(address)` at
  `latest`, so a lagging replica could report the whole deposit there too. It now reads at the
  receipt's block through `leftoverAtBlock` in `packages/node/lib/funding-wallet.mjs` (5 tries,
  2 s apart, the same as the Rust client) and prints nothing when no read succeeds (#363).

### JS SDK fixes from the v0.7.5 live end-to-end test

- `proxyConnect` / `proxyFetch` sent the proxy token as `Proxy-Authorization: Bearer`, which the
  Rust daemon has never accepted on CONNECT (it takes `Basic base64(shadenet:<token>)`), so every
  SDK request through `shadenet proxy` got 407. They now send Basic credentials.
- `daemonStatus` sent no token (407 from the daemon) and timed out at 3 s, while a cold status call
  takes ~5 s when the daemon refreshes its canopy first. It now takes `{ token }`, sends it as
  `Authorization: Bearer`, and waits up to 10 s.
- `memberStatus` decided `finalized` with `eth_getLogs` from the set's deploy block, a ~110k-block
  range on Sepolia that public RPCs refuse ("exceeded max allowed range"); this also broke the
  stake page's finality check. It now reads `limitOf(leaf)` at the `finalized` block.
- `createClient({ torPort })` did not reach the canopy fetch, which dialed the default SOCKS port
  127.0.0.1:9250 and failed with "no verifiable bootnode directory" on any other port. The
  client now hands `torHost`/`torPort` to the selection layer.

### Rust client: one Tor circuit per session book (#380)

- ADR 0011 says a book's tunnels ride one circuit, so a ticket spend costs one `RELAY_BEGIN`. The
  client gave every tunnel, every ticket spend included, a fresh Arti isolation group, so each
  spend paid a new onion rendezvous. A book now draws one isolation token; its initialization and
  every ticket spend dial with it (`Dialer::isolated_with`, Arti `StreamPrefs::set_isolation`), and
  two books never share one. `--circuit-per-tunnel` (`SHADENET_CIRCUIT_PER_TUNNEL=1`,
  `circuit_per_tunnel = true` in `config.toml`) keeps the old per-tunnel circuits. Proof-carrying
  tunnels without a book keep a group of their own. `docs/AGENT.md` no longer says warm-up dials
  skip the rendezvous: Arti keeps onion circuits per isolation group, so they keep Tor
  bootstrapped and measure node latency, and build no circuit a tunnel reuses.

## 0.7.5 — register-member funds itself

`shadenet register-member` with no key creates its own funding wallet, quotes one amount, waits for it and stakes (zkAPI's deposit step). Also: the proxy as a scheduler with `--preopen` session books, CLI output that names the budget, record RPC changes, monitoring fixes and dependency security bumps.

### `register-member` funds itself (feature request: mirror zkAPI's funding path)

- `shadenet register-member --identity …` with no `--key-file` and no `SHADENET_REGISTER_KEY` on
  a remote RPC used to fail asking for a funded key. It now does what `zkapi-clientd config`
  does: creates an owner-only funding wallet (`funding.key` next to the identity file;
  `--funding-key <path>` to move it), prints the wallet's address and the one amount to send
  (the tier's bond from `bondFor` plus a gas reserve: the smallest of 0.002, 0.004, 0.008 … ETH
  that covers 1 800 000 gas at the current EIP-1559 fee; the lowest rung covers up to 1.11 gwei,
  since Sepolia idles at a few wei and then spends a week near 1 gwei), polls the balance every
  15 s, and stakes once the balance covers it. The reserve moves in those coarse steps rather
  than tracking the fee to the wei because the amount is public next to the stake: on the
  bundled Sepolia set every quiet-fee registration sends the same 0.012 ETH, so the amount does
  not single out its sender. Top-ups after a partial payment are rounded up to 0.0001 ETH.
- With the first amount it prints the Layer-0 advice from `docs/PAYMENTS.md`: the address, amount
  and stake are public and link the sending wallet to the membership (not to its use), so send
  from a fresh address funded through a large shared pool (Railgun, Privacy Pools, a CEX
  withdrawal) and send exactly the quoted amount. After the stake it prints the leftover gas
  money still in the funding wallet and says it is tied to the stake: keep it for a later
  top-up or send it on to a fresh address, not back to the wallet that funded it. The same command resumes after Ctrl-C and reuses the key; an already-staked
  identity is reported before anyone is asked for money. `--wait-timeout <seconds>` (default
  3600; `0` quotes once; `SHADENET_FUNDING_POLL_MS` sets the poll) bounds the wait; an unfunded
  wallet at the deadline exits 4 naming what is still missing. The quote signs nothing and never calls `eth_estimateGas` (an
  unfunded sender cannot be estimated against), which is why the reserve is a ceiling; what
  the registration does not spend stays in the wallet. `--key-file`, the environment key and
  the loopback Anvil default are unchanged.
- Proven live on 2026-10-11 against the bundled Sepolia set `0x789967F0…680b`: a fresh identity,
  `shadenet register-member --identity …` with no key, funding wallet
  `0x33ec7E53E143e2065887Bd5D5d7EB47159D72982` quoted 0.0116 ETH (0.01 bond + 1 600 000 gas at the
  1 gwei floor, the ceiling at the time); the deployer sent exactly that
  (`0x80dd0656d783f4279fa06e4448e1d3f40672b0f9369401a88bb1456d2cbe67ef`, block 11897250); the
  waiting command saw it on its next poll and staked
  (`0xd0ebc6fbc3ca69fbf95a490b0205d4f70c89ccad88f500f139f3e9faf1ea8a17`, block 11897251,
  1 471 267 gas at 0.001 gwei, `member-status` → `active`, index 14), leaving 0.0016 ETH in the
  wallet. Two earlier one-hour waits also ran to the deadline and exited 4, and retried two
  transient RPC errors (`eth_call: expected 0x-hex data`, a 15 s timeout) without losing the
  wait. The stake used more gas than the first live registration (1 317 674), and the signer
  prices at estimate + 20 % (about 1.77M), so the ceiling moved from 1 600 000 to 1 800 000 after
  this run, and the reserve ladder above replaced the per-fee figure: the quote is now 0.012 ETH
  at quiet fees.
- `shadenet init` prints the keyless `register-member` command and says where the funding
  wallet will be created; `--key-file` is mentioned as the alternative.
- The JavaScript `shade-tree register-member` does the same with no `SHADE_TREE_REGISTER_KEY` on a
  remote RPC: `--funding-key <path>` / `SHADE_TREE_FUNDING_KEY` (default `~/.config/shade-tree/funding.key`),
  `--wait-timeout`, `SHADE_TREE_FUNDING_POLL_MS`, exit 4, same quote and the same printed
  lines. The arithmetic, rounding, key file and wait loop live in
  `packages/node/lib/funding-wallet.mjs` with a selftest (quote and reserve ladder, privacy text, rounding, owner-only
  creation and reuse, refusal of a world-readable or malformed file, the wait loop against an
  injected clock: one quote, progress on partial payments, a retried RPC error, exit 4 at the
  deadline, no quote for a staked leaf).
- Library: `Wallet::generate()`, `member::fee_terms` (factored out of the signer, same
  numbers), `member::funding_quote` / `FundingQuote` / `REGISTER_GAS_CEILING` / `QUOTE_MIN_FEE_PER_GAS`; the bond
  checks `register` performs moved into `tier_bond`, shared with the quote. Tests cover the
  quote arithmetic and the staked / wrong-chain refusals against the mock RPC, the owner-only
  creation and reuse of `funding.key` (and the `chmod 600` refusal), the default key location,
  the parser, and the rounding.

### Monitoring

- The compose monitoring bundle scraped the heartbeat on 9102 and the Elder on 9103; the defaults
  are heartbeat 9103 and Elder 9100, so `HeartbeatDown` and `BootnodeDown` fired on a healthy host.
  `RpcEndpointFailing` and `CanopyPinDrift` used `severity: warn` and had no `component`; they now
  use `warning` with `component: rpc` and `component: fleet`. `monitoring/alerts.selftest.mjs`
  checks both (labels on every rule, compose ports against `bootstrap.sh`).
- `CanopyPinDrift` compares release versions, not commits. The published node image is built at the
  release tag's commit while systemd hosts run the record's commit; both report the record's
  version, so the orbital-one container (0.7.4 at 6709328) no longer fires it next to the fleet
  (0.7.4 at 114065d). A role left on another release still fires; an off-pin commit on one host is
  `CanopyOffRecordPin`'s job. Checked with `promtool test rules`: same version and two commits stays
  quiet, while two versions fire after 30 minutes.

- The uptime probe accepts a comma-separated `SHADE_TREE_DIR_SIGNER`, which is what the record sets
  for a canopy with two Elder Trees. It passed the joined string to `verifyDirectory` as one key, so
  every check failed with `directory:signer-not-pinned` and the lab vantage point reported the Elder
  unreachable while it served a fresh, signed directory.
- The Sepolia record pins `services.*.commit` to 114065d, the commit the fleet runs (written with
  `scripts/record-canopy.mjs`, as agent-devops' copy already was). It still named 954216e from 0.7.2,
  so the probe reported every Elder off pin.

### Dependencies

- quinn-proto 0.11.16 → 0.11.19 (`cargo update -p quinn-proto`, lock only; it arrives through
  arti/reqwest). RustSec published five advisories against 0.11.16 on 2026-10-12
  (RUSTSEC-2026-0339 to -0343, stream-reassembly and connection-ID memory exhaustion; fix
  >= 0.11.17), which turned the supply-chain audit red on every PR, including #353. `cargo audit`
  and `cargo deny check advisories` are clean on the new lock; the workspace builds `--locked`.
- docker/setup-qemu-action v3 → v4.4.0 in `node-image` (Dependabot #256).
  - Without a push, `node-image` now also builds the arm64 image through QEMU (neither loaded nor
    pushed), so a QEMU or base-image break shows up on a dispatch instead of during a release.
  - Checked with a dispatch on the branch (run 37545890531, `push=false`): the amd64 build and
    smoke test passed, and the arm64 build through QEMU v4 passed.
- toml 0.8 → 1.1 for `config.toml` (Dependabot #263). toml 1.x gates `from_str` behind its `serde`
  feature, so the dependency now enables `["parse", "serde"]`; Dependabot's version alone did not
  compile.
  - A new corpus test pins every config people have, field by field: what `shadenet init` writes,
    what agent-devops renders for Hermes, and every key at once with inline comments, a literal
    string, a multi-line array with a trailing comma, and CRLF line endings.
  - It also checks that an unknown key (named in the error), a wrong type, a duplicate key and
    broken syntax stay errors.
  - It passes unchanged on 0.8 and 1.1.
- snarkjs 0.7.5 → 0.7.6 in `packages/sdk`, which proves exit/withdraw actions in the browser
  (`proveAction`; Dependabot #257). The repo's hoisted snarkjs, used by the nodes and the JS client
  for RLN proofs, stays 0.7.5.
  - Checked across versions:
    - a fresh SDK exit proof (0.7.6) verifies under the hoisted 0.7.5; this is now a permanent
      check in `sdk.selftest`;
    - the on-chain `WithdrawGroth16Verifier` accepts it on Anvil and refuses it with a tampered
      address;
    - the pre-bump `testdata/withdraw-proof.json` fixture still verifies.
- @noble/curves 1.2.0 → 2.4.0, the browser backend's ed25519 (Dependabot #259). The import is
  `@noble/curves/ed25519.js`; sign/verify (RFC 8032, `zip215: false`) are unchanged.
  - ethers, @semaphore-protocol/proof and @zk-kit/lean-imt keep their own nested 1.x.
  - `test/crypto-backends.selftest.mjs` (32 checks), directory forward-compat under both backends
    and the SDK conformance vectors pass.
  - The stake page bundle is byte-identical.
- @noble/hashes 1.3.2 → 2.4.0, the browser crypto backend's sha256 and sha3-256
  (`packages/node/lib/crypto-browser.mjs`; Dependabot #260, merged as #330). v2 exports explicit `.js`
  subpaths, so the imports are `@noble/hashes/sha3.js` and `@noble/hashes/sha2.js`.
  - New `test/crypto-backends.selftest.mjs` (32 checks) pins the browser and Node (OpenSSL)
    backends to each other: FIPS known answers, the RFC 8032 ed25519 vector, cross-verification,
    and refusal of a corrupted or non-canonical-S signature.
  - The stake page bundle is byte-identical.
- chacha20poly1305 0.10 → 0.11, the XChaCha20-Poly1305 seal on passphrase-protected
  `identity.json` (Dependabot #262, merged as #329). It moves to `hybrid-array` (the key from the
  32-byte array, `XNonce::try_from` / `from`).
  - Checked in both directions: every pre-bump fixture opens, and a file locked by the new build
    opens with the v0.7.4 CLI and the JS reader.
  - New fixture `rust-init-locked-chacha011.json` (`vectors.json` `lockedChacha011`).
- scrypt 0.11 → 0.12, which derives the key for passphrase-protected `identity.json` (Dependabot
  #266). `Params::new` no longer takes the output length; the 32-byte key buffer sets it, so the
  key is identical.
  - Checked in both directions:
    - the existing Rust- and SDK-locked fixtures open under the new code;
    - a file locked by the new build opens with the v0.7.4 (scrypt 0.11) CLI and with the JS
      reader, to the same secret.
  - New fixture `testdata/identity/rust-init-locked-scrypt012.json` (`vectors.json`
    `lockedScrypt012`), read by both test suites.

### Record RPCs: publicnode out, tenderly in (task 19)

- The Sepolia record's second member-set RPC was publicnode, which intermittently answers the
  member-set `eth_getLogs` replay with `code 4444, pruned history unavailable`. That made
  `doctor` fail, and SearXNG's proxy refused every CONNECT. It is replaced by
  `https://sepolia.gateway.tenderly.co`; the list is now ethpandaops, tenderly.
- Checked 2026-10-06:
  - tenderly returns the full log from the set's deploy block and takes a burst of 20 calls
    without throttling;
  - the Rust client's `doctor --rpc` reports "member log complete (7 live / 11 slots)";
  - both v4 preflights pass;
  - the JS root provider resolves `finalized` to a block number before `eth_getLogs` (tenderly
    rejects the tag itself).
- Rejected: 1rpc.io (HTTP 429/400 under the preflight), drpc and onfinality (range limits), and
  Blast (shut down).
- `scripts/deploy-contracts.mjs` defaults to the same pair for future records.
- The stake page bundle is rebuilt; its only change is this URL.

### `shadenet proxy --preopen`: a session book ready before the first request

- A cold first request spent most of its time proving and opening a session book: 8 s or more
  through a nearby node from a running proxy, and 68 s through Singapore from New York (task 71).
- `--preopen` (`SHADENET_PREOPEN=1`, `preopen_books = true` in `config.toml`) opens a book ahead
  of requests: one at start, then again after a book idles out or runs dry, but only while
  requests came in within the last 10 minutes. An idle proxy stops spending proofs.
- Each book costs one proof of the epoch's budget. A pre-open needs at least two proofs left, so
  one stays for a request, and it never opens a second book while one still has tickets.
- No wire change: a session initialization already carries no target (its signal binds the node,
  class, nonce and book digest). The node accepts it as today.
- Measured on the live canopy (2026-10-06, via gcc-shade-1): the book was pre-opened at start; the
  first request then spent ticket 0 directly and returned in 9.9 s.
- Off by default.

### CLI output names the budget, not a tier

- The public record has one tier, so `init`, `doctor`, `status` and `plan` no longer print
  "tier 8", "(tier 8)" or "1 tier(s), default tier 8". They state the budget instead:
  "8 sessions per 60s epoch" (with session tickets) or "N tunnels per epoch".
  - `doctor` names the tier count only for a record that lists several.
  - `--json` keeps `tier` and `limit`; the `--limit` flag is unchanged.
- `status`: the epoch line said `tunnels used 0, left 8` next to `48 tunnel(s) per epoch`. It now
  says `sessions (6 tunnels each) used 0 of 8, left 8`, so the two numbers agree.
- `status`: the node line silently stopped at six nodes. It now adds `, +N more`; `--json` lists
  every node.
- `plan` advice no longer suggests "tier N would do it in one epoch"; the plan's
  `one_epoch_tier` field is unchanged.

## 0.7.4 — forward-compatible capability verification

Clients verify a signed directory over the bytes as signed and tolerate capability fields they do not recognize, instead of rejecting the directory. A future `caps.*` field no longer bricks an installed client the way `caps.sets` did to v0.7.0; interpretation still ignores unknown fields. Symmetric in the Rust client and the JS node, with a previous-release conformance vector. No new signed capability field ships until this release is the floor.

## 0.7.3 — first-run polish

The one-tier launch set plus: init shortens the leaf it prints so it cannot be pasted where the identity commitment belongs, and doctor reports a pruned backup RPC as a note for clients instead of a failure.

## 0.7.2 — one tier, more bandwidth

Signed and hashed v4 wire strings are unchanged (`test/wire-freeze.selftest.mjs`); `research-v2`
is a new session class next to `research-v1`.

### Client first run (fresh-install trial of main, 2026-10-05)

- `shadenet init` shortens the leaf (`leaf 103528278813.. (tier 1), derived from it; not for
  staking`) when it prints the identity commitment. The two were full numbers of similar length on
  adjacent lines, the stake page cannot tell them apart, and staking the leaf locks a bond nobody
  can withdraw.
- `shadenet doctor` no longer exits with a `fail` on a healthy fresh install because one fallback
  RPC in the record has pruned history (publicnode: `pruned history unavailable`). For a client,
  when another endpoint returned the complete member set, a failing endpoint is a `warn` saying
  there is nothing to do on this machine. `shadenet doctor --rpc` (operators) still fails it.

### Node operators: the first hour (orbital-one join, 2026-10-05)

- An Elder's refusal is logged as one: `heartbeat rejected` with the Elder's `err` and, for
  `not-staked` and `bad-operator-sig`, a `fix` field. It used to read `heartbeat transport failed`
  with `reason: transport-error`, and the reason was dropped. A 4xx reply other than 408 and 429 is
  no longer retried four times by the Tor HTTP helper; the error carries `status` and `reply`.
- `shadenet-node check --probe` reaches each Elder again (it failed on every Elder with
  `Cannot read properties of undefined`) and prints its node count, admission and commit.
- `shadenet-node status` adds `listed`: how many Elder Trees accepted the last announce, and when.
- A running node checks its record source every 15 minutes. When the set, the Elder Trees, the
  proof artifacts, the epoch or the status moved on, it logs a warning naming the change and
  `status` shows `recordDrift`; it keeps serving what it started with until restarted.
- `shadenet doctor` judges the state-directory path with fs-mistrust, the library embedded Tor
  uses, so a group-writable directory of the user's own self-named group (Ubuntu's `user:user`
  with umask 002) no longer reads `fail` while Tor starts fine.
- The Operators page and `docs/OPERATOR.md` stake and sign before the node runs, through the node
  image (no npm package needed), and the run line carries the compose file's hardening flags.

### The proxy is a scheduler (ADR 0013, #229)

- Budget queue: with the epoch budget spent, `shadenet proxy`, `mcp` and `fetch` hold a request
  for the next epoch instead of answering `429 budget_exhausted`, up to `--max-wait` (default two
  epochs; `SHADENET_QUEUE_MAX_WAIT_SECS`, `queue_max_wait_secs`). A queued `200` carries
  `X-ShadeNet-Queued`; a refusal carries `X-ShadeNet-ETA`. `--no-queue` restores the old contract.
  The Rust SDK queues only when asked (`Config::queue_max_wait`, `Client::wait_for_budget`,
  `connect_queued`); the JS SDK keeps the 429 contract (dogfood #235).
- `shadenet plan --url …|--count N [--json]`, the MCP tool `shadenet_plan` and
  `GET /_shadenet/plan?count=N` say what a batch costs: tunnels available now, epochs needed,
  seconds until the last tunnel, and the tier that fits it in one epoch. `status` gains `queue`,
  `plan` and `nodes`.
- Session class `research-v2`: `research-v1` with a 60 s idle limit instead of 15 s, so a client
  that opens one connection at a time keeps its book. Nodes advertise every class they serve and
  clients prefer v2. A client opens one book per node at a time; concurrent tunnels share the
  first proof's book (dogfood #231).
- Same-envelope failover: a root refusal (`wrong-group-root`, `gate:*`) on a plain tunnel envelope
  moves the same bytes to the next node; an onion dial is retried once at the same node; a session
  init that fails in transport or with `upstream:*` is retried once at another node with a new
  slot (dogfood #232, #233).
- `shadenet run` keeps the caller's `NO_PROXY` and bypasses a default list of model-API and
  telemetry hosts (`--no-default-bypass` turns it off); `shadenet proxy --targets` is an
  allow-list that refuses other hosts with `403 target_not_allowed` before anything is spent
  (dogfood #230).
- `status`, `plan` and `fetch` use a proxy that is already listening; `--direct` starts an own
  client (dogfood #236).
- Warm circuits to the two best nodes (`--warm N`, `--no-warm`, `SHADENET_WARM_NODES`); metrics
  `shadenet_queue_depth`, `shadenet_queue_next_slot_seconds`, `shadenet_queued_total` and
  `shadenet_queue_wait_seconds_total`.

### CLI

- `shadenet init` prints the bond in ether with the tier and the network name ("tier 1 (1 session
  per 60s epoch) for a bond of 0.01 Sepolia ETH on Sepolia") instead of wei and a chain id
  (dogfood #239, #246).
- `shadenet doctor`: the umask probe file is unique per call, so concurrent callers no longer
  collide (#247).

### Node and operations

- Bootstrap renders the admitted contract list into the heartbeat unit as well as the gateway
  unit, so a node advertises its sets (`caps.sets`); the v4 role's postflight expects the earliest
  deploy block across the record set and `shade_tree_extra_sets` (#252).
- `node-image.yml` is a reusable workflow: `release.yml` calls it for every tag, and it can be
  dispatched for an existing tag. Its smoke test no longer dies on a closed pipe, which had kept
  the 0.7.1 release run from pushing the image (#248).
- Fleet records: both deployment records are pinned to `190d643` and every node admits the
  production set and the staging set; `package-lock.json` carries the `shadenet-node` bin entry;
  `docs/STAGING-REHEARSAL.md` section 12 records the two-set roll (#255).

### Docs

- Dogfood report (`docs/DOGFOOD-2026-10-01.md`): six tasks timed on the staging canopy and eleven
  ranked findings, filed as #230 to #240. The agent docs, `llms.txt` and the README install line
  moved from v0.7.0-rc.1 to v0.7.0 (#241).

## 0.7.1 — the node container

- `ghcr.io/dmarzzz/shadenet-node:<version>`: Tor + the JS node + its heartbeat in one image, run from a deployment record alone (`SHADENET_RECORD`). `shadenet-node run | check [--probe] | identity | authorize | status | retire`; ten knobs as `SHADENET_*` or `/state/node.toml`, including `sets` (one node admitting several staked sets); any explicit `SHADE_TREE_*` still wins. Published multi-arch and attested by the release workflow.
- `bootstrap.sh` and the v4 role take `SHADENET_SETS` / `shade_tree_extra_sets` for the same thing.
- The operator page, OPERATOR.md, JOIN.md, CONFIG.md and docker/README.md lead with the container; the stale "blocked by #6" note is gone.

## 0.7.0 — ShadeNet research preview on Sepolia

The launch release. The fleet, the site, both SDKs and the `shadenet` binary read one
production record, `network/sepolia/deployment.json`, deployed 2026-09-30 from the final
economics (H2) with the PSE trusted-setup verifier (H3). Signed and hashed v4 wire strings are
unchanged (`test/wire-freeze.selftest.mjs`). `docs/LAUNCH-REPORT.md` is the launch gate line by
line with evidence.

### Launch

- Production contracts on Sepolia: `StakedReputationSet` `0xDEB294E6e9ad6A3FcBDeFfD1F67aC9678AC94bBC`
  with the ceremony `WithdrawVerifier`, all four contracts Sourcify `exact_match`; the earlier set
  `0xEB67…4275` is retired (CHAIN-1). The record lists the RPC failover order (ADR 0012).
- Economics final (H2, #212, `docs/ECONOMICS.md`): tier 1 = 0.01 ETH, tier 8 = 0.08 ETH, 24 h
  unbonding, slash bounty 1/10, 24 sponsor seats, session tickets on.
- Trusted setup: PSE's finalized RLN ceremony adopted for both circuits after an independent
  re-verification from public inputs (H3, #214, `docs/ceremony/PSE-VERIFICATION.md`, two archive
  mirrors). The dual-VK window closed with the production record: only
  `rln-ae43614cd02ebe95` is accepted, `security.proofArtifacts` is `trusted-ceremony`,
  `circuits/rln/previous/` is gone, and `deploy/v4/preflight.mjs` reads the lock's `CEREMONY`
  trust value.
- The Get access page and its status API build from the production record; install lines pin
  v0.7.0 (#216, #218, #222).

### Protocol and SDKs

- Session tickets (#103, ADR 0011, #205): with the record's `sessionTickets` switch on, one RLN
  proof per epoch buys a gateway-bound ticket good for several tunnels inside the epoch's payload
  budget; shared vectors, Rust client, JS node and `@shadenet/sdk` all agree. Off by default in
  code; on in the launch record. Units render the switch (#221, #225).
- Every Elder hears every node and the Lab reads the record's `elders[]` (ADR 0012, #213, #224).
- Member-set replay verified against the contract's counters, fail closed on an RPC that returns
  an empty log page (#207); v4 preflight retries a missing receipt (#209) and checks fallback RPCs
  for current state (#217).

### Ops and release

- The JS node lives in `packages/node/` (#202) and the compatibility shims are gone (#208).
- Staging rehearsal report (M7, `docs/STAGING-REHEARSAL.md`, #209, #219, #223, #224): every
  launch-gate line run on the staging canopy, including a browser stake, Hermes and SearXNG
  through the canopy, Elder failover, an RPC outage, an alert round trip and a release from a tag.
- Release: Intel macOS live binary (#198), `--version` names the commit (#199), packageable crates
  and a tag gate (#191), prerelease handling and a Homebrew tap step with a deploy key (#194, #211),
  the publish dry-run passes a dist-tag for prereleases (#206); `install.sh` glibc and aarch64
  loader fixes (#220).

### Dependencies

- brace-expansion 2.1.7 / 5.0.12 (GHSA-q2hr-2g5m-vwhr and related, #201, #203, #204); routine
  npm, cargo and Actions bumps.

## 0.7.0-rc.1 — ShadeNet research preview, release candidate

First release cut from a tag under the ShadeNet name; a prerelease, so it never becomes "Latest"
and the fleet rolls to it on staging only. Work toward the ShadeNet research preview on Sepolia.
Signed and hashed v4 wire strings are unchanged (`test/wire-freeze.selftest.mjs`). The contracts
change and take effect with a fresh deployment: staging is live (`network/sepolia-staging/`);
production waits for the economics and the trusted setup.

### Contracts

- Burn 90% of each slashed member bond instead of paying it all to the slasher (#115, audit 2.1.1).
- The set derives each leaf from the identity commitment and the tier it proves; zero and
  non-canonical commitments are rejected; exit and withdraw proofs bind chain, contract and leaf
  index (#136, audit 2.1.2 to 2.2.1).
- The paid set burns a slashed identity at every tier and refuses to re-insert it; the registrar
  refuses before charging (#181, audit 2.3.3). The audit's reproductions are regression tests.
- Economics as config: `network/<net>/economics.json` in, a read-back-verified deployment record
  out; production refuses placeholder economics (#177). Staging deployed and source-verified on
  Sourcify's v2 API (#187).
- The internal audit report and a finding-by-finding index (#151).

### SDKs and clients

- Session tickets behind the `sessionTickets` switch (#103, ADR 0011): one RLN proof buys a
  `research-v1` book of six single-use tunnel tickets at one node, spent with proof-less
  envelopes on the v4 port; shared byte ceiling, shaping, lifetime and idle limits per book; the
  onion-signed `session` capability; the same vectors in the node, the JS client, `@shadenet/sdk`
  and the Rust SDK. Off by default; H2 turns it on in `economics.json`.
- `shadenet`, the Rust SDK crate, with an async proxy and the `shadenet` CLI (#155): concurrent
  CONNECTs, structured errors, a status endpoint, `shadenet mcp` for agents.
- `@shadenet/sdk`, the JavaScript SDK for browsers and Node (#135).
- Passphrase-protected identity files (#171); no panics on untrusted input (#164); Ethereum
  primitives in `shadenet::eth` replace ethers-core (#174).
- Several Elder Trees: deployment record schemaVersion 2 with `elders[]`; both SDKs use every
  Elder (#182).
- Agent docs, examples, `llms.txt`, a local API spec and an installer (#161).
- Rust CLI copy says ShadeNet and canopy (#184). The JS CLI binary is `shade-tree-node` (#134).

### Node and operations

- One-command join from the deployment record; secrets as systemd credentials; pinned Node;
  journald caps (#165). Bootstrap fixes (#167).
- RPC failover across up to five endpoints (#156); the spent-nullifier set persists across
  restarts (#159); the running commit is in `build_info` and `/health` (#158).
- Onion DoS defenses: a per-circuit stream cap and Arti proof-of-work support (#162).
- Federation dials the configured Tor SOCKS port (#168); alert rules load in Prometheus (#150);
  uptime probe hardening (#160).
- `npm run dev:offline` runs a real node and Proxy on loopback without Tor (#175).
- Every server environment variable is documented and checked (#172); SLOs, on-call and key
  backup (#166); fleet hot key rotated and split by role (#148).

### Site and docs

- ShadeNet and canopy across the site and current docs; Grove and Canopy merged into canopy.
  `/canopy` serves the network page; `/grove` and the v1/v2 Data API paths keep working (#132, #152).
- Get access page built from the deployment record: stake, status, exit and withdraw with proofs
  made in the tab (#147, #169). `/pricing` redirects to `/stake/`.
- Docs reorganized into use, run, reference, security, design and history, with a link check (#170).
- The launch runbook for the owner's gates (#185); ADR-0010, two SDKs and one spec (#130).
- Ceremony kit (#128); PSE's RLN setup passes the adoption check for both circuits (#163); the
  launch circuit set is frozen (#186).

### Build, CI and release

- Rust workspace moved to `crates/` with `shadenet-*` crates (#131).
- The JS node moved to `packages/node/` with shims at the old paths for one minor release (#202).
- Required checks: real-Tor e2e, bootstrap e2e, `cargo deny`, `cargo audit`; one Node lane per PR
  and the full matrix nightly (#153, #179); main CI is never cancelled (#183).
- Release assets for `shadenet`, Intel Mac live build, signing, Homebrew formula, GHCR image and
  publish dry-runs (#157).
- The Smithers harness is removed (#154).

### Dependencies

- arti-client and tor-rtcompat 0.46 (#127); rustls 0.23.45 (RUSTSEC-2026-0285); underscore
  1.13.8 in the ceremony kit (#133); arkworks bumps grouped (#149); routine npm, cargo and
  Actions bumps.

## 0.6.0 — Private staking and recovery

**Official Sepolia research preview.** This release still uses unaudited,
untrusted-testnet proof artifacts and testnet ETH. It is not a production anonymity
or security boundary and must not be used with real funds or sensitive traffic.

The public tier-1 Grove now has a friendly local-first staking page for humans and a
complete Node-free identity, staking, status, exit, and withdrawal path for agents.
The on-chain profile is unchanged: 0.1 Sepolia ETH admits one CONNECT tunnel per
fixed 60-second epoch with a 40 MiB combined payload ceiling.

### Added

- Added a static privacy-first staking page that creates a Semaphore-v3-compatible
  identity locally, validates imports, requires a recovery download, supports
  injected-wallet registration, and offers a public-leaf-only sponsor mode.
- Added `register-member --identity` so the Rust client recomputes and validates the
  secret, leaf, and exact tier before its first wallet or RPC interaction.
- Added native Rust `member-status`, `exit-member`, and `withdraw-member` commands.
  Exit and recipient-bound withdrawal proofs are built and self-verified locally,
  then the exact EIP-1559 call is simulated and signed locally with a separable gas
  wallet.
- Embedded the deployed withdrawal circuit artifacts in the live Rust binary and
  verified Rust-generated proof calldata against the live Sepolia verifier.

### Hardened

- Pin the browser flow to the current Sepolia chain, contract bytecode, tier, and
  exact bond; reject active leaves, insufficient balances, changed parameters, and
  reverted simulations before requesting a staking transaction.
- Reject malformed, oversized, mismatched, extra-field, wrong-tier, and duplicate
  identity/CLI inputs without printing bearer material.
- Document the precise privacy ledger: the static host can see a page load, the
  wallet/RPC sees the public registration, and the public commitment necessarily
  links the pseudonymous register/exit/withdraw lifecycle.

## 0.5.0 — Public Sepolia staking

**Official research preview.** This release uses unaudited, untrusted-testnet
proof artifacts and Sepolia ETH. It is not a production anonymity or security
boundary and must not be used with real funds or sensitive traffic.

The bundled Grove now admits any member who registers a tier-1 commitment with
exactly 0.1 Sepolia ETH. Tier 1 permits one CONNECT tunnel per fixed 60-second
epoch and caps that tunnel at 40 MiB of combined payload. Cross-gateway replay
suppression is authenticated but best-effort and fail-open, not an atomic global
reservation system.

### Added

- Added a fresh immutable public staking profile with tier 1 at 0.1 Sepolia ETH,
  compatibility tier 8 at 0.8 Sepolia ETH, a 24-hour unbonding window, and the
  real in-repo testnet exit verifier.
- Added native Rust member registration with owner-only key-file or environment
  key input, local EIP-1559 signing, exact on-chain bond discovery, receipt
  confirmation, and duplicate protection.
- Added bundled zero-configuration JS and Rust defaults for the live Elder,
  Canopy signer, staking contract, RPC, deployment block, tier, and rate policy.
- Added onion-signed node rate capabilities and fail-closed client matching for
  the 60-second epoch, 60-second root lifetime, and 40 MiB payload ceiling.
- Added a pinned runtime-bytecode manifest for the staking set, commitment
  hasher, exit wrapper, Groth16 verifier, and linked Poseidon libraries; both
  local release tests and live deployment preflight reject executable drift.

### Fixed

- Expire superseded membership roots and last-known-good RPC snapshots by wall
  clock even when no later membership event occurs.
- Reset node and light-client root history after a stale observation gap, and
  retain only the current root during RPC fallback, so recovery cannot make an
  old withdrawn-member root fresh again.
- Keep identity enrollment, registration, and egress on the same explicit tier
  in both implementations, including RPC-only overrides.
- Sort contract tier tables globally so the new limit-1 tier precedes limit 8.

## 0.4.1 — Accepted-tunnel close handling

**Official research preview.** This patch supersedes v0.4.0 for agents, but it
still uses the unaudited, untrusted-testnet proving setup and is not a production
anonymity or security boundary. Grove access remains invite-only.

Install the matching checksummed Rust `-live` binary with:

```sh
curl -q -fsSL --proto '=https' --proto-redir '=https' \
  https://raw.githubusercontent.com/dmarzzz/shade-tree-node/v0.4.1/scripts/install.sh \
  | SHADE_TREE_VERSION=v0.4.1 sh
```

### Added

- Added a hardened POSIX installer that detects the supported target, downloads
  the pinned binary and checksum over HTTPS, verifies the digest and filename,
  and installs without `sudo`.

### Fixed

- Fixed Rust CONNECT Proxy completion after proof acceptance: once the Proxy has
  sent `200 Connection Established`, a later peer-close relay error is logged as
  the end of that accepted tunnel instead of being treated as a pre-accept setup
  failure. Errors before the 200 response remain fail-closed and nonzero.
- Hardened the real-Hermes/embedded-Arti E2E so each successful agent request is
  corroborated by a new gateway acceptance while bounded retries remain within
  the eight-slot research epoch budget.

## 0.4.0 — Node-free Rust agent path

**Official research preview.** These artifacts use the unaudited,
untrusted-testnet proving setup and are not production-ready. Grove access is
invite-only: an operator must provide the signed directory, membership set, and
matching identity inputs.

For agents, download the matching checksummed `-live` asset from the release's
Assets list. It embeds Arti and the research proving artifacts, so it requires
neither Node.js nor a system Tor daemon. Live binaries cover Linux
x86_64/aarch64 (GNU and musl), macOS Apple Silicon, and Windows x86_64. Each
binary is accompanied by a SHA-256 file, an SPDX SBOM, and GitHub
provenance/SBOM attestations. For example, on x86_64 GNU/Linux:

```sh
ASSET=shade-tree-0.4.0-x86_64-unknown-linux-gnu-live
curl -q -fLO --proto '=https' --proto-redir '=https' \
  "https://github.com/dmarzzz/shade-tree-node/releases/download/v0.4.0/$ASSET"
curl -q -fLO --proto '=https' --proto-redir '=https' \
  "https://github.com/dmarzzz/shade-tree-node/releases/download/v0.4.0/$ASSET.sha256"
sha256sum -c "$ASSET.sha256"
chmod +x "$ASSET"
./"$ASSET" --version
```

Follow the [agent install and enrollment guide](https://github.com/dmarzzz/shade-tree-node/blob/v0.4.0/docs/AGENT.md),
including checksum and attestation verification, before running the binary.
macOS binaries are not notarized; source/package registries remain intentionally
unpublished for this binary-first preview.

### Added

- Added a Node-free Rust member enrollment command that writes an owner-only
  identity file, emits only the public commitment for operator admission, and
  can opt into a local version-2 membership set for demos.
- Added a native `shade-tree run -- <command>` wrapper for process-scoped,
  fail-closed authenticated proxy routing without exposing the member identity
  or operator configuration to the child process.
- Added `shade-tree proxy-token` and mandatory loopback Proxy authentication so
  another local OS account cannot spend the member's RLN slots.
- Added the reusable `shade-tree-egress` Rust crate and a long-lived Proxy
  lifecycle that shares one bootstrapped Arti base while giving each CONNECT
  tunnel a separate circuit-isolation view.

### Changed

- Made the checksummed Rust `-live` binary the primary agent distribution; the
  JavaScript package remains the operator and contributor path.
- Expanded the native live-release matrix and kept every binary paired with a
  checksum, provenance attestation, and SBOM.

## 0.3.0 — Shade Tree research preview

### Changed

- Renamed the project, package, CLI, services, metrics, paths, Rust crates,
  JavaScript API, and configuration surface to Shade Tree.
- Introduced the `shade-tree run -- <command>` process wrapper for proxy-aware
  agents and local tools.
- Moved the protocol to explicit v4 and rotated every name-bearing signature
  domain.
- Reworked operator defaults for safer service isolation and clearer
  co-location guidance.
- Replaced the public README and research-note presentation with the minimal
  Shade Tree identity and banner.

### Compatibility

- v3 and unversioned envelopes are rejected.
- Old configuration names have no compatibility alias.
- Capability, operator, and receipt records must be re-signed.
- Exit and withdrawal paths require contracts deployed with the new contexts.
- The checked-in Sepolia records describe the earlier research deployment.

See [`docs/history/MIGRATING-TO-SHADE-TREE.md`](docs/history/MIGRATING-TO-SHADE-TREE.md) for
the rollout sequence.

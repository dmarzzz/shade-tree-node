# On-chain deploy runbook: persistent `GatewayRegistry` + `StakedReputationSet` (+ `PaidAccessSet`, §9)

Task: **T-DEPLOY-7** — a persistent on-chain deployment of the stake contracts, wired to
an operator's v4 fleet (Sepolia or a chosen L2). The checked-in Sepolia `contracts.json` is a
retired pre-v4 deployment bundle, so do not enable it as a runtime preset. Since 2026-09-03, the
adjacent `deployment.json` explicitly reuses its compatible staking set, gateway registry, RPC,
and deploy-block metadata for the live invited-and-staked v4 research canopy. Create a new current
contract/runtime record for other fleets rather than silently reviving the historical bundle.

## ShadeNet: deploy from `economics.json` (current)

The ShadeNet staking contracts are deployed by one wrapper,
[`scripts/deploy-contracts.mjs`](../scripts/deploy-contracts.mjs), on any chain the
`public-stake-v1` profile allows. The allowlist is one table,
[`packages/node/lib/stake-profiles.mjs`](../packages/node/lib/stake-profiles.mjs): Sepolia
(11155111) and Ethereum mainnet (1). The record validator, the controller preflight, the wrapper
and the bytecode manifest check read it, and `DeployRegistry.s.sol` carries a Solidity copy that a
selftest holds equal. Nothing in the wrapper is specific to one chain, and nothing is taken from
another network's files. Each network supplies its own inputs:

| Input | Where | What it decides |
|---|---|---|
| Economics | `network/<network>/economics.json` | tiers and bonds, default tier, unbonding, slash split, session tickets, and `chainId`: the chain the network is on |
| Rehearsal marker | `"rehearsal": true` in the same file | exempts the network from the production gate (below); honoured on testnets only |
| Launch approval | `network/<network>/launch-approval.json` | on a chain where ETH has a price (Ethereum mainnet), which stages may broadcast (below). Not needed on Sepolia or for a `--fork` run, with or without `--fork-out` |
| Record template | `network/<network>/deployment.json` if it exists, else `--record-template <file>` | everything in the record that is not the staked root: protocol, rate policy, services, Elder, artifacts, and the network's own `security` block and `admission.operatorAuthorization` |
| GatewayRegistry | the template's `elder.gatewayRegistry`, or `--gateway-registry` | the registry the record points Elders at; it is reused, never deployed here, must have code on the network's chain and, when the template's `elder.admission` is `stake`, must answer `isStaked(address)` with a bool |
| Deploy RPC | `--rpc-url` or `SHADE_TREE_RPC_URL` | where transactions go, and the fork source. Only Sepolia has a public default |
| Record RPC | `--record-rpc-url` | the public endpoints written into the record. On Sepolia it defaults to the deploy RPC; on any other chain a real deploy must name it. Every endpoint is asked for its chain id before anything is sent, and the deployed set is read back through each one before the record is written |

The wrapper validates the economics, resolves the chain (`chainId` in the file, or `--chain-id`
when the file names none; both must agree and be on the allowlist), and refuses an RPC whose
`eth_chainId` is any other chain. It builds the record it would write with stand-in addresses and
runs both record validators on it before a transaction is sent, so a record that cannot be
committed (an `http://127.0.0.1` deploy RPC as the record's RPC, a URL with credentials) stops the
run before the spend, not after it. It asks every endpoint the record will carry for
`eth_chainId` and stops, still before the spend, when one reports another chain or does not
answer; the refusal names the endpoint by its place in the list and its origin, never by a path
or query. It checks that the registry has code. When the template's `elder.admission` is
`stake` it also makes the Elder's own read, `eth_call isStaked(address)` about a fixed probe
address through the deploy RPC, and requires one 32-byte word that is 0 or 1: a revert, no data
or any other shape is a refusal that names the address and the call, because a record pointing
at some other contract would leave the Elder unable to admit anyone. With `admission: "open"`
the Elder never reads the registry and only the code check applies. This checks the interface,
not the identity: no committed file pins a GatewayRegistry runtime (its bond and unbonding are
immutables, so two registries differ in code). It checks that the pinned
Poseidon libraries match the manifest's hashes on that chain, builds the four contracts linked
with that pair, holds the build to the manifest, signs and submits each creation itself (below),
reads every constructor value, getter and runtime bytecode back
through the preflight on-chain gate, and writes `network/<network>/deployment.json` plus an audit
trail in `contracts-deploy.json` (chain id, commit, economics and artifact-lock hashes, every
CREATE transaction). The read-back runs through the deploy RPC and then through each of the
record's endpoints (the first with the deploy history, a fallback for current state, as
`deploy/v4/preflight.mjs` reads a record). An endpoint that does not show the deploy is asked
again for up to 15 seconds; if it still disagrees no record is written. Run the same command
again once the endpoint list is right: it adopts the four creations and sends nothing.

**The production gate.** Every `--broadcast` and `--from-broadcast` needs final economics (H2)
and ceremony keys (H3). The gate reads a field, never the network's name: the only exemption is
a network whose `economics.json` says `"rehearsal": true` on a chain that allows rehearsals
(Sepolia). A `--fork` run sends nothing real and is never gated.

| Network | Chain | Marked rehearsal | Broadcast allowed |
|---|---|---|---|
| `sepolia-staging` | 11155111 | yes | yes, with placeholder economics and dev keys |
| `sepolia` (production) | 11155111 | no | after `status: "final"` (H2) and ceremony keys (H3) |
| `mainnet` | 1 | no (and the marker would not be honoured on chain 1) | no: `network/mainnet/economics.json` is a placeholder that copies the Sepolia numbers until the mainnet economics are decided (#478), and there is no launch approval |

**The launch approval.** Final economics and ceremony keys say the numbers and the keys are
decided. They do not say anyone decided to spend real ETH, and the committed artifact lock
already records a complete ceremony, so on their own they would open both stages on mainnet the
day its bond became final. On a chain where ETH has a price (a property of the chain's row in
`packages/node/lib/stake-profiles.mjs`: `realValue`, true for Ethereum mainnet, false for
Sepolia; a chain with no row counts as real value) every `--broadcast` and `--from-broadcast`
also needs the owner's decision as a file in the network directory:

```json
{
  "schemaVersion": 1,
  "network": "mainnet",
  "chainId": 1,
  "status": "approved",
  "decisionRef": "who approved what, and where that is recorded",
  "covers": ["libraries"]
}
```

`covers` lists the stages the file approves: `libraries` (`--deploy-libraries --broadcast`) and
`contracts` (`--broadcast`, and `--from-broadcast`, which records one). The libraries can be
approved on their own and the contracts added later. The run refuses, before it asks the RPC
anything, and says which of these it found: no file, a file that is not JSON, another `network`,
a `chainId` that is not the chain being deployed to, a `status` other than `approved`, an empty
`decisionRef`, or a stage `covers` does not list. Where the gate passes, the run prints the
`decisionRef`, records the file's SHA-256 in the audit file (`launchApprovalSha256`), and prints
the status of the ceremony's independent verifier statement from
`testdata/zk-artifacts.lock.json`, so the operator sees `pending` while it still is. That status
is shown and not enforced: how much outside verification a launch waits for is the owner's
decision (#478). No approval file is committed for `mainnet`. Sepolia networks need none and
their flow is unchanged; a `--fork` rehearsal on any chain needs none.

**The Poseidon libraries, once per chain.** The four contracts link `PoseidonT2` and
`PoseidonT3`. `deploy/v4/public-stake-v1-bytecode.json` pins where they are on each chain
(`libraryAddresses`, keyed by chain id; the contract and library hashes are the same on every
chain because link references are zeroed before hashing). A chain with no pinned pair gets one
first:

```sh
# Rehearse on a fork of the network's chain: creates both, checks their runtime against the
# manifest, prints the gas. Writes nothing.
node scripts/deploy-contracts.mjs --network <network> --deploy-libraries --fork --rpc-url <url>
# For real: writes the pair into the manifest under the chain id and writes
# network/<network>/libraries-deploy.json (deployer, transactions, gas). Commit both, then
# deploy the contracts.
node scripts/deploy-contracts.mjs --network <network> --deploy-libraries --broadcast --rpc-url <url>
```

The two creations are separate transactions, and the pair is pinned only when both are in. A
node can also take a transaction while its answer is lost on the way back. So the script signs
each creation itself, with the nonce, gas limit, fees and chain id fixed, and writes its hash
and signed bytes to `network/<network>/libraries-checkpoint.json` before it submits anything
(`eth_sendRawTransaction` of exactly those bytes). The entry is completed with the address and
block when the receipt is in. There is no moment at which a creation may exist that the file
does not name.

If the run stops anywhere (a kill, a closed terminal, a dropped connection, an RPC error), run
the same command again. Before it signs anything it settles every entry against the chain:

| Entry | What the chain says | What the run does |
|---|---|---|
| confirmed | receipt, address, block and code hash match | adopts it |
| confirmed | anything else | refuses; nothing is sent |
| signed | mined and successful, code matches the manifest's hash | adopts it |
| signed | mined and failed | refuses and names the hash |
| signed | no receipt, the node knows the transaction | waits for it |
| signed | no receipt, the nonce is unused, nothing else is pending on it | submits the same saved bytes again and waits; the hash is the same, so it cannot pay twice |
| signed | no receipt, the nonce was used by another transaction | refuses: the saved transaction can never be mined |

Before it submits saved bytes again, or waits for a pending transaction, the run saves the
checkpoint again itself: the entry it read was written by another run, which may have stopped
because the file could not be made durable. If that save fails nothing is submitted. No
`eth_sendRawTransaction` leaves the process unless the same process has, in that run, written
and synced the entry for exactly those bytes.

It then signs only the libraries that have no entry. It never signs a second creation for a
library that has an entry, and it never raises the fees of a saved transaction. If one is stuck
on its fee, replacing it is the operator's decision: send your own transaction from the deployer
with that nonce; the next run reports the nonce as used and says how to go on. A wait gives up
after ten minutes and the next run goes on waiting.

The checkpoint holds the signed transactions. Once broadcast they are public, but before
submission a signed creation is a spend authorization that anyone holding the file could submit.
So the file is written owner-only (mode 0600), and a checkpoint with any other mode is refused
until it is `chmod 600` again. A symbolic link, or anything else at that name that is not a
regular file, is refused too. Do not edit it by hand: every entry is held to
its own signed bytes (hash, signer, nonce, chain id) and to the chain, and an edit is a refusal.
The one exception is the one a refusal itself names, removing a signed entry whose nonce another
transaction has used. Do not delete the file to get past a refusal either: without it the next
run creates both libraries again.

Every file this stage writes (checkpoint, audit file, manifest) goes to a temp file beside it,
is fsynced and renamed into place, and the directory is fsynced; an error at any of those steps
stops the run, and before a submission it means the submission is not made. The stage finishes
in this order: `libraries-deploy.json`, then the pair in the manifest, then the checkpoint's
removal. A run that stops after the audit file pins the manifest on the next run and keeps the
audit file. A run that stops after the pin leaves a checkpoint beside a pinned pair; the next
run checks that the checkpoint agrees with the pair on chain and removes it. With the pair
pinned and no checkpoint there is nothing to deploy, and the command says so. A `--fork` run
reads a checkpoint the same way and writes nothing.

**The four contracts, by the same rules.** `--broadcast` signs `RateCommitmentHasher`,
`WithdrawGroth16Verifier`, `WithdrawVerifier` and `StakedReputationSet` in that order and writes
each one to `network/<network>/contracts-checkpoint.json` before it submits it: hash, nonce, the
address that nonce creates, and the signed bytes. If the run stops anywhere, run the same command
again. The table above, the file mode, the save before every submission and the rules about
editing or deleting the file apply unchanged. The contract stage adds these:

- **Same bytes.** Every entry must be byte for byte the creation this run would sign: this
  build's code, this library pair, these constructor arguments. A refusal about constructor
  arguments means `economics.json` changed since the first run: restore it. A refusal about
  creation code means the checkout or the Foundry version changed: the message names the commit
  the first creation was signed from.
- **Same economics.** The checkpoint carries a digest of the whole `economics.json` from the first
  creation on (key order and formatting do not matter). The first three creations hold none of its
  values, so without the digest a change made after them would go into the fourth unnoticed. A run
  under any other economics is refused before anything is signed.
- **Same key.** A deploy is finished with the key that started it. Another key is refused.
- **Gas.** A fresh run needs the full budget. A resumed run needs only what is left, at four
  times the current gas price.
- **Finishing.** The order is `contracts-deploy.json`, then `deployment.json`, then the
  checkpoint's removal. A run that stops before the record adopts the four creations next time
  and writes both files again. A run that stops after it finds the deploy recorded next time,
  checks the checkpoint against the chain, removes it and sends nothing. That run does not do
  source verification.
- **Once.** When `deployment.json` names a deployed set and there is no checkpoint, `--broadcast`
  is refused. The same command run again after a finished deploy, for example one killed during
  `--verify`, sends nothing. To replace the set on purpose, pass `--redeploy <address>` with the
  address the record names now. The new record names the new set, so that command is refused in
  turn when it is run again. A redeploy that stopped part way is finished by its own command.
- **`--fork`** with a checkpoint on disk rehearses finishing that deploy and leaves the file as it
  is.

**One run at a time.** Every `--broadcast` and `--from-broadcast`, the library stage included,
takes an exclusive `flock` on `network/<network>/` before it reads any state there, and holds it
until the process ends. A second run is refused and sends nothing. The kernel drops the lock when
the process ends in any way, a `kill -9` included, so there is no lock file to clean up. It needs
`flock` on `PATH` (util-linux; on macOS `brew install flock`), and without it the run is refused.
The lock covers one checkout on one machine: do not deploy one network from two.

**The key stays in this process.** `forge`, `git`, `anvil`, `sops` and the smoke are started with an
environment that has no `SHADE_TREE_DEPLOYER_KEY` or `SHADE_TREE_SMOKE_KEY`, nor any other
variable holding the same key.

`--from-broadcast <run.json>` records a deploy that `forge script DeployRegistry.s.sol` sent, by
hand or by an earlier version of this script. It is refused while a `contracts-checkpoint.json` is
on disk. `forge script` itself has none of this protection: it records a hash only when the node
answers, so after a lost answer a second run creates all four contracts again.

The library broadcast starts only when the deployer can pay for all six creations (the two
libraries, then the four contracts) at four times the current gas price. Measured on a chain id 1
Anvil on 2026-12-11: PoseidonT2 2,323,240 gas, PoseidonT3 3,612,854, the four contracts
3,733,497, all six 9,669,591. The budget is 8,000,000 for the libraries (their 1.3x gas limits,
or the node's own estimate when that is higher) plus 5,000,000 for the contracts. A `--fork`
rehearsal of the contracts on a chain with no pinned pair creates the libraries on the fork
first, so it exercises all six creations.

```sh
# Rehearse on an anvil fork of the network's chain: deploy, read back, then register -> exit ->
# 24 h -> withdraw -> slash with real Groth16 proofs. Writes nothing under network/.
node scripts/deploy-contracts.mjs --network sepolia-staging --fork
node scripts/deploy-contracts.mjs --network sepolia --fork

# Deploy for real, then source-verify (Sourcify always; Etherscan when ETHERSCAN_API_KEY is set).
SOPS_AGE_KEY_FILE=~/agent-devops/keys.txt node scripts/deploy-contracts.mjs --network sepolia-staging \
  --broadcast --verify --key-from-sops ~/agent-devops/secrets/shadenet/deployer.sops.yml

# Or all of it for staging in one command (scripts/staging-up.sh --fork rehearses it; --resume
# finishes the withdraw after unbonding):
scripts/staging-up.sh

# Smoke the real deploy. It stops after the exit; rerun with --resume after unbonding.
SHADE_TREE_SMOKE_KEY=... node scripts/smoke-staking.mjs --rpc-url <url> --contract <set>
```

A network on another chain runs the same commands with its own inputs. For a chain with no public
default RPC and a network with no record yet, that is:

```sh
node scripts/deploy-contracts.mjs --network <network> --broadcast --verify \
  --rpc-url <your node or provider> --record-rpc-url <public https endpoint>[,<fallback>] \
  --record-template <pending record for this network>
```

A chain that has no GatewayRegistry yet cannot be rehearsed with some other contract in that
field: the registry check refuses it. Start your own fork (`anvil --fork-url <url>`), create a
GatewayRegistry on it (`forge create contracts/GatewayRegistry.sol:GatewayRegistry` with an Anvil
key), and run the rehearsal against that: `--fork --rpc-url http://127.0.0.1:8545
--gateway-registry <the address> --record-rpc-url <public https endpoint>`. Whether a mainnet
network gets a registry of its own is not decided (#478). `scripts/fork-lifecycle.mjs` does these
steps for a fork of mainnet and then runs the member lifecycle on it (below).

`scripts/deploy-contracts.anvil.selftest.mjs` runs this whole path, libraries included, on an
Anvil started with `--chain-id 1` (no fork), with a network called `mainnet` in a temp directory:
the launch approval for each stage, library runs stopped before a submission, after a lost
answer, between the two creations and between the audit file and the pin, each finished from the
checkpoint, contract runs with the answer to each of the four creations dropped in turn, with a
submission that never arrives and with a kill at each step of finishing, each finished by the same
command with four creations paid for in all, and a real GatewayRegistry in the record. It needs
`anvil` and `forge` and sends nothing to a live chain.

### The lifecycle on a mainnet fork

`scripts/fork-lifecycle.mjs` runs the whole member lifecycle on an Anvil fork of Ethereum mainnet,
from a record called `mainnet-fork`, with chain id 1 kept: stake, prove, slash, exit and withdraw,
done by the Rust client and the Rust node. It is the check behind the MN1 exit criterion of #478.
No transaction reaches mainnet.

```sh
# The mainnet endpoint to fork. Any endpoint that serves state at least 1024 blocks behind its
# finalized block; a key in the URL is fine, the URL is never printed or handed to another tool.
export MAINNET_FORK_RPC_URL=<your node or provider>
node scripts/fork-lifecycle.mjs

# Without an endpoint of your own: try the keyless public ones listed in the script.
SHADENET_REQUIRE_FORK=1 node scripts/fork-lifecycle.mjs

# The same fork and record, kept up for a command of your own:
node scripts/fork-lifecycle.mjs -- <command> [args]
```

A command of your own gets `SHADENET_FORK_DIR`, `SHADENET_FORK_RECORD`, `SHADENET_FORK_RPC_URL`
and `SHADENET_FORK_CHAIN_ID`, and not your shell's environment (see "What the command is given"
below). `--work <dir>` names the directory the run writes into; it is held to the rule of
`--fork-out` and refused, before anything is created, when it lies in or leads into `network/`,
`deploy/` or the checkout.

It needs `anvil`, `forge`, `cast`, Node and a Rust toolchain (the lifecycle builds `shadenet`
and `shadenet-node` unless `SHADE_TREE_RUST_BIN` and `SHADE_TREE_GATEWAY_CMD` name them). With no
endpoint named and no `SHADENET_REQUIRE_FORK`, it prints `SKIP` and exits 0.

What happens, in order:

1. **Source and block.** Each endpoint must report chain id 1, serve its finalized block and
   serve state 1024 blocks behind it (an endpoint that keeps only the last few minutes of
   state would lose the block mid-run). The first usable endpoint's finalized block is read once
   and the fork is taken there.
2. **The gate.** A loopback server between Anvil and the endpoints. It passes on a fixed list
   of read methods, answers `eth_blockNumber` with the pinned block and reads `latest`,
   `pending`, `safe` and `finalized` as that block. Every other method is refused there and
   counted, and a refused method fails the run, whatever its name and however it is spelled.
   The only exceptions are three exact names a fork is known to ask its source and that change
   nothing: `anvil_metadata`, `anvil_nodeInfo` and `eth_getBlockAccessList` (`KNOWN_REFUSALS` in
   the script). They are refused too and listed apart. The gate is the only process that holds
   an endpoint's URL.
3. **The fork.** An Anvil that forks the gate, on 127.0.0.1, chain id 1. A real
   GatewayRegistry is created on it from this checkout's build.
4. **Deploy and record.** `scripts/deploy-contracts.mjs --network mainnet --fork --fork-out
   <dir> -- <command>` runs against that Anvil: it starts its own fork of it, deploys from
   `network/mainnet/economics.json`, reads everything back, runs the staking smoke, and then
   writes into `<dir>` what a real deploy would have written under `network/`: `deployment.json`
   (network `mainnet-fork`, the fork's own loopback URL as its only endpoint),
   `contracts-deploy.json` and `libraries.json`. The command runs while that fork is up and the
   fork is stopped when it ends, or when the run is interrupted: SIGINT or SIGTERM to the
   driver or to `deploy-contracts.mjs` stops the command and every Anvil the run started.
5. **The lifecycle.** `crates/shadenet-rln/interop/member-lifecycle-run.sh --record
   <dir>/deployment.json --expect-chain 1`. Every client call is `shadenet --network <record>`;
   the node gets the record's set, chain id, RPC, deploy block and rate policy.

| Step | Run by | What must hold |
|---|---|---|
| stake | `shadenet enroll`, `register-member --key-file` (two members) | `member-status` says active, at the record's default tier, with exactly that tier's bond; the RPC reports the record's chain id, 1 |
| prove | `shadenet-node` with `SHADE_TREE_CHAIN_ID` from the record, `shadenet egress` | the node logs that every RPC endpoint is held to chain 1; a payload sent through the tunnel comes back from a local sink |
| slash | the second member spends slot 0 twice in one epoch; the node sends `slash` | the second spend is refused as `over-spend-slashed`; the member is absent on chain; one `SlashPayout` whose reward is bond / `slashRewardDivisor` and whose burn is the rest; the receiver holds exactly the reward and the set paid out exactly the bond |
| exit | `shadenet exit-member` (Groth16 exit proof) | `member-status` says exiting |
| withdraw | `shadenet withdraw-member`, before and after the fork's clock is moved past the record's `unbondingSeconds` | refused as still bonded before; after, a fresh recipient holds exactly the bond and the member is absent |

Then, still on chain id 1: `register-member` with no key named must offer a funding wallet of its
own (exit 4) and must not pick Anvil's published account, which the client uses by itself on
chain id 31337 only; `exit-member` with no key must ask for one.

The two proofs of the slash step name one epoch, and the node takes an epoch until the end of
the one after it. The pair therefore starts in the first five seconds of an epoch (the script
waits for the next one otherwise), which leaves it 115 of the 120 seconds; each proof took about
20 seconds on a hosted runner. The run prints how long the pair took and what was left.

**No Sepolia path.** Every client call is given the record and nothing else: the script clears
the caller's `SHADE_TREE_*` and `SHADENET_*` settings and points the config directories at an
empty one. Everything the run writes goes under one work directory: its whole output, the node's
log, the output of every client call (enroll, member-status, egress, the refused withdrawal),
the identities, the node's settings and whatever the client keeps as config, state or cache.
Before the run ends every text file there is read, and the run fails if one names Sepolia or
its chain id, written as 11155111 or as 0xaa36a7 (as a number of its own, not as the same
digits inside a longer number or a hex string). In CI
(`SHADENET_REQUIRE_NETNS=1`) the lifecycle also runs in a network namespace whose only live
interface is loopback (`crates/shadenet-rln/interop/loopback-only.sh`), with one relay to the
fork's RPC port, so the client and the node cannot reach the bundled record's endpoints or any
other host; a client started there with no record must fail, as a control. With that setting a
run that cannot enter such a namespace, or does not end in one, fails. Without it, on a machine
that cannot do this (macOS, or Linux without passwordless `sudo`), the run says the network was
not blocked.

**What the command is given.** The command of `--fork-out` (the lifecycle, or one of your own)
does not inherit the environment of the shell that started the run. `deploy-contracts.mjs`
builds it: `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, the temp directory, the locale (`LANG`,
`LANGUAGE`, `LC_*`), `TERM`, `TZ`, `NO_COLOR`, `FORCE_COLOR`, `CI`, the Rust and Node toolchains'
own variables (`CARGO_HOME`, `RUSTUP_HOME`, `RUSTUP_TOOLCHAIN`, `CARGO_TARGET_DIR`,
`CARGO_INCREMENTAL`, `CARGO_BUILD_JOBS`, `CARGO_TERM_COLOR`, `RUSTFLAGS`, `NODE_OPTIONS`,
`NODE_PATH`), `SSL_CERT_FILE` and `SSL_CERT_DIR`, then the four `SHADENET_FORK_*` names, and `SHADE_TREE_RPC_URL` and `SHADENET_RPC_URL` set to the fork's URL. So an endpoint, a
deploy or signing key, a network name, a record or a contract address exported in your shell
(`SHADE_TREE_RPC_URL`, `SHADE_TREE_DEPLOYER_KEY`, `ETH_RPC_URL`, `FOUNDRY_*` and the like) does
not reach the command, and a tool of this repository that falls back to the environment for its
RPC lands on the fork. The Rust client prefers `SHADE_TREE_RPC_URL` to the record's endpoint,
which is why inheriting it would let a command send to the chain the caller had exported.

To hand one more variable on, name it: `--fork-env NAME` (repeatable, `--fork-out` only). A name
that can carry an endpoint, a key, a network, a record, a chain or a contract is refused
(anything with `RPC`, `URL`, `ENDPOINT`, `HOST`, `KEY`, `SECRET`, `MNEMONIC`, `SEED`, `PASSWORD`,
`TOKEN`, `CREDENTIAL`, `NETWORK`, `RECORD`, `CHAIN`, `CONTRACT` or `PROXY` in it, and the
`FOUNDRY_`, `ETH_`, `SHADENET_FORK_`, `ETHERSCAN`, `SOPS_`, `AWS_` and `DAPP_` families). The
driver passes four names this way: `SHADE_TREE_RUST_BIN`, `SHADE_TREE_GATEWAY_CMD`,
`SHADENET_REQUIRE_FOUNDRY` and `SHADENET_REQUIRE_NETNS`. A value the rule refuses, or any other
value, can still be given on purpose in the command itself: `-- env NAME=value <command>`. What
this does not cover: files. A config file in your `HOME` is still there for a command of your
own to read (the lifecycle points the client's config, state and cache directories at empty
ones).

What this does not show: the client dials the node over plain TCP (`--plain-tcp`, debug builds
only), so no onion service, Elder Tree, directory or heartbeat is involved, and session tickets
are not used (they bind to an onion). The node takes the record's values through
`crates/shadenet-rln/interop/record-env.mjs`, not through its own `SHADENET_RECORD` front door,
which also starts Tor. Reads use `latest` and one confirmation, because an Anvil fork never
finalizes a new block. The economics are the placeholder's. The record's Elder is a stand-in
key pair made for the run and the GatewayRegistry is one created on the fork; neither says
anything about what mainnet will have.

**Why a fork record cannot become a network.** It is never written under `network/`: the name
`mainnet-fork` exists only in the file in `<dir>`, `--fork-out` refuses a directory in or around
`network/`, `deploy/` or the bytecode manifest, and nothing in the repository is called
`network/mainnet-fork`. The rule is applied to the path as written and to the path as the file
system resolves it, so a symbolic link is judged by where it leads (the directory itself, one
of its parents, or a link that leads back into the checkout), and it is applied again after the
directory is made, right before the three files are written. No file of a fork run is written
through a name that is already there: each of the three, and the `template.json` the driver puts
in its work directory, goes to a new temp file in that directory and is renamed over its name.
A file from an earlier run, a symbolic link or a hard link at that name is replaced, and what it
pointed at is left as it was. So a `--work` or `--fork-out` directory can be used again, and a
link left in one cannot turn a fork's record into a write somewhere else. Its only RPC endpoint is `http://127.0.0.1:<port>`, which the fleet
preflight refuses in a record (`rpcUrl` must be credential-free https). `--fork-out` goes with
`--fork` only: combined with `--broadcast` or `--from-broadcast` it is a usage error, so it is no
way around the production gate or the launch approval.

In CI this is the workflow `mainnet fork lifecycle` (`.github/workflows/fork-lifecycle.yml`): pull
requests that touch its inputs, pushes to main, daily, and by hand. It is not a required check,
because it depends on an outside endpoint: the repository secret `MAINNET_FORK_RPC_URL` when set,
else the public endpoints. When no endpoint can carry the run it fails with
`FORK SOURCE UNAVAILABLE` and exit code 3; a failed deploy or step is `FAIL` and exit code 1.
The parts that need no outside endpoint run in required checks:
`scripts/fork-lifecycle.selftest.mjs` (the gate, the endpoint rules, the verdict) with the Node
suite, and `scripts/fork-lifecycle.anvil.selftest.mjs` (the driver end to end against a local
Anvil standing in for mainnet, with every method the stand-in was asked listed) in the Foundry
job.

The launch (M8) reruns exactly these commands against `sepolia` after H2 sets
`network/sepolia/economics.json` to `final` and H3's adoption PR lands the ceremony keys; the
wrapper refuses production until both are true. The deployer is
`0x62c448057273fceE5785dd5b57e40d0ff19554b1` (agent-devops `secrets/shadenet/deployer.sops.yml`).
Contracts own nothing after deployment; the GatewayRegistry is reused.

The rest of this page documents the underlying script and the v4 history.

Script: [`contracts/script/DeployRegistry.s.sol`](../contracts/script/DeployRegistry.s.sol)
(`DeployRegistry`). It deploys `GatewayRegistry` and, unless disabled, `StakedReputationSet`
+ its verifier/hasher, logs every address, and writes them to a JSON record the gateway/lib
read. The same script deploys the local anvil demo stack with its defaults: every
constructor arg comes from an env var, and the ZK verifier/hasher are taken
as **addresses** so a real pre-deployed RLN/Groth16 verifier can be wired in.

> **Broadcasting is out of scope for this repo.** This repo ships and *simulates* the deploy
> tooling only. Sending the real transactions — `--broadcast` against a live RPC with a
> funded key — is a gated **operator action**. Nothing in CI or the test suite broadcasts,
> spends funds, or touches a live chain. The commands in [§3](#5-live-deploy-operator-only)
> are the operator's to run, deliberately, on a funded key.

---

## 1. What gets deployed

| contract | constructor args | role |
|---|---|---|
| `GatewayRegistry` | `bond, unbonding, minUnbonding, owner` | gateway-operator stake the bootnode reads for `stake`-mode admission; `owner` is the slashing/governance authority (`0` ⇒ deployer). |
| `StakedReputationSet` | `bond, unbonding, minUnbonding, withdrawVerifier, hasher, extraLimits[], extraBonds[]` | member admission set (register at a tier / ZK-exit / time-locked withdraw / tiered slash) with the on-chain root (`currentRoot`, slot 3). `bond` is the DEFAULT tier (limit 8); `extraLimits/extraBonds` are the other admitted tiers (T-FEAT-8b, `SHADE_TREE_TIER_LIMITS` / `SHADE_TREE_TIER_BONDS_WEI`). Skipped when `SHADE_TREE_DEPLOY_STAKED=0`; `GatewayRegistry` skipped when `SHADE_TREE_DEPLOY_REGISTRY=0` (its address then comes from `SHADE_TREE_GATEWAY_REGISTRY` for the record). |
| `RateCommitmentHasher` | — | the real tiered Poseidon rate-commitment hasher (`commitmentOf(secret, limit)`), deployed when `SHADE_TREE_COMMITMENT_HASHER` is unset. Links the external `PoseidonT2` / `PoseidonT3` libraries (deployed alongside, or reused via `--libraries`, see §5). |
| `WithdrawGroth16Verifier` + `WithdrawVerifier` | — | the REAL Groth16 exit-auth verifier (T-DEV-1), deployed when `SHADE_TREE_WITHDRAW_VERIFIER` is unset and `SHADE_TREE_DEPLOY_REAL_VERIFIER=1`. VK = the adopted PSE trusted setup (testnet-only, T-HARD-1). |
| `MockWithdrawVerifier` | — | **testnet-only** fallback, deployed **only** when `SHADE_TREE_WITHDRAW_VERIFIER` is unset and `SHADE_TREE_DEPLOY_REAL_VERIFIER` is not `1`. NOT zero-knowledge (the secret is revealed in calldata); the script prints a `WARNING` when it deploys it. |

`minUnbonding` is the `F + E + C` lower bound (freshness window + epoch + slash-confirmation
margin) both constructors enforce, so a misconfigured short unbonding window is rejected
on deploy. See `docs/ONCHAIN.md`.

## 2. Environment variables

All optional; every one has a safe default, so the same script targets local anvil, Sepolia,
or any L2 by changing only `--rpc-url` and the env.

| var | default | meaning |
|---|---|---|
| `SHADE_TREE_BOND_WEI` | `0.01 ether` | fixed stake denomination, in wei (use a testnet-frugal value, e.g. `1000000000000000` = 0.001 ETH). |
| `SHADE_TREE_UNBONDING` | `300` | exit time-lock, seconds. |
| `SHADE_TREE_MIN_UNBONDING` | `270` | `F+E+C` lower bound the constructors enforce. |
| `SHADE_TREE_GATEWAY_OWNER` | `0` (⇒ deployer) | `GatewayRegistry` slashing / governance address. Set to a DAO/multisig for a persistent deployment. |
| `SHADE_TREE_DEPLOY_STAKED` | `1` | `1` = also deploy `StakedReputationSet`; `0` = `GatewayRegistry` only. |
| `SHADE_TREE_DEPLOY_REGISTRY` | `1` | `0` = do NOT deploy a `GatewayRegistry`; record `SHADE_TREE_GATEWAY_REGISTRY` instead (a member-set-only redeploy next to a live registry, e.g. rln-v4). |
| `SHADE_TREE_TIER_LIMITS` | `""` (default tier 8 only) | extra admitted tiers, comma-separated userMessageLimits (`"32"`, `"32,64"`): ascending, distinct, `1..65535`, `!= 8`. |
| `SHADE_TREE_TIER_BONDS_WEI` | `""` | the bond of each extra tier, wei, same length as `SHADE_TREE_TIER_LIMITS`, each nonzero (Sepolia rln-v4: `4000000000000000` for tier 32). Tier 8 always costs `SHADE_TREE_BOND_WEI`. |
| `SHADE_TREE_WITHDRAW_VERIFIER` | `0` (⇒ deploy) | pre-deployed `IWithdrawVerifier` address (must take `(commitment, limit, context, proof)`). |
| `SHADE_TREE_DEPLOY_REAL_VERIFIER` | `0` | `1` = deploy the REAL Groth16 `WithdrawVerifier` when `SHADE_TREE_WITHDRAW_VERIFIER` is unset (else the Mock). |
| `SHADE_TREE_COMMITMENT_HASHER` | `0` (⇒ deploy `RateCommitmentHasher`) | pre-deployed `ICommitmentHasher` address (must implement the TIERED `commitmentOf(secret, limit)`; the rln-v3 hasher `0x08F9a754…ae6D` pins K=8 and cannot be reused). |
| `SHADE_TREE_PUBLIC_STAKE_PROFILE` | `0` | `1` = the `public-stake-v1` profile: only on a chain of its allowlist (Sepolia, Ethereum mainnet) that also equals `SHADE_TREE_EXPECTED_CHAIN_ID`, the live registry reused, the in-repo hasher and real Groth16 exit verifier, the 3720-second `F+E+C` floor. `scripts/deploy-contracts.mjs` sets it. |
| `SHADE_TREE_EXPECTED_CHAIN_ID` | `0` (⇒ the public profile refuses) | the chain this run is for. Under the public profile the script reverts before `startBroadcast()` unless `block.chainid` equals it, so an RPC on the wrong allowed chain cannot take the deploy. `scripts/deploy-contracts.mjs` sets it from the network's economics. |
| `SHADE_TREE_RPC_URL` | `http://127.0.0.1:8545` | endpoint; also recorded into the output JSON. |
| `SHADE_TREE_DEPLOY_OUT` | `contracts/deployed.local.json` | JSON output path. Point at a scratch file for simulation; leave default for the real deploy so the gateway/lib pick the addresses up. |

## 3. Prerequisites

- **Foundry** installed (`forge --version`). The repo needs no `forge install` — the
  cheatcode interface is vendored in `test/Cheats.sol`.
- **An RPC endpoint** for the target chain. Sepolia has a keyless public one already wired
  into `foundry.toml` (`sepolia_public = https://ethereum-sepolia-rpc.publicnode.com`);
  override with your own via `SHADE_TREE_RPC_URL`.
- **A funded deployer key** on the target chain (deploy cost is a few million gas — well
  under 0.05 Sepolia ETH). Fund it from a faucet for Sepolia, or bridge for an L2.
- **The key handled via a keystore, never inline.** Do **not** paste a raw private key on
  the command line (it lands in shell history and `ps`). Import it once into Foundry's
  encrypted keystore:
  ```bash
  cast wallet import shade-tree-deployer --interactive   # paste key once; prompts for a password
  ```
  then reference it by name with `--account shade-tree-deployer` (Foundry prompts for the
  password at deploy time). Hardware wallets (`--ledger` / `--trezor`) work too.

## 4. Dry run FIRST (no funds, no live chain)

Simulate against Foundry's in-memory EVM. **No `--broadcast`, no `--rpc-url`** ⇒ nothing is
sent, no key is touched. Point the output at a scratch file so the committed
`contracts/deployed.local.json` is untouched:

```bash
SHADE_TREE_DEPLOY_OUT=cache/deployed.sim.json \
forge script contracts/script/DeployRegistry.s.sol:DeployRegistry
```

Read the `== Logs ==` block: confirm `chainid`, the bond/unbonding params, and that the
`WARNING: deployed Mock...` lines appear **only** if you intend to use the testnet mocks.
Then run the same command with your real env (`SHADE_TREE_RPC_URL`, bond, owner, verifier/hasher)
still **without** `--broadcast` to confirm the numbers before spending anything.

## 5. Live deploy (OPERATOR ONLY)

> ⚠️ **This is the LIVE, funds-spending step.** It broadcasts real transactions. Run it
> deliberately, on a chain and key you control. It is not run by CI, tests, or this repo.

```bash
# 1. Point at the target chain + params.
export SHADE_TREE_RPC_URL=https://ethereum-sepolia-rpc.publicnode.com   # or your L2 RPC
export SHADE_TREE_BOND_WEI=1000000000000000        # 0.001 ETH — testnet-frugal
export SHADE_TREE_UNBONDING=300 SHADE_TREE_MIN_UNBONDING=270
export SHADE_TREE_GATEWAY_OWNER=0x<governance-multisig>   # omit to default to the deployer
# For a real member set, also export SHADE_TREE_WITHDRAW_VERIFIER / SHADE_TREE_COMMITMENT_HASHER.
# Leave SHADE_TREE_DEPLOY_OUT unset so it writes contracts/deployed.local.json.

# 2. Broadcast (encrypted keystore; prompts for the password — no inline key).
forge script contracts/script/DeployRegistry.s.sol:DeployRegistry \
  --rpc-url "$SHADE_TREE_RPC_URL" \
  --account shade-tree-deployer \
  --broadcast
```

Add `--verify --etherscan-api-key <key>` if you want Foundry to submit source verification
in the same run (see §6 for the manual path). The broadcast writes a receipt bundle under
`broadcast/DeployRegistry.s.sol/<chainId>/` and the addresses to
`contracts/deployed.local.json`.

**`GatewayRegistry`-only** (skip the member set): add `SHADE_TREE_DEPLOY_STAKED=0`.

**Member-set-only redeploy next to a live registry (how rln-v4 was deployed, 2026-08-17):**

```bash
export SHADE_TREE_RPC_URL=https://ethereum-sepolia-rpc.publicnode.com
SHADE_TREE_DEPLOY_STAKED=1 SHADE_TREE_DEPLOY_REGISTRY=0 \
SHADE_TREE_GATEWAY_REGISTRY=0x94ECeD0C1c7a8793a5c901c8C1995C8E7039A868 \
SHADE_TREE_DEPLOY_REAL_VERIFIER=1 \
SHADE_TREE_BOND_WEI=1000000000000000 SHADE_TREE_TIER_LIMITS=32 SHADE_TREE_TIER_BONDS_WEI=4000000000000000 \
SHADE_TREE_UNBONDING=300 SHADE_TREE_MIN_UNBONDING=270 \
SHADE_TREE_DEPLOY_OUT=./cache/sepolia-rln-v4.local.json \
forge script contracts/script/DeployRegistry.s.sol:DeployRegistry \
  --rpc-url "$SHADE_TREE_RPC_URL" --private-key "$K" \
  --libraries contracts/PoseidonT2.sol:PoseidonT2:0xA20D550b5b3b99c0abB6E51d68d2a39955E69b55 \
  --libraries contracts/PoseidonT3.sol:PoseidonT3:0x82Cb42c70208a92DD5938b5f4D67C7d2313bE022 \
  --broadcast --slow
```

Simulate first (drop `--broadcast`), then broadcast. Notes from that run: `--libraries` reuses
the Poseidon libraries the rln-v3 deploy left on Sepolia (their runtime bytecode was compared
with `forge inspect … deployedBytecode` vs `cast code` first — identical apart from the
library's own PUSH20 self-address; saves ~5.4M gas); `--slow` waits for each receipt (the
deployer key was in concurrent use by `shade-tree register-gateway`); `SHADE_TREE_DEPLOY_OUT` must stay
under the repo (`foundry.toml` `fs_permissions`); `$K` is loaded into the shell from SOPS and
never echoed. Cost: 4 CREATEs, 3.37M gas, ~0.0036 ETH at ~1.0 gwei
(`network/sepolia/rln-v4-broadcast.json`).

## 6. Verify on the explorer

1. Note the deployed addresses from the `== Logs ==` block (also in
   `contracts/deployed.local.json` and `broadcast/DeployRegistry.s.sol/<chainId>/run-latest.json`).
2. Open the address on the target explorer (Sepolia: `https://sepolia.etherscan.io/address/<addr>`).
3. Verify source, either inline during deploy (`--verify`) or after the fact:
   ```bash
   forge verify-contract <addr> contracts/GatewayRegistry.sol:GatewayRegistry \
     --chain sepolia --etherscan-api-key <key> \
     --constructor-args $(cast abi-encode "c(uint256,uint256,uint256,address)" \
       "$SHADE_TREE_BOND_WEI" "$SHADE_TREE_UNBONDING" "$SHADE_TREE_MIN_UNBONDING" "$SHADE_TREE_GATEWAY_OWNER")
   ```
   For `StakedReputationSet` the constructor signature is
   `c(uint256,uint256,uint256,address,address,uint256[],uint256[])` (bond, unbonding,
   minUnbonding, withdrawVerifier, hasher, extraLimits, extraBonds), and it links the two
   Poseidon libraries (`--libraries …` as at deploy).
4. Sanity-read the on-chain params: `cast call <GatewayRegistry> "BOND()(uint256)" --rpc-url "$SHADE_TREE_RPC_URL"`
   and `"owner()(address)"` should echo what you deployed with; for the set,
   `"currentRoot()(uint256)"` (a fresh set == the empty depth-20 root
   `10354334201938752428558948798274962999644820234654929486063894213598717249307`),
   `"allowedLimits()(uint256[])"`, `"bondFor(uint256)(uint256)" 32`, `"withdrawVerifier()(address)"`,
   `"hasher()(address)"`, `"ROOT_STORAGE_SLOT()(uint256)"` (3), and
   `cast call <hasher> "commitmentOf(uint256,uint256)(uint256)" 111 32` ==
   `15363698809722346745616993869789510363416645981863858152379739283427647190637` (the JS golden).

## 7. Record the address into the fleet config

**First, commit the record** (`network/<name>/contracts.json` is the canonical per-network
truth; `network/README.md`). One command lifts address + tx hash + block from the broadcast
receipt bundle into the committed record, validates it, and refuses a chain mismatch:

```bash
NETWORK_NAME=your-v4-network
node scripts/record-deploy.mjs --network "$NETWORK_NAME" \
  --from-broadcast broadcast/DeployRegistry.s.sol/11155111/run-latest.json
git diff -- "network/$NETWORK_NAME/contracts.json"   # contracts/deployTxs/deployBlocks.gatewayRegistry filled
# a member-set redeploy: record every CREATE (set, hasher, verifiers), overwriting the old slots
node scripts/record-deploy.mjs --network "$NETWORK_NAME" --all --force \
  --from-broadcast broadcast/DeployRegistry.s.sol/11155111/run-latest.json
```

For a redeploy of an existing slot, then hand-edit the free-form keys: bump `release`, move
the previous addresses under `superseded.<old-release>`, and refresh `params` / `note` /
`liveIntegration` (see the historical rln-v4-tiers record). For a current, non-retired
record, `SHADE_TREE_NETWORK=$NETWORK_NAME` resolves `SHADE_TREE_GROUP_CONTRACT` to whatever
`contracts.stakedReputationSet` says, so the record is the switch for every named-network
caller; fleet units are flipped separately (§8).

From then on that current record can supply `SHADE_TREE_GATEWAY_REGISTRY` +
`SHADE_TREE_RPC_URL` to the bootnode, `shade-tree register-gateway`, and the client's stake
re-verification, with explicit env still overriding. The equivalent explicit bootnode form is:

```bash
shade-tree bootnode --admission stake \
  --gateway-registry <v4-gateway-registry-address> --rpc-url <operator-rpc-url>
```

Do not overwrite `network/sepolia/contracts.json` for this purpose: it is the retired pre-v4
contract record. Use a new named runtime record so the current research receipt remains distinct.

The bootnode/gateway/lib otherwise find the contracts through env vars (see `docs/CONFIG.md`,
`docs/OPERATOR.md`). After a live deploy, wire the deployed `GatewayRegistry` address in:

| var | where | purpose |
|---|---|---|
| `SHADE_TREE_GATEWAY_REGISTRY` | `shade-tree-bootnode` unit (+ `shade-tree register-gateway`) | `GatewayRegistry` address. Required for `onchain` stake mode and `register-gateway`. |
| `SHADE_TREE_RPC_URL` | bootnode + any on-chain caller | JSON-RPC endpoint for all reads/writes. |
| `SHADE_TREE_STAKE_MODE=onchain` | `shade-tree-bootnode` unit | switch admission from the `mock` (chainless) verifier to the on-chain `isStaked` eth_call. Auto-selects `onchain` when `SHADE_TREE_GATEWAY_REGISTRY` is set. |
| `SHADE_TREE_BOOTNODE_ADMISSION=stake` | `shade-tree-bootnode` unit | require a live gateway stake for admission (default is `open`). |

`register-gateway` / `register-onchain` also fall back to reading
`contracts/deployed.local.json` (`gatewayRegistry`, `rpcUrl`) when the env is unset, so on
the deployer box the JSON record alone is enough for those scripts. On the fleet, set the
env explicitly on the units (the JSON is machine-local and gitignored). For member-side
slashing wire `SHADE_TREE_GROUP_CONTRACT` (`StakedReputationSet`) + `SHADE_TREE_RPC_URL` per
`network/README.md`.

Then turn on staking end to end (per `packages/node/bootnode/deploy/README.md`):

1. Deploy (this runbook) and set the four vars above on the `shade-tree-bootnode` unit.
2. Stake the operator: `shade-tree register-gateway` with the operator key funded on that chain.
3. Put `SHADE_TREE_GW_OPERATOR_KEY=<operator-key>` in a root-readable mode-0600 environment file
   referenced by the `shade-tree-heartbeat` unit so the key is not placed in its command or shell
   history; the heartbeat uses it to sign the durable onion↔operator authorization.

## 8. Composition with T-DEPLOY-3 (infra-as-code)

This is the on-chain half of the deploy; the fleet half is the OpenTofu + Ansible IaC in
`~/agent-devops` (T-DEPLOY-3). They compose in order:

1. **Contracts (this runbook)** → deploy on Sepolia/L2, get the `GatewayRegistry` address.
2. **Fleet (agent-devops)** → provision/retrofit the gateway droplets and render their
   systemd units. Set `SHADE_TREE_GATEWAY_REGISTRY` / `SHADE_TREE_RPC_URL` / `SHADE_TREE_STAKE_MODE` /
   `SHADE_TREE_BOOTNODE_ADMISSION` as host/group vars so the generated `shade-tree-bootnode` unit
   comes up pointed at the deployed contract — not by hand-ssh.
3. **Register + heartbeat** → `shade-tree register-gateway` from a funded operator key, then the
   heartbeat signs the onion↔operator binding.

Keep the contract address in the agent-devops inventory (group vars) as the single source of
truth for the fleet; `contracts/deployed.local.json` stays the deployer-box local cache.

**Flipping the fleet to a new member set (historical: rln-v3 → rln-v4-tiers).** The live set
today is the one-tier ShadeNet set `0x789967F0bDD7f3a96fb60F6D315e93F103b5680b` (redeployed
2026-10-05; the previous two-tier set `0xDEB294E6e9ad6A3FcBDeFfD1F67aC9678AC94bBC` is still
admitted while it holds a member); the sets named here are
retired pre-v4 history, kept as a worked example of the flip. At the time, gateways slashed
against `SHADE_TREE_SLASH_CONTRACT` (rln-v3 `0xdAE242AE…20FC`) and gated on
`group/members.json`; the rln-v4 set `0xFe48De8b…9d25` was recorded but the units were
deliberately NOT flipped in the same change (that is a live-fleet config change: agent-devops
group vars `SHADE_TREE_SLASH_CONTRACT` (+ `SHADE_TREE_GROUP_CONTRACT` for on-chain root mode) → re-render
→ restart, per `docs/history/DEPLOYMENT.md`; never a hand-ssh edit). Until then a member staked on
rln-v4 is admitted by an rln-v4-rooted gateway and slashable there, while the fleet's
members.json gateways keep slashing tier-8 leaves on rln-v3. The gateway auto-detects which
contract generation it talks to (`slash: on-chain … abi=…` at startup), so the flip needs no
code change.
See `docs/history/DEPLOYMENT.md` for the full topology and the fleet SAFETY notes (targeted
`tofu apply` only).

## 9. PaidAccessSet (T-FEAT-7 Layer 1, `contracts/script/DeployPaidAccess.s.sol`)

The paid-access membership tree of `docs/PAYMENTS.md` (`docs/ONCHAIN.md` "Paid access set"):
operator-inserted after an off-chain HTTP 402 settlement, no funds on chain, same tree / leaf /
hasher / slot-3 root as the staked set. Deployed NEXT TO a live staked set (it never replaces
it; the gateway unions both roots).

| var | default | meaning |
|---|---|---|
| `SHADE_TREE_PAY_LIMITS` | `8,32` | tiers this set admits (comma-separated userMessageLimits; ascending, distinct, `1..65535`, must include `8`). No prices: pricing lives on the 402 rail. |
| `SHADE_TREE_PAY_OPERATOR` | `0` (⇒ deployer) | the registrar / insert authority (`insert`, `insertBatch`, `setOperator`). Rotate later with the two-step `setOperator` / `acceptOperator`. |
| `SHADE_TREE_COMMITMENT_HASHER` | `0` (⇒ deploy `RateCommitmentHasher`) | the TIERED hasher; on Sepolia the historical rln-v4 hasher was `0x29e9D6ae8d46A9D86D6A92a43307850e0FA06586`. |
| `SHADE_TREE_RPC_URL` / `SHADE_TREE_DEPLOY_OUT` | as §2 | output JSON default `contracts/paid-access.local.json` (gitignored). |

Simulate, then broadcast (how Sepolia was deployed, 2026-08-17):

```bash
export SHADE_TREE_RPC_URL=https://ethereum-sepolia-rpc.publicnode.com
SHADE_TREE_PAY_LIMITS=8,32 \
SHADE_TREE_COMMITMENT_HASHER=0x29e9D6ae8d46A9D86D6A92a43307850e0FA06586 \
SHADE_TREE_DEPLOY_OUT=./cache/sepolia-paid-access.local.json \
forge script contracts/script/DeployPaidAccess.s.sol:DeployPaidAccess \
  --rpc-url "$SHADE_TREE_RPC_URL" --private-key "$K" \
  --libraries contracts/PoseidonT2.sol:PoseidonT2:0xA20D550b5b3b99c0abB6E51d68d2a39955E69b55 \
  --libraries contracts/PoseidonT3.sol:PoseidonT3:0x82Cb42c70208a92DD5938b5f4D67C7d2313bE022 \
  --broadcast --slow
```

Pass BOTH `--libraries` (the script also compiles `RateCommitmentHasher`, so without the
PoseidonT2 link forge would deploy a fresh PoseidonT2 even though the hasher is reused —
the dry run showed an extra 3.2M-gas CREATE2 until it was linked). Result: one CREATE,
2,071,319 gas (~0.0022 ETH at ~1.08 gwei), `network/sepolia/paid-access-broadcast.json`.

Verify (`cast call <addr> … --rpc-url "$SHADE_TREE_RPC_URL"`): `"currentRoot()(uint256)"` == the
empty depth-20 root `10354334201938752428558948798274962999644820234654929486063894213598717249307`
== `cast storage <addr> 3`, `"allowedLimits()(uint256[])"`, `"DEFAULT_LIMIT()(uint256)"` 8,
`"ROOT_STORAGE_SLOT()(uint256)"` 3, `"operator()(address)"`, `"hasher()(address)"`,
`"leafCount()(uint256)"` 0, `"isAllowedLimit(uint256)(bool)" 16` false, balance 0. Constructor
signature for explorer verification: `c(address,address,uint256[])` (operator, hasher, limits),
linking PoseidonT3.

Record: `shade-tree record-deploy --network <current-v4-network> --contract paidAccessSet --from-broadcast
broadcast/DeployPaidAccess.s.sol/<chain-id>/run-latest.json` fills `contracts.paidAccessSet` +
`deployTxs` + `deployBlocks` (the release name stays; hand-add the free-form `paidAccessSet`
block as in the historical Sepolia record). A current, non-retired named record can then supply
`SHADE_TREE_PAID_ACCESS_CONTRACT`; otherwise pin the v4 paid-set address explicitly.

Smoke (operator key): `cast send <addr> "insert(uint256,uint256)" <leaf> 8 --private-key …`,
then `currentRoot()` == `packages/node/lib/rln.mjs newGroup([leaf]).root`, `limitOf(leaf)` 8, `leafCount()`
1; negatives by static call (`--from` a non-operator ⇒ `NotOperator`, tier 16 ⇒ `BadLimit`,
re-insert ⇒ `AlreadyInserted`, `slash` at the other tier ⇒ `BadLimit`, wrong secret ⇒
`BadSecret`). The Sepolia run: `network/sepolia/integration-report-paid-access.md`.

Rotating the registrar key: `cast send <addr> "setOperator(address)" <new>` from the current
operator, then `cast send <addr> "acceptOperator()"` from the new one; `pendingOperator()`
shows the nomination in between; `setOperator(0x0)` cancels.


## Slash-burn-v1 migration

Fresh `StakedReputationSet` deployments enforce the fixed 90% burn / 10% bounty policy
(`burn-90-reward-10-v1`). The split rounds the reward down. `DeployRegistry.s.sol` prints
the burn address and reward divisor and records them in the output JSON's `slashPayout`
object; it records `null` when no member set was deployed. The source-bound staking
runtime entry in `deploy/v4/public-stake-v1-bytecode.json` is updated for this code. The
preflight reads that manifest at the pinned service commit, so an older full-payout
runtime fails validation against this revision; historical revisions keep their old pins. Constructor arguments,
registration and exit-proof APIs, both slash selectors, the `MemberSlashed` event and
root storage slot 3 are preserved. The additional `SlashPayout` event reports actual
amounts; the gateway includes them in its mined-slash log when present. An older ABI
or absent event is not evidence of a burn.

Existing contracts are not upgradeable. **The addresses in committed Sepolia manifests
still have their prior full-payout economics; this source change does not repair them.**
Roll out a new member set as a separate deployment:

1. Deploy and verify the new source and linked contracts, recording its source revision,
   constructor inputs, deployment block and runtime code hash. Read
   `SLASH_REWARD_DIVISOR()(uint256)` (must be 10) and
   `SLASH_BURN_ADDRESS()(address)` (must be the zero address) from the deployed set.
2. Exercise active and exiting self-slash on disposable local stakes first. The updated
   `test/onchain-tiers.selftest.mjs` also tests real proofs through the gateway and checks
   the actual burn/bounty, metadata and root reconstruction. The updated
   `scripts/integration-tiers.mjs` requires a set exposing this policy; it does not certify
   older deployments through their compatible slash ABI.
3. Configure the new admission/slash address and its deployment block together. Update
   signed directory/deployment metadata and the applicable runtime hash pins, then verify
   that the gateway reconstructs the new set's root and reports `SlashPayout` amounts.
   Stop admitting old-set roots when claiming the new penalty; accepting both sets leaves
   the old self-refund path available. Coordinate the root transition and exit window.
4. Members use the old contract's ordinary exit/withdraw procedure for old stakes and
   register fresh identities in the new set. There is no automatic stake transfer or
   tree copy. A secret already revealed by a slash must not be reused.

This is the payout-policy remediation for audit finding 2.1.1. The other findings in
[#113](https://github.com/dmarzzz/shade-tree-node/issues/113) and the trusted-setup work
remain separate rollout requirements. Changing `GatewayRegistry` or burning paid-access
fees is outside this member-stake policy.

---

*Reference implementation, unaudited, testnet-only. The mocks are not zero-knowledge; a
production member set needs the real RLN/Groth16 verifier + rate-commitment hasher wired via
`SHADE_TREE_WITHDRAW_VERIFIER` / `SHADE_TREE_COMMITMENT_HASHER` (see T-HARD-1, trusted setup).*

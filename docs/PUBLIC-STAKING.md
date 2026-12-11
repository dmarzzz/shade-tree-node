# Public Sepolia staking profile

The public Protocol v4 profile is deliberately narrow:

- stake exactly the record's bond, one bond for everyone (limit `8`)
  (**0.01 Sepolia ETH** from the one-tier deploy of 2026-10-05, see [ECONOMICS.md](ECONOMICS.md));
- receive **eight proof slots per fixed 60-second epoch**; with session tickets on (as in the
  live record) each slot is a book of six single-use tunnel tickets at one node, otherwise a
  single HTTPS `CONNECT` tunnel;
- relay at most **40 MiB (41,943,040 bytes) of combined payload** through each slot;
- recover the stake after the ZK-authorized 24-hour exit window unless the member is slashed.

The deployed proof keys come from an adopted, re-verified RLN trusted setup (PSE's 2023
ceremony), not a ceremony this project ran; see the [research preview statement](../SECURITY.md#status).
This is a disposable research canopy, not a production anonymity system.

## What “one request” means

TLS remains end to end. A node can count the admitted `CONNECT` tunnel and its opaque bytes, but it
cannot see or count Google queries, HTTP requests, or HTTP/2 streams inside that tunnel. The epoch
is `floor(unixSeconds / 60)`, not a rolling window, so uses immediately before and after a minute
boundary are possible.

The v4 external nullifier is canopy-wide, not egress-specific. Honest JavaScript and Rust clients
therefore allocate one slot per request and reuse the identical proof only for gateway failover.
Using the same private slot for two different target-bound requests produces slash evidence.

Nodes also exchange spent-nullifier notices. That fleet tally closes ordinary sequential replay,
but it is asynchronous and fail-open: simultaneous requests, a partition, or a dropped notice can
still race. The accurate claim is **one honest-client allocation per fixed minute, with best-effort
canopy-wide replay suppression**. A hard per-egress entitlement would require an egress-scoped
external nullifier and a new protocol version.

## Protocol parameters

| parameter | public value |
|---|---:|
| network | Sepolia (`11155111`) |
| bond | from the record: `0.01 ETH` (one bond for every member, deploy of 2026-10-05) |
| allowed limits | `[8]` |
| default member limit | `8` |
| epoch | fixed `60 seconds` |
| previous epochs accepted | `1` |
| superseded-root lifetime | `60 seconds` |
| combined payload per slot | `40 MiB` (`41,943,040` bytes) |
| slash confirmation allowance | `3,600 seconds` |
| contract minimum safety window | `3,720 seconds` (`F + E + C`) |
| deployed unbonding | `86,400 seconds` (24 hours) |

Every member stakes the same bond for the same limit, 8. The contract fixes its limit table at
deployment and always admits limit 8, so a set with one limit has limit 8 alone (see [ECONOMICS.md](ECONOMICS.md)).
The 40 MiB payload is the 4 MiB text-oriented search-and-fetch estimate from
[ADR 0009](adr/0009-epoch-bandwidth-envelope.md), multiplied by the chosen `10×` safety factor.
Both relay directions spend one shared allowance. The boundary chunk is truncated and both sockets
close with reason `payload-limit`.

## Member flow

Start on the machine that will use the membership. The released Rust client uses the bundled
Sepolia record by default.

```bash
shadenet init
```

`init` writes the identity, proxy token and configuration locally. Back up the identity file
before staking. The current client prints the **public identity commitment**. Choose one way
to register it.

- **Wallet in the browser.** Paste the public identity commitment into the Get access page,
  or give it to a sponsor to paste. The payer confirms the Sepolia transaction in their wallet.
  Keep the identity file on the member's machine. A member leaf is a different value and cannot
  be used in the commitment field. If your client prints only a leaf, use the terminal command
  below. [Get access](https://shadenet.xyz/stake/)
- **Terminal.** Run `shadenet register-member --identity ~/.config/shadenet/identity.json`.
  With the default funding wallet the client prints the address and amount of Sepolia ETH to
  send. To pay from an existing key, add `--key-file funded-sepolia.key` and restrict its
  permissions with `chmod 600 funded-sepolia.key` before running the command.

The transaction publishes the commitment and tier. The contract derives the member leaf. A
sponsor pays the bond and bears the slashing risk. The member controls the refund recipient.
The staking site's host can see a visitor's IP address, and the wallet's RPC sees the transaction.

After registration, wait for admission and start the proxy on the member's machine.

```bash
shadenet status --wait
shadenet proxy
```

The JavaScript SDK and Rust client both read the Elder, signer, current staking contract, RPC,
deployment block, tier, and rate policy from the bundled deployment record. Explicit flags and
environment variables still win.

Membership proofs use the finalized Sepolia tree by default, matching the gateways' pinned root
snapshot. A newly mined registration is therefore not usable until its block is finalized; this
deliberate delay prevents client and gateway RPCs from racing on different tip roots. Every
superseded root the gateway observes remains accepted for the full 60-second freshness window.

The staking wallet, commitment, tier, amount, and timing are public forever. Only the identity
secret stays local. Use a separately funded wallet when address-graph separation matters.

An allocation past the epoch's eight slots waits in the budget queue, then fails with
`budget_exhausted` (JavaScript: `SHADE_TREE_EPOCH_BUDGET_EXHAUSTED`); the client does not intentionally manufacture slash evidence.

## Exit and recovery

The identity file is the recovery credential. Losing it makes the stake unrecoverable; anyone who
obtains it can use the membership and choose the eventual refund recipient. Keep it in encrypted,
recoverable storage.

The live Rust binary implements the complete ZK-authorized lifecycle:

```bash
# Any separately funded Sepolia wallet may pay gas.
shadenet exit-member --identity ~/.config/shadenet/identity.json --key-file gas.key
shadenet member-status --identity ~/.config/shadenet/identity.json

# Once the reported unbonding deadline has passed, supply your Sepolia recipient address.
shadenet withdraw-member --identity ~/.config/shadenet/identity.json \
  --recipient 0xFRESH_RECIPIENT --key-file gas.key
```

Both actions create a fresh Groth16 proof locally. The exit proof removes the leaf from admission and
starts the clock. The withdrawal proof is bound to the exact recipient, so a captured transaction
cannot redirect the refund. The identity secret is never sent to the RPC or written into calldata.
The public commitment necessarily links registration, exit, and withdrawal as one pseudonymous
membership; a fresh payer and fresh recipient separate the surrounding address graph, not those
public lifecycle events. The bond remains slashable throughout unbonding.

## Operator invariants

The live deployment record is the source of truth. Its `ratePolicy` and public staking root pin the
contract receipt, hasher, real testnet exit verifier, tier table, deployment block, clock, payload,
root lifetime, and unbonding relationship. A manifest in the pinned service commit binds normalized
runtime bytecode for the set, hasher, exit wrapper, Groth16 verifier, and both linked Poseidon
libraries. Deployment preflight checks that complete graph through both the public record RPC and
the operator's exact runtime RPC before changing a host.

Every node must run the same values and advertise the rate policy in its onion-signed capabilities.
Clients fail closed before proving when a signed node policy is absent or differs from their
expected epoch/payload profile. Operators must keep the fleet tally enabled on public-profile nodes
and retain the explicit caveat that it is not an atomic distributed reservation system.

# Audit scope for the mainnet staking set (skeleton)

Status: a skeleton, written 2026-12-11 for [#478](https://github.com/dmarzzz/shade-tree-node/issues/478)
milestone MN3. No commit is frozen for review yet: decision 4 of #478 (contract changes
before the audit) is open, and it decides which bytecode a reviewer reads. This file states
what exists today. It makes no recommendation about launching.

Every statement carries its class: **[repo]** read in this repository at `e71a80e` (nothing under `contracts/`, `test/*.sol`,
`deploy/v4/` or `circuits/` changed between that commit and `d75a142`, the base of the change
that adds this file),
**[measured]** something run for this file on 2026-12-11 (the command or source is named),
**[upstream]** read on the publisher's own page on 2026-12-11, **[map]** taken from the mainnet
mapping pass of 2026-12-11 and not re-checked here.

Related files: the reviewer's guide and invariants I1 to I15 are in
[`../CONTRACTS-AUDIT.md`](../CONTRACTS-AUDIT.md); the internal review of 2026-09-04 and its
status table are in [`internal/README.md`](internal/README.md); the design is
[`../ONCHAIN.md`](../ONCHAIN.md).

## What a mainnet staking deploy creates

Six contract creations **[repo: `contracts/script/DeployRegistry.s.sol`, `scripts/deploy-contracts.mjs`]**:

| Creation | Source | Runtime bytes | Deploy gas |
|---|---|---|---|
| `PoseidonT2` (library) | `contracts/PoseidonT2.sol` | 10,495 | 2,323,240 |
| `PoseidonT3` (library) | `contracts/PoseidonT3.sol` | 16,458 | 3,612,854 |
| `RateCommitmentHasher` | `contracts/RateCommitmentHasher.sol` | 1,169 | 305,993 |
| `WithdrawGroth16Verifier` | `contracts/WithdrawGroth16Verifier.sol` | 1,439 | 364,354 |
| `WithdrawVerifier` | `contracts/WithdrawVerifier.sol` | 1,458 | 370,042 |
| `StakedReputationSet` | `contracts/StakedReputationSet.sol` | 6,638 | 2,693,096 |

Runtime sizes are from `deploy/v4/public-stake-v1-bytecode.json` **[repo]**. Gas is under the
rules mainnet runs on 2026-12-11 **[measured: `node scripts/gas-snapshot.mjs`, pinned in
[`gas-snapshot.json`](gas-snapshot.json)]**; the per-step table is in
[`../ECONOMICS.md`](../ECONOMICS.md) "What a stake costs, measured".

Compiler: solc 0.8.24, optimizer on, 200 runs (`foundry.toml`). `foundry.toml` sets no
`evm_version`, and CI installs Foundry `stable` **[repo]**. CI recomputes the runtime bytecode
hashes against the manifest on every pull request (`deploy/v4/check-bytecode-manifest.mjs`)
**[repo]**.

Constructor arguments of the set are the bond of the default tier, the unbonding period and
its floor, the verifier, the hasher, the extra tiers and the slash reward divisor. The Sepolia
values are in `network/sepolia/economics.json` (0.01 ETH, 86,400 s over a 3,720 s floor, one
tier with limit 8, divisor 10) **[repo]**. No mainnet values exist: there is no
`network/mainnet/` directory **[repo]**.

The manifest pins the two library addresses of Sepolia. Neither address has code on mainnet:
`0xB511DF6e75870247911cbd2EFC5830928AE49152` and `0x16d11F36b218eb7CfC5f087d9910AC35C8089aff`
return 0 bytes there and 10,495 and 16,458 bytes on Sepolia **[measured: `eth_getCode` on
public RPCs]**. The deploy wrapper checks that the pinned libraries exist and does not deploy
them (`scripts/deploy-contracts.mjs`) **[repo]**.

## Files and line counts

Counted with `wc -l` at `e71a80e` **[measured]**.

Hand-written and deployed by a staking deploy:

| File | Lines |
|---|---|
| `contracts/StakedReputationSet.sol` | 509 |
| `contracts/WithdrawVerifier.sol` | 108 |
| `contracts/RateCommitmentHasher.sol` | 92 |
| Total | 709 |

Hand-written, in the repository, and not created by a staking deploy with the real verifier:

| File | Lines | Why it is listed apart |
|---|---|---|
| `contracts/GatewayRegistry.sol` | 176 | The node-operator bond. Whether it is deployed on mainnet is decision 2 of #478. |
| `contracts/PaidAccessSet.sol` | 357 | Paid admission. #478 lists paid admission on mainnet as a non-goal. It shares the tree code of the staked set line for line. |
| `contracts/MockWithdrawVerifier.sol` | 51 | Local demo verifier that accepts a revealed secret. `DeployRegistry.s.sol` deploys it when `SHADE_TREE_DEPLOY_REAL_VERIFIER` is not set. |
| `contracts/MockCommitmentHasher.sol` | 15 | An empty subclass of `RateCommitmentHasher`, kept for the deploy script. |

Deploy tooling:

| File | Lines |
|---|---|
| `contracts/script/DeployRegistry.s.sol` | 344 |
| `contracts/script/DeployPaidAccess.s.sol` | 105 |
| `scripts/deploy-contracts.mjs` | 441 |
| `deploy/v4/check-bytecode-manifest.mjs` | 87 |

Generated code, left out of hand review:

| File | Lines | Deployed | Why it is left out, and what stands in for a reading |
|---|---|---|---|
| `contracts/WithdrawGroth16Verifier.sol` | 189 | yes | Exported by snarkJS from `circuits/rln/withdraw_final.zkey`; only the contract name was changed. The template is the stock snarkJS Groth16 verifier and the file-specific content is the verification key constants. `test/WithdrawVerifier.t.sol` runs real proofs through it. |
| `contracts/PoseidonT2.sol` | 298 | yes, as a library | Vendored generated Poseidon permutation (round constants and field arithmetic). `test/Poseidon.t.sol` pins its outputs against the JavaScript implementation. |
| `contracts/PoseidonT3.sol` | 391 | yes, as a library | Same. |
| `contracts/RlnGroth16Verifier.sol` | 205 | no | The snarkJS verifier of the RLN membership circuit. It is not wired into any contract: membership proofs are verified off chain by the node. |
| Total | 1,083 | | |

`slither.config.json` filters the same four files. What Slither reported in
`WithdrawGroth16Verifier.sol` before it was filtered is recorded in
`../CONTRACTS-AUDIT.md` section 6.

Tests **[measured: `forge test`, 175 passed, 0 failed, 18 suites, Foundry 1.3.2]**: 18 Foundry
test files under `test/` (`*.t.sol`, 3,760 lines, counting the pin tests added with this
file), with fuzz tests at 256 runs and invariant tests at 64 runs of depth 64. CI runs the
same suites on Foundry `stable` (1.10.1 on 2026-12-11), which reports them as 170 tests: it
runs the invariants of one test contract as a single campaign and counts it once, where 1.3.2
counts each invariant (8 against 3) **[measured: the `foundry contracts` job of the pull
request that added this file]**. `test/AuditReview112.t.sol` holds the regression tests of the
internal review. `test/MainnetPins.t.sol` pins the two behaviours listed first under "Known
issues".

Coverage has not been measured: `forge coverage` was not run for this file.

## Circuits

The two circuits are `RLN(20, 16)` and `Withdraw` from `Rate-Limiting-Nullifier/circom-rln` at
commit `17f0fed7d8d19e8b127fd0b3e5295a4831193a0d` (tag `v1.0.0`, 2023-07-06). The proving and
verification keys are the output of the PSE RLN trusted setup ceremony of 2023, adopted
2026-09-30 **[repo: `circuits/rln/ARTIFACTS.md`, `testdata/zk-artifacts.lock.json`]**. The
circuit source is not vendored in this repository; `circuits/rln/` holds the WASM, the keys and
the exported verifiers **[repo]**.

Upstream reviews of that circuit source:

| Review | Dates | Commit | Scope | Result |
|---|---|---|---|---|
| Veridise, for PSE | 2023-05-01 to 2023-05-12, report dated 2023-09-01 | `10437bc2` (formal verification) | `rln-diff.circom`, `rln-same.circom`, `utils.circom`, `withdraw.circom`; the `circuits/` folder only | [report page](https://veridise.com/audits-archive/company/ethereum-pse/rate-limiting-nullifier-2023-09-01/) **[upstream]** |
| yAcademy ZK fellowship (published by yAudit) | 2023-05-31 to 2023-06-14 **[map]** | `37073131b9c5910228ad6bdf0fc50080e507166a` **[upstream]** | `rln.circom`, `utils.circom`, `withdraw.circom` **[map]** | 1 critical ("risk of secret getting revealed if the input is zero"), 2 medium ("unused public inputs optimized out by the circom compiler", "effective stake at risk is only fees and not the complete stake as intended"), low findings numbered up to 7, 5 informational: [report](https://dev-reports-electisec.netlify.app/pdf/2023-06-RLN.pdf) **[upstream]** |

The delta between the reviewed source and the commit the keys were made from **[measured: `gh
api repos/Rate-Limiting-Nullifier/circom-rln/compare/<base>...17f0fed`]**:

- From `37073131` (the yAcademy commit): 5 commits. The only circuit file that changes is
  `circuits/withdraw.circom`, +4 and -1 lines: a blank line, a comment and the constraint
  `signal addressSquared <== address * address`, added so the compiler cannot drop the unused
  public input `address` (commit `c4e1352b` "fix: add dummy constraint for unused input",
  the subject of the first medium finding; the signal was renamed in `17f0fed7`), and the
  last line rewritten with a newline at the end of the file. The other changes are README
  and docs.
- From `10437bc2` (the Veridise commit): 13 commits. Circuit changes: `rln-diff.circom`
  renamed to `rln.circom` with +1 -2,
  `utils.circom` +2 -3, `withdraw.circom` +4 -1, and `rln-same.circom` removed.

Neither review covered Solidity **[upstream for Veridise; map for yAcademy]**. None of the
Solidity in this repository has had a review from outside the project. The internal review of
2026-09-04 covered `contracts/` at `5bed894`; its eight findings and their status are in
`internal/README.md` **[repo]**.

The trusted setup: `rln-20` has 60 contributions and `rln-withdraw` 62, each closed with a
beacon. The project re-verified the transcripts (`docs/ceremony/PSE-VERIFICATION.md`). The
lock file's `independentVerifierStatement` is pending: no verifier outside the project has
confirmed that run **[repo]**.

## Static analysis and tests that exist

- Slither 0.11.4, run 2026-12-11: 31 findings, all classified in `../CONTRACTS-AUDIT.md`
  section 6 (2 High accepted, 1 Medium false positive, 2 true issues at Low and Optimization).
  CI runs it and fails on a High or Medium finding that is not classified
  (`.github/workflows/contract-assurance.yml`, not a required check) **[measured]**.
- Invariants I1 to I15, written in `../CONTRACTS-AUDIT.md` section 2, with the Foundry
  invariant tests that exercise them **[repo]**.
- Gas per step, re-measured in CI against `gas-snapshot.json` **[measured]**.
- Halmos proofs of the stake accounting in `StakedReputationSet` and `GatewayRegistry` (#477).
  Scope and assumptions are in `../FORMAL.md`; the Merkle root, Groth16 and `PaidAccessSet` are
  not covered by them **[measured 2026-12-22]**.

## Known issues

Each line is a behaviour of the code on `main` on 2026-12-11. None is fixed by the change that
adds this file. Two slash-path issues that #478 lists were closed that day and are not
repeated here: #444 (one slot reused without an over-spend, fixed by #501) and #439 (the
on-chain over-spend selftests skipped in CI, fixed by #498) **[repo: issue state read
2026-12-11]**.

1. **No capacity check on the depth-20 tree.** `nextIndex` is never bounded
   (`StakedReputationSet.sol:376`, `PaidAccessSet.sol:307`) and a leaf index is never reused,
   so a set admits 1,048,576 registrations over its whole life, exits and slashes included.
   Registration number 1,048,577 does not revert: it takes the bond and replaces `currentRoot`
   with the root of a tree that holds only the new leaf. After that the root alternates
   between the old tree and the new one depending on which was written last **[measured:
   `test/MainnetPins.t.sol` `test_Pin_Capacity_*`; index 2^20 is reached with `vm.store` on
   `nextIndex`]**. A fix is a bytecode change (decision 4).
2. **A slash is authorized by the secret alone, on every deployment.** `slash` checks
   `hasher.commitmentOf(secret, limit) == commitment` (`StakedReputationSet.sol:463`) and
   nothing that names a chain, a contract or a leaf index. The leaf of one identity is the
   same in every set, and `GROUP_ID` is the constant 1 (`StakedReputationSet.sol:158`). A
   secret published in the calldata of a slash on one deployment slashes the same identity
   on another, and the replayer collects the bounty **[measured: `test_Pin_Slash_*`]**. Exit
   and withdraw proofs are bound to chain, contract and leaf index. PR #484 adds a client-side
   refusal on one machine **[map]**.
3. **An over-spend spread across nodes is not slashable.** A slash needs two shares under
   one nullifier at the same node; nodes share only `(nullifier, epoch)`, asynchronously and
   fail-open (`../ONCHAIN.md`, "Fleet composition") **[repo]**.
4. **The staked set cannot be changed after deploy.** No owner, no pause, no upgrade path;
   no migration procedure is written down **[repo; #478]**.
5. **No reentrancy guard.** The payout functions delete the record before the external call
   (`../CONTRACTS-AUDIT.md` section 4); Slither reports no reentrancy finding **[repo;
   measured]**.
6. **Re-registration is allowed.** A withdrawn or slashed commitment is deleted and can
   register again at a new index (`../CONTRACTS-AUDIT.md` section 3) **[repo]**.
7. **An exit or withdraw proof reveals the identity commitment** (internal review 2.3.1,
   documented trade-off: one identity per stake) **[repo]**.
8. **`GatewayRegistry.owner` is one key** that can slash any operator's whole bond to a
   receiver it names, and `transferOwnership` is a single step that accepts `address(0)`
   (Slither SL-04) **[repo; measured]**.
9. **The deploy script can deploy the mock verifier on any chain.** The chain id check is
   inside the public profile only; without `SHADE_TREE_PUBLIC_STAKE_PROFILE` the script
   defaults to `MockWithdrawVerifier` with a console warning. Only the wrapper
   `scripts/deploy-contracts.mjs` forces the profile, and the profile requires chain id
   11155111 **[repo: `contracts/script/DeployRegistry.s.sol`]**.
10. **Source comments say testnet-only.** `StakedReputationSet`, `PaidAccessSet` and
    `GatewayRegistry` are headed "REFERENCE implementation, unaudited, testnet-only".
    `WithdrawVerifier.sol` ("TESTNET-ONLY / UNTRUSTED SETUP") and a deploy script warning
    ("untrusted dev setup") still describe the verification key as a development setup; the
    key now comes from the PSE ceremony. Changing a comment in a deployed contract changes
    its metadata hash, so it is a bytecode change **[repo]**.
11. **Gas.** A registration costs 950,058 to 1,317,674 gas and a slash 954,193 under
    mainnet's rules of 2026-12-11; the cost is the on-chain depth-20 Poseidon insert
    **[measured]**. `PaidAccessSet.slash` re-reads the tier array length in its loop
    (Slither SL-15).

## Open questions

1. **BN254.** On 2026-12-06 the Ethereum Foundation blog published "A security warning about
   the BN254 curve" (https://blog.ethereum.org/2026/12/06/bn254-security-warning), which
   says "BN254 should now be treated as insecure, including against classical, non-quantum
   attackers". The post gives no bit-security estimate, no attack and no replacement curve
   **[upstream]**. In this system `initiateExit` and `withdraw` are authorized only by a
   Groth16 proof over BN254 (`StakedReputationSet.sol:414`, `:433`;
   `WithdrawGroth16Verifier.sol` uses precompiles 6, 7 and 8), the RLN admission proof
   verified by the nodes uses the same curve, and the Poseidon hash is defined over the
   BN254 scalar field **[repo]**. What the warning means for the exit path, and whether the
   audited design keeps it, is not decided.
2. **Which bytecode is audited.** Decision 4 of #478 is open. Known issues 1, 2, 5 and 10
   and the registration gas are all bytecode changes. No commit is frozen.
3. **Compiler pin for a freeze.** `evm_version` and the Foundry version are not pinned
   (see above). The manifest check fails if the output drifts.
4. **Constructor values for mainnet.** Bond, tiers, unbonding and slash split are MN0
   decisions; no `network/mainnet/economics.json` exists.
5. **Libraries on mainnet.** The pinned Sepolia library addresses are empty on mainnet.
   Deploying the project's own copies costs 5,936,094 gas **[measured]**. Whether an existing
   mainnet deployment of the same libraries has identical bytecode has not been established:
   the mapping pass found one candidate `PoseidonT3` whose runtime size differs from the
   vendored build (23,478 against 16,458 bytes) and did not confirm its address at source
   **[map]**.
6. **Gas after mainnet's next rule change.** Sepolia has run newer gas rules since
   2026-10-06; the one withdraw made on the live Sepolia set under them cost 462,439 gas
   against 305,147 under mainnet's rules **[measured]**. The figures for mainnet after it
   adopts those rules have not been measured.
7. **`GatewayRegistry` in scope or not.** Decision 2 of #478.
8. **The `x = 0` finding of the yAcademy review.** The upstream answer was that `x` is a
   hash computed outside the circuit and not checked in it, which leaves the check to the
   integrator **[map]**. Whether the node rejects `x = 0` was not checked for this file.
9. **Independent verifier statement** on the ceremony keys: pending (see "Circuits").
10. **Coverage figure** for the Solidity: not measured.

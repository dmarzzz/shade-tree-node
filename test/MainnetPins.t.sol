// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// PINS OF CURRENT BEHAVIOUR for the mainnet review (issue #478, milestone MN3). Every test in
// this file asserts what the deployed bytecode does TODAY, including behaviour the roadmap may
// decide to change. A test named `test_Pin_*` going red means the contract changed: update the
// pin in the same change, and update docs/audit/SCOPE-mainnet.md "Known issues" with it.
//
// Two behaviours are pinned. Both were read from the source by the mainnet mapping pass and had
// never been executed.
//
// 1. Tree capacity. `nextIndex` is never bounded (StakedReputationSet._admit,
//    PaidAccessSet._insert), and `_updateLeaf` walks exactly TREE_DEPTH = 20 levels from any
//    index. The registration that takes index 2^20 (the 1,048,577th over the life of the set,
//    exits and slashes included, since an index is never reused) does not revert. It writes a
//    root computed along a path that lies outside the real tree, and that root is the root of a
//    tree holding only the new leaf at index 0. The bonds of every earlier member stay in the
//    contract, but none of them is in the root any more.
//    Changed by: issue #478 decision 4, "Contract changes before the audit" (a capacity check
//    that reverts at 2^20 is a bytecode change, so it belongs in the pre-audit batch).
//
// 2. Slash authorization. `slash` checks `hasher.commitmentOf(secret, limit) == commitment` and
//    nothing else: no chain id, no contract address, no leaf index. The leaf itself is
//    Poseidon2(Poseidon1(secret), limit), which names no network. So a secret published in the
//    calldata of a slash on one deployment slashes the same identity on any other deployment,
//    on any chain. The exit and withdraw proofs are bound to chain, contract and index
//    (test/WithdrawVerifier.t.sol test_Replay_*); the slash is not.
//    Changed by: issue #478 "Two networks, one identity" (MN1 keys local state by network and
//    refuses a commitment already registered elsewhere, a client-side guard) and decision 4 if
//    the leaf or the slash is to bind a network (GROUP_ID as a constructor argument is a
//    bytecode change).
//
// How index 2^20 is reached: 2^20 real registrations cost about 10^12 gas, far beyond a test
// run, so the tests register a few real members and then set `nextIndex` (storage slot 1) to
// 2^20 with vm.store. That shortcut does not change what is being measured: the insert at index
// 2^20 reads only sibling nodes at index 2^(20-level) + 1, level 0 to 19, which are all outside
// the real tree (level L of a depth-20 tree has indices below 2^(20-L)), so the root it writes
// is the same whatever the first 2^20 leaves hold.

import {Cheats} from "./Cheats.sol";
import {StakedReputationSet, IWithdrawVerifier, ICommitmentHasher} from "../contracts/StakedReputationSet.sol";
import {PaidAccessSet} from "../contracts/PaidAccessSet.sol";
import {RateCommitmentHasher} from "../contracts/RateCommitmentHasher.sol";
import {MockWithdrawVerifier} from "../contracts/MockWithdrawVerifier.sol";

/// The one cheatcode these pins need beyond test/Cheats.sol. Declared here so the shared
/// interface (also inherited by the deploy scripts) is left alone.
interface VmStore {
    function store(address target, bytes32 slot, bytes32 value) external;
}

contract MainnetPinsTest is Cheats {
    VmStore constant vmStore = VmStore(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    uint256 constant BOND = 0.01 ether;
    uint256 constant UNBONDING = 1 days;
    uint256 constant MIN_UNBONDING = 3720;
    uint256 constant LIMIT = 8;

    /// Number of leaves of the depth-20 tree, and the first index outside it.
    uint256 constant CAPACITY = 1 << 20;
    /// `uint64 public nextIndex` is storage slot 1 in both sets (slot 0 is the member mapping,
    /// slot 2 the live counter, slot 3 `currentRoot`). Each test checks this with vm.load before
    /// it relies on it.
    bytes32 constant NEXT_INDEX_SLOT = bytes32(uint256(1));

    uint256 constant SECRET_A = 111;
    uint256 constant SECRET_B = 222;
    uint256 constant SECRET_C = 333;
    uint256 constant SECRET_D = 444;

    // JS goldens shared with test/PaidAccessSet.t.sol (poseidon-lite / lib/rln.mjs newGroup):
    // the tier-8 leaf of secret 111, and the root of a group whose ONLY member is that leaf.
    uint256 constant LEAF_A_8 = 11302006078516901731073162965056551612114122314181142374993834332168998510316;
    uint256 constant ROOT_A8 = 21843396211530193797470373475386291320603740020342416123298140124981078029340;

    address constant RECEIVER = address(0xCAFE);
    address constant OTHER_RECEIVER = address(0xF00D);

    RateCommitmentHasher hasher;
    MockWithdrawVerifier verifier;
    StakedReputationSet set;

    uint256 idcA;
    uint256 idcB;
    uint256 idcC;
    uint256 idcD;
    uint256 leafA;
    uint256 leafB;
    uint256 leafC;
    uint256 leafD;

    function setUp() public {
        hasher = new RateCommitmentHasher();
        verifier = new MockWithdrawVerifier(ICommitmentHasher(address(hasher)));
        set = _newSet();
        idcA = hasher.identityCommitmentOf(SECRET_A);
        idcB = hasher.identityCommitmentOf(SECRET_B);
        idcC = hasher.identityCommitmentOf(SECRET_C);
        idcD = hasher.identityCommitmentOf(SECRET_D);
        leafA = hasher.commitmentOf(SECRET_A, LIMIT);
        leafB = hasher.commitmentOf(SECRET_B, LIMIT);
        leafC = hasher.commitmentOf(SECRET_C, LIMIT);
        leafD = hasher.commitmentOf(SECRET_D, LIMIT);
        assertEq(leafA, LEAF_A_8, "leaf of secret 111 at tier 8 is the JS golden");
        vm.deal(address(this), 100 ether);
    }

    /// The mainnet-shaped set: one tier (limit 8) at 0.01 ETH, 24 h unbonding over the 3720 s
    /// floor, a tenth of the bond as the slash bounty (network/sepolia/economics.json).
    function _newSet() internal returns (StakedReputationSet) {
        return new StakedReputationSet(
            BOND,
            UNBONDING,
            MIN_UNBONDING,
            IWithdrawVerifier(address(verifier)),
            ICommitmentHasher(address(hasher)),
            new uint256[](0),
            new uint256[](0),
            10
        );
    }

    /// Register B and C for real (indices 0 and 1), then move the append counter to 2^20 as if
    /// every leaf of the tree had been handed out. Returns the root that admits B and C.
    function _twoMembersThenCounterAtCapacity(StakedReputationSet s) internal returns (uint256 rootBC) {
        s.registerIdentity{value: BOND}(idcB, LIMIT);
        s.registerIdentity{value: BOND}(idcC, LIMIT);
        rootBC = s.currentRoot();
        assertEq(uint256(vm.load(address(s), NEXT_INDEX_SLOT)), 2, "slot 1 holds nextIndex and nothing else");
        vmStore.store(address(s), NEXT_INDEX_SLOT, bytes32(CAPACITY));
        assertEq(uint256(s.nextIndex()), CAPACITY, "nextIndex is 2^20: every leaf index has been used");
        assertEq(s.currentRoot(), rootBC, "moving the counter does not touch the tree");
    }

    // ---- 1. tree capacity ------------------------------------------------------

    /// PIN (decision 4 changes it): registration number 2^20 + 1 is accepted, takes the bond,
    /// and REPLACES the root with the root of a one-member tree. It does not revert and
    /// `nextIndex` does not wrap.
    function test_Pin_Capacity_Registration2Pow20Plus1IsAcceptedAndReplacesTheRoot() public {
        uint256 rootBC = _twoMembersThenCounterAtCapacity(set);

        uint256 got = set.registerIdentity{value: BOND}(idcA, LIMIT); // no revert
        assertEq(got, leafA, "the leaf is derived as usual");

        (uint256 bond, uint64 index, uint64 exitAt, uint32 limit) = set.members(leafA);
        assertEq(bond, BOND, "the bond is taken");
        assertEq(uint256(index), CAPACITY, "the member is recorded at index 2^20, outside the depth-20 tree");
        assertEq(uint256(exitAt), 0);
        assertEq(uint256(limit), LIMIT);
        assertEq(uint256(set.nextIndex()), CAPACITY + 1, "the counter keeps counting: no wrap, no cap");

        // The new root is exactly the root of a group that holds leaf A alone at index 0.
        assertEq(set.currentRoot(), ROOT_A8, "root == JS golden newGroup([A8]).root");
        StakedReputationSet alone = _newSet();
        alone.registerIdentity{value: BOND}(idcA, LIMIT);
        assertEq(set.currentRoot(), alone.currentRoot(), "root == a fresh set with A as its only member");
        assertTrue(set.currentRoot() != rootBC, "the root that admitted B and C is gone");

        // The accounting says three members; the root admits one.
        assertEq(set.activeCount(), 3, "activeCount still counts B, C and A");
        assertTrue(set.isActive(leafB) && set.isActive(leafC) && set.isActive(leafA), "all three read as active");
        assertEq(address(set).balance, 3 * BOND, "all three bonds are held");
    }

    /// PIN (decision 4 changes it): past capacity the contract carries two trees in one storage
    /// and `currentRoot` is whichever was written last. A removal of an in-range member brings
    /// the old tree's root back, which drops every member registered past capacity; the next
    /// registration past capacity drops the in-range members again.
    function test_Pin_Capacity_PastCapacityTheRootAlternatesBetweenTwoTrees() public {
        _twoMembersThenCounterAtCapacity(set);
        set.registerIdentity{value: BOND}(idcA, LIMIT); // index 2^20
        assertEq(set.currentRoot(), ROOT_A8, "root admits A only");

        // B (index 0, inside the real tree) exits. The path from index 0 is the real one, so the
        // root becomes the real tree's root with B zeroed: C is back, A is out.
        set.initiateExit(leafB, abi.encode(SECRET_B));
        StakedReputationSet inRange = _newSet();
        inRange.registerIdentity{value: BOND}(idcB, LIMIT);
        inRange.registerIdentity{value: BOND}(idcC, LIMIT);
        inRange.initiateExit(leafB, abi.encode(SECRET_B));
        assertEq(set.currentRoot(), inRange.currentRoot(), "root == the in-range tree [0, C]: A is not in it");
        assertTrue(set.isActive(leafA), "A still reads as active and its bond is still held");

        // The next registration (index 2^20 + 1) writes the out-of-range tree's root again,
        // now with A and D at its indices 0 and 1: C is out.
        set.registerIdentity{value: BOND}(idcD, LIMIT);
        StakedReputationSet pair = _newSet();
        pair.registerIdentity{value: BOND}(idcA, LIMIT);
        pair.registerIdentity{value: BOND}(idcD, LIMIT);
        assertEq(set.currentRoot(), pair.currentRoot(), "root == a fresh set holding A and D only");
        assertTrue(set.isActive(leafC), "C still reads as active and its bond is still held");
        assertEq(set.activeCount(), 3, "C, A and D are counted as active (B is exiting)");
    }

    /// PIN (decision 4 changes it): the paid set copies the tree code, so its insert number
    /// 2^20 + 1 behaves the same way.
    function test_Pin_Capacity_PaidSetInsert2Pow20Plus1IsAcceptedAndReplacesTheRoot() public {
        uint256[] memory limits = new uint256[](1);
        limits[0] = LIMIT;
        PaidAccessSet paid = new PaidAccessSet(address(this), ICommitmentHasher(address(hasher)), limits);
        paid.insert(leafB, LIMIT);
        paid.insert(leafC, LIMIT);
        uint256 rootBC = paid.currentRoot();
        assertEq(uint256(vm.load(address(paid), NEXT_INDEX_SLOT)), 2, "slot 1 holds nextIndex and nothing else");
        vmStore.store(address(paid), NEXT_INDEX_SLOT, bytes32(CAPACITY));

        paid.insert(leafA, LIMIT); // no revert
        (uint64 index,) = paid.leaves(leafA);
        assertEq(uint256(index), CAPACITY, "the leaf is recorded at index 2^20");
        assertEq(uint256(paid.nextIndex()), CAPACITY + 1);
        assertEq(paid.currentRoot(), ROOT_A8, "root == JS golden newGroup([A8]).root");
        assertTrue(paid.currentRoot() != rootBC, "the root that admitted B and C is gone");
        assertEq(paid.liveCount(), 3, "liveCount still counts B, C and A");
    }

    // ---- 2. slash needs only the secret -----------------------------------------

    /// PIN (MN1 guards it client-side; decision 4 if the contract is to bind a network): a slash
    /// is authorized by (commitment, secret, limit) alone. The same three values slash the same
    /// identity in a second deployment, although the two sets disagree on every proof context.
    function test_Pin_Slash_SecretRevealedOnOneDeploymentSlashesTheSameIdentityOnAnother() public {
        StakedReputationSet other = _newSet();
        assertTrue(address(other) != address(set), "two deployments");

        uint256 onSet = set.registerIdentity{value: BOND}(idcA, LIMIT);
        uint256 onOther = other.registerIdentity{value: BOND}(idcA, LIMIT);
        assertEq(onSet, onOther, "one identity is the same leaf in every set: the leaf names no deployment");
        assertTrue(set.exitContext(leafA) != other.exitContext(leafA), "exit proofs ARE bound to the deployment");

        // Someone slashes A on the first set. The secret is now public in that calldata.
        set.slash(leafA, SECRET_A, LIMIT, RECEIVER);
        assertFalse(set.isActive(leafA));

        // Any address replays the three public values against the second set, naming itself
        // the bounty receiver. No proof, no signature, no reference to the first set.
        vm.prank(address(0xBAD));
        other.slash(leafA, SECRET_A, LIMIT, OTHER_RECEIVER);
        assertFalse(other.isActive(leafA), "the second bond is slashed with the first slash's calldata");
        assertEq(OTHER_RECEIVER.balance, BOND / 10, "the replayer collects the bounty");
        assertEq(address(other).balance, 0, "the rest of the second bond is burned");
    }

    /// PIN (same decision): the chain id is not part of the authorization either. The same set
    /// address under another chain id (a mainnet deployment next to a Sepolia one) accepts the
    /// same (commitment, secret, limit), while the exit context changes with the chain.
    function test_Pin_Slash_IsNotBoundToTheChainId() public {
        vm.chainId(11155111); // Sepolia
        set.registerIdentity{value: BOND}(idcA, LIMIT);
        bytes32 sepoliaExitContext = set.exitContext(leafA);

        vm.chainId(1); // Ethereum mainnet
        assertTrue(set.exitContext(leafA) != sepoliaExitContext, "the exit context follows the chain id");
        set.slash(leafA, SECRET_A, LIMIT, RECEIVER);
        assertFalse(set.isActive(leafA), "the slash does not look at the chain id");
        assertEq(RECEIVER.balance, BOND / 10);
    }

    /// PIN (same decision): the default-tier overload has the same authorization.
    function test_Pin_Slash_LegacyOverloadAlsoNeedsOnlyTheSecret() public {
        StakedReputationSet other = _newSet();
        set.registerIdentity{value: BOND}(idcA, LIMIT);
        other.registerIdentity{value: BOND}(idcA, LIMIT);
        set.slash(leafA, SECRET_A, RECEIVER);
        other.slash(leafA, SECRET_A, OTHER_RECEIVER);
        assertFalse(set.isActive(leafA) || other.isActive(leafA), "both deployments slashed from one secret");
    }
}

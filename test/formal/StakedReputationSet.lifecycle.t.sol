// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Stateful invariants for StakedReputationSet with the REAL Poseidon hasher and tree (issue #477).
// This is sampled evidence (Foundry's fuzzer), the counterpart of the single-call proofs over a
// fixed state slice in StakedReputationSet.symbolic.t.sol, which replace the hash and say nothing
// about the root.
//
// It differs from test/StakedReputationSet.invariant.t.sol in two ways. The handler attempts every
// call whether or not it should succeed and compares the outcome with a reference model, so a call
// that wrongly succeeds is caught as well as one that wrongly fails. And the invariants read the
// contract's own records rather than ghost totals.
//
// The recipient is a contract that tries to withdraw and slash again from inside each payout.

import {Cheats} from "../Cheats.sol";
import {FuzzSelector} from "../FuzzHelpers.sol";
import {StakedReputationSet, IWithdrawVerifier, ICommitmentHasher} from "../../contracts/StakedReputationSet.sol";
import {RateCommitmentHasher} from "../../contracts/RateCommitmentHasher.sol";
import {PoseidonT3} from "../../contracts/PoseidonT3.sol";

/// Accepts keccak(leaf, limit, context) as the proof: unlike MockWithdrawVerifier it checks the
/// context, so a proof for one action, recipient or index is worthless for another.
contract ContextVerifier is IWithdrawVerifier {
    function prove(uint256 leaf, uint256 limit, bytes32 context) public pure returns (bytes memory) {
        return abi.encode(keccak256(abi.encode(leaf, limit, context)));
    }

    function verify(uint256 leaf, uint256 limit, bytes32 context, bytes calldata proof) external pure returns (bool) {
        return keccak256(proof) == keccak256(prove(leaf, limit, context));
    }
}

/// Every payout goes here, and each one is used to try for another.
contract GreedyRecipient {
    bytes[] internal attempts;
    uint256 public stolen;

    function arm(bytes[] calldata a) external {
        delete attempts;
        for (uint256 i = 0; i < a.length; i++) {
            attempts.push(a[i]);
        }
    }

    receive() external payable {
        bytes[] memory a = attempts;
        delete attempts;
        for (uint256 i = 0; i < a.length; i++) {
            (bool ok,) = msg.sender.call(a[i]);
            if (ok) stolen++;
        }
    }
}

contract LifecycleHandler is Cheats {
    uint256 public constant MEMBERS = 4;
    uint256 internal constant UNBONDING = 300;
    uint256 internal constant DEPTH = 20;

    enum Phase {
        Out,
        Active,
        Exiting
    }

    struct Model {
        Phase phase;
        uint64 index;
        uint256 exitAt;
    }

    StakedReputationSet public set;
    RateCommitmentHasher internal hasher;
    ContextVerifier internal verifier;
    GreedyRecipient public recipient;

    uint256[4] public leaf;
    uint256[4] public limit;
    Model[4] internal model;
    uint64 public registrations;
    uint256 public paidOut;
    uint256 public burned;
    uint256 internal burnStart;

    uint256[] internal slots; // the reference tree: the leaf at each index ever used
    uint256[21] internal zeroes;
    bytes[4] internal staleExit; // the last exit proof each member published

    constructor() {
        hasher = new RateCommitmentHasher();
        verifier = new ContextVerifier();
        recipient = new GreedyRecipient();
        uint256[] memory l = new uint256[](1);
        uint256[] memory b = new uint256[](1);
        l[0] = 1;
        b[0] = 13; // not a multiple of ten: the split has to round
        set = new StakedReputationSet(
            101, UNBONDING, UNBONDING, IWithdrawVerifier(verifier), ICommitmentHasher(hasher), l, b, 10
        );
        burnStart = address(0).balance;
        for (uint256 i = 0; i < MEMBERS; i++) {
            // Members 0 and 1 are one identity at two tiers, so their leaves share a secret.
            limit[i] = i % 2 == 0 ? 1 : 8;
            leaf[i] = hasher.commitmentOf(_secret(i), limit[i]);
        }
        zeroes[0] = uint256(keccak256(abi.encodePacked(uint256(1)))) >> 8;
        for (uint256 i = 1; i <= DEPTH; i++) {
            zeroes[i] = PoseidonT3.hash([zeroes[i - 1], zeroes[i - 1]]);
        }
        vm.deal(address(this), 1 ether);
    }

    function _secret(uint256 i) internal pure returns (uint256) {
        return i < 2 ? 7001 : 7000 + i;
    }

    function register(uint256 seed, uint256 valueSeed) external {
        uint256 i = seed % MEMBERS;
        uint256 price = set.bondFor(limit[i]);
        uint256 value = valueSeed % 4 == 0 ? price + 1 : valueSeed % 4 == 1 ? price - 1 : price;
        uint256 idc = hasher.identityCommitmentOf(_secret(i));
        (bool ok,) = address(set).call{value: value}(abi.encodeCall(set.registerIdentity, (idc, limit[i])));
        require(ok == (value == price && model[i].phase == Phase.Out), "register: outcome differs from the model");
        if (ok) {
            model[i] = Model(Phase.Active, registrations++, 0);
            slots.push(leaf[i]);
        }
    }

    function initiateExit(uint256 seed, uint256 proofSeed) external {
        uint256 i = seed % MEMBERS;
        bytes memory good = verifier.prove(leaf[i], limit[i], set.exitContext(leaf[i]));
        // A replay of an exit proof from an earlier registration must not work on this one.
        bool replay = proofSeed % 3 == 0 && staleExit[i].length != 0;
        bytes memory proof = replay ? staleExit[i] : good;
        bool valid = keccak256(proof) == keccak256(good);
        (bool ok,) = address(set).call(abi.encodeCall(set.initiateExit, (leaf[i], proof)));
        require(ok == (valid && model[i].phase == Phase.Active), "exit: outcome differs from the model");
        if (ok) {
            model[i].phase = Phase.Exiting;
            model[i].exitAt = block.timestamp;
            slots[model[i].index] = zeroes[0];
            staleExit[i] = proof;
        }
    }

    function withdraw(uint256 seed, uint256 proofSeed) external {
        uint256 i = seed % MEMBERS;
        // One proof in four was made for another recipient.
        address provenFor = proofSeed % 4 == 0 ? address(this) : address(recipient);
        bytes memory proof = verifier.prove(leaf[i], limit[i], set.withdrawContext(leaf[i], provenFor));
        _arm(i, proof);
        uint256 price = set.bondFor(limit[i]);
        (bool ok,) = address(set).call(abi.encodeCall(set.withdraw, (leaf[i], address(recipient), proof)));
        bool matured = model[i].phase == Phase.Exiting && block.timestamp >= model[i].exitAt + UNBONDING;
        require(ok == (matured && provenFor == address(recipient)), "withdraw: outcome differs from the model");
        if (ok) {
            paidOut += price;
            delete model[i];
        }
    }

    function slash(uint256 seed, uint256 secretSeed) external {
        uint256 i = seed % MEMBERS;
        uint256 secret = secretSeed % 4 == 0 ? 9999 : _secret(i);
        uint256 claimed = secretSeed % 4 == 1 ? (limit[i] == 1 ? 8 : 1) : limit[i];
        _arm(i, "");
        (bool ok,) = address(set).call(_slashCall(i, secret, claimed));
        require(
            ok == (secret == _secret(i) && claimed == limit[i] && model[i].phase != Phase.Out),
            "slash: outcome differs from the model"
        );
        if (ok) {
            uint256 price = set.bondFor(limit[i]);
            paidOut += price / 10;
            burned += price - price / 10;
            if (model[i].phase == Phase.Active) slots[model[i].index] = zeroes[0];
            delete model[i];
        }
    }

    /// Lands on the last second of the lock, its end, or somewhere else.
    function warp(uint256 seed, uint256 dt) external {
        uint256 end = model[seed % MEMBERS].exitAt + UNBONDING;
        if (dt % 3 == 0 && end > block.timestamp) vm.warp(end - 1);
        else if (dt % 3 == 1 && end > block.timestamp) vm.warp(end);
        else vm.warp(block.timestamp + dt % (2 * UNBONDING));
    }

    function _slashCall(uint256 i, uint256 secret, uint256 claimed) internal view returns (bytes memory) {
        return abi.encodeWithSignature(
            "slash(uint256,uint256,uint256,address)", leaf[i], secret, claimed, address(recipient)
        );
    }

    function _arm(uint256 i, bytes memory proof) internal {
        bytes[] memory a = new bytes[](2);
        a[0] = abi.encodeCall(set.withdraw, (leaf[i], address(recipient), proof));
        a[1] = _slashCall(i, _secret(i), limit[i]);
        recipient.arm(a);
    }

    function phase(uint256 i) external view returns (Phase, uint64) {
        return (model[i].phase, model[i].index);
    }

    function burnedOnChain() external view returns (uint256) {
        return address(0).balance - burnStart;
    }

    /// The root rebuilt from the leaves alone, level by level, sharing no code with `_updateLeaf`.
    function referenceRoot() external view returns (uint256) {
        uint256 n = slots.length;
        if (n == 0) return zeroes[DEPTH];
        uint256[] memory level = new uint256[](n);
        for (uint256 i = 0; i < n; i++) {
            level[i] = slots[i];
        }
        for (uint256 d = 0; d < DEPTH; d++) {
            uint256 m = (n + 1) / 2;
            for (uint256 i = 0; i < m; i++) {
                level[i] = PoseidonT3.hash([level[2 * i], 2 * i + 1 < n ? level[2 * i + 1] : zeroes[d]]);
            }
            n = m;
        }
        return level[0];
    }
}

contract StakedReputationSetLifecycleTest is Cheats {
    LifecycleHandler internal h;

    function setUp() public {
        h = new LifecycleHandler();
    }

    function targetContracts() public view returns (address[] memory a) {
        a = new address[](1);
        a[0] = address(h);
    }

    function targetSelectors() public view returns (FuzzSelector[] memory sel) {
        bytes4[] memory s = new bytes4[](5);
        s[0] = h.register.selector;
        s[1] = h.initiateExit.selector;
        s[2] = h.withdraw.selector;
        s[3] = h.slash.selector;
        s[4] = h.warp.selector;
        sel = new FuzzSelector[](1);
        sel[0] = FuzzSelector(address(h), s);
    }

    /// Without fail-on-revert a `require` in the handler would only discard the call.
    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 64
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_lifecycle_matches_the_model() public view {
        StakedReputationSet set = h.set();
        uint256 bonds;
        uint256 active;
        for (uint256 i = 0; i < h.MEMBERS(); i++) {
            (uint256 bond, uint64 index, uint64 exitAt, uint32 limit) = set.members(h.leaf(i));
            (LifecycleHandler.Phase phase, uint64 want) = h.phase(i);
            assertEq(bond != 0, phase != LifecycleHandler.Phase.Out);
            if (bond == 0) continue;
            assertEq(bond, set.bondFor(limit), "a bond is its tier's price");
            assertEq(index, want, "an index is assigned once, in order");
            assertEq(exitAt != 0, phase == LifecycleHandler.Phase.Exiting);
            bonds += bond;
            if (exitAt == 0) active++;
        }
        assertEq(address(set).balance, bonds, "ETH held == bonds owed");
        assertEq(set.activeCount(), active, "activeCount == active records");
        assertEq(set.nextIndex(), h.registrations(), "nextIndex == registrations ever");
        assertEq(address(h.recipient()).balance, h.paidOut(), "paid == withdrawals + bounties");
        assertEq(h.burnedOnChain(), h.burned(), "burned == slashed bonds less bounties");
        assertEq(h.recipient().stolen(), 0, "no payout was taken from inside another");
    }

    /// forge-config: default.invariant.runs = 32
    /// forge-config: default.invariant.depth = 32
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_root_is_the_tree_of_active_members() public view {
        assertEq(h.set().currentRoot(), h.referenceRoot(), "currentRoot != the tree rebuilt from its leaves");
    }

    /// The handler reaches every transition, and rejects the attempts it is meant to reject.
    function test_handler_reaches_every_transition() public {
        h.register(0, 0); // overpays: refused
        assertEq(h.registrations(), 0);
        h.register(0, 2);
        h.register(1, 2);
        h.initiateExit(0, 1);
        h.warp(0, 0); // one second short
        h.withdraw(0, 1);
        assertEq(h.paidOut(), 0);
        h.warp(0, 1);
        h.withdraw(0, 0); // proof for someone else
        assertEq(h.paidOut(), 0);
        h.withdraw(0, 1);
        assertEq(h.paidOut(), 13);
        h.register(0, 2); // the same identity again, at a new index
        h.initiateExit(0, 0); // replays the first registration's exit proof
        (LifecycleHandler.Phase phase, uint64 index) = h.phase(0);
        assertTrue(phase == LifecycleHandler.Phase.Active && index == 2);
        h.slash(1, 0); // wrong secret
        h.slash(1, 1); // wrong tier
        assertEq(h.burned(), 0);
        h.slash(1, 2);
        assertEq(h.burned(), 91);
        h.initiateExit(0, 1);
        h.slash(0, 2); // mid-exit
        assertEq(h.burned(), 91 + 12);
        invariant_lifecycle_matches_the_model();
        invariant_root_is_the_tree_of_active_members();
    }
}

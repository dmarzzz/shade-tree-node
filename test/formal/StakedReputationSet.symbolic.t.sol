// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Single-call proofs for the stake accounting of StakedReputationSet (issue #477), run with Halmos.
//
// Each check makes ONE call. Unlike GatewayRegistry.symbolic.t.sol, the state before it is a fixed
// slice, not all of storage: two seeded records at indices 0 and 1, and `nextIndex` 2. So these are
// not an induction over every registration history. The code under proof is the production contract;
// what is replaced is the cryptography:
//
//   * the commitment hasher is an arbitrary FUNCTION: a mapping whose contents are symbolic, so
//     the proofs hold for every hash, including one with collisions;
//   * the exit-proof verifier is an arbitrary PREDICATE of (commitment, limit, context, proof);
//   * PoseidonT3, which here only computes tree nodes, returns a constant. `currentRoot` is
//     therefore meaningless in this file and nothing is claimed about it. The tree is checked
//     against real Poseidon in test/formal/StakedReputationSet.lifecycle.t.sol.
//
// Leaf indices are fixed small numbers, not symbolic: the tree walk branches on every index bit,
// 2^20 ways. An exit proof is one symbolic 32-byte word. Bonds, tiers, clocks, balances, the caller
// and the other call arguments are symbolic.

import {SymbolicBase} from "./SymbolicBase.sol";
import {StakedReputationSet, IWithdrawVerifier, ICommitmentHasher} from "../../contracts/StakedReputationSet.sol";
import {PoseidonT3} from "../../contracts/PoseidonT3.sol";

contract ArbitraryHasher is ICommitmentHasher {
    mapping(uint256 => mapping(uint256 => uint256)) internal leafOf;
    mapping(uint256 => uint256) internal idcOf;

    function identityCommitmentOf(uint256 secret) public view returns (uint256) {
        return idcOf[secret];
    }

    function rateCommitmentOf(uint256 idc, uint256 limit) public view returns (uint256) {
        return leafOf[idc][limit];
    }

    function commitmentOf(uint256 secret, uint256 limit) public view returns (uint256) {
        return leafOf[idcOf[secret]][limit];
    }

    function commitmentOf(uint256 secret) external view returns (uint256) {
        return commitmentOf(secret, 8);
    }
}

contract ArbitraryVerifier is IWithdrawVerifier {
    mapping(uint256 => mapping(uint256 => mapping(bytes32 => mapping(uint256 => bool)))) internal accepts;

    function verify(uint256 commitment, uint256 limit, bytes32 context, bytes calldata proof)
        external
        view
        returns (bool)
    {
        return accepts[commitment][limit][context][abi.decode(proof, (uint256))];
    }
}

/// The production set plus a way to put it in an arbitrary state.
contract SeededSet is StakedReputationSet {
    constructor(
        uint256 bond8,
        uint256 unbonding,
        IWithdrawVerifier v,
        ICommitmentHasher h,
        uint256[] memory l,
        uint256[] memory b
    ) StakedReputationSet(bond8, unbonding, 0, v, h, l, b, 10) {}

    function seed(uint256 commitment, Member memory m) external {
        members[commitment] = m;
    }

    function seedCounters(uint64 next, uint256 active) external {
        nextIndex = next;
        activeCount = active;
    }
}

struct Rec {
    uint256 bond;
    uint64 index;
    uint64 exitAt;
    uint32 limit;
}

/// One record of interest, one bystander, symbolic but for their indices, and one call on them.
struct Step {
    uint256 bond8;
    uint256 bond1;
    uint256 unbonding;
    uint256 key;
    uint256 bystander;
    uint256 recBond;
    uint64 recExitAt;
    uint32 recLimit;
    uint256 byBond;
    uint64 byExitAt;
    uint32 byLimit;
    uint256 active;
    uint256 balance;
    uint256 ts;
    address caller;
    uint8 op;
    uint256 arg; // the identity commitment for a registration, the secret for a slash
    uint256 limit;
    uint256 proof;
    address to;
    uint256 value;
}

contract StakedReputationSetSymbolicTest is SymbolicBase {
    uint64 internal constant NEXT = 2;

    SeededSet internal set;
    ArbitraryHasher internal hasher;
    ArbitraryVerifier internal verifier;

    function _rec(uint256 c) internal view returns (Rec memory r) {
        (r.bond, r.index, r.exitAt, r.limit) = set.members(c);
    }

    function _live(Rec memory r) internal pure returns (uint256) {
        return r.bond != 0 && r.exitAt == 0 ? 1 : 0;
    }

    function _arbitrary(Step memory s) internal {
        _assume(s.ts != 0 && s.ts < 1 << 64);
        _assume(s.bond8 != 0 && s.bond1 != 0 && s.bond8 < 1 << 128 && s.bond1 < 1 << 128);
        _assume(s.recBond < 1 << 128 && s.byBond < 1 << 128 && s.active < 1 << 128);
        _assume(s.balance < 1 << 128 && s.value < 1 << 128);
        _assume(s.key != s.bystander);
        // PUSH1 1 PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN: every tree node is 1.
        vm.etch(address(PoseidonT3), hex"600160005260206000f3");
        hasher = new ArbitraryHasher();
        verifier = new ArbitraryVerifier();
        svm.enableSymbolicStorage(address(hasher));
        svm.enableSymbolicStorage(address(verifier));
        uint256[] memory l = new uint256[](1);
        uint256[] memory b = new uint256[](1);
        l[0] = 1;
        b[0] = s.bond1;
        set = new SeededSet(s.bond8, s.unbonding, verifier, hasher, l, b);
        set.seed(s.bystander, StakedReputationSet.Member(s.byBond, 1, s.byExitAt, s.byLimit));
        // Last, so that Halmos reads its index back as the constant 0 and walks one tree path.
        set.seed(s.key, StakedReputationSet.Member(s.recBond, 0, s.recExitAt, s.recLimit));
        set.seedCounters(NEXT, s.active);
        _assume(s.caller != address(set)); // the set never calls itself
        vm.warp(s.ts);
        vm.deal(address(set), s.balance);
        vm.deal(s.caller, s.value);
    }

    /// The record this call may touch.
    function _touched(Step memory s) internal view returns (uint256) {
        return s.op == 0 ? hasher.rateCommitmentOf(s.arg, s.limit) : s.key;
    }

    function _call(Step memory s) internal returns (bool ok) {
        bytes memory data;
        if (s.op == 0) data = abi.encodeCall(set.registerIdentity, (s.arg, s.limit));
        else if (s.op == 1) data = abi.encodeCall(set.initiateExit, (s.key, abi.encode(s.proof)));
        else if (s.op == 2) data = abi.encodeCall(set.withdraw, (s.key, s.to, abi.encode(s.proof)));
        else if (s.op == 3) data = _slashCall(s.key, s.arg, s.limit, s.to);
        else data = abi.encodeWithSignature("slash(uint256,uint256,address)", s.key, s.arg, s.to);
        vm.prank(s.caller);
        (ok,) = address(set).call{value: s.value}(data);
    }

    function _slashCall(uint256 c, uint256 secret, uint256 limit, address to) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("slash(uint256,uint256,uint256,address)", c, secret, limit, to);
    }

    /// ETH in the contract moves by exactly what the touched record moves by, and `activeCount`
    /// by exactly its change of membership.
    function check_step_conserves_stake_and_active_count(Step memory s) public {
        _arbitrary(s);
        uint256 k = _touched(s);
        Rec memory r = _rec(k);
        _assume(_call(s));
        Rec memory r2 = _rec(k);
        assert(address(set).balance + r.bond == s.balance + r2.bond);
        assert(set.activeCount() + _live(r) == s.active + _live(r2));
    }

    /// No call changes a record it was not aimed at.
    function check_step_leaves_bystander_alone(Step memory s) public {
        _arbitrary(s);
        _assume(_touched(s) != s.bystander);
        Rec memory r = _rec(s.bystander);
        _assume(_call(s));
        Rec memory r2 = _rec(s.bystander);
        assert(r.bond == r2.bond && r.index == r2.index && r.exitAt == r2.exitAt && r.limit == r2.limit);
    }

    /// Every held bond is the price of the tier recorded next to it.
    function check_step_bond_is_the_tier_price(Step memory s) public {
        _arbitrary(s);
        uint256 k = _touched(s);
        Rec memory r = _rec(k);
        _assume(r.bond == 0 || r.bond == set.bondFor(r.limit));
        _assume(_call(s));
        Rec memory r2 = _rec(k);
        assert(r2.bond == 0 || r2.bond == set.bondFor(r2.limit));
    }

    /// A registration takes the next index, exactly the tier's price and a canonical, unused leaf
    /// that the contract derived itself. Nothing else moves the counter or accepts ETH.
    function check_step_registration(Step memory s) public {
        _arbitrary(s);
        uint256 k = _touched(s);
        Rec memory r = _rec(k);
        _assume(_call(s));
        Rec memory r2 = _rec(k);
        if (s.op == 0) {
            assert(r.bond == 0 && k != 0 && k < set.FIELD() && s.arg != 0 && s.arg < set.FIELD());
            assert(r2.bond == s.value && s.value == set.bondFor(s.limit) && s.value != 0);
            assert(r2.index == NEXT && r2.exitAt == 0 && r2.limit == s.limit);
            assert(set.nextIndex() == NEXT + 1);
        } else {
            assert(set.nextIndex() == NEXT && s.value == 0);
            if (r2.bond != 0) assert(r2.index == r.index && r2.limit == r.limit && r2.bond == r.bond);
        }
    }

    /// The only ways a bond leaves: an exit that matured and a proof bound to this recipient, or a
    /// secret that hashes to the leaf at its recorded tier.
    function check_step_exit_paths(Step memory s) public {
        _arbitrary(s);
        Rec memory r = _rec(s.key);
        _assume(r.bond != 0);
        // Spelled out, not read from the set, so that a wrong withdrawContext is caught too.
        bytes32 context = keccak256(
            abi.encodePacked("SHADENET_WITHDRAW", block.chainid, address(set), s.key, uint256(r.index), s.to)
        );
        _assume(_call(s));
        Rec memory r2 = _rec(s.key);
        if (r2.bond == 0) {
            if (s.op == 2) {
                assert(r.exitAt != 0 && s.ts >= r.exitAt && s.ts - r.exitAt >= s.unbonding);
                assert(verifier.verify(s.key, r.limit, context, abi.encode(s.proof)));
            } else {
                assert(s.op > 2);
                assert(hasher.commitmentOf(s.arg, r.limit) == s.key);
                assert(s.op == 3 ? s.limit == r.limit : r.limit == 8);
            }
        } else if (r.exitAt != 0) {
            assert(r2.exitAt == r.exitAt); // a running clock is never reset
        }
    }

    /// The exit clock starts only on a proof bound to this set, chain, leaf and index.
    function check_exit_needs_a_bound_proof(Step memory s) public {
        _arbitrary(s);
        Rec memory r = _rec(s.key);
        _assume(r.bond != 0 && r.exitAt == 0);
        bytes32 context =
            keccak256(abi.encodePacked("SHADENET_EXIT", block.chainid, address(set), s.key, uint256(r.index)));
        _assume(_call(s));
        if (_rec(s.key).exitAt != 0) {
            assert(s.op == 1 && _rec(s.key).exitAt == s.ts);
            assert(verifier.verify(s.key, r.limit, context, abi.encode(s.proof)));
        }
    }

    /// No double withdrawal, no double slash, and neither after the other.
    function check_no_second_payout(Step memory s, uint256 secret, uint256 limit, uint256 proof, address to2) public {
        _arbitrary(s);
        _assume(s.op >= 2); // a withdrawal or either slash
        _assume(_call(s));
        (bool again,) = address(set).call(abi.encodeCall(set.withdraw, (s.key, to2, abi.encode(proof))));
        assert(!again);
        (again,) = address(set).call(_slashCall(s.key, secret, limit, to2));
        assert(!again);
    }

    /// The slash-versus-withdraw race: with the right secret a slash succeeds in every state in
    /// which the bond is still held, a matured but unclaimed exit included. The split is exact.
    function check_slash_works_until_the_bond_is_gone(Step memory s) public {
        _arbitrary(s);
        Rec memory r = _rec(s.key);
        _assume(r.bond != 0 && r.bond <= s.balance);
        _assume(r.exitAt != 0 || s.active != 0);
        _assume(hasher.commitmentOf(s.arg, r.limit) == s.key);
        address to = address(0xCAFE); // an account without code
        uint256 sink = address(0).balance;
        uint256 before = to.balance;
        (bool ok,) = address(set).call(_slashCall(s.key, s.arg, r.limit, to));
        assert(ok);
        uint256 reward = to.balance - before;
        assert(reward == r.bond / 10);
        assert(address(0).balance - sink == r.bond - reward);
        assert(address(set).balance == s.balance - r.bond);
    }

    /// An honest withdrawal returns the whole bond.
    function check_withdraw_pays_in_full(Step memory s) public {
        _arbitrary(s);
        _assume(s.op == 2 && s.to == address(0xCAFE) && s.caller != s.to);
        Rec memory r = _rec(s.key);
        uint256 before = s.to.balance;
        _assume(_call(s));
        assert(s.to.balance == before + r.bond && address(set).balance == s.balance - r.bond);
    }

    // Reachability: some input meets the assumptions and the call succeeds, for every entry point
    // and for the fixed-recipient premises above. The runner fails unless Halmos finds a
    // counterexample to each of these.
    function check_REACHABLE_register(Step memory s) public { _reach(s, 0); }
    function check_REACHABLE_exit(Step memory s) public { _reach(s, 1); }
    function check_REACHABLE_withdraw(Step memory s) public { _reach(s, 2); }
    function check_REACHABLE_slash(Step memory s) public { _reach(s, 3); }
    function check_REACHABLE_slash_default_tier(Step memory s) public { _reach(s, 4); }

    function _reach(Step memory s, uint8 op) internal {
        _arbitrary(s);
        _assume(s.op == op);
        _assume(_call(s));
        assert(false);
    }

    /// check_withdraw_pays_in_full: its fixed recipient, which is not the caller.
    function check_REACHABLE_withdraw_to_fixed_account(Step memory s) public {
        _arbitrary(s);
        _assume(s.op == 2 && s.to == address(0xCAFE) && s.caller != s.to);
        _assume(_call(s));
        assert(false);
    }

    /// check_slash_works_until_the_bond_is_gone: its fixed recipient, before and during an exit.
    function check_REACHABLE_slash_active_to_fixed_account(Step memory s) public { _reachFixed(s, false); }
    function check_REACHABLE_slash_exiting_to_fixed_account(Step memory s) public { _reachFixed(s, true); }

    function _reachFixed(Step memory s, bool exiting) internal {
        _arbitrary(s);
        Rec memory r = _rec(s.key);
        _assume(r.bond != 0 && r.bond <= s.balance && (r.exitAt != 0) == exiting);
        _assume(exiting || s.active != 0);
        _assume(s.op == 3 && s.to == address(0xCAFE) && s.limit == r.limit);
        _assume(hasher.commitmentOf(s.arg, r.limit) == s.key);
        _assume(_call(s));
        assert(false);
    }
}

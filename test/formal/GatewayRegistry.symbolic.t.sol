// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Inductive proofs for GatewayRegistry (issue #477), run with Halmos.
//
// Every check starts from an ARBITRARY registry: all of its storage is symbolic, so are its
// parameters, balance, the clock, the caller and the arguments. It then makes ONE call. A property
// that survives one call from any state survives any number of calls, so these are statements about
// every transaction history, not about histories up to some length.
//
// "Balance covers every bond" is a sum over a mapping, which no SMT query can name. It is split
// into what one call can do: the balance moves by exactly what the touched records move by
// (check_step_conserves...), and no other record moves (check_step_leaves_third_parties_alone).
// Summed over a history from the empty registry, that is balance == sum of bonds, plus any ETH
// forced in from outside, which only adds.
//
// GatewayRegistryPayoutTest repeats the payouts with a recipient that calls back into the registry
// and with one that refuses the money.

import {SymbolicBase} from "./SymbolicBase.sol";
import {GatewayRegistry} from "../../contracts/GatewayRegistry.sol";

struct Rec {
    uint256 bond;
    uint64 index;
    uint64 exitAt;
}

/// One arbitrary call. `op` picks the entry point, so no selector is left out silently.
struct Step {
    uint256 bond;
    uint256 unbonding;
    address caller;
    address victim; // the operator `slash` names; an unrelated operator for the other calls
    address to;
    uint8 op;
    uint256 value;
    uint256 ts;
    uint256 balance;
}

contract GatewayRegistrySymbolicTest is SymbolicBase {
    GatewayRegistry internal reg;

    function _rec(address who) internal view returns (Rec memory r) {
        (r.bond, r.index, r.exitAt) = reg.stakes(who);
    }

    function _live(Rec memory r) internal pure returns (uint256) {
        return r.bond != 0 && r.exitAt == 0 ? 1 : 0;
    }

    function _arbitrary(Step memory s) internal {
        // A real clock: nonzero and within the uint64 the record stores it in.
        _assume(s.ts != 0 && s.ts < 1 << 64);
        _assume(s.balance < 1 << 128 && s.value < 1 << 128);
        reg = new GatewayRegistry(s.bond, s.unbonding, 0, address(this));
        svm.enableSymbolicStorage(address(reg));
        _assume(s.caller != address(reg)); // the registry never calls itself
        vm.warp(s.ts);
        vm.deal(address(reg), s.balance);
        vm.deal(s.caller, s.value);
    }

    function _call(Step memory s) internal returns (bool ok) {
        bytes memory data;
        if (s.op == 0) data = abi.encodeCall(reg.register, ());
        else if (s.op == 1) data = abi.encodeCall(reg.initiateExit, ());
        else if (s.op == 2) data = abi.encodeCall(reg.withdraw, (s.to));
        else if (s.op == 3) data = abi.encodeCall(reg.slash, (s.victim, s.to));
        else data = abi.encodeCall(reg.transferOwnership, (s.to));
        vm.prank(s.caller);
        (ok,) = address(reg).call{value: s.value}(data);
    }

    /// The balance and `activeCount` move by exactly what the records move by.
    function check_step_conserves_bonds_and_active_count(Step memory s) public {
        _arbitrary(s);
        _assume(s.caller != s.victim);
        uint256 count = reg.activeCount();
        Rec memory a = _rec(s.caller);
        Rec memory b = _rec(s.victim);
        _assume(a.bond < 1 << 128 && b.bond < 1 << 128 && count < 1 << 128);
        _assume(_call(s));
        Rec memory a2 = _rec(s.caller);
        Rec memory b2 = _rec(s.victim);
        assert(address(reg).balance + a.bond + b.bond == s.balance + a2.bond + b2.bond);
        assert(reg.activeCount() + _live(a) + _live(b) == count + _live(a2) + _live(b2));
    }

    /// The same when the owner slashes itself, the aliasing the check above assumes away.
    function check_step_conserves_when_caller_is_victim(Step memory s) public {
        _arbitrary(s);
        _assume(s.caller == s.victim);
        uint256 count = reg.activeCount();
        Rec memory a = _rec(s.caller);
        _assume(a.bond < 1 << 128 && count < 1 << 128);
        _assume(_call(s));
        Rec memory a2 = _rec(s.caller);
        assert(address(reg).balance + a.bond == s.balance + a2.bond);
        assert(reg.activeCount() + _live(a) == count + _live(a2));
    }

    /// A call touches the caller's record, or for `slash` the named operator's. Nobody else's.
    function check_step_leaves_third_parties_alone(Step memory s, address third) public {
        _arbitrary(s);
        _assume(third != s.caller && (s.op != 3 || third != s.victim));
        Rec memory r = _rec(third);
        _assume(_call(s));
        Rec memory r2 = _rec(third);
        assert(r.bond == r2.bond && r.index == r2.index && r.exitAt == r2.exitAt);
    }

    /// A record holds BOND or nothing, before and after any call.
    function check_step_bond_is_all_or_nothing(Step memory s, address who) public {
        _arbitrary(s);
        Rec memory r = _rec(who);
        _assume(r.bond == 0 || r.bond == s.bond);
        _assume(_call(s));
        Rec memory r2 = _rec(who);
        assert(r2.bond == 0 || r2.bond == s.bond);
    }

    /// `nextIndex` rises by one on a registration and is otherwise still; the new record takes the
    /// old value, and a record that stays live keeps its index.
    function check_step_index_is_append_only(Step memory s) public {
        _arbitrary(s);
        uint64 next = reg.nextIndex();
        _assume(next < type(uint64).max);
        Rec memory r = _rec(s.caller);
        _assume(_call(s));
        Rec memory r2 = _rec(s.caller);
        if (s.op == 0) {
            assert(reg.nextIndex() == next + 1);
            assert(r.bond == 0 && r2.bond == s.bond && r2.index == next && r2.exitAt == 0);
            assert(s.value == s.bond);
        } else {
            assert(reg.nextIndex() == next);
            assert(s.value == 0);
            if (r2.bond != 0) assert(r2.index == r.index);
        }
    }

    /// Money leaves only through a matured withdrawal by the operator or a slash by the owner. A
    /// started exit clock is never moved or cleared while the bond is held.
    function check_step_exit_paths(Step memory s, address who) public {
        _arbitrary(s);
        address owner = reg.owner();
        Rec memory r = _rec(who);
        _assume(r.bond != 0);
        _assume(_call(s));
        Rec memory r2 = _rec(who);
        if (r2.bond == 0) {
            bool withdrew = s.op == 2 && s.caller == who && r.exitAt != 0
                && s.ts >= uint256(r.exitAt) && s.ts - uint256(r.exitAt) >= s.unbonding;
            bool slashed = s.op == 3 && s.victim == who && s.caller == owner;
            assert(withdrew || slashed);
        } else if (r.exitAt != 0) {
            assert(r2.exitAt == r.exitAt);
        }
    }

    /// Only the owner changes the owner.
    function check_step_owner(Step memory s) public {
        _arbitrary(s);
        address owner = reg.owner();
        _assume(_call(s));
        if (reg.owner() != owner) assert(s.caller == owner && s.op > 3);
    }

    /// No double payout: once a call has paid a record out, neither payout works on it again.
    function check_no_second_payout(Step memory s, address who, address to2) public {
        _arbitrary(s);
        _assume((s.op == 2 && who == s.caller) || (s.op == 3 && who == s.victim));
        _assume(_call(s));
        address owner = reg.owner();
        vm.prank(who);
        (bool again,) = address(reg).call(abi.encodeCall(reg.withdraw, (to2)));
        assert(!again);
        vm.prank(owner);
        (again,) = address(reg).call(abi.encodeCall(reg.slash, (who, to2)));
        assert(!again);
    }

    /// The race: whatever the exit state, and however late, the owner can still slash a bond that
    /// has not been withdrawn. Exiting is no escape.
    function check_slash_always_beats_an_unfinished_exit(Step memory s, address who) public {
        _arbitrary(s);
        Rec memory r = _rec(who);
        _assume(r.bond != 0 && r.bond <= s.balance);
        _assume(r.exitAt != 0 || reg.activeCount() != 0);
        _assume(s.to == address(0xCAFE)); // an account without code
        address owner = reg.owner();
        uint256 before = s.to.balance;
        vm.prank(owner);
        (bool ok,) = address(reg).call(abi.encodeCall(reg.slash, (who, s.to)));
        assert(ok);
        assert(s.to.balance == before + r.bond);
    }

    // Reachability: some input meets the assumptions and the call succeeds, for every entry point
    // and for the premises the proofs above add to it. Halmos must find a counterexample to each of
    // these; the runner fails if one "passes".
    function check_REACHABLE_register(Step memory s) public { _reach(s, 0); }
    function check_REACHABLE_exit(Step memory s) public { _reach(s, 1); }
    function check_REACHABLE_withdraw(Step memory s) public { _reach(s, 2); }
    function check_REACHABLE_slash(Step memory s) public { _reach(s, 3); }

    function _reach(Step memory s, uint8 op) internal {
        _arbitrary(s);
        _assume(s.op == op && s.caller != s.victim);
        _assume(_call(s));
        assert(false);
    }

    /// check_step_owner: a transfer that does change the owner.
    function check_REACHABLE_transfer_ownership(Step memory s) public {
        _arbitrary(s);
        _assume(s.op == 4);
        address owner = reg.owner();
        _assume(_call(s));
        _assume(reg.owner() != owner);
        assert(false);
    }

    /// check_step_conserves_when_caller_is_victim: the owner slashes a bond of its own.
    function check_REACHABLE_caller_is_victim(Step memory s) public {
        _arbitrary(s);
        _assume(s.op == 3 && s.caller == s.victim);
        Rec memory r = _rec(s.caller);
        _assume(r.bond != 0 && r.bond < 1 << 128 && reg.activeCount() < 1 << 128);
        _assume(_call(s));
        assert(false);
    }

    /// check_slash_always_beats_an_unfinished_exit: its fixed recipient, before and during an exit.
    function check_REACHABLE_slash_active_to_fixed_account(Step memory s) public { _reachFixed(s, false); }
    function check_REACHABLE_slash_exiting_to_fixed_account(Step memory s) public { _reachFixed(s, true); }

    function _reachFixed(Step memory s, bool exiting) internal {
        _arbitrary(s);
        _assume(s.op == 3 && s.to == address(0xCAFE));
        Rec memory r = _rec(s.victim);
        _assume(r.bond != 0 && r.bond <= s.balance && (r.exitAt != 0) == exiting);
        _assume(exiting || reg.activeCount() != 0);
        _assume(_call(s));
        assert(false);
    }
}

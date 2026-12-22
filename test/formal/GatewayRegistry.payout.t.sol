// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// The two hostile payout recipients, run with Halmos: one calls back into the registry while it is
// being paid, one refuses the money. Bounded scenarios with a symbolic bond, not inductive proofs.

import {SymbolicBase} from "./SymbolicBase.sol";
import {GatewayRegistry} from "../../contracts/GatewayRegistry.sol";

/// Takes a payout and, before returning, makes one call of its own choosing back into the payer.
contract ReentrantRecipient {
    bytes internal callback;
    bool public entered;
    bool public callbackSucceeded;

    function arm(bytes calldata data) external {
        callback = data;
    }

    /// Lets a test make this contract the operator of record.
    function act(address target, bytes calldata data) external payable returns (bool ok) {
        (ok,) = target.call{value: msg.value}(data);
    }

    receive() external payable {
        if (entered) return;
        entered = true;
        (callbackSucceeded,) = msg.sender.call(callback);
    }
}

contract RefusingRecipient {
    receive() external payable {
        revert("no");
    }
}

contract GatewayRegistryPayoutTest is SymbolicBase {
    uint256 internal constant T0 = 1_000_000;

    /// A registry holding the attacker's bond and one honest bond, the attacker's exit matured.
    /// The attacker is also the owner, so both payouts are open to it.
    function _registry(uint256 bond, ReentrantRecipient who) internal returns (GatewayRegistry reg) {
        _assume(bond != 0 && bond < 1 << 96);
        reg = new GatewayRegistry(bond, 100, 100, address(who));
        vm.warp(T0);
        vm.deal(address(this), 2 * bond);
        reg.register{value: bond}();
        assert(who.act{value: bond}(address(reg), abi.encodeCall(reg.register, ())));
        assert(who.act(address(reg), abi.encodeCall(reg.initiateExit, ())));
        vm.warp(T0 + 100);
    }

    /// Whichever payout is taken and whichever is attempted from inside it, one bond leaves.
    function check_reentrant_payout_pays_once(uint256 bond, bool bySlash, bool thenSlash) public {
        ReentrantRecipient r = new ReentrantRecipient();
        GatewayRegistry reg = _registry(bond, r);
        bytes memory withdrawCall = abi.encodeCall(reg.withdraw, (address(r)));
        bytes memory slashCall = abi.encodeCall(reg.slash, (address(r), address(r)));
        r.arm(thenSlash ? slashCall : withdrawCall);
        assert(r.act(address(reg), bySlash ? slashCall : withdrawCall));
        assert(r.entered());
        assert(!r.callbackSucceeded());
        assert(address(r).balance == bond && address(reg).balance == bond);
        assert(reg.activeCount() == 1);
    }

    /// A recipient that refuses the money undoes the whole call: the bond is still owed.
    function check_refused_payout_rolls_back(uint256 bond, bool bySlash) public {
        ReentrantRecipient r = new ReentrantRecipient();
        GatewayRegistry reg = _registry(bond, r);
        address refuser = address(new RefusingRecipient());
        bool ok = r.act(
            address(reg),
            bySlash ? abi.encodeCall(reg.slash, (address(r), refuser)) : abi.encodeCall(reg.withdraw, (refuser))
        );
        assert(!ok);
        (uint256 held,, uint64 exitAt) = reg.stakes(address(r));
        assert(held == bond && exitAt == T0 && address(reg).balance == 2 * bond && reg.activeCount() == 1);
    }
}

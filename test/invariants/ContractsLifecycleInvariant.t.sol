// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {Lifecycle} from "./Lifecycle.sol";

contract LifecycleHandler is Lifecycle {
    uint256 public calls;

    constructor() {
        setupModel();
        for (uint256 i; i < 3; i++) {
            deploy(Kind(i));
        }
    }

    function exercise(Kind d, Op op, uint256 k, bool auth) private {
        applyStep(d, op, k, auth, true);
        check(d);
    }

    // Force both terminal paths inside the first fuzz call, not in setUp.
    // Randomize the starting key and leave a neighboring leaf live.
    function cover(Kind d, uint256 k) private {
        exercise(d, Op.Join, k, true);
        uint256 neighbor = (k + 1) % 6 + 1;
        exercise(d, Op.Join, neighbor, true);
        if (d != Kind.Paid) {
            exercise(d, Op.Exit, k, true);
            uint256 boundary = block.timestamp + 2; // Both deployments use a two-second unbonding period.
            vm.warp(boundary - 1);
            require(!applyStep(d, Op.Withdraw, k, true, true), "model accepted early withdrawal");
            check(d);
            vm.warp(boundary);
            require(applyStep(d, Op.Withdraw, k, true, true), "boundary withdrawal");
            check(d);
            exercise(d, Op.Join, k, true);
        }
        exercise(d, Op.Slash, k, true);
    }

    function advance(uint256 domain, uint256 action, uint256 key, uint256 dt, bool valid) external {
        uint256 k = key % 6 + 1;
        if (calls++ == 0) for (uint256 i; i < 3; i++) {
            cover(Kind(i), k);
        }
        vm.warp(block.timestamp + dt % 4);
        Kind d = Kind(domain % 3);
        Op op = Op(action % 4);
        if (worlds[uint256(d)].latestPlusOne[k] == 0) op = Op.Join;
        exercise(d, op, k, valid);
    }

    function verify(bool finalCheck) external view {
        if (finalCheck) require(calls > 0, "no fuzz calls");
        for (uint256 i; i < 3; i++) {
            check(Kind(i));
            if (calls == 0) continue;
            World storage w = worlds[i];
            require(w.successes[0] >= 2 && w.successes[3] > 0 && w.rejectedSlash > 0, "join/slash coverage");
            if (i != uint256(Kind.Paid)) {
                require(w.successes[1] > 0 && w.successes[2] > 0 && w.rejectedWithdraw > 0, "exit/withdraw coverage");
            }
        }
    }
}

contract ContractsLifecycleInvariant {
    LifecycleHandler private handler;

    function setUp() public {
        handler = new LifecycleHandler();
    }

    function test_unbondingBoundaries() public {
        handler.advance(0, 0, 0, 0, true);
        handler.verify(true);
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    // Check all four properties on the same sequences. Unexpected handler reverts must fail the run.
    /// forge-config: default.invariant.runs = 32
    /// forge-config: default.invariant.depth = 32
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_lifecycle() public view {
        handler.verify(false);
    }

    function afterInvariant() public view {
        handler.verify(true);
    }
}

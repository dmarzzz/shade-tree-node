// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {Lifecycle} from "./Lifecycle.sol";

interface Json {
    function readFile(string calldata) external view returns (string memory);
    function parseJson(string calldata, string calldata) external pure returns (bytes memory);
    function parseUint(string calldata) external pure returns (uint256);
}

contract ContractsLifecycleItf is Lifecycle {
    Json constant json = Json(address(uint160(uint256(keccak256("hevm cheat code")))));

    // parseJson orders fields alphabetically, including ITF #meta, #bigint and #set wrappers.
    struct Big {
        string value;
    }

    struct Set {
        Big[] values;
    }

    struct Entry {
        Big exitAt;
        Big index;
        Big key;
        Big settlements;
    }

    struct Registry {
        Big activeCount;
        Big balance;
        Set burned;
        Big[] leaves;
        Entry[] members;
        Big nextIndex;
    }

    struct Event {
        bool authorized;
        Big burn;
        bool distinct;
        Big index;
        Big key;
        bool ok;
        string op;
        Big payout;
        bool recovered;
    }

    struct State {
        uint256 number;
        Event action;
        string kind;
        Big clock;
        Registry prior;
        Registry reg;
    }

    function n(Big memory b) private pure returns (uint256) {
        return json.parseUint(b.value);
    }

    function project(Kind d, Registry memory r) private view {
        World storage w = worlds[uint256(d)];
        uint256 size = w.history.length;
        require(n(r.nextIndex) == size && r.leaves.length == size && r.members.length == size, "ITF length");
        uint256 active;
        for (uint256 i; i < size; i++) {
            Member storage m = w.history[i];
            Entry memory e = r.members[i];
            require(
                n(e.index) == i && n(e.key) == m.key && n(e.exitAt) == m.exitAt
                    && n(e.settlements) == (m.settled ? 1 : 0),
                "ITF member"
            );
            uint256 leaf = m.settled || m.exitAt != 0 ? 0 : m.key;
            require(n(r.leaves[i]) == leaf, "ITF leaf");
            if (leaf != 0) active++;
        }
        require(n(r.activeCount) == active && n(r.balance) == w.target.balance, "ITF count/balance");
        uint256 mask;
        uint256 expected;
        for (uint256 i; i < r.burned.values.length; i++) {
            uint256 id = n(r.burned.values[i]);
            require(id < 3);
            mask |= 1 << id;
        }
        for (uint256 i; i < 3; i++) {
            if (w.burned[i + 1]) expected |= 1 << i;
        }
        require(mask == expected, "ITF burned");
    }

    function step(Kind d, Event memory e, uint256 i) private {
        World storage w = worlds[uint256(d)];
        bytes32 op = keccak256(bytes(e.op));
        uint256 payout = w.paidOut;
        uint256 burn = address(0).balance;
        if (i == 0 || op == keccak256("tick")) {
            require(
                op == (i == 0 ? keccak256("init") : keccak256("tick")) && e.ok && n(e.key) == 0
                    && keccak256(bytes(e.index.value)) == keccak256("-1")
            );
            if (i != 0) vm.warp(block.timestamp + 1);
        } else {
            Op a;
            if (op == keccak256("join")) a = Op.Join;
            else if (op == keccak256("exit")) a = Op.Exit;
            else if (op == keccak256("slash")) a = Op.Slash;
            else {
                require(op == keccak256("withdraw"));
                a = Op.Withdraw;
            }
            uint256 k = n(e.key);
            require(
                a == Op.Join ? n(e.index) == w.history.length : w.latestPlusOne[k] == n(e.index) + 1,
                "ITF candidate/generation"
            );
            require(applyStep(d, a, k, e.authorized, e.distinct && e.recovered) == e.ok, "ITF result");
        }
        require(w.paidOut - payout == n(e.payout) && address(0).balance - burn == n(e.burn), "ITF settlement");
    }

    function replay(string memory seed, Kind d, string memory name) private {
        setupModel();
        deploy(d);
        vm.warp(1);
        string memory file = json.readFile(string.concat("specs/formal/itf/contracts_lifecycle-", seed, ".itf.json"));
        State[] memory states = abi.decode(json.parseJson(file, ".states"), (State[]));
        require(states.length == 41);
        for (uint256 i; i < states.length; i++) {
            State memory s = states[i];
            require(s.number == i && keccak256(bytes(s.kind)) == keccak256(bytes(name)));
            project(d, s.prior);
            step(d, s.action, i);
            require(block.timestamp == n(s.clock), "clock");
            check(d);
            project(d, s.reg);
        }
        require(worlds[uint256(d)].successes[0] > 0);
    }

    function test_staked42() external {
        replay("42", Kind.Staked, "StakedReputationSet");
    }

    function test_gateway1337() external {
        replay("1337", Kind.Gateway, "GatewayRegistry");
    }

    function test_gatewayBoundary3() external {
        replay("3", Kind.Gateway, "GatewayRegistry");
        require(worlds[1].successes[2] > 0);
    }

    function test_paid42() external {
        replay("paid-42", Kind.Paid, "PaidAccessSet");
    }
}

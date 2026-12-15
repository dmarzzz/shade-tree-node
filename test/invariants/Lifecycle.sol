// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Cheats} from "../Cheats.sol";
import {StakedReputationSet} from "../../contracts/StakedReputationSet.sol";
import {GatewayRegistry} from "../../contracts/GatewayRegistry.sol";
import {PaidAccessSet} from "../../contracts/PaidAccessSet.sol";
import {MockCommitmentHasher} from "../../contracts/MockCommitmentHasher.sol";
import {MockWithdrawVerifier} from "../../contracts/MockWithdrawVerifier.sol";

interface Logs {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory);
}

abstract contract Lifecycle is Cheats {
    enum Kind {
        Staked,
        Gateway,
        Paid
    }
    enum Op {
        Join,
        Exit,
        Withdraw,
        Slash
    }

    struct Member {
        uint256 key;
        uint256 exitAt;
        bool settled;
    }

    struct World {
        address target;
        Member[] history;
        mapping(uint256 => uint256) latestPlusOne;
        mapping(uint256 => bool) burned;
        uint256[4] successes;
        uint256 rejectedWithdraw;
        uint256 rejectedSlash;
        uint256 paidOut;
    }
    World[3] internal worlds;
    MockCommitmentHasher internal hasher;
    uint256[3][7] internal commitments;
    uint256[7] internal identities;
    uint256 internal initialBurn;
    Logs constant logs = Logs(address(uint160(uint256(keccak256("hevm cheat code")))));

    function setupModel() internal {
        initialBurn = address(0).balance;
        hasher = new MockCommitmentHasher();
        for (uint256 k = 1; k <= 6; k++) {
            identities[k] = hasher.identityCommitmentOf(k);
            commitments[k][0] = hasher.commitmentOf(k, 8);
            commitments[k][2] = hasher.commitmentOf(secret(Kind.Paid, k), tier(Kind.Paid, k));
        }
    }

    function deploy(Kind d) internal {
        World storage w = worlds[uint256(d)];
        if (d == Kind.Staked) {
            w.target = address(
                new StakedReputationSet(
                    10, 2, 2, new MockWithdrawVerifier(hasher), hasher, new uint256[](0), new uint256[](0), 10
                )
            );
        } else if (d == Kind.Gateway) {
            w.target = address(new GatewayRegistry(10, 2, 2, address(this)));
        } else {
            uint256[] memory limits = new uint256[](2);
            limits[0] = 8;
            limits[1] = 16;
            w.target = address(new PaidAccessSet(address(this), hasher, limits));
        }
        vm.deal(receiver(d), 0);
    }

    function receiver(Kind d) internal pure returns (address) {
        return address(uint160(0xabc00 + uint256(d)));
    }

    function actor(uint256 k) internal pure returns (address) {
        return address(uint160(0xdef00 + k));
    }

    function secret(Kind d, uint256 k) internal pure returns (uint256) {
        return d == Kind.Paid ? (k + 1) / 2 : k;
    }

    function tier(Kind d, uint256 k) internal pure returns (uint256) {
        return d == Kind.Paid && k % 2 == 0 ? 16 : 8;
    }

    function live(World storage w, uint256 k) internal view returns (bool) {
        uint256 n = w.latestPlusOne[k];
        return n != 0 && !w.history[n - 1].settled;
    }

    function submit(Kind d, Op op, uint256 k, bool auth) private returns (bool ok) {
        address target = worlds[uint256(d)].target;
        uint256 c = commitments[k][uint256(d)];
        address to = receiver(d);
        bytes memory data;
        address sender = address(this);
        uint256 value;
        if (op == Op.Join) {
            logs.recordLogs();
            if (d != Kind.Paid) {
                sender = actor(k);
                value = auth ? 10 : 9;
                vm.deal(sender, value);
            }
            if (d == Kind.Gateway) data = abi.encodeCall(GatewayRegistry.register, ());
            else if (d == Kind.Staked) data = abi.encodeCall(StakedReputationSet.registerIdentity, (identities[k], 8));
            else {
                if (!auth) sender = actor(0);
                data = abi.encodeCall(PaidAccessSet.insert, (c, tier(d, k)));
            }
        } else if (d == Kind.Gateway) {
            sender = auth ? actor(k) : actor(0);
            if (op == Op.Slash) {
                if (auth) sender = address(this);
                data = abi.encodeCall(GatewayRegistry.slash, (actor(k), to));
            }
            else if (op == Op.Exit) data = abi.encodeCall(GatewayRegistry.initiateExit, ());
            else data = abi.encodeCall(GatewayRegistry.withdraw, (to));
        } else if (op == Op.Slash) {
            // Same four-argument selector on both membership sets.
            data = abi.encodeCall(PaidAccessSet.slash, (c, secret(d, k), tier(d, k), to));
        } else {
            require(d == Kind.Staked, "unsupported paid selector");
            // ITF carries no ZK proof. The repository verifier checks an exposed secret, not context binding.
            bytes memory proof = auth ? abi.encode(k) : bytes("");
            data = op == Op.Exit
                ? abi.encodeCall(StakedReputationSet.initiateExit, (c, proof))
                : abi.encodeCall(StakedReputationSet.withdraw, (c, to, proof));
        }
        vm.prank(sender);
        bytes memory result;
        (ok, result) = target.call{value: value}(data);
        if (!ok) require(result.length >= 4, "missing revert reason");
        if (d == Kind.Gateway && op == Op.Slash && !auth) {
            require(bytes4(result) == GatewayRegistry.NotOwner.selector, "owner check");
        }
        if (op == Op.Join) {
            Logs.Log[] memory entries = logs.getRecordedLogs();
            if (!ok) require(entries.length == 0, "failed insertion log");
        }
    }

    function applyStep(Kind d, Op op, uint256 k, bool auth, bool evidence) internal returns (bool ok) {
        World storage w = worlds[uint256(d)];
        require(k > 0 && k <= 6, "key");
        bool exists = live(w, k);
        if (op == Op.Join) {
            ok = auth && !exists && !w.burned[secret(d, k)];
        } else {
            require(w.latestPlusOne[k] != 0, "unknown generation");
            if (op == Op.Slash) {
                if (d != Kind.Gateway && !evidence) return false;
                ok = exists && (d != Kind.Gateway || auth);
            } else {
                if (d == Kind.Paid) return false; // unsupported, no selector
                uint256 exit = w.history[w.latestPlusOne[k] - 1].exitAt;
                ok = auth && exists && (op == Op.Exit ? exit == 0 : exit != 0 && block.timestamp >= exit + 2);
            }
        }
        require(submit(d, op, k, auth) == ok, "transition result");
        if (!ok) return false;
        w.successes[uint256(op)]++;
        if (op == Op.Join) {
            w.history.push(Member(k, 0, false));
            w.latestPlusOne[k] = w.history.length;
        } else if (op == Op.Exit) {
            w.history[w.latestPlusOne[k] - 1].exitAt = block.timestamp;
        } else {
            w.history[w.latestPlusOne[k] - 1].settled = true;
            if (d == Kind.Paid) {
                w.burned[secret(d, k)] = true;
            } else {
                w.paidOut += op == Op.Slash && d == Kind.Staked ? 1 : 10;
                require(!submit(d, Op.Withdraw, k, true), "repeat withdrawal");
                w.rejectedWithdraw++;
            }
            require(!submit(d, Op.Slash, k, true), "repeat slash");
            w.rejectedSlash++;
        }
    }

    function checkMember(Kind d, World storage w, uint256 k) private view {
        uint256 c = commitments[k][uint256(d)];
        uint256 index;
        uint256 exit;
        uint256 amount;
        uint256 limit;
        if (d == Kind.Gateway) {
            (amount, index, exit) = GatewayRegistry(w.target).stakes(actor(k));
        } else if (d == Kind.Staked) {
            (amount, index, exit, limit) = StakedReputationSet(w.target).members(c);
        } else {
            (index, limit) = PaidAccessSet(w.target).leaves(c);
            require(PaidAccessSet(w.target).burned(c) == w.burned[secret(d, k)], "burn across tiers");
        }
        bool held = live(w, k);
        if (d != Kind.Gateway) require(limit == (held ? tier(d, k) : 0), "tier finality");
        if (d != Kind.Paid) require(amount == (held ? 10 : 0), "bond finality");
        require(index == (held ? w.latestPlusOne[k] - 1 : 0), "append only index");
        require(exit == (held ? w.history[index].exitAt : 0), "exit finality");
    }

    function check(Kind d) internal view {
        World storage w = worlds[uint256(d)];
        // All three expose nextIndex(); gateway has no physical leaf tree.
        require(GatewayRegistry(w.target).nextIndex() == w.history.length, "append only");
        uint256 active;
        uint256 held;
        for (uint256 k = 1; k <= 6; k++) {
            checkMember(d, w, k);
        }
        for (uint256 i; i < w.history.length; i++) {
            Member storage m = w.history[i];
            bool visible = !m.settled && m.exitAt == 0;
            if (visible) active++;
            if (!m.settled) {
                held++;
                require(w.latestPlusOne[m.key] == i + 1, "duplicate live key");
            }
            if (d != Kind.Gateway) {
                // _treeNode[0][i] follows currentRoot (slot 3) and 21 zeroes in both sets.
                bytes32 slot = keccak256(abi.encode(i, keccak256(abi.encode(uint256(0), uint256(25)))));
                uint256 expected = visible
                    ? commitments[m.key][uint256(d)]
                    : uint256(keccak256(abi.encode(uint256(1)))) >> 8;
                require(uint256(vm.load(w.target, slot)) == expected, "zero in place / neighbor");
            }
        }
        uint256 count = d == Kind.Paid ? PaidAccessSet(w.target).liveCount() : GatewayRegistry(w.target).activeCount();
        require(count == active, "active count exact");
        require(w.target.balance == (d == Kind.Paid ? 0 : 10 * held), "escrow");
        require(receiver(d).balance == w.paidOut, "payout");
        if (d == Kind.Staked) require(address(0).balance == initialBurn + 9 * w.successes[uint256(Op.Slash)], "burn");
    }
}

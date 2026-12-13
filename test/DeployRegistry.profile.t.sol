// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Cheats} from "./Cheats.sol";
import {DeployRegistry} from "../contracts/script/DeployRegistry.s.sol";
import {StakedReputationSet} from "../contracts/StakedReputationSet.sol";

/// The one filesystem cheatcode this file needs beyond test/Cheats.sol. It is declared here and
/// not there because the deploy scripts import Cheats.sol too.
interface VmFs {
    function createDir(string calldata path, bool recursive) external;
}

/// Fail-closed tests for the public deployment entrypoint: the public-stake-v1 profile deploys
/// only on a chain of its allowlist (Sepolia, Ethereum mainnet) and only when that chain is the
/// one the wrapper expects. Both checks sit before startBroadcast(), so a wrong-network broadcast
/// is impossible. An end-to-end deploy on a chain id 1 Anvil runs in
/// scripts/deploy-contracts.anvil.selftest.mjs.
///
/// vm.setEnv is process-wide and forge runs tests in parallel, so every test here sets the SAME
/// environment (expected chain: 1) and varies only vm.chainId, which is per-test state.
contract DeployRegistryPublicProfileTest is Cheats {
    DeployRegistry script;

    function setUp() public {
        script = new DeployRegistry();
    }

    function _profile() internal {
        vm.setEnv("SHADE_TREE_PUBLIC_STAKE_PROFILE", "1");
        vm.setEnv("SHADE_TREE_EXPECTED_CHAIN_ID", "1");
        vm.setEnv("SHADE_TREE_DEPLOY_STAKED", "1");
        vm.setEnv("SHADE_TREE_DEPLOY_REGISTRY", "0");
        vm.setEnv("SHADE_TREE_GATEWAY_REGISTRY", "0x1111111111111111111111111111111111111111");
        vm.setEnv("SHADE_TREE_BOND_WEI", "800000000000000000");
        vm.setEnv("SHADE_TREE_UNBONDING", "86400");
        vm.setEnv("SHADE_TREE_MIN_UNBONDING", "3720");
        // A scratch file under out/ (git-ignored), never contracts/deployed.local.json.
        vm.setEnv("SHADE_TREE_DEPLOY_OUT", "out/deploy-registry-profile-test.local.json");
    }

    function _refusedOffTheAllowlist(uint256 chain) internal {
        _profile();
        vm.chainId(chain);
        vm.expectRevert(
            abi.encodeWithSignature("Error(string)", "public stake profile: chain id is not on the allowlist")
        );
        script.run();
    }

    function test_PublicProfileRejectsAnvilDefaultChain() public {
        _refusedOffTheAllowlist(31337);
    }

    function test_PublicProfileRejectsHolesky() public {
        _refusedOffTheAllowlist(17000);
    }

    function test_PublicProfileRejectsAnL2() public {
        _refusedOffTheAllowlist(8453);
    }

    function test_PublicProfileRejectsChainZero() public {
        _refusedOffTheAllowlist(0);
    }

    /// Any unlisted chain is refused, including the one the wrapper says it expects: the
    /// allowlist is checked first and does not depend on the environment.
    function testFuzz_PublicProfileRejectsEveryUnlistedChain(uint64 chain) public {
        // vm.chainId takes ids below 2^64 - 1.
        if (chain == 1 || chain == 11155111 || chain == type(uint64).max) return;
        _refusedOffTheAllowlist(chain);
    }

    /// Sepolia is on the allowlist (the revert is the second check, not the first), but this run
    /// expects chain id 1: an allowed chain that is not the network's own is still refused.
    function test_PublicProfileRejectsAnAllowedChainThatIsNotTheExpectedOne() public {
        _profile();
        vm.chainId(11155111);
        vm.expectRevert(
            abi.encodeWithSignature(
                "Error(string)", "public stake profile: SHADE_TREE_EXPECTED_CHAIN_ID must equal the RPC chain id"
            )
        );
        script.run();
    }

    /// Chain id 1, expected and on the allowlist: the whole public profile deploys, with the
    /// economics the environment names and the registry it was told to reuse.
    function test_PublicProfileDeploysOnMainnetChainId() public {
        _profile();
        // This is the one test that gets as far as the script's vm.writeFile, which does not
        // create a parent directory. out/ is missing in a checkout whose build went elsewhere
        // (forge test --out <dir>), so make it; an existing out/ is left as it is.
        VmFs(address(vm)).createDir("out", true);
        vm.chainId(1);
        (address registry, address set, address verifier, address hasher) = script.run();
        assertEq(registry, 0x1111111111111111111111111111111111111111);
        assertTrue(set != address(0) && verifier != address(0) && hasher != address(0), "set, verifier and hasher deployed");
        assertEq(StakedReputationSet(set).BOND(), 0.8 ether);
        assertEq(StakedReputationSet(set).UNBONDING(), 86400);
        assertEq(address(StakedReputationSet(set).withdrawVerifier()), verifier);
        assertEq(address(StakedReputationSet(set).hasher()), hasher);
    }
}

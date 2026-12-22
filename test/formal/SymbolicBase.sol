// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Cheats} from "../Cheats.sol";

/// The Halmos cheatcodes the proofs use, declared here for the reason given in test/Cheats.sol:
/// this repository takes no Solidity dependency. The address is Halmos's own, not Foundry's.
interface SVM {
    function enableSymbolicStorage(address) external;
    function createUint256(string memory) external pure returns (uint256);
}

interface VmAssume {
    function assume(bool) external pure;
}

/// Shared by the `check_*` proofs. `forge test` compiles them but does not run them (Foundry only
/// runs `test*` and `invariant*`); `npm run test:symbolic` does.
contract SymbolicBase is Cheats {
    SVM internal constant svm = SVM(0xF3993A62377BCd56AE39D773740A5390411E8BC9);
    VmAssume internal constant vma = VmAssume(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    /// Halmos reports a violation for a failed `assert` (Panic 0x01). A failed `require`, which
    /// is what the helpers in Cheats.sol use, is only a reverted path to it and proves nothing.
    function _assume(bool c) internal pure {
        vma.assume(c);
    }
}

// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// Gas of a hash-based one-time signature (Winternitz, w = 16, Keccak-256) as the exit and
/// withdrawal authorization. Those actions already publish the leaf, so they need proof of key
/// possession bound to a context, not zero knowledge. Measurement code, not a reviewed scheme.
library Wots {
    uint256 internal constant CHAINS = 67; // 64 message digits and 3 checksum digits

    function digit(uint256 message, uint256 checksum, uint256 i) internal pure returns (uint256) {
        return i < 64 ? (message >> (4 * i)) & 15 : (checksum >> (4 * (i - 64))) & 15;
    }

    function checksumOf(uint256 message) internal pure returns (uint256 sum) {
        for (uint256 i = 0; i < 64; i++) {
            sum += 15 - ((message >> (4 * i)) & 15);
        }
    }

    /// Advance one chain. Every step hashes the key's seed, the chain and the position.
    function walk(bytes32 seed, uint256 chain, uint256 from, uint256 to, bytes32 value)
        internal
        pure
        returns (bytes32)
    {
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, seed)
            mstore(add(p, 32), chain)
            for { let j := from } lt(j, to) { j := add(j, 1) } {
                mstore(add(p, 64), j)
                mstore(add(p, 96), value)
                value := keccak256(p, 128)
            }
        }
        return value;
    }
}

contract WotsVerifier {
    function verify(bytes32 key, bytes32 seed, bytes32 context, bytes32[67] calldata signature)
        external
        pure
        returns (bool)
    {
        uint256 message = uint256(context);
        uint256 checksum = Wots.checksumOf(message);
        bytes32[] memory ends = new bytes32[](Wots.CHAINS);
        for (uint256 i = 0; i < Wots.CHAINS; i++) {
            ends[i] = Wots.walk(seed, i, Wots.digit(message, checksum, i), 15, signature[i]);
        }
        return keccak256(abi.encodePacked(seed, ends)) == key;
    }
}

contract WotsGasTest {
    event log_named_uint(string key, uint256 value);

    function test_wots_gas() external {
        WotsVerifier verifier = new WotsVerifier();
        bytes32 seed = keccak256("seed");
        bytes32 context = keccak256("SHADENET_WITHDRAW, chain, set, leaf, index, recipient");
        uint256 checksum = Wots.checksumOf(uint256(context));
        bytes32[67] memory signature;
        bytes32[] memory ends = new bytes32[](67);
        for (uint256 i = 0; i < 67; i++) {
            bytes32 secret = keccak256(abi.encode("secret", i));
            signature[i] = Wots.walk(seed, i, 0, Wots.digit(uint256(context), checksum, i), secret);
            ends[i] = Wots.walk(seed, i, 0, 15, secret);
        }
        bytes32 key = keccak256(abi.encodePacked(seed, ends));

        uint256 before = gasleft();
        bool ok = verifier.verify(key, seed, context, signature);
        emit log_named_uint("WOTS verify call, execution only", before - gasleft());
        require(ok, "honest signature rejected");

        bytes memory data = abi.encodeCall(verifier.verify, (key, seed, context, signature));
        uint256 calldataGas = 0;
        for (uint256 i = 0; i < data.length; i++) {
            calldataGas += data[i] == 0 ? 4 : 16;
        }
        emit log_named_uint("calldata bytes", data.length);
        emit log_named_uint("calldata gas", calldataGas);

        require(!verifier.verify(key, seed, bytes32(uint256(context) ^ 1), signature), "other context");
        require(!verifier.verify(key, seed, bytes32(uint256(context) + 1), signature), "other context");
        signature[66] ^= bytes32(uint256(1));
        require(!verifier.verify(key, seed, context, signature), "tampered signature");
    }
}

// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// Gas of the prototype's hash in the EVM: what a slash and a tree update would cost.
/// Measurement code, written for clarity. The constants come from gen.py.
///
///   forge test --root . --contracts evm -vv   (from research/pq-stark-rln)
library Poseidon2 {
    uint256 internal constant P = 0x7f000001;
    bytes internal constant FULL =
        hex"1d0939dc6d050f8d628058ad2681385d3e3c62be032cfad85a91ba3c015a56e6"
        hex"696b889c0dbcd7805881b5c92a076f2e553930556513a085547ac78f4281c5b8"
        hex"3e7a3f6c34562c192c04e6790ed782345f7a1aa90177640e0ea4f8d115be7692"
        hex"6eafdd6271a572c672416f0a31ce1ad32136a0cf1507c0eb1eb6e07a3a0ccf7b"
        hex"38e4bf31441282866b05e976244a9b926e4b32a878ee24964761115b3d3a7077"
        hex"75d3c670396a247526dd00b47df50f590cb922df0568b1905bd3fcd61351f58e"
        hex"52191b5f119171b81e8bb72727d21f26361466131ee817a271abe84e44b88070"
        hex"5dc044102aeaa2f62b7bb3116906884d0522e0530c45a2141b016998479b1052"
        hex"3acc89be0776021a7a34a1f570f879112caf9d9e026aff1b2c42468e67726b45"
        hex"09b6f53c73d765895793eeb029e720f375fc8bdf4c2fae0e20b41db37e491510"
        hex"2cadef1857fc24d64d1ade4a36bf8e3c3511b63c64d8476f732ba70646634978"
        hex"0521c17c5ee692123559cba92b33df89653538d65fde83444091605d2933bdde"
        hex"7d232359389d82f9259b2e6c45a94def0d4973805b0491353c26839978feb2f9"
        hex"300a3eec505165bb203009732327c0811a45a2f45b32ea2e2d5d1a70053e613e"
        hex"5433e39f495529f01eaa1aa9578f572a698ede715a0f9dba398a2e960c7b2925"
        hex"2e6b9564026b00de7644c1e95c23d0bd3470b5ef6013cf3a4874728813b7a543"
        hex"3eaebd440004e60c1e8363a22343259a69da0c2a06e3e4c41095018e0deea348"
        hex"1f4c55134f9a3a983179112b524abb1f21615ba223ab40651202a1d121d25b83"
        hex"6ed17c2f391e6b095e4ed8946a2f58f25d980d703fa48c5e1f6366f763540f5f"
        hex"6a8235ed14c12a786edde1c958ce1c22718588bb334313ad7478dbc7647ad52f"
        hex"39e820496fee146a082c2f241f09301530173c1853f70c0d6028ab0c2f47a1ee"
        hex"26a6780e3540bc831812b49f5149c827631dd925001f2dea7dc051943789672e"
        hex"7cabf72e242dbe2f0b07a51d3865365050785c4e60e8a7e0074643383482d6e1"
        hex"08a69f1e3f2aff245814c30d13fecab261cb291a68c8226f5c757eea289b4e1e";
    bytes internal constant PARTIAL =
        hex"1395d4ca5dbac04951fc27271340739939ac695345e8726c75a7311c599f82c9"
        hex"702cf13b026b895544e09bbc2211207f5128b4e3591c41af674f5c683981d0d3"
        hex"2d82f898707cd2673b4cca452ad0dc3c0cb79b3723f2f4e83de4e739";
    bytes internal constant DIAGONAL =
        hex"7effffff00000001000000023f80000100000003000000043f8000007efffffe"
        hex"7efffffd7e8100015f4000016f200001771000017b0800017d0400017effff82"
        hex"007f00000fe0000007f0000003f8000001fc000000fe0000003f80000000007f";

    /// Width-24 Poseidon2 over KoalaBear, in place. Lanes are below P on entry and exit.
    function permute(uint256[24] memory s) internal pure {
        bytes memory full = FULL;
        bytes memory part = PARTIAL;
        bytes memory diagonal = DIAGONAL;
        assembly ("memory-safe") {
            // Lanes stay far below 2^256 here and are reduced by the next mulmod.
            function external_layer(st) {
                let s0 := 0
                let s1 := 0
                let s2 := 0
                let s3 := 0
                for { let p := st } lt(p, add(st, 768)) { p := add(p, 128) } {
                    let a := mload(p)
                    let b := mload(add(p, 32))
                    let c := mload(add(p, 64))
                    let d := mload(add(p, 96))
                    let t := add(add(a, b), add(c, d))
                    let w := add(add(t, a), add(b, b)) // 2a + 3b + c + d
                    let x := add(add(t, b), add(c, c)) // a + 2b + 3c + d
                    let y := add(add(t, c), add(d, d)) // a + b + 2c + 3d
                    let z := add(add(t, d), add(a, a)) // 3a + b + c + 2d
                    mstore(p, w)
                    mstore(add(p, 32), x)
                    mstore(add(p, 64), y)
                    mstore(add(p, 96), z)
                    s0 := add(s0, w)
                    s1 := add(s1, x)
                    s2 := add(s2, y)
                    s3 := add(s3, z)
                }
                for { let p := st } lt(p, add(st, 768)) { p := add(p, 128) } {
                    mstore(p, add(mload(p), s0))
                    mstore(add(p, 32), add(mload(add(p, 32)), s1))
                    mstore(add(p, 64), add(mload(add(p, 64)), s2))
                    mstore(add(p, 96), add(mload(add(p, 96)), s3))
                }
            }
            function full_rounds(st, rc) {
                for { let r := 0 } lt(r, 4) { r := add(r, 1) } {
                    for { let p := st } lt(p, add(st, 768)) { p := add(p, 32) } {
                        let v := add(mload(p), shr(224, mload(rc)))
                        mstore(p, mulmod(mulmod(v, v, P), v, P))
                        rc := add(rc, 4)
                    }
                    external_layer(st)
                }
            }
            external_layer(s)
            full_rounds(s, add(full, 32))
            for { let r := 0 } lt(r, 23) { r := add(r, 1) } {
                let v := add(mload(s), shr(224, mload(add(add(part, 32), mul(r, 4)))))
                mstore(s, mulmod(mulmod(v, v, P), v, P))
                let sum := 0
                for { let p := s } lt(p, add(s, 768)) { p := add(p, 32) } { sum := add(sum, mload(p)) }
                let d := add(diagonal, 32)
                for { let p := s } lt(p, add(s, 768)) { p := add(p, 32) } {
                    mstore(p, mod(add(sum, mul(mload(p), shr(224, mload(d)))), P))
                    d := add(d, 4)
                }
            }
            full_rounds(s, add(full, 416))
            for { let p := s } lt(p, add(s, 768)) { p := add(p, 32) } { mstore(p, mod(mload(p), P)) }
        }
    }

    function hash(uint256 tag, uint256[8] memory l, uint256[8] memory r)
        internal
        pure
        returns (uint256[8] memory out)
    {
        uint256[24] memory s;
        for (uint256 i = 0; i < 8; i++) {
            s[i] = l[i];
            s[8 + i] = r[i];
        }
        s[16] = tag;
        permute(s);
        for (uint256 i = 0; i < 8; i++) {
            out[i] = s[i];
        }
    }
}

contract SlashGasTest {
    event log_named_uint(string key, uint256 value);

    uint256 private constant IDENTITY = 1;
    uint256 private constant LEAF = 2;
    uint256 private constant NODE = 3;

    /// leaf = H(H(secret), limit), the slashing check, against the vector pinned in src/hash.rs.
    function test_slash_hash_matches_rust() external {
        uint256[8] memory secret;
        uint256[8] memory limit;
        uint256[8] memory zero;
        for (uint256 i = 0; i < 8; i++) {
            secret[i] = i + 1;
        }
        limit[0] = 8;
        uint256 before = gasleft();
        uint256[8] memory leaf = Poseidon2.hash(LEAF, Poseidon2.hash(IDENTITY, secret, zero), limit);
        emit log_named_uint("slash check, 2 permutations", before - gasleft());
        uint256[8] memory expected = [uint256(1436149393), 1281126659, 444692885, 1704838263, 1672218498, 665400998, 1213933988, 221699817];
        for (uint256 i = 0; i < 8; i++) {
            require(leaf[i] == expected[i], "leaf differs from Rust");
        }

        before = gasleft();
        for (uint256 depth = 0; depth < 20; depth++) {
            leaf = Poseidon2.hash(NODE, leaf, zero);
        }
        emit log_named_uint("depth-20 path, 20 permutations, hashing only", before - gasleft());
    }
}

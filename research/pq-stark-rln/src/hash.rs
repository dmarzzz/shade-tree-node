//! Poseidon2 over KoalaBear, width 24: one permutation per hash, rate 16, capacity 8.
//!
//! The capacity starts as `[tag, tweak, 0, ..]`, so every use has its own domain. A digest is 8
//! elements (about 248 bits, so about 124 bits of classical collision resistance).

use std::sync::LazyLock;

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_keccak::Keccak256Hash;
use p3_koala_bear::{default_koalabear_poseidon2_24, KoalaBear, Poseidon2KoalaBear};
use p3_symmetric::{CryptographicHasher, Permutation};

pub type F = KoalaBear;
pub const WIDTH: usize = 24;
pub const RATE: usize = 16;
pub const DIGEST: usize = 8;
pub type Digest = [F; DIGEST];

/// Domain tags, placed in the first capacity element.
#[derive(Clone, Copy, Debug)]
#[repr(u32)]
pub enum Tag {
    Identity = 1,
    Leaf = 2,
    Node = 3,
    Slope = 4,
    Nullifier = 5,
    ExternalNullifier = 6,
}

static PERM: LazyLock<Poseidon2KoalaBear<WIDTH>> = LazyLock::new(default_koalabear_poseidon2_24);

/// The permutation input for one hash.
pub fn sponge_input(tag: Tag, tweak: F, left: &Digest, right: &Digest) -> [F; WIDTH] {
    let mut state = [F::ZERO; WIDTH];
    state[..DIGEST].copy_from_slice(left);
    state[DIGEST..RATE].copy_from_slice(right);
    state[RATE] = F::from_u32(tag as u32);
    state[RATE + 1] = tweak;
    state
}

pub fn permute(state: [F; WIDTH]) -> [F; WIDTH] {
    PERM.permute(state)
}

pub fn hash(tag: Tag, tweak: F, left: &Digest, right: &Digest) -> Digest {
    let out = permute(sponge_input(tag, tweak, left, right));
    core::array::from_fn(|i| out[i])
}

pub fn scalar(value: u32) -> Digest {
    let mut out = [F::ZERO; DIGEST];
    out[0] = F::from_u32(value);
    out
}

/// Hash bytes to 8 field elements with Keccak-256 in counter mode. Each element reduces 64 bits,
/// so its bias is below 2^-32.
pub fn bytes_to_digest(domain: &[u8], message: &[u8]) -> Digest {
    let mut out = [F::ZERO; DIGEST];
    for (counter, chunk) in out.chunks_mut(4).enumerate() {
        let mut input = Vec::with_capacity(domain.len() + message.len() + 9);
        input.extend_from_slice(&(domain.len() as u64).to_be_bytes());
        input.push(counter as u8);
        input.extend_from_slice(domain);
        input.extend_from_slice(message);
        let block: [u8; 32] = Keccak256Hash.hash_iter(input);
        for (slot, bytes) in chunk.iter_mut().zip(block.as_chunks::<8>().0) {
            let wide = u64::from_be_bytes(*bytes);
            *slot = F::from_u32((wide % u64::from(F::ORDER_U32)) as u32);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rln::Identity;

    /// The vector `evm/SlashGas.t.sol` checks its Solidity permutation against.
    #[test]
    fn leaf_vector_shared_with_solidity() {
        let id = Identity {
            secret: core::array::from_fn(|i| F::from_usize(i + 1)),
            limit: 8,
        };
        assert_eq!(
            id.leaf().map(|v| v.as_canonical_u32()),
            [
                1436149393, 1281126659, 444692885, 1704838263, 1672218498, 665400998, 1213933988,
                221699817
            ]
        );
    }
}

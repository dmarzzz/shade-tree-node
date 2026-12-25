//! Native witness for PSE RLN-20, Circom 2.1.5 --O2, not a generic Circom
//! interpreter. The prover only selects it for the byte-pinned artifact set.
//! Wire offsets are zero-based and include the constant at index 0.
use crate::poseidon::{Poseidon, POSEIDON1, POSEIDON2, POSEIDON3};
use crate::tree::TREE_DEPTH;
use ark_bn254::Fr;
use ark_ff::{AdditiveGroup, Field};

pub const WIRES: usize = 5844;

/// Field-valued witness inputs. The path is bottom-up, with a one bit
/// indicating that the member is on the right at that level.
pub struct Inputs<'a> {
    /// Circom accepts zero here. Identity generation and derivation in
    /// `identity.rs` enforce nonzero secrets separately.
    pub identity_secret: Fr,
    pub user_message_limit: u64,
    pub message_id: u64,
    pub siblings: &'a [Fr],
    pub path_indices: &'a [u8],
    pub x: Fr,
    pub external_nullifier: Fr,
}

// For width T, Circom retains N = 8*T - 1 + partial_rounds S-boxes:
// all full rounds first (the initial domain lane is constant), then partial
// rounds. The first N-1 wires are the folded round outputs, omitting the
// last full-round lane eliminated by the output equation. The next 2*N
// wires are the squares and fourth powers in the same S-box order.
fn hash<const T: usize>(h: &Poseidon<T>, state: [Fr; T], block: &mut [Fr]) -> Fr {
    let n = (block.len() + 1) / 3;
    let (outputs, powers) = block.split_at_mut(n - 1);
    h.run(state, |round, lane, sq, fourth, output| {
        if round == 0 && lane == 0 {
            return;
        }
        let sbox = if round < 8 {
            round * T + lane - 1
        } else {
            8 * T - 1 + round - 8
        };
        powers[2 * sbox] = sq;
        powers[2 * sbox + 1] = fourth;
        let omitted = 8 * T - 2;
        if sbox != omitted {
            outputs[sbox - usize::from(sbox > omitted)] = output;
        }
    })
}

impl Inputs<'_> {
    pub(crate) fn validate(&self) -> Result<(), String> {
        if !(1..=65535).contains(&self.user_message_limit)
            || self.message_id >= self.user_message_limit
        {
            return Err("expected message_id < user_message_limit in 1..=65535".into());
        }
        if self.siblings.len() != TREE_DEPTH
            || self.path_indices.len() != TREE_DEPTH
            || self.path_indices.iter().any(|&b| b > 1)
        {
            return Err("expected 20 siblings and 20 binary path indices".into());
        }
        Ok(())
    }

    /// Compute every wire, including private intermediates. Never log or
    /// transmit this vector: it contains the identity secret.
    ///
    /// Specialized to the exact pinned PSE RLN-20 wire layout (`rln.wasm` and
    /// `rln_final.zkey`). Prefer `ResidentProver`, which automatically checks
    /// all three artifact SHA-256 digests before selecting this layout.
    pub fn calculate(&self) -> Result<Vec<Fr>, String> {
        self.validate()?;
        let mut w = vec![Fr::ZERO; WIRES];
        let secret = self.identity_secret;
        let limit = Fr::from(self.user_message_limit);
        let id = Fr::from(self.message_id);
        w[0] = Fr::ONE;
        w[4..9].copy_from_slice(&[self.x, self.external_nullifier, secret, limit, id]);
        w[9..29].copy_from_slice(self.siblings);
        for (slot, &bit) in w[29..49].iter_mut().zip(self.path_indices) {
            *slot = Fr::from(bit);
        }

        let commitment = POSEIDON1.with(|h| hash(h, [Fr::ZERO, secret], &mut w[4891..5103]));
        w[49] = commitment;
        POSEIDON2.with(|h| {
            let mut node = hash(h, [Fr::ZERO, commitment, limit], &mut w[5103..5342]);
            w[50] = node;
            // 52..92: mux pairs; 92..111: intermediate parents. The
            // final parent is public wire 2. Each width-3 block has 239 wires.
            for i in 0..TREE_DEPTH {
                let sibling = self.siblings[i];
                let (left, right) = if self.path_indices[i] == 0 {
                    (node, sibling)
                } else {
                    (sibling, node)
                };
                w[52 + 2 * i] = left;
                w[53 + 2 * i] = right;
                let start = 111 + 239 * i;
                node = hash(h, [Fr::ZERO, left, right], &mut w[start..start + 239]);
                w[if i + 1 == TREE_DEPTH { 2 } else { 92 + i }] = node;
            }
        });
        let a1 = POSEIDON3.with(|h| {
            hash(
                h,
                [Fr::ZERO, secret, self.external_nullifier, id],
                &mut w[5342..5602],
            )
        });
        w[51] = a1;
        w[1] = secret + a1 * self.x;
        w[3] = POSEIDON1.with(|h| hash(h, [Fr::ZERO, a1], &mut w[5602..5814]));
        // Num2Bits and LessThan: O2 substitutes the high bit of each
        // decomposition with a linear combination of the low fifteen.
        let difference = (1 << 16) + self.message_id - self.user_message_limit;
        for i in 0..15 {
            w[5814 + i] = Fr::from((self.message_id >> i) & 1);
            w[5829 + i] = Fr::from((difference >> i) & 1);
        }
        Ok(w)
    }
}

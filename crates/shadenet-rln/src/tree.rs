//! Native depth-20 Poseidon (BN254) incremental Merkle tree — rlnjs parity (T-RUST-2c).
//!
//! This is a byte-for-byte port of the tree the JS reference proves against. The
//! chain, verified by READING the pinned deps (not guessed), is:
//!
//!   `lib/rln.mjs` `newGroup` -> `rlnjs`'s nested **Semaphore v3**
//!   `@semaphore-protocol/group@3.15.2` -> `@zk-kit/incremental-merkle-tree@1.1.0`.
//!
//! The exact convention this module matches:
//!   - **Hash:** `poseidon2` (BN254, arity 2) as shipped by `poseidon-lite` /
//!     circomlib. Nodes are `poseidon2([left, right])`. Reproduced here with
//!     `light-poseidon`'s circom-compatible parameters.
//!   - **Arity:** 2 (binary tree).
//!   - **Depth:** 20 (circom-rln `RLN(20,16)`), fixed depth (NOT a LeanIMT — the
//!     app's top-level Semaphore **v4** LeanIMT does NOT match; that is exactly
//!     why `lib/rln.mjs` reaches into rlnjs's nested v3 group).
//!   - **Zero value:** `zeroes[0] = hash(id)` where `id` is the group id
//!     (`RLN_IDENTIFIER`, `1` here) and `hash(m) = keccak256(be32(m)) >> 8`
//!     (the Semaphore group's keccak-into-field hash — NOT `0`, NOT Poseidon).
//!     Higher zeroes: `zeroes[l+1] = poseidon2([zeroes[l], zeroes[l]])`.
//!   - **Insertion order:** members appended left-to-right at increasing leaf
//!     index; internal nodes fill missing right-children with `zeroes[level]`.
//!
//! Membership proof (`create_proof`) returns `(siblings, path_indices)` in the
//! same shape the circom witness consumes (`pathElements[20]`,
//! `identityPathIndex[20]`), matching `Group.generateMerkleProof` (which flattens
//! each arity-2 sibling list to its single element).

use crate::poseidon::{POSEIDON1, POSEIDON2};
use ark_bn254::Fr;
use ark_ff::AdditiveGroup;
use ark_ff::{BigInteger, PrimeField};
use num_bigint::BigUint;
#[cfg(feature = "parallel")]
use rayon::prelude::*;
use sha3::{Digest, Keccak256};

/// circom-rln tree depth (`RLN(20,16)`).
pub const TREE_DEPTH: usize = 20;
/// Maximum supported binary tree depth.
pub const MAX_DEPTH: usize = 32;

/// `poseidon2([a, b])` over BN254 — circomlib / poseidon-lite compatible.
pub fn poseidon2(a: Fr, b: Fr) -> Fr {
    POSEIDON2.with(|h| h.run([Fr::ZERO, a, b], |_, _, _, _, _| {}))
}

/// `poseidon1([a])` over BN254, circomlib / poseidon-lite compatible.
pub fn poseidon1(a: Fr) -> Fr {
    POSEIDON1.with(|h| h.run([Fr::ZERO, a], |_, _, _, _, _| {}))
}

/// The RLN `rateCommitment` leaf for an `identitySecret` at a tier `limit`
/// (`userMessageLimit`, T-FEAT-8): `Poseidon2(Poseidon1(identitySecret), limit)` — the exact
/// leaf `lib/rln.mjs deriveCommitment(identitySecret, limit)` publishes and the circuit opens.
/// The limit is PART of the leaf, so a member's tier is what its leaf commits to.
pub fn rate_commitment(identity_secret: Fr, limit: u64) -> Fr {
    poseidon2(poseidon1(identity_secret), Fr::from(limit))
}

/// The Semaphore group hash used for the tree's zero value:
/// `hash(m) = keccak256( be32(m mod 2^256) ) >> 8`.
///
/// `be32` is the 32-byte big-endian encoding (`@ethersproject` `zeroPad(..., 32)`
/// of `BigNumber(m).toTwos(256)`), matching the group's `hash(id)` exactly.
pub fn keccak_hash_to_field(m: &BigUint) -> Fr {
    let modulus = BigUint::from(1u8) << 256u32;
    let reduced = m % &modulus;
    let be = reduced.to_bytes_be();
    let mut buf = [0u8; 32];
    buf[32 - be.len()..].copy_from_slice(&be); // left-pad to 32 bytes big-endian
    let digest = Keccak256::digest(buf); // 32-byte keccak256
    let shifted = BigUint::from_bytes_be(&digest) >> 8u32; // >> 8, always < field
    Fr::from(shifted)
}

/// `externalNullifier = poseidon2(epoch, rlnIdentifier)` — the per-EPOCH binding the
/// gateway checks cheap (`lib/rln.mjs` `externalNullifierFor` /
/// rlnjs `calculateExternalNullifier`). `epoch` is `< field` for any realistic value,
/// so it maps straight to `Fr`; `rln_identifier` is the group id.
pub fn external_nullifier(epoch: u64, rln_identifier: &BigUint) -> Fr {
    poseidon2(Fr::from(epoch), Fr::from(rln_identifier.clone()))
}

/// Render a field element as its canonical base-10 string (big-endian), matching
/// how the JS side stringifies `group.root` / sibling elements.
pub fn fr_to_dec(f: &Fr) -> String {
    let bytes = f.into_bigint().to_bytes_be();
    BigUint::from_bytes_be(&bytes).to_str_radix(10)
}

/// Parse a decimal (or `0x`-prefixed) big-integer string into `Fr` (mod field).
pub fn dec_to_fr(s: &str) -> Fr {
    parse_fr(s).expect("dec_to_fr is for trusted constants; use parse_fr for input")
}

/// Parse a canonical BN254 scalar field element from decimal or `0x` hex. Values at or above the
/// field modulus are rejected rather than reduced, so a leaf can never alias another one.
pub fn parse_fr(s: &str) -> Result<Fr, String> {
    let s = s.trim();
    let big = match s.strip_prefix("0x") {
        Some(hex) if !hex.is_empty() => BigUint::parse_bytes(hex.as_bytes(), 16),
        Some(_) => None,
        None if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            BigUint::parse_bytes(s.as_bytes(), 10)
        }
        None => None,
    }
    .ok_or_else(|| format!("{:?} is not a decimal or 0x-hex field element", truncate(s)))?;
    static MODULUS: std::sync::LazyLock<BigUint> =
        std::sync::LazyLock::new(|| BigUint::from_bytes_be(&Fr::MODULUS.to_bytes_be()));
    if big >= *MODULUS {
        return Err(format!(
            "{:?} is not below the BN254 scalar field modulus",
            truncate(s)
        ));
    }
    Ok(Fr::from(big))
}

fn truncate(s: &str) -> String {
    s.chars().take(24).collect()
}

/// A fixed-depth, arity-2 incremental Merkle tree matching
/// `@zk-kit/incremental-merkle-tree` (Semaphore v3).
pub struct MerkleTree {
    depth: usize,
    zeroes: Vec<Fr>, // len == depth; zeroes[l] is the empty-subtree root at level l
    nodes: Vec<Vec<Fr>>, // len == depth + 1; nodes[0] == leaves, nodes[depth] == [root]
}

pub(crate) fn max_leaves(depth: usize) -> usize {
    if depth >= usize::BITS as usize {
        usize::MAX
    } else {
        1usize << depth
    }
}

impl MerkleTree {
    /// Build the tree from a group `id` (its keccak-hash seeds the zeroes), the
    /// tree `depth`, and the ordered `leaves` (rate commitments). Mirrors the
    /// `IncrementalMerkleTree` constructor's leaf-based build precisely.
    ///
    /// # Panics
    /// Panics if depth is outside `1..=MAX_DEPTH` or leaves exceed capacity.
    pub fn new(id: &BigUint, depth: usize, leaves: &[Fr]) -> Self {
        Self::try_new(id, depth, leaves).unwrap_or_else(|err| panic!("{err}"))
    }

    /// Reject invalid depth or excess leaves before allocating any tree rows.
    pub fn try_new(id: &BigUint, depth: usize, leaves: &[Fr]) -> Result<Self, String> {
        if !(1..=MAX_DEPTH).contains(&depth) {
            return Err(format!("tree depth must be in 1..={MAX_DEPTH}"));
        }
        if leaves.len() > max_leaves(depth) {
            return Err("members exceed tree capacity".into());
        }

        // zeroes[0] = hash(id); zeroes[l+1] = poseidon2(zeroes[l], zeroes[l]).
        let mut zeroes = Vec::with_capacity(depth);
        let mut z = Self::zero_value_for(id);
        for _ in 0..depth {
            zeroes.push(z);
            z = poseidon2(z, z);
        }
        // After the loop, `z` == the level-`depth` zero (the empty-tree root).
        let empty_root = z;

        let mut nodes: Vec<Vec<Fr>> = vec![Vec::new(); depth + 1];
        nodes[0] = leaves.to_vec();

        if leaves.is_empty() {
            // Match JS: an empty tree's root is the final zero value.
            nodes[depth].push(empty_root);
            return Ok(Self {
                depth,
                zeroes,
                nodes,
            });
        }

        for level in 0..depth {
            let children = &nodes[level];
            let parent =
                |pair: &[Fr]| poseidon2(pair[0], pair.get(1).copied().unwrap_or(zeroes[level]));
            #[cfg(feature = "parallel")]
            if children.len() >= 256 {
                nodes[level + 1] = children.par_chunks(2).map(parent).collect();
                continue;
            }
            nodes[level + 1] = children.chunks(2).map(parent).collect();
        }

        Ok(Self {
            depth,
            zeroes,
            nodes,
        })
    }

    /// The tree depth.
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// The zeroes chain (`zeroes[l]` = empty-subtree root at level `l`).
    pub fn zeroes(&self) -> &[Fr] {
        &self.zeroes
    }

    /// The Merkle root (`nodes[depth][0]`).
    pub fn root(&self) -> Fr {
        self.nodes[self.depth][0]
    }

    /// The leaf index of `leaf`, or `None` if absent (mirrors `Group.indexOf`).
    pub fn index_of(&self, leaf: &Fr) -> Option<usize> {
        self.nodes[0].iter().position(|l| l == leaf)
    }

    /// Snapshot for repeated lookups against the same root. As in `index_of`,
    /// duplicates (including empty slots) resolve to the first index. Rebuild
    /// after any edit; a single lookup need not pay for a map allocation.
    pub fn leaf_index_map(&self) -> std::collections::HashMap<Fr, usize> {
        let mut indices = std::collections::HashMap::with_capacity(self.nodes[0].len());
        for (index, &leaf) in self.nodes[0].iter().enumerate() {
            indices.entry(leaf).or_insert(index);
        }
        indices
    }

    /// The leaf value at `index` (mirrors `Group.members[index]`). After a
    /// [`remove`](Self::remove) the vacated slot reads back as the tree zero
    /// value (`zeroes[0]`).
    ///
    /// # Panics
    /// Panics if `index` is not an existing leaf slot.
    pub fn leaf(&self, index: usize) -> Fr {
        self.nodes[0][index]
    }

    /// The zero value of any tree built for group `id`, whatever its depth or
    /// leaves. [`try_new`](Self::try_new) seeds `zeroes[0]` from this function.
    pub fn zero_value_for(id: &BigUint) -> Fr {
        keccak_hash_to_field(id)
    }

    /// The tree zero value (`zeroes[0]` = `hash(id)`), i.e. the value a removed
    /// leaf takes. Exposed so callers can assert the zero-in-place convention.
    pub fn zero_value(&self) -> Fr {
        self.zeroes[0]
    }

    /// Remove the leaf at its ORIGINAL `index` using the ZERO-IN-PLACE convention
    /// — the on-chain contract's immutable append-only indices and the loop-26 JS
    /// `reconstructRoot` (`lib/root-provider.mjs`) both use it, and this matches
    /// `@zk-kit/incremental-merkle-tree`'s `delete(index)` (which is
    /// `update(index, zeroes[0])`) as reached through Semaphore-v3 `Group.delete`.
    ///
    /// The leaf becomes the tree zero value (`zeroes[0]` — the keccak-seeded
    /// `hash(id)`, NOT `0` and NOT a Poseidon zero), every other leaf keeps its
    /// index and Merkle path, and the root is recomputed over the zeroed leaf.
    /// The leaf count is unchanged, so higher-level node lengths are unchanged;
    /// the tree never collapses to the empty-tree special case (a fully-emptied
    /// tree still has `len` zero-valued leaves, matching the JS group).
    ///
    /// # Panics
    /// Panics if `index` is not an existing leaf slot.
    pub fn remove(&mut self, index: usize) {
        self.update(index, self.zeroes[0]);
    }

    /// Append, without recycling deleted indices. Panics if the tree is full.
    pub fn insert(&mut self, leaf: Fr) -> usize {
        let index = self.nodes[0].len();
        assert!(index < max_leaves(self.depth), "tree is full");
        self.nodes[0].push(leaf);
        self.refresh_path(index);
        index
    }

    /// Replace an existing slot, recomputing just its ancestors.
    ///
    /// # Panics
    /// Panics if `index` is not an existing leaf slot.
    pub fn update(&mut self, index: usize, leaf: Fr) {
        assert!(
            index < self.nodes[0].len(),
            "leaf index {index} out of range"
        );
        if self.nodes[0][index] != leaf {
            self.nodes[0][index] = leaf;
            self.refresh_path(index);
        }
    }

    fn refresh_path(&mut self, mut index: usize) {
        for level in 0..self.depth {
            let children = &self.nodes[level];
            let left = children[index & !1];
            let right = children
                .get(index | 1)
                .copied()
                .unwrap_or(self.zeroes[level]);
            let parent = poseidon2(left, right);
            index /= 2;
            let row = &mut self.nodes[level + 1];
            if index == row.len() {
                row.push(parent);
            } else {
                row[index] = parent;
            }
        }
    }

    /// A membership proof for the leaf at `index`: `(siblings, path_indices)`,
    /// each of length `depth`. `siblings[l]` is the sibling node at level `l`
    /// (an actual node, or `zeroes[l]` for an empty subtree); `path_indices[l]`
    /// is the proof leaf's position (`0` = left, `1` = right) at level `l`.
    /// Matches `IncrementalMerkleTree.createProof` for arity 2 (one sibling per
    /// level, as flattened by `Group.generateMerkleProof`).
    ///
    /// # Panics
    /// Panics if `index` is not an existing leaf slot.
    pub fn create_proof(&self, index: usize) -> (Vec<Fr>, Vec<u8>) {
        assert!(
            index < self.nodes[0].len(),
            "leaf index {index} out of range"
        );
        let mut siblings = Vec::with_capacity(self.depth);
        let mut path_indices = Vec::with_capacity(self.depth);
        let mut idx = index;
        for level in 0..self.depth {
            let position = idx % 2;
            path_indices.push(position as u8);
            // The sibling is the other member of the arity-2 pair.
            let sib_i = if position == 0 { idx + 1 } else { idx - 1 };
            let sib = self
                .nodes
                .get(level)
                .and_then(|row| row.get(sib_i))
                .copied()
                .unwrap_or(self.zeroes[level]);
            siblings.push(sib);
            idx /= 2;
        }
        (siblings, path_indices)
    }
}

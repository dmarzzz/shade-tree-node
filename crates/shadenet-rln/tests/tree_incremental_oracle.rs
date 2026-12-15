//! Deterministic differential checks against a fresh bottom-up fold.
use ark_bn254::Fr;
use light_poseidon::{Poseidon, PoseidonHasher};
use num_bigint::BigUint;
use shadenet_rln::tree::{keccak_hash_to_field, poseidon1, poseidon2, MerkleTree, TREE_DEPTH};

// Small reproducible generator, also usable without the prover dependencies.
fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

#[test]
fn sparse_permutations_match_independent_dense_reference() {
    let mut h1 = Poseidon::<Fr>::new_circom(1).unwrap();
    let mut h2 = Poseidon::<Fr>::new_circom(2).unwrap();
    let mut seed = 0xd1ff_3e71;
    let mut a = Fr::from(0);
    for _ in 0..128 {
        let b = -Fr::from(next(&mut seed));
        assert_eq!(poseidon1(a), h1.hash(&[a]).unwrap());
        let previous = a;
        a = poseidon2(a, b);
        assert_eq!(a, h2.hash(&[previous, b]).unwrap());
    }
}

struct Oracle {
    rows: Vec<Vec<Fr>>,
    zeroes: Vec<Fr>,
}

impl Oracle {
    fn rebuild(id: &BigUint, depth: usize, leaves: &[Fr]) -> Self {
        let mut rows = vec![leaves.to_vec()];
        let mut zeroes = vec![keccak_hash_to_field(id)];
        for level in 0..depth {
            let zero = zeroes[level];
            zeroes.push(poseidon2(zero, zero));
            let mut children = rows[level].clone();
            if children.len() % 2 == 1 {
                children.push(zero);
            }
            rows.push(
                children
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| poseidon2(pair[0], pair[1]))
                    .collect(),
            );
        }
        Self { rows, zeroes }
    }

    fn matches(&self, tree: &MerkleTree) -> bool {
        let depth = tree.depth();
        let root = self.rows[depth].first().unwrap_or(&self.zeroes[depth]);
        if *root != tree.root() || self.zeroes[..depth] != *tree.zeroes() {
            return false;
        }
        let leaves = &self.rows[0];
        let indices = tree.leaf_index_map();
        for (i, &leaf) in leaves.iter().enumerate() {
            let first = leaves.iter().position(|l| *l == leaf);
            if tree.leaf(i) != leaf
                || tree.index_of(&leaf) != first
                || indices.get(&leaf).copied() != first
            {
                return false;
            }
            let (siblings, bits) = tree.create_proof(i);
            if siblings.len() != depth || bits.len() != depth {
                return false;
            }
            for level in 0..depth {
                let pos = i >> level;
                let sibling = self.rows[level].get(pos ^ 1).unwrap_or(&self.zeroes[level]);
                if siblings[level] != *sibling || bits[level] != (pos & 1) as u8 {
                    return false;
                }
            }
        }
        for probe in [self.zeroes[0], Fr::from(0), Fr::from(42)] {
            if tree.index_of(&probe) != leaves.iter().position(|l| *l == probe) {
                return false;
            }
        }
        true
    }
}

#[test]
fn randomized_edits_match_every_path_and_first_occurrence() {
    let mut seed = 0x94f7_a0c1;
    for case in 0..512 {
        let id = BigUint::from(next(&mut seed));
        let depth = if case % 32 == 0 {
            TREE_DEPTH
        } else {
            3 + case % 3
        };
        let mut leaves = Vec::new();
        let mut tree = MerkleTree::new(&id, depth, &leaves);
        let zero = tree.zero_value();
        for step in 0..12 {
            let value = Fr::from(next(&mut seed) % 4); // intentional duplicates
            let op = next(&mut seed) % 4;
            if leaves.is_empty() || (op == 0 || step < 3) && leaves.len() < 1 << depth {
                assert_eq!(tree.insert(value), leaves.len());
                leaves.push(value);
            } else {
                let i = match next(&mut seed) % 3 {
                    0 => 0,
                    1 => leaves.len() - 1,
                    _ => next(&mut seed) as usize % leaves.len(),
                };
                if op < 2 {
                    tree.update(i, value);
                    leaves[i] = value;
                } else {
                    tree.remove(i);
                    leaves[i] = zero;
                }
            }
            assert!(
                Oracle::rebuild(&id, depth, &leaves).matches(&tree),
                "case {case}, step {step}"
            );
        }
        for (i, leaf) in leaves.iter_mut().enumerate() {
            tree.remove(i);
            *leaf = zero;
        }
        assert!(Oracle::rebuild(&id, depth, &leaves).matches(&tree));
    }
}

#[test]
fn batch_and_append_cross_power_of_two_boundaries() {
    let id = BigUint::from(1u8);
    let mut tree = MerkleTree::new(&id, TREE_DEPTH, &[]);
    let mut leaves = vec![];
    for i in 1usize..=513 {
        let leaf = Fr::from(i as u64);
        leaves.push(leaf);
        tree.insert(leaf);
        if i.is_power_of_two() || (i + 1).is_power_of_two() || (i - 1).is_power_of_two() {
            let oracle = Oracle::rebuild(&id, TREE_DEPTH, &leaves);
            assert!(oracle.matches(&tree));
            assert!(oracle.matches(&MerkleTree::new(&id, TREE_DEPTH, &leaves)));
        }
    }
}

#[test]
fn oracle_detects_stale_parent_even_with_correct_root() {
    let id = BigUint::from(1u8);
    let mut leaves = [Fr::from(7); 4];
    let mut tree = MerkleTree::new(&id, TREE_DEPTH, &leaves);
    let stale = tree.create_proof(2).0[1];
    tree.remove(0);
    leaves[0] = tree.zero_value();
    let mut oracle = Oracle::rebuild(&id, TREE_DEPTH, &leaves);
    assert!(oracle.matches(&tree));
    oracle.rows[1][0] = stale;
    assert!(!oracle.matches(&tree));
}

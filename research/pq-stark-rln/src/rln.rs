//! The RLN protocol around the proofs: identities, the membership tree, shares and slashing.
//!
//! Secrets, slopes and shares live in the degree-8 extension of KoalaBear. A 31-bit `x` would let
//! an overspender search for two signals with the same `x` and escape the slash; at 248 bits that
//! is a collision search on the signal hash.

use p3_field::extension::BinomialExtensionField;
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing};
use rand::{CryptoRng, RngExt};

use crate::hash::{bytes_to_digest, hash, scalar, Digest, Tag, F};

pub const TREE_DEPTH: usize = 20;
/// Same 16-bit range as `RLN(20, 16)` in the circom circuit.
pub const LIMIT_BITS: usize = 16;

/// `1 <= limit < 2^16`. Every check that takes a limit as an integer must call this before hashing
/// it: `F::from_u32` reduces mod p, so `limit + p` would otherwise pass as `limit`.
pub fn limit_is_canonical(limit: u32) -> bool {
    (1..1 << LIMIT_BITS).contains(&limit)
}

type Share = BinomialExtensionField<F, 8>;

fn to_share(d: &Digest) -> Share {
    Share::from_basis_coefficients_slice(d).expect("8 coefficients")
}

fn from_share(s: Share) -> Digest {
    s.as_basis_coefficients_slice()
        .try_into()
        .expect("8 coefficients")
}

#[derive(Clone)]
pub struct Identity {
    pub secret: Digest,
    pub limit: u32,
}

impl Identity {
    pub fn random<R: CryptoRng>(rng: &mut R, limit: u32) -> Self {
        Self {
            secret: rng.random(),
            limit,
        }
    }

    pub fn commitment(&self) -> Digest {
        hash(Tag::Identity, F::ZERO, &self.secret, &scalar(0))
    }

    /// The rate commitment: the membership-tree leaf.
    pub fn leaf(&self) -> Digest {
        hash(Tag::Leaf, F::ZERO, &self.commitment(), &scalar(self.limit))
    }

    /// `a1 = H(a0, externalNullifier, messageId)`. The message id must be an input, as in
    /// circom-rln: without it every slot of an epoch would share one line and one nullifier, and
    /// a member using two honest slots would be slashed.
    pub fn slope(&self, external_nullifier: &Digest, message_id: u32) -> Digest {
        hash(
            Tag::Slope,
            F::from_u32(message_id),
            &self.secret,
            external_nullifier,
        )
    }

    /// The public values an honest prover publishes for one slot.
    pub fn admission(
        &self,
        root: Digest,
        external_nullifier: Digest,
        message_id: u32,
        signal: &[u8],
    ) -> Admission {
        let x = signal_hash(signal);
        let slope = self.slope(&external_nullifier, message_id);
        Admission {
            root,
            external_nullifier,
            x,
            y: share_y(&self.secret, &slope, &x),
            nullifier: nullifier(&slope),
        }
    }
}

pub fn external_nullifier(epoch: u64, rln_identifier: u32) -> Digest {
    let mut epoch_limbs = scalar(0);
    for (i, limb) in epoch_limbs.iter_mut().take(4).enumerate() {
        *limb = F::from_u32(((epoch >> (16 * i)) & 0xffff) as u32);
    }
    let mut id_limbs = scalar(rln_identifier & 0xffff);
    id_limbs[1] = F::from_u32(rln_identifier >> 16);
    hash(Tag::ExternalNullifier, F::ZERO, &epoch_limbs, &id_limbs)
}

pub fn signal_hash(signal: &[u8]) -> Digest {
    bytes_to_digest(b"shadenet/pq-rln/signal/v1", signal)
}

pub fn nullifier(slope: &Digest) -> Digest {
    hash(Tag::Nullifier, F::ZERO, slope, &scalar(0))
}

/// `y = a0 + a1 * x` in the degree-8 extension.
pub fn share_y(secret: &Digest, slope: &Digest, x: &Digest) -> Digest {
    from_share(to_share(secret) + to_share(slope) * to_share(x))
}

/// Public inputs of an admission proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admission {
    pub root: Digest,
    pub external_nullifier: Digest,
    pub x: Digest,
    pub y: Digest,
    pub nullifier: Digest,
}

/// Public inputs of a withdrawal proof. Unlike the BN254 circuit this never reveals the inner
/// identity commitment, so the contract needs no in-field hash to rebuild the leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Withdrawal {
    pub leaf: Digest,
    pub limit: u32,
    /// The 32-byte context the contract computes over tag, chain, contract, leaf, index, recipient.
    pub context: [u8; 32],
}

/// Recover the secret from two shares on one nullifier. `None` when they are not a double spend:
/// different nullifiers or epochs, or the same `x` (a replay reveals nothing new).
pub fn recover_secret(a: &Admission, b: &Admission) -> Option<Digest> {
    if a.nullifier != b.nullifier || a.external_nullifier != b.external_nullifier || a.x == b.x {
        return None;
    }
    let (x1, y1) = (to_share(&a.x), to_share(&a.y));
    let (x2, y2) = (to_share(&b.x), to_share(&b.y));
    let slope = (y1 - y2) * (x1 - x2).inverse();
    Some(from_share(y1 - slope * x1))
}

/// What a slashing contract checks: the revealed secret and tier hash to the staked leaf.
/// Two hashes, no proof. A limit outside `1..2^16` is never valid.
pub fn slash_is_valid(leaf: &Digest, secret: &Digest, limit: u32) -> bool {
    if !limit_is_canonical(limit) {
        return false;
    }
    let id = Identity {
        secret: *secret,
        limit,
    };
    id.leaf() == *leaf
}

/// Membership path: siblings from the leaf up, and the leaf index.
#[derive(Clone)]
pub struct Path {
    pub index: u32,
    pub siblings: [Digest; TREE_DEPTH],
}

/// Depth-20 tree storing only the occupied left part of each level.
pub struct Tree {
    levels: Vec<Vec<Digest>>,
    zeroes: Vec<Digest>,
}

fn node(l: &Digest, r: &Digest) -> Digest {
    hash(Tag::Node, F::ZERO, l, r)
}

impl Tree {
    pub fn new(leaves: Vec<Digest>) -> Self {
        assert!(!leaves.is_empty() && leaves.len() <= 1 << TREE_DEPTH);
        let mut zeroes = vec![scalar(0)];
        let mut levels = vec![leaves];
        for depth in 0..TREE_DEPTH {
            let zero = zeroes[depth];
            let next = levels[depth]
                .chunks(2)
                .map(|pair| node(&pair[0], pair.get(1).unwrap_or(&zero)))
                .collect();
            levels.push(next);
            zeroes.push(node(&zero, &zero));
        }
        Self { levels, zeroes }
    }

    pub fn root(&self) -> Digest {
        self.levels[TREE_DEPTH][0]
    }

    pub fn path(&self, index: u32) -> Path {
        let siblings = core::array::from_fn(|depth| {
            let sibling = ((index as usize) >> depth) ^ 1;
            *self.levels[depth]
                .get(sibling)
                .unwrap_or(&self.zeroes[depth])
        });
        Path { index, siblings }
    }
}

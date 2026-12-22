//! Every rejection here comes from the verifier. The "malicious prover" cases run the real prover
//! on a false statement or a bad witness; it completes, and the proof must not verify.

use std::sync::LazyLock;

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use pq_stark_rln::hash::{Digest, F};
use pq_stark_rln::rln::{
    external_nullifier, recover_secret, slash_is_valid, Admission, Identity, Path, Tree, Withdrawal,
};
use pq_stark_rln::stark::{Error, Ext5, Params, System, MAX_PROOF_BYTES};

const LIMIT: u32 = 8;
const INDEX: u32 = 5;

struct World {
    system: System<Ext5>,
    member: Identity,
    tree: Tree,
    path: Path,
    epoch: Digest,
}

static WORLD: LazyLock<World> = LazyLock::new(|| {
    let mut rng: rand::rngs::StdRng = rand::make_rng();
    let members: Vec<_> = (0..11).map(|_| Identity::random(&mut rng, LIMIT)).collect();
    let tree = Tree::new(members.iter().map(Identity::leaf).collect());
    World {
        system: System::new(Params::COMPACT),
        member: members[INDEX as usize].clone(),
        path: tree.path(INDEX),
        tree,
        epoch: external_nullifier(29_000_000, 1),
    }
});

impl World {
    fn statement(&self, id: &Identity, message_id: u32, signal: &[u8]) -> Admission {
        id.admission(self.tree.root(), self.epoch, message_id, signal)
    }

    /// Prove with this witness and statement, true or not, then verify.
    fn attempt(&self, id: &Identity, path: &Path, slot: u32, s: &Admission) -> Result<(), Error> {
        let proof = self
            .system
            .prove_admission(id, path, slot, s)
            .expect("the prover does not judge the witness");
        self.system.verify_admission(&proof, s)
    }
}

fn bump(d: &mut Digest, lane: usize) {
    d[lane] += F::ONE;
}

fn assert_invalid(result: Result<(), Error>, what: &str) {
    assert!(
        matches!(result, Err(Error::Invalid(_))),
        "{what}: {result:?}"
    );
}

#[test]
fn honest_members_are_admitted_in_every_slot() {
    let w = &*WORLD;
    for slot in 0..LIMIT {
        let s = w.statement(&w.member, slot, b"session");
        w.attempt(&w.member, &w.path, slot, &s).unwrap();
    }
}

#[test]
fn both_profiles_reach_their_stated_security() {
    let compact = System::<Ext5>::new(Params::COMPACT);
    let proven = System::<Ext5>::new(Params::PROVEN);
    assert!(compact.admission_security().conjectured >= 128);
    assert!(compact.withdrawal_security().conjectured >= 128);
    assert!(proven.admission_security().proven >= 128);
    assert!(proven.withdrawal_security().proven >= 128);

    let w = &*WORLD;
    let s = w.statement(&w.member, 0, b"session");
    let proof = proven.prove_admission(&w.member, &w.path, 0, &s).unwrap();
    proven.verify_admission(&proof, &s).unwrap();
    // Parameters are part of the transcript, so a proof does not carry over to another profile.
    assert!(compact.verify_admission(&proof, &s).is_err());
}

#[test]
fn changing_any_public_value_breaks_an_honest_proof() {
    type Field = fn(&mut Admission) -> &mut Digest;
    let fields: [(&str, Field); 5] = [
        ("root", |s| &mut s.root),
        ("external nullifier", |s| &mut s.external_nullifier),
        ("x", |s| &mut s.x),
        ("y", |s| &mut s.y),
        ("nullifier", |s| &mut s.nullifier),
    ];
    let w = &*WORLD;
    let s = w.statement(&w.member, 2, b"session");
    let proof = w.system.prove_admission(&w.member, &w.path, 2, &s).unwrap();
    w.system.verify_admission(&proof, &s).unwrap();
    for (name, field) in fields {
        for lane in 0..8 {
            let mut bad = s.clone();
            bump(field(&mut bad), lane);
            assert_invalid(w.system.verify_admission(&proof, &bad), name);
        }
    }
}

#[test]
fn malicious_prover_cannot_use_a_wrong_root() {
    let w = &*WORLD;
    let mut s = w.statement(&w.member, 0, b"session");
    bump(&mut s.root, 0);
    assert_invalid(w.attempt(&w.member, &w.path, 0, &s), "wrong root");
}

#[test]
fn malicious_prover_cannot_hide_behind_a_wrong_share() {
    let w = &*WORLD;
    for lane in 0..8 {
        let mut s = w.statement(&w.member, 0, b"session");
        bump(&mut s.y, lane);
        assert_invalid(w.attempt(&w.member, &w.path, 0, &s), "wrong y");
    }
}

#[test]
fn malicious_prover_cannot_pick_a_fresh_nullifier() {
    let w = &*WORLD;
    let mut s = w.statement(&w.member, 0, b"session");
    bump(&mut s.nullifier, 3);
    assert_invalid(w.attempt(&w.member, &w.path, 0, &s), "wrong nullifier");
}

#[test]
fn slots_at_or_above_the_limit_are_rejected() {
    let w = &*WORLD;
    for slot in [LIMIT, LIMIT + 1, 0xffff, 0x1_0000, 0x1_0001, 0x7f00_0000] {
        let s = w.statement(&w.member, slot, b"session");
        assert_invalid(w.attempt(&w.member, &w.path, slot, &s), "slot over limit");
    }
}

#[test]
fn a_member_cannot_claim_a_higher_tier() {
    let w = &*WORLD;
    let mut greedy = w.member.clone();
    greedy.limit = 1024;
    let s = w.statement(&greedy, 100, b"session");
    assert_invalid(w.attempt(&greedy, &w.path, 100, &s), "inflated tier");
}

#[test]
fn non_members_and_bad_paths_are_rejected() {
    let w = &*WORLD;
    let stranger = Identity::random(&mut rand::rng(), LIMIT);
    let s = w.statement(&stranger, 0, b"session");
    assert_invalid(w.attempt(&stranger, &w.path, 0, &s), "stranger");

    let s = w.statement(&w.member, 0, b"session");
    let mut path = w.path.clone();
    path.index ^= 1;
    assert_invalid(w.attempt(&w.member, &path, 0, &s), "wrong path bit");
    let mut path = w.path.clone();
    bump(&mut path.siblings[19], 7);
    assert_invalid(w.attempt(&w.member, &path, 0, &s), "wrong sibling");
}

/// Flip one bit in bytes spread over the whole proof, then truncate, extend and oversize it.
fn assert_tamper_proof(proof: &[u8], verify: impl Fn(&[u8]) -> Result<(), Error>) {
    verify(proof).unwrap();
    let head = 0..600.min(proof.len());
    let tail = proof.len() - 600..proof.len();
    for at in head.chain(tail).chain((0..proof.len()).step_by(61)) {
        let mut bad = proof.to_vec();
        bad[at] ^= 1 << (at % 8);
        assert!(verify(&bad).is_err(), "flipped bit in byte {at} accepted");
    }
    assert!(verify(&proof[..proof.len() - 1]).is_err());
    assert!(verify(&[]).is_err());
    let mut longer = proof.to_vec();
    longer.push(0);
    assert!(matches!(verify(&longer), Err(Error::Encoding)));
    assert!(matches!(
        verify(&vec![0; MAX_PROOF_BYTES + 1]),
        Err(Error::TooLarge)
    ));
}

#[test]
fn tampered_admission_bytes_are_rejected() {
    let w = &*WORLD;
    let s = w.statement(&w.member, 1, b"session");
    let proof = w.system.prove_admission(&w.member, &w.path, 1, &s).unwrap();
    assert_tamper_proof(&proof, |bytes| w.system.verify_admission(bytes, &s));
}

#[test]
fn double_spend_reveals_the_secret_and_slashes_the_leaf() {
    let w = &*WORLD;
    let spend = |slot, signal: &[u8]| {
        let s = w.statement(&w.member, slot, signal);
        w.attempt(&w.member, &w.path, slot, &s).unwrap();
        s
    };
    // Two verified admissions on one slot, with different signals.
    let first = spend(3, b"node-a");
    let second = spend(3, b"node-b");
    assert_eq!(first.nullifier, second.nullifier);
    let secret = recover_secret(&first, &second).expect("a double spend");
    assert_eq!(secret, w.member.secret);

    // The slash check a contract would run, against the leaf that is really in the tree.
    let leaf = w.member.leaf();
    assert!(slash_is_valid(&leaf, &secret, LIMIT));
    assert!(!slash_is_valid(&leaf, &secret, LIMIT + 1));
    let mut wrong = secret;
    bump(&mut wrong, 0);
    assert!(!slash_is_valid(&leaf, &wrong, LIMIT));

    // Honest use reveals nothing: another slot has another nullifier, a replay has the same x.
    let other_slot = spend(4, b"node-b");
    assert_ne!(first.nullifier, other_slot.nullifier);
    assert_eq!(recover_secret(&first, &other_slot), None);
    assert_eq!(recover_secret(&first, &first.clone()), None);
}

fn withdrawal(id: &Identity, recipient: u8) -> Withdrawal {
    Withdrawal {
        leaf: id.leaf(),
        limit: id.limit,
        context: [recipient; 32],
    }
}

#[test]
fn withdrawal_is_bound_to_leaf_tier_and_context() {
    let w = &*WORLD;
    let s = withdrawal(&w.member, 0xaa);
    let proof = w.system.prove_withdrawal(&w.member, &s).unwrap();
    w.system.verify_withdrawal(&proof, &s).unwrap();

    for byte in 0..32 {
        let mut other = s.clone();
        other.context[byte] ^= 1;
        assert_invalid(w.system.verify_withdrawal(&proof, &other), "context");
    }
    let mut other = s.clone();
    other.limit += 1;
    assert_invalid(w.system.verify_withdrawal(&proof, &other), "tier");
    let mut other = s;
    bump(&mut other.leaf, 0);
    assert_invalid(w.system.verify_withdrawal(&proof, &other), "leaf");
}

/// `limit + p` is the same field element as `limit`, so the proof and the leaf hash cannot tell
/// them apart. Only the integer bound can.
#[test]
fn a_limit_aliased_mod_p_is_rejected() {
    let w = &*WORLD;
    let s = withdrawal(&w.member, 0xaa);
    let proof = w.system.prove_withdrawal(&w.member, &s).unwrap();
    w.system.verify_withdrawal(&proof, &s).unwrap();
    assert!(slash_is_valid(&s.leaf, &w.member.secret, LIMIT));

    let mut aliased = w.member.clone();
    aliased.limit = LIMIT + F::ORDER_U32;
    assert_eq!(aliased.leaf(), s.leaf, "the hash alone does not catch it");
    let mut other = s;
    other.limit = aliased.limit;
    assert_invalid(w.system.verify_withdrawal(&proof, &other), "limit + p");
    assert!(!slash_is_valid(&other.leaf, &aliased.secret, other.limit));
}

/// These leaves really do commit to the bad limit, so every hash matches and the proof is sound.
#[test]
fn limits_outside_the_16_bit_range_are_rejected() {
    let w = &*WORLD;
    let attempt = |limit| {
        let mut id = w.member.clone();
        id.limit = limit;
        let s = withdrawal(&id, 0xaa);
        let proof = w.system.prove_withdrawal(&id, &s).unwrap();
        let slash = slash_is_valid(&s.leaf, &id.secret, limit);
        (w.system.verify_withdrawal(&proof, &s), slash)
    };
    for limit in [1, 0xffff] {
        let (withdrawn, slashed) = attempt(limit);
        withdrawn.unwrap();
        assert!(slashed, "limit {limit}");
    }
    for limit in [
        0,
        1 << 16,
        (1 << 17) - 1,
        F::ORDER_U32 - 1,
        F::ORDER_U32,
        u32::MAX,
    ] {
        let (withdrawn, slashed) = attempt(limit);
        assert_invalid(withdrawn, &format!("limit {limit}"));
        assert!(!slashed, "limit {limit}");
    }
}

#[test]
fn only_the_secret_holder_can_withdraw() {
    let w = &*WORLD;
    let s = withdrawal(&w.member, 0xaa);
    let thief = Identity::random(&mut rand::rng(), LIMIT);
    let proof = w.system.prove_withdrawal(&thief, &s).unwrap();
    assert_invalid(w.system.verify_withdrawal(&proof, &s), "thief");
}

#[test]
fn tampered_withdrawal_bytes_are_rejected() {
    let w = &*WORLD;
    let s = withdrawal(&w.member, 0xaa);
    let proof = w.system.prove_withdrawal(&w.member, &s).unwrap();
    assert_tamper_proof(&proof, |bytes| w.system.verify_withdrawal(bytes, &s));
}

#[test]
fn proofs_of_one_statement_are_randomized() {
    let w = &*WORLD;
    let s = withdrawal(&w.member, 0xaa);
    let a = w.system.prove_withdrawal(&w.member, &s).unwrap();
    let b = w.system.prove_withdrawal(&w.member, &s).unwrap();
    assert_ne!(a, b);
}

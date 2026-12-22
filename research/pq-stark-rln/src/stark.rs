//! Proof system configuration: uni-STARK, hiding FRI, Keccak-256 commitments and transcript.
//!
//! Zero knowledge needs three things here: salted Merkle leaves (`MerkleTreeHidingMmcs`), masked
//! trace and quotient codewords (`HidingFriPcs`), and an unpredictable RNG for both, which
//! `rand::make_rng` seeds from the operating system.

use std::fmt;
use std::marker::PhantomData;

use p3_air::symbolic::AirLayout;
use p3_air::{Air, BaseAir};
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::extension::{BinomialExtensionField, QuinticTrinomialExtensionField};
use p3_field::{ExtensionField, PrimeCharacteristicRing, TwoAdicField};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::Keccak256Hash;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::{
    prove, verify, ConjecturedSecurity, OpeningShape, Proof, ProvenSecurity, StarkConfig,
    StarkSecurityParams, SymbolicAirBuilder,
};
use rand::rngs::StdRng;

use crate::air::{
    admission_publics, admission_trace, withdrawal_publics, withdrawal_trace, AdmissionAir,
    WithdrawalAir, ADMISSION_ROWS, WITHDRAWAL_ROWS,
};
use crate::hash::F;
use crate::rln::{limit_is_canonical, Admission, Identity, Path, Withdrawal};

/// Salt elements per Merkle leaf (about 124 bits).
const SALT: usize = 4;
/// Upper bound on accepted proof bytes, checked before any parsing.
pub const MAX_PROOF_BYTES: usize = 256 * 1024;

type ByteHash = Keccak256Hash;
type FieldHash = SerializingHasher<ByteHash>;
type Compress = CompressionFunctionFromHasher<ByteHash, 2, 32>;
type ValMmcs = MerkleTreeHidingMmcs<F, u8, FieldHash, Compress, StdRng, 2, 32, SALT>;
type ChallengeMmcs<EF> = ExtensionMmcs<F, EF, ValMmcs>;
type Dft = Radix2DitParallel<F>;
type Pcs<EF> = HidingFriPcs<F, Dft, ValMmcs, ChallengeMmcs<EF>, StdRng>;
type Challenger = SerializingChallenger32<F, HashChallenger<u8, ByteHash, 32>>;
type Config<EF> = StarkConfig<Pcs<EF>, EF, Challenger>;

pub type Ext4 = BinomialExtensionField<F, 4>;
pub type Ext5 = QuinticTrinomialExtensionField<F>;
pub type Ext8 = BinomialExtensionField<F, 8>;

/// Everything that moves soundness or proof size. Bound into the transcript.
#[derive(Clone, Copy, Debug)]
pub struct Params {
    pub log_blowup: usize,
    pub log_final_poly_len: usize,
    pub max_log_arity: usize,
    pub num_queries: usize,
    pub batch_pow_bits: usize,
    pub commit_pow_bits: usize,
    pub query_pow_bits: usize,
    pub ood_pow_bits: usize,
}

impl Params {
    /// 128 bits under the random-words conjecture.
    pub const COMPACT: Self = Self {
        log_blowup: 4,
        log_final_poly_len: 4,
        max_log_arity: 3,
        num_queries: 29,
        batch_pow_bits: 10,
        commit_pow_bits: 10,
        query_pow_bits: 16,
        ood_pow_bits: 10,
    };
    /// 128 bits proven against classical provers, in the list-decoding regime. About half that in
    /// the QROM, see MIGRATION-DESIGN.md section 2.3.
    pub const PROVEN: Self = Self {
        num_queries: 58,
        query_pow_bits: 20,
        ..Self::COMPACT
    };
}

#[derive(Debug)]
pub enum Error {
    TooLarge,
    Encoding,
    /// The proof is for a different trace height than the circuit's.
    Shape,
    Invalid(String),
    Prover(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("proof too large"),
            Self::Encoding => f.write_str("proof is not canonically encoded"),
            Self::Shape => f.write_str("proof has the wrong trace height"),
            Self::Invalid(e) => write!(f, "invalid proof: {e}"),
            Self::Prover(e) => write!(f, "prover: {e}"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug)]
pub struct Security {
    /// Under the random-words conjecture of eprint 2025/2010, as Plonky3 computes it.
    pub conjectured: usize,
    /// Best proven round-by-round bound (eprint 2024/1553 and 2026/2056), same source.
    pub proven: usize,
}

/// One proof-system instantiation over challenge field `EF`.
pub struct System<EF> {
    pub params: Params,
    admission: AdmissionAir,
    withdrawal: WithdrawalAir,
    _ef: PhantomData<EF>,
}

impl<EF: ExtensionField<F> + TwoAdicField> System<EF> {
    pub fn new(params: Params) -> Self {
        Self {
            params,
            admission: AdmissionAir::default(),
            withdrawal: WithdrawalAir::default(),
            _ef: PhantomData,
        }
    }

    fn mmcs() -> ValMmcs {
        ValMmcs::new(
            FieldHash::new(ByteHash {}),
            Compress::new(ByteHash {}),
            0,
            rand::make_rng(),
        )
    }

    fn fri(&self) -> FriParameters<ChallengeMmcs<EF>> {
        let p = &self.params;
        FriParameters {
            log_blowup: p.log_blowup,
            log_final_poly_len: p.log_final_poly_len,
            max_log_arity: p.max_log_arity,
            num_queries: p.num_queries,
            batch_proof_of_work_bits: p.batch_pow_bits,
            commit_proof_of_work_bits: p.commit_pow_bits,
            query_proof_of_work_bits: p.query_pow_bits,
            mmcs: ChallengeMmcs::new(Self::mmcs()),
        }
    }

    /// A fresh configuration per proof, so no two proofs share an RNG stream.
    fn config(&self, circuit: &str) -> Config<EF> {
        let transcript = format!(
            "shadenet/pq-rln/v1/{circuit}/ext{}/{:?}",
            EF::DIMENSION,
            self.params
        );
        let pcs = Pcs::new(
            Dft::default(),
            Self::mmcs(),
            self.fri(),
            EF::DIMENSION,
            rand::make_rng(),
        );
        let challenger = Challenger::from_hasher(transcript.into_bytes(), ByteHash {});
        Config::new(pcs, challenger).with_ood_proof_of_work_bits(self.params.ood_pow_bits)
    }

    fn encode(proof: &Proof<Config<EF>>) -> Result<Vec<u8>, Error> {
        postcard::to_stdvec(proof).map_err(|e| Error::Prover(e.to_string()))
    }

    /// Parse, insisting on the circuit's own height and on the one canonical encoding.
    fn decode(bytes: &[u8], rows: usize) -> Result<Proof<Config<EF>>, Error> {
        if bytes.len() > MAX_PROOF_BYTES {
            return Err(Error::TooLarge);
        }
        let proof: Proof<Config<EF>> = postcard::from_bytes(bytes).map_err(|_| Error::Encoding)?;
        // The hiding PCS doubles the domain, hence the extra bit.
        if proof.degree_bits != rows.ilog2() as usize + 1 {
            return Err(Error::Shape);
        }
        if Self::encode(&proof)? != bytes {
            return Err(Error::Encoding);
        }
        Ok(proof)
    }

    pub fn prove_admission(
        &self,
        id: &Identity,
        path: &Path,
        message_id: u32,
        statement: &Admission,
    ) -> Result<Vec<u8>, Error> {
        let trace = admission_trace(id, path, &statement.external_nullifier, message_id);
        let proof = prove(
            &self.config("admission"),
            &self.admission,
            trace,
            &admission_publics(statement),
        )
        .map_err(|e| Error::Prover(format!("{e:?}")))?;
        Self::encode(&proof)
    }

    pub fn verify_admission(&self, bytes: &[u8], statement: &Admission) -> Result<(), Error> {
        let proof = Self::decode(bytes, ADMISSION_ROWS)?;
        verify(
            &self.config("admission"),
            &self.admission,
            &proof,
            &admission_publics(statement),
        )
        .map_err(|e| Error::Invalid(format!("{e:?}")))
    }

    pub fn prove_withdrawal(
        &self,
        id: &Identity,
        statement: &Withdrawal,
    ) -> Result<Vec<u8>, Error> {
        let proof = prove(
            &self.config("withdrawal"),
            &self.withdrawal,
            withdrawal_trace(id),
            &withdrawal_publics(statement),
        )
        .map_err(|e| Error::Prover(format!("{e:?}")))?;
        Self::encode(&proof)
    }

    pub fn verify_withdrawal(&self, bytes: &[u8], statement: &Withdrawal) -> Result<(), Error> {
        if !limit_is_canonical(statement.limit) {
            return Err(Error::Invalid("limit is outside 1..2^16".into()));
        }
        let proof = Self::decode(bytes, WITHDRAWAL_ROWS)?;
        verify(
            &self.config("withdrawal"),
            &self.withdrawal,
            &proof,
            &withdrawal_publics(statement),
        )
        .map_err(|e| Error::Invalid(format!("{e:?}")))
    }

    pub fn admission_security(&self) -> Security {
        self.security(&self.admission, ADMISSION_ROWS)
    }

    pub fn withdrawal_security(&self) -> Security {
        self.security(&self.withdrawal, WITHDRAWAL_ROWS)
    }

    fn security<A>(&self, air: &A, rows: usize) -> Security
    where
        A: BaseAir<F> + Air<SymbolicAirBuilder<F, EF>>,
    {
        let fri = self.fri();
        let log_rows = rows.ilog2() as usize;
        let mut grinding = fri.grinding_sites();
        grinding.out_of_domain = self.params.ood_pow_bits;
        let params = StarkSecurityParams::from_air::<F, EF, A>(
            fri.security_regime(),
            air,
            AirLayout::from_air::<F>(air),
            TwoAdicMultiplicativeCoset::new(F::ONE, log_rows).expect("two-adic height"),
            EF::bits(),
            // Keccak-256 collision resistance, classical.
            128,
            // Openings at zeta and zeta * g.
            2,
            OpeningShape::hiding(EF::DIMENSION),
            grinding,
        );
        Security {
            conjectured: ConjecturedSecurity::compute_from_params(&params, log_rows + 1)
                .security_bits,
            proven: ProvenSecurity::compute_from_proof(log_rows + 1, &params).security_bits(),
        }
    }
}

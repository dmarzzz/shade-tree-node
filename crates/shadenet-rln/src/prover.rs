//! Build a REAL RLN egress envelope in Rust (T-RUST-2d).
//!
//! This is the T-RUST-2b probe's proving core, promoted to a reusable library entry
//! point so `shade-tree-client` can mint an envelope behind its `live` feature (no standalone
//! harness). Given an **identity** (its Semaphore-v3 `identitySecret` + the matching
//! `rateCommitment` leaf) and the ordered **member set**, [`build_envelope`]:
//!
//! 1. builds the depth-20 Poseidon membership tree NATIVELY ([`crate::tree`], T-RUST-2c)
//!    and derives this member's `root` + `pathElements`/`identityPathIndex` — no JS fixture;
//! 2. binds the target: `x = calculate_signal_hash(request_signal(target, nonce))` via the
//!    conformance-gated `shadenet-proto` code (the SAME check the JS gateway re-runs, so the
//!    Rust side owns the binding);
//! 3. computes `externalNullifier = poseidon2(epoch, rlnIdentifier)` NATIVELY (matches
//!    `lib/rln.mjs` `externalNullifierFor`);
//! 4. runs the native witness calculator (Wasmer for custom artifacts) + `ark-groth16` over the repo's
//!    `rln_final.zkey`, and VERIFIES the proof in-process against `verification_key.json`;
//! 5. returns the proof pieces the wire envelope is assembled from (the caller frames the
//!    `{ v, target, nonce, proof, nullifier, externalNullifier, share }` envelope exactly as
//!    `client/shade-tree-client.mjs` `buildEnvelope` does).
//!
//! The heavy native deps (`ark-circom` -> `wasmer`) are why `shadenet-rln` is excluded from
//! `default-members` and `shade-tree-client` only pulls it under `--features live`.

use crate::native_witness::Inputs;
use ark_relations::r1cs::ConstraintMatrices;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use ark_bn254::{Bn254, Fr, G1Affine, G2Affine};
use ark_circom::{read_zkey, CircomReduction, WitnessCalculator};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{Groth16, Proof, ProvingKey};
use ark_std::UniformRand;
use num_bigint::{BigInt, BigUint, Sign};
use wasmer::{Module, Store};

use crate::tree::{external_nullifier, fr_to_dec, parse_fr, MerkleTree, TREE_DEPTH};

// T-RUST-4: the repo's circom-rln artifacts, `include_bytes!`'d into the binary so a
// released `live` client is fully self-contained (no external circuit files). Gated by
// the `embedded-artifacts` feature (OFF by default; `shadenet-cli`'s `live` feature turns
// it on) so the standalone probe/tree bins and the everyday shadenet-rln build stay lean.
// Paths are anchored at CARGO_MANIFEST_DIR (crates/shadenet-rln) -> repo root -> circuits/rln.
// TESTNET-ONLY artifacts (untrusted ceremony, docs/history/SHIP-PLAN.md T-HARD-1): embedding does
// not change their provenance — a production build must re-embed audited artifacts.
#[cfg(feature = "embedded-artifacts")]
mod embedded {
    pub const WASM: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../circuits/rln/rln.wasm"
    ));
    pub const ZKEY: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../circuits/rln/rln_final.zkey"
    ));
    pub const VKEY: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../circuits/rln/verification_key.json"
    ));
}

/// The three embedded artifact byte slices, for the T-HARD-8 runtime lock check
/// (`crate::artifacts::verify_embedded`) and for deriving the set's artifact id.
#[cfg(feature = "embedded-artifacts")]
pub struct EmbeddedBytes {
    pub wasm: &'static [u8],
    pub zkey: &'static [u8],
    pub vkey: &'static [u8],
}

#[cfg(feature = "embedded-artifacts")]
pub fn embedded_bytes() -> EmbeddedBytes {
    EmbeddedBytes {
        wasm: embedded::WASM,
        zkey: embedded::ZKEY,
        vkey: embedded::VKEY,
    }
}

/// Inputs to build one RLN egress envelope (T-RUST-2d).
pub struct EnvelopeInput {
    /// Semaphore-v3 `identitySecret` (decimal) — the value a slash reveals.
    pub identity_secret: String,
    /// This member's `rateCommitment` leaf (decimal) — must be present in `members`.
    pub member_leaf: String,
    /// The ordered `rateCommitment` leaves of the group (same order the gateway builds).
    pub members: Vec<String>,
    /// Egress target `host:port` bound into the proof's public `x`.
    pub target: String,
    /// Per-request nonce (rides in the envelope so the gateway re-derives + binds `x`).
    pub nonce: String,
    /// The exact signal string to bind instead of `request_signal(target, nonce)`: a session
    /// initialization (ADR 0011) binds `shadenet_proto::session::session_signal(..)`. `None`
    /// keeps the v4 target binding.
    pub signal: Option<String>,
    /// The epoch the proof is for (`externalNullifier = poseidon2(epoch, rlnIdentifier)`).
    pub epoch: u64,
    /// RLN identifier / group id (canonical decimal below the BN254 scalar field
    /// modulus, default "1").
    pub rln_identifier: String,
    /// `userMessageLimit` = K (per-epoch rate cap).
    pub user_message_limit: u64,
    /// `messageId` = slot i (range-checked `0 <= i < K` inside the circuit).
    pub message_id: u64,
    /// Where to load `rln.wasm`, `rln_final.zkey`, `verification_key.json` from:
    /// `Some(dir)` reads them from that directory; `None` uses the artifacts EMBEDDED
    /// into the binary (`include_bytes!`, T-RUST-4) — needs the `embedded-artifacts`
    /// feature (which `shadenet-cli`'s `live` feature enables). `None` on a build without
    /// that feature is an honest error rather than a silent fallback.
    pub circuits_dir: Option<String>,
}

/// The proof pieces the caller assembles into the wire envelope. `proof` and
/// `public_signals` are snarkjs-shaped JSON (exactly `rlnjs` RLNFullProof's
/// `snarkProof.proof` / `snarkProof.publicSignals`), so the client frames the wire
/// envelope byte-compatibly with `client/shade-tree-client.mjs`.
pub struct BuiltEnvelope {
    pub target: String,
    pub nonce: String,
    pub epoch: String,
    pub rln_identifier: String,
    pub proof: serde_json::Value,
    pub public_signals: serde_json::Value,
    pub nullifier: String,
    pub external_nullifier: String,
    pub share_x: String,
    pub share_y: String,
}

// ---- field / json helpers (kept local so src/main.rs stays untouched) ----------

fn pf_to_dec<F: PrimeField>(f: &F) -> String {
    BigUint::from_bytes_be(&f.into_bigint().to_bytes_be()).to_str_radix(10)
}

fn fr_to_bigint(f: &Fr) -> BigInt {
    BigInt::from_bytes_be(Sign::Plus, &f.into_bigint().to_bytes_be())
}

fn g1_json(p: &G1Affine) -> serde_json::Value {
    serde_json::json!([pf_to_dec(&p.x), pf_to_dec(&p.y), "1"])
}

fn g2_json(p: &G2Affine) -> serde_json::Value {
    serde_json::json!([
        [pf_to_dec(&p.x.c0), pf_to_dec(&p.x.c1)],
        [pf_to_dec(&p.y.c0), pf_to_dec(&p.y.c1)],
        ["1", "0"],
    ])
}

/// Resident, immutable proving material. Share via `Arc` across requests.
/// Only byte-identical PSE artifacts enable the native witness; other
/// compatible RLN circuits retain the Wasmer calculator.
pub struct ResidentProver {
    pk: ProvingKey<Bn254>,
    matrices: ConstraintMatrices<Fr>,
    vk: crate::verify::VerifyingKey,
    fallback_wasm: Option<Box<[u8]>>,
}

// Independent of the deployment lock: rotating the latter must NOT silently
// opt a different compilation into a hard-coded wire layout.
fn native_artifacts([wasm, zkey, vkey]: &Digests) -> bool {
    hex::encode(vkey) == "ae43614cd02ebe951f44465924eff9882d1321b20f0cc129406bc5fa2547fe11"
        && hex::encode(zkey) == "ae30d3d4b29d9dab8c65ff181644a3eb57c2c0fa9f687ea3baf8c7f711d7946a"
        && hex::encode(wasm) == "fa9586db68a9566fd9b3af6e8d7c66f5567b35647aa63a426f220375e9fa8c04"
}

const FILES: [&str; 3] = ["rln.wasm", "rln_final.zkey", "verification_key.json"];
type Digests = [[u8; 32]; 3];

fn artifact_digests(wasm: &[u8], zkey: &[u8], vkey: &[u8]) -> Digests {
    use sha2::{Digest, Sha256};
    [wasm, zkey, vkey].map(|bytes| Sha256::digest(bytes).into())
}

type Cache = HashMap<PathBuf, (Digests, Arc<ResidentProver>)>;

impl ResidentProver {
    /// Load trusted local circuit files, or use the embedded set with `None`.
    /// Every disk lookup reads and SHA-256 hashes all three files (~5.8 MB) to
    /// verify content identity. Retain the returned `Arc<ResidentProver>` for
    /// repeated proofs instead of calling `load` per proof. The cache holds eight
    /// entries and evicts arbitrarily when full. Concurrent cold misses for the
    /// same directory may parse redundantly before sharing one `Arc`.
    /// As with [`build_envelope`], `ark-circom` expects a trusted zkey; hashing
    /// identifies cache entries, not the source of the files.
    pub fn load(circuits_dir: Option<&str>) -> Result<Arc<Self>, String> {
        ensure_probestack_linked();
        let Some(dir) = circuits_dir else {
            #[cfg(feature = "embedded-artifacts")]
            {
                static INSTANCE: OnceLock<Result<Arc<ResidentProver>, String>> = OnceLock::new();
                return INSTANCE
                    .get_or_init(|| {
                        let bytes = embedded_bytes();
                        let digests = artifact_digests(bytes.wasm, bytes.zkey, bytes.vkey);
                        Self::parse(bytes.wasm, bytes.zkey, bytes.vkey, &digests)
                    })
                    .clone();
            }
            #[cfg(not(feature = "embedded-artifacts"))]
            return Err("no --circuits dir and this build has no embedded artifacts".into());
        };
        static DISK: OnceLock<Mutex<Cache>> = OnceLock::new();
        let dir = std::fs::canonicalize(dir).map_err(|e| format!("open {dir}: {e}"))?;
        Self::load_disk(dir, DISK.get_or_init(Default::default))
    }

    fn load_disk(dir: PathBuf, disk: &Mutex<Cache>) -> Result<Arc<Self>, String> {
        let [wasm, zkey, vkey] = FILES.map(|name| {
            let path = dir.join(name);
            std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))
        });
        let (wasm, zkey, vkey) = (wasm?, zkey?, vkey?);
        let digests = artifact_digests(&wasm, &zkey, &vkey);
        let lock = || disk.lock().unwrap_or_else(|e| e.into_inner());
        let lookup = |cache: &Cache| {
            cache
                .get(&dir)
                .filter(|(previous, _)| *previous == digests)
                .map(|(_, prover)| Arc::clone(prover))
        };
        if let Some(hit) = lookup(&lock()) {
            return Ok(hit);
        }
        let prover = Self::parse(&wasm, &zkey, &vkey, &digests)?;
        let mut cache = lock();
        if let Some(hit) = lookup(&cache) {
            return Ok(hit);
        }
        if cache.len() >= 8 && !cache.contains_key(&dir) {
            if let Some(key) = cache.keys().next().cloned() {
                cache.remove(&key);
            }
        }
        cache.insert(dir, (digests, Arc::clone(&prover)));
        Ok(prover)
    }

    fn parse(
        wasm: &[u8],
        zkey: &[u8],
        vkey: &[u8],
        digests: &Digests,
    ) -> Result<Arc<Self>, String> {
        let json = serde_json::from_slice(vkey).map_err(|e| format!("parse vkey: {e}"))?;
        let vk = crate::verify::VerifyingKey::parse(&json).map_err(|e| e.to_string())?;
        let (pk, matrices) =
            read_zkey(&mut std::io::Cursor::new(zkey)).map_err(|e| format!("read zkey: {e}"))?;
        if matrices.num_instance_variables != 6 {
            return Err("expected five RLN public signals".into());
        }
        let fallback_wasm = (!native_artifacts(digests)).then(|| Box::from(wasm));
        Ok(Arc::new(Self {
            pk,
            matrices,
            vk,
            fallback_wasm,
        }))
    }

    pub fn uses_native_witness(&self) -> bool {
        self.fallback_wasm.is_none()
    }

    /// Use this resident's circuit and the supplied path instead of the
    /// input's `circuits_dir` and `members`. The proof is checked against
    /// `root`; callers must obtain that root from a trusted group built for
    /// `input.rln_identifier`. A mismatch is not detectable here.
    pub fn prove_with_merkle_proof(
        &self,
        input: &EnvelopeInput,
        root: Fr,
        siblings: &[Fr],
        path_indices: &[u8],
    ) -> Result<BuiltEnvelope, String> {
        let rid_big = identifier(input)?;
        let secret = input.identity_secret.trim();
        if !secret.bytes().all(|b| b.is_ascii_digit()) {
            return Err("identity_secret must be a decimal integer".into());
        }
        let identity_secret =
            parse_fr(secret).map_err(|_| "identity_secret must be a canonical decimal scalar")?;
        let signal = input
            .signal
            .clone()
            .unwrap_or_else(|| shadenet_proto::request_signal(&input.target, &input.nonce));
        let x = parse_fr(&shadenet_proto::calculate_signal_hash(&signal))?;
        let ext = external_nullifier(input.epoch, &rid_big);
        let inputs = Inputs {
            identity_secret,
            user_message_limit: input.user_message_limit,
            message_id: input.message_id,
            siblings,
            path_indices,
            x,
            external_nullifier: ext,
        };
        let full_assignment = match &self.fallback_wasm {
            None => inputs.calculate()?,
            Some(wasm) => wasmer_witness(&inputs, wasm)?,
        };
        if full_assignment.len() != self.pk.a_query.len() || full_assignment.len() < 6 {
            return Err("unexpected witness length".into());
        }
        let leaf = parse_fr(&input.member_leaf).map_err(|e| format!("member_leaf: {e}"))?;
        let committed = if self.uses_native_witness() {
            full_assignment[50]
        } else {
            crate::tree::rate_commitment(identity_secret, input.user_message_limit)
        };
        if leaf != committed {
            return Err("member_leaf does not match identity and limit".into());
        }
        let public_inputs = &full_assignment[1..6];
        let y = full_assignment[1];
        let nullifier = full_assignment[3];
        if full_assignment[2] != root || full_assignment[4] != x || full_assignment[5] != ext {
            return Err("witness disagrees with root, signal hash or external nullifier".into());
        }
        let mut rng = ark_std::rand::thread_rng();
        let r = Fr::rand(&mut rng);
        let s = Fr::rand(&mut rng);
        let proof: Proof<Bn254> =
            Groth16::<Bn254, CircomReduction>::create_proof_with_reduction_and_matrices(
                &self.pk,
                r,
                s,
                &self.matrices,
                self.matrices.num_instance_variables,
                self.matrices.num_constraints,
                &full_assignment,
            )
            .map_err(|e| format!("create proof: {e}"))?;

        if !crate::verify::verify(&self.vk, &proof, public_inputs)
            .map_err(|e| format!("verify: {e}"))?
        {
            return Err("Rust proof did NOT verify against verification_key.json".into());
        }
        let (x, y, root, nullifier, ext) = (
            fr_to_dec(&x),
            fr_to_dec(&y),
            fr_to_dec(&root),
            fr_to_dec(&nullifier),
            fr_to_dec(&ext),
        );
        Ok(BuiltEnvelope {
            target: input.target.clone(),
            nonce: input.nonce.clone(),
            epoch: input.epoch.to_string(),
            rln_identifier: input.rln_identifier.clone(),
            proof: serde_json::json!({
                "pi_a": g1_json(&proof.a),
                "pi_b": g2_json(&proof.b),
                "pi_c": g1_json(&proof.c),
                "protocol": "groth16",
                "curve": "bn128",
            }),
            public_signals: serde_json::json!({
                "x": x,
                "externalNullifier": ext,
                "y": y,
                "root": root,
                "nullifier": nullifier,
            }),
            nullifier,
            external_nullifier: ext,
            share_x: x,
            share_y: y,
        })
    }
}

/// Accept only the wire spelling (`isWireField` in `packages/node/lib/rln-field.mjs`):
/// canonical decimal below the field modulus. The tree's zero value hashes the
/// identifier mod 2^256 but the external nullifier reduces it into `Fr`, so a
/// larger value could match one group's tree and carry another's nullifier.
fn identifier(input: &EnvelopeInput) -> Result<BigUint, String> {
    let s = input.rln_identifier.as_str();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return Err("rln_identifier must be a canonical decimal integer".into());
    }
    let id = parse_fr(s).map_err(|e| format!("rln_identifier: {e}"))?;
    Ok(id.into_bigint().into())
}

/// Build an envelope from the ordered group, reusing the resident keys.
pub fn build_envelope(input: &EnvelopeInput) -> Result<BuiltEnvelope, String> {
    let rid_big = identifier(input)?;
    if input.members.is_empty() {
        return Err("members is empty".into());
    }
    if input.members.len() > crate::tree::max_leaves(TREE_DEPTH) {
        return Err("members exceed tree capacity".into());
    }
    let leaves: Vec<Fr> = input
        .members
        .iter()
        .enumerate()
        .map(|(index, s)| parse_fr(s).map_err(|e| format!("members[{index}]: {e}")))
        .collect::<Result<_, _>>()?;
    let tree = MerkleTree::try_new(&rid_big, TREE_DEPTH, &leaves)?;
    build_envelope_with_tree(input, &tree)
}

/// Prove against a pre-built group rather than parsing `input.members`.
/// The tree must have been built for `input.rln_identifier`. A tree whose zero
/// value belongs to another identifier is an error before the path is extracted.
/// Comparing roots would not be enough: a full tree has no empty slots, so its
/// root does not depend on the identifier.
pub fn build_envelope_with_tree(
    input: &EnvelopeInput,
    tree: &MerkleTree,
) -> Result<BuiltEnvelope, String> {
    if tree.depth() != TREE_DEPTH {
        return Err(format!("expected tree depth {TREE_DEPTH}"));
    }
    if tree.zero_value() != MerkleTree::zero_value_for(&identifier(input)?) {
        return Err(format!(
            "tree zero value does not match rln_identifier {}: the tree was built for another group",
            input.rln_identifier
        ));
    }
    let leaf_fr = parse_fr(&input.member_leaf).map_err(|e| format!("member_leaf: {e}"))?;
    let index = tree
        .index_of(&leaf_fr)
        .ok_or("member_leaf not present in members (identity is not in the group)")?;
    let (siblings, path_indices) = tree.create_proof(index);
    build_envelope_with_proof(input, tree.root(), &siblings, &path_indices)
}

/// As `build_envelope_with_tree`, but reuse an already extracted path.
/// A root and path do not carry the group's zero value, so this cannot detect a
/// path from another group. The caller must take both from a tree built for
/// `input.rln_identifier`.
pub fn build_envelope_with_proof(
    input: &EnvelopeInput,
    root: Fr,
    siblings: &[Fr],
    path_indices: &[u8],
) -> Result<BuiltEnvelope, String> {
    ResidentProver::load(input.circuits_dir.as_deref())?.prove_with_merkle_proof(
        input,
        root,
        siblings,
        path_indices,
    )
}

fn wasmer_witness(input: &Inputs<'_>, wasm: &[u8]) -> Result<Vec<Fr>, String> {
    input.validate()?;
    let inputs: HashMap<String, Vec<BigInt>> = HashMap::from([
        (
            "identitySecret".into(),
            vec![fr_to_bigint(&input.identity_secret)],
        ),
        (
            "userMessageLimit".into(),
            vec![input.user_message_limit.into()],
        ),
        ("messageId".into(), vec![input.message_id.into()]),
        (
            "pathElements".into(),
            input.siblings.iter().map(fr_to_bigint).collect(),
        ),
        (
            "identityPathIndex".into(),
            input
                .path_indices
                .iter()
                .map(|&i| BigInt::from(i))
                .collect(),
        ),
        ("x".into(), vec![fr_to_bigint(&input.x)]),
        (
            "externalNullifier".into(),
            vec![fr_to_bigint(&input.external_nullifier)],
        ),
    ]);
    // Wasmer's virtual filesystem requires a reactor. Reuse the caller's
    // runtime when present (dropping a nested runtime would panic).
    let rt = if tokio::runtime::Handle::try_current().is_err() {
        Some(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("tokio runtime: {e}"))?,
        )
    } else {
        None
    };
    let _guard = rt.as_ref().map(|rt| rt.enter());
    let mut store = Store::default();
    let module = Module::from_binary(&store, wasm).map_err(|e| format!("compile rln.wasm: {e}"))?;
    let mut wtns = WitnessCalculator::from_module(&mut store, module)
        .map_err(|e| format!("witness calculator: {e}"))?;
    wtns.calculate_witness_element::<Fr, _>(&mut store, inputs, false)
        .map_err(|e| format!("calculate witness: {e}"))
}

// ---------------------------------------------------------------------------------------
// `__rust_probestack` shim for wasmer 4 on x86_64 (release-fix, v0.1.1).
//
// `wasmer-vm` 4.x (pulled by ark-circom 0.5) unconditionally declares
// `extern "C" { fn __rust_probestack(); }` on x86_64 non-Windows targets and installs it
// as the JIT's stack-probe libcall (`wasmer_vm::probestack::PROBESTACK`). Since Rust 1.89
// `compiler_builtins` no longer exports that symbol under its unmangled name (rustc has
// used inline-asm stack probes for years, so the intrinsic became internal), which makes
// every `--features live` link on x86_64-linux fail with
// `rust-lld: undefined symbol: __rust_probestack ... (wasmer_vm::libcalls::function_pointer)`.
// wasmer 6.x fixed this by carrying its own copy (`missing_rust_probestack` cfg); we cannot
// take wasmer 6 without moving the whole prover to ark-circom 0.6 / arkworks 0.6, which is
// out of scope for a release fix of a trust-critical prover. So we provide the SAME
// definition here: this is compiler-builtins' `probestack.rs` x86_64 routine, verbatim
// (Rust Project Developers, MIT/Apache-2.0), the exact bytes rustc <1.89 shipped and the
// exact bytes wasmer 6 vendors.
//
// ABI (defined by LLVM, not a real "C" ABI): frame size in %rax; must return with %rsp and
// %rax unchanged, clobbering only %r11; touches every page from %rsp+8 down to %rsp+8-%rax
// so a frame larger than the guard page still faults into the guard page (Stack Clash).
//
// Scope: x86_64 only (LLVM only probes on x86/x86_64; aarch64 wasmer uses an empty probe),
// not Windows (wasmer uses `__chkstk` there). Mach-O spells the symbol `___rust_probestack`.
// It lives in THIS module (next to `build_envelope`, the only wasmer caller) rather than in
// its own file so the link anchor and definition stay in one assembly object. The package's
// standalone probe duplicates the historical proving path instead of calling this library,
// so it explicitly calls `ensure_probestack_linked` too. Any rustc <1.89 (which still
// exports the symbol) cannot build `live` at all (arti-client 0.45 needs rustc >= 1.91), so
// there is no duplicate-definition case to worry about.
// ---------------------------------------------------------------------------------------
#[cfg(all(target_arch = "x86_64", not(windows)))]
unsafe extern "C" {
    fn shade_tree_probestack_link_anchor();
}

/// Force the archive member containing the Wasmer 4 stack-probe compatibility symbol into
/// x86_64 non-Windows links. Other targets either use their platform probe or need no probe.
#[doc(hidden)]
pub fn ensure_probestack_linked() {
    #[cfg(all(target_arch = "x86_64", not(windows)))]
    // SAFETY: the anchor is a conventional no-argument function defined in the assembly
    // block below. It exists only to make the linker retain that same assembly object.
    unsafe {
        shade_tree_probestack_link_anchor();
    }
}

#[cfg(all(target_arch = "x86_64", not(windows), not(target_vendor = "apple")))]
core::arch::global_asm!(
    "
    .pushsection .text.__rust_probestack
    .globl __rust_probestack
    .type  __rust_probestack, @function
    .hidden __rust_probestack
__rust_probestack:
    .cfi_startproc
    pushq  %rbp
    .cfi_adjust_cfa_offset 8
    .cfi_offset %rbp, -16
    movq   %rsp, %rbp
    .cfi_def_cfa_register %rbp

    mov    %rax,%r11        // duplicate %rax as we're clobbering %r11

    // Main loop, one page per iteration, until less than a page remains.
    // `8(%rsp)` accounts for the return address pushed on entry, so the test
    // happens at the caller's stack pointer.
    cmp    $0x1000,%r11
    jna    3f
2:
    sub    $0x1000,%rsp
    test   %rsp,8(%rsp)
    sub    $0x1000,%r11
    cmp    $0x1000,%r11
    ja     2b

3:
    // Finish the last partial page, then restore %rsp (the caller readjusts).
    sub    %r11,%rsp
    test   %rsp,8(%rsp)
    add    %rax,%rsp

    leave
    .cfi_def_cfa_register %rsp
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
    .size __rust_probestack, . - __rust_probestack

    .globl shade_tree_probestack_link_anchor
    .type  shade_tree_probestack_link_anchor, @function
shade_tree_probestack_link_anchor:
    ret
    .size shade_tree_probestack_link_anchor, . - shade_tree_probestack_link_anchor
    .popsection
    ",
    options(att_syntax)
);

// Same routine for x86_64 Mach-O (triple underscore is deliberate; no ELF section/type
// directives). Not a release target, but keeps `cargo build --features live` working on
// Intel Macs with rustc >= 1.89.
#[cfg(all(target_arch = "x86_64", target_vendor = "apple"))]
core::arch::global_asm!(
    "
    .globl ___rust_probestack
___rust_probestack:
    .cfi_startproc
    pushq  %rbp
    .cfi_adjust_cfa_offset 8
    .cfi_offset %rbp, -16
    movq   %rsp, %rbp
    .cfi_def_cfa_register %rbp
    mov    %rax,%r11
    cmp    $0x1000,%r11
    jna    3f
2:
    sub    $0x1000,%rsp
    test   %rsp,8(%rsp)
    sub    $0x1000,%r11
    cmp    $0x1000,%r11
    ja     2b
3:
    sub    %r11,%rsp
    test   %rsp,8(%rsp)
    add    %rax,%rsp
    leave
    .cfi_def_cfa_register %rsp
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc

    .globl _shade_tree_probestack_link_anchor
_shade_tree_probestack_link_anchor:
    ret
    ",
    options(att_syntax)
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_cache_recovers_hits_and_replaces_stale_entries_after_poison() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../circuits/rln")
            .canonicalize()
            .unwrap();
        let disk = Mutex::new(Cache::new());
        let load = || ResidentProver::load_disk(dir.clone(), &disk).unwrap();
        let first = load();
        assert!(std::panic::catch_unwind(|| {
            let _guard = disk.lock().unwrap();
            panic!("poison test cache");
        })
        .is_err());
        assert!(disk.is_poisoned());
        assert!(Arc::ptr_eq(&first, &load()));
        {
            let mut cache = disk.lock().unwrap_or_else(|e| e.into_inner());
            let (digests, _) = cache.get_mut(&dir).unwrap();
            digests[0][0] ^= 1;
        }
        let second = load();
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(Arc::ptr_eq(&second, &load()));
    }

    #[test]
    fn disk_cache_detects_same_size_and_mtime_edits() {
        use std::fs;
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct TempDir(PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let temp = loop {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("rln-{}-{n}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => break TempDir(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create test directory: {e}"),
            }
        };
        let dir = &temp.0;
        for name in FILES {
            fs::copy(format!("../../circuits/rln/{name}"), dir.join(name)).unwrap();
        }
        let load = || ResidentProver::load(Some(dir.to_str().unwrap())).unwrap();
        let first = load();
        assert!(first.uses_native_witness());
        let path = dir.join(FILES[2]);
        let before = fs::metadata(&path).unwrap();
        let mut bytes = fs::read(&path).unwrap();
        let newline = bytes.iter().position(|&b| b == b'\n').unwrap();
        bytes[newline] = b' ';
        fs::write(&path, bytes).unwrap();
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(before.modified().unwrap())
            .unwrap();
        let after = fs::metadata(&path).unwrap();
        assert_eq!(before.len(), after.len());
        assert_eq!(before.modified().unwrap(), after.modified().unwrap());
        let second = load();
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(!second.uses_native_witness());
    }

    fn group_input(leaf: Fr, rln_identifier: &str) -> EnvelopeInput {
        EnvelopeInput {
            identity_secret: "111".into(),
            member_leaf: fr_to_dec(&leaf),
            members: vec![],
            target: "example.com:443".into(),
            nonce: "00112233445566778899aabbccddeeff".into(),
            signal: None,
            epoch: 7,
            rln_identifier: rln_identifier.into(),
            user_message_limit: 8,
            message_id: 0,
            circuits_dir: Some(
                concat!(env!("CARGO_MANIFEST_DIR"), "/../../circuits/rln").to_string(),
            ),
        }
    }

    #[test]
    fn a_tree_only_proves_for_the_group_it_was_built_for() {
        let leaf = crate::tree::rate_commitment(Fr::from(111), 8);
        let vkey = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../circuits/rln/verification_key.json"
        ))
        .unwrap();
        let key = crate::verify::VerifyingKey::parse(&serde_json::from_slice(&vkey).unwrap());
        let key = key.unwrap();
        for leaves in [vec![leaf], vec![Fr::from(99), leaf, Fr::from(100)]] {
            let trees = [1u8, 2].map(|id| MerkleTree::new(&id.into(), TREE_DEPTH, &leaves));
            assert_ne!(trees[0].root(), trees[1].root());
            for (tree, id, other) in [(&trees[0], 1u8, "2"), (&trees[1], 2, "1")] {
                let error = build_envelope_with_tree(&group_input(leaf, other), tree)
                    .err()
                    .expect("a tree for another group must be rejected");
                assert!(error.contains("zero value"), "{error}");
                assert!(
                    error.contains(&format!("rln_identifier {other}")),
                    "{error}"
                );

                let built =
                    build_envelope_with_tree(&group_input(leaf, &id.to_string()), tree).unwrap();
                let signals = ["y", "root", "nullifier", "x", "externalNullifier"]
                    .map(|k| parse_fr(built.public_signals[k].as_str().unwrap()).unwrap());
                assert_eq!(signals[1], tree.root());
                assert_eq!(signals[4], external_nullifier(7, &id.into()));
                let proof = crate::verify::parse_proof(&built.proof).unwrap();
                assert!(crate::verify::verify(&key, &proof, &signals).unwrap());
            }
        }
    }

    #[test]
    fn group_mismatch_and_bad_identifier_are_reported_before_membership() {
        let leaf = crate::tree::rate_commitment(Fr::from(111), 8);
        let empty = MerkleTree::new(&1u8.into(), TREE_DEPTH, &[]);
        for (id, expected) in [
            ("1", "member_leaf not present"),
            ("2", "zero value"),
            ("0", "zero value"),
            ("", "rln_identifier must be a canonical decimal integer"),
            ("0x1", "rln_identifier must be a canonical decimal integer"),
            ("+1", "rln_identifier must be a canonical decimal integer"),
            ("1_0", "rln_identifier must be a canonical decimal integer"),
            ("01", "rln_identifier must be a canonical decimal integer"),
            ("00", "rln_identifier must be a canonical decimal integer"),
            (" 1", "rln_identifier must be a canonical decimal integer"),
        ] {
            let error = build_envelope_with_tree(&group_input(leaf, id), &empty)
                .err()
                .unwrap();
            assert!(error.contains(expected), "{id:?}: {error}");
        }
    }

    #[test]
    fn identifier_is_bounded_by_the_field_modulus() {
        let leaf = crate::tree::rate_commitment(Fr::from(111), 8);
        let modulus: BigUint = Fr::MODULUS.into();
        for id in [BigUint::from(0u8), &modulus - 1u8] {
            let tree = MerkleTree::new(&id, TREE_DEPTH, &[leaf]);
            let input = group_input(leaf, &id.to_string());
            let built = build_envelope_with_tree(&input, &tree).unwrap();
            assert_eq!(built.rln_identifier, id.to_string());
            assert_eq!(
                built.external_nullifier,
                fr_to_dec(&external_nullifier(7, &id))
            );
        }

        // 1 + 2^256 has group 1's zero value but another external nullifier.
        let wrapped = (BigUint::from(1u8) << 256u32) + 1u8;
        let group_one = MerkleTree::new(&1u8.into(), TREE_DEPTH, &[leaf]);
        assert_eq!(MerkleTree::zero_value_for(&wrapped), group_one.zero_value());
        assert_ne!(
            external_nullifier(7, &wrapped),
            external_nullifier(7, &1u8.into())
        );
        // The modulus has its own zero value but group 0's external nullifier.
        assert_eq!(
            external_nullifier(7, &modulus),
            external_nullifier(7, &0u8.into())
        );
        let group_modulus = MerkleTree::new(&modulus, TREE_DEPTH, &[leaf]);
        for (id, tree) in [(&wrapped, &group_one), (&modulus, &group_modulus)] {
            let mut input = group_input(leaf, &id.to_string());
            input.members = vec![fr_to_dec(&leaf)];
            let (siblings, path) = tree.create_proof(0);
            for result in [
                build_envelope_with_tree(&input, tree),
                build_envelope_with_proof(&input, tree.root(), &siblings, &path),
                build_envelope(&input),
            ] {
                let error = result.err().expect("an out-of-field id must be rejected");
                assert!(
                    error.starts_with("rln_identifier: ") && error.contains("not below"),
                    "{id}: {error}"
                );
            }
        }
    }

    #[cfg(feature = "embedded-artifacts")]
    #[test]
    fn custom_artifact_bytes_select_the_wasmer_fallback() {
        let bytes = embedded_bytes();
        assert!(!native_artifacts(&artifact_digests(
            &[],
            bytes.zkey,
            bytes.vkey
        )));
        assert!(!native_artifacts(&artifact_digests(
            bytes.wasm,
            &[],
            bytes.vkey
        )));
        // Same valid key, different bytes. No semantic JSON comparison is
        // sufficient to opt an artifact set into native execution.
        let mut vkey = bytes.vkey.to_vec();
        vkey.push(b'\n');
        let digests = artifact_digests(bytes.wasm, bytes.zkey, &vkey);
        let custom = ResidentProver::parse(bytes.wasm, bytes.zkey, &vkey, &digests).unwrap();
        assert!(!custom.uses_native_witness());
        let input = Inputs {
            identity_secret: Fr::from(111),
            user_message_limit: 8,
            message_id: 7,
            siblings: &[Fr::from(17); TREE_DEPTH],
            path_indices: &[1; TREE_DEPTH],
            x: Fr::from(9),
            external_nullifier: Fr::from(11),
        };
        let wasm = custom.fallback_wasm.as_deref().unwrap();
        assert!(wasmer_witness(&input, wasm).unwrap() == input.calculate().unwrap());
    }
}

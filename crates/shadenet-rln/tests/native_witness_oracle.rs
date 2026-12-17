#![cfg(feature = "embedded-artifacts")]
//! Independent Wasmer, R1CS, and verifier oracles for the pinned PSE circuit.
use ark_bn254::{Bn254, Fr};
use ark_circom::{read_zkey, CircomReduction, WitnessCalculator};
use ark_ff::{Field, PrimeField};
use ark_groth16::Groth16;
use ark_relations::r1cs::{ConstraintMatrices, Matrix};
use ark_std::{
    rand::{rngs::StdRng, Rng, SeedableRng},
    UniformRand,
};
use num_bigint::{BigInt, BigUint};
use shadenet_rln::{
    native_witness::{Inputs, WIRES},
    prover::{build_envelope_with_tree, embedded_bytes, EnvelopeInput, ResidentProver},
    tree::{external_nullifier, fr_to_dec, parse_fr, rate_commitment, MerkleTree, TREE_DEPTH},
    verify::{parse_proof, verify, VerifyingKey},
};
use std::{
    io::{Cursor, Read, Write},
    process::{Command, Stdio},
    sync::Arc,
};
use wasmer::{Module, Store};

// snarkjs omits C from the zkey. Never substitute A(w)*B(w) for C(w) in
// this check: that would accept any witness. See extract_c.py for the
// independent PSE R1CS source, digest and reproducible fixture encoding.
fn c_matrix() -> Matrix<Fr> {
    let data = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(
        include_bytes!("rln-c.zlib"),
        1024 * 1024,
    )
    .unwrap();
    assert_eq!(
        shadenet_rln::artifacts::sha256_hex(&data),
        "3404162c1dd921346b6a54caa88dc20f8569e9ab13c341ab778cfd8367fdc267"
    );
    let mut bytes = &data[..];
    fn short(bytes: &mut &[u8]) -> usize {
        let mut value = [0; 2];
        bytes.read_exact(&mut value).unwrap();
        u16::from_le_bytes(value) as usize
    }
    let count = short(&mut bytes);
    assert_eq!(count, 916);
    let dictionary: Vec<_> = (0..count)
        .map(|_| {
            let mut value = [0; 32];
            bytes.read_exact(&mut value).unwrap();
            Fr::from_le_bytes_mod_order(&value)
        })
        .collect();
    let indices: Vec<Vec<_>> = (0..5820)
        .map(|_| (0..short(&mut bytes)).map(|_| short(&mut bytes)).collect())
        .collect();
    let rows: Matrix<Fr> = indices
        .into_iter()
        .map(|row| {
            row.into_iter()
                .map(|wire| (dictionary[short(&mut bytes)], wire))
                .collect()
        })
        .collect();
    assert_eq!(rows.len(), 5820);
    assert!(bytes.is_empty());
    rows
}

fn unsatisfied(m: &ConstraintMatrices<Fr>, w: &[Fr]) -> Option<usize> {
    let evaluate = |row: &[(Fr, usize)]| row.iter().map(|(c, j)| *c * w[*j]).sum::<Fr>();
    (0..m.num_constraints).find(|&i| evaluate(&m.a[i]) * evaluate(&m.b[i]) != evaluate(&m.c[i]))
}

fn reference(input: &Inputs<'_>, calculator: &mut WitnessCalculator, store: &mut Store) -> Vec<Fr> {
    fn integer(x: &Fr) -> BigInt {
        BigUint::from(*x).into()
    }
    let values: [(String, Vec<BigInt>); 7] = [
        (
            "identitySecret".into(),
            vec![integer(&input.identity_secret)],
        ),
        (
            "userMessageLimit".into(),
            vec![input.user_message_limit.into()],
        ),
        ("messageId".into(), vec![input.message_id.into()]),
        (
            "pathElements".into(),
            input.siblings.iter().map(integer).collect(),
        ),
        (
            "identityPathIndex".into(),
            input
                .path_indices
                .iter()
                .copied()
                .map(BigInt::from)
                .collect(),
        ),
        ("x".into(), vec![integer(&input.x)]),
        (
            "externalNullifier".into(),
            vec![integer(&input.external_nullifier)],
        ),
    ];
    calculator
        .calculate_witness_element(store, values, true)
        .unwrap()
}

#[test]
fn all_wires_and_constraints_match_and_a_mutant_fails() {
    shadenet_rln::prover::ensure_probestack_linked();
    let bytes = embedded_bytes();
    let (pk, mut matrices) = read_zkey(&mut Cursor::new(bytes.zkey)).unwrap();
    assert_eq!(matrices.num_instance_variables, 6);
    // ark-circom counts the constant wire here as well as in the instance.
    assert_eq!(matrices.num_witness_variables, 5839);
    assert_eq!(matrices.num_constraints, 5820);
    assert!(matrices.c.is_empty());
    matrices.c = c_matrix();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _guard = runtime.enter();
    let mut store = Store::default();
    let module = Module::from_binary(&store, bytes.wasm).unwrap();
    let mut calculator = WitnessCalculator::from_module(&mut store, module).unwrap();
    let mut rng = StdRng::seed_from_u64(0x2016_5844);
    let group = BigUint::from(1u8);
    let leaves: Vec<_> = (0..1024).map(|_| Fr::rand(&mut rng)).collect();
    let mut tree = MerkleTree::new(&group, TREE_DEPTH, &leaves);
    let mut w = vec![];
    for case in 0..34 {
        let index = match case {
            0 => 0,
            1 => 1023,
            _ => rng.gen_range(0..1024),
        };
        let limit = match case {
            0 => 1,
            1 => 65535,
            _ => rng.gen_range(1..=65535),
        };
        let message = if case % 3 == 1 {
            limit - 1
        } else {
            rng.gen_range(0..limit)
        };
        let edge = match case {
            2 => Some(Fr::from(0)),
            3 => Some(-Fr::ONE),
            _ => None,
        };
        let secret = edge.unwrap_or_else(|| Fr::rand(&mut rng));
        let leaf = rate_commitment(secret, limit);
        tree.update(index, leaf);
        let (mut siblings, mut path_indices) = tree.create_proof(index);
        let root = if let Some(value) = edge {
            siblings.fill(value);
            path_indices.fill(1);
            siblings.iter().fold(leaf, |node, &left| {
                shadenet_rln::tree::poseidon2(left, node)
            })
        } else {
            tree.root()
        };
        let signal = format!("example.com:443:{}", rng.gen::<u128>());
        let input = Inputs {
            identity_secret: secret,
            user_message_limit: limit,
            message_id: message,
            siblings: &siblings,
            path_indices: &path_indices,
            x: edge.unwrap_or_else(|| {
                parse_fr(&shadenet_proto::calculate_signal_hash(&signal)).unwrap()
            }),
            external_nullifier: edge.unwrap_or_else(|| external_nullifier(rng.gen(), &group)),
        };
        w = input.calculate().unwrap();
        let expected = reference(&input, &mut calculator, &mut store);
        assert_eq!(w.len(), WIRES);
        assert_eq!(expected.len(), WIRES);
        for i in 0..WIRES {
            assert!(w[i] == expected[i], "case {case}: wire {i} differs");
        }
        assert_eq!(w[2], root);
        assert_eq!(unsatisfied(&matrices, &w), None, "case {case}");
    }
    // Alter just the first Merkle S-box square, leaving all public inputs intact.
    w[190] += Fr::ONE;
    assert_eq!(unsatisfied(&matrices, &w), Some(61));
    let bad = Groth16::<Bn254, CircomReduction>::create_proof_with_reduction_and_matrices(
        &pk,
        Fr::rand(&mut rng),
        Fr::rand(&mut rng),
        &matrices,
        6,
        5820,
        &w,
    )
    .unwrap();
    let key = VerifyingKey::parse(&serde_json::from_slice(bytes.vkey).unwrap()).unwrap();
    assert!(!verify(&key, &bad, &w[1..6]).unwrap());
}

#[test]
fn resident_reuses_keys_and_native_envelope_cross_verifies() {
    for dir in [
        None,
        Some(concat!(env!("CARGO_MANIFEST_DIR"), "/../../circuits/rln")),
    ] {
        let prover = ResidentProver::load(dir).unwrap();
        assert!(prover.uses_native_witness());
        assert!(Arc::ptr_eq(&prover, &ResidentProver::load(dir).unwrap()));
    }
    let (tree, input) = member_fixture();
    let built = build_envelope_with_tree(&input, &tree).unwrap();
    let key = VerifyingKey::parse(&serde_json::from_slice(embedded_bytes().vkey).unwrap()).unwrap();
    let proof = parse_proof(&built.proof).unwrap();
    let signals = ["y", "root", "nullifier", "x", "externalNullifier"]
        .map(|k| parse_fr(built.public_signals[k].as_str().unwrap()).unwrap());
    assert_eq!(signals[1], tree.root());
    assert!(verify(&key, &proof, &signals).unwrap());
    let (siblings, indices) = tree.create_proof(1);
    let prover = ResidentProver::load(None).unwrap();
    assert!(prover
        .prove_with_merkle_proof(&input, tree.root() + Fr::ONE, &siblings, &indices)
        .is_err());
    assert!(prover
        .prove_with_merkle_proof(&input, tree.root(), &siblings, &indices[1..])
        .is_err());
    // Rust-only checkouts need no npm installation. Set SHADENET_RLN_JS=1
    // to make absence of Node or the locked dependencies a hard failure.
    if !std::path::Path::new("../../node_modules/rlnjs").is_dir() {
        if std::env::var("SHADENET_RLN_JS").ok().as_deref() == Some("1") {
            panic!("SHADENET_RLN_JS=1 requires rlnjs: run npm ci before cargo test");
        }
        eprintln!("JS cross-check skipped: run npm ci or set SHADENET_RLN_JS=1");
        return;
    }
    let envelope = serde_json::json!({"v":4,"artifact":shadenet_proto::artifact_id_of("rln",embedded_bytes().vkey),"target":built.target,"nonce":built.nonce,
        "proof":{"snarkProof":{"proof":built.proof,"publicSignals":built.public_signals},"epoch":built.epoch,"rlnIdentifier":built.rln_identifier},
        "nullifier":built.nullifier,"externalNullifier":built.external_nullifier,
        "share":{"x":built.share_x,"y":built.share_y}});
    let mut child = Command::new("node")
        .arg("tests/native_witness_verify.mjs")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(envelope.to_string().as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());
}

#[test]
fn invalid_slot_limit_or_path_fails_before_assignment() {
    let mut input = Inputs {
        identity_secret: Fr::from(11),
        user_message_limit: 8,
        message_id: 8,
        siblings: &[Fr::ONE; TREE_DEPTH],
        path_indices: &[0; TREE_DEPTH],
        x: Fr::ONE,
        external_nullifier: Fr::ONE,
    };
    assert!(input.calculate().is_err());
    input.message_id = 0;
    for limit in [0, 65536, u64::MAX] {
        input.user_message_limit = limit;
        assert!(input.calculate().is_err());
    }
    input.user_message_limit = 1;
    input.path_indices = &[2; TREE_DEPTH];
    assert!(input.calculate().is_err());
}

fn member_fixture() -> (MerkleTree, EnvelopeInput) {
    let leaf = rate_commitment(Fr::from(111), 8);
    let tree = MerkleTree::new(&1u8.into(), TREE_DEPTH, &[Fr::from(99), leaf]);
    let input = EnvelopeInput {
        identity_secret: "111".into(),
        member_leaf: fr_to_dec(&leaf),
        members: vec![],
        target: "example.com:443".into(),
        nonce: "00112233445566778899aabbccddeeff".into(),
        signal: None,
        epoch: 7,
        rln_identifier: "1".into(),
        user_message_limit: 8,
        message_id: 7,
        circuits_dir: None,
    };
    (tree, input)
}

#[test]
fn concurrent_disk_loads_share_a_prover_and_prove() {
    let (tree, input) = member_fixture();
    let (siblings, indices) = tree.create_proof(1);
    let start = std::sync::Barrier::new(2);
    let prove = || {
        start.wait();
        let prover = ResidentProver::load(Some("../../circuits/rln")).unwrap();
        prover
            .prove_with_merkle_proof(&input, tree.root(), &siblings, &indices)
            .unwrap();
        prover
    };
    std::thread::scope(|scope| {
        let other = scope.spawn(prove);
        assert!(Arc::ptr_eq(&prove(), &other.join().unwrap()));
    });
}

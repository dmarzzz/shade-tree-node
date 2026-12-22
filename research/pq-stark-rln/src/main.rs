//! Benchmark: `cargo run --release [-- iterations [groth16|compact|proven]]`. Prints Markdown.
//! Naming one system runs it alone, which is what makes the peak-memory line meaningful.
//!
//! Every timed proof is also verified. Prove times include witness generation on both sides.

use std::fs;
use std::time::Instant;

use pq_stark_rln::rln::{external_nullifier, Identity, Tree, Withdrawal};
use pq_stark_rln::stark::{Ext5, Params, Security, System};

/// Stream bytes one Tor relay cell carries, and its size on the wire.
const CELL_PAYLOAD: usize = 498;
const CELL_WIRE: usize = 514;
const MEMBERS: usize = 8;
const LIMIT: u32 = 8;

#[derive(Default)]
struct Row {
    name: String,
    prove_ms: Vec<f64>,
    verify_ms: Vec<f64>,
    sizes: Vec<usize>,
    security: String,
}

fn timed<T>(into: &mut Vec<f64>, f: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let out = f();
    into.push(start.elapsed().as_secs_f64() * 1e3);
    out
}

fn quantile(samples: &[f64], q: f64) -> f64 {
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = (q * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

fn bits(s: Security) -> String {
    format!("{} / {}", s.conjectured, s.proven)
}

fn stark(name: &str, params: Params, iterations: usize) -> [Row; 2] {
    let mut rng = rand::rng();
    let ids: Vec<_> = (0..MEMBERS)
        .map(|_| Identity::random(&mut rng, LIMIT))
        .collect();
    let tree = Tree::new(ids.iter().map(Identity::leaf).collect());
    let (id, path) = (&ids[3], tree.path(3));
    let epoch = external_nullifier(29_000_000, 1);
    let system = System::<Ext5>::new(params);

    let mut admission = Row {
        name: format!("STARK {name}, admission"),
        security: bits(system.admission_security()),
        ..Row::default()
    };
    for i in 0..=iterations {
        let slot = i as u32 % LIMIT;
        let s = id.admission(tree.root(), epoch, slot, &i.to_be_bytes());
        let prove = || system.prove_admission(id, &path, slot, &s).expect("prove");
        let proof = timed(&mut admission.prove_ms, prove);
        let verify = || system.verify_admission(&proof, &s);
        timed(&mut admission.verify_ms, verify).expect("verify");
        admission.sizes.push(proof.len());
    }

    let mut withdrawal = Row {
        name: format!("STARK {name}, withdrawal"),
        security: bits(system.withdrawal_security()),
        ..Row::default()
    };
    for i in 0..=iterations {
        let s = Withdrawal {
            leaf: id.leaf(),
            limit: LIMIT,
            context: [i as u8; 32],
        };
        let prove = || system.prove_withdrawal(id, &s).expect("prove");
        let proof = timed(&mut withdrawal.prove_ms, prove);
        let verify = || system.verify_withdrawal(&proof, &s);
        timed(&mut withdrawal.verify_ms, verify).expect("verify");
        withdrawal.sizes.push(proof.len());
    }
    [admission, withdrawal]
}

/// Peak resident memory of this process so far (Linux only).
fn peak_rss() -> String {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let peak = status.lines().find_map(|l| l.strip_prefix("VmHWM:"));
    peak.map_or("unknown".into(), |v| v.trim().to_string())
}

/// The repo's own artifacts, prover and verifier.
#[cfg(feature = "groth16-baseline")]
mod groth16 {
    use std::collections::HashMap;
    use std::fs::{self, File};
    use std::io::BufReader;

    use ark_bn254::{Bn254, Fr};
    use ark_circom::{read_zkey, CircomReduction, WitnessCalculator};
    use ark_groth16::{Groth16, Proof};
    use ark_serialize::CanonicalSerialize;
    use ark_std::UniformRand;
    use num_bigint::{BigInt, BigUint};
    use shadenet_rln::prover::{build_envelope, EnvelopeInput};
    use shadenet_rln::tree::{external_nullifier, fr_to_dec, parse_fr, MerkleTree};
    use shadenet_rln::verify::{verify, VerifyingKey};
    use shadenet_rln::withdraw::{build_withdraw_proof, WithdrawProofInput};
    use wasmer::{Module, Store};

    use super::{timed, Row, LIMIT, MEMBERS};

    const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../circuits/rln");
    const SECURITY: &str = "none claimed (EF, 2026-12-06)";

    fn int(f: &Fr) -> BigInt {
        fr_to_dec(f).parse().expect("decimal")
    }

    /// One circuit with its keys loaded once: witness, then proof, then the shipping verifier.
    fn warm(
        name: &str,
        artifact: &str,
        vkey: &str,
        publics: usize,
        inputs: &HashMap<String, Vec<BigInt>>,
        iterations: usize,
    ) -> Row {
        let mut row = Row {
            name: format!("Groth16, {name} (keys loaded)"),
            security: SECURITY.into(),
            ..Row::default()
        };
        let runtime = tokio::runtime::Runtime::new().expect("tokio");
        let _guard = runtime.enter();
        let zkey = File::open(format!("{DIR}/{artifact}_final.zkey")).expect("zkey");
        let (pk, matrices) = read_zkey(&mut BufReader::new(zkey)).expect("zkey");
        let vkey = fs::read(format!("{DIR}/{vkey}")).expect("vkey");
        let vkey = serde_json::from_slice(&vkey).expect("vkey");
        let vkey = VerifyingKey::parse(&vkey).expect("vkey");
        let mut store = Store::default();
        let module = Module::from_file(&store, format!("{DIR}/{artifact}.wasm")).expect("wasm");
        let mut calculator = WitnessCalculator::from_module(&mut store, module).expect("wasm");
        let mut rng = ark_std::rand::thread_rng();
        for _ in 0..=iterations {
            let (proof, witness): (Proof<Bn254>, Vec<Fr>) = timed(&mut row.prove_ms, || {
                let witness = calculator
                    .calculate_witness_element::<Fr, _>(&mut store, inputs.clone(), false)
                    .expect("witness");
                let proof =
                    Groth16::<Bn254, CircomReduction>::create_proof_with_reduction_and_matrices(
                        &pk,
                        Fr::rand(&mut rng),
                        Fr::rand(&mut rng),
                        &matrices,
                        matrices.num_instance_variables,
                        matrices.num_constraints,
                        &witness,
                    )
                    .expect("proof");
                (proof, witness)
            });
            let check = || verify(&vkey, &proof, &witness[1..=publics]);
            assert!(timed(&mut row.verify_ms, check).expect("verify"));
            row.sizes.push(proof.compressed_size());
        }
        row
    }

    /// Returns the rows and the JSON size of the proof object the current envelope carries.
    pub fn run(iterations: usize) -> (Vec<Row>, usize) {
        let ids: Vec<_> = (1..=MEMBERS)
            .map(|i| {
                let secret = (i * 1_000_003).to_string();
                shadenet_rln::identity::derive_identity(&secret, u64::from(LIMIT)).expect("id")
            })
            .collect();
        let id = &ids[3];
        let input = EnvelopeInput {
            identity_secret: id.identity_secret.clone(),
            member_leaf: id.leaf.clone(),
            members: ids.iter().map(|i| i.leaf.clone()).collect(),
            target: "example.com:443".into(),
            nonce: "00".repeat(16),
            signal: None,
            epoch: 29_000_000,
            rln_identifier: "1".into(),
            user_message_limit: u64::from(LIMIT),
            message_id: 3,
            circuits_dir: Some(DIR.into()),
        };

        // As shipped: every call re-reads the zkey, recompiles the wasm and self-verifies.
        let mut shipped = Row {
            name: "Groth16, admission (as shipped)".into(),
            security: SECURITY.into(),
            ..Row::default()
        };
        let mut wire = 0;
        for _ in 0..=iterations.min(10) {
            let built = timed(&mut shipped.prove_ms, || {
                build_envelope(&input).expect("prove")
            });
            wire = serde_json::json!({
                "proof": built.proof,
                "publicSignals": built.public_signals,
            })
            .to_string()
            .len();
            shipped.sizes.push(128);
        }
        let mut shipped_withdrawal = Row {
            name: "Groth16, withdrawal (as shipped)".into(),
            security: SECURITY.into(),
            ..Row::default()
        };
        for _ in 0..=iterations.min(10) {
            let input = WithdrawProofInput {
                identity_secret: id.identity_secret.clone(),
                context: [7; 32],
                circuits_dir: Some(DIR.into()),
            };
            let prove = || build_withdraw_proof(&input).expect("prove");
            let built = timed(&mut shipped_withdrawal.prove_ms, prove);
            // abi.encode(a, b, c, identityCommitment), as the contract receives it.
            shipped_withdrawal.sizes.push(built.proof_bytes.len());
        }

        let group = BigUint::from(1u8);
        let leaves: Vec<Fr> = ids
            .iter()
            .map(|i| parse_fr(&i.leaf).expect("leaf"))
            .collect();
        let (siblings, bits) = MerkleTree::new(&group, 20, &leaves).create_proof(3);
        let secret: BigInt = id.identity_secret.parse().expect("decimal");
        let admission = HashMap::from([
            ("identitySecret".to_string(), vec![secret.clone()]),
            ("userMessageLimit".to_string(), vec![BigInt::from(LIMIT)]),
            ("messageId".to_string(), vec![BigInt::from(3)]),
            (
                "pathElements".to_string(),
                siblings.iter().map(int).collect(),
            ),
            (
                "identityPathIndex".to_string(),
                bits.iter().map(|b| BigInt::from(*b)).collect(),
            ),
            ("x".to_string(), vec![BigInt::from(123_456_789)]),
            (
                "externalNullifier".to_string(),
                vec![int(&external_nullifier(29_000_000, &group))],
            ),
        ]);
        let withdrawal = HashMap::from([
            ("identitySecret".to_string(), vec![secret]),
            ("address".to_string(), vec![BigInt::from(7)]),
        ]);
        let rows = vec![
            shipped,
            warm(
                "admission",
                "rln",
                "verification_key.json",
                5,
                &admission,
                iterations,
            ),
            shipped_withdrawal,
            warm(
                "withdrawal",
                "withdraw",
                "withdraw_verification_key.json",
                2,
                &withdrawal,
                iterations,
            ),
        ];
        (rows, wire)
    }
}

fn print(rows: &[Row]) {
    println!("| system | prove first | prove min | prove p50 | prove p95 | verify p50 | verify p95 | proof bytes, mean (min to max) | security bits, conjectured / proven |");
    println!("|---|---|---|---|---|---|---|---|---|");
    for r in rows {
        // The first sample is reported alone and left out of the quantiles.
        let verify = |q| match r.verify_ms.get(1..) {
            Some(v) if !v.is_empty() => format!("{:.2} ms", quantile(v, q)),
            _ => "in prove".into(),
        };
        println!(
            "| {} | {:.0} ms | {:.1} ms | {:.1} ms | {:.1} ms | {} | {} | {} ({} to {}) | {} |",
            r.name,
            r.prove_ms[0],
            quantile(&r.prove_ms[1..], 0.0),
            quantile(&r.prove_ms[1..], 0.5),
            quantile(&r.prove_ms[1..], 0.95),
            verify(0.5),
            verify(0.95),
            r.sizes.iter().sum::<usize>() / r.sizes.len(),
            r.sizes.iter().min().expect("samples"),
            r.sizes.iter().max().expect("samples"),
            r.security,
        );
    }
}

fn print_wire(name: &str, bytes: usize) {
    let cells = bytes.div_ceil(CELL_PAYLOAD);
    println!("| {name} | {bytes} | {cells} | {} |", cells * CELL_WIRE);
}

fn main() {
    let iterations: usize = std::env::args()
        .nth(1)
        .map_or(30, |n| n.parse().expect("iterations must be a number"));
    assert!(iterations > 0, "iterations must be at least 1");
    let only = std::env::args().nth(2);
    let runs = |system: &str| only.as_deref().is_none_or(|only| only == system);

    let cpu = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let cpu = cpu.lines().find_map(|l| l.strip_prefix("model name"));
    println!(
        "cpu{} | threads {} | RAYON_NUM_THREADS {} | load {} | samples {iterations}\n",
        cpu.unwrap_or(": unknown"),
        std::thread::available_parallelism().map_or(0, usize::from),
        std::env::var("RAYON_NUM_THREADS").unwrap_or("unset".into()),
        fs::read_to_string("/proc/loadavg")
            .unwrap_or_default()
            .trim(),
    );

    let mut rows = Vec::new();
    let mut wire = Vec::new();
    #[cfg(feature = "groth16-baseline")]
    if runs("groth16") {
        let (baseline, json) = groth16::run(iterations);
        rows.extend(baseline);
        wire.push(("Groth16 admission, JSON as today".to_string(), json));
    }
    for (name, params) in [("COMPACT", Params::COMPACT), ("PROVEN", Params::PROVEN)] {
        if !runs(&name.to_lowercase()) {
            continue;
        }
        let [admission, withdrawal] = stark(name, params, iterations);
        let largest = *admission.sizes.iter().max().expect("samples");
        wire.push((format!("STARK {name} admission, raw"), largest));
        wire.push((
            format!("STARK {name} admission, base64"),
            largest.div_ceil(3) * 4,
        ));
        rows.extend([admission, withdrawal]);
    }
    print(&rows);

    println!("\n| proof on the wire (largest seen) | bytes | Tor cells | cell bytes |");
    println!("|---|---|---|---|");
    for (name, bytes) in wire {
        print_wire(&name, bytes);
    }
    println!("\npeak RSS of the whole process: {}", peak_rss());
}

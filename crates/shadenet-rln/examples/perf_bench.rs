//! Offline release benchmarks. Only the final metrics object goes to stdout.
//! cargo run --release -p shadenet-rln --features prove,embedded-artifacts --example perf_bench

// Keep `cargo test` and `--all-targets` usable without the optional prover.
#[cfg(not(feature = "embedded-artifacts"))]
fn main() {
    eprintln!("perf_bench requires --features prove,embedded-artifacts");
    std::process::exit(2);
}

#[cfg(feature = "embedded-artifacts")]
fn main() {
    suite::run();
}

#[cfg(feature = "embedded-artifacts")]
mod suite {
    use ark_bn254::Fr;
    use num_bigint::BigUint;
    use serde_json::{json, Map, Value};
    use shadenet_proto::{calculate_signal_hash, request_signal, session};
    use shadenet_rln::{
        artifacts,
        prover::{build_envelope, embedded_bytes, EnvelopeInput},
        replay,
        tree::{
            fr_to_dec, parse_fr, poseidon1, poseidon2, rate_commitment, MerkleTree, TREE_DEPTH,
        },
        verify::{parse_proof, verify, VerifyingKey},
    };
    use std::hint::black_box;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    const TARGET: &str = "example.org:443";
    const NONCE: &str = "0123456789abcdef0123456789abcdef";
    type Metrics = Map<String, Value>;

    // Return the last result so verification can reuse a real proof. Destruction of
    // the previous result and collection of statistics are outside the timer.
    fn measure<T>(
        metrics: &mut Metrics,
        name: &str,
        warmup: usize,
        n: usize,
        mut op: impl FnMut() -> T,
    ) -> T {
        for _ in 0..warmup {
            black_box(op());
        }
        let mut times = Vec::with_capacity(n);
        let mut last = None;
        for _ in 0..n {
            let start = Instant::now();
            let result = black_box(op());
            let elapsed = start.elapsed();
            times.push(elapsed.as_nanos() as f64 / 1000.0);
            last = Some(result);
        }
        times.sort_unstable_by(f64::total_cmp);
        let mean = times.iter().sum::<f64>() / n as f64;
        let stats = json!({
            "iterations": n, "warmup": warmup, "min_us": times[0],
            "median_us": (times[(n - 1) / 2] + times[n / 2]) / 2.0,
            "p95_us": times[(95 * n).div_ceil(100) - 1],
            "mean_us": mean, "ops_per_sec": 1_000_000.0 / mean,
        });
        assert!(metrics.insert(name.to_owned(), stats).is_none());
        last.unwrap()
    }

    // Deterministic full-width synthetic field elements. No hashing in fixture setup.
    fn member(i: usize) -> BigUint {
        (BigUint::from(1u8) << 248) + i
    }

    fn envelopes(metrics: &mut Metrics, size: usize) {
        let leaf = fr_to_dec(&rate_commitment(Fr::from(42u64), 100));
        let mut members: Vec<_> = (0..size).map(|i| member(i).to_string()).collect();
        members[size / 2] = leaf.clone();
        let input = EnvelopeInput {
            identity_secret: "42".into(),
            member_leaf: leaf,
            members,
            target: TARGET.into(),
            nonce: NONCE.into(),
            signal: None,
            epoch: 12345,
            rln_identifier: "1".into(),
            user_message_limit: 100,
            message_id: 0,
            circuits_dir: None,
        };
        let prove = || build_envelope(black_box(&input)).expect("build and self-verify");
        let cold = measure(metrics, &format!("build_envelope.cold.{size}"), 0, 1, prove);
        let warm = measure(metrics, &format!("build_envelope.warm.{size}"), 0, 5, prove);
        assert_eq!(cold.public_signals, warm.public_signals);
        if size == 1024 {
            let json = serde_json::from_slice(embedded_bytes().vkey).unwrap();
            let vk = measure(metrics, "verifying_key.parse", 3, 50, || {
                VerifyingKey::parse(black_box(&json)).unwrap()
            });
            let proof = parse_proof(&warm.proof).unwrap();
            let fields = ["y", "root", "nullifier", "x", "externalNullifier"]
                .map(|k| parse_fr(warm.public_signals[k].as_str().unwrap()).unwrap());
            measure(metrics, "verify", 3, 50, || {
                assert!(verify(black_box(&vk), black_box(&proof), black_box(&fields)).unwrap());
            });
        }
    }

    fn trees(metrics: &mut Metrics) {
        let id = BigUint::from(1u8);
        let leaves: Vec<_> = (0..4096).map(|i| Fr::from(member(i))).collect();
        measure(metrics, "poseidon1", 100, 10_000, || {
            poseidon1(black_box(leaves[0]))
        });
        measure(metrics, "poseidon2", 100, 10_000, || {
            poseidon2(black_box(leaves[0]), black_box(leaves[1]))
        });
        for n in [64, 1024, 4096] {
            let mut tree = measure(metrics, &format!("merkle.new.{n}"), 1, 10, || {
                MerkleTree::new(black_box(&id), TREE_DEPTH, black_box(&leaves[..n]))
            });
            if n == 4096 {
                let (path, _) = measure(metrics, "merkle.create_proof.4096", 100, 10_000, || {
                    black_box(&tree).create_proof(black_box(n / 2))
                });
                assert_eq!(path.len(), TREE_DEPTH);
            }
            if n >= 1024 {
                // Each call zeroes a different live leaf; tree length stays fixed.
                let mut index = n / 2;
                measure(metrics, &format!("merkle.remove.{n}"), 1, 10, || {
                    black_box(&mut tree).remove(black_box(index));
                    index += 1;
                });
                assert_eq!(tree.leaf(index - 1), tree.zero_value());
                black_box(tree);
            }
        }
    }

    fn protocol(metrics: &mut Metrics) {
        let signal = measure(metrics, "request_signal", 100, 10_000, || {
            request_signal(black_box(TARGET), black_box(NONCE))
        });
        measure(metrics, "calculate_signal_hash", 100, 10_000, || {
            calculate_signal_hash(black_box(&signal))
        });
        let commitments: Vec<_> = (0..6)
            .map(|i| session::ticket_commitment(i, &[i as u8; 32]))
            .collect();
        let digest = measure(metrics, "ticket_book_digest.6", 100, 10_000, || {
            session::ticket_book_digest(black_box(&commitments)).unwrap()
        });
        measure(metrics, "spend_digest", 100, 10_000, || {
            session::spend_digest(black_box(&digest), 2, black_box(TARGET), black_box(NONCE))
                .unwrap()
        });
    }

    pub fn run() {
        artifacts::verify_embedded().expect("embedded artifacts must match the lock");
        // Use distinct processes for each first prove. No process launch or disk
        // cache eviction in the timed region. The first prove warms the next five.
        if std::env::args().nth(1).as_deref() == Some("--small-tree") {
            let mut metrics = Metrics::new();
            envelopes(&mut metrics, 64);
            println!("{}", Value::Object(metrics));
            return;
        }
        let child = Command::new(std::env::current_exe().unwrap())
            .arg("--small-tree")
            .stderr(Stdio::inherit())
            .output()
            .unwrap();
        assert!(child.status.success());
        let mut metrics: Metrics = serde_json::from_slice(&child.stdout).unwrap();
        envelopes(&mut metrics, 1024);
        trees(&mut metrics);
        protocol(&mut metrics);
        for n in [1000, 10_000] {
            let logs: Vec<_> = (0..n).map(|i| json!({
                "blockNumber": format!("0x{:x}", i / 10), "logIndex": format!("0x{:x}", i % 10),
                "topics": [replay::REGISTERED[0], format!("0x{:064x}", member(i)), format!("0x{i:064x}")],
            })).collect();
            let replayed = measure(
                &mut metrics,
                &format!("replay.reconstruct.{n}"),
                1,
                10,
                || replay::reconstruct(black_box(&logs), 1).unwrap(),
            );
            assert_eq!(replayed.live_count, n);
        }
        println!("{}", Value::Object(metrics));
    }
}

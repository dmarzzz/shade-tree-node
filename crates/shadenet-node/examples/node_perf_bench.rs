//! Offline component timings, not end-to-end node throughput. The actual
//! session::Books and verify::Verifier are crate-private.
//! cargo run --release -p shadenet-node --example node_perf_bench
//!
//! `--spent [--window-us N]` instead measures the real `SpentSet` (through the hidden `det`
//! re-export) on a file in the temporary directory: memory-only admission, admission plus the
//! write-before-ack group commit serially and with concurrent admitters, and journal recovery.
//! Its rows carry their own fields and are not part of the default report.

use ark_bn254::Fr;
use serde_json::{json, Value};
use shadenet_node::det::{Admission, Share, SpentSet};
use shadenet_node::{Config, ShadeNode};
use shadenet_proto::{self as proto, session};
use shadenet_rln::{
    prover::{build_envelope, embedded_bytes, EnvelopeInput},
    tree::{fr_to_dec, parse_fr, rate_commitment},
    verify::{parse_proof, verify, VerifyingKey},
};
use shadenet_service::{
    files,
    metrics::{Kind, Registry},
};
use std::hint::black_box;
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const NONCE: &str = "0123456789abcdef0123456789abcdef";
const TARGET: &str = "example.org:443";

// Match perf_bench's single-call clock, nearest-rank p95 and serial throughput.
fn measure<T>(metrics: &mut Value, name: &str, n: usize, mut op: impl FnMut() -> T) {
    let warmup = (n / 10).clamp(1, 100);
    for _ in 0..warmup {
        black_box(op());
    }
    let mut times = Vec::with_capacity(n);
    for _ in 0..n {
        let start = Instant::now();
        let result = black_box(op());
        let elapsed = start.elapsed();
        times.push(elapsed.as_nanos() as f64 / 1000.0);
        drop(result);
    }
    times.sort_unstable_by(f64::total_cmp);
    let mean = times.iter().sum::<f64>() / n as f64;
    assert!(metrics.get(name).is_none());
    metrics[name] = json!({
        "iterations": n, "warmup": warmup, "min_us": times[0],
        "median_us": (times[(n - 1) / 2] + times[n / 2]) / 2.0,
        "p95_us": times[(95 * n).div_ceil(100) - 1],
        "mean_us": mean, "ops_per_sec": 1_000_000.0 / mean,
    });
}

fn verification(metrics: &mut Value) {
    // Generate a valid fixture once using the node's existing test dependency.
    let leaf = fr_to_dec(&rate_commitment(Fr::from(42u64), 100));
    let built = build_envelope(&EnvelopeInput {
        identity_secret: "42".into(),
        member_leaf: leaf.clone(),
        members: vec![leaf],
        target: TARGET.into(),
        nonce: NONCE.into(),
        epoch: 12345,
        signal: None,
        rln_identifier: "1".into(),
        user_message_limit: 100,
        message_id: 0,
        circuits_dir: None,
    })
    .unwrap();
    let key = VerifyingKey::parse(&serde_json::from_slice(embedded_bytes().vkey).unwrap()).unwrap();
    let wire = serde_json::to_vec(&json!({
        "v": 4, "target": built.target, "nonce": built.nonce,
        "proof": {"epoch": built.epoch, "rlnIdentifier": built.rln_identifier,
                  "snarkProof": {"proof": built.proof, "publicSignals": built.public_signals}},
        "share": {"x": built.share_x, "y": built.share_y},
        "externalNullifier": built.external_nullifier, "nullifier": built.nullifier,
    }))
    .unwrap();
    measure(metrics, "node.parse_proof", 50, || {
        parse_proof(black_box(&built.proof)).unwrap()
    });
    // Public CPU components only. No root store, epoch policy, async queue or admission.
    measure(metrics, "node.decode_bind_verify", 50, || {
        let envelope: Value = serde_json::from_slice(black_box(&wire)).unwrap();
        let snark = &envelope["proof"]["snarkProof"];
        let signal = proto::request_signal(
            envelope["target"].as_str().unwrap(),
            envelope["nonce"].as_str().unwrap(),
        );
        assert_eq!(
            proto::calculate_signal_hash(&signal),
            snark["publicSignals"]["x"]
        );
        let inputs = ["y", "root", "nullifier", "x", "externalNullifier"]
            .map(|k| parse_fr(snark["publicSignals"][k].as_str().unwrap()).unwrap());
        let proof = parse_proof(&snark["proof"]).unwrap();
        assert!(verify(black_box(&key), &proof, &inputs).unwrap());
    });
}

fn protocol(metrics: &mut Value) {
    let seed = [7; 32];
    let onion = proto::pubkey_to_onion(&proto::ed25519_public_key(&seed));
    let secrets = std::array::from_fn::<_, 6, _>(|i| [i as u8; 32]);
    let book = session::build_ticket_book(&secrets).unwrap();
    let encoded = session::encode_ticket_secret(&secrets[2]);
    measure(metrics, "node.build_ticket_book.6", 10_000, || {
        session::build_ticket_book(black_box(&secrets)).unwrap()
    });
    measure(metrics, "node.session_signal_hash", 10_000, || {
        let signal = session::session_signal(
            black_box(&onion),
            "research-v2",
            NONCE,
            &book.ticket_book_digest,
        )
        .unwrap();
        proto::calculate_signal_hash(&signal)
    });
    measure(metrics, "node.ticket_check_digest", 10_000, || {
        let secret = session::decode_ticket_secret(black_box(&encoded)).unwrap();
        assert_eq!(session::ticket_commitment(2, &secret), book.commitments[2]);
        session::spend_digest(&book.ticket_book_digest, 2, TARGET, NONCE).unwrap()
    });
    let sign = || proto::sign_receipt(1, black_box(&onion), "12345", true, black_box(&seed));
    measure(metrics, "node.sign_receipt", 1000, sign);
    let receipt = proto::Receipt {
        v: 1,
        onion: onion.clone(),
        epoch: "12345".into(),
        ok: true,
        sig: Some(hex::encode(sign())),
    };
    measure(metrics, "node.verify_receipt", 1000, || {
        proto::verify_receipt(black_box(&receipt), Some(&onion), Some("12345"), 0).unwrap()
    });
}

fn service(metrics: &mut Value, dir: &Path) {
    let registry = Registry::new(
        "node",
        "1",
        "test",
        &[
            ("requests_total", Kind::Counter, "Requests"),
            ("verify_seconds", Kind::Histogram, "Verification time"),
        ],
    );
    measure(metrics, "service.counter", 10_000, || {
        registry.counter("requests_total", &[("result", "ok")])
    });
    measure(metrics, "service.observe", 10_000, || {
        registry.observe("verify_seconds", 0.007)
    });
    measure(metrics, "service.render", 1000, || registry.render());
    let file = dir.join("state.json");
    let page = [0u8; 4096];
    measure(metrics, "service.atomic_write.4096_bytes", 50, || {
        files::atomic_write(&file, black_box(&page)).unwrap()
    });

    // Model just the durable replacement of a pre-serialized v1 snapshot,
    // NOT SpentSet::flush, lock contention, serialization or a WAL append.
    for n in [1000, 10_000] {
        let mut entries = Vec::with_capacity(n);
        let mut envs = Vec::with_capacity(n);
        for i in 0..n {
            let nullifier = format!("1{i:075}");
            let x = format!("2{i:075}");
            let at = 1_700_000_000_000u64;
            entries.push(json!({"n": nullifier, "xs": [x], "first": {"x": x, "y": format!("3{i:075}")}, "slashed": false, "at": at}));
            envs.push((format!("{nullifier}|{x}|{NONCE}"), at));
        }
        let body =
            serde_json::to_vec(&json!({"version": 1, "entries": entries, "envs": envs})).unwrap();
        measure(metrics, &format!("node.snapshot_flush_sim.{n}"), 20, || {
            let mut tmp = tempfile::NamedTempFile::new_in(dir).unwrap();
            tmp.write_all(black_box(&body)).unwrap();
            tmp.as_file().sync_all().unwrap();
            tmp.persist(&file).unwrap();
            #[cfg(unix)]
            std::fs::File::open(dir).unwrap().sync_all().unwrap();
        });
        assert_eq!(std::fs::read(&file).unwrap(), body);
    }
}

fn percentile(sorted: &[f64], p: usize) -> f64 {
    sorted[(p * sorted.len()).div_ceil(100).max(1) - 1]
}

fn spent_set(dir: &Path) -> Arc<SpentSet> {
    // Long epochs: nothing expires while measuring.
    Arc::new(SpentSet::new(3600, Duration::from_secs(5), Some(dir.join("spent"))).unwrap())
}

/// Canonical-width decimal fields, as a verified proof carries them.
fn spent_share(i: u64) -> (String, Share) {
    (
        format!("1{i:075}"),
        Share {
            x: format!("2{i:075}"),
            y: format!("3{i:075}"),
        },
    )
}

fn spent(metrics: &mut Value, window: Duration) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let next = AtomicU64::new(0);
    let fresh = || {
        let (n, share) = spent_share(next.fetch_add(1, Ordering::Relaxed));
        (n, share)
    };

    let dir = tempfile::tempdir().unwrap();
    let set = spent_set(dir.path());
    measure(metrics, "node.spent.admit_mem", 20_000, || {
        let (n, share) = fresh();
        assert_eq!(set.admit(&n, share, Some(NONCE)), Admission::First);
    });
    drop(set);

    let dir = tempfile::tempdir().unwrap();
    let set = spent_set(dir.path());
    let before = set.journal_appends();
    measure(metrics, "node.spent.admit_commit.serial", 2000, || {
        let (n, share) = fresh();
        assert_eq!(set.admit(&n, share, Some(NONCE)), Admission::First);
        runtime.block_on(set.commit_with_window(window)).unwrap();
    });
    let row = &mut metrics["node.spent.admit_commit.serial"];
    let calls = row["iterations"].as_u64().unwrap() + row["warmup"].as_u64().unwrap();
    row["fsyncs_per_admission"] = json!((set.journal_appends() - before) as f64 / calls as f64);
    drop(set);

    for admitters in [1usize, 4, 16, 64, 128] {
        let dir = tempfile::tempdir().unwrap();
        let set = spent_set(dir.path());
        // About 4,000 admissions per configuration, at least 20 per admitter.
        let each = (4000 / admitters).max(20) as u64;
        let base = next.fetch_add(each * admitters as u64 + 1000, Ordering::Relaxed);
        let appends = set.journal_appends();
        let started = Instant::now();
        let latencies: Vec<f64> = runtime.block_on(async {
            let tasks: Vec<_> = (0..admitters as u64)
                .map(|a| {
                    let set = Arc::clone(&set);
                    tokio::spawn(async move {
                        let mut own = Vec::with_capacity(each as usize);
                        for k in 0..each {
                            let (n, share) = spent_share(base + a * each + k);
                            let start = Instant::now();
                            assert_eq!(set.admit(&n, share, Some(NONCE)), Admission::First);
                            set.commit_with_window(window).await.unwrap();
                            own.push(start.elapsed().as_nanos() as f64 / 1000.0);
                        }
                        own
                    })
                })
                .collect();
            let mut all = Vec::new();
            for task in tasks {
                all.extend(task.await.unwrap());
            }
            all
        });
        let elapsed = started.elapsed().as_secs_f64();
        let mut sorted = latencies;
        sorted.sort_unstable_by(f64::total_cmp);
        let total = sorted.len() as f64;
        let fsyncs = set.journal_appends() - appends;
        metrics[format!("node.spent.admit_commit.concurrent.{admitters}")] = json!({
            "admitters": admitters, "admissions": sorted.len(),
            "p50_us": percentile(&sorted, 50), "p95_us": percentile(&sorted, 95),
            "p99_us": percentile(&sorted, 99), "max_us": sorted[sorted.len() - 1],
            "admissions_per_sec": total / elapsed, "fsyncs": fsyncs,
            "fsyncs_per_admission": fsyncs as f64 / total,
        });
        drop(set);
    }

    for (label, bytes) in [("1MiB", 1u64 << 20), ("16MiB", 16u64 << 20)] {
        let dir = tempfile::tempdir().unwrap();
        let set = spent_set(dir.path());
        let journal = dir.path().join("spent.wal");
        let mut frames = 0u64;
        while std::fs::metadata(&journal).map_or(0, |m| m.len()) < bytes {
            for _ in 0..500 {
                let (n, share) = fresh();
                assert_eq!(set.admit(&n, share, Some(NONCE)), Admission::First);
                frames += 1;
            }
            set.flush_checked().unwrap();
        }
        drop(set);
        let size = std::fs::metadata(&journal).unwrap().len();
        let name = format!("node.spent.recover.{label}");
        measure(metrics, &name, 5, || {
            let set = spent_set(dir.path());
            assert!(set.is_known(&spent_share(next.load(Ordering::Relaxed) - 1).0));
            set
        });
        metrics[&name]["journal_bytes"] = json!(size);
        metrics[&name]["frames"] = json!(frames);
    }
    metrics["node.spent.window_us"] = json!(window.as_micros() as u64);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--spent") {
        let window = match args.get(2).map(String::as_str) {
            Some("--window-us") => Duration::from_micros(args[3].parse().unwrap()),
            _ => Duration::ZERO,
        };
        let mut metrics = json!({});
        spent(&mut metrics, window);
        println!("{metrics}");
        return;
    }
    // Resolve only a synthetic local config, never an operator's deployment record.
    // Use a child instead of mutating the environment of a multithreaded process.
    if std::env::args().nth(1).as_deref() == Some("--config-only") {
        let mut metrics = json!({});
        measure(&mut metrics, "node.config_and_new", 100, || {
            ShadeNode::new(Config::from_env().unwrap())
        });
        println!("{metrics}");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let config = Command::new(std::env::current_exe().unwrap())
        .arg("--config-only")
        .env_clear()
        .env("SHADENET_STATE", dir.path())
        .env("SHADE_TREE_MEMBERS_FILE", dir.path().join("members.json"))
        .stderr(std::process::Stdio::inherit())
        .output()
        .unwrap();
    assert!(config.status.success());
    let mut metrics = serde_json::from_slice(&config.stdout).unwrap();
    verification(&mut metrics);
    protocol(&mut metrics);
    service(&mut metrics, dir.path());
    println!("{metrics}");
}

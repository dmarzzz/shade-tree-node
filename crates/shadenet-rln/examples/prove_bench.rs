//! Time `build_envelope`, the call the live client makes once per proof, over one process.
//!
//! Usage: `prove_bench [proofs] [group_size] [circuits_dir]`
//! (defaults 11, 20, the embedded artifacts). Prints one JSON line per proof and a summary
//! line. Each proof includes the native tree, the witness, the Groth16 proof and the
//! in-process verify. The first proof also loads the artifact set; the rest reuse it.
//! With `PROVE_BENCH_RELOAD=1` the resident set is dropped before every proof, which is how
//! `build_envelope` behaved before the artifacts were kept resident (a load per proof).
//! `RAYON_NUM_THREADS` sets the prover's thread count. Peak memory is the process's own
//! `VmHWM` (Linux and Android only; `null` elsewhere).
//!
//! ```sh
//! cargo run --release -p shadenet-rln --features embedded-artifacts --example prove_bench -- 31 20
//! ```

use std::time::Instant;

use shadenet_rln::prover::{
    build_envelope, release_resident_artifacts, resident_artifact_loads, EnvelopeInput,
};
use shadenet_rln::tree::{fr_to_dec, parse_fr, rate_commitment};

fn status_kib(field: &str) -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse().ok())
}

fn json_kib(value: Option<u64>) -> String {
    value.map_or("null".into(), |v| v.to_string())
}

fn median(values: &mut [f64]) -> f64 {
    values.sort_by(|a, b| a.total_cmp(b));
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        (values[mid - 1] + values[mid]) / 2.0
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let proofs: usize = args.first().map_or(11, |a| a.parse().expect("proofs"));
    let group_size: usize = args.get(1).map_or(20, |a| a.parse().expect("group_size"));
    let circuits_dir = args.get(2).cloned();
    assert!(proofs >= 1 && group_size >= 1);

    const LIMIT: u64 = 8;
    let secret = "123456789";
    let me = fr_to_dec(&rate_commitment(parse_fr(secret).unwrap(), LIMIT));
    let mut members = vec![me.clone()];
    members.extend((1..group_size).map(|i| {
        fr_to_dec(&rate_commitment(
            parse_fr(&(1000 + i).to_string()).unwrap(),
            LIMIT,
        ))
    }));

    let reload = std::env::var("PROVE_BENCH_RELOAD").is_ok_and(|v| v == "1");
    let mut warm = Vec::new();
    let mut first_ms = 0.0;
    for k in 0..proofs {
        if reload {
            release_resident_artifacts();
        }
        let started = Instant::now();
        let built = build_envelope(&EnvelopeInput {
            identity_secret: secret.into(),
            member_leaf: me.clone(),
            members: members.clone(),
            target: "example.com:443".into(),
            nonce: format!("{:032x}", k + 1),
            signal: None,
            // A fresh epoch per proof keeps every (epoch, slot) pair distinct.
            epoch: 1_000 + k as u64,
            rln_identifier: "1".into(),
            user_message_limit: LIMIT,
            message_id: (k as u64) % LIMIT,
            circuits_dir: circuits_dir.clone(),
        })
        .unwrap_or_else(|e| panic!("proof {k}: {e}"));
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        assert!(!built.nullifier.is_empty());
        if k == 0 {
            first_ms = ms;
        } else {
            warm.push(ms);
        }
        println!(
            "{{\"proof\":{k},\"ms\":{ms:.1},\"loads\":{},\"rss_kib\":{}}}",
            resident_artifact_loads(),
            json_kib(status_kib("VmRSS:"))
        );
    }
    let warm_median = if warm.is_empty() {
        "null".to_string()
    } else {
        format!("{:.1}", median(&mut warm))
    };
    println!(
        "{{\"summary\":true,\"proofs\":{proofs},\"group_size\":{group_size},\"first_ms\":{first_ms:.1},\"warm_median_ms\":{warm_median},\"loads\":{},\"reload\":{reload},\"hwm_kib\":{},\"rayon_threads\":{}}}",
        resident_artifact_loads(),
        json_kib(status_kib("VmHWM:")),
        std::env::var("RAYON_NUM_THREADS").map_or("null".into(), |v| format!("\"{v}\""))
    );
}

use ark_bn254::{Fq, Fr, G1Affine};
use ark_ff::PrimeField;
use num_bigint::BigUint;
use serde_json::{json, Value};
use shadenet_node::det::*;
use shadenet_rln::{
    prover::{build_envelope, EnvelopeInput},
    tree::*,
    verify::*,
};
use std::{collections::HashSet, sync::Arc};
fn envelope(i: u64, epoch: u64) -> Value {
    let leaf = fr_to_dec(&rate_commitment(Fr::from(111u64), 32));
    let b = build_envelope(&EnvelopeInput {
        identity_secret: "111".into(),
        member_leaf: leaf.clone(),
        members: vec![leaf],
        target: format!("test{i}:443"),
        nonce: i.to_string(),
        signal: None,
        epoch,
        rln_identifier: "1".into(),
        user_message_limit: 32,
        message_id: i,
        circuits_dir: None,
    })
    .unwrap();
    json!({
        "target": b.target, "nonce": b.nonce,
        "artifact": shadenet_rln::artifacts::verify_embedded().unwrap().artifact_id,
        "proof": {"snarkProof": {"proof": b.proof, "publicSignals": b.public_signals}, "epoch": b.epoch}
    })
}

fn key() -> VerifyingKey {
    VerifyingKey::parse(
        &serde_json::from_str(include_str!("../../../circuits/rln/verification_key.json")).unwrap(),
    )
    .unwrap()
}

fn inputs(e: &Value) -> [Fr; 5] {
    ["y", "root", "nullifier", "x", "externalNullifier"]
        .map(|k| wire_field(&e["proof"]["snarkProof"]["publicSignals"][k]).unwrap())
}

fn next(s: &mut u64) -> u64 {
    *s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
    *s
}

#[test]
fn wire() {
    let cases: Value =
        serde_json::from_str(include_str!("../../../testdata/wire-fields.json")).unwrap();
    let reference = |v: &Value| {
        let raw = v.as_str()?;
        let f = parse_fr(raw).ok()?;
        (fr_to_dec(&f) == raw).then_some(f)
    };
    for k in ["accept", "reject"] {
        for v in cases[k].as_array().unwrap() {
            assert_eq!(wire_field(v), reference(v));
            assert_eq!(wire_field(v).is_some(), k == "accept");
        }
    }
    assert!(parse_fr("00").is_ok() && wire_field(&json!("00")).is_none());
    let mut seed = 42;
    for i in 0..10000 {
        let alphabet = if i % 2 == 0 {
            b"0123456789".as_slice()
        } else {
            b"0123456789-+_ X"
        };
        let raw: String = (0..next(&mut seed) % 90)
            .map(|_| alphabet[(next(&mut seed) as usize) % alphabet.len()] as char)
            .collect();
        let v = json!(raw);
        assert_eq!(wire_field(&v), reference(&v));
    }
}

#[test]
fn coordinates() {
    let mut p = envelope(0, 42)["proof"]["snarkProof"]["proof"].clone();
    let mut vk: Value =
        serde_json::from_str(include_str!("../../../circuits/rln/verification_key.json")).unwrap();
    let original = parse_proof(&p).unwrap();
    let m = BigUint::from(Fq::MODULUS);
    let x = p["pi_a"][0].as_str().unwrap().to_owned();
    for s in [
        x.clone(),
        format!("000{x}"),
        format!("+{x}"),
        format!("+0__{x}_"),
        format!("+0_{}", m),
        format!("{}x", "9".repeat(100)),
        "+123".into(),
        "1_234".into(),
        "+0_001".into(),
        "+".into(),
        "_".into(),
        "_1".into(),
        "+_".into(),
        "++1".into(),
        "-1".into(),
        "1 ".into(),
        (&m - 1u32).to_string(),
        m.to_string(),
        "9".repeat(100),
        "0".into(),
        "".into(),
        "+1".into(),
        "1_2".into(),
        " 1".into(),
        "x".into(),
    ] {
        p["pi_a"][0] = json!(s);
        let result = parse_proof(&p);
        vk["vk_alpha_1"] = p["pi_a"].clone();
        let key_result = VerifyingKey::parse(&vk);
        if s.contains(['+', '_']) {
            assert!(canonical_scalar(&s).is_none());
        }
        let Some(n) = BigUint::parse_bytes(s.as_bytes(), 10) else {
            assert!(matches!(result, Err(Error::NotDecimal { .. })));
            assert!(matches!(key_result, Err(Error::NotDecimal { .. })));
            continue;
        };
        if n >= m {
            assert!(matches!(result, Err(Error::OutOfField { .. })));
            assert!(matches!(key_result, Err(Error::OutOfField { .. })));
            continue;
        }
        let a = G1Affine::new_unchecked(Fq::from(n), original.a.y);
        if a.is_on_curve() {
            assert_eq!(result.unwrap().a, a);
            assert!(key_result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::NotG1 { .. })));
            assert!(matches!(key_result, Err(Error::NotG1 { .. })));
        }
    }
    p["pi_a"][2] = json!("0");
    assert!(matches!(parse_proof(&p), Err(Error::NotAffine { .. })));
}

fn batch(k: &VerifyingKey, rows: &[(&ParsedProof, &[Fr])]) -> Result<bool, Error> {
    verify_batch(k, rows, &mut |b| {
        getrandom::fill(b).map_err(|e| Error::Pairing(e.to_string()))
    })
}

fn items<'a>(
    es: &'a [Value],
    roots: &'a HashSet<String>,
) -> Vec<(&'a Value, &'a HashSet<String>, Binding)> {
    es.iter().map(|e| (e, roots, Binding::Target)).collect()
}

#[tokio::test]
async fn batches() {
    let k = key();
    let clock = Arc::new(ManualClock::new(42000));
    let v = Verifier::new_with_clock(
        Arc::new(ArtifactSet::load(None, None).unwrap()),
        1,
        1u32.into(),
        clock.clone(),
    );
    let mut es: Vec<_> = (0..16).map(|i| envelope(i, 42 - i % 2)).collect();
    let roots = HashSet::from([es[0]["proof"]["snarkProof"]["publicSignals"]["root"]
        .as_str()
        .unwrap()
        .to_owned()]);
    let proofs: Vec<_> = es
        .iter()
        .map(|e| parse_proof(&e["proof"]["snarkProof"]["proof"]).unwrap())
        .collect();
    let xs: Vec<_> = es.iter().map(inputs).collect();
    let pairs: Vec<_> = proofs
        .iter()
        .zip(&xs)
        .map(|(p, x)| (p, x.as_slice()))
        .collect();
    let mut expected = vec![];
    for (i, e) in es.iter().enumerate() {
        assert!(verify(&k, &proofs[i], &xs[i]).unwrap());
        let r = v.verify(e, &roots, Binding::Target).await;
        assert!(r.is_ok(), "{r:?}");
        expected.push(r);
    }
    for n in [0, 1, 2, 4, 8, 16] {
        assert!(batch(&k, &pairs[..n]).unwrap());
        assert_eq!(
            v.verify_batch(&items(&es[..n], &roots)).await,
            expected[..n]
        );
    }
    assert!(batch(&k, &[pairs[0], (&proofs[1], &[])]).is_err());
    // Opposite offsets against the same B cancel exactly with equal coefficients.
    let mut a = proofs[0].clone();
    let mut b = a.clone();
    a.a = (a.a + proofs[1].a).into();
    b.a = (b.a - proofs[1].a).into();
    let forged = [(&a, xs[0].as_slice()), (&b, xs[0].as_slice())];
    for (p, x) in forged {
        assert!(!verify(&k, p, x).unwrap());
    }
    for _ in 0..4 {
        assert!(!batch(&k, &forged).unwrap());
    }
    assert!(verify_batch(&k, &forged, &mut |_| Err(Error::Pairing(
        "entropy unavailable".into()
    )))
    .is_err());
    let duplicate = [es[0].clone(), es[0].clone()];
    let verified = v.verify_batch(&items(&duplicate, &roots)).await;
    let spent = SpentSet::new_with_clock(1, std::time::Duration::from_secs(1), None, clock.clone())
        .unwrap();
    for (row, admission) in verified
        .into_iter()
        .zip([Admission::First, Admission::Replay])
    {
        let row = row.unwrap();
        assert_eq!(
            spent.admit(
                &row.nullifier,
                Share {
                    x: row.share_x,
                    y: row.share_y
                },
                None
            ),
            admission
        );
    }
    for i in 0..16 {
        let mut bad = xs[i];
        bad[0] += Fr::from(1u64);
        let mut rows = pairs.clone();
        rows[i].1 = &bad;
        assert!(!batch(&k, &rows).unwrap());
        let mut copy = es.clone();
        copy[i]["proof"]["snarkProof"]["publicSignals"]["y"] = json!(fr_to_dec(&bad[0]));
        let got = v.verify_batch(&items(&copy, &roots)).await;
        for (j, r) in got.iter().enumerate() {
            if i == j {
                assert_eq!(r, &Err(Refusal::Reason("invalid-proof".into())));
            } else {
                assert_eq!(r, &expected[j]);
            }
        }
    }
    // A second well-formed key with a different alpha must not inherit
    // verification success from the built-in key, even for identical inputs.
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut vk: Value =
        serde_json::from_str(include_str!("../../../circuits/rln/verification_key.json")).unwrap();
    vk["vk_alpha_1"] = vk["IC"][0].clone();
    let bytes = serde_json::to_vec(&vk).unwrap();
    std::fs::write(file.path(), &bytes).unwrap();
    let spec = format!("builtin,{}", file.path().display());
    let multi = Verifier::new_with_clock(
        Arc::new(ArtifactSet::load(Some(&spec), None).unwrap()),
        1,
        1u32.into(),
        clock.clone(),
    );
    let mut mixed = es[..4].to_vec();
    for index in [1, 3] {
        mixed[index]["artifact"] = json!(shadenet_proto::artifact_id_of("rln", &bytes));
    }
    let got = multi.verify_batch(&items(&mixed, &roots)).await;
    for (i, r) in got.iter().enumerate() {
        assert_eq!(r.is_ok(), i % 2 == 0);
        assert_eq!(*r, multi.verify(&mixed[i], &roots, Binding::Target).await);
    }
    for (i, name) in ["pi_a", "pi_b", "pi_c"].into_iter().enumerate() {
        es[i]["proof"]["snarkProof"]["proof"][name] =
            es[4]["proof"]["snarkProof"]["proof"][name].clone();
    }
    es[5]["artifact"] = json!(false);
    es[6]["target"] = json!("other:443");
    es[7]["proof"]["snarkProof"]["publicSignals"]["root"] = json!("0");
    es[8]["proof"]["snarkProof"]["publicSignals"]["externalNullifier"] = json!("0");
    let mut sequential = vec![];
    for e in &es {
        sequential.push(v.verify(e, &roots, Binding::Target).await);
    }
    assert_eq!(v.verify_batch(&items(&es, &roots)).await, sequential);
    clock.advance_ms(2000);
    assert_eq!(
        v.verify(&es[4], &roots, Binding::Target).await,
        Err(Refusal::Reason("stale-external-nullifier".into()))
    );
}

#[test]
fn reload() {
    let f = tempfile::NamedTempFile::new().unwrap();
    let mut seed = 15;
    let mut leaves = vec![Fr::from(1u64); 32];
    let write = |l: &[Fr]| {
        std::fs::write(
            f.path(),
            json!({"members":l.iter().map(fr_to_dec).collect::<Vec<_>>()}).to_string(),
        )
        .unwrap()
    };
    write(&leaves);
    let id = 1u32.into();
    let set = Arc::new(MemberSet::load(f.path().into(), id).unwrap());
    let roots = Roots::from_members(set.clone());
    for i in 0..25 {
        let old = leaves.clone();
        let j = next(&mut seed) as usize % leaves.len();
        match i % 5 {
            0 => leaves.push(Fr::from(next(&mut seed))),
            1 => leaves[j] = Fr::from(next(&mut seed)),
            2 => leaves[j] = Fr::from(0u64),
            3 => {
                leaves.pop();
            }
            _ => leaves.fill_with(|| Fr::from(next(&mut seed))),
        }
        write(&leaves);
        set.reload_now().unwrap();
        let root = fr_to_dec(&MerkleTree::new(&1u32.into(), 20, &leaves).root());
        assert_eq!(set.root(), root);
        assert!(roots.contains(&root) && !roots.contains("bogus"));
        for l in old.iter().chain(&leaves) {
            assert_eq!(set.has_leaf(&fr_to_dec(l)), leaves.contains(l));
        }
    }
    for snapshot in [vec![], vec![Fr::from(3u64)], vec![], leaves] {
        write(&snapshot);
        set.reload_now().unwrap();
        let cold = MemberSet::load(f.path().into(), 1u32.into()).unwrap();
        assert_eq!(set.root(), cold.root());
        std::fs::write(f.path(), b"{").unwrap();
        assert!(set.reload_now().is_err());
        assert_eq!(set.root(), cold.root());
    }
}

#[test]
fn receipts() {
    use shadenet_proto::*;
    let seed = [7; 32];
    let signer = Signer::from_seed(seed);
    let onion = pubkey_to_onion(&ed25519_public_key(&seed));
    for i in [42, 42, 43, 43, 42] {
        let epoch = i.to_string();
        let sig = hex::encode(sign_receipt(1, &onion, &epoch, true, &seed));
        let ack = signer.ack(i);
        assert_eq!(
            ack,
            format!(
                r#"{{"ok":true,"receipt":{{"v":1,"onion":"{onion}","epoch":"{epoch}","ok":true,"sig":"{sig}"}}}}"#
            )
        );
        let mut receipt = Receipt {
            v: 1,
            onion: onion.clone(),
            epoch: epoch.clone(),
            ok: true,
            sig: Some(sig),
        };
        let check = |r: &Receipt| verify_receipt(r, Some(&onion), Some(&epoch), 0);
        check(&receipt).unwrap();
        assert!(verify_receipt(&receipt, Some(&onion), Some("50"), 0).is_err());
        receipt.ok = false;
        assert!(check(&receipt).is_err());
        receipt.ok = true;
        receipt.sig = Some("00".repeat(64));
        assert!(check(&receipt).is_err());
    }
}

#[test]
fn sparse_regrowth_and_concurrent_publication() {
    let f = tempfile::NamedTempFile::new().unwrap();
    let write = |n: u64| {
        let leaves: Vec<_> = (1..=n).map(Fr::from).collect();
        std::fs::write(
            f.path(),
            json!({"members":leaves.iter().map(fr_to_dec).collect::<Vec<_>>()}).to_string(),
        )
        .unwrap();
        fr_to_dec(&MerkleTree::new(&1u32.into(), 20, &leaves).root())
    };
    let mut old = write(32);
    let set = MemberSet::load(f.path().into(), 1u32.into()).unwrap();
    for n in [28, 32, 256] {
        let new = write(n);
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| set.reload_now().unwrap());
            while !writer.is_finished() {
                let root = set.root();
                assert!(root == old || root == new);
                std::thread::yield_now();
            }
            writer.join().unwrap();
        });
        assert_eq!(set.root(), new);
        assert_eq!(set.has_leaf("32"), n >= 32);
        std::fs::write(f.path(), br#"{"members":["999","bad"]}"#).unwrap();
        assert!(set.reload_now().is_err());
        assert_eq!(set.root(), new);
        assert!(set.has_leaf("1") && !set.has_leaf("999"));
        old = new;
    }
}

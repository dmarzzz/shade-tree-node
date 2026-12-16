// Optional standalone oracle linked against the workspace build of shadenet-rln.
use serde_json::{json, Value};
use shadenet_proto::{calculate_signal_hash, request_signal};
use shadenet_rln::{identity::*, tree::*, verify::*};
fn main() {
    let id = derive_identity("42", 8).unwrap();
    let commitment = identity_commitment_from_identity_secret(&id.identity_secret).unwrap();
    let leaves = [1, 8, 32, 65535].map(|limit| derive_identity("42", limit).unwrap().leaf);
    let mut tree = MerkleTree::new(&1u32.into(), 20, &leaves.clone().map(|s| dec_to_fr(&s)));
    tree.remove(1);
    let (siblings, indices) = tree.create_proof(2);
    println!(
        "{}",
        json!({"commitment":commitment,"leaves":leaves,"root":fr_to_dec(&tree.root()),
        "siblings":siblings.iter().map(fr_to_dec).collect::<Vec<_>>(),"indices":indices})
    );
    if std::env::args().nth(1).is_some() {
        let key = VerifyingKey::parse(
            &serde_json::from_reader(
                std::fs::File::open("circuits/rln/verification_key.json").unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let snark: Value = serde_json::from_reader(std::io::stdin()).unwrap();
        let proof = parse_proof(&snark["proof"]).unwrap();
        let inputs = ["y", "root", "nullifier", "x", "externalNullifier"]
            .map(|k| parse_fr(snark["publicSignals"][k].as_str().unwrap()).unwrap());
        let x = |nonce| calculate_signal_hash(&request_signal("example.org:443", nonce));
        assert_eq!(inputs[3], parse_fr(&x("test")).unwrap());
        assert_ne!(inputs[3], parse_fr(&x("changed")).unwrap());
        assert_eq!(inputs[4], external_nullifier(123, &1u32.into()));
        assert_eq!(inputs[1], tree.root());
        assert!(verify(&key, &proof, &inputs).unwrap());
        eprintln!("JS proof -> Rust: PASS");
    }
}

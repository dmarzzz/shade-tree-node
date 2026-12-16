//! `verifyEnvelope` (`docs/WIRE-SPEC.md` section 6.4, `packages/node/lib/rln.mjs`): cheap
//! checks first, the Groth16 pairing last, first failure returned. The accepted artifact set
//! (`packages/node/lib/zk-artifacts.mjs`) decides which verification key a proof is checked
//! under.

use shadenet_rln::verify::{canonical_scalar, verify_batch, ParsedProof};
use shadenet_service::clock::{Clock, SystemClock};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ark_bn254::Fr;
use num_bigint::BigUint;
use serde_json::Value;
use shadenet_proto::{
    artifact_id_of, calculate_signal_hash, is_artifact_id, request_signal, signal_field_safe,
};
use shadenet_rln::tree::{external_nullifier, fr_to_dec, parse_fr};
use shadenet_rln::verify::{parse_proof, verify, VerifyingKey};
use tokio::sync::Semaphore;

use crate::error::Error;

const BUILTIN_VKEY: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../circuits/rln/verification_key.json"
));
const LOCK: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../testdata/zk-artifacts.lock.json"
));
const CIRCUIT: &str = "rln";
/// The path spelling that names the verification key compiled into this binary, so a
/// deployment record's artifact can be selected without a checkout on disk.
pub(crate) const BUILTIN_PATH: &str = "builtin";
const TARGET_MAX_LEN: usize = 256;

/// The artifact id of the verification key compiled into this binary.
pub(crate) fn builtin_artifact_id() -> String {
    artifact_id_of(CIRCUIT, BUILTIN_VKEY)
}
const NONCE_MAX_LEN: usize = 128;

/// The verification keys this node accepts, by artifact id.
pub struct ArtifactSet {
    accepted: HashMap<String, Arc<VerifyingKey>>,
    ids: Vec<String>,
    legacy_id: String,
}

impl ArtifactSet {
    /// `SHADE_TREE_ZK_ARTIFACTS="id=path,path,..."` names the keys; unset means the built-in
    /// key under its own id. `SHADE_TREE_ZK_ARTIFACT_LEGACY` names what an envelope with no
    /// `artifact` field means; its default is the lock's previous id, else the built-in id.
    pub fn load(spec: Option<&str>, legacy: Option<&str>) -> Result<Self, Error> {
        let name = "SHADE_TREE_ZK_ARTIFACTS";
        let builtin_id = artifact_id_of(CIRCUIT, BUILTIN_VKEY);
        let mut accepted = HashMap::new();
        match spec.map(str::trim).filter(|s| !s.is_empty()) {
            None => {
                let key = parse_key(BUILTIN_VKEY, Path::new("<built-in verification key>"))?;
                accepted.insert(builtin_id.clone(), Arc::new(key));
            }
            Some(spec) => {
                for item in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let (declared, path) = match item.split_once('=') {
                        Some((id, path)) => (Some(id.trim()), path.trim()),
                        None => (None, item),
                    };
                    if let Some(id) = declared {
                        if !is_artifact_id(id) {
                            return Err(Error::Setting {
                                name,
                                message: format!(
                                    "bad artifact id {:?} in {:?}",
                                    id.chars().take(32).collect::<String>(),
                                    item.chars().take(80).collect::<String>()
                                ),
                            });
                        }
                        if path.is_empty() {
                            return Err(Error::Setting {
                                name,
                                message: format!("missing vkey path for {id}"),
                            });
                        }
                    }
                    let path = PathBuf::from(path);
                    let bytes = if path == Path::new(BUILTIN_PATH) {
                        BUILTIN_VKEY.to_vec()
                    } else {
                        std::fs::read(&path).map_err(|source| Error::ReadFile {
                            path: path.clone(),
                            source,
                        })?
                    };
                    let key = parse_key(&bytes, &path)?;
                    let derived = artifact_id_of(CIRCUIT, &bytes);
                    if declared.is_some_and(|id| id != derived) {
                        return Err(Error::FileContent {
                            path,
                            message: format!(
                                "declared {} but the file's content id is {derived} (refusing to verify under a mislabeled key)",
                                declared.unwrap_or_default()
                            ),
                        });
                    }
                    if accepted.insert(derived.clone(), Arc::new(key)).is_some() {
                        return Err(Error::Setting {
                            name,
                            message: format!("duplicate artifact id {derived}"),
                        });
                    }
                }
            }
        }
        let mut ids: Vec<String> = accepted.keys().cloned().collect();
        ids.sort();
        let legacy_id = match legacy.map(str::trim).filter(|s| !s.is_empty()) {
            Some(id) if is_artifact_id(id) => id.to_string(),
            Some(id) => {
                return Err(Error::Setting {
                    name: "SHADE_TREE_ZK_ARTIFACT_LEGACY",
                    message: format!(
                        "bad artifact id {:?}",
                        id.chars().take(32).collect::<String>()
                    ),
                })
            }
            None => lock_previous_id().unwrap_or(builtin_id),
        };
        Ok(Self {
            accepted,
            ids,
            legacy_id,
        })
    }

    pub fn ids(&self) -> &[String] {
        &self.ids
    }

    fn resolve(&self, field: Option<&Value>) -> Result<(String, Arc<VerifyingKey>), Refusal> {
        let id = match field {
            None | Some(Value::Null) => self.legacy_id.clone(),
            Some(Value::String(s)) if is_artifact_id(s) => s.clone(),
            Some(other) => {
                return Err(Refusal::artifact(
                    format!("bad-artifact:{}", artifact_repr(other)),
                    self.ids.clone(),
                ))
            }
        };
        if let Some(key) = self.accepted.get(&id) {
            return Ok((id, Arc::clone(key)));
        }
        let reason = if id == self.legacy_id {
            format!("artifact-retired:{id}")
        } else {
            format!("artifact-unknown:{id}")
        };
        Err(Refusal::artifact(reason, self.ids.clone()))
    }
}

fn parse_key(bytes: &[u8], path: &Path) -> Result<VerifyingKey, Error> {
    let json: Value = serde_json::from_slice(bytes).map_err(|source| Error::ParseJson {
        path: path.to_path_buf(),
        source,
    })?;
    if !json["IC"].is_array() {
        return Err(Error::FileContent {
            path: path.to_path_buf(),
            message: "does not look like a snarkjs verification key (no IC)".into(),
        });
    }
    VerifyingKey::parse(&json).map_err(|e| Error::FileContent {
        path: path.to_path_buf(),
        message: e.to_string(),
    })
}

fn lock_previous_id() -> Option<String> {
    let lock: Value = serde_json::from_str(LOCK).ok()?;
    lock["circuits"][CIRCUIT]["previousArtifactId"]
        .as_str()
        .filter(|id| is_artifact_id(id))
        .map(str::to_string)
}

fn artifact_repr(value: &Value) -> String {
    match value {
        Value::String(s) => {
            serde_json::to_string(&s.chars().take(16).collect::<String>()).unwrap_or_default()
        }
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => "object".into(),
        Value::Array(_) | Value::Object(_) => "object".into(),
    }
}

/// A verified envelope: the values the node acts on, read from the proof's public signals.
#[derive(Debug, PartialEq, Eq)]
pub struct Verified {
    pub nullifier: String,
    pub external_nullifier: String,
    pub share_x: String,
    pub share_y: String,
}

/// Why an envelope was refused, with the extras the reply carries.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Reason(String),
    WrongRoot,
    Artifact { reason: String, ids: Vec<String> },
}

impl Refusal {
    fn reason(reason: &str) -> Self {
        Self::Reason(reason.to_string())
    }

    fn artifact(reason: String, ids: Vec<String>) -> Self {
        Self::Artifact { reason, ids }
    }
}

/// What the proof's public `x` must be the hash of.
#[derive(Clone)]
pub enum Binding {
    /// A v4 tunnel: `requestSignal(target, nonce)` from the envelope's own fields.
    Target,
    /// A session initialization: the signal rebuilt from the validated `session` fields.
    Signal(String),
}

pub struct Verifier {
    artifacts: Arc<ArtifactSet>,
    epoch_seconds: u64,
    rln_identifier: BigUint,
    parallel: Arc<Semaphore>,
    clock: Arc<dyn Clock>,
    epochs: std::sync::RwLock<Option<(u64, String, String)>>,
}

struct Pending {
    id: String,
    key: Arc<VerifyingKey>,
    proof: ParsedProof,
    inputs: [Fr; 5],
    verified: Verified,
}
fn checked(result: Result<bool, shadenet_rln::verify::Error>) -> Result<(), Refusal> {
    match result {
        Ok(true) => Ok(()),
        Ok(false) => Err(Refusal::reason("invalid-proof")),
        Err(e) => Err(Refusal::Reason(format!("verify-threw:{e}"))),
    }
}
impl Verifier {
    pub fn new(artifacts: Arc<ArtifactSet>, epoch_seconds: u64, rln_identifier: BigUint) -> Self {
        Self::new_with_clock(
            artifacts,
            epoch_seconds,
            rln_identifier,
            Arc::new(SystemClock),
        )
    }
    pub fn new_with_clock(
        artifacts: Arc<ArtifactSet>,
        epoch_seconds: u64,
        rln_identifier: BigUint,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let parallel = std::thread::available_parallelism().map_or(1, usize::from);
        Self {
            artifacts,
            epoch_seconds,
            rln_identifier,
            parallel: Arc::new(Semaphore::new(parallel)),
            clock,
            epochs: Default::default(),
        }
    }

    pub(crate) fn artifacts(&self) -> &ArtifactSet {
        &self.artifacts
    }

    pub(crate) fn current_epoch(&self) -> u64 {
        self.clock.now_secs() / self.epoch_seconds
    }
    fn fresh(&self, now: u64, external: &str) -> bool {
        if let Some((epoch, current, previous)) =
            &*self.epochs.read().unwrap_or_else(|e| e.into_inner())
        {
            if *epoch == now {
                return current == external || previous == external;
            }
        }
        let current = self.external_nullifier_for(now);
        let previous = self.external_nullifier_for(now.saturating_sub(1));
        let valid = current == external || previous == external;
        *self.epochs.write().unwrap_or_else(|e| e.into_inner()) = Some((now, current, previous));
        valid
    }
    fn matches_epoch(&self, epoch: u64, external: &str) -> bool {
        if let Some((now, current, previous)) =
            &*self.epochs.read().unwrap_or_else(|e| e.into_inner())
        {
            if *now == epoch {
                return current == external;
            }
            if now.saturating_sub(1) == epoch {
                return previous == external;
            }
        }
        self.external_nullifier_for(epoch) == external
    }
    fn external_nullifier_for(&self, epoch: u64) -> String {
        fr_to_dec(&external_nullifier(epoch, &self.rln_identifier))
    }

    pub async fn verify(
        &self,
        envelope: &Value,
        roots: &HashSet<String>,
        binding: Binding,
    ) -> Result<Verified, Refusal> {
        let p = self.prepare(envelope, roots, binding)?;
        let permit = self
            .parallel
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Refusal::reason("verify-threw:verifier closed"))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            checked(verify(&p.key, &p.proof, &p.inputs))?;
            Ok(p.verified)
        })
        .await
        .map_err(|e| Refusal::Reason(format!("verify-threw:verifier task: {e}")))?
    }

    pub async fn verify_batch(
        &self,
        items: &[(&Value, &HashSet<String>, Binding)],
    ) -> Vec<Result<Verified, Refusal>> {
        let mut groups: HashMap<String, Vec<(usize, Pending)>> = HashMap::new();
        let mut results = Vec::with_capacity(items.len());
        for (i, (e, roots, binding)) in items.iter().enumerate() {
            match self.prepare(e, roots, binding.clone()) {
                Err(err) => results.push(Err(err)),
                Ok(p) => {
                    groups.entry(p.id.clone()).or_default().push((i, p));
                    results.push(Err(Refusal::reason("verify-threw:verifier closed")));
                }
            }
        }
        for group in groups.into_values() {
            let Ok(permit) = self.parallel.clone().acquire_owned().await else {
                continue;
            };
            let indices: Vec<_> = group.iter().map(|(i, _)| *i).collect();
            let task = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let pairs: Vec<_> = group
                    .iter()
                    .map(|(_, p)| (&p.proof, p.inputs.as_slice()))
                    .collect();
                let valid = matches!(
                    verify_batch(&group[0].1.key, &pairs, &mut |buf| getrandom::fill(buf)
                        .map_err(|e| shadenet_rln::verify::Error::Pairing(e.to_string()))),
                    Ok(true)
                );
                group
                    .into_iter()
                    .map(|(i, p)| {
                        let result = if valid {
                            Ok(())
                        } else {
                            checked(verify(&p.key, &p.proof, &p.inputs))
                        };
                        (i, result.map(|_| p.verified))
                    })
                    .collect::<Vec<_>>()
            })
            .await;
            match task {
                Ok(rows) => {
                    for (i, row) in rows {
                        results[i] = row
                    }
                }
                Err(e) => {
                    for i in indices {
                        results[i] =
                            Err(Refusal::Reason(format!("verify-threw:verifier task: {e}")))
                    }
                }
            }
        }
        results
    }
    fn prepare(
        &self,
        envelope: &Value,
        roots: &HashSet<String>,
        binding: Binding,
    ) -> Result<Pending, Refusal> {
        let proof = &envelope["proof"];
        let snark = &proof["snarkProof"];
        let signals = &snark["publicSignals"];
        if !truthy(proof) || !truthy(snark) || !truthy(signals) {
            return Err(Refusal::reason("no-proof"));
        }
        let signal = |name: &str| js_string(signals.get(name));

        let now = self.current_epoch();
        let external = signal("externalNullifier");
        if !self.fresh(now, &external) {
            return Err(Refusal::reason("stale-external-nullifier"));
        }

        let x = signal("x");
        let share_x = match envelope.get("share").filter(|s| truthy(s)) {
            Some(share) => js_string(share.get("x")),
            None => x.clone(),
        };
        if share_x != x {
            return Err(Refusal::reason("signal-mismatch"));
        }

        match binding {
            Binding::Target => {
                let (Some(target), Some(nonce)) = (
                    envelope.get("target").filter(|v| !v.is_null()),
                    envelope.get("nonce").filter(|v| !v.is_null()),
                ) else {
                    return Err(Refusal::reason("unbound-target"));
                };
                let (Some(target), Some(nonce)) = (target.as_str(), nonce.as_str()) else {
                    return Err(Refusal::reason("bad-signal-field"));
                };
                if !signal_field_safe(target, TARGET_MAX_LEN)
                    || !signal_field_safe(nonce, NONCE_MAX_LEN)
                {
                    return Err(Refusal::reason("bad-signal-field"));
                }
                if calculate_signal_hash(&request_signal(target, nonce)) != x {
                    return Err(Refusal::reason("target-not-bound"));
                }
            }
            Binding::Signal(signal) => {
                if calculate_signal_hash(&signal) != x {
                    return Err(Refusal::reason("session-not-bound"));
                }
            }
        }

        let root = signal("root");
        if !roots.contains(&root) {
            return Err(Refusal::WrongRoot);
        }

        let (id, key) = self.artifacts.resolve(envelope.get("artifact"))?;

        let threw = |message: String| Refusal::Reason(format!("verify-threw:{message}"));
        let field =
            |name: &str| wire_field(&signals[name]).ok_or_else(|| Refusal::reason("invalid-proof"));
        let inputs = [
            field("y")?,
            field("root")?,
            field("nullifier")?,
            field("x")?,
            field("externalNullifier")?,
        ];
        let nullifier = signal("nullifier");
        let parsed = parse_proof(&snark["proof"]).map_err(|e| threw(e.to_string()))?;
        let epoch: u64 = js_string(proof.get("epoch"))
            .parse()
            .map_err(|_| threw("proof.epoch is not an integer".into()))?;
        let identifier = match proof.get("rlnIdentifier") {
            None | Some(Value::Null) => BigUint::from(1_u8),
            Some(value) => BigUint::parse_bytes(js_string(Some(value)).as_bytes(), 10)
                .ok_or_else(|| threw("proof.rlnIdentifier is not an integer".into()))?,
        };
        if identifier != self.rln_identifier || !self.matches_epoch(epoch, &external) {
            return Err(Refusal::reason("invalid-proof"));
        }

        Ok(Pending {
            id,
            key,
            proof: parsed,
            inputs,
            verified: Verified {
                nullifier,
                external_nullifier: external,
                share_x: x,
                share_y: signal("y"),
            },
        })
    }
}

/// JavaScript truthiness for the `!proof || !proof.snarkProof` style checks.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

/// `String(v)` for the scalar shapes a public signal can take.
fn js_string(value: Option<&Value>) -> String {
    match value {
        None => "undefined".into(),
        Some(Value::Null) => "null".into(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Array(_)) => String::new(),
        Some(Value::Object(_)) => "[object Object]".into(),
    }
}

// Keep the string used for admission identical to the scalar used for pairing.
pub fn wire_field(value: &Value) -> Option<Fr> {
    let raw = value.as_str().filter(|s| s.len() <= 77)?;
    canonical_scalar(raw)
}

pub(crate) fn parse_field(value: &str) -> Result<Fr, String> {
    parse_fr(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn both_bindings_require_canonical_signals_before_pairing() {
        let verifier = Verifier::new(
            Arc::new(ArtifactSet::load(None, None).unwrap()),
            120,
            1_u8.into(),
        );
        let external = verifier.external_nullifier_for(verifier.current_epoch());
        let target = "example.com:443";
        let nonce = "test";
        let signal = request_signal(target, nonce);
        let roots = HashSet::from(["1".into()]);
        let envelope = serde_json::json!({
            "artifact": builtin_artifact_id(), "target": target, "nonce": nonce,
            "proof": {"snarkProof": {"publicSignals": {
                "externalNullifier": external, "x": calculate_signal_hash(&signal),
                "root": "1", "nullifier": "01", "y": "1"
            }}}
        });
        for binding in [Binding::Target, Binding::Signal(signal)] {
            assert!(matches!(verifier.verify(&envelope, &roots, binding).await,
                Err(Refusal::Reason(reason)) if reason == "invalid-proof"));
        }
    }

    #[test]
    fn wire_field_vectors() {
        let cases: Value =
            serde_json::from_str(include_str!("../../../testdata/wire-fields.json")).unwrap();
        for (key, expected) in [("accept", true), ("reject", false)] {
            for value in cases[key].as_array().unwrap() {
                assert_eq!(wire_field(value).is_some(), expected, "{value}");
            }
        }
    }

    #[test]
    fn the_builtin_key_is_accepted_under_its_lock_id() {
        let set = ArtifactSet::load(None, None).unwrap();
        let lock: Value = serde_json::from_str(LOCK).unwrap();
        let id = lock["circuits"]["rln"]["artifactId"].as_str().unwrap();
        assert_eq!(set.ids(), [id.to_string()]);
        assert!(set.resolve(Some(&Value::String(id.into()))).is_ok());
        let previous = lock["circuits"]["rln"]["previousArtifactId"]
            .as_str()
            .unwrap();
        assert_eq!(set.legacy_id, previous);
        match set.resolve(None) {
            Err(Refusal::Artifact { reason, ids }) => {
                assert_eq!(reason, format!("artifact-retired:{previous}"));
                assert_eq!(ids, set.ids());
            }
            _ => panic!("an absent field resolves to the retired legacy id"),
        }
        match set.resolve(Some(&Value::String("rln-0000000000000000".into()))) {
            Err(Refusal::Artifact { reason, .. }) => {
                assert_eq!(reason, "artifact-unknown:rln-0000000000000000");
            }
            _ => panic!("an unknown id is named"),
        }
        match set.resolve(Some(&Value::String("Not An Id".into()))) {
            Err(Refusal::Artifact { reason, .. }) => {
                assert_eq!(reason, "bad-artifact:\"Not An Id\"")
            }
            _ => panic!("garbage is a bad artifact"),
        }
        match set.resolve(Some(&Value::Number(7.into()))) {
            Err(Refusal::Artifact { reason, .. }) => assert_eq!(reason, "bad-artifact:7"),
            _ => panic!("a number is a bad artifact"),
        }
    }

    #[test]
    fn an_explicit_legacy_id_keeps_old_clients_working() {
        let set = ArtifactSet::load(None, Some("rln-abc")).unwrap();
        match set.resolve(None) {
            Err(Refusal::Artifact { reason, .. }) => assert_eq!(reason, "artifact-retired:rln-abc"),
            _ => panic!(),
        }
        assert!(ArtifactSet::load(None, Some("BAD ID")).is_err());
    }

    #[test]
    fn a_mislabeled_key_file_is_refused() {
        let dir = std::env::temp_dir().join(format!("shadenet-node-vkey-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("verification_key.json");
        std::fs::write(&path, BUILTIN_VKEY).unwrap();
        let spec = format!("rln-0000000000000000={}", path.display());
        assert!(matches!(
            ArtifactSet::load(Some(&spec), None),
            Err(Error::FileContent { .. })
        ));
        let spec = format!("{0},{0}", path.display());
        assert!(matches!(
            ArtifactSet::load(Some(&spec), None),
            Err(Error::Setting { .. })
        ));
        let set = ArtifactSet::load(Some(&spec[..spec.len() / 2]), None).unwrap();
        assert_eq!(set.ids().len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

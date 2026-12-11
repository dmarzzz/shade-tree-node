//! Directory loading with last-known-good caching + rollback / max-age guards —
//! the Rust port of `client/selection.mjs`'s `ensureLoaded` / `loadFromBootnode`
//! discipline (T-RUST-3, slice 2). Default-build (serde_json + shadenet-proto only).
//!
//! A verified directory is cached to disk; if a fresh fetch fails or is
//! unverifiable, the client falls back to the last-known-good cache. It NEVER
//! serves an unverified directory (both the fresh and the cached path run
//! `verify_directory`, which enforces the pinned signer + the onion<->key binding).
//! Two guards from `selection.mjs` are ported here because they are client-side
//! session state, not stateless proto checks:
//!
//!   - ROLLBACK FLOOR (audit loop-15 F2): a FRESH directory whose `issued` predates
//!     the last-known-good cache's `issued` is refused (a hostile/replaying source
//!     re-serving an old, validly-signed directory to resurrect a dropped gateway).
//!     For a one-shot CLI the persisted cache IS the high-water mark, so the cached
//!     `issued` is the floor. A same-or-newer `issued` is accepted (idempotent
//!     refetch is fine) and overwrites the cache, raising the floor.
//!   - ABSOLUTE MAX-AGE (T-FEAT-21): OPTIONAL. A FRESH directory whose `issued` is
//!     older than `now - max_age - skew` is refused (a far-behind or replaying
//!     source serving a months-old-but-validly-signed directory to a cold client).
//!
//! The last-known-good CACHE is EXEMPT from both guards: a stale-but-verified cache
//! is still better than going dark, exactly as `selection.mjs` treats it.

use std::collections::HashMap;
use std::path::Path;

use serde::Deserialize;
use shadenet_proto::{
    verify_directory_with_signers, verify_listed_entry, Announce, Caps, Directory, GatewayEntry,
    ProtoCaps, RateCaps,
};

// --------------------------------------------------------------------------
// Untrusted-JSON DTOs (serde) -> shadenet-proto Directory (trust-critical checks)
// --------------------------------------------------------------------------
//
// Mirrors the on-the-wire signed-directory JSON (lib/directory.mjs). UNTRUSTED
// input: we deserialize it, map it into shadenet-proto's Directory, and let
// verify_directory make every security-critical decision.

#[derive(Deserialize)]
pub struct DirEntryDto {
    pub onion: String,
    pub pubkey: String,
    pub weight: u64,
    pub health: String,
    #[serde(default)]
    pub operator: Option<String>,
    #[serde(default)]
    pub staked: Option<bool>,
    // T-FEAT-10c: carry the self-declared caps + their onion-bound signature through so
    // verify_directory can enforce capsSig (bad-caps-sig) and the client can filter on
    // capability. OPTIONAL/additive: absent on a legacy entry (verify + selection unchanged).
    #[serde(default)]
    pub caps: Option<CapsDto>,
    #[serde(rename = "capsSig", default)]
    pub caps_sig: Option<String>,
    // WIRE-SPEC 4.5: the node's own signed announce, outside the signed bytes. Kept raw so a
    // malformed one drops only this entry, not the whole directory.
    #[serde(default)]
    pub announce: Option<serde_json::Value>,
}

/// Untrusted announce copied into a directory entry (WIRE-SPEC 4.5).
#[derive(Deserialize)]
struct AnnounceDto {
    v: u64,
    onion: String,
    weight: u64,
    ts: u64,
    nonce: String,
    #[serde(rename = "onionSig", default)]
    onion_sig: Option<String>,
    #[serde(default)]
    operator: Option<String>,
    #[serde(rename = "operatorSig", default)]
    operator_sig: Option<String>,
    #[serde(default)]
    caps: Option<CapsDto>,
    #[serde(rename = "capsSig", default)]
    caps_sig: Option<String>,
}

/// What a directory entry carries under `announce`.
#[derive(Debug)]
enum Listed {
    Absent,
    Malformed(String),
    Announce(Box<Announce>),
}

impl Listed {
    fn parse(value: Option<serde_json::Value>) -> Self {
        let Some(value) = value else {
            return Self::Absent;
        };
        if !value.is_object() {
            return Self::Malformed("no-announce".into());
        }
        match serde_json::from_value::<AnnounceDto>(value) {
            Ok(dto) => Self::Announce(Box::new(Announce {
                v: dto.v,
                onion: dto.onion,
                weight: dto.weight,
                ts: dto.ts,
                nonce: dto.nonce,
                onion_sig: dto.onion_sig,
                operator: dto.operator,
                operator_sig: dto.operator_sig,
                caps: dto.caps.map(CapsDto::into_proto),
                caps_sig: dto.caps_sig,
            })),
            Err(e) => Self::Malformed(format!("malformed:{e}")),
        }
    }
}

/// Untrusted caps object on a directory entry (`g.caps`). Deserialized leniently, then
/// mapped to shadenet_proto's `Caps` and CANONICALIZED (dedup/sort/range-check) by the proto
/// crate — this DTO does no validation itself.
#[derive(Deserialize)]
pub struct CapsDto {
    #[serde(default)]
    pub ports: Option<Vec<i64>>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub proto: Option<ProtoCapsDto>,
    // T-HARD-8: accepted ZK artifact ids (canonicalized by shadenet-proto; junk dropped there).
    #[serde(default)]
    pub artifacts: Option<Vec<String>>,
    // T-FEAT-9: admission policy + payment advert (canonicalized by shadenet-proto; junk dropped).
    #[serde(default)]
    pub admits: Option<Vec<String>>,
    #[serde(default)]
    pub pay: Option<PayCapsDto>,
    #[serde(default)]
    pub rate: Option<RateCapsDto>,
    // Session tickets (ADR 0011): `{ version, classes }`, canonicalized by shadenet-proto.
    #[serde(default)]
    pub session: Option<SessionCapsDto>,
    // Operator drain flag (day-two ops): `true` while the node announces a planned stop.
    #[serde(default)]
    pub draining: Option<bool>,
    // Admission sets this node reads (dogfood #234); canonicalized by shadenet-proto.
    #[serde(default)]
    pub sets: Option<Vec<String>>,
    // Forward-compat passthrough (task 52): every caps key NOT named above — a capability field
    // added by a newer fleet that this build does not recognize. `#[serde(flatten)]` collects
    // exactly the non-whitelisted keys here; `into_proto` carries them into `Caps::unknown` so
    // `shadenet-proto` preserves them in the SIGNED bytes (the directory still verifies instead of
    // bricking with `bad-signature`). Semantics still ignore them. Absent/empty = byte-identical
    // to before. Mirrors the JS `canonicalUnknownCaps` capture in `lib/directory.mjs`.
    #[serde(flatten)]
    pub unknown: std::collections::BTreeMap<String, serde_json::Value>,
}

impl CapsDto {
    /// The raw caps as the proto crate takes them; canonicalization happens there.
    pub fn into_proto(self) -> Caps {
        Caps {
            ports: self.ports,
            region: self.region,
            proto: self.proto.map(|p| ProtoCaps {
                min: p.min,
                max: p.max,
            }),
            artifacts: self.artifacts,
            admits: self.admits,
            pay: self.pay.map(PayCapsDto::into_proto),
            rate: self.rate.map(|rate| RateCaps {
                scope: rate.scope,
                window: rate.window,
                epoch_seconds: rate.epoch_seconds,
                previous_epochs_accepted: rate.previous_epochs_accepted,
                root_freshness_seconds: rate.root_freshness_seconds,
                payload_bytes_per_slot: rate.payload_bytes_per_slot,
            }),
            session: self.session.map(|session| shadenet_proto::SessionCaps {
                version: session.version,
                classes: session.classes,
            }),
            draining: self.draining,
            sets: self.sets,
            unknown: if self.unknown.is_empty() {
                None
            } else {
                Some(
                    self.unknown
                        .into_iter()
                        .map(|(k, v)| (k, json_to_caps_value(v)))
                        .collect(),
                )
            },
        }
    }
}

/// Map an untrusted `serde_json::Value` into the serde-free `shadenet_proto::CapsValue` so the
/// proto crate (which stays off serde) can canonicalize + reserialize the unknown caps fields.
/// Integers prefer `u64`, then `i64`, else a finite `f64`; order within objects is irrelevant
/// because `canonical_unknown_caps` re-sorts keys.
fn json_to_caps_value(v: serde_json::Value) -> shadenet_proto::CapsValue {
    use shadenet_proto::CapsValue;
    match v {
        serde_json::Value::Null => CapsValue::Null,
        serde_json::Value::Bool(b) => CapsValue::Bool(b),
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                CapsValue::UInt(u)
            } else if let Some(i) = n.as_i64() {
                CapsValue::Int(i)
            } else {
                CapsValue::Float(n.as_f64().unwrap_or(f64::NAN))
            }
        }
        serde_json::Value::String(s) => CapsValue::Str(s),
        serde_json::Value::Array(a) => {
            CapsValue::Array(a.into_iter().map(json_to_caps_value).collect())
        }
        serde_json::Value::Object(m) => CapsValue::Object(
            m.into_iter()
                .map(|(k, val)| (k, json_to_caps_value(val)))
                .collect(),
        ),
    }
}

/// Untrusted `caps.session`; validation lives in `shadenet_proto::canonical_session`.
#[derive(Deserialize)]
pub struct SessionCapsDto {
    #[serde(default)]
    pub version: i64,
    #[serde(default)]
    pub classes: Vec<String>,
}

/// Untrusted signed fixed-window rate policy. Structural/range validation stays
/// in shadenet-proto so parsing and canonical signature bytes share one rule.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RateCapsDto {
    pub scope: String,
    pub window: String,
    pub epoch_seconds: i64,
    pub previous_epochs_accepted: i64,
    pub root_freshness_seconds: i64,
    pub payload_bytes_per_slot: i64,
}

/// Untrusted `caps.pay` (T-FEAT-9). Lenient: tiers may carry string or integer prices; the
/// proto crate validates/normalizes (`canonical_pay`).
#[derive(Deserialize)]
pub struct PayCapsDto {
    #[serde(default)]
    pub protocols: Option<Vec<String>>,
    #[serde(default)]
    pub onion: Option<String>,
    #[serde(default)]
    pub port: Option<i64>,
    #[serde(default)]
    pub asset: Option<String>,
    #[serde(default)]
    pub chain: Option<String>,
    #[serde(default)]
    pub tiers: Option<std::collections::BTreeMap<String, serde_json::Value>>,
}

impl PayCapsDto {
    fn into_proto(self) -> shadenet_proto::PayCaps {
        shadenet_proto::PayCaps {
            protocols: self.protocols,
            onion: self.onion,
            port: self.port,
            asset: self.asset,
            chain: self.chain,
            tiers: self.tiers.map(|m| {
                m.into_iter()
                    .map(|(k, v)| {
                        let price = match v {
                            serde_json::Value::String(s) => s,
                            serde_json::Value::Number(n) => n.to_string(),
                            _ => String::new(),
                        };
                        (k, price)
                    })
                    .collect()
            }),
        }
    }
}

#[derive(Deserialize)]
pub struct ProtoCapsDto {
    pub min: i64,
    pub max: i64,
}

#[derive(Deserialize)]
pub struct DirectoryDto {
    pub version: u64,
    pub issued: u64,
    #[serde(default)]
    pub gateways: Vec<DirEntryDto>,
    #[serde(default)]
    pub signer: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
    // T-FEAT-9c: carry the M-of-N threshold fields through so the client consumes
    // threshold-signed directories (verify_directory auto-delegates when present).
    #[serde(default)]
    pub signers: Option<Vec<String>>,
    #[serde(default)]
    pub signatures: Option<Vec<String>>,
    #[serde(default)]
    pub threshold: Option<i64>,
    /// Issue #67: unsigned demo routing advert.  Keep it as a raw value so a
    /// malformed optional advert is ignored without making the signed directory
    /// itself unparsable.
    #[serde(default)]
    pub demo: Option<serde_json::Value>,
}

/// Validated, unsigned demo advert from the bootnode directory.  It is never
/// included in canonical directory bytes and never treated as an admission
/// signature; it only narrows `--leaf-source demo` routing candidates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DemoAdvert {
    pub port: u16,
    pub pow_bits: u32,
    pub limit: u64,
    pub contract: String,
    pub chain: String,
    pub gateways: Vec<String>,
    pub onion: Option<String>,
}

fn normalize_onion(value: &str) -> Option<String> {
    let full = if value.to_ascii_lowercase().ends_with(".onion") {
        value.to_ascii_lowercase()
    } else {
        format!("{}.onion", value.to_ascii_lowercase())
    };
    shadenet_proto::onion_to_pubkey(&full).ok()?;
    Some(full)
}

/// Parse the issue-#67 demo block leniently: any malformed field drops the
/// whole unsigned advert while leaving the signed directory usable.
fn parse_demo(value: Option<&serde_json::Value>) -> Option<DemoAdvert> {
    let obj = value?.as_object()?;
    let port = u16::try_from(obj.get("port")?.as_u64()?)
        .ok()
        .filter(|p| *p > 0)?;
    let pow_bits = u32::try_from(obj.get("powBits")?.as_u64()?).ok()?;
    let limit = obj.get("limit")?.as_u64().filter(|n| *n > 0)?;
    let contract = obj.get("contract")?.as_str()?.to_ascii_lowercase();
    if contract.len() != 42 || !contract.starts_with("0x") || hex::decode(&contract[2..]).is_err() {
        return None;
    }
    let chain = obj.get("chain")?.as_str()?.to_ascii_lowercase();
    let chain_id = chain.strip_prefix("eip155:")?;
    if chain_id.is_empty() || !chain_id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let raw_gateways = obj.get("gateways")?.as_array()?;
    let mut gateways = Vec::with_capacity(raw_gateways.len());
    for item in raw_gateways {
        let normalized = normalize_onion(item.as_str()?)?;
        if !gateways.contains(&normalized) {
            gateways.push(normalized);
        }
    }
    let onion = match obj.get("onion") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => Some(normalize_onion(v.as_str()?)?),
    };
    Some(DemoAdvert {
        port,
        pow_bits,
        limit,
        contract,
        chain,
        gateways,
        onion,
    })
}

impl DirectoryDto {
    pub fn into_proto(self) -> Directory {
        Directory {
            version: self.version,
            issued: self.issued,
            gateways: self
                .gateways
                .into_iter()
                .map(|g| GatewayEntry {
                    onion: g.onion,
                    pubkey: g.pubkey,
                    weight: g.weight,
                    health: g.health,
                    operator: g.operator,
                    staked: g.staked,
                    caps: g.caps.map(CapsDto::into_proto),
                    caps_sig: g.caps_sig,
                })
                .collect(),
            signer: self.signer,
            signature: self.signature,
            signers: self.signers,
            signatures: self.signatures,
            threshold: self.threshold,
        }
    }

    fn into_document(mut self) -> DirectoryDocument {
        let demo = parse_demo(self.demo.as_ref());
        let listed = self
            .gateways
            .iter_mut()
            .map(|g| Listed::parse(g.announce.take()))
            .collect();
        DirectoryDocument {
            dir: self.into_proto(),
            demo,
            listed,
        }
    }
}

#[derive(Debug)]
pub struct DirectoryDocument {
    pub dir: Directory,
    pub demo: Option<DemoAdvert>,
    /// One per `dir.gateways` entry, in the same order.
    listed: Vec<Listed>,
}

/// A verified directory whose self-verifying entries were rebuilt from their announces.
struct Checked {
    dir: Directory,
    demo: Option<DemoAdvert>,
    announced: HashMap<String, u64>,
    dropped: Vec<String>,
}

impl DirectoryDocument {
    /// Rebuild every entry that carries an announce from that announce and drop the ones that
    /// fail (WIRE-SPEC 4.5). Entries without one stay as the pinned signer listed them. `now`
    /// is unix seconds, or `None` to skip the freshness rows.
    fn check_listed(self, now: Option<u64>) -> Checked {
        let mut dir = self.dir;
        let mut announced = HashMap::new();
        let mut dropped = Vec::new();
        let gateways = std::mem::take(&mut dir.gateways);
        for (entry, listed) in gateways.into_iter().zip(self.listed) {
            match listed {
                Listed::Absent => dir.gateways.push(entry),
                Listed::Malformed(reason) => {
                    let short: String = entry.onion.chars().take(12).collect();
                    dropped.push(format!("bad-announce:{short}..:{reason}"));
                }
                Listed::Announce(ann) => match verify_listed_entry(&entry, &ann, now) {
                    Ok(derived) => {
                        announced.insert(derived.onion.clone(), ann.ts);
                        dir.gateways.push(derived);
                    }
                    Err(e) => dropped.push(e.to_string()),
                },
            }
        }
        Checked {
            dir,
            demo: self.demo,
            announced,
            dropped,
        }
    }
}

pub fn parse_document(raw: &str) -> Result<DirectoryDocument, String> {
    let dto: DirectoryDto =
        serde_json::from_str(raw).map_err(|e| format!("directory parse: {e}"))?;
    Ok(dto.into_document())
}

pub fn parse_and_verify_document(raw: &str, signers: &str) -> Result<DirectoryDocument, String> {
    let document = parse_document(raw)?;
    let pins: Vec<&str> = signers
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    verify_directory_with_signers(&document.dir, &pins)
        .map_err(|e| format!("directory rejected: {e}"))?;
    Ok(document)
}

/// Where the accepted directory came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// A freshly fetched/read directory that verified and passed the guards.
    Fresh,
    /// The last-known-good on-disk cache (the fresh path failed or was refused).
    Cache,
}

/// The accepted directory + provenance.
#[derive(Debug)]
pub struct LoadOutcome {
    pub dir: Directory,
    pub demo: Option<DemoAdvert>,
    pub source: Source,
    /// Why the fresh path was not used, when `source == Cache`.
    pub fresh_error: Option<String>,
    /// `announce.ts` of every entry rebuilt from its announce, by onion (WIRE-SPEC 4.5).
    pub announced: HashMap<String, u64>,
    /// Why each dropped entry failed its announce check.
    pub dropped: Vec<String>,
}

impl LoadOutcome {
    fn new(checked: Checked, source: Source, fresh_error: Option<String>) -> Self {
        Self {
            dir: checked.dir,
            demo: checked.demo,
            source,
            fresh_error,
            announced: checked.announced,
            dropped: checked.dropped,
        }
    }
}

/// Optional absolute-freshness bound (T-FEAT-21). Both in milliseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MaxAge {
    pub max_age_ms: Option<u64>,
    pub skew_ms: u64,
}

/// Read + verify the on-disk cache. Best-effort: any error (missing/corrupt/
/// unverifiable) yields `None`, so a broken cache never serves an unverified
/// directory (verify runs here too).
fn read_verified_cache(cache_path: Option<&Path>, signer: &str) -> Option<DirectoryDocument> {
    let raw = std::fs::read_to_string(cache_path?).ok()?;
    parse_and_verify_document(&raw, signer).ok()
}

/// Commit a fresh directory to the LKG cache once the caller has decided to use it: the
/// directory [`resolve_directory_deferred`] accepted, or the one [`resolve_directory`] accepted
/// just now.
///
/// The compare and the replace are one step for every writer of `cache_path`, threads and
/// separate processes alike: both run under an exclusive OS lock on the sibling
/// `<cache>.lock` file (`flock` on Unix, `LockFileEx` on Windows, through [`std::fs::File::lock`]).
/// Under it the floor is read again from disk, so a commit never moves the cache backward past
/// a write made since the directory was resolved, and the new text goes to a unique temporary
/// file in the same directory, is synced, and is renamed over the cache. A reader therefore sees
/// the old document or the new one, never a partial write. The lock file is left in place:
/// removing it would let two writers lock two different files.
///
/// `Ok(true)`: the cache now holds `raw`. `Ok(false)`: refused, the cache already holds a
/// directory issued after `issued`. `Err`: nothing was replaced (lock, write, sync or rename
/// failed); the temporary file is removed.
pub fn commit_cache(
    cache_path: &Path,
    signer: &str,
    issued: u64,
    raw: &str,
) -> Result<bool, String> {
    if let Some(parent) = cache_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let lock_path = sibling(cache_path, ".lock");
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .map_err(|e| format!("open {}: {e}", lock_path.display()))?;
    lock.lock()
        .map_err(|e| format!("lock {}: {e}", lock_path.display()))?;
    let floor = match std::fs::read(cache_path) {
        Ok(bytes) => std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| parse_and_verify_document(text, signer).ok())
            .map_or(0, |doc| doc.dir.issued),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(format!("read {}: {e}", cache_path.display())),
    };
    if issued < floor {
        return Ok(false);
    }
    replace_atomically(cache_path, raw)?;
    // Dropping `lock` closes the file, which releases the lock.
    drop(lock);
    Ok(true)
}

/// `path` with `suffix` appended to its file name.
fn sibling(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    std::path::PathBuf::from(name)
}

/// Write `raw` (newline-terminated) to a fresh temporary file next to `path`, sync it and rename
/// it over `path`. The caller holds the cache lock.
fn replace_atomically(path: &Path, raw: &str) -> Result<(), String> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let (tmp, mut file) = loop {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = sibling(path, &format!(".tmp-{}-{seq}", std::process::id()));
        match std::fs::File::create_new(&tmp) {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create {}: {e}", tmp.display())),
        }
    };
    let written = (|| {
        file.write_all(raw.as_bytes())?;
        if !raw.ends_with('\n') {
            file.write_all(b"\n")?;
        }
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    written.map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("write {}: {e}", path.display())
    })
}

/// Resolve the directory to use from a (maybe-failed) FRESH fetch + the LKG cache.
///
/// `fresh` is the result of reading a file / fetching over the network; an `Err`
/// models a dead or unreachable source. `signer` is the pinned ed25519 signer hex.
/// `now_ms` is the current wall clock in ms (for the max-age guard).
///
/// Returns the accepted directory + provenance, or an error only when BOTH the
/// fresh path and the cache are unusable (fail-closed: never an unverified list).
pub fn resolve_directory(
    fresh: Result<String, String>,
    cache_path: Option<&Path>,
    signer: &str,
    max_age: MaxAge,
    now_ms: u64,
) -> Result<LoadOutcome, String> {
    let (outcome, accepted) =
        resolve_directory_deferred(fresh, cache_path, signer, max_age, now_ms)?;
    if let (Some(path), Some(raw)) = (cache_path, accepted) {
        // The same guarded replace as a deferred commit: a concurrent writer of this cache that
        // already stored a newer directory keeps it.
        if let Err(error) = commit_cache(path, signer, outcome.dir.issued, &raw) {
            tracing::warn!(%error, "last-known-good cache not written");
        }
    }
    Ok(outcome)
}

/// [`resolve_directory`] without its side effect: the LKG cache is read, never written. When the
/// fresh directory is accepted its raw text comes back with the outcome, for the caller to pass
/// to [`commit_cache`] once it keeps the result. A caller that may still drop the result (the
/// straggler deadline of a multi-Elder refresh) uses this, so a dropped answer never becomes the
/// next refresh's rollback floor.
pub fn resolve_directory_deferred(
    fresh: Result<String, String>,
    cache_path: Option<&Path>,
    signer: &str,
    max_age: MaxAge,
    now_ms: u64,
) -> Result<(LoadOutcome, Option<String>), String> {
    // The LKG cache doubles as the monotonic `issued` floor for the rollback guard.
    let cached = read_verified_cache(cache_path, signer);
    let floor = cached.as_ref().map(|d| d.dir.issued).unwrap_or(0);

    // Reason the fresh path was rejected (drives the cache-fallback message).
    let fresh_reject: String = match fresh {
        Ok(raw) => match parse_and_verify_document(&raw, signer) {
            Ok(document) => {
                let issued = document.dir.issued;
                let age_ms = now_ms.saturating_sub(issued.saturating_mul(1000));
                // Rollback guard: a fresh directory must not move `issued` BACKWARD
                // relative to the last-known-good we already accepted.
                if issued < floor {
                    format!("directory rollback rejected: issued {issued} < cached {floor}")
                } else if let Some(max) = max_age
                    .max_age_ms
                    .filter(|max| age_ms > max + max_age.skew_ms)
                {
                    // Absolute max-age guard (fresh only; cache is exempt).
                    format!(
                        "directory too stale: issued {issued}s is {}s old > max-age {}s (bound+skew)",
                        age_ms / 1000,
                        (max + max_age.skew_ms) / 1000
                    )
                } else {
                    // Accept: the caller overwrites the LKG cache (raising the floor).
                    let checked = document.check_listed(Some(now_ms / 1000));
                    return Ok((LoadOutcome::new(checked, Source::Fresh, None), Some(raw)));
                }
            }
            Err(e) => e,
        },
        Err(e) => e,
    };

    // Fresh path unusable -> fall back to the last-known-good cache (verified above).
    match cached {
        // The last-known-good copy outlives its announces when every source is down, so only
        // the signature rows apply to it (WIRE-SPEC 4.5).
        Some(document) => Ok((
            LoadOutcome::new(
                document.check_listed(None),
                Source::Cache,
                Some(fresh_reject),
            ),
            None,
        )),
        None => Err(format!(
            "no verifiable directory (fresh: {fresh_reject}; no valid cache)"
        )),
    }
}

// --------------------------------------------------------------------------
// Minimal HTTP/1.1 over a byte stream (bootnode discovery). Ports bootnode/
// fetch.mjs: the bootnode always sends a Content-Length body over a
// Connection: close socket, so header/body split on the first CRLFCRLF is
// enough. Used over plain TCP here (default build) and over an arti Tor stream
// in the `live` egress module.
// --------------------------------------------------------------------------

/// Generous cap on a bootnode response so a hostile/misbehaving source gets a
/// bounded read, not an OOM (`bootnode/fetch.mjs` `MAX_RESP`, 2 MiB).
pub const MAX_HTTP_RESP: usize = 2 * 1024 * 1024;

/// Build a `GET <path> HTTP/1.1` request for the bootnode onion (Connection:
/// close so the body ends at EOF).
pub fn http_get_request(host: &str, path: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAccept: application/json\r\n\r\n"
    )
}

/// Parse a full HTTP/1.1 response, returning the body iff the status is 200.
/// Mirrors `bootnode/fetch.mjs` `parseHttp` (no chunked support needed).
pub fn parse_http_body(buf: &[u8]) -> Result<String, String> {
    let sep = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "no HTTP header terminator".to_string())?;
    let head = String::from_utf8_lossy(&buf[..sep]);
    let status_line = head.lines().next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("bad HTTP status line: {status_line:?}"))?;
    let body = String::from_utf8_lossy(&buf[sep + 4..]).to_string();
    if status != 200 {
        return Err(format!(
            "bootnode HTTP {status}: {}",
            body.chars().take(200).collect::<String>()
        ));
    }
    Ok(body)
}

/// Fetch `path` from a plain-TCP HTTP endpoint (the `--bootnode-tcp` escape hatch,
/// analogous to `--plain-tcp` for egress). Reads to EOF, capped at [`MAX_HTTP_RESP`].
pub fn fetch_http_plain(dial: &str, host: &str, path: &str) -> Result<String, String> {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    let mut stream = TcpStream::connect(dial).map_err(|e| format!("connect {dial}: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(20))).ok();
    stream
        .write_all(http_get_request(host, path).as_bytes())
        .map_err(|e| format!("write request: {e}"))?;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("read response: {e}"))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_HTTP_RESP {
            return Err(format!("bootnode response exceeded {MAX_HTTP_RESP} bytes"));
        }
    }
    parse_http_body(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    // A tiny valid signed directory + its pinned signer, generated once with the
    // JS reference (group/sign-directory.mjs) so verify_directory accepts it. Kept
    // inline so these tests need no fixtures or network.
    const SIGNER: &str = include_str!("testdata/lkg_signer.txt");
    fn signed_dir(issued: u64) -> String {
        // The signature only covers {version,issued,gateways}; we hold gateways +
        // version fixed and vary issued, so each issued value needs its own
        // signature. The fixtures below are pre-signed for the two issued values
        // the tests use (100 and 200).
        match issued {
            100 => include_str!("testdata/lkg_dir_100.json").to_string(),
            200 => include_str!("testdata/lkg_dir_200.json").to_string(),
            _ => panic!("no fixture for issued={issued}"),
        }
    }

    fn workdir(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("shade-tree-dircache-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn directory_parser_carries_the_signed_rate_policy_into_proto() {
        let raw = r#"{
          "version": 1,
          "issued": 100,
          "gateways": [{
            "onion": "abcdefghijklmnopqrstuvwxabcdefghijklmnopqrstuvwxabcd.onion",
            "pubkey": "00",
            "weight": 100,
            "health": "up",
            "caps": {"rate": {
              "scope": "grove-v4",
              "window": "fixed",
              "epochSeconds": 60,
              "previousEpochsAccepted": 1,
              "rootFreshnessSeconds": 60,
              "payloadBytesPerSlot": 41943040
            }}
          }]
        }"#;
        let document = parse_document(raw).unwrap();
        let rate = shadenet_proto::canonical_caps(document.dir.gateways[0].caps.as_ref().unwrap())
            .rate
            .unwrap();
        assert_eq!(rate.scope, "grove-v4");
        assert_eq!(rate.window, "fixed");
        assert_eq!(rate.epoch_seconds, 60);
        assert_eq!(rate.previous_epochs_accepted, 1);
        assert_eq!(rate.root_freshness_seconds, 60);
        assert_eq!(rate.payload_bytes_per_slot, 41_943_040);
    }

    #[test]
    fn directory_parser_carries_unknown_caps_fields_into_proto() {
        // Task 52: a caps field this build does not know (`canopyWindow`) must be CAPTURED (not
        // silently dropped by serde) and carried into `Caps::unknown`, so shadenet-proto can keep
        // it in the signed bytes and the directory still verifies. A known field alongside it
        // (`sets`) must still route to its named DTO field, not into `unknown`.
        let raw = r#"{
          "version": 1,
          "issued": 100,
          "gateways": [{
            "onion": "abcdefghijklmnopqrstuvwxabcdefghijklmnopqrstuvwxabcd.onion",
            "pubkey": "00",
            "weight": 100,
            "health": "up",
            "caps": {
              "sets": ["0xdeb294e6e9ad6a3fcbdeffd1f67ac9678ac94bbc"],
              "canopyWindow": {"min": 4, "max": 4},
              "futureFlag": true
            }
          }]
        }"#;
        let document = parse_document(raw).unwrap();
        let caps = document.dir.gateways[0].caps.as_ref().unwrap();
        // The known `sets` field still interprets normally.
        assert_eq!(
            shadenet_proto::canonical_caps(caps).sets.as_deref(),
            Some(&["0xdeb294e6e9ad6a3fcbdeffd1f67ac9678ac94bbc".to_string()][..])
        );
        // The unknown fields are captured (serde flatten), key-sorted by the proto crate, and the
        // known `sets` key is NOT among them.
        let unknown =
            shadenet_proto::canonical_unknown_caps(caps).expect("unknown fields captured");
        let keys: Vec<&str> = unknown.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, vec!["canopyWindow", "futureFlag"]);
        // And they ride into the signed directory bytes.
        let bytes =
            String::from_utf8(shadenet_proto::canonical_directory_bytes(&document.dir)).unwrap();
        assert!(bytes.contains("canopyWindow") && bytes.contains("futureFlag"));
    }

    #[test]
    fn directory_with_embedded_announce_still_verifies() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../testdata/vectors.json"
        )))
        .unwrap();
        let raw = vectors["selfVerifyingEntry"]["directory"].to_string();
        let signer = vectors["signerPub"].as_str().unwrap();
        let document = parse_and_verify_document(&raw, signer).unwrap();
        assert_eq!(document.dir.gateways[0].weight, 1000);
    }

    fn self_verifying() -> (serde_json::Value, String) {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../testdata/vectors.json"
        )))
        .unwrap();
        let signer = vectors["signerPub"].as_str().unwrap().to_string();
        (vectors["selfVerifyingEntry"].clone(), signer)
    }

    fn resolve_at(
        raw: String,
        cache: Option<&Path>,
        signer: &str,
        now: &serde_json::Value,
    ) -> LoadOutcome {
        let now_ms = now.as_u64().unwrap() * 1000;
        resolve_directory(Ok(raw), cache, signer, MaxAge::default(), now_ms).unwrap()
    }

    #[test]
    fn fresh_entries_are_rebuilt_from_their_announce() {
        let (sv, signer) = self_verifying();
        let out = resolve_at(sv["directory"].to_string(), None, &signer, &sv["nowAccept"]);
        let onion = sv["announce"]["onion"].as_str().unwrap();
        assert_eq!(out.dir.gateways.len(), 1);
        assert_eq!(
            out.announced.get(onion).copied(),
            sv["announce"]["ts"].as_u64()
        );
        assert_eq!(
            out.dir.gateways[0].operator.as_deref(),
            sv["derivedEntry"]["operator"].as_str()
        );
        assert!(out.dropped.is_empty());
    }

    #[test]
    fn expired_fresh_entry_is_dropped_but_the_cached_copy_keeps_it() {
        let (sv, signer) = self_verifying();
        let d = workdir("listed-expired");
        let cache = d.join("dir.lkg");
        let raw = sv["directory"].to_string();
        resolve_at(raw.clone(), Some(&cache), &signer, &sv["nowAccept"]);

        let fresh = resolve_at(raw, Some(&cache), &signer, &sv["nowExpired"]);
        assert_eq!(fresh.source, Source::Fresh);
        assert!(fresh.dir.gateways.is_empty());
        assert!(fresh.dropped[0].starts_with("announce-expired:"));

        let now_ms = sv["nowExpired"].as_u64().unwrap() * 1000;
        let cached = resolve_directory(
            Err("all Elders down".into()),
            Some(&cache),
            &signer,
            MaxAge::default(),
            now_ms,
        )
        .unwrap();
        assert_eq!(cached.source, Source::Cache);
        assert_eq!(cached.dir.gateways.len(), 1);
        assert!(cached.dropped.is_empty());
    }

    #[test]
    fn a_bad_announce_drops_only_its_entry() {
        let (sv, signer) = self_verifying();
        let mut tampered = sv["directory"].clone();
        tampered["gateways"][0]["announce"]["weight"] = serde_json::json!(1000);
        let out = resolve_at(tampered.to_string(), None, &signer, &sv["nowAccept"]);
        assert!(out.dir.gateways.is_empty());
        assert!(
            out.dropped[0].ends_with(":bad-onion-sig"),
            "{:?}",
            out.dropped
        );

        let mut not_object = sv["directory"].clone();
        not_object["gateways"][0]["announce"] = serde_json::json!("x");
        let out = resolve_at(not_object.to_string(), None, &signer, &sv["nowAccept"]);
        assert!(
            out.dropped[0].ends_with(":no-announce"),
            "{:?}",
            out.dropped
        );

        let mut wrong_type = sv["directory"].clone();
        wrong_type["gateways"][0]["announce"]["ts"] = serde_json::json!("soon");
        let out = resolve_at(wrong_type.to_string(), None, &signer, &sv["nowAccept"]);
        assert!(out.dropped[0].contains(":malformed:"), "{:?}", out.dropped);
    }

    #[test]
    fn fresh_verifies_and_writes_cache() {
        let d = workdir("fresh");
        let cache = d.join("dir.lkg");
        let signer = SIGNER.trim();
        let out = resolve_directory(
            Ok(signed_dir(100)),
            Some(&cache),
            signer,
            MaxAge::default(),
            0,
        )
        .unwrap();
        assert_eq!(out.source, Source::Fresh);
        assert_eq!(out.dir.issued, 100);
        assert!(cache.exists(), "LKG cache written");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn fresh_failure_falls_back_to_verified_cache() {
        let d = workdir("lkg");
        let cache = d.join("dir.lkg");
        let signer = SIGNER.trim();
        // Seed a good cache.
        resolve_directory(
            Ok(signed_dir(100)),
            Some(&cache),
            signer,
            MaxAge::default(),
            0,
        )
        .unwrap();
        // Fresh fetch fails -> LKG cache is used (never nothing).
        let out = resolve_directory(
            Err("bootnode unreachable".into()),
            Some(&cache),
            signer,
            MaxAge::default(),
            0,
        )
        .unwrap();
        assert_eq!(out.source, Source::Cache);
        assert_eq!(out.dir.issued, 100);
        assert!(out.fresh_error.unwrap().contains("unreachable"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn unverifiable_fresh_falls_back_never_served() {
        let d = workdir("badfresh");
        let cache = d.join("dir.lkg");
        let signer = SIGNER.trim();
        resolve_directory(
            Ok(signed_dir(100)),
            Some(&cache),
            signer,
            MaxAge::default(),
            0,
        )
        .unwrap();
        // A tampered fresh directory (bad signature) must NOT be served.
        let tampered = signed_dir(100).replace("\"issued\":100", "\"issued\":999");
        let out =
            resolve_directory(Ok(tampered), Some(&cache), signer, MaxAge::default(), 0).unwrap();
        assert_eq!(out.source, Source::Cache);
        assert_eq!(out.dir.issued, 100); // the verified cache, not the tampered 999
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn rollback_fresh_is_refused_cache_kept() {
        let d = workdir("rollback");
        let cache = d.join("dir.lkg");
        let signer = SIGNER.trim();
        // Accept the newer directory first (raises the floor to 200).
        resolve_directory(
            Ok(signed_dir(200)),
            Some(&cache),
            signer,
            MaxAge::default(),
            0,
        )
        .unwrap();
        // A validly-signed OLDER directory (issued 100 < 200) is a rollback: refused.
        let out = resolve_directory(
            Ok(signed_dir(100)),
            Some(&cache),
            signer,
            MaxAge::default(),
            0,
        )
        .unwrap();
        assert_eq!(out.source, Source::Cache);
        assert_eq!(out.dir.issued, 200);
        assert!(out.fresh_error.unwrap().contains("rollback"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// #411 (review round 3): writers of one cache path, each with its own lock handle as a
    /// separate process would have, race an older and a newer directory. The newer one always
    /// ends up cached, and a reader polling the path never sees a partial document.
    #[test]
    fn concurrent_commits_keep_the_newest_and_never_expose_a_partial_file() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Barrier};
        let d = workdir("commit-race");
        let cache = d.join("dir.lkg");
        let signer = SIGNER.trim().to_string();
        for round in 0..40 {
            let _ = std::fs::remove_file(&cache);
            assert!(commit_cache(&cache, &signer, 100, &signed_dir(100)).unwrap());
            let writers = 6;
            let start = Arc::new(Barrier::new(writers + 1));
            let stop = Arc::new(AtomicBool::new(false));
            let reader = {
                let (cache, signer, stop) = (cache.clone(), signer.clone(), stop.clone());
                std::thread::spawn(move || {
                    let mut seen = 0;
                    let mut previous = 100;
                    loop {
                        match std::fs::read_to_string(&cache) {
                            Ok(raw) => {
                                let doc = parse_and_verify_document(&raw, &signer)
                                    .unwrap_or_else(|e| panic!("partial cache read: {e}"));
                                assert!([100, 200].contains(&doc.dir.issued));
                                assert!(doc.dir.issued >= previous);
                                previous = doc.dir.issued;
                                seen += 1;
                            }
                            Err(e) => panic!("cache vanished during replacement: {e}"),
                        }
                        if stop.load(Ordering::Acquire) {
                            break;
                        }
                    }
                    seen
                })
            };
            let handles: Vec<_> = (0..writers)
                .map(|i| {
                    let (cache, signer, start) = (cache.clone(), signer.clone(), start.clone());
                    // Alternate the order the two versions start in from round to round.
                    let issued = if (i + round) % 2 == 0 { 100 } else { 200 };
                    std::thread::spawn(move || {
                        start.wait();
                        let outcome =
                            commit_cache(&cache, &signer, issued, &signed_dir(issued)).unwrap();
                        (issued, outcome)
                    })
                })
                .collect();
            start.wait();
            let outcomes: Vec<(u64, bool)> =
                handles.into_iter().map(|h| h.join().unwrap()).collect();
            stop.store(true, Ordering::Release);
            assert!(reader.join().unwrap() > 0);
            let raw = std::fs::read_to_string(&cache).unwrap();
            let doc = parse_and_verify_document(&raw, &signer).unwrap();
            assert_eq!(
                doc.dir.issued, 200,
                "round {round}: the newer directory won"
            );
            assert!(
                outcomes
                    .iter()
                    .all(|(issued, wrote)| *issued == 100 || *wrote),
                "round {round}: a newer commit is never refused: {outcomes:?}"
            );
        }
        let leftovers: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "no temporary file left: {leftovers:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A commit refused by the floor reports `false` and leaves the cache as it was; a commit
    /// whose replace fails reports an error, not success, and leaves no temporary file.
    #[test]
    fn commit_outcomes_are_accurate() {
        let d = workdir("commit-outcome");
        let cache = d.join("dir.lkg");
        let signer = SIGNER.trim();
        assert_eq!(
            commit_cache(&cache, signer, 200, &signed_dir(200)),
            Ok(true)
        );
        assert_eq!(
            commit_cache(&cache, signer, 100, &signed_dir(100)),
            Ok(false)
        );
        let kept = parse_and_verify_document(&std::fs::read_to_string(&cache).unwrap(), signer);
        assert_eq!(kept.unwrap().dir.issued, 200);

        // A directory where the cache file should be: the rename cannot replace it.
        let blocked = d.join("blocked.lkg");
        std::fs::create_dir_all(blocked.join("inside")).unwrap();
        let error = commit_cache(&blocked, signer, 100, &signed_dir(100)).unwrap_err();
        assert!(error.contains("blocked.lkg"), "{error}");
        assert!(replace_atomically(&blocked, &signed_dir(100)).is_err());
        assert!(blocked.is_dir(), "nothing replaced");

        // The one-shot path goes through the same helper: a cache it cannot write is
        // reported in the log, and the verified fresh answer is still served.
        let out = resolve_directory(
            Ok(signed_dir(100)),
            Some(&blocked),
            signer,
            MaxAge::default(),
            0,
        )
        .unwrap();
        assert_eq!(out.source, Source::Fresh);
        let leftovers: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "no temporary file left: {leftovers:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn max_age_rejects_stale_fresh() {
        let d = workdir("maxage");
        let cache = d.join("dir.lkg");
        let signer = SIGNER.trim();
        resolve_directory(
            Ok(signed_dir(200)),
            Some(&cache),
            signer,
            MaxAge::default(),
            200_000,
        )
        .unwrap();
        // issued=100s => 100_000ms; now=10_000_000ms => age ~9990s. max-age 60s => reject fresh.
        let ma = MaxAge {
            max_age_ms: Some(60_000),
            skew_ms: 0,
        };
        // Use a distinct cache so the 100-directory is not blocked by the 200 floor.
        let cache2 = d.join("dir2.lkg");
        resolve_directory(
            Ok(signed_dir(100)),
            Some(&cache2),
            signer,
            MaxAge::default(),
            0,
        )
        .unwrap();
        let out =
            resolve_directory(Ok(signed_dir(100)), Some(&cache2), signer, ma, 10_000_000).unwrap();
        assert_eq!(out.source, Source::Cache); // stale fresh refused, cache kept
        assert!(out.fresh_error.unwrap().contains("too stale"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn no_fresh_no_cache_is_fatal() {
        let d = workdir("fatal");
        let cache = d.join("dir.lkg");
        let signer = SIGNER.trim();
        let err = resolve_directory(
            Err("dead".into()),
            Some(&cache),
            signer,
            MaxAge::default(),
            0,
        )
        .unwrap_err();
        assert!(err.contains("no verifiable directory"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn parse_http_body_extracts_200_and_rejects_non_200() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(parse_http_body(ok).unwrap(), "{}");
        let notfound = b"HTTP/1.1 404 Not Found\r\n\r\nnope";
        assert!(parse_http_body(notfound).is_err());
    }

    #[test]
    fn demo_advert_is_parsed_outside_signed_bytes_and_malformed_is_ignored() {
        let raw = signed_dir(100);
        let demo = "\"demo\":{\"port\":8878,\"powBits\":18,\"limit\":8,\"contract\":\"0x1111111111111111111111111111111111111111\",\"chain\":\"eip155:11155111\",\"gateways\":[\"ucnkl5d2m5myal7zkx4nyljkcss4thjdx2l7qzasp74tqncvutypp3ad\"]},\"signer\"";
        let with_demo = raw.replace("\"signer\"", demo);
        let parsed = parse_and_verify_document(&with_demo, SIGNER.trim()).unwrap();
        let advert = parsed.demo.expect("valid unsigned demo advert");
        assert_eq!(advert.port, 8878);
        assert_eq!(advert.gateways.len(), 1);
        assert!(advert.gateways[0].ends_with(".onion"));

        let malformed = with_demo.replace("\"powBits\":18", "\"powBits\":\"eighteen\"");
        let parsed = parse_and_verify_document(&malformed, SIGNER.trim()).unwrap();
        assert!(
            parsed.demo.is_none(),
            "bad optional advert does not poison directory"
        );
    }
}

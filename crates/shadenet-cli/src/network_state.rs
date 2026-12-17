//! Network-keyed local state helpers and fail-closed cross-network commitment reuse guard
//! (issue #478 MN1).
//!
//! Prevents accidental cross-chain identity linkage by:
//! 1. Resolving per-network funding wallet paths under `<config_root>/networks/<network>/funding.key`
//!    (using the flat root for `sepolia`).
//! 2. Recording registered commitments in `<network_config_dir>/registrations.json`.
//! 3. Scanning all other known local network state directories (identities, registration ledgers,
//!    and RLN slot cursors) before registration and refusing fail-closed if the same identity
//!    commitment or leaf is already present under another network on this machine.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use shadenet::profile::DEFAULT_NETWORK;
use shadenet::state_paths::{
    is_default_network, normalize_network_key, resolve_config_dir, NETWORKS_SUBDIR,
};

/// Default funding wallet key filename inside a network config directory.
pub const FUNDING_KEY_FILE: &str = "funding.key";
/// Local ledger of commitments registered on a network.
pub const REGISTRATIONS_FILE: &str = "registrations.json";
const REGISTRATION_LOCK_FILE: &str = ".registration.lock";
const LOCK_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct RegistrationRecord {
    commitment: String,
    leaf: String,
    network: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    contract: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chain_id: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RegistrationLedger {
    version: u64,
    #[serde(default)]
    registrations: Vec<RegistrationRecord>,
}

/// Default funding key path for `network` when neither `--funding-key` nor `--identity` is
/// given.
pub fn default_funding_key_path_for_network(network: &str) -> Result<PathBuf, String> {
    let dir = crate::config_file::default_dir_for_network(network)?.ok_or_else(|| {
        "no config directory for the funding wallet; pass --funding-key".to_string()
    })?;
    Ok(dir.join(FUNDING_KEY_FILE))
}

/// True when `dir` belongs to another network's managed state directory (either the legacy
/// un-namespaced config root when `target_network` is not `sepolia`, or
/// `<config_root>/networks/<other>`). Used so `--identity` inside another network's directory
/// never silently picks up that network's sibling `funding.key`.
pub fn is_other_network_config_dir(
    base: Option<&Path>,
    dir: &Path,
    target_network: &str,
) -> Result<bool, String> {
    let target = normalize_network_key(target_network)?;
    let Some(base) = base else {
        return Ok(false);
    };
    let canon =
        |p: &Path| fs::canonicalize(p).map_err(|e| format!("canonicalize {}: {e}", p.display()));
    let present = |p: &Path| match fs::symlink_metadata(p) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("inspect {}: {e}", p.display())),
    };
    let dir_c = canon(dir)?;
    if !present(base)? {
        return Ok(false);
    }
    let base_c = canon(base)?;
    if !is_default_network(&target) && dir_c == base_c {
        return Ok(true);
    }
    let networks_dir = base.join(NETWORKS_SUBDIR);
    if !present(&networks_dir)? {
        return Ok(false);
    }
    let networks_c = canon(&networks_dir)?;
    if let Ok(rel) = dir_c.strip_prefix(&networks_c) {
        if let Some(first) = rel.components().next() {
            let name = first.as_os_str().to_string_lossy();
            if let Ok(other) = normalize_network_key(&name) {
                return Ok(other != target);
            }
        }
    }
    // Also check canonical targets of every directory/symlink under `networks/`, so a symlinked
    // network directory pointing outside `networks/` is still recognized as another network's dir.
    {
        let entries = fs::read_dir(&networks_dir).map_err(|e| {
            format!(
                "cannot inspect network state directories under {}: {e}",
                networks_dir.display()
            )
        })?;
        for entry in entries {
            let entry = entry
                .map_err(|e| format!("cannot read entry under {}: {e}", networks_dir.display()))?;
            let name = entry.file_name().to_string_lossy().to_string();
            let Ok(other) = normalize_network_key(&name) else {
                continue;
            };
            if other == target {
                continue;
            }
            let entry_c = canon(&entry.path())?;
            if dir_c == entry_c || dir_c.starts_with(&entry_c) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[cfg(unix)]
struct LockGuard {
    _file: fs::File,
}

#[cfg(unix)]
fn acquire_lock(config_base: &Path) -> Result<LockGuard, String> {
    use std::os::unix::io::AsRawFd;

    fs::create_dir_all(config_base)
        .map_err(|e| format!("create {}: {e}", config_base.display()))?;
    let lock_path = config_base.join(REGISTRATION_LOCK_FILE);
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| {
            format!(
                "cross-network commitment reservation failed (cannot open lock {}): {e}",
                lock_path.display()
            )
        })?;
    let deadline = Instant::now() + LOCK_TIMEOUT;
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(LockGuard { _file: file });
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock {
            if Instant::now() >= deadline {
                return Err(format!(
                    "cross-network commitment reservation timed out waiting for lock {}",
                    lock_path.display()
                ));
            }
            thread::sleep(Duration::from_millis(25));
            continue;
        }
        return Err(format!(
            "cross-network commitment reservation failed (flock {}): {err}",
            lock_path.display()
        ));
    }
}

#[cfg(not(unix))]
struct LockGuard {
    path: PathBuf,
}

#[cfg(not(unix))]
impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(not(unix))]
fn acquire_lock(config_base: &Path) -> Result<LockGuard, String> {
    fs::create_dir_all(config_base)
        .map_err(|e| format!("create {}: {e}", config_base.display()))?;
    let lock_path = config_base.join(REGISTRATION_LOCK_FILE);
    let deadline = Instant::now() + LOCK_TIMEOUT;
    loop {
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut file) => {
                let _ = writeln!(file, "{}", std::process::id());
                return Ok(LockGuard { path: lock_path });
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "cross-network commitment reservation timed out waiting for lock {}",
                        lock_path.display()
                    ));
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                return Err(format!(
                    "cross-network commitment reservation failed (cannot create lock {}): {e}",
                    lock_path.display()
                ));
            }
        }
    }
}

fn path_exists_checked(path: &Path) -> Result<bool, String> {
    match fs::metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!(
            "cross-network commitment check failed (cannot stat {}): {e}",
            path.display()
        )),
    }
}

fn is_dir_checked(path: &Path) -> Result<bool, String> {
    match fs::metadata(path) {
        Ok(meta) => Ok(meta.is_dir()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!(
            "cross-network commitment check failed (cannot stat {}): {e}",
            path.display()
        )),
    }
}

/// `init` writes both paths, relative to the config directory. Only that layout says which flat
/// files belong to the record; a config that omits either path, or names another, does not.
fn init_layout(cfg: &crate::config_file::ConfigFile) -> bool {
    cfg.identity.as_deref() == Some(Path::new("identity.json"))
        && cfg.proxy_token_file.as_deref() == Some(Path::new("proxy-token"))
        && cfg.cache_dir.is_none()
        && cfg.members.is_none()
}

/// Keep the flat config until last so an interrupted move still blocks both networks.
pub fn migrate_state() -> Result<PathBuf, String> {
    let base = crate::config_file::default_dir().ok_or("no config directory")?;
    let _lock = acquire_lock(&base)?;
    let config = base.join("config.toml");
    let raw = fs::read_to_string(&config).map_err(|e| format!("read {}: {e}", config.display()))?;
    let cfg: crate::config_file::ConfigFile = toml::from_str(&raw).map_err(|e| e.to_string())?;
    let spec = cfg.network.as_deref().ok_or("missing network")?;
    if !init_layout(&cfg) || !Path::new(spec).is_absolute() {
        return Err("expected the layout `init` writes (an absolute deployment record, identity = \"identity.json\" and proxy_token_file = \"proxy-token\", no cache_dir or members); check custom paths and move them by hand".into());
    }
    let network = shadenet::Network::resolve(spec).map_err(|e| e.to_string())?;
    if is_default_network(&network.name) {
        return Err("Sepolia already uses flat state".into());
    }
    let dest = resolve_config_dir(&base, &network.name)?;
    if path_exists_checked(&dest)? {
        return Err(format!(
            "destination {} already exists; refusing to merge",
            dest.display()
        ));
    }
    let mut files = Vec::new();
    for name in [
        "identity.json",
        "proxy-token",
        FUNDING_KEY_FILE,
        REGISTRATIONS_FILE,
        "config.toml",
    ] {
        let path = base.join(name);
        if path_exists_checked(&path)? {
            if !fs::symlink_metadata(&path)
                .map_err(|e| e.to_string())?
                .is_file()
            {
                return Err(format!("not a regular file: {}", path.display()));
            }
            if name == REGISTRATIONS_FILE {
                for r in read_ledger(&path)?.registrations {
                    if r.network != network.name
                        || r.contract.map(|c| (r.chain_id, c.to_ascii_lowercase()))
                            != network.staking_target()
                    {
                        return Err("ledger does not match deployment; refusing migration".into());
                    }
                }
            }
            files.push((path, dest.join(name)));
        }
    }
    if let Some(cache) = shadenet::config::default_cache_dir_for_network(&network.name)? {
        shadenet::state_paths::bind_network_dir(&cache, &network)?;
    }
    shadenet::state_paths::bind_network_dir(&dest, &network)?;
    for (src, dst) in files {
        fs::rename(&src, &dst).map_err(|e| {
            format!(
                "move {}: {e}; files already moved are in {}; finish the move by hand (see Local state and upgrades in crates/README.md)",
                src.display(),
                dest.display()
            )
        })?;
    }
    Ok(dest)
}

/// Atomically check that `(commitment, leaf)` is not used on any other network and durably
/// reserve it in `target_network`'s registration ledger before any registration transaction is
/// broadcast. Fails closed on lock, I/O, slot-root, or parse errors.
pub fn reserve_commitment_for_network(
    target_network: &str,
    commitment: &str,
    leaf: &str,
    contract: &str,
    prepare: impl FnOnce(bool) -> Result<Option<u64>, String>,
) -> Result<bool, String> {
    let config_base = crate::config_file::default_dir().ok_or_else(|| {
        "cross-network commitment reservation failed: no config directory available".to_string()
    })?;
    let slot_base = shadenet::slot::default_root().map_err(|e| {
        format!("cross-network commitment check failed (slot state directory): {e}")
    })?;
    reserve_commitment_in_roots(
        (&config_base, Some(&slot_base)),
        target_network,
        commitment,
        leaf,
        contract,
        prepare,
    )
}

fn reserve_commitment_in_roots(
    (config_base, slot_base): (&Path, Option<&Path>),
    target_network: &str,
    commitment: &str,
    leaf: &str,
    contract: &str,
    prepare: impl FnOnce(bool) -> Result<Option<u64>, String>,
) -> Result<bool, String> {
    let _lock = acquire_lock(config_base)?;
    let recovery = check_commitment_not_used_in_roots(
        Some(config_base),
        slot_base,
        target_network,
        commitment,
        leaf,
    )?;
    // Decide under the same lock as the write. Recovery must confirm an existing stake;
    // only ordinary registration prepares a signer. Either can refuse before reservation.
    let chain_id = prepare(recovery)?;
    record_registered_commitment_in_root(
        config_base,
        target_network,
        commitment,
        leaf,
        contract,
        chain_id,
    )?;
    Ok(recovery)
}

/// True requires read-only confirmation of an existing stake before reservation.
pub fn check_commitment_not_used_in_roots(
    config_base: Option<&Path>,
    slot_base: Option<&Path>,
    target_network: &str,
    commitment: &str,
    leaf: &str,
) -> Result<bool, String> {
    let target = normalize_network_key(target_network)?;

    if let Some(base) = config_base {
        scan_config_root(base, &target, commitment, leaf)?;
    }
    if let Some(slots) = slot_base {
        return scan_slot_root(config_base, slots, &target, commitment, leaf);
    }
    Ok(false)
}

pub fn record_registered_commitment_in_root(
    config_base: &Path,
    network: &str,
    commitment: &str,
    leaf: &str,
    contract: &str,
    chain_id: Option<u64>,
) -> Result<(), String> {
    let net_key = normalize_network_key(network)?;
    let dir = resolve_config_dir(config_base, &net_key)?;
    fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let path = dir.join(REGISTRATIONS_FILE);

    let mut ledger = if path_exists_checked(&path)? {
        read_ledger(&path)?
    } else {
        RegistrationLedger {
            version: 1,
            registrations: Vec::new(),
        }
    };
    if ledger.version == 0 {
        ledger.version = 1;
    }
    let mut already = false;
    for entry in &ledger.registrations {
        if entry.commitment == commitment || entry.leaf == leaf {
            if entry.chain_id != chain_id
                || chain_id.is_none()
                || !entry
                    .contract
                    .as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case(contract))
            {
                return Err(format!(
                    "commitment already reserved for another chain or contract in {}",
                    path.display()
                ));
            }
            already |= entry.commitment == commitment && entry.leaf == leaf;
        }
    }
    if !already {
        ledger.registrations.push(RegistrationRecord {
            commitment: commitment.to_string(),
            leaf: leaf.to_string(),
            network: net_key,
            contract: Some(contract.to_string()),
            chain_id,
        });
    }
    write_ledger_atomic(&path, &ledger)
}

fn refuse(target_network: &str, other_network: &str, evidence: &Path) -> String {
    format!(
        "refusing to register identity commitment on network {target_network:?}: commitment is already present under network {other_network:?} ({}); check on-chain status with `shadenet member-status` before considering a fresh identity; see Local state and upgrades in crates/README.md",
        evidence.display()
    )
}

fn scan_config_root(
    base: &Path,
    target_network: &str,
    commitment: &str,
    leaf: &str,
) -> Result<(), String> {
    if !path_exists_checked(base)? {
        return Ok(());
    }
    let networks_dir = base.join(NETWORKS_SUBDIR);
    if path_exists_checked(&networks_dir)? {
        let entries = fs::read_dir(&networks_dir).map_err(|e| {
            format!(
                "cross-network commitment check failed (cannot read {}): {e}",
                networks_dir.display()
            )
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| {
                format!(
                    "cross-network commitment check failed (cannot read entry in {}): {e}",
                    networks_dir.display()
                )
            })?;
            let path = entry.path();
            if !is_dir_checked(&path)? {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let Ok(other_net) = normalize_network_key(&name) else {
                continue;
            };
            if other_net == target_network {
                continue;
            }
            scan_network_config_dir(&path, &other_net, target_network, commitment, leaf)?;
        }
    }

    let legacy = crate::config_file::legacy_network(base)?;
    if !is_default_network(target_network) {
        let source = if is_default_network(&legacy) {
            DEFAULT_NETWORK
        } else {
            "legacy flat root (see migration in crates/README.md)"
        };
        scan_network_config_dir(base, source, target_network, commitment, leaf)?;
    } else if is_default_network(target_network) && legacy != target_network {
        return Err(format!(
            "legacy config {} selects {legacy}; migrate its state before registration",
            base.join("config.toml").display()
        ));
    }
    Ok(())
}

fn scan_network_config_dir(
    dir: &Path,
    other_network: &str,
    target_network: &str,
    commitment: &str,
    leaf: &str,
) -> Result<(), String> {
    let ledger_path = dir.join(REGISTRATIONS_FILE);
    if path_exists_checked(&ledger_path)? {
        let ledger = read_ledger(&ledger_path)?;
        if ledger
            .registrations
            .iter()
            .any(|entry| entry.commitment == commitment || entry.leaf == leaf)
        {
            return Err(refuse(target_network, other_network, &ledger_path));
        }
    }

    let default_identity = dir.join("identity.json");
    if path_exists_checked(&default_identity)? {
        check_identity_file(
            &default_identity,
            other_network,
            target_network,
            commitment,
            leaf,
        )?;
    }

    let cfg_path = dir.join("config.toml");
    if path_exists_checked(&cfg_path)? {
        let raw = fs::read_to_string(&cfg_path).map_err(|e| {
            format!(
                "cross-network commitment check failed (cannot read {}): {e}",
                cfg_path.display()
            )
        })?;
        let parsed = crate::config_file::parse(&raw, Some(dir)).map_err(|e| {
            format!(
                "cross-network commitment check failed (cannot parse {}): {e}",
                cfg_path.display()
            )
        })?;
        if let Some(id_path) = parsed.identity {
            if id_path != default_identity && path_exists_checked(&id_path)? {
                check_identity_file(&id_path, other_network, target_network, commitment, leaf)?;
            }
        }
    }

    Ok(())
}

fn check_identity_file(
    path: &Path,
    other_network: &str,
    target_network: &str,
    commitment: &str,
    leaf: &str,
) -> Result<(), String> {
    let public = shadenet::identity::read_public(path).map_err(|e| {
        format!(
            "cross-network commitment check failed (cannot inspect {} for network {other_network:?}): {e}",
            path.display()
        )
    })?;
    if public.leaf == leaf {
        return Err(refuse(target_network, other_network, path));
    }
    if public.encrypted {
        let Some(other_limit) = public.limit else {
            return Err(format!(
                "cross-network commitment check failed (encrypted identity {} for network {other_network:?} has no public limit, so same-commitment reuse at another tier cannot be ruled out)",
                path.display()
            ));
        };
        let derived = shadenet_rln::identity::rate_commitment_from_identity_commitment(
            commitment,
            other_limit,
        )
        .map_err(|e| {
            format!(
                "cross-network commitment check failed (cannot derive leaf for {}): {e}",
                path.display()
            )
        })?;
        if derived == public.leaf {
            return Err(refuse(target_network, other_network, path));
        }
        return Ok(());
    }
    let material = shadenet::identity::load(path, || {
        Err(shadenet::Error::Config("encrypted identity".into()))
    })
    .map_err(|e| {
        format!(
            "cross-network commitment check failed (cannot load {} for network {other_network:?}): {e}",
            path.display()
        )
    })?;
    let other_commitment =
        shadenet_rln::identity::identity_commitment_from_identity_secret(&material.secret)
            .map_err(|e| {
                format!(
                    "cross-network commitment check failed (cannot derive commitment from {}): {e}",
                    path.display()
                )
            })?;
    if other_commitment == commitment {
        return Err(refuse(target_network, other_network, path));
    }
    Ok(())
}

fn other_network_directory(base: &Path, target: &str) -> Result<bool, String> {
    let dir = base.join(NETWORKS_SUBDIR);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("inspect {}: {e}", dir.display())),
    };
    for entry in entries {
        let entry = entry.map_err(|e| format!("inspect {}: {e}", dir.display()))?;
        if normalize_network_key(&entry.file_name().to_string_lossy()).as_deref() != Ok(target)
            && fs::metadata(entry.path())
                .map_err(|e| format!("inspect {}: {e}", entry.path().display()))?
                .is_dir()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn scan_slot_root(
    config_base: Option<&Path>,
    slot_base: &Path,
    target_network: &str,
    commitment: &str,
    leaf: &str,
) -> Result<bool, String> {
    if !path_exists_checked(slot_base)? {
        return Ok(false);
    }
    let commitment_file = format!("{commitment}.json");
    let leaf_file = format!("{leaf}.json");

    let networks_dir = slot_base.join(NETWORKS_SUBDIR);
    if path_exists_checked(&networks_dir)? {
        let entries = fs::read_dir(&networks_dir).map_err(|e| {
            format!(
                "cross-network commitment check failed (cannot read {}): {e}",
                networks_dir.display()
            )
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| {
                format!(
                    "cross-network commitment check failed (cannot read entry in {}): {e}",
                    networks_dir.display()
                )
            })?;
            let path = entry.path();
            if !is_dir_checked(&path)? {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let Ok(other_net) = normalize_network_key(&name) else {
                continue;
            };
            if other_net == target_network {
                continue;
            }
            for candidate in [&commitment_file, &leaf_file] {
                let cursor = path.join(candidate);
                if path_exists_checked(&cursor)? {
                    return Err(refuse(target_network, &other_net, &cursor));
                }
            }
        }
    }

    // An ambiguous Sepolia upgrade can recover an existing stake, never create one.
    for candidate in [&commitment_file, &leaf_file] {
        let cursor = slot_base.join(candidate);
        if path_exists_checked(&cursor)? {
            if let Some(base) = config_base {
                let ledger = resolve_config_dir(base, target_network)?.join(REGISTRATIONS_FILE);
                if path_exists_checked(&ledger)?
                    && read_ledger(&ledger)?
                        .registrations
                        .iter()
                        .any(|r| r.network == target_network && r.commitment == commitment)
                {
                    continue;
                }
                if is_default_network(target_network)
                    && !path_exists_checked(&ledger)?
                    && (other_network_directory(base, target_network)?
                        || other_network_directory(slot_base, target_network)?)
                {
                    return Ok(true);
                }
                if is_default_network(target_network)
                    && !other_network_directory(base, target_network)?
                    && !other_network_directory(slot_base, target_network)?
                {
                    continue;
                }
            }
            return Err(format!("refusing registration on {target_network}: shared cursor {} has no matching target reservation; check on-chain status with `shadenet member-status` before considering a fresh identity",cursor.display()));
        }
    }
    Ok(false)
}

fn read_ledger(path: &Path) -> Result<RegistrationLedger, String> {
    let raw = fs::read_to_string(path).map_err(|e| {
        format!(
            "cross-network commitment check failed (cannot read {}): {e}",
            path.display()
        )
    })?;
    serde_json::from_str(&raw).map_err(|e| {
        format!(
            "cross-network commitment check failed (corrupt registration ledger {}): {e}",
            path.display()
        )
    })
}

fn write_ledger_atomic(path: &Path, ledger: &RegistrationLedger) -> Result<(), String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let temp = parent.join(format!(".{}.registrations.tmp", std::process::id()));
    let body = serde_json::to_string_pretty(ledger)
        .map_err(|e| format!("serialize registration ledger: {e}"))?
        + "\n";
    let mut file = crate::enroll::private_open(&temp)?;
    let write_res = file
        .write_all(body.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&temp);
        return Err(format!("write {}: {e}", path.display()));
    }
    if let Err(e) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(format!("replace {}: {e}", path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "shadenet-netstate-unit-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_identity(
        seed_byte: u8,
        limit: u64,
    ) -> (shadenet_rln::identity::IdentityMaterial, String) {
        let mat = shadenet_rln::identity::derive_identity(
            &format!("0x{}", format!("{seed_byte:02x}").repeat(32)),
            limit,
        )
        .unwrap();
        let commitment =
            shadenet_rln::identity::identity_commitment_from_identity_secret(&mat.identity_secret)
                .unwrap();
        (mat, commitment)
    }

    #[test]
    fn refuses_commitment_already_present_in_another_networks_identity_or_ledger() {
        let root = temp_dir("cross-id");
        let cfg = root.join("cfg");
        let slots = root.join("slots");
        let (mat, commitment) = sample_identity(0x42, 8);

        // Write sepolia identity under cfg/networks/sepolia/identity.json.
        let sep_dir = cfg.join("networks").join("sepolia");
        fs::create_dir_all(&sep_dir).unwrap();
        fs::write(
            sep_dir.join("identity.json"),
            serde_json::json!({
                "identitySecret": mat.identity_secret,
                "leaf": mat.leaf,
                "limit": mat.limit,
            })
            .to_string(),
        )
        .unwrap();

        // Registering on the SAME network (sepolia) is allowed.
        check_commitment_not_used_in_roots(
            Some(&cfg),
            Some(&slots),
            "sepolia",
            &commitment,
            &mat.leaf,
        )
        .unwrap();

        // Registering on a DIFFERENT network (mainnet) is refused.
        let err = check_commitment_not_used_in_roots(
            Some(&cfg),
            Some(&slots),
            "mainnet",
            &commitment,
            &mat.leaf,
        )
        .unwrap_err();
        assert!(err.contains("sepolia") && err.contains("mainnet"), "{err}");

        // Even with a different tier (different leaf, same commitment), mainnet is still refused.
        let other_tier_leaf =
            shadenet_rln::identity::rate_commitment_from_identity_commitment(&commitment, 16)
                .unwrap();
        let err_tier = check_commitment_not_used_in_roots(
            Some(&cfg),
            Some(&slots),
            "mainnet",
            &commitment,
            &other_tier_leaf,
        )
        .unwrap_err();
        assert!(
            err_tier.contains("sepolia") && err_tier.contains("mainnet"),
            "{err_tier}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn refuses_commitment_matching_encrypted_identity_even_at_different_tier() {
        let root = temp_dir("cross-enc");
        let cfg = root.join("cfg");
        let (mat, commitment) = sample_identity(0x77, 4);

        let sep_dir = cfg.join("networks").join("sepolia");
        fs::create_dir_all(&sep_dir).unwrap();
        let encrypted_json = shadenet::identity::serialize(
            &shadenet::identity::IdentityMaterial {
                secret: zeroize::Zeroizing::new(mat.identity_secret.clone()),
                leaf: mat.leaf.clone(),
                limit: Some(mat.limit),
            },
            Some("test-passphrase"),
            10,
        )
        .unwrap();
        fs::write(sep_dir.join("identity.json"), encrypted_json).unwrap();

        // Different tier (16 vs 4), so leaf differs, yet commitment is identical.
        let mainnet_leaf =
            shadenet_rln::identity::rate_commitment_from_identity_commitment(&commitment, 16)
                .unwrap();
        let err = check_commitment_not_used_in_roots(
            Some(&cfg),
            None,
            "mainnet",
            &commitment,
            &mainnet_leaf,
        )
        .unwrap_err();
        assert!(err.contains("sepolia") && err.contains("mainnet"), "{err}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn refuses_commitment_present_in_registration_ledger_or_slot_cursor() {
        let root = temp_dir("cross-ledger-slot");
        let cfg = root.join("cfg");
        let slots = root.join("slots");
        let (mat, commitment) = sample_identity(0x99, 8);

        // Record registration on sepolia.
        record_registered_commitment_in_root(
            &cfg,
            "sepolia",
            &commitment,
            &mat.leaf,
            "0x1111111111111111111111111111111111111111",
            Some(11_155_111),
        )
        .unwrap();

        let err = check_commitment_not_used_in_roots(
            Some(&cfg),
            Some(&slots),
            "mainnet-fork",
            &commitment,
            &mat.leaf,
        )
        .unwrap_err();
        assert!(
            err.contains("sepolia") && err.contains("mainnet-fork"),
            "{err}"
        );

        // A matching reservation still permits the shared cursor on a multi-network machine.
        fs::create_dir_all(&slots).unwrap();
        fs::write(slots.join(format!("{commitment}.json")), "{}").unwrap();
        fs::create_dir_all(cfg.join("networks/staging")).unwrap();
        check_commitment_not_used_in_roots(
            Some(&cfg),
            Some(&slots),
            "sepolia",
            &commitment,
            &mat.leaf,
        )
        .unwrap();

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn shared_cursor_alone_never_authorizes_a_non_default_network() {
        let root = temp_dir("nondefault-shared");
        let slots = root.join("slots");
        fs::create_dir_all(&slots).unwrap();
        fs::write(slots.join("123.json"), "{}").unwrap();
        let err = check_commitment_not_used_in_roots(
            Some(&root.join("cfg")),
            Some(&slots),
            "staging",
            "123",
            "456",
        )
        .unwrap_err();
        assert!(err.contains("shared cursor") && err.contains("shadenet member-status"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn legacy_sepolia_state_is_not_hidden_by_editing_legacy_config_to_mainnet() {
        let root = temp_dir("legacy-rewrite");
        let cfg = root.join("cfg");
        let slots = root.join("slots");
        let (mat, commitment) = sample_identity(0x77, 8);
        fs::create_dir_all(&cfg).unwrap();
        fs::write(cfg.join("config.toml"), "network = \"mainnet\"\n").unwrap();
        fs::write(
            cfg.join("identity.json"),
            serde_json::json!({
                "identitySecret": mat.identity_secret,
                "leaf": mat.leaf,
                "limit": mat.limit,
            })
            .to_string(),
        )
        .unwrap();

        let err = check_commitment_not_used_in_roots(
            Some(&cfg),
            Some(&slots),
            "mainnet",
            &commitment,
            &mat.leaf,
        )
        .unwrap_err();
        assert!(
            err.contains("legacy flat root") && err.contains("mainnet"),
            "{err}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn encrypted_identity_without_public_limit_fails_closed() {
        let root = temp_dir("enc-no-limit");
        let cfg = root.join("cfg");
        let slots = root.join("slots");
        let (mat, commitment) = sample_identity(0x88, 8);
        let sep_dir = cfg.join("networks").join("sepolia");
        fs::create_dir_all(&sep_dir).unwrap();
        let (other_mat, _) = sample_identity(0xaa, 4);
        let encrypted_json = shadenet::identity::serialize(
            &shadenet::identity::IdentityMaterial {
                secret: zeroize::Zeroizing::new(other_mat.identity_secret),
                leaf: other_mat.leaf,
                limit: None,
            },
            Some("test-passphrase"),
            10,
        )
        .unwrap();
        fs::write(sep_dir.join("identity.json"), encrypted_json).unwrap();

        let err = check_commitment_not_used_in_roots(
            Some(&cfg),
            Some(&slots),
            "mainnet",
            &commitment,
            &mat.leaf,
        )
        .unwrap_err();
        assert!(err.contains("no public limit"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn atomic_reservation_blocks_subsequent_registration_on_other_network() {
        let root = temp_dir("reserve");
        let cfg = root.join("cfg");
        let slots = root.join("slots");
        let (mat, commitment) = sample_identity(0x99, 8);

        reserve_commitment_in_roots(
            (&cfg, Some(&slots)),
            "sepolia",
            &commitment,
            &mat.leaf,
            "0x1111111111111111111111111111111111111111",
            |recovery| {
                assert!(!recovery);
                Ok(Some(11155111))
            },
        )
        .unwrap();

        let err = reserve_commitment_in_roots(
            (&cfg, Some(&slots)),
            "mainnet",
            &commitment,
            &mat.leaf,
            "0x2222222222222222222222222222222222222222",
            |recovery| {
                assert!(!recovery);
                Ok(Some(1))
            },
        )
        .unwrap_err();
        assert!(err.contains("sepolia") && err.contains("mainnet"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn concurrent_reservations_for_two_networks_allow_only_one() {
        let root = temp_dir("reserve-concurrent");
        let cfg = root.join("cfg");
        let slots = root.join("slots");
        let (mat, commitment) = sample_identity(0xab, 8);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));

        let b1 = barrier.clone();
        let cfg1 = cfg.clone();
        let slots1 = slots.clone();
        let c1 = commitment.clone();
        let l1 = mat.leaf.clone();
        let t1 = thread::spawn(move || {
            b1.wait();
            reserve_commitment_in_roots(
                (&cfg1, Some(&slots1)),
                "sepolia",
                &c1,
                &l1,
                "0x1111111111111111111111111111111111111111",
                |recovery| {
                    assert!(!recovery);
                    Ok(Some(11155111))
                },
            )
        });

        let b2 = barrier.clone();
        let cfg2 = cfg.clone();
        let slots2 = slots.clone();
        let c2 = commitment.clone();
        let l2 = mat.leaf.clone();
        let t2 = thread::spawn(move || {
            b2.wait();
            reserve_commitment_in_roots(
                (&cfg2, Some(&slots2)),
                "mainnet",
                &c2,
                &l2,
                "0x2222222222222222222222222222222222222222",
                |recovery| {
                    assert!(!recovery);
                    Ok(Some(1))
                },
            )
        });

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert_eq!(
            usize::from(r1.is_ok()) + usize::from(r2.is_ok()),
            1,
            "exactly one concurrent network reservation must win: r1={r1:?}, r2={r2:?}"
        );
        let loser_err = r1.err().or_else(|| r2.err()).unwrap();
        assert!(
            loser_err.contains("already present under network"),
            "loser must fail for cross-network conflict, got: {loser_err}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_other_network_dir_outside_networks_is_detected() {
        let root = temp_dir("symlink-dir");
        let external = root.join("external-sepolia");
        fs::create_dir_all(&external).unwrap();
        let xdg = root.join("xdg");
        let shadenet_cfg = xdg.join("shadenet");
        fs::create_dir_all(shadenet_cfg.join(NETWORKS_SUBDIR)).unwrap();
        std::os::unix::fs::symlink(
            &external,
            shadenet_cfg.join(NETWORKS_SUBDIR).join("sepolia"),
        )
        .unwrap();
        let res = is_other_network_config_dir(Some(&shadenet_cfg), &external, "mainnet");
        std::os::unix::fs::symlink(
            root.join("missing"),
            shadenet_cfg.join(NETWORKS_SUBDIR).join("staging"),
        )
        .unwrap();
        let broken = is_other_network_config_dir(Some(&shadenet_cfg), &root, "mainnet");
        assert!(res.unwrap());
        assert!(broken.unwrap_err().contains("canonicalize"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn migration_needs_both_init_paths() {
        let parse = |raw: &str| -> crate::config_file::ConfigFile { toml::from_str(raw).unwrap() };
        let full =
            "network = '/r.json'\nidentity = 'identity.json'\nproxy_token_file = 'proxy-token'\n";
        assert!(init_layout(&parse(full)));
        for raw in [
            "network = '/r.json'\n",
            "network = '/r.json'\nidentity = 'identity.json'\n",
            "network = '/r.json'\nproxy_token_file = 'proxy-token'\n",
            "network = '/r.json'\nidentity = 'id.json'\nproxy_token_file = 'proxy-token'\n",
            "network = '/r.json'\nidentity = 'identity.json'\nproxy_token_file = '/t'\n",
        ] {
            assert!(!init_layout(&parse(raw)), "{raw}");
        }
        assert!(!init_layout(&parse(&format!("{full}cache_dir = 'c'\n"))));
        assert!(!init_layout(&parse(&format!("{full}members = 'm.json'\n"))));
    }

    #[test]
    fn corrupt_registration_ledger_fails_closed() {
        let root = temp_dir("corrupt-ledger");
        let cfg = root.join("cfg");
        let sep_dir = cfg.join("networks").join("sepolia");
        fs::create_dir_all(&sep_dir).unwrap();
        fs::write(sep_dir.join(REGISTRATIONS_FILE), "{not valid json").unwrap();

        let err = check_commitment_not_used_in_roots(Some(&cfg), None, "mainnet", "123", "456")
            .unwrap_err();
        assert!(err.contains("corrupt registration ledger"), "{err}");

        let _ = fs::remove_dir_all(&root);
    }
}

//! Network-keyed local state helpers and fail-closed cross-network commitment reuse guard
//! (issue #478 MN1).
//!
//! Prevents accidental cross-chain identity linkage by:
//! 1. Resolving per-network funding wallet paths under `<config_root>/networks/<network>/funding.key`
//!    (preserving legacy un-namespaced `sepolia` installs).
//! 2. Recording registered commitments in `<network_config_dir>/registrations.json`.
//! 3. Scanning all other known local network state directories (identities, registration ledgers,
//!    and RLN slot cursors) before registration and refusing fail-closed if the same identity
//!    commitment or leaf is already present under another network on this machine.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use shadenet::profile::DEFAULT_NETWORK;
use shadenet::state_paths::{
    has_legacy_config_state, is_default_network, network_key_from_spec, normalize_network_key,
    resolve_config_dir, NETWORKS_SUBDIR,
};

/// Default funding wallet key filename inside a network config directory.
pub const FUNDING_KEY_FILE: &str = "funding.key";
/// Local ledger of commitments registered on a network.
pub const REGISTRATIONS_FILE: &str = "registrations.json";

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

/// Refuse to register `(commitment, leaf)` on `target_network` if the same identity commitment or
/// leaf is already present or registered under any other network on this machine.
///
/// Fails closed if another network's local state directory or metadata file exists but cannot be
/// read or parsed.
pub fn ensure_commitment_not_used_on_other_network(
    target_network: &str,
    commitment: &str,
    leaf: &str,
) -> Result<(), String> {
    let config_base = crate::config_file::default_dir();
    let slot_base = shadenet::slot::default_root().ok();
    check_commitment_not_used_in_roots(
        config_base.as_deref(),
        slot_base.as_deref(),
        target_network,
        commitment,
        leaf,
    )
}

/// Pure-path core of [`ensure_commitment_not_used_on_other_network`], for deterministic tests.
pub fn check_commitment_not_used_in_roots(
    config_base: Option<&Path>,
    slot_base: Option<&Path>,
    target_network: &str,
    commitment: &str,
    leaf: &str,
) -> Result<(), String> {
    let target = normalize_network_key(target_network)?;

    if let Some(base) = config_base {
        scan_config_root(base, &target, commitment, leaf)?;
    }
    if let Some(slots) = slot_base {
        scan_slot_root(slots, &target, commitment, leaf)?;
    }
    Ok(())
}

/// Record a registered commitment under `network`'s config directory so future registrations on
/// other networks refuse reuse even if `identity.json` is later moved or removed.
pub fn record_registered_commitment(
    network: &str,
    commitment: &str,
    leaf: &str,
    contract: &str,
    chain_id: Option<u64>,
) -> Result<(), String> {
    let Some(base) = crate::config_file::default_dir() else {
        return Ok(());
    };
    record_registered_commitment_in_root(&base, network, commitment, leaf, contract, chain_id)
}

/// Pure-path core of [`record_registered_commitment`], for tests.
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

    let mut ledger = if path.exists() {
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
    let already = ledger
        .registrations
        .iter()
        .any(|entry| entry.commitment == commitment && entry.leaf == leaf);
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
        "refusing to register identity commitment on network {target_network:?}: commitment is already present under network {other_network:?} ({}); generate a fresh identity for {target_network:?} with `shadenet --network {target_network} init` to avoid cross-network identity linkage",
        evidence.display()
    )
}

fn scan_config_root(
    base: &Path,
    target_network: &str,
    commitment: &str,
    leaf: &str,
) -> Result<(), String> {
    if !base.exists() {
        return Ok(());
    }
    let networks_dir = base.join(NETWORKS_SUBDIR);
    if networks_dir.exists() {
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
            if !path.is_dir() {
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

    // Legacy un-namespaced root config dir (defaults to sepolia unless its config.toml says
    // otherwise).
    if has_legacy_config_state(base) || base.join(REGISTRATIONS_FILE).exists() {
        let legacy_net = infer_legacy_network(base)?;
        if legacy_net != target_network {
            scan_network_config_dir(base, &legacy_net, target_network, commitment, leaf)?;
        }
    }
    Ok(())
}

fn infer_legacy_network(base: &Path) -> Result<String, String> {
    let cfg_path = base.join("config.toml");
    if !cfg_path.exists() {
        return Ok(DEFAULT_NETWORK.to_string());
    }
    let raw = fs::read_to_string(&cfg_path).map_err(|e| {
        format!(
            "cross-network commitment check failed (cannot read {}): {e}",
            cfg_path.display()
        )
    })?;
    let parsed = crate::config_file::parse(&raw, Some(base)).map_err(|e| {
        format!(
            "cross-network commitment check failed (cannot parse {}): {e}",
            cfg_path.display()
        )
    })?;
    match parsed.network.as_deref() {
        Some(spec) => {
            network_key_from_spec(Some(spec)).or_else(|_| Ok(DEFAULT_NETWORK.to_string()))
        }
        None => Ok(DEFAULT_NETWORK.to_string()),
    }
}

fn scan_network_config_dir(
    dir: &Path,
    other_network: &str,
    target_network: &str,
    commitment: &str,
    leaf: &str,
) -> Result<(), String> {
    let ledger_path = dir.join(REGISTRATIONS_FILE);
    if ledger_path.exists() {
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
    if default_identity.exists() {
        check_identity_file(
            &default_identity,
            other_network,
            target_network,
            commitment,
            leaf,
        )?;
    }

    let cfg_path = dir.join("config.toml");
    if cfg_path.exists() {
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
            if id_path != default_identity && id_path.exists() {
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
        if let Some(other_limit) = public.limit {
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

fn scan_slot_root(
    slot_base: &Path,
    target_network: &str,
    commitment: &str,
    leaf: &str,
) -> Result<(), String> {
    if !slot_base.exists() {
        return Ok(());
    }
    let commitment_file = format!("{commitment}.json");
    let leaf_file = format!("{leaf}.json");

    let networks_dir = slot_base.join(NETWORKS_SUBDIR);
    if networks_dir.exists() {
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
            if !path.is_dir() {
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
                if cursor.exists() {
                    return Err(refuse(target_network, &other_net, &cursor));
                }
            }
        }
    }

    // Legacy un-namespaced slot cursors belong to default network (sepolia).
    if !is_default_network(target_network) {
        for candidate in [&commitment_file, &leaf_file] {
            let cursor = slot_base.join(candidate);
            if cursor.exists() {
                return Err(refuse(target_network, DEFAULT_NETWORK, &cursor));
            }
        }
    }
    Ok(())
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

        // Now test legacy slot cursor detection with empty config root.
        let empty_cfg = root.join("empty-cfg");
        fs::create_dir_all(&slots).unwrap();
        fs::write(slots.join(format!("{commitment}.json")), "{}").unwrap();
        let err_slot = check_commitment_not_used_in_roots(
            Some(&empty_cfg),
            Some(&slots),
            "mainnet",
            &commitment,
            &mat.leaf,
        )
        .unwrap_err();
        assert!(
            err_slot.contains("sepolia") && err_slot.contains("mainnet"),
            "{err_slot}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn fails_closed_on_corrupt_ledger_in_another_network() {
        let root = temp_dir("corrupt");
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

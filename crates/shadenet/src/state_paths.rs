//! Network-keyed local state path resolution with backward compatibility for legacy Sepolia
//! installs (issue #478 MN1).
//!
//! Layout under a base directory `<base>`:
//! - Namespaced (all networks, and new default `sepolia` installs):
//!   `<base>/networks/<network>/...`
//! - Legacy un-namespaced (`sepolia` only, when legacy files already exist and
//!   `<base>/networks/sepolia` does not):
//!   `<base>/...`
//!
//! Non-default networks (for example `mainnet`, `mainnet-fork`, `sepolia-staging`) NEVER fall
//! back to the legacy un-namespaced directory.

use std::path::{Path, PathBuf};

use crate::profile::DEFAULT_NETWORK;

/// Subdirectory holding per-network isolated state directories.
pub const NETWORKS_SUBDIR: &str = "networks";

/// Validate and normalize a network name into a safe single path component.
///
/// Accepts lowercase ASCII letters, digits, `-`, `_`, and `.` (not leading or trailing `.`,
/// never `.` or `..`, and never path separators).
pub fn normalize_network_key(network: &str) -> Result<String, String> {
    let trimmed = network.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err("network name cannot be empty".into());
    }
    if trimmed == "." || trimmed == ".." || trimmed.starts_with('.') || trimmed.ends_with('.') {
        return Err(format!("invalid network name {network:?}"));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "network name {network:?} contains unsupported path characters"
        ));
    }
    Ok(trimmed)
}

/// Resolve a normalized network key from an optional `--network` / `SHADENET_NETWORK` spec.
///
/// If `spec` names a deployment JSON file (or a directory containing `deployment.json`), reads
/// its `"network"` field when present. Empty/absent defaults to `sepolia`.
pub fn network_key_from_spec(spec: Option<&str>) -> Result<String, String> {
    let Some(raw) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(DEFAULT_NETWORK.to_string());
    };
    let path = Path::new(raw);
    let record_path = if path.is_file() {
        Some(path.to_path_buf())
    } else if path.is_dir() && path.join("deployment.json").is_file() {
        Some(path.join("deployment.json"))
    } else {
        None
    };
    if let Some(file_path) = record_path {
        let text = std::fs::read_to_string(&file_path)
            .map_err(|e| format!("read {}: {e}", file_path.display()))?;
        let value: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| format!("{} is not JSON: {e}", file_path.display()))?;
        if let Some(name) = value.get("network").and_then(serde_json::Value::as_str) {
            return normalize_network_key(name);
        }
        if let Some(stem) = file_path.file_stem().and_then(|s| s.to_str()) {
            return normalize_network_key(stem);
        }
        return Err(format!(
            "deployment record {} has no valid network name",
            file_path.display()
        ));
    }
    normalize_network_key(raw)
}

/// True when `normalized_key` is the default bundled network (`sepolia`).
pub fn is_default_network(normalized_key: &str) -> bool {
    normalized_key == DEFAULT_NETWORK
}

/// True when the legacy un-namespaced config directory already contains Sepolia client files.
pub fn has_legacy_config_state(base_config_dir: &Path) -> bool {
    ["config.toml", "identity.json", "funding.key", "proxy-token"]
        .iter()
        .any(|name| base_config_dir.join(name).exists())
}

/// Resolve the per-network config directory (`config.toml`, `identity.json`, `funding.key`,
/// `proxy-token`) under `base_config_dir`.
///
/// For `sepolia`: preserves an existing legacy un-namespaced layout when `networks/sepolia` does
/// not exist yet. For all other networks: always returns `<base>/networks/<network>`.
pub fn resolve_config_dir(base_config_dir: &Path, network: &str) -> Result<PathBuf, String> {
    let key = normalize_network_key(network)?;
    let namespaced = base_config_dir.join(NETWORKS_SUBDIR).join(&key);
    if is_default_network(&key) && !namespaced.exists() && has_legacy_config_state(base_config_dir)
    {
        return Ok(base_config_dir.to_path_buf());
    }
    Ok(namespaced)
}

/// Resolve the per-network slot cursor file under `base_slot_dir`.
///
/// For `sepolia`: preserves an existing legacy un-namespaced `<base>/<key>.json` cursor so a
/// mid-epoch upgrade never resets the slot counter. For all other networks: always returns
/// `<base>/networks/<network>/<key>.json`.
pub fn resolve_slot_path(
    base_slot_dir: &Path,
    key: &str,
    network: &str,
) -> Result<PathBuf, String> {
    if key.is_empty() || !key.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("slot-state key is not a canonical decimal field element".into());
    }
    let net = normalize_network_key(network)?;
    let file_name = format!("{key}.json");
    let namespaced = base_slot_dir
        .join(NETWORKS_SUBDIR)
        .join(&net)
        .join(&file_name);
    if is_default_network(&net) && !namespaced.exists() {
        let legacy = base_slot_dir.join(&file_name);
        if legacy.exists() {
            return Ok(legacy);
        }
    }
    Ok(namespaced)
}

/// Resolve the per-network cache directory (canopy LKG and node health) under `base_cache_dir`.
///
/// For `sepolia`: preserves an existing legacy un-namespaced cache when `networks/sepolia` does
/// not exist yet. For all other networks: always returns `<base>/networks/<network>`.
pub fn resolve_cache_dir(base_cache_dir: &Path, network: &str) -> Result<PathBuf, String> {
    let key = normalize_network_key(network)?;
    let namespaced = base_cache_dir.join(NETWORKS_SUBDIR).join(&key);
    let has_legacy =
        base_cache_dir.join("canopy.json").exists() || base_cache_dir.join("health.json").exists();
    if is_default_network(&key) && !namespaced.exists() && has_legacy {
        return Ok(base_cache_dir.to_path_buf());
    }
    Ok(namespaced)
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
            "shadenet-state-paths-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn normalize_network_key_accepts_valid_names_and_rejects_traversal() {
        assert_eq!(normalize_network_key("sepolia").unwrap(), "sepolia");
        assert_eq!(normalize_network_key("MainNet").unwrap(), "mainnet");
        assert_eq!(
            normalize_network_key(" mainnet-fork ").unwrap(),
            "mainnet-fork"
        );
        assert_eq!(
            normalize_network_key("sepolia_staging.1").unwrap(),
            "sepolia_staging.1"
        );

        for bad in ["", "   ", ".", "..", ".hidden", "../mainnet", "a/b", "a\\b"] {
            assert!(
                normalize_network_key(bad).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn distinct_paths_for_sepolia_and_mainnet() {
        let root = temp_dir("distinct");
        let cfg = root.join("cfg");
        let slots = root.join("slots");
        let cache = root.join("cache");

        let sep_cfg = resolve_config_dir(&cfg, "sepolia").unwrap();
        let main_cfg = resolve_config_dir(&cfg, "mainnet").unwrap();
        assert_eq!(sep_cfg, cfg.join("networks").join("sepolia"));
        assert_eq!(main_cfg, cfg.join("networks").join("mainnet"));
        assert_ne!(sep_cfg, main_cfg);

        let sep_slot = resolve_slot_path(&slots, "12345", "sepolia").unwrap();
        let main_slot = resolve_slot_path(&slots, "12345", "mainnet").unwrap();
        assert_eq!(
            sep_slot,
            slots.join("networks").join("sepolia").join("12345.json")
        );
        assert_eq!(
            main_slot,
            slots.join("networks").join("mainnet").join("12345.json")
        );
        assert_ne!(sep_slot, main_slot);

        let sep_cache = resolve_cache_dir(&cache, "sepolia").unwrap();
        let main_cache = resolve_cache_dir(&cache, "mainnet").unwrap();
        assert_eq!(sep_cache, cache.join("networks").join("sepolia"));
        assert_eq!(main_cache, cache.join("networks").join("mainnet"));
        assert_ne!(sep_cache, main_cache);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_sepolia_layout_is_preserved_without_leaking_to_mainnet() {
        let root = temp_dir("legacy");
        let cfg = root.join("cfg");
        let slots = root.join("slots");
        let cache = root.join("cache");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::create_dir_all(&slots).unwrap();
        std::fs::create_dir_all(&cache).unwrap();

        std::fs::write(cfg.join("config.toml"), "network = \"sepolia\"\n").unwrap();
        std::fs::write(slots.join("12345.json"), "{}").unwrap();
        std::fs::write(cache.join("canopy.json"), "{}").unwrap();

        // Legacy sepolia resolves to the un-namespaced directories.
        assert_eq!(resolve_config_dir(&cfg, "sepolia").unwrap(), cfg);
        assert_eq!(
            resolve_slot_path(&slots, "12345", "sepolia").unwrap(),
            slots.join("12345.json")
        );
        assert_eq!(resolve_cache_dir(&cache, "sepolia").unwrap(), cache);

        // Mainnet NEVER falls back to the legacy sepolia layout.
        assert_eq!(
            resolve_config_dir(&cfg, "mainnet").unwrap(),
            cfg.join("networks").join("mainnet")
        );
        assert_eq!(
            resolve_slot_path(&slots, "12345", "mainnet").unwrap(),
            slots.join("networks").join("mainnet").join("12345.json")
        );
        assert_eq!(
            resolve_cache_dir(&cache, "mainnet").unwrap(),
            cache.join("networks").join("mainnet")
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn trailing_dot_network_names_are_rejected() {
        assert!(normalize_network_key("sepolia.").is_err());
        assert!(normalize_network_key("mainnet..").is_err());
        assert!(normalize_network_key(".sepolia").is_err());
    }
}

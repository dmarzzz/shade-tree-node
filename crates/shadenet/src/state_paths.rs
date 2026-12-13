//! Network-keyed local state path resolution with backward compatibility for legacy Sepolia
//! installs (issue #478 MN1).
//!
//! Sepolia uses the flat config and cache roots. Other networks use `<base>/networks/<key>`.
//!
//! Non-default networks (for example `mainnet`, `mainnet-fork`, `sepolia-staging`) NEVER fall
//! back to the legacy config/cache directory. Slot cursors remain shared across networks.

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
        return record_network_key(&file_path, &value);
    }
    normalize_network_key(raw)
}

/// A record's declared network, or its filename stem for older records.
pub(crate) fn record_network_key(path: &Path, value: &serde_json::Value) -> Result<String, String> {
    let name = match value.get("network") {
        Some(value) => value.as_str(),
        None => path.file_stem().and_then(|stem| stem.to_str()),
    }
    .ok_or_else(|| {
        format!(
            "deployment record {} has no valid network name",
            path.display()
        )
    })?;
    let key = normalize_network_key(name)?;
    if is_default_network(&key) {
        let record =
            crate::Network::from_json(&key, &value.to_string()).map_err(|e| e.to_string())?;
        let bundled = crate::Network::bundled(DEFAULT_NETWORK).map_err(|e| e.to_string())?;
        if record.staking_target() != bundled.staking_target() {
            return Err("sepolia is reserved for the bundled chain and contract".into());
        }
    }
    Ok(key)
}

/// Pin `dir` to the network's staking chain and contract, or refuse a different pair.
///
/// The pin is written to a temporary file in `dir` and published with a hard link, which fails
/// when the name exists, so a concurrent first use cannot overwrite it and an interrupted write
/// never leaves a partial `staking-target.json` behind.
pub fn bind_network_dir(dir: &Path, network: &crate::Network) -> Result<(), String> {
    if is_default_network(&network.name) {
        return Ok(());
    }
    let target = network.staking_target();
    if matches!(target, Some((None, _))) {
        return Err("network state requires a staking chain id".into());
    }
    let expected = serde_json::to_vec(&target).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let path = dir.join(STAKING_TARGET_FILE);
    let publication = match std::fs::symlink_metadata(&path) {
        Ok(_) => Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => publish_new(dir, &path, &expected),
        Err(e) => Err(e),
    };
    match publication {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let stored =
                std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
            if stored != expected {
                return Err(format!(
                    "{} belongs to a different chain or contract ({} does not match {})",
                    dir.display(),
                    path.display(),
                    String::from_utf8_lossy(&expected)
                ));
            }
            Ok(())
        }
        Err(e) => Err(format!("bind {}: {e}", path.display())),
    }
}

/// File in each managed non-default directory that records its staking chain and contract.
pub const STAKING_TARGET_FILE: &str = "staking-target.json";

/// Create `path` with `contents` only if it does not exist, never exposing a partial file.
fn publish_new(dir: &Path, path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let (temp, mut file) = loop {
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let temp = dir.join(format!(
            ".{STAKING_TARGET_FILE}.{}.{seq}.tmp",
            std::process::id()
        ));
        match std::fs::File::create_new(&temp) {
            Ok(file) => break (temp, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let result = file.write_all(contents).and_then(|()| file.sync_all());
    drop(file);
    let published = result.and_then(|()| std::fs::hard_link(&temp, path));
    let _ = std::fs::remove_file(temp);
    published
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
pub fn resolve_config_dir(base_config_dir: &Path, network: &str) -> Result<PathBuf, String> {
    let key = normalize_network_key(network)?;
    Ok(if is_default_network(&key) {
        base_config_dir.to_owned()
    } else {
        base_config_dir.join(NETWORKS_SUBDIR).join(key)
    })
}

/// Shared Rust/JS cursor: one budget per commitment across all networks.
pub fn resolve_slot_path(
    base_slot_dir: &Path,
    key: &str,
    network: &str,
) -> Result<PathBuf, String> {
    if key.is_empty() || !key.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("slot-state key is not a canonical decimal field element".into());
    }
    normalize_network_key(network)?;
    Ok(base_slot_dir.join(format!("{key}.json")))
}

/// Resolve the per-network cache directory (canopy LKG and node health) under `base_cache_dir`.
///
pub fn resolve_cache_dir(base_cache_dir: &Path, network: &str) -> Result<PathBuf, String> {
    resolve_config_dir(base_cache_dir, network)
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
        assert_eq!(sep_cfg, cfg);
        assert_eq!(main_cfg, cfg.join("networks").join("mainnet"));
        assert_ne!(sep_cfg, main_cfg);

        let sep_slot = resolve_slot_path(&slots, "12345", "sepolia").unwrap();
        let main_slot = resolve_slot_path(&slots, "12345", "mainnet").unwrap();
        assert_eq!(sep_slot, slots.join("12345.json"));
        assert_eq!(sep_slot, main_slot);

        let sep_cache = resolve_cache_dir(&cache, "sepolia").unwrap();
        let main_cache = resolve_cache_dir(&cache, "mainnet").unwrap();
        assert_eq!(sep_cache, cache);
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
            slots.join("12345.json")
        );
        assert_eq!(
            resolve_cache_dir(&cache, "mainnet").unwrap(),
            cache.join("networks").join("mainnet")
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    fn staged(name: &str, contract: &str) -> crate::Network {
        let mut record: serde_json::Value =
            serde_json::from_str(crate::profile::SEPOLIA_DEPLOYMENT).unwrap();
        record["network"] = name.into();
        record["admission"]["roots"]["staked"]["contract"] = contract.into();
        crate::Network::from_json(name, &record.to_string()).unwrap()
    }

    #[test]
    fn the_pin_is_published_whole_and_refuses_another_pair() {
        let root = temp_dir("pin");
        let dir = root.join("networks").join("staging");
        let first = staged("staging", "0x1111111111111111111111111111111111111111");
        bind_network_dir(&dir, &first).unwrap();
        let pin = std::fs::read(dir.join(STAKING_TARGET_FILE)).unwrap();
        assert_eq!(pin, serde_json::to_vec(&first.staking_target()).unwrap());
        // Binding again is a no-op and leaves no temporary file behind.
        bind_network_dir(&dir, &first).unwrap();
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec![STAKING_TARGET_FILE.to_string()]);
        let other = staged("staging", "0x2222222222222222222222222222222222222222");
        let error = bind_network_dir(&dir, &other).unwrap_err();
        assert!(error.contains("different chain or contract"), "{error}");
        assert_eq!(std::fs::read(dir.join(STAKING_TARGET_FILE)).unwrap(), pin);
        // A partial pin left by an older build is refused, never rewritten.
        let empty = root.join("networks").join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        std::fs::write(empty.join(STAKING_TARGET_FILE), b"").unwrap();
        assert!(bind_network_dir(&empty, &first).is_err());
        assert!(std::fs::read(empty.join(STAKING_TARGET_FILE))
            .unwrap()
            .is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn trailing_dot_network_names_are_rejected() {
        assert!(normalize_network_key("sepolia.").is_err());
        assert!(normalize_network_key("mainnet..").is_err());
        assert!(normalize_network_key(".sepolia").is_err());
    }
}

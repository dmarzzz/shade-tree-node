//! Network-keyed local state isolation and cross-network commitment reuse refusal (issue #478 MN1).
#![cfg(feature = "live")]

use std::path::{Path, PathBuf};
use std::process::Command;

fn unique_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "shadenet-netstate-test-{tag}-{}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn isolated(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_shadenet"));
    for (key, _) in std::env::vars_os() {
        let key = key.to_string_lossy().into_owned();
        if key.starts_with("SHADENET_") || key.starts_with("SHADE_TREE_") {
            command.env_remove(key);
        }
    }
    command
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("xdg-config"))
        .env("XDG_STATE_HOME", home.join("xdg-state"))
        .env("XDG_CACHE_HOME", home.join("xdg-cache"));
    command
}

fn write_network_record(dir: &Path, name: &str, chain_id: u64) -> PathBuf {
    let mut record: serde_json::Value =
        serde_json::from_str(shadenet::profile::SEPOLIA_DEPLOYMENT).unwrap();
    record["network"] = serde_json::json!(name);
    record["admission"]["roots"]["staked"]["chainId"] = serde_json::json!(chain_id);
    let path = dir.join(format!("{name}-deployment.json"));
    std::fs::write(&path, record.to_string()).unwrap();
    path
}

#[test]
fn init_namespaces_state_by_network_without_colliding() {
    let root = unique_dir("two-networks");
    let mainnet_record = write_network_record(&root, "mainnet", 1);

    let sep_out = isolated(&root)
        .args(["init", "--offline", "--json"])
        .output()
        .expect("run shadenet init for sepolia");
    assert!(
        sep_out.status.success(),
        "sepolia init failed: {}",
        String::from_utf8_lossy(&sep_out.stderr)
    );
    let sep: serde_json::Value = serde_json::from_slice(&sep_out.stdout).unwrap();

    assert!(root.join("xdg-config/shadenet/identity.json").is_file());
    let main_out = isolated(&root)
        .arg("--network")
        .arg(&mainnet_record)
        .args(["init", "--offline", "--json"])
        .output()
        .expect("run shadenet init for mainnet");
    assert!(
        main_out.status.success(),
        "mainnet init failed: {}",
        String::from_utf8_lossy(&main_out.stderr)
    );
    let main: serde_json::Value = serde_json::from_slice(&main_out.stdout).unwrap();

    assert!(root
        .join("xdg-config/shadenet/networks/mainnet/identity.json")
        .is_file());
    assert_ne!(
        sep["dir"], main["dir"],
        "sepolia and mainnet must use distinct config directories"
    );
    assert_ne!(
        sep["identity"], main["identity"],
        "sepolia and mainnet must use distinct identity files"
    );
    assert_ne!(
        sep["config"], main["config"],
        "sepolia and mainnet must use distinct config.toml files"
    );
    assert_ne!(
        sep["proxyTokenFile"], main["proxyTokenFile"],
        "sepolia and mainnet must use distinct proxy token files"
    );
    assert_ne!(
        sep["identityCommitment"], main["identityCommitment"],
        "sepolia and mainnet must generate distinct identities"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn legacy_unnamespaced_sepolia_layout_remains_compatible_and_isolated_from_mainnet() {
    let root = unique_dir("legacy-sepolia");
    let legacy_dir = root.join("xdg-config").join("shadenet");
    let mainnet_record = write_network_record(&root, "mainnet", 1);

    // Populate a legacy un-namespaced sepolia install directly in xdg-config/shadenet.
    let legacy_init = isolated(&root)
        .args(["init", "--offline", "--json", "--dir"])
        .arg(&legacy_dir)
        .output()
        .expect("create legacy sepolia layout");
    assert!(
        legacy_init.status.success(),
        "legacy init failed: {}",
        String::from_utf8_lossy(&legacy_init.stderr)
    );
    let legacy: serde_json::Value = serde_json::from_slice(&legacy_init.stdout).unwrap();

    // Default sepolia doctor must still discover the legacy un-namespaced config and identity.
    let doc_out = isolated(&root)
        .args(["doctor", "--offline", "--json"])
        .output()
        .expect("run doctor on legacy sepolia layout");
    let doc_text = String::from_utf8_lossy(&doc_out.stdout);
    let doc: serde_json::Value = serde_json::from_str(&doc_text)
        .unwrap_or_else(|e| panic!("doctor --json failed ({e}):\n{doc_text}"));
    let identity_level = doc["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "identity")
        .and_then(|c| c["level"].as_str());
    assert_eq!(
        identity_level,
        Some("ok"),
        "legacy sepolia identity must stay readable: {doc_text}"
    );

    // Initializing mainnet must NOT touch or reuse the legacy sepolia directory.
    let main_out = isolated(&root)
        .arg("--network")
        .arg(&mainnet_record)
        .args(["init", "--offline", "--json"])
        .output()
        .expect("init mainnet alongside legacy sepolia");
    assert!(
        main_out.status.success(),
        "mainnet init failed: {}",
        String::from_utf8_lossy(&main_out.stderr)
    );
    let main: serde_json::Value = serde_json::from_slice(&main_out.stdout).unwrap();
    assert_ne!(
        legacy["dir"], main["dir"],
        "mainnet must not collide with legacy sepolia directory"
    );
    assert_ne!(
        legacy["identityCommitment"], main["identityCommitment"],
        "mainnet must not reuse legacy sepolia identity"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn register_member_refuses_commitment_already_present_on_another_network() {
    let root = unique_dir("cross-net-refuse");
    let mainnet_record = write_network_record(&root, "mainnet", 1);

    // Create a sepolia identity in its default network state dir.
    let sep_out = isolated(&root)
        .args(["init", "--offline", "--json"])
        .output()
        .expect("init sepolia");
    assert!(
        sep_out.status.success(),
        "sepolia init failed: {}",
        String::from_utf8_lossy(&sep_out.stderr)
    );
    let sep: serde_json::Value = serde_json::from_slice(&sep_out.stdout).unwrap();
    let sep_identity = sep["identity"].as_str().unwrap();
    let sep_commitment = sep["identityCommitment"].as_str().unwrap();

    // Attempt to register that sepolia identity under mainnet (by --identity).
    let reg_by_id = isolated(&root)
        .arg("--network")
        .arg(&mainnet_record)
        .args([
            "register-member",
            "--identity",
            sep_identity,
            "--rpc-url",
            "http://127.0.0.1:1",
            "--wait-timeout",
            "0",
        ])
        .output()
        .expect("run register-member by identity");
    assert_eq!(
        reg_by_id.status.code(),
        Some(2),
        "must fail closed with usage/config exit code 2 before RPC, stdout={} stderr={}",
        String::from_utf8_lossy(&reg_by_id.stdout),
        String::from_utf8_lossy(&reg_by_id.stderr)
    );
    let stderr_id = String::from_utf8_lossy(&reg_by_id.stderr);
    assert!(
        stderr_id.contains("sepolia") && stderr_id.contains("mainnet"),
        "error must name both networks: {stderr_id}"
    );

    // Attempt to register the same commitment positionally under mainnet.
    let reg_by_commit = isolated(&root)
        .arg("--network")
        .arg(&mainnet_record)
        .args([
            "register-member",
            sep_commitment,
            "--rpc-url",
            "http://127.0.0.1:1",
            "--wait-timeout",
            "0",
        ])
        .output()
        .expect("run register-member by commitment");
    assert_eq!(
        reg_by_commit.status.code(),
        Some(2),
        "positional commitment must also fail closed with exit code 2 before RPC, stderr={}",
        String::from_utf8_lossy(&reg_by_commit.stderr)
    );
    let stderr_commit = String::from_utf8_lossy(&reg_by_commit.stderr);
    assert!(
        stderr_commit.contains("sepolia") && stderr_commit.contains("mainnet"),
        "error must name both networks: {stderr_commit}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn unnamed_record_uses_one_key_and_legacy_config_is_not_shadowed() {
    let root = unique_dir("unnamed-record");
    let mut record: serde_json::Value =
        serde_json::from_str(shadenet::profile::SEPOLIA_DEPLOYMENT).unwrap();
    record.as_object_mut().unwrap().remove("network");
    let path = root.join("Custom.json");
    std::fs::write(&path, record.to_string()).unwrap();
    let network = shadenet::Network::from_file(&path).unwrap();
    assert_eq!(network.name, "custom");
    let base = root.join("xdg-config/shadenet");
    std::fs::create_dir_all(&base).unwrap();
    std::fs::write(base.join("config.toml"), format!("network = {:?}\n", path)).unwrap();
    let run = || {
        isolated(&root)
            .arg("--network")
            .arg(&path)
            .args(["init", "--offline"])
            .output()
            .unwrap()
    };
    let blocked = run();
    assert!(!blocked.status.success());
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("legacy config"));
    assert!(!base.join("networks").exists());
    let default = isolated(&root)
        .args(["init", "--offline"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&default.stderr).contains("migrate"));
    std::fs::write(
        base.join("config.toml"),
        "network = 'missing/deployment.json'\n",
    )
    .unwrap();
    let stale = run();
    let diagnostic = String::from_utf8_lossy(&stale.stderr);
    assert!(
        diagnostic.contains(base.join("config.toml").to_str().unwrap())
            && diagnostic.contains("restore its deployment record")
    );
    std::fs::remove_file(base.join("config.toml")).unwrap();
    let fresh = run();
    assert!(
        fresh.status.success(),
        "{}",
        String::from_utf8_lossy(&fresh.stderr)
    );
    assert!(base.join("networks/custom/identity.json").is_file());
    assert!(shadenet::config::default_cache_dir_for_network("invalid.").is_err());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn sponsor_staked_sepolia_cursor_requires_no_other_network_evidence() {
    let home = unique_dir("sponsor");
    let out = isolated(&home)
        .args(["init", "--offline", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let init: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let cfg = home.join("xdg-config/shadenet");
    let slots = home.join("xdg-state/shade-tree/rln-slots");
    std::fs::create_dir_all(&slots).unwrap();
    std::fs::write(
        slots.join(format!(
            "{}.json",
            init["identityCommitment"].as_str().unwrap()
        )),
        "{}",
    )
    .unwrap();
    let register = || {
        isolated(&home)
            .args([
                "register-member",
                "--identity",
                init["identity"].as_str().unwrap(),
                "--rpc-url",
                "http://127.0.0.1:1",
                "--wait-timeout",
                "0",
            ])
            .output()
            .unwrap()
    };
    for dir in [cfg.join("networks/mainnet"), slots.join("networks/staging")] {
        std::fs::create_dir_all(&dir).unwrap();
        let denied = register();
        assert_eq!(denied.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&denied.stderr).contains("shadenet member-status"));
        assert!(!cfg.join("registrations.json").exists());
        std::fs::remove_dir(dir).unwrap();
    }
    let result = register();
    assert!(
        cfg.join("registrations.json").is_file(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    std::fs::remove_dir_all(home).unwrap();
}

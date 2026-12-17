//! The SDK-managed default cache carries the same chain and contract pin as the CLI (#478 MN1).
//! One test per binary: it points `XDG_CACHE_HOME` at a private directory.
#![cfg(feature = "live")]

use std::path::PathBuf;

use shadenet::{Client, Config, Network};

fn record(name: &str, contract: &str) -> Network {
    let mut value: serde_json::Value =
        serde_json::from_str(shadenet::profile::SEPOLIA_DEPLOYMENT).unwrap();
    value["network"] = name.into();
    value["admission"]["roots"]["staked"]["contract"] = contract.into();
    Network::from_json(name, &value.to_string()).unwrap()
}

#[test]
fn same_name_records_for_two_targets_never_share_the_managed_cache() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root =
        std::env::temp_dir().join(format!("shadenet-sdk-pin-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    std::env::set_var("XDG_CACHE_HOME", root.join("cache"));
    let managed = root.join("cache/shadenet/networks/staging");
    let first = record("staging", "0x1111111111111111111111111111111111111111");
    let second = record("staging", "0x2222222222222222222222222222222222222222");
    let build = |network: &Network| Config::builder().network(network.clone()).build().unwrap();

    // First use pins the managed directory, as the CLI does.
    let config = build(&first);
    assert_eq!(config.cache_dir.as_deref(), Some(managed.as_path()));
    Client::new(config).unwrap();
    let pin = std::fs::read(managed.join("staking-target.json")).unwrap();
    assert_eq!(pin, serde_json::to_vec(&first.staking_target()).unwrap());
    Client::new(build(&first)).unwrap();

    // Same name, same chain, another contract: refused before any cache read.
    let error = Client::new(build(&second))
        .err()
        .expect("refused")
        .to_string();
    assert!(error.contains("different chain or contract"), "{error}");
    assert_eq!(
        std::fs::read(managed.join("staking-target.json")).unwrap(),
        pin
    );

    // An in-memory cache and an explicit custom directory are the caller's choice.
    let memory = Config::builder()
        .network(second.clone())
        .cache_dir(None)
        .build()
        .unwrap();
    Client::new(memory).unwrap();
    let custom: PathBuf = root.join("custom");
    let config = Config::builder()
        .cache_dir(Some(custom.clone()))
        .network(second.clone())
        .build()
        .unwrap();
    assert_eq!(config.cache_dir.as_deref(), Some(custom.as_path()));
    Client::new(config).unwrap();
    assert!(!custom.join("staking-target.json").exists());

    // Explicit canopy and health files leave the managed directory unused.
    let files = Config::builder()
        .network(second)
        .canopy_cache(Some(root.join("canopy.json")))
        .health_cache(Some(root.join("health.json")))
        .build()
        .unwrap();
    Client::new(files).unwrap();
    assert_eq!(
        std::fs::read(managed.join("staking-target.json")).unwrap(),
        pin
    );

    let _ = std::fs::remove_dir_all(&root);
}

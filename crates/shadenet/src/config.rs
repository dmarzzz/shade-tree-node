//! Client configuration.
//!
//! [`Config::builder`] starts from the zero-configuration public path of a network (the bundled
//! Sepolia record by default). Every override is explicit; nothing here reads the environment.
//! The CLI maps flags and `SHADENET_*` variables onto this builder.

use std::path::{Path, PathBuf};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::capability::Requirement;
use crate::dircache::MaxAge;
use crate::profile::{Network, PublicProfile};
use crate::Error;

/// Epoch length of a node that runs with no signed rate policy: a members-file canopy, or a
/// record that signs none (its nodes get no `SHADE_TREE_EPOCH_SECONDS` and run this default).
pub const LEGACY_EPOCH_SECONDS: u64 = 120;

/// Where the candidate nodes come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Discovery {
    /// Fetch the signed canopy from the network record's Elder Tree over Tor.
    Network,
    /// Fetch the signed canopy from this Elder Tree onion, verified against `signers`.
    ElderTree { onion: String, signers: String },
    /// Read a signed canopy from a file (offline and tests), verified against `signers`.
    CanopyFile { path: PathBuf, signers: String },
    /// Dial these onion services in order. No canopy, no caps checks.
    Onions(Vec<String>),
    /// Dial these `host:port` addresses in order without Tor. Test harnesses only: it exposes the
    /// client's IP to the node. Not available in release builds of the CLI.
    PlainTcp(Vec<String>),
}

/// Where the ordered member set comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Members {
    /// The network's staking contract (or, for `leaf_source = demo`, the canopy's demo advert).
    Auto,
    /// A local `{ "members": [...] }` file.
    File(PathBuf),
    /// Reconstruct the set from this contract's events.
    Contract(String),
}

/// The member identity used to prove.
#[derive(Clone)]
pub enum Identity {
    /// A `{ identitySecret, leaf, limit }` file written by `shadenet init` / `enroll`.
    File(PathBuf),
    /// Identity material held in memory (zeroized on drop).
    Material {
        secret: Zeroizing<String>,
        leaf: String,
        limit: Option<u64>,
    },
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(path) => f.debug_tuple("File").field(path).finish(),
            Self::Material { leaf, limit, .. } => f
                .debug_struct("Material")
                .field("secret", &"<redacted>")
                .field("leaf", leaf)
                .field("limit", limit)
                .finish(),
        }
    }
}

/// How RLN message slots are allocated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Slots {
    /// Crash-safe cursor at the default path (shared with the JS client), keyed by the leaf.
    CrashSafe,
    /// Crash-safe cursor at an explicit path.
    Cursor(PathBuf),
    /// A fixed slot with no persistence. Reuses nullifiers: only for isolated slashing tests.
    UnsafeForSlashingTest(u64),
}

/// Everything a [`crate::Client`] needs.
#[derive(Clone)]
pub struct Config {
    pub network: Network,
    pub discovery: Discovery,
    pub identity: Option<Identity>,
    pub members: Members,
    pub rpc_url: Option<String>,
    pub from_block: Option<u64>,
    pub block_tag: Option<String>,
    pub leaf_source: Option<String>,
    pub max_anon: bool,
    pub limit: Option<u64>,
    pub epoch_seconds: Option<u64>,
    /// Prove for this epoch instead of the current one (tests and reproductions).
    pub epoch: Option<u64>,
    pub rln_identifier: String,
    pub slots: Slots,
    pub circuits_dir: Option<PathBuf>,
    /// Directory for the canopy last-known-good copy and node health. `None` keeps both in memory.
    pub cache_dir: Option<PathBuf>,
    /// Explicit canopy LKG file (overrides `cache_dir` for the canopy).
    pub canopy_cache: Option<PathBuf>,
    /// Explicit health file (overrides `cache_dir` for health).
    pub health_cache: Option<PathBuf>,
    pub max_age: MaxAge,
    pub rotation_spread: bool,
    pub requirement: Requirement,
    pub tor_timeout: Duration,
    pub ack_timeout: Duration,
    pub prover_workers: usize,
    /// How often a long-lived client refreshes the canopy.
    pub canopy_refresh: Duration,
    /// How long a member set is reused before it is fetched again.
    pub member_refresh: Duration,
    /// How long a last-known-good canopy may keep serving when EVERY Elder Tree is unreachable
    /// (status reports `canopy.stale` once past it and `connect`/`fetch` fail closed with a
    /// `canopy` error). Default 1 h: long enough to ride out an Elder outage, short enough that
    /// a client cannot keep using a directory the operators retired.
    pub canopy_max_stale: Duration,
    /// Arti state and cache directories. `None` uses ShadeNet's own defaults.
    pub tor_directories: Option<(PathBuf, PathBuf)>,
    /// Tor bridge lines (#421) for a network that blocks Tor, as BridgeDB or a bridge operator
    /// hands them out. Needs a build with the `bridges` cargo feature; without it a non-empty
    /// list is a configuration error. Empty (the default) dials the Tor network directly.
    pub bridges: Vec<String>,
    /// The pluggable-transport helper program (`obfs4proxy`, `lyrebird`, `webtunnel-client`) the
    /// bridge lines' transports run through, as an absolute path. `None` looks on PATH.
    pub bridge_helper: Option<PathBuf>,
    /// Fixed per-request nonce (reproducible runs). `None` draws a random one per tunnel.
    pub nonce: Option<String>,
    /// Session tickets (#103): off until the economics pass turns them on.
    pub session_tickets: bool,
    /// One Tor isolation group per tunnel instead of one per session-ticket book. Off by default:
    /// a book's tunnels share one circuit (ADR 0011), so a ticket spend costs one `RELAY_BEGIN`
    /// instead of a rendezvous. On, every ticket spend builds its own circuit (stricter, slower).
    pub circuit_per_tunnel: bool,
    /// Passphrase for an encrypted identity file. Never printed by `Debug`.
    pub passphrase: Option<Zeroizing<String>>,
    /// Queue a tunnel whose epoch budget is spent for at most this long before refusing it
    /// (ADR 0013). `None` refuses at once with `budget_exhausted`. The CLI defaults the proxy,
    /// `mcp` and `fetch` to two epochs; SDK callers opt in.
    pub queue_max_wait: Option<Duration>,
    /// After a node refuses a tunnel for an `upstream:*` reason or under its operator's egress
    /// policy (`bad-target-policy`), try once more on another node when the budget allows
    /// (ADR 0013).
    pub retry_other_node: bool,
    /// Nodes this client never selects from the canopy because they exit from this connection's
    /// public IP (roadmap #369 M0): onions, any case, `.onion` and `:port` optional.
    pub avoid_nodes: Vec<String>,
    /// Also read own nodes from `SHADENET_AVOID_NODES`, the avoid-nodes file and
    /// `$SHADENET_STATE/hs-gateway/hostname` ([`crate::own_nodes`]). On by default.
    pub detect_own_nodes: bool,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("network", &self.network.name)
            .field("discovery", &self.discovery)
            .field("identity", &self.identity)
            .field("members", &self.members)
            .field("leaf_source", &self.leaf_source)
            .field("limit", &self.limit)
            .field("slots", &self.slots)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "<redacted>"),
            )
            .finish_non_exhaustive()
    }
}

impl Config {
    pub fn builder() -> ConfigBuilder {
        ConfigBuilder::default()
    }

    /// True when this configuration uses the network's zero-configuration public profile: bundled
    /// discovery, staking-contract members and no explicit leaf source. An RPC override keeps it.
    pub fn uses_public_profile(&self) -> bool {
        self.discovery == Discovery::Network
            && self.members == Members::Auto
            && self.leaf_source.is_none()
    }

    /// The bridge lines paired with the helper program each transport runs through (looked up
    /// on PATH unless `bridge_helper` names it). Empty when no bridge is configured; an error
    /// when a line is malformed, a helper is missing, or this build has no `bridges` feature.
    pub fn bridge_settings(&self) -> Result<crate::bridges::Settings, Error> {
        let lines = crate::bridges::parse_lines(&self.bridges).map_err(Error::Config)?;
        if lines.is_empty() {
            return Ok(crate::bridges::Settings::default());
        }
        if !cfg!(feature = "bridges") {
            return Err(Error::Config(format!(
                "{} bridge line(s) are configured but {}",
                lines.len(),
                crate::bridges::FEATURE_HINT
            )));
        }
        crate::bridges::Settings::resolve(lines, self.bridge_helper.as_deref())
            .map_err(Error::Config)
    }

    /// True when `Members::Auto` means the record's own staking set: the record's canopy, or a
    /// node of it pinned with `--onion`. A foreign canopy (`--bootnode-onion`, `--directory`) or a
    /// plain-TCP harness lists nodes that do not read the record's set, so there `Auto` names no
    /// member source, as before.
    fn auto_is_the_records_set(&self) -> bool {
        matches!(self.leaf_source.as_deref(), None | Some("staked"))
            && matches!(self.discovery, Discovery::Network | Discovery::Onions(_))
    }

    /// True when `Members::Contract` names the record's own staking contract.
    fn contract_is_the_records(&self) -> bool {
        match (&self.members, &self.network.deployment.staked) {
            (Members::Contract(contract), Some(staked)) => {
                contract.trim().eq_ignore_ascii_case(&staked.contract)
            }
            _ => false,
        }
    }

    /// The record's staking profile when the member set this configuration proves against is the
    /// record's staking contract: the zero-configuration path, the same set behind `--onion`, or
    /// an explicit `--contract` that is the record's own. It supplies the contract, the RPC list,
    /// the deploy block and the `finalized` read.
    ///
    /// `Ok(None)` for a members file, another contract, a leaf source other than staked, or a
    /// foreign canopy. `Err` carries the record's own validation error when the record is wanted
    /// and does not hold up, as the zero-configuration path reports it; the caller decides
    /// whether that is fatal (an explicit `--contract` naming the set) or the reason behind
    /// "no member source" (`Auto`).
    pub fn record_staking_profile(&self) -> Result<Option<PublicProfile>, Error> {
        let wanted = match &self.members {
            Members::File(_) => false,
            Members::Contract(_) => self.contract_is_the_records(),
            Members::Auto => self.auto_is_the_records_set(),
        };
        if !wanted {
            return Ok(None);
        }
        self.network.public_profile().map(Some)
    }

    /// The epoch length this configuration proves with: the explicit override, else the network
    /// record's signed `ratePolicy.epochSeconds` when the client dials the record's canopy or
    /// proves against an on-chain member set (the record's own, or any explicit `--contract`).
    /// A record that signs no rate policy, a members file on a pinned node and a foreign canopy
    /// keep [`LEGACY_EPOCH_SECONDS`]: that is what a node started without a signed policy runs.
    pub fn effective_epoch_seconds(&self) -> u64 {
        if let Some(seconds) = self.epoch_seconds {
            return seconds;
        }
        let Some(record) = self
            .network
            .deployment
            .rate_policy
            .as_ref()
            .map(|rate| rate.epoch_seconds)
        else {
            return LEGACY_EPOCH_SECONDS;
        };
        let records_nodes = match &self.members {
            Members::Contract(_) => true,
            Members::Auto => self.auto_is_the_records_set(),
            Members::File(_) => false,
        } || self.discovery == Discovery::Network;
        if records_nodes {
            record
        } else {
            LEGACY_EPOCH_SECONDS
        }
    }
}

/// Builder for [`Config`].
#[derive(Debug, Clone)]
pub struct ConfigBuilder {
    config: Config,
    network_error: Option<String>,
}

impl Default for ConfigBuilder {
    fn default() -> Self {
        let (network, network_error) = match Network::bundled(crate::profile::DEFAULT_NETWORK) {
            Ok(network) => (network, None),
            Err(error) => (
                Network {
                    name: crate::profile::DEFAULT_NETWORK.into(),
                    deployment: crate::profile::Deployment {
                        elder_onion: String::new(),
                        canopy_signer: String::new(),
                        elders: Vec::new(),
                        default_path: None,
                        rate_policy: None,
                        staked: None,
                        session_tickets: false,
                        node_commit: None,
                        node_version: None,
                    },
                },
                Some(error.to_string()),
            ),
        };
        Self {
            config: Config {
                network,
                discovery: Discovery::Network,
                identity: None,
                members: Members::Auto,
                rpc_url: None,
                from_block: None,
                block_tag: None,
                leaf_source: None,
                max_anon: false,
                limit: None,
                epoch_seconds: None,
                epoch: None,
                rln_identifier: "1".into(),
                slots: Slots::CrashSafe,
                circuits_dir: None,
                cache_dir: default_cache_dir(),
                canopy_cache: None,
                health_cache: None,
                max_age: MaxAge {
                    max_age_ms: None,
                    skew_ms: 5 * 60 * 1000,
                },
                rotation_spread: true,
                requirement: Requirement::default(),
                tor_timeout: Duration::from_secs(180),
                ack_timeout: Duration::from_secs(15),
                prover_workers: 2,
                canopy_refresh: Duration::from_secs(300),
                member_refresh: Duration::from_secs(30),
                canopy_max_stale: Duration::from_secs(3600),
                tor_directories: default_tor_directories(),
                bridges: Vec::new(),
                bridge_helper: None,
                nonce: None,
                session_tickets: false,
                circuit_per_tunnel: false,
                passphrase: None,
                queue_max_wait: None,
                retry_other_node: true,
                avoid_nodes: Vec::new(),
                detect_own_nodes: true,
            },
            network_error,
        }
    }
}

macro_rules! setter {
    ($(#[$meta:meta])* $name:ident: $ty:ty) => {
        $(#[$meta])*
        pub fn $name(mut self, value: $ty) -> Self {
            self.config.$name = value;
            self
        }
    };
}

impl ConfigBuilder {
    /// Use this network record (bundled or loaded from a file).
    pub fn network(mut self, network: Network) -> Self {
        // The record decides the session-ticket default (H2 flips `sessionTickets`); an explicit
        // `session_tickets(..)` after this call still wins.
        self.config.session_tickets = network.deployment.session_tickets;
        self.config.network = network;
        self.network_error = None;
        self
    }

    /// Identity from an identity file.
    pub fn identity_file(mut self, path: impl AsRef<Path>) -> Self {
        self.config.identity = Some(Identity::File(path.as_ref().to_path_buf()));
        self
    }

    setter!(identity: Option<Identity>);
    setter!(discovery: Discovery);
    setter!(members: Members);
    setter!(rpc_url: Option<String>);
    setter!(from_block: Option<u64>);
    setter!(block_tag: Option<String>);
    setter!(leaf_source: Option<String>);
    setter!(max_anon: bool);
    setter!(limit: Option<u64>);
    setter!(epoch_seconds: Option<u64>);
    setter!(epoch: Option<u64>);
    setter!(rln_identifier: String);
    setter!(slots: Slots);
    setter!(circuits_dir: Option<PathBuf>);
    setter!(cache_dir: Option<PathBuf>);
    setter!(canopy_cache: Option<PathBuf>);
    setter!(health_cache: Option<PathBuf>);
    setter!(max_age: MaxAge);
    setter!(rotation_spread: bool);
    setter!(requirement: Requirement);
    setter!(tor_timeout: Duration);
    setter!(ack_timeout: Duration);
    setter!(prover_workers: usize);
    setter!(canopy_refresh: Duration);
    setter!(member_refresh: Duration);
    setter!(canopy_max_stale: Duration);
    setter!(tor_directories: Option<(PathBuf, PathBuf)>);
    setter!(
        /// Tor bridge lines; needs a build with the `bridges` cargo feature.
        bridges: Vec<String>
    );
    setter!(
        /// The pluggable-transport helper program, as an absolute path (default: looked up on PATH).
        bridge_helper: Option<PathBuf>
    );
    setter!(nonce: Option<String>);
    setter!(
        /// Passphrase for an encrypted identity file.
        passphrase: Option<Zeroizing<String>>
    );
    setter!(
        /// Session tickets are a research flag (#103) and off by default.
        session_tickets: bool
    );
    setter!(
        /// A Tor circuit per tunnel instead of per session-ticket book (ADR 0011).
        circuit_per_tunnel: bool
    );
    setter!(
        /// Hold a tunnel whose budget is spent for at most this long instead of refusing it.
        queue_max_wait: Option<Duration>
    );
    setter!(
        /// Retry once on another node after an `upstream:*` or `bad-target-policy` refusal.
        retry_other_node: bool
    );
    setter!(
        /// Nodes on this machine or connection that canopy selection must skip.
        avoid_nodes: Vec<String>
    );
    setter!(
        /// Read own nodes from the environment and the avoid-nodes file (default on).
        detect_own_nodes: bool
    );

    /// Validate and finish.
    pub fn build(self) -> Result<Config, Error> {
        if let Some(error) = self.network_error {
            return Err(Error::Config(error));
        }
        let config = self.config;
        if let Some(source) = &config.leaf_source {
            if source != "demo" && !shadenet_proto::ADMIT_PATHS.contains(&source.as_str()) {
                return Err(Error::Config(format!(
                    "leaf source must be invited, staked, paid or demo (got {source})"
                )));
            }
            if config.max_anon && source != "invited" {
                return Err(Error::Config(format!(
                    "max-anon requires an invited (members.json) leaf; your leaf is in the {source} set"
                )));
            }
        }
        if let Some(limit) = config.limit {
            if !(1..=crate::profile::MAX_LIMIT).contains(&limit) {
                return Err(Error::Config(format!(
                    "limit {limit} is outside 1..={} (the RLN range check is 16-bit)",
                    crate::profile::MAX_LIMIT
                )));
            }
        }
        if config.epoch_seconds == Some(0) {
            return Err(Error::Config("epoch seconds must be positive".into()));
        }
        if !(1..=64).contains(&config.prover_workers) {
            return Err(Error::Config("prover workers must be in 1..=64".into()));
        }
        if let Discovery::Onions(list) | Discovery::PlainTcp(list) = &config.discovery {
            if list.is_empty() {
                return Err(Error::Config("no dial targets given".into()));
            }
        }
        if let Some(bad) = config
            .avoid_nodes
            .iter()
            .find(|e| shadenet_proto::normalize_own_node(e).is_none())
        {
            return Err(Error::Config(format!(
                "avoid_nodes entry {bad:?} is not a v3 onion"
            )));
        }
        crate::bridges::parse_lines(&config.bridges).map_err(Error::Config)?;
        if !config.bridges.is_empty() && !cfg!(feature = "bridges") {
            return Err(Error::Config(format!(
                "{} bridge line(s) are configured but {}",
                config.bridges.len(),
                crate::bridges::FEATURE_HINT
            )));
        }
        if config.bridges.is_empty() && config.bridge_helper.is_some() {
            return Err(Error::Config(
                "bridge helper is set but no bridge lines are; a helper only runs for a bridge"
                    .into(),
            ));
        }
        if let Some(nonce) = &config.nonce {
            if nonce.len() != 32 || hex::decode(nonce).is_err() {
                return Err(Error::Config("nonce must be 32 hex characters".into()));
            }
        }
        Ok(config)
    }
}

fn base_dir(env_key: &str, home_suffix: &[&str], windows_key: &str) -> Option<PathBuf> {
    if let Some(value) = std::env::var_os(env_key).filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(value));
    }
    if cfg!(windows) {
        return std::env::var_os(windows_key).map(PathBuf::from);
    }
    let mut path = PathBuf::from(std::env::var_os("HOME")?);
    for part in home_suffix {
        path.push(part);
    }
    Some(path)
}

/// `$XDG_CACHE_HOME/shadenet` (or the platform equivalent): canopy LKG and node health.
pub fn default_cache_dir() -> Option<PathBuf> {
    base_dir("XDG_CACHE_HOME", &[".cache"], "LOCALAPPDATA").map(|base| base.join("shadenet"))
}

/// `$XDG_STATE_HOME/shadenet/arti` and `$XDG_CACHE_HOME/shadenet/arti`: Arti's own directories.
pub fn default_tor_directories() -> Option<(PathBuf, PathBuf)> {
    let state = base_dir("XDG_STATE_HOME", &[".local", "state"], "LOCALAPPDATA")?;
    let cache = default_cache_dir()?;
    Some((state.join("shadenet").join("arti"), cache.join("arti")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_select_the_public_profile() {
        let config = Config::builder().cache_dir(None).build().unwrap();
        assert!(config.uses_public_profile());
        assert_eq!(config.network.name, "sepolia");
        assert!(!config.session_tickets);
        let custom = Config::builder()
            .members(Members::Contract("0x1".into()))
            .build()
            .unwrap();
        assert!(!custom.uses_public_profile());
        let rpc_only = Config::builder()
            .rpc_url(Some("https://rpc.example".into()))
            .build()
            .unwrap();
        assert!(rpc_only.uses_public_profile());
    }

    const BRIDGE: &str = "192.0.2.7:443 0123456789ABCDEF0123456789ABCDEF01234567";

    #[test]
    fn bridge_lines_are_validated_when_the_config_is_built() {
        let none = Config::builder().build().unwrap();
        assert!(none.bridges.is_empty() && none.bridge_helper.is_none());
        assert!(none.bridge_settings().unwrap().is_empty());
        // a malformed line is refused in every build, and the error does not repeat it
        for bad in [
            "bridge.example.com:443 0123456789ABCDEF0123456789ABCDEF01234567".to_string(),
            format!("{BRIDGE}\nSocksPort 0.0.0.0:9050"),
        ] {
            let Err(error) = Config::builder().bridges(vec![BRIDGE.into(), bad]).build() else {
                panic!("a malformed bridge line builds")
            };
            assert_eq!(error.code(), "config");
            assert!(error.to_string().contains("bridge line 2 "), "{error}");
            assert!(!error.to_string().contains("SocksPort"), "{error}");
        }
        let Err(helper_alone) = Config::builder()
            .bridge_helper(Some("/usr/bin/obfs4proxy".into()))
            .build()
        else {
            panic!("a helper with no bridge builds")
        };
        assert!(helper_alone.to_string().contains("no bridge lines"));
    }

    #[cfg(not(feature = "bridges"))]
    #[test]
    fn bridge_lines_on_a_build_without_the_feature_name_the_feature() {
        let Err(error) = Config::builder().bridges(vec![BRIDGE.into()]).build() else {
            panic!("bridge lines build without the bridges feature")
        };
        assert_eq!(error.code(), "config");
        assert_eq!(error.exit_code(), 2);
        let text = error.to_string();
        assert!(text.contains("1 bridge line(s) are configured"), "{text}");
        assert!(text.contains("--features bridges"), "{text}");
        assert!(
            !text.contains("192.0.2.7"),
            "the error repeats the line: {text}"
        );
        assert!(error.explain().fix.contains("--features bridges"));
        // the fields are public: a config that skipped `build` is still refused
        let mut config = Config::builder().build().unwrap();
        config.bridges = vec![BRIDGE.into()];
        let error = config.bridge_settings().unwrap_err();
        assert!(error.to_string().contains("--features bridges"), "{error}");
    }

    #[cfg(feature = "bridges")]
    #[test]
    fn bridge_lines_build_and_resolve_with_the_feature() {
        let config = Config::builder()
            .bridges(vec![format!("Bridge {BRIDGE}")])
            .build()
            .unwrap();
        let settings = config.bridge_settings().unwrap();
        assert_eq!(settings.lines.len(), 1);
        assert_eq!(settings.lines[0].as_str(), BRIDGE);
        assert!(
            settings.helpers.is_empty(),
            "a plain bridge needs no helper"
        );
        // a transport whose helper is not an executable file is a configuration error
        let config = Config::builder()
            .bridges(vec![format!("obfs4 {BRIDGE} cert=x iat-mode=0")])
            .bridge_helper(Some("/nonexistent/shadenet-test/obfs4proxy".into()))
            .build()
            .unwrap();
        let error = config.bridge_settings().unwrap_err();
        assert_eq!(error.code(), "config");
        assert!(
            error.to_string().contains("is not an executable file"),
            "{error}"
        );
    }

    fn onion() -> Discovery {
        Discovery::Onions(vec!["a".repeat(56)])
    }

    /// The bundled record with its `ratePolicy` removed: a custom record that signs no policy.
    fn record_without_rate_policy() -> Network {
        let mut record: serde_json::Value =
            serde_json::from_str(crate::profile::SEPOLIA_DEPLOYMENT).unwrap();
        record.as_object_mut().unwrap().remove("ratePolicy");
        Network::from_json("custom", &record.to_string()).unwrap()
    }

    #[test]
    fn the_record_supplies_the_epoch_for_pinned_onions_and_explicit_contracts() {
        let record = Network::bundled("sepolia").unwrap();
        let signed = record
            .deployment
            .rate_policy
            .as_ref()
            .unwrap()
            .epoch_seconds;
        let contract = record.public_profile().unwrap().contract;

        // #249: --onion with an explicit contract proves with the record's epoch, not 120 s.
        let explicit = Config::builder()
            .discovery(onion())
            .members(Members::Contract(contract.to_ascii_lowercase()))
            .rpc_url(Some("https://rpc.example".into()))
            .build()
            .unwrap();
        assert_eq!(explicit.effective_epoch_seconds(), signed);
        // #250: --onion alone (or with --network <path>) still means the record's staking set.
        let pinned = Config::builder().discovery(onion()).build().unwrap();
        assert_eq!(pinned.effective_epoch_seconds(), signed);
        // A contract the record does not name is still an on-chain set under the same policy.
        let other = Config::builder()
            .discovery(onion())
            .members(Members::Contract(
                "0x1111111111111111111111111111111111111111".into(),
            ))
            .build()
            .unwrap();
        assert_eq!(other.effective_epoch_seconds(), signed);
        // The override still wins off the zero-configuration path.
        let overridden = Config::builder()
            .discovery(onion())
            .epoch_seconds(Some(3600))
            .build()
            .unwrap();
        assert_eq!(overridden.effective_epoch_seconds(), 3600);

        // A record that signs no rate policy: its nodes get no epoch setting and run 120 s, so
        // the client does too, contract or not.
        for members in [Members::Auto, Members::Contract(contract)] {
            let unsigned = Config::builder()
                .network(record_without_rate_policy())
                .discovery(onion())
                .members(members)
                .build()
                .unwrap();
            assert_eq!(unsigned.effective_epoch_seconds(), LEGACY_EPOCH_SECONDS);
        }
    }

    #[test]
    fn a_members_file_keeps_the_legacy_epoch_off_the_records_canopy() {
        // A members file behind a pinned node or a plain-TCP harness is a node with no record.
        for discovery in [onion(), Discovery::PlainTcp(vec!["127.0.0.1:1".into()])] {
            let config = Config::builder()
                .discovery(discovery)
                .members(Members::File("members.json".into()))
                .build()
                .unwrap();
            assert_eq!(config.effective_epoch_seconds(), LEGACY_EPOCH_SECONDS);
        }
        // On the record's own canopy every node runs the record's policy, whatever set the leaf
        // is in: a members file (invited) and the demo advert prove at the record's epoch, as
        // the JavaScript client does on that canopy.
        let invited = Config::builder()
            .members(Members::File("members.json".into()))
            .leaf_source(Some("invited".into()))
            .build()
            .unwrap();
        assert_eq!(invited.effective_epoch_seconds(), 60);
        let demo = Config::builder()
            .leaf_source(Some("demo".into()))
            .build()
            .unwrap();
        assert_eq!(demo.effective_epoch_seconds(), 60);
        // A foreign canopy with the record's contract is still an on-chain set under the policy;
        // without a contract it has no member source and keeps the legacy epoch.
        let foreign = |members: Members| {
            Config::builder()
                .discovery(Discovery::CanopyFile {
                    path: "canopy.json".into(),
                    signers: "ab".into(),
                })
                .members(members)
                .build()
                .unwrap()
        };
        assert_eq!(
            foreign(Members::Contract(
                "0x1111111111111111111111111111111111111111".into()
            ))
            .effective_epoch_seconds(),
            60
        );
        assert_eq!(
            foreign(Members::Auto).effective_epoch_seconds(),
            LEGACY_EPOCH_SECONDS
        );
        let custom = Config::builder()
            .network(record_without_rate_policy())
            .members(Members::File("members.json".into()))
            .build()
            .unwrap();
        assert_eq!(custom.effective_epoch_seconds(), LEGACY_EPOCH_SECONDS);
    }

    #[test]
    fn the_record_is_the_member_source_only_for_its_own_staking_set() {
        let profile = Network::bundled("sepolia")
            .unwrap()
            .public_profile()
            .unwrap();
        let pinned = Config::builder().discovery(onion()).build().unwrap();
        assert_eq!(
            pinned.record_staking_profile().unwrap().as_ref(),
            Some(&profile)
        );
        let staked = Config::builder()
            .discovery(onion())
            .leaf_source(Some("staked".into()))
            .build()
            .unwrap();
        assert!(staked.record_staking_profile().unwrap().is_some());
        let same_contract = Config::builder()
            .discovery(onion())
            .members(Members::Contract(profile.contract.to_ascii_lowercase()))
            .build()
            .unwrap();
        assert!(same_contract.record_staking_profile().unwrap().is_some());

        let other_contract = Config::builder()
            .discovery(onion())
            .members(Members::Contract(
                "0x1111111111111111111111111111111111111111".into(),
            ))
            .build()
            .unwrap();
        assert!(other_contract.record_staking_profile().unwrap().is_none());
        let file = Config::builder()
            .discovery(onion())
            .members(Members::File("members.json".into()))
            .build()
            .unwrap();
        assert!(file.record_staking_profile().unwrap().is_none());
        let invited = Config::builder()
            .discovery(onion())
            .leaf_source(Some("invited".into()))
            .build()
            .unwrap();
        assert!(invited.record_staking_profile().unwrap().is_none());
        // A foreign canopy or a plain-TCP harness never reads the record's set by default: a
        // production proof must not go to whatever node a foreign canopy lists.
        for discovery in [
            Discovery::ElderTree {
                onion: "x".repeat(56),
                signers: "ab".into(),
            },
            Discovery::CanopyFile {
                path: "canopy.json".into(),
                signers: "ab".into(),
            },
            Discovery::PlainTcp(vec!["127.0.0.1:1".into()]),
        ] {
            let config = Config::builder().discovery(discovery).build().unwrap();
            assert!(config.record_staking_profile().unwrap().is_none());
        }
    }

    #[test]
    fn a_record_that_fails_its_own_check_says_so_instead_of_falling_back() {
        // A `--network <path>` record with a staked root that does not validate: the error is
        // the record's, not "no member source" or a silent read at `latest` from block 0.
        let mut record: serde_json::Value =
            serde_json::from_str(crate::profile::SEPOLIA_DEPLOYMENT).unwrap();
        record["admission"]["roots"]["staked"]
            .as_object_mut()
            .unwrap()
            .remove("deployBlock");
        let network = Network::from_json("broken", &record.to_string()).unwrap();
        let contract = network.deployment.staked.as_ref().unwrap().contract.clone();
        for members in [Members::Auto, Members::Contract(contract)] {
            let config = Config::builder()
                .network(network.clone())
                .discovery(onion())
                .members(members)
                .build()
                .unwrap();
            let error = config.record_staking_profile().unwrap_err().to_string();
            assert!(error.contains("deployBlock"), "{error}");
        }
        // Another contract, or a members file, never consults the record.
        let other = Config::builder()
            .network(network)
            .discovery(onion())
            .members(Members::Contract(
                "0x1111111111111111111111111111111111111111".into(),
            ))
            .build()
            .unwrap();
        assert!(other.record_staking_profile().unwrap().is_none());
    }

    #[test]
    fn builder_rejects_bad_inputs_before_any_network_io() {
        assert!(Config::builder()
            .leaf_source(Some("vip".into()))
            .build()
            .is_err());
        assert!(Config::builder()
            .leaf_source(Some("staked".into()))
            .max_anon(true)
            .build()
            .is_err());
        assert!(Config::builder().limit(Some(0)).build().is_err());
        assert!(Config::builder().limit(Some(70_000)).build().is_err());
        assert!(Config::builder()
            .discovery(Discovery::Onions(vec![]))
            .build()
            .is_err());
        assert!(Config::builder().nonce(Some("xyz".into())).build().is_err());
    }

    #[test]
    fn identity_debug_never_prints_the_secret() {
        let identity = Identity::Material {
            secret: Zeroizing::new("123456789".into()),
            leaf: "42".into(),
            limit: Some(1),
        };
        let shown = format!("{identity:?}");
        assert!(!shown.contains("123456789"));
        assert!(shown.contains("redacted"));
    }
}

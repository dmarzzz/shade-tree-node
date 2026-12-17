//! The long-lived ShadeNet client.
//!
//! One [`Client`] serves many tunnels. It keeps:
//! - the verified canopy in memory, refreshed in the background, with a last-known-good copy on
//!   disk and a rollback floor (a fresh canopy may never be older than the one in use);
//! - the member set, reused for `member_refresh` instead of replaying chain logs per tunnel;
//! - node health, in memory and persisted;
//! - one embedded Arti bootstrap and one bounded prover shared by every tunnel.
//!
//! Every failure is a typed [`Error`] with a stable code.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::StreamExt as _;
use serde::{Deserialize, Serialize};
use shadenet_proto::{selection_order, spread_selection_order, Directory, SmoothWeightedState};
use tokio::sync::{Mutex, OnceCell};
use zeroize::Zeroizing;

use crate::capability::{self, Admission, Requirement};
use crate::config::{Config, Discovery, Identity, Members, Slots};
use crate::dircache::{self, DemoAdvert};
use crate::health::{self, HealthCache};
use crate::leaves::{self, DiscoveredMembers};
use crate::profile::PublicProfile;
use crate::scheduler::{self, Budget, Plan};
use crate::transport::{self, BoxStream, Gateway};
use crate::{slot, Error};

pub use crate::config::LEGACY_EPOCH_SECONDS;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn now_secs() -> u64 {
    now_ms() / 1000
}

use crate::identity::IdentityMaterial;

fn load_identity(
    identity: &Identity,
    passphrase: Option<&Zeroizing<String>>,
) -> Result<IdentityMaterial, Error> {
    match identity {
        Identity::File(path) => {
            let public = crate::identity::read_public(path)?;
            if public.encrypted && passphrase.is_none() {
                // Status and admission checks need only the public leaf. Tunnels need the secret
                // and fail with a clear message (see `locked_identity`).
                validate_leaf(&public.leaf)?;
                return Ok(IdentityMaterial {
                    secret: Zeroizing::new(String::new()),
                    leaf: public.leaf,
                    limit: public.limit,
                });
            }
            let material = crate::identity::load(path, || {
                passphrase
                    .cloned()
                    .ok_or_else(|| Error::Config("identity passphrase missing".into()))
            })?;
            validate_leaf(&material.leaf)?;
            Ok(material)
        }
        Identity::Material {
            secret,
            leaf,
            limit,
        } => {
            validate_leaf(leaf)?;
            Ok(IdentityMaterial {
                secret: secret.clone(),
                leaf: leaf.clone(),
                limit: *limit,
            })
        }
    }
}

fn validate_leaf(leaf: &str) -> Result<(), Error> {
    if leaf.is_empty() || !leaf.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Config(
            "identity leaf must be a canonical decimal field element".into(),
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
struct MembersFile {
    members: Vec<String>,
}

/// A verified canopy snapshot.
#[derive(Clone)]
struct CanopySnapshot {
    epoch: u64,
    dir: Directory,
    demo: Option<DemoAdvert>,
    fetched_at: Instant,
    from_cache: bool,
    fresh_error: Option<String>,
    /// Operator-declared incidents from every Elder that served a verified feed (advice only).
    incidents: Vec<crate::incidents::Incident>,
}

/// Once one source serves a live canopy, the others get this long to answer before the union
/// is built from whatever has arrived (`ELDER_DEADLINE_MS` in the JS client). One unreachable
/// Elder would otherwise hold every refresh for the whole `tor_timeout`.
const ELDER_DEADLINE: Duration = Duration::from_secs(3);

/// One source's answer: its signer set, the resolved canopy and, when the fresh canopy was
/// accepted, the cache write still to commit (its path and raw text).
type SourceResult = (
    String,
    Result<dircache::LoadOutcome, String>,
    Option<(PathBuf, String)>,
);

/// A test hook run inside the blocking verification of each source, with its signer set, once
/// before the canopy is resolved and once after.
#[cfg(test)]
type VerifyHook = Arc<dyn Fn(&str, VerifyStage) + Send + Sync>;

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VerifyStage {
    Before,
    Resolved,
}

/// A test hook run in the blocking task of a refresh's cache commits, before each write, with
/// the source's signer set and the `issued` it writes.
#[cfg(test)]
type CommitHook = Arc<dyn Fn(&str, u64) + Send + Sync>;

/// Highest `issued` accepted per canopy source and the commit epochs that order publication.
#[derive(Default)]
struct CanopyFloors {
    /// Highest `issued` accepted per source (keyed by its signer set).
    issued: HashMap<String, u64>,
    /// The epoch the next refresh to pass the floor check takes.
    next_epoch: u64,
}

/// Add one Elder's active incidents to the union, once per incident id.
fn merge_incidents(
    incidents: &mut Vec<crate::incidents::Incident>,
    feed: Vec<crate::incidents::Incident>,
) {
    for incident in feed {
        if !incidents.iter().any(|known| known.id == incident.id) {
            incidents.push(incident);
        }
    }
}

/// One place a signed canopy comes from.
#[derive(Clone, Debug)]
enum CanopySource {
    Elder { onion: String, signers: String },
    File { path: PathBuf, signers: String },
}

impl CanopySource {
    fn signers(&self) -> &str {
        match self {
            Self::Elder { signers, .. } | Self::File { signers, .. } => signers,
        }
    }
    fn label(&self) -> String {
        match self {
            Self::Elder { onion, .. } => format!("Elder Tree {}", &onion[..onion.len().min(16)]),
            Self::File { path, .. } => path.display().to_string(),
        }
    }
}

/// Union of verified canopies: every node listed by any verified directory, once. When two
/// directories list the same node, the entry rebuilt from the newer announce wins (WIRE-SPEC
/// 4.5); an entry without one loses to one with, and otherwise the more recently issued
/// directory wins. The result carries the newest `issued`; it is never re-verified as a whole
/// (each part already was).
fn merge_canopies(mut outcomes: Vec<dircache::LoadOutcome>) -> (Directory, Option<DemoAdvert>) {
    outcomes.sort_by_key(|outcome| std::cmp::Reverse(outcome.dir.issued));
    let mut iter = outcomes.into_iter();
    let first = iter.next().expect("at least one verified canopy");
    let mut dir = first.dir;
    let mut demo = first.demo;
    let mut known: HashMap<String, (usize, Option<u64>)> = dir
        .gateways
        .iter()
        .enumerate()
        .map(|(i, g)| (g.onion.clone(), (i, first.announced.get(&g.onion).copied())))
        .collect();
    for outcome in iter {
        if demo.is_none() {
            demo = outcome.demo;
        }
        for gateway in outcome.dir.gateways {
            let ts = outcome.announced.get(&gateway.onion).copied();
            if let Some((i, held)) = known.get_mut(&gateway.onion) {
                if ts > *held {
                    *held = ts;
                    dir.gateways[*i] = gateway;
                }
            } else {
                known.insert(gateway.onion.clone(), (dir.gateways.len(), ts));
                dir.gateways.push(gateway);
            }
        }
    }
    (dir, demo)
}

#[derive(Clone)]
struct MemberSnapshot {
    set: Arc<DiscoveredMembers>,
    fetched_at: Instant,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
struct MemberKey {
    contract: String,
    /// Failover order (ADR 0012): an explicit rpc_url (comma-separated allowed), else the
    /// profile's list, else the local dev node.
    rpc_urls: Vec<String>,
    from_block: u64,
    block_tag: String,
    /// The chain the set is on when it is the record's own (`None` for any other set, whose
    /// chain the record does not name). An endpoint that reports another chain is skipped.
    chain_id: Option<u64>,
}

/// Counters exported by [`Client::metrics`] and the proxy's metrics endpoint.
#[derive(Debug, Default, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Metrics {
    pub tunnels_opened: u64,
    pub tunnels_failed: u64,
    pub canopy_refreshes: u64,
    pub canopy_refresh_failures: u64,
    pub member_fetches: u64,
    pub member_fetch_failures: u64,
    /// Failures by error code.
    pub errors: BTreeMap<String, u64>,
}

#[derive(Default)]
struct Counters {
    tunnels_opened: AtomicU64,
    tunnels_failed: AtomicU64,
    canopy_refreshes: AtomicU64,
    canopy_refresh_failures: AtomicU64,
    member_fetches: AtomicU64,
    member_fetch_failures: AtomicU64,
    errors: StdMutex<BTreeMap<String, u64>>,
}

/// An accepted tunnel.
pub struct Tunnel {
    /// The stream to the destination. Bytes the node sent after its ack are in `early_data`; use
    /// [`Tunnel::into_stream`] to read them transparently.
    pub stream: BoxStream,
    pub early_data: Vec<u8>,
    /// The node that accepted, as `<onion>.onion:<port>` (or `host:port` for plain TCP).
    pub gateway: String,
    pub target: String,
    pub nullifier: String,
    pub epoch: u64,
    /// The node's signed receipt, when it sent one.
    pub receipt: Option<serde_json::Value>,
    /// `Some(book digest)` when this tunnel spent a session ticket instead of a proof (ADR 0011).
    pub session: Option<String>,
    /// How long the request was held in the budget queue before it opened (ADR 0013).
    pub waited: Duration,
}

impl Tunnel {
    /// One stream that yields `early_data` first.
    pub fn into_stream(self) -> BoxStream {
        if self.early_data.is_empty() {
            self.stream
        } else {
            Box::pin(crate::stream::Prepend::new(self.early_data, self.stream))
        }
    }
}

/// A point-in-time view for agents and operators. Field names are the public JSON contract of
/// `shadenet status --json` and `GET /_shadenet/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub version: String,
    pub network: String,
    /// `ready`, `not_admitted`, `not_finalized`, `budget_exhausted`, `no_identity`, `degraded`.
    pub state: String,
    pub admitted: Option<bool>,
    pub finalized: Option<bool>,
    pub leaf: Option<String>,
    pub admission_set: Option<String>,
    pub tier: Option<u64>,
    pub epoch: u64,
    pub epoch_seconds: u64,
    pub epoch_resets_in_seconds: u64,
    pub slots_used: Option<u64>,
    pub slots_left: Option<u64>,
    pub canopy: CanopyStatus,
    pub tor_ready: bool,
    pub last_error: Option<serde_json::Value>,
    /// Per-node reachability and measured dial latency, best first (ADR 0013).
    pub nodes: Vec<NodeStatus>,
    /// The budget queue (ADR 0013).
    pub queue: QueueStatus,
    /// What one more tunnel costs right now.
    pub plan: Option<Plan>,
    /// Everything an agent should read before retrying: why the state is not `ready`, which
    /// canopy sources fell back, the last error's cause and fix, and the operators' open
    /// incidents. Empty when nothing is wrong.
    pub problems: Vec<Problem>,
}

/// One thing standing between the agent and a working tunnel, with the cause and the fix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Problem {
    /// `state`, `canopy`, `last_error`, `incident`.
    pub kind: String,
    /// The error code, state name or incident id.
    pub code: String,
    pub cause: String,
    pub fix: String,
    /// For incidents: the component and instance the operator named.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub component: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,
}

/// One canopy node as the client sees it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeStatus {
    pub onion: String,
    /// The canopy's own health word for the node (`up`, `down`, ...).
    pub health: String,
    /// Dial latency EWMA in milliseconds, measured by this client (tunnels and warm-ups).
    pub latency_ms: Option<f64>,
    /// Consecutive dial failures seen by this client.
    pub fails: u64,
    /// This node is the next pick for a tunnel.
    pub preferred: bool,
}

/// The budget queue: requests held for the next epoch instead of refused (ADR 0013).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueueStatus {
    pub enabled: bool,
    /// Requests waiting for a slot right now.
    pub depth: u64,
    pub max_wait_seconds: u64,
    /// Seconds until a new request could open: 0 when a slot or ticket is free now.
    pub next_slot_in_seconds: u64,
    pub capacity_per_epoch: u64,
    pub available_now: u64,
    pub queued_total: u64,
    pub waited_seconds_total: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanopyStatus {
    pub nodes: usize,
    pub eligible: usize,
    pub issued: Option<u64>,
    pub age_seconds: Option<u64>,
    pub from_last_known_good: bool,
    /// `true` when the client is past `Config::canopy_max_stale` on a last-known-good copy
    /// (every Elder Tree unreachable for that long): status is reported, routing fails closed.
    pub stale: bool,
    pub error: Option<String>,
}

/// The ShadeNet client. Share it behind an `Arc`.
pub struct Client {
    config: Config,
    profile: Option<PublicProfile>,
    /// The record's staking profile whenever the record's contract is the member source:
    /// `profile` on the zero-configuration path, and the same record behind `--onion` or an
    /// explicit `--contract` that is the record's own.
    staking: Option<PublicProfile>,
    /// Why `staking` is `None` although `Members::Auto` asked for the record's set: the record's
    /// own validation error, reported with "no member source".
    staking_error: Option<String>,
    identity: Option<IdentityMaterial>,
    transport: transport::Client,
    canopy: Mutex<Option<CanopySnapshot>>,
    /// Per-source rollback floors and the commit epoch counter, checked and taken together.
    canopy_floors: StdMutex<CanopyFloors>,
    #[cfg(test)]
    verify_hook: StdMutex<Option<VerifyHook>>,
    #[cfg(test)]
    commit_hook: StdMutex<Option<CommitHook>>,
    members: Mutex<BTreeMap<MemberKey, MemberSnapshot>>,
    health: StdMutex<(HealthCache, HashSet<String>)>,
    rotation: StdMutex<SmoothWeightedState>,
    artifact: OnceCell<String>,
    last_error: StdMutex<Option<serde_json::Value>>,
    counters: Counters,
    /// Live session-ticket books, one per node (ADR 0011); empty unless `session_tickets` is on.
    sessions: crate::session::SessionPool,
    /// Nodes that refused a session initialization as unsupported this process lifetime.
    session_refused: StdMutex<HashSet<String>>,
    /// Wall-clock ms of the last request attempt (0 = none yet), for the book pre-opener.
    last_request_ms: AtomicU64,
    /// Serializes session-book initialization so concurrent tunnels to one node share one
    /// proof and one book instead of each opening its own (ADR 0013).
    session_init_gate: Mutex<()>,
    queue: QueueCounters,
    /// The node a transport failure was last attributed to, for the one retry elsewhere.
    last_failed_gateway: StdMutex<Option<String>>,
    /// Unix seconds, for the epoch and its boundary. The system clock outside tests.
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// Nodes on this machine or connection, never selected from the canopy (#369 M0).
    own_nodes: crate::own_nodes::OwnNodes,
}

#[derive(Default)]
struct QueueCounters {
    depth: AtomicU64,
    seq: AtomicU64,
    queued_total: AtomicU64,
    waited_ms_total: AtomicU64,
}

/// A request's place in the budget queue. Dropping it leaves the queue, so a held request
/// that is cancelled mid-wait does not stay counted in `depth`.
struct QueueEntry<'a> {
    counters: &'a QueueCounters,
    stagger: u64,
}

impl<'a> QueueEntry<'a> {
    fn join(counters: &'a QueueCounters) -> Self {
        counters.depth.fetch_add(1, Ordering::Relaxed);
        counters.queued_total.fetch_add(1, Ordering::Relaxed);
        let stagger = counters.seq.fetch_add(1, Ordering::Relaxed) % 64;
        Self { counters, stagger }
    }
}

impl Drop for QueueEntry<'_> {
    fn drop(&mut self) {
        self.counters.depth.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Client {
    /// Validate the configuration and load the identity. No network I/O happens here.
    pub fn new(config: Config) -> Result<Self, Error> {
        let transport = transport::Client::with_tor_directories(
            config.tor_timeout,
            config.ack_timeout,
            config.prover_workers,
            config.tor_directories.clone(),
        );
        Self::with_transport(config, transport)
    }

    /// Like [`Client::new`] with an injected transport (tests, alternative dialers).
    pub fn with_transport(config: Config, transport: transport::Client) -> Result<Self, Error> {
        let profile = if config.uses_public_profile() {
            Some(config.network.public_profile()?)
        } else {
            None
        };
        if let (Some(profile), Some(seconds)) = (&profile, config.epoch_seconds) {
            if seconds != profile.rate_policy.epoch_seconds {
                return Err(Error::Config(format!(
                    "epoch seconds {seconds} conflicts with the network's signed rate policy ({})",
                    profile.rate_policy.epoch_seconds
                )));
            }
        }
        // The record also names the member set when the canopy is skipped or the contract is
        // spelled out (#249, #250): same contract, RPC list, deploy block and finalized read. A
        // record that fails its own check is fatal when `--contract` named its set (nothing else
        // could be meant), and the reason behind "no member source" otherwise, so status still
        // runs without an identity.
        let mut staking_error = None;
        let staking = match (&profile, config.record_staking_profile()) {
            (Some(profile), _) => Some(profile.clone()),
            (None, Ok(staking)) => staking,
            (None, Err(error)) if matches!(config.members, Members::Contract(_)) => {
                let reason = match error {
                    Error::Config(reason) => reason,
                    other => other.to_string(),
                };
                return Err(Error::Config(format!(
                    "--contract names the staking set of record {}, which does not hold up: {reason}",
                    config.network.name
                )));
            }
            (None, Err(error)) => {
                staking_error = Some(match error {
                    Error::Config(reason) => reason,
                    other => other.to_string(),
                });
                None
            }
        };
        let identity = config
            .identity
            .as_ref()
            .map(|identity| load_identity(identity, config.passphrase.as_ref()))
            .transpose()?;
        let health_path = health_path(&config);
        let cache = health::load(health_path.as_deref());
        let own_nodes =
            crate::own_nodes::OwnNodes::new(&config.avoid_nodes, config.detect_own_nodes);
        Ok(Self {
            config,
            profile,
            staking,
            staking_error,
            identity,
            transport,
            canopy: Mutex::new(None),
            canopy_floors: StdMutex::new(CanopyFloors::default()),
            #[cfg(test)]
            verify_hook: StdMutex::new(None),
            #[cfg(test)]
            commit_hook: StdMutex::new(None),
            members: Mutex::new(BTreeMap::new()),
            health: StdMutex::new((cache, HashSet::new())),
            rotation: StdMutex::new(SmoothWeightedState::default()),
            artifact: OnceCell::new(),
            last_error: StdMutex::new(None),
            counters: Counters::default(),
            sessions: crate::session::SessionPool::new(),
            session_refused: StdMutex::new(HashSet::new()),
            last_request_ms: AtomicU64::new(0),
            session_init_gate: Mutex::new(()),
            queue: QueueCounters::default(),
            last_failed_gateway: StdMutex::new(None),
            clock: Arc::new(now_secs),
            own_nodes,
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The public profile in use, if this is the zero-configuration path.
    pub fn public_profile(&self) -> Option<&PublicProfile> {
        self.profile.as_ref()
    }

    /// The member leaf, if an identity is configured.
    pub fn leaf(&self) -> Option<&str> {
        self.identity
            .as_ref()
            .map(|identity| identity.leaf.as_str())
    }

    /// Effective epoch length.
    pub fn epoch_seconds(&self) -> u64 {
        self.config.effective_epoch_seconds()
    }

    fn current_epoch(&self) -> u64 {
        self.config
            .epoch
            .unwrap_or_else(|| (self.clock)() / self.epoch_seconds())
    }

    fn resets_in(&self) -> Duration {
        let seconds = self.epoch_seconds();
        Duration::from_secs(seconds - ((self.clock)() % seconds))
    }

    /// Effective tier (`userMessageLimit`).
    pub fn tier(&self) -> u64 {
        self.config
            .limit
            .or_else(|| self.identity.as_ref().and_then(|identity| identity.limit))
            // Only the zero-configuration path takes the record's default tier: an identity
            // file with no `limit` is a tier-8 identity (the form the older `shade-tree
            // identity` writes), and `--onion` or `--contract` must not re-tier it.
            .or_else(|| self.profile.as_ref().map(|profile| profile.default_limit))
            .unwrap_or(crate::profile::LEGACY_DEFAULT_LIMIT)
    }

    fn block_tag(&self) -> String {
        self.config.block_tag.clone().unwrap_or_else(|| {
            if self.staking.is_some() {
                "finalized".into()
            } else {
                "latest".into()
            }
        })
    }

    fn admission(&self) -> Admission {
        Admission {
            leaf_source: self.config.leaf_source.clone().or_else(|| {
                self.profile
                    .as_ref()
                    .map(|profile| profile.default_path.clone())
            }),
            max_anon: self.config.max_anon,
        }
    }

    /// The crash-safe slot cursor for this identity.
    ///
    /// The file is keyed by the identity commitment `Poseidon1(identitySecret)`, not the leaf, so
    /// every tier and every staking set of one secret shares one per-epoch messageId budget and
    /// two leaves can never both issue messageId 0 in an epoch (which would reveal the secret
    /// through a shared RLN nullifier). On first use it is seeded from the legacy per-leaf file so
    /// a mid-epoch upgrade keeps its place. A passphrase-locked identity has no secret in hand
    /// (status/doctor only, no proving): there we fall back to the legacy leaf-named file for the
    /// informational peek.
    fn slot_path(&self, identity: &IdentityMaterial) -> Result<Option<PathBuf>, Error> {
        match &self.config.slots {
            Slots::CrashSafe => {
                let to_slot = |e: String| Error::Slot(e);
                if identity.secret.is_empty() {
                    return slot::default_path(&identity.leaf)
                        .map(Some)
                        .map_err(|e| to_slot(e.to_string()));
                }
                let commitment = shadenet_rln::identity::identity_commitment_from_identity_secret(
                    &identity.secret,
                )
                .map_err(to_slot)?;
                let path = slot::default_path(&commitment).map_err(|e| to_slot(e.to_string()))?;
                let legacy =
                    slot::default_path(&identity.leaf).map_err(|e| to_slot(e.to_string()))?;
                slot::migrate_leaf_cursor(&path, &legacy).map_err(|e| to_slot(e.to_string()))?;
                Ok(Some(path))
            }
            Slots::Cursor(path) => Ok(Some(path.clone())),
            Slots::UnsafeForSlashingTest(_) => Ok(None),
        }
    }

    fn record_error(&self, error: &Error) {
        self.counters.tunnels_failed.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut errors) = self.counters.errors.lock() {
            *errors.entry(error.code().to_string()).or_default() += 1;
        }
        if let Ok(mut last) = self.last_error.lock() {
            let mut body = error.to_json()["error"].clone();
            body["at"] = now_secs().into();
            *last = Some(body);
        }
    }

    /// Snapshot of the client's counters.
    pub fn metrics(&self) -> Metrics {
        let c = &self.counters;
        Metrics {
            tunnels_opened: c.tunnels_opened.load(Ordering::Relaxed),
            tunnels_failed: c.tunnels_failed.load(Ordering::Relaxed),
            canopy_refreshes: c.canopy_refreshes.load(Ordering::Relaxed),
            canopy_refresh_failures: c.canopy_refresh_failures.load(Ordering::Relaxed),
            member_fetches: c.member_fetches.load(Ordering::Relaxed),
            member_fetch_failures: c.member_fetch_failures.load(Ordering::Relaxed),
            errors: c.errors.lock().map(|e| e.clone()).unwrap_or_default(),
        }
    }

    /// Number of successful embedded Arti bootstraps so far.
    pub fn tor_bootstraps(&self) -> usize {
        self.transport.successful_bootstraps()
    }

    // ---------------------------------------------------------------- canopy

    /// Where canopies come from: every Elder Tree of the network, one named Elder, or a file.
    fn sources(&self) -> Vec<CanopySource> {
        match &self.config.discovery {
            Discovery::Network => self
                .config
                .network
                .deployment
                .elders
                .iter()
                .map(|elder| CanopySource::Elder {
                    onion: elder.onion.clone(),
                    signers: elder.canopy_signer.clone(),
                })
                .collect(),
            Discovery::ElderTree { onion, signers } => vec![CanopySource::Elder {
                onion: onion.clone(),
                signers: signers.clone(),
            }],
            Discovery::CanopyFile { path, signers } => vec![CanopySource::File {
                path: path.clone(),
                signers: signers.clone(),
            }],
            Discovery::Onions(_) | Discovery::PlainTcp(_) => Vec::new(),
        }
    }

    /// Past `canopy_max_stale` on a last-known-good copy: report it and stop routing on it.
    fn canopy_is_stale(&self, from_cache: bool, age_seconds: u64) -> bool {
        from_cache && age_seconds > self.config.canopy_max_stale.as_secs()
    }

    fn signers(&self) -> Option<String> {
        let sources = self.sources();
        (!sources.is_empty()).then(|| {
            sources
                .iter()
                .map(|source| source.signers().to_string())
                .collect::<Vec<_>>()
                .join(";")
        })
    }

    fn canopy_cache_path(&self, source: &CanopySource, only: bool) -> Option<PathBuf> {
        if let Some(path) = &self.config.canopy_cache {
            // An explicit file holds one canopy; with several Elders it holds the first one's.
            return only.then(|| path.clone());
        }
        let dir = self.config.cache_dir.as_ref()?;
        // One file per pinned signer set, so switching networks or Elders never trips a rollback
        // floor that belongs to another directory.
        let digest = <sha2::Sha256 as sha2::Digest>::digest(source.signers().as_bytes());
        Some(dir.join(format!("canopy-{}.json", &hex::encode(digest)[..16])))
    }

    async fn fetch_canopy_raw(&self, source: &CanopySource) -> Result<String, String> {
        match source {
            CanopySource::Elder { onion, .. } => self.fetch_over_tor(onion).await,
            CanopySource::File { path, .. } => {
                let path = path.clone();
                tokio::task::spawn_blocking(move || {
                    std::fs::read_to_string(&path)
                        .map_err(|e| format!("read {}: {e}", path.display()))
                })
                .await
                .map_err(|e| e.to_string())?
            }
        }
    }

    async fn fetch_over_tor(&self, elder: &str) -> Result<String, String> {
        self.fetch_elder(elder, "/directory").await
    }

    /// One HTTP GET of `path` from an Elder Tree over Tor, body as text. Public for `doctor`.
    pub async fn fetch_elder(&self, elder: &str, path: &str) -> Result<String, String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (onion, port) = parse_onion_addr(elder, 80)?;
        let host = format!("{onion}.onion");
        let timeout = self.config.tor_timeout;
        tokio::time::timeout(timeout, async {
            tracing::debug!(elder = %host, "fetching canopy over Tor");
            let gateway = Gateway::Onion {
                onion: onion.clone(),
                port,
            };
            let mut stream = self
                .transport
                .open(&gateway)
                .await
                .map_err(|e| format!("connect Elder Tree {host}:{port}: {e}"))?;
            stream
                .write_all(dircache::http_get_request(&host, path).as_bytes())
                .await
                .map_err(|e| format!("write request: {e}"))?;
            stream.flush().await.map_err(|e| format!("flush: {e}"))?;
            let mut buf = Vec::with_capacity(4096);
            let mut chunk = [0u8; 4096];
            loop {
                let n = stream
                    .read(&mut chunk)
                    .await
                    .map_err(|e| format!("read response: {e}"))?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > dircache::MAX_HTTP_RESP {
                    return Err(format!(
                        "Elder Tree response exceeded {} bytes",
                        dircache::MAX_HTTP_RESP
                    ));
                }
            }
            dircache::parse_http_body(&buf)
        })
        .await
        .map_err(|_| format!("Elder Tree exchange timed out after {}s", timeout.as_secs()))?
    }

    /// Fetch every canopy source concurrently, verify each against its own signer, and install
    /// the union of the verified directories. A source that fails falls back to its own
    /// last-known-good copy; the refresh fails only when no source yields a verified canopy.
    /// Once one source serves a live canopy the rest have `ELDER_DEADLINE` to join the union.
    pub async fn refresh_canopy(&self) -> Result<(), Error> {
        let sources = self.sources();
        if sources.is_empty() {
            return Ok(());
        }
        self.counters
            .canopy_refreshes
            .fetch_add(1, Ordering::Relaxed);
        let only = sources.len() == 1;
        let fetches = sources
            .iter()
            .enumerate()
            .map(|(index, source)| async move {
                let fresh = self.fetch_canopy_raw(source).await;
                let cache_path = self.canopy_cache_path(source, only);
                let signers = source.signers().to_string();
                let max_age = self.config.max_age;
                #[cfg(test)]
                let hook = self
                    .verify_hook
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                // Verification has no side effect: the deadline below can drop this future, but
                // not a blocking task already running, so the cache write is committed only for
                // a result the refresh keeps (#411).
                let resolved = tokio::task::spawn_blocking(move || {
                    #[cfg(test)]
                    if let Some(hook) = &hook {
                        hook(&signers, VerifyStage::Before);
                    }
                    let resolved = dircache::resolve_directory_deferred(
                        fresh,
                        cache_path.as_deref(),
                        &signers,
                        max_age,
                        now_ms(),
                    )
                    .map(|(outcome, accepted)| {
                        let commit = cache_path.zip(accepted);
                        (outcome, commit)
                    });
                    #[cfg(test)]
                    if let Some(hook) = &hook {
                        hook(&signers, VerifyStage::Resolved);
                    }
                    resolved
                })
                .await
                .map_err(|e| e.to_string())
                .and_then(|result| result);
                let (outcome, commit) = match resolved {
                    Ok((outcome, commit)) => (Ok(outcome), commit),
                    Err(error) => (Err(error), None),
                };
                (index, source.signers().to_string(), outcome, commit)
            });
        // The same rule as the JS client (`fetchCanopiesFromElders`): every source is asked at
        // once, and once one of them serves a live canopy the rest get `ELDER_DEADLINE` to
        // answer. A source still pending then is reported and its fetch is dropped.
        let mut pending: futures::stream::FuturesUnordered<_> = fetches.collect();
        let mut feeds = futures::stream::FuturesUnordered::new();
        let mut results: Vec<Option<SourceResult>> = sources.iter().map(|_| None).collect();
        let mut incidents: Vec<crate::incidents::Incident> = Vec::new();
        let mut deadline: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
        loop {
            tokio::select! {
                biased;
                next = pending.next() => {
                    let Some((index, signers, outcome, commit)) = next else { break };
                    if deadline.is_none() && self.starts_deadline(&signers, &outcome) {
                        deadline = Some(Box::pin(tokio::time::sleep(ELDER_DEADLINE)));
                    }
                    // The incident feed rides behind the directory: advice only, never a
                    // reason to fail the refresh, and never part of the deadline.
                    if let (Ok(_), CanopySource::Elder { onion, signers }) = (&outcome, &sources[index]) {
                        feeds.push(self.incident_feed(onion, signers));
                    }
                    results[index] = Some((signers, outcome, commit));
                }
                Some(feed) = feeds.next(), if !feeds.is_empty() => merge_incidents(&mut incidents, feed),
                () = async { deadline.as_mut().expect("armed").await }, if deadline.is_some() => break,
            }
        }
        drop(pending);
        // Feeds of the Elders in the union. Once the deadline is running they get one more
        // of it, so a slow feed cannot hold the refresh the deadline just released.
        let drain = async {
            while let Some(feed) = feeds.next().await {
                merge_incidents(&mut incidents, feed);
            }
        };
        if deadline.is_some() {
            let _ = tokio::time::timeout(ELDER_DEADLINE, drain).await;
        } else {
            drain.await;
        }

        let mut accepted = Vec::new();
        let mut errors = Vec::new();
        let mut commits = Vec::new();
        // Refreshes overlap (the background task, a caller's demand refresh, `refresh_canopy`
        // called directly). Each takes a commit epoch in the same critical section as its floor
        // checks, so a later epoch has checked every source it kept against the floors an
        // earlier one raised. Publication below installs only an epoch above the one in use:
        // a refresh that waited on its disk commits while a later one published leaves the
        // later canopy and health set in place (#411).
        let epoch;
        {
            let mut floors = self.canopy_floors.lock().unwrap_or_else(|p| p.into_inner());
            floors.next_epoch += 1;
            epoch = floors.next_epoch;
            let floors = &mut floors.issued;
            for (source, result) in sources.iter().zip(results) {
                let label = source.label();
                let Some((signers, outcome, commit)) = result else {
                    errors.push(format!(
                        "{label}: no answer within {}s of the first live canopy",
                        ELDER_DEADLINE.as_secs()
                    ));
                    continue;
                };
                match outcome {
                    Ok(outcome) => {
                        // In-memory rollback floor per source, for when no LKG file is configured.
                        let floor = floors.get(&signers).copied().unwrap_or(0);
                        if outcome.dir.issued < floor {
                            errors.push(format!(
                                "{label}: canopy rollback rejected: issued {} < in-use {floor}",
                                outcome.dir.issued
                            ));
                            continue;
                        }
                        floors.insert(signers.clone(), outcome.dir.issued);
                        if let Some((path, raw)) = commit {
                            commits.push((path, signers, outcome.dir.issued, raw));
                        }
                        if !outcome.dropped.is_empty() {
                            tracing::warn!(
                                source = %label,
                                dropped = outcome.dropped.len(),
                                reasons = %outcome.dropped.join("; "),
                                "canopy entries failed their announce check"
                            );
                        }
                        if outcome.source == dircache::Source::Cache {
                            errors.push(format!(
                                "{label}: {}",
                                outcome
                                    .fresh_error
                                    .clone()
                                    .unwrap_or_else(|| "fresh unavailable".into())
                            ));
                        }
                        accepted.push(outcome);
                    }
                    Err(error) => errors.push(format!("{label}: {error}")),
                }
            }
        }
        if !commits.is_empty() {
            // Only retained answers that passed the in-memory floor reach the LKG cache.
            // `commit_cache` serializes writers of one path and refuses to move it backward,
            // so a refresh that reaches this point late cannot lower what a later one wrote.
            #[cfg(test)]
            let hook = self
                .commit_hook
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let _ = tokio::task::spawn_blocking(move || {
                for (path, signers, issued, raw) in commits {
                    #[cfg(test)]
                    if let Some(hook) = &hook {
                        hook(&signers, issued);
                    }
                    match dircache::commit_cache(&path, &signers, issued, &raw) {
                        Ok(true) => {}
                        Ok(false) => tracing::debug!(
                            path = %path.display(),
                            issued,
                            "a newer canopy is already cached"
                        ),
                        Err(error) => {
                            tracing::warn!(%error, "last-known-good canopy cache not written")
                        }
                    }
                }
            })
            .await;
        }
        if accepted.is_empty() {
            self.counters
                .canopy_refresh_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err(Error::Canopy(errors.join("; ")));
        }
        let from_cache = accepted
            .iter()
            .all(|outcome| outcome.source == dircache::Source::Cache);
        if !errors.is_empty() {
            self.counters
                .canopy_refresh_failures
                .fetch_add(1, Ordering::Relaxed);
            tracing::warn!(problems = %errors.join("; "), "some canopy sources fell back or failed");
        }
        let (dir, demo) = merge_canopies(accepted);
        let mut canopy = self.canopy.lock().await;
        let installed = canopy.as_ref().map_or(0, |snapshot| snapshot.epoch);
        if installed > epoch {
            // A later refresh passed its floor checks after this one and has already published.
            // Its canopy is at least as new for every source it kept; keep it.
            tracing::debug!(
                epoch,
                installed,
                "a later canopy refresh published first; this one is superseded"
            );
            return Ok(());
        }
        if let Ok(mut health) = self.health.lock() {
            health.1 = dir.gateways.iter().map(|g| g.onion.clone()).collect();
        }
        tracing::info!(
            nodes = dir.gateways.len(),
            issued = dir.issued,
            sources = sources.len(),
            from_cache,
            "canopy verified"
        );
        *canopy = Some(CanopySnapshot {
            epoch,
            dir,
            demo,
            fetched_at: Instant::now(),
            from_cache,
            fresh_error: (!errors.is_empty()).then(|| errors.join("; ")),
            incidents,
        });
        Ok(())
    }

    /// One Elder's active incidents, verified under its pinned signer(s). Empty on any failure.
    async fn incident_feed(&self, onion: &str, signers: &str) -> Vec<crate::incidents::Incident> {
        match self.fetch_elder(onion, "/incidents").await {
            Ok(raw) => match crate::incidents::parse_and_verify(&raw, signers, now_secs()) {
                Ok(feed) => feed.active(now_secs()).into_iter().cloned().collect(),
                Err(error) => {
                    tracing::debug!(elder = %onion, %error, "incident feed ignored");
                    Vec::new()
                }
            },
            Err(error) => {
                tracing::debug!(elder = %onion, %error, "no incident feed");
                Vec::new()
            }
        }
    }

    /// Whether a source's answer starts the straggler deadline: a fresh canopy at or above
    /// its rollback floor with at least one entry left after the announce checks. A
    /// just-restarted Elder answers first with an empty or all-expired canopy, and a failed
    /// fetch falls back to a last-known-good copy at once; neither may cut off the slower
    /// Elders that hold the live fleet (#411).
    fn starts_deadline(
        &self,
        signers: &str,
        outcome: &Result<dircache::LoadOutcome, String>,
    ) -> bool {
        let Ok(outcome) = outcome else { return false };
        let floors = self.canopy_floors.lock().unwrap_or_else(|p| p.into_inner());
        outcome.source == dircache::Source::Fresh
            && !outcome.dir.gateways.is_empty()
            && outcome.dir.issued >= floors.issued.get(signers).copied().unwrap_or(0)
    }

    async fn canopy_snapshot(&self) -> Result<CanopySnapshot, Error> {
        {
            let guard = self.canopy.lock().await;
            if let Some(snapshot) = guard.as_ref() {
                if snapshot.fetched_at.elapsed() < self.config.canopy_refresh * 2 {
                    return Ok(snapshot.clone());
                }
            }
        }
        match self.refresh_canopy().await {
            Ok(()) => {}
            Err(error) => {
                // Keep serving the canopy already in memory; it was verified.
                let guard = self.canopy.lock().await;
                if let Some(snapshot) = guard.as_ref() {
                    tracing::warn!(%error, "canopy refresh failed; keeping the verified canopy in use");
                    return Ok(snapshot.clone());
                }
                return Err(error);
            }
        }
        self.canopy
            .lock()
            .await
            .clone()
            .ok_or_else(|| Error::Canopy("no canopy".into()))
    }

    /// Keep the canopy fresh in the background. The task ends when the client is dropped.
    pub fn spawn_canopy_refresh(self: &Arc<Self>) -> Option<tokio::task::JoinHandle<()>> {
        self.signers()?;
        let weak = Arc::downgrade(self);
        let base = self.config.canopy_refresh;
        Some(tokio::spawn(async move {
            loop {
                // Jitter by up to 20% so a fleet of clients never refreshes in lockstep.
                let jitter = base.mul_f64(0.2 * (now_ms() % 1000) as f64 / 1000.0);
                tokio::time::sleep(base + jitter).await;
                let Some(client) = weak.upgrade() else { return };
                if let Err(error) = client.refresh_canopy().await {
                    tracing::warn!(%error, "background canopy refresh failed");
                }
            }
        }))
    }

    // --------------------------------------------------------------- members

    fn member_key(&self, demo: Option<&DemoAdvert>) -> Result<Option<MemberKey>, Error> {
        let contract = match &self.config.members {
            Members::File(_) => return Ok(None),
            Members::Contract(address) => address.clone(),
            Members::Auto => {
                if self.config.leaf_source.as_deref() == Some("demo") {
                    demo.map(|d| d.contract.clone()).ok_or_else(|| {
                        Error::Config(
                            "leaf source demo, but the canopy advertises no demo set".into(),
                        )
                    })?
                } else if let Some(profile) = &self.staking {
                    profile.contract.clone()
                } else {
                    return Err(Error::Config(match &self.staking_error {
                        Some(reason) => format!(
                            "no member source: record {} does not hold up ({reason}); pass a members file or a contract",
                            self.config.network.name
                        ),
                        None => "no member source: pass a members file or a contract".into(),
                    }));
                }
            }
        };
        Ok(Some(MemberKey {
            contract,
            rpc_urls: self
                .config
                .rpc_url
                .as_deref()
                .map(|list| {
                    list.split(',')
                        .map(str::trim)
                        .filter(|url| !url.is_empty())
                        .map(str::to_string)
                        .collect::<Vec<_>>()
                })
                .filter(|urls| !urls.is_empty())
                .or_else(|| self.staking.as_ref().map(|p| p.rpc_urls.clone()))
                .unwrap_or_else(|| vec!["http://127.0.0.1:8545".into()]),
            from_block: self
                .config
                .from_block
                .or_else(|| self.staking.as_ref().map(|p| p.deploy_block))
                .unwrap_or(0),
            block_tag: self.block_tag(),
            chain_id: self.staking.as_ref().map(|p| p.chain_id),
        }))
    }

    async fn fetch_members(&self, key: &MemberKey) -> Result<Arc<DiscoveredMembers>, Error> {
        self.counters.member_fetches.fetch_add(1, Ordering::Relaxed);
        let rln_identifier = self.config.rln_identifier.parse::<u64>().unwrap_or(1);
        let request = key.clone();
        let result = tokio::task::spawn_blocking(move || {
            // ADR 0012: try every RPC endpoint in the record's order; the first complete member set
            // wins. A pool that drops history fails closed in `leaves` and the next endpoint is tried.
            // So is an endpoint on another chain than the record's, before a log is read from it.
            let mut failures = Vec::new();
            for rpc_url in &request.rpc_urls {
                match leaves::fetch_members_on_chain(
                    rpc_url,
                    &request.contract,
                    request.from_block,
                    &request.block_tag,
                    rln_identifier,
                    request.chain_id,
                ) {
                    Ok(set) => return Ok(set),
                    Err(error) => {
                        if request.rpc_urls.len() > 1 {
                            tracing::warn!(rpc = %rpc_url, %error, "member set fetch failed; trying the next RPC");
                        }
                        failures.push(format!("{rpc_url}: {error}"));
                    }
                }
            }
            Err(failures.join("; "))
        })
        .await
        .map_err(|e| Error::Internal(e.to_string()))?;
        match result {
            Ok(set) => {
                tracing::debug!(
                    contract = %key.contract,
                    tag = %key.block_tag,
                    live = set.live_count,
                    root = %set.root,
                    "member set fetched"
                );
                Ok(Arc::new(set))
            }
            Err(error) => {
                self.counters
                    .member_fetch_failures
                    .fetch_add(1, Ordering::Relaxed);
                Err(Error::Rpc(error))
            }
        }
    }

    async fn members_for(
        &self,
        key: &MemberKey,
        max_age: Duration,
    ) -> Result<Arc<DiscoveredMembers>, Error> {
        {
            let cache = self.members.lock().await;
            if let Some(snapshot) = cache.get(key) {
                if snapshot.fetched_at.elapsed() < max_age {
                    return Ok(Arc::clone(&snapshot.set));
                }
            }
        }
        let set = self.fetch_members(key).await?;
        self.members.lock().await.insert(
            key.clone(),
            MemberSnapshot {
                set: Arc::clone(&set),
                fetched_at: Instant::now(),
            },
        );
        Ok(set)
    }

    async fn forget_members(&self) {
        self.members.lock().await.clear();
    }

    /// The ordered member set to prove against, checking the leaf is in it. A leaf missing from a
    /// finalized read is re-checked at `latest` to tell "not finalized yet" from "not admitted".
    async fn admitted_members(
        &self,
        leaf: &str,
        demo: Option<&DemoAdvert>,
    ) -> Result<(Vec<String>, String), Error> {
        let Some(key) = self.member_key(demo)? else {
            let Members::File(path) = &self.config.members else {
                unreachable!()
            };
            let raw = std::fs::read_to_string(path)
                .map_err(|e| Error::Config(format!("read members {}: {e}", path.display())))?;
            let file: MembersFile = serde_json::from_str(&raw).map_err(|e| {
                Error::Config(format!("members {} is not valid: {e}", path.display()))
            })?;
            if !file.members.iter().any(|member| member == leaf) {
                return Err(Error::NotAdmitted {
                    leaf: short(leaf),
                    set: path.display().to_string(),
                    live: file.members.iter().filter(|m| m.as_str() != "0").count(),
                });
            }
            return Ok((file.members, path.display().to_string()));
        };
        let mut set = self.members_for(&key, self.config.member_refresh).await?;
        if !set.document.members.iter().any(|member| member == leaf) {
            // A registration may have just finalized: re-read once unless the copy is brand new.
            set = self.members_for(&key, Duration::from_secs(5)).await?;
        }
        if set.document.members.iter().any(|member| member == leaf) {
            return Ok((set.document.members.clone(), key.contract));
        }
        if key.block_tag == "finalized" {
            let latest = MemberKey {
                block_tag: "latest".into(),
                ..key.clone()
            };
            if let Ok(pending) = self.members_for(&latest, Duration::from_secs(5)).await {
                if pending.document.members.iter().any(|member| member == leaf) {
                    return Err(Error::NotFinalized {
                        leaf: short(leaf),
                        set: key.contract,
                    });
                }
            }
        }
        Err(Error::NotAdmitted {
            leaf: short(leaf),
            set: key.contract,
            live: set.live_count,
        })
    }

    // ------------------------------------------------------------- selection

    /// Candidates for one tunnel, in dial order.
    async fn candidates(
        &self,
        port: u16,
    ) -> Result<(Vec<Gateway>, Option<Vec<String>>, Option<DemoAdvert>), Error> {
        match &self.config.discovery {
            Discovery::PlainTcp(list) => {
                return Ok((
                    list.iter()
                        .map(|address| Gateway::PlainTcp {
                            address: address.clone(),
                        })
                        .collect(),
                    None,
                    None,
                ))
            }
            Discovery::Onions(list) => {
                let mut gateways = Vec::with_capacity(list.len());
                for address in list {
                    let (onion, port) = parse_onion_addr(address, 80).map_err(Error::Config)?;
                    gateways.push(Gateway::Onion { onion, port });
                }
                return Ok((gateways, None, None));
            }
            _ => {}
        }
        let snapshot = self.canopy_snapshot().await?;
        let age = now_secs().saturating_sub(snapshot.dir.issued);
        if self.canopy_is_stale(snapshot.from_cache, age) {
            return Err(Error::Canopy(format!(
                "canopy stale: the last verified directory is {age}s old (cap {}s) and no Elder Tree can be reached; refusing to route on it",
                self.config.canopy_max_stale.as_secs()
            )));
        }
        let demo = snapshot.demo.clone();
        let mut dir = snapshot.dir;
        if let Ok(mut health) = self.health.lock() {
            let (cache, _) = &mut *health;
            health::seed(&mut dir, cache, now_ms());
        }
        // Own-node exclusion first (#369 M0): a node that exits from this connection's IP is
        // never a candidate, not even in the failover tail; all-own fails closed.
        self.own_nodes
            .filter(&mut dir.gateways)
            .map_err(Error::NoEligibleNode)?;
        let fleet = dir.gateways.clone();
        let admission = self.admission();
        if admission.is_active() {
            capability::filter_by_admission_with_demo(
                &mut dir.gateways,
                &admission,
                demo.as_ref().map(|d| d.gateways.as_slice()),
            );
            if dir.gateways.is_empty() {
                return Err(Error::NoEligibleNode(capability::admission_refusal(
                    &admission, &fleet,
                )));
            }
        }
        if let Some(profile) = &self.profile {
            let before = dir.gateways.len();
            filter_rates(&mut dir.gateways, &profile.rate_policy);
            if dir.gateways.is_empty() {
                return Err(Error::NoEligibleNode(format!(
                    "none of {before} admitted node(s) signs the network's rate policy"
                )));
            }
            // A node that advertises its admission sets and does not list ours would refuse
            // every proof `wrong-group-root` (dogfood #234: a staging identity against nodes on
            // the production set). Drop it here, so status says so instead of "ready". A node
            // without `sets` (older heartbeat) stays eligible, as before.
            let ours = profile.contract.to_ascii_lowercase();
            let before = dir.gateways.len();
            let theirs: Vec<String> = dir
                .gateways
                .iter()
                .filter_map(|g| {
                    g.caps
                        .as_ref()
                        .and_then(|c| shadenet_proto::canonical_caps(c).sets)
                })
                .flatten()
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            dir.gateways.retain(|g| {
                g.caps
                    .as_ref()
                    .and_then(|c| shadenet_proto::canonical_caps(c).sets)
                    .is_none_or(|sets| sets.contains(&ours))
            });
            if dir.gateways.is_empty() {
                return Err(Error::NoEligibleNode(format!(
                    "none of {before} node(s) reads this record's admission set {}: they advertise {}",
                    profile.contract,
                    if theirs.is_empty() { "no set".to_string() } else { theirs.join(", ") }
                )));
            }
        }
        let mut requirement = Requirement {
            port: Some(u64::from(port)),
            ..self.config.requirement.clone()
        };
        if requirement.proto.is_none() && requirement.region.is_none() && port == 443 {
            // 443 is every node's floor; keep the historical no-filter path byte-identical.
            requirement.port = None;
        }
        if requirement.is_active() {
            let before = dir.gateways.clone();
            capability::filter_by_capability(&mut dir.gateways, &requirement);
            if dir.gateways.is_empty() {
                if requirement.proto.is_none() && requirement.region.is_none() {
                    return Err(Error::PortNotAllowed {
                        port,
                        allowed: capability::describe_fleet_ports(&before),
                    });
                }
                return Err(Error::NoEligibleNode(format!(
                    "no node meets {}",
                    requirement.describe()
                )));
            }
        }
        let mut rng = mulberry32(now_ms() as u32);
        let order: Vec<shadenet_proto::GatewayEntry> = if self.config.rotation_spread {
            let mut state = self
                .rotation
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            spread_selection_order(&dir, &mut state, &mut rng)
                .into_iter()
                .cloned()
                .collect()
        } else {
            selection_order(&dir, &mut rng)
                .into_iter()
                .cloned()
                .collect()
        };
        if order.is_empty() {
            return Err(Error::NoEligibleNode("the canopy lists no nodes".into()));
        }
        let artifacts = order.iter().find_map(|g| {
            g.caps
                .as_ref()
                .and_then(|c| shadenet_proto::canonical_caps(c).artifacts)
                .filter(|a| !a.is_empty())
        });
        let mut gateways = Vec::with_capacity(order.len());
        for entry in &order {
            let (onion, _) = parse_onion_addr(&entry.onion, 80).map_err(Error::Canopy)?;
            gateways.push(Gateway::Onion { onion, port: 80 });
        }
        Ok((gateways, artifacts, demo))
    }

    async fn client_artifact(&self) -> Result<String, Error> {
        self.artifact
            .get_or_try_init(|| async {
                match &self.config.circuits_dir {
                    None => {
                        let checked =
                            tokio::task::spawn_blocking(shadenet_rln::artifacts::verify_embedded)
                                .await
                                .map_err(|e| Error::Internal(e.to_string()))?
                                .map_err(|e| Error::Artifact(e.to_string()))?;
                        tracing::info!(
                            artifact = %checked.artifact_id,
                            trust = %checked.trust,
                            provenance = %checked.provenance,
                            "embedded artifacts verified against the zk-artifacts lock"
                        );
                        Ok(checked.artifact_id)
                    }
                    Some(dir) => {
                        let path = dir.join("verification_key.json");
                        let bytes = std::fs::read(&path).map_err(|e| {
                            Error::Artifact(format!("read {}: {e}", path.display()))
                        })?;
                        Ok(shadenet_proto::artifact_id_of("rln", &bytes))
                    }
                }
            })
            .await
            .cloned()
    }

    fn report_health(&self, attempts: &[transport::Attempt]) {
        let Ok(mut health) = self.health.lock() else {
            return;
        };
        let (cache, known) = &mut *health;
        let mut changed = false;
        for attempt in attempts {
            if !attempt.dial_succeeded {
                tracing::warn!(
                    "candidate {} failed ({}); rotating",
                    attempt.gateway.label(),
                    attempt
                        .error
                        .as_deref()
                        .unwrap_or("unknown transport error")
                );
            }
            // Only canopy onions are remembered; an explicit address is never written to disk.
            if let Gateway::Onion { onion, .. } = &attempt.gateway {
                let full = format!("{}.onion", onion.trim_end_matches(".onion"));
                changed |= known.contains(&full);
                health::update(
                    cache,
                    known,
                    &full,
                    attempt.dial_succeeded,
                    attempt.latency_ms,
                    now_ms(),
                );
            }
        }
        if changed {
            if let Some(path) = health_path(&self.config) {
                let mut snapshot = cache.clone();
                std::thread::spawn(move || {
                    health::save(Some(&path), &mut snapshot);
                });
            }
        }
    }

    // ---------------------------------------------------------------- tunnel

    /// Open a proof-gated tunnel to `target` (`host:port`).
    ///
    /// With [`Config::queue_max_wait`] set, a spent budget holds the request for the next epoch
    /// (up to that long) instead of failing with `budget_exhausted`; see [`Client::connect_queued`].
    pub async fn connect(&self, target: &str) -> Result<Tunnel, Error> {
        match self.config.queue_max_wait {
            Some(max_wait) => self.connect_queued(target, max_wait).await,
            None => self.connect_once(target, &mut None).await,
        }
    }

    /// Wait until the budget can open one more tunnel, for at most `max_wait` (ADR 0013).
    ///
    /// Returns how long it waited (zero when a slot or ticket was free at once). While waiting
    /// the request counts in [`Status::queue`]. It fails with `budget_exhausted` when the wait
    /// would exceed `max_wait`; that error's `retry_after` is the queue-aware ETA. Callers that
    /// hold resources a queued request should not (the proxy's setup permits) wait here first and
    /// connect after.
    pub async fn wait_for_budget(&self, max_wait: Duration) -> Result<Duration, Error> {
        self.hold_for_budget(max_wait, Duration::ZERO, None).await
    }

    /// [`Client::wait_for_budget`] for a request that has already been held for `already` of
    /// its `max_wait`. `spent_epoch` is the epoch in which an attempt of this request found the
    /// budget spent after the estimate had let it through: until that epoch is over the request
    /// is held whatever the estimate says, so it waits for the boundary instead of trying again.
    async fn hold_for_budget(
        &self,
        max_wait: Duration,
        already: Duration,
        spent_epoch: Option<u64>,
    ) -> Result<Duration, Error> {
        let started = tokio::time::Instant::now();
        let mut entry: Option<QueueEntry<'_>> = None;
        loop {
            let budget = self.budget_snapshot();
            let held = spent_epoch == Some(self.current_epoch());
            if budget.available_now() > 0 && !held {
                if entry.is_some() {
                    let waited = started.elapsed();
                    self.queue
                        .waited_ms_total
                        .fetch_add(waited.as_millis() as u64, Ordering::Relaxed);
                    return Ok(waited);
                }
                return Ok(Duration::ZERO);
            }
            let position = if entry.is_some() {
                self.queue.depth.load(Ordering::Relaxed).saturating_sub(1)
            } else {
                self.queue.depth.load(Ordering::Relaxed)
            };
            let boundary = Duration::from_secs(budget.resets_in_seconds.max(1));
            let eta = Duration::from_secs(
                scheduler::queue_eta_seconds(&budget, position).max(boundary.as_secs()),
            );
            if already + started.elapsed() + boundary > max_wait {
                let error = Error::BudgetExhausted {
                    detail: format!(
                        "used {}/{} tunnels in epoch {}; {position} request(s) queued ahead, the wait would exceed {}s",
                        budget.tier.saturating_sub(budget.slots_left),
                        budget.tier,
                        self.current_epoch(),
                        max_wait.as_secs()
                    ),
                    retry_after: eta,
                };
                self.record_error(&error);
                return Err(error);
            }
            if entry.is_none() {
                tracing::info!(
                    position,
                    eta_secs = eta.as_secs(),
                    "budget spent; queued for the next epoch"
                );
            }
            let stagger = entry
                .get_or_insert_with(|| QueueEntry::join(&self.queue))
                .stagger;
            // Wake just past the boundary, staggered by arrival so slots go out in order.
            tokio::time::sleep(boundary + Duration::from_millis(100 + 25 * stagger)).await;
        }
    }

    /// Open a tunnel, holding the request while the epoch budget is spent (ADR 0013): see
    /// [`Client::wait_for_budget`].
    ///
    /// `max_wait` bounds the time the request is held for budget, not the time an attempt
    /// takes. A burst is let through on the estimate (one proof opens a book of tickets), waits
    /// behind the first request while that book opens, and the requests the book has no ticket
    /// for find the epoch's proof slot spent. Such a request goes back to waiting for the next
    /// boundary; it is refused only when the time it has been held would exceed `max_wait`
    /// (#253: the onion dial of the first book used to count against it).
    pub async fn connect_queued(&self, target: &str, max_wait: Duration) -> Result<Tunnel, Error> {
        let opened = self
            .connect_after_wait(target, max_wait, Duration::ZERO, std::future::pending())
            .await?;
        // Invariant: `pending()` never resolves, so the request is never abandoned.
        let Some(tunnel) = opened else {
            unreachable!("a request that cannot be abandoned was abandoned")
        };
        Ok(tunnel)
    }

    /// [`Client::connect_queued`] for a request a caller has already held for `already` of its
    /// `max_wait` with [`Client::wait_for_budget`] (the proxy waits before taking a setup
    /// permit): the whole hold honours `max_wait`, and the tunnel's `waited` is the total.
    ///
    /// `abandoned` resolves when nobody wants the tunnel any more (the proxy's local client hung
    /// up). It is checked only while the request is held for budget, and then returns `None`
    /// with nothing proved or spent. An attempt that has started runs to its end.
    pub async fn connect_after_wait(
        &self,
        target: &str,
        max_wait: Duration,
        already: Duration,
        abandoned: impl std::future::Future<Output = ()>,
    ) -> Result<Option<Tunnel>, Error> {
        let mut abandoned = std::pin::pin!(abandoned);
        let mut waited = already;
        let mut spent_epoch = None;
        loop {
            waited += tokio::select! {
                // Biased: budget that is ready wins over a hang-up already buffered beside it.
                biased;
                held = self.hold_for_budget(max_wait, waited, spent_epoch) => held?,
                () = &mut abandoned => return Ok(None),
            };
            let mut attempt_epoch = None;
            match self.connect_once(target, &mut attempt_epoch).await {
                Ok(mut tunnel) => {
                    tunnel.waited = waited;
                    if tunnel.waited >= Duration::from_secs(1) {
                        tracing::info!(%target, waited_ms = tunnel.waited.as_millis() as u64, "queued tunnel opened");
                    }
                    return Ok(Some(tunnel));
                }
                Err(Error::BudgetExhausted { .. }) => {
                    // The estimate let it through and the attempt found the budget of the epoch
                    // it proved for spent: hold it until that epoch is over. The proof limit is
                    // untouched. (The attempt's own epoch, not the clock's: a refusal that lands
                    // after the boundary must not cost a whole extra epoch.)
                    let epoch = attempt_epoch.unwrap_or_else(|| self.current_epoch());
                    tracing::info!(%target, epoch, "no slot or ticket left for this request; back in the queue");
                    spent_epoch = Some(epoch);
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// One attempt: no queueing. A node that refuses for an `upstream:*` reason (it could not
    /// reach the destination) or with `bad-target-policy` (its operator's egress policy excludes
    /// the target), or that could not be reached at all when it was the only
    /// candidate (a session book binds the proof to one node), is retried once on another node
    /// when the budget allows and [`Config::retry_other_node`] is on. The proof is never
    /// replayed: the retry spends a new ticket or slot, which is why it stops at one.
    ///
    /// A `bad-target-policy` refusal is retried here only with session tickets on, where the
    /// attempt was bound to one node. Without them the transport has already carried the same
    /// envelope to every candidate, so every node refused and a retry would spend a second slot
    /// to ask them all again.
    ///
    /// `attempt_epoch` receives the epoch the last attempt proved for, when it got that far.
    async fn connect_once(
        &self,
        target: &str,
        attempt_epoch: &mut Option<u64>,
    ) -> Result<Tunnel, Error> {
        self.last_request_ms.store(now_ms(), Ordering::Relaxed);
        let mut result = self.connect_inner(target, None, attempt_epoch).await;
        let avoid = match &result {
            Err(Error::NodeRefused {
                gateway, reason, ..
            }) if reason.starts_with("upstream:")
                || (reason == "bad-target-policy" && self.config.session_tickets) =>
            {
                tracing::info!(%gateway, %reason, %target, "node could not or would not reach the destination; trying another node once");
                Some(gateway.clone())
            }
            Err(Error::Transport(_)) => {
                let failed = self.last_failed_gateway.lock().ok().and_then(|g| g.clone());
                if let Some(gateway) = &failed {
                    tracing::info!(%gateway, %target, "node unreachable; trying another node once");
                }
                failed
            }
            _ => None,
        };
        if let Some(avoid) = avoid {
            if self.config.retry_other_node && self.budget_snapshot().available_now() > 0 {
                result = self
                    .connect_inner(target, Some(&avoid), attempt_epoch)
                    .await;
            }
        }
        match &result {
            Ok(_) => {
                self.counters.tunnels_opened.fetch_add(1, Ordering::Relaxed);
            }
            Err(error) => self.record_error(error),
        }
        result
    }

    async fn connect_inner(
        &self,
        target: &str,
        avoid: Option<&str>,
        attempt_epoch: &mut Option<u64>,
    ) -> Result<Tunnel, Error> {
        let port = target_port(target)?;
        let identity = self
            .identity
            .as_ref()
            .ok_or_else(|| Error::Config("no identity configured".into()))?;
        if identity.secret.is_empty() {
            return Err(Error::Config(
                "the identity is passphrase-protected and was loaded without its passphrase; set SHADENET_PASSPHRASE_FILE".into(),
            ));
        }
        let (mut gateways, advertised, demo) = self.candidates(port).await?;
        if let Some(avoid) = avoid {
            gateways.retain(|g| g.label() != avoid);
            if gateways.is_empty() {
                return Err(Error::NoEligibleNode(format!(
                    "no node other than {avoid} is eligible"
                )));
            }
        }
        // Session tickets (ADR 0011): a live book at any candidate spends a ticket before any
        // proof; nothing here touches the slot cursor.
        if self.config.session_tickets {
            if let Some(tunnel) = self.session_spend(target, &gateways).await? {
                return Ok(tunnel);
            }
        }
        let limit = self.tier();
        if !(1..=crate::profile::MAX_LIMIT).contains(&limit) {
            return Err(Error::Config(format!(
                "tier {limit} is outside the RLN range"
            )));
        }
        let ours = self.client_artifact().await?;
        let artifact =
            shadenet_proto::select_artifact(advertised.as_deref(), std::slice::from_ref(&ours))
                .map_err(|e| Error::Artifact(e.to_string()))?;
        // With session tickets on, the proof initializes a book at the first session-capable
        // candidate instead of buying one tunnel; the first ticket then opens this tunnel. A node
        // that answers `session-unsupported` (a canopy mid-roll, or a pinned onion whose record
        // predates H2) is remembered and this same call falls back to the v4 path at once.
        let mut allow_session = self.config.session_tickets;
        loop {
            let slots = match &self.config.slots {
                Slots::UnsafeForSlashingTest(message_id) => {
                    if *message_id >= limit {
                        return Err(Error::Config(format!(
                            "slot {message_id} is outside this tier (0..{limit})"
                        )));
                    }
                    transport::SlotPolicy::UnsafeForSlashingTest {
                        message_id: *message_id,
                    }
                }
                _ => transport::SlotPolicy::CrashSafe {
                    cursor: self
                        .slot_path(identity)?
                        .ok_or_else(|| Error::Internal("no slot path".into()))?,
                },
            };
            let nonce = self.config.nonce.clone().unwrap_or_else(random_nonce);
            let session = if allow_session {
                self.session_candidate(&gateways).await
            } else {
                None
            };
            let candidates = match &session {
                Some((gateway, _)) => vec![gateway.clone()],
                None => gateways.clone(),
            };
            // One book per node at a time (ADR 0013): concurrent tunnels wait for the first
            // initialization and then spend its tickets instead of each proving a book.
            let gate = match &session {
                Some(_) => {
                    let gate = self.session_init_gate.lock().await;
                    if let Some(tunnel) = self.session_spend(target, &gateways).await? {
                        return Ok(tunnel);
                    }
                    Some(gate)
                }
                None => None,
            };
            // The epoch and the member set are read here, after the wait behind another
            // request's book: that wait spans an onion dial and can cross an epoch boundary. A
            // proof slot taken for the epoch the request arrived in would be refused as spent,
            // or as a rollback of the slot cursor, while the current epoch still has its slot;
            // a member set from before the wait can be older than the nodes' root freshness
            // once a registration finalizes meanwhile (#253). The set is cached for
            // `member_refresh`, so a fresh one costs nothing.
            let epoch = self.current_epoch();
            *attempt_epoch = Some(epoch);
            let (members, _set) = self.admitted_members(&identity.leaf, demo.as_ref()).await?;
            tracing::debug!(%target, epoch, limit, %artifact, candidates = candidates.len(), session = session.is_some(), "building RLN envelope");
            let request = transport::ConnectRequest {
                gateways: candidates,
                proof: transport::ProofRequest {
                    identity_secret: identity.secret.to_string(),
                    member_leaf: identity.leaf.clone(),
                    members: members.clone(),
                    target: target.to_string(),
                    nonce,
                    epoch,
                    rln_identifier: self.config.rln_identifier.clone(),
                    user_message_limit: limit,
                    circuits_dir: self
                        .config
                        .circuits_dir
                        .as_ref()
                        .map(|dir| dir.display().to_string()),
                },
                slots,
                artifact: artifact.clone(),
                session: None,
            };
            if let Some((gateway, class)) = session {
                let outcome = self.session_init(target, gateway, class, request).await;
                drop(gate);
                match outcome {
                    Err(Error::NodeRefused {
                        gateway, reason, ..
                    }) if reason == "session-unsupported" => {
                        tracing::info!(%gateway, %target, "node has no session tickets; falling back to one proof per tunnel");
                        allow_session = false;
                        continue;
                    }
                    outcome => return outcome,
                }
            }
            let outcome = self.transport.connect(request).await;
            match &outcome {
                Ok(connected) => self.report_health(&connected.attempts),
                Err(transport::Error::GatewayRefused { attempts, .. })
                | Err(transport::Error::AllCandidatesFailed { attempts }) => {
                    self.report_health(attempts)
                }
                Err(_) => {}
            }
            return match outcome {
                Ok(connected) => {
                    let receipt = connected.ack.get("receipt").cloned();
                    tracing::info!(gateway = %connected.gateway.label(), %target, "tunnel accepted");
                    Ok(Tunnel {
                        stream: connected.stream,
                        early_data: connected.early_data,
                        gateway: connected.gateway.label(),
                        target: connected.proof.target,
                        nullifier: connected.proof.nullifier,
                        epoch,
                        receipt,
                        session: None,
                        waited: Duration::ZERO,
                    })
                }
                Err(error) => Err(self.map_transport_error(error).await),
            };
        }
    }

    // ---------------------------------------------------------------- session tickets

    /// The onion (no suffix) of a candidate, when it is an onion service.
    fn onion_of(gateway: &Gateway) -> Option<String> {
        match gateway {
            Gateway::Onion { onion, .. } => Some(onion.clone()),
            Gateway::PlainTcp { .. } => None,
        }
    }

    /// Candidates whose SIGNED caps advertise `session` with a class this client knows, each
    /// with the best such class (ADR 0013: `research-v2` over `research-v1`). A pinned onion
    /// (no canopy, no caps) is assumed to serve `research-v1` until it says
    /// `session-unsupported`.
    async fn session_capable(
        &self,
        gateways: &[Gateway],
    ) -> Vec<(Gateway, &'static shadenet_proto::session::ClassPolicy)> {
        use shadenet_proto::session::{preferred_class, ClassPolicy, RESEARCH_V1};
        let refused = self
            .session_refused
            .lock()
            .map(|set| set.clone())
            .unwrap_or_default();
        let advertised: Option<std::collections::HashMap<String, &'static ClassPolicy>> =
            match &self.config.discovery {
                Discovery::Onions(_) | Discovery::PlainTcp(_) => None,
                _ => {
                    let snapshot = match self.canopy_snapshot().await {
                        Ok(snapshot) => snapshot,
                        Err(_) => return Vec::new(),
                    };
                    Some(
                        snapshot
                            .dir
                            .gateways
                            .iter()
                            .filter_map(|g| {
                                let session = g
                                    .caps
                                    .as_ref()
                                    .and_then(|c| shadenet_proto::canonical_caps(c).session)?;
                                let class = preferred_class(&session.classes)?;
                                Some((g.onion.trim_end_matches(".onion").to_string(), class))
                            })
                            .collect(),
                    )
                }
            };
        gateways
            .iter()
            .filter_map(|g| {
                let onion = Self::onion_of(g)?;
                if refused.contains(&onion) {
                    return None;
                }
                let class = match &advertised {
                    Some(map) => *map.get(&onion)?,
                    None => &RESEARCH_V1,
                };
                Some((g.clone(), class))
            })
            .collect()
    }

    async fn session_candidate(
        &self,
        gateways: &[Gateway],
    ) -> Option<(Gateway, &'static shadenet_proto::session::ClassPolicy)> {
        self.session_capable(gateways).await.into_iter().next()
    }

    /// The isolation group a book's dials use: the book's own (one circuit per book, ADR 0011),
    /// or a fresh one per tunnel under `circuit_per_tunnel`.
    fn book_isolation(
        &self,
        book: crate::isolation::CircuitIsolation,
    ) -> Option<crate::isolation::CircuitIsolation> {
        (!self.config.circuit_per_tunnel).then_some(book)
    }

    /// Spend a ticket from a live book at one of the candidates. `Ok(None)` means no usable
    /// book (or the book turned out to be gone): the caller proves as usual.
    async fn session_spend(
        &self,
        target: &str,
        gateways: &[Gateway],
    ) -> Result<Option<Tunnel>, Error> {
        let onions: Vec<String> = gateways.iter().filter_map(Self::onion_of).collect();
        let Some(ticket) = self.sessions.take(&onions) else {
            return Ok(None);
        };
        let gateway = gateways
            .iter()
            .find(|g| Self::onion_of(g).as_deref() == Some(ticket.onion.trim_end_matches(".onion")))
            .cloned()
            .ok_or_else(|| Error::Internal("ticket without its node".into()))?;
        let spend = transport::TicketSpend {
            ticket_book_digest: ticket.ticket_book_digest.clone(),
            index: ticket.index,
            secret: ticket.secret,
            request_nonce: ticket.request_nonce.clone(),
            target: target.to_string(),
            isolation: self.book_isolation(ticket.isolation),
        };
        match self.transport.spend_ticket(&gateway, spend).await {
            Ok(connected) => {
                self.report_health(&connected.attempts);
                tracing::info!(gateway = %connected.gateway.label(), %target, ticket = ticket.index, "ticket accepted");
                Ok(Some(Tunnel {
                    stream: connected.stream,
                    early_data: connected.early_data,
                    gateway: connected.gateway.label(),
                    target: target.to_string(),
                    nullifier: String::new(),
                    epoch: self.current_epoch(),
                    receipt: None,
                    session: Some(ticket.ticket_book_digest.clone()),
                    waited: Duration::ZERO,
                }))
            }
            Err(transport::Error::GatewayRefused { ack, attempts, .. }) => {
                self.report_health(&attempts);
                let reason = ack
                    .get("err")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string();
                tracing::debug!(%reason, ticket = ticket.index, "ticket refused");
                if crate::session::refusal_drops_book(&reason) {
                    // The node no longer holds the book: a fresh proof opens a new one.
                    self.sessions.forget(&ticket.onion);
                    return Ok(None);
                }
                if crate::session::refusal_refunds_ticket(&reason) {
                    // The node refunded the ticket; the target itself is the problem.
                    self.sessions.refund(&ticket);
                    return Err(Error::NodeRefused {
                        gateway: gateway.label(),
                        reason,
                        ack,
                    });
                }
                // ticket-spent / mismatch / conflict: this ticket is lost; try the next one.
                Ok(None)
            }
            Err(transport::Error::AllCandidatesFailed { attempts }) => {
                self.report_health(&attempts);
                // The node was unreachable: the ticket is still unused on it.
                self.sessions.refund(&ticket);
                Err(self
                    .map_transport_error(transport::Error::AllCandidatesFailed { attempts })
                    .await)
            }
            Err(error) => Err(self.map_transport_error(error).await),
        }
    }

    /// Prove once to open a book of `class` at `gateway`, then spend its first ticket for
    /// `target`.
    async fn session_init(
        &self,
        target: &str,
        gateway: Gateway,
        class: &'static shadenet_proto::session::ClassPolicy,
        request: transport::ConnectRequest,
    ) -> Result<Tunnel, Error> {
        self.session_open(&gateway, class, request).await?;
        match self
            .session_spend(target, std::slice::from_ref(&gateway))
            .await?
        {
            Some(tunnel) => Ok(tunnel),
            None => Err(Error::NodeRefused {
                gateway: gateway.label(),
                reason: "session-lost".into(),
                ack: Box::new(serde_json::Value::Null),
            }),
        }
    }

    /// Prove once to open a book of `class` at `gateway` and install it; spends no ticket. The
    /// initialization carries the book instead of a target: its signal binds the node, class,
    /// nonce and book digest (`session_signal`), so `request.proof.target` is not used.
    async fn session_open(
        &self,
        gateway: &Gateway,
        class: &'static shadenet_proto::session::ClassPolicy,
        mut request: transport::ConnectRequest,
    ) -> Result<(), Error> {
        let onion = Self::onion_of(gateway)
            .ok_or_else(|| Error::Internal("session node without an onion".into()))?;
        let pending = crate::session::PendingBook::draw(&onion, class).map_err(Error::Internal)?;
        request.session = Some(transport::SessionInit {
            class_id: class.class.to_string(),
            gateway: pending.onion.clone(),
            nonce: pending.nonce.clone(),
            commitments: pending.commitments.clone(),
            ticket_book_digest: pending.ticket_book_digest.clone(),
            isolation: self.book_isolation(pending.isolation),
        });
        let outcome = self.transport.connect(request).await;
        match &outcome {
            Ok(connected) => self.report_health(&connected.attempts),
            Err(transport::Error::GatewayRefused { attempts, .. })
            | Err(transport::Error::AllCandidatesFailed { attempts }) => {
                self.report_health(attempts)
            }
            Err(_) => {}
        }
        match outcome {
            Ok(connected) => {
                let echo = connected.ack.get("session").cloned().unwrap_or_default();
                let digest_ok = echo
                    .get("ticketBookDigest")
                    .and_then(serde_json::Value::as_str)
                    == Some(pending.ticket_book_digest.as_str());
                let policy_ok = echo
                    .get("policy")
                    .map(|p| crate::session::policy_matches(p, class))
                    .unwrap_or(false);
                if !digest_ok || !policy_ok {
                    // Fail closed: a node that echoes another book or other limits is not trusted
                    // with this book. The slot is spent; the caller may try again.
                    return Err(Error::NodeRefused {
                        gateway: gateway.label(),
                        reason: "session-policy-mismatch".into(),
                        ack: Box::new(connected.ack),
                    });
                }
                tracing::info!(gateway = %gateway.label(), class = class.class, tickets = class.tickets, "session book opened");
                self.sessions.install(pending);
                drop(connected.stream);
                Ok(())
            }
            Err(transport::Error::GatewayRefused { ack, .. })
                if ack.get("err").and_then(serde_json::Value::as_str)
                    == Some("session-unsupported") =>
            {
                if let Ok(mut set) = self.session_refused.lock() {
                    set.insert(onion.clone());
                }
                Err(Error::NodeRefused {
                    gateway: gateway.label(),
                    reason: "session-unsupported".into(),
                    ack,
                })
            }
            Err(error) => Err(self.map_transport_error(error).await),
        }
    }

    /// Open a session book before any request needs one (task 71: opening a book is most of a
    /// first request's latency, 8 s or more through a nearby node). It proves once for an
    /// initialization that carries no target, installs the book and spends no ticket, so the
    /// next request starts at a ticket. Returns the node it opened at, or `None` when it did
    /// nothing: session tickets are off, a live book still has tickets, fewer than two proofs
    /// are left this epoch (one stays for a request), or no candidate offers sessions.
    pub async fn preopen_book(&self) -> Result<Option<String>, Error> {
        let has_live_book = |c: &Self| c.sessions.summary().iter().any(|(_, left)| *left > 0);
        if !self.config.session_tickets || has_live_book(self) {
            return Ok(None);
        }
        if self.budget_snapshot().slots_left < 2 {
            return Ok(None);
        }
        let identity = self
            .identity
            .as_ref()
            .ok_or_else(|| Error::Config("no identity configured".into()))?;
        if identity.secret.is_empty() {
            return Ok(None);
        }
        let (gateways, advertised, demo) = self.candidates(443).await?;
        let Some((gateway, class)) = self.session_candidate(&gateways).await else {
            return Ok(None);
        };
        // One book per node at a time (ADR 0013): a request that got here first wins.
        let gate = self.session_init_gate.lock().await;
        if has_live_book(self) {
            return Ok(None);
        }
        let limit = self.tier();
        if !(1..=crate::profile::MAX_LIMIT).contains(&limit) {
            return Err(Error::Config(format!(
                "tier {limit} is outside the RLN range"
            )));
        }
        let ours = self.client_artifact().await?;
        let artifact =
            shadenet_proto::select_artifact(advertised.as_deref(), std::slice::from_ref(&ours))
                .map_err(|e| Error::Artifact(e.to_string()))?;
        let slots = match &self.config.slots {
            // The slashing test pins one slot; never spend it on a pre-open.
            Slots::UnsafeForSlashingTest(_) => return Ok(None),
            _ => transport::SlotPolicy::CrashSafe {
                cursor: self
                    .slot_path(identity)?
                    .ok_or_else(|| Error::Internal("no slot path".into()))?,
            },
        };
        let epoch = self.current_epoch();
        let (members, _set) = self.admitted_members(&identity.leaf, demo.as_ref()).await?;
        let request = transport::ConnectRequest {
            gateways: vec![gateway.clone()],
            proof: transport::ProofRequest {
                identity_secret: identity.secret.to_string(),
                member_leaf: identity.leaf.clone(),
                members,
                // Not used: the initialization's signal is session-bound (see session_open).
                target: String::new(),
                nonce: random_nonce(),
                epoch,
                rln_identifier: self.config.rln_identifier.clone(),
                user_message_limit: limit,
                circuits_dir: self
                    .config
                    .circuits_dir
                    .as_ref()
                    .map(|dir| dir.display().to_string()),
            },
            slots,
            artifact,
            session: None,
        };
        let label = gateway.label();
        let outcome = self.session_open(&gateway, class, request).await;
        drop(gate);
        match outcome {
            Ok(()) => {
                tracing::info!(gateway = %label, class = class.class, "session book pre-opened");
                Ok(Some(label))
            }
            Err(Error::NodeRefused { reason, .. }) if reason == "session-unsupported" => Ok(None),
            Err(error) => {
                self.record_error(&error);
                Err(error)
            }
        }
    }

    /// Live session books as `(node, tickets left)`, for status.
    pub fn session_books(&self) -> Vec<(String, usize)> {
        self.sessions.summary()
    }

    // ---------------------------------------------------------------- budget and queue

    /// What the member can spend right now (ADR 0013). Reads the slot cursor without locking it.
    pub fn budget_snapshot(&self) -> Budget {
        let tier = self.tier();
        let epoch = self.current_epoch();
        let slots_used = self
            .identity
            .as_ref()
            .and_then(|identity| self.slot_path(identity).ok().flatten())
            .and_then(|path| slot::peek(&path, epoch).ok())
            .unwrap_or(0);
        let class = &shadenet_proto::session::RESEARCH_V1;
        Budget {
            tier,
            epoch_seconds: self.epoch_seconds(),
            resets_in_seconds: self.resets_in().as_secs(),
            slots_left: tier.saturating_sub(slots_used),
            session_tickets: self.config.session_tickets,
            tickets_per_book: class.tickets,
            tickets_open: self
                .sessions
                .summary()
                .iter()
                .map(|(_, left)| *left as u64)
                .sum(),
        }
    }

    /// Requests held in the budget queue right now.
    pub fn queue_depth(&self) -> u64 {
        self.queue.depth.load(Ordering::Relaxed)
    }

    /// The queue as reported in [`Status`].
    pub fn queue_status(&self) -> QueueStatus {
        let budget = self.budget_snapshot();
        let depth = self.queue_depth();
        QueueStatus {
            enabled: self.config.queue_max_wait.is_some(),
            depth,
            max_wait_seconds: self.config.queue_max_wait.map(|d| d.as_secs()).unwrap_or(0),
            next_slot_in_seconds: scheduler::queue_eta_seconds(&budget, depth),
            capacity_per_epoch: budget.capacity_per_epoch(),
            available_now: budget.available_now(),
            queued_total: self.queue.queued_total.load(Ordering::Relaxed),
            waited_seconds_total: self.queue.waited_ms_total.load(Ordering::Relaxed) / 1000,
        }
    }

    /// Plan `requests` tunnels behind whatever is queued now.
    pub fn plan(&self, requests: u64) -> Plan {
        scheduler::plan(&self.budget_snapshot(), requests, self.queue_depth())
    }

    // ---------------------------------------------------------------- nodes

    /// Every eligible node with the health and latency this client has measured, in the order
    /// the next tunnel would try them.
    pub async fn nodes_status(&self) -> Vec<NodeStatus> {
        let Ok((gateways, _, _)) = self.candidates(443).await else {
            return Vec::new();
        };
        let dir_health: std::collections::HashMap<String, String> =
            match self.canopy_snapshot().await {
                Ok(snapshot) => snapshot
                    .dir
                    .gateways
                    .iter()
                    .map(|g| {
                        (
                            g.onion.trim_end_matches(".onion").to_string(),
                            g.health.clone(),
                        )
                    })
                    .collect(),
                Err(_) => std::collections::HashMap::new(),
            };
        let cache = self.health.lock().map(|h| h.0.clone()).unwrap_or_default();
        gateways
            .iter()
            .enumerate()
            .filter_map(|(index, gateway)| {
                let onion = Self::onion_of(gateway)?;
                let entry = cache
                    .get(&format!("{onion}.onion"))
                    .cloned()
                    .unwrap_or_default();
                Some(NodeStatus {
                    health: dir_health.get(&onion).cloned().unwrap_or_default(),
                    onion: format!("{onion}.onion"),
                    latency_ms: entry.latency_ms,
                    fails: entry.fails,
                    preferred: index == 0,
                })
            })
            .collect()
    }

    /// Keep circuits to the `count` best nodes warm: every `every`, open and close one stream
    /// to each, so the first tunnel after a quiet spell does not pay the full onion rendezvous
    /// (ADR 0013). The dials also measure latency for [`Status::nodes`]. Only onion nodes are
    /// warmed; plain-TCP test transports are left alone.
    pub fn spawn_warmer(
        self: &Arc<Self>,
        count: usize,
        every: Duration,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if count == 0
            || !matches!(
                self.config.discovery,
                Discovery::Network
                    | Discovery::ElderTree { .. }
                    | Discovery::CanopyFile { .. }
                    | Discovery::Onions(_)
            )
        {
            return None;
        }
        let weak = Arc::downgrade(self);
        Some(tokio::spawn(async move {
            // The first warm-up follows the canopy fetch; later ones pace at `every`.
            tokio::time::sleep(Duration::from_secs(5)).await;
            loop {
                let Some(client) = weak.upgrade() else { return };
                client.warm_nodes(count).await;
                drop(client);
                let jitter = every.mul_f64(0.2 * (now_ms() % 1000) as f64 / 1000.0);
                tokio::time::sleep(every + jitter).await;
            }
        }))
    }

    /// Keep a session book open ahead of requests (task 71). One pre-open right after start; after
    /// that, a book that idled out or ran out of tickets is replaced only while requests came in
    /// within `active_window`, so an idle client stops spending proofs. Each attempt is bounded
    /// by `preopen_book` (one book, two or more proofs left this epoch). Off unless asked for.
    pub fn spawn_preopener(
        self: &Arc<Self>,
        active_window: Duration,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if !self.config.session_tickets {
            return None;
        }
        let weak = Arc::downgrade(self);
        Some(tokio::spawn(async move {
            // Let the canopy fetch and the warm-up dials land first.
            tokio::time::sleep(Duration::from_secs(5)).await;
            let mut first = true;
            loop {
                let Some(client) = weak.upgrade() else { return };
                let last = client.last_request_ms.load(Ordering::Relaxed);
                let active =
                    last != 0 && now_ms().saturating_sub(last) <= active_window.as_millis() as u64;
                let pause = if first || active {
                    match client.preopen_book().await {
                        Ok(_) => {
                            first = false;
                            Duration::from_secs(5)
                        }
                        // The start-up pre-open stays pending until one attempt completes.
                        Err(error) => {
                            tracing::debug!(%error, "session book pre-open failed; retrying later");
                            Duration::from_secs(30)
                        }
                    }
                } else {
                    Duration::from_secs(5)
                };
                drop(client);
                tokio::time::sleep(pause).await;
            }
        }))
    }

    /// Dial up to `count` nodes on the base, unisolated Tor client and record their health. Arti
    /// keeps onion-service state (descriptor, introduction points, rendezvous circuit) per
    /// isolation group, and every tunnel dials in a group of its own (its book's, or a fresh one
    /// per proof-carrying tunnel), so a tunnel reuses no circuit these dials build. What they buy:
    /// a bootstrapped Arti with fresh directory data and open guard channels, and node health for
    /// selection (#380).
    async fn warm_nodes(&self, count: usize) {
        let Ok((gateways, _, _)) = self.candidates(443).await else {
            return;
        };
        let mut attempts = Vec::new();
        for gateway in gateways
            .iter()
            .filter(|g| Self::onion_of(g).is_some())
            .take(count)
        {
            let started = Instant::now();
            let outcome =
                tokio::time::timeout(self.config.tor_timeout, self.transport.open(gateway)).await;
            let (ok, error) = match outcome {
                Ok(Ok(stream)) => {
                    drop(stream);
                    (true, None)
                }
                Ok(Err(error)) => (false, Some(error)),
                Err(_) => (false, Some("warm-up dial timed out".to_string())),
            };
            let latency = started.elapsed().as_secs_f64() * 1000.0;
            tracing::debug!(gateway = %gateway.label(), ok, latency_ms = latency as u64, "warm-up dial");
            attempts.push(transport::Attempt {
                gateway: gateway.clone(),
                dial_succeeded: ok,
                error,
                latency_ms: ok.then_some(latency),
            });
        }
        self.report_health(&attempts);
    }

    async fn map_transport_error(&self, error: transport::Error) -> Error {
        match error {
            transport::Error::NoGateways => Error::NoEligibleNode("no candidates".into()),
            transport::Error::Prove(e) => Error::Prove(e),
            transport::Error::Join(e) => Error::Internal(e),
            transport::Error::Slot(slot::Error::Exhausted { epoch, limit }) => {
                Error::BudgetExhausted {
                    detail: format!("used {limit}/{limit} tunnels in epoch {epoch}"),
                    retry_after: self.resets_in(),
                }
            }
            transport::Error::Slot(other) => Error::Slot(other.to_string()),
            transport::Error::UnsafeSlotOutOfRange { message_id, limit } => {
                Error::Config(format!("slot {message_id} is outside 0..{limit}"))
            }
            transport::Error::GatewayRefused {
                gateway, kind, ack, ..
            } => {
                if kind == transport::GatewayRefusalKind::PayloadLimit {
                    return Error::BudgetExhausted {
                        detail: "this slot's payload allowance is used up".into(),
                        retry_after: self.resets_in(),
                    };
                }
                let reason = ack
                    .get("err")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("(no reason)")
                    .to_string();
                if reason.starts_with("wrong-group-root") {
                    // Our member set is older than the node's roots: fetch it again next time.
                    self.forget_members().await;
                }
                Error::NodeRefused {
                    gateway: gateway.label(),
                    reason,
                    ack,
                }
            }
            transport::Error::AllCandidatesFailed { attempts } => {
                // Only a single-candidate failure names a node worth avoiding on the retry:
                // with several candidates the transport already rotated through them.
                if let Ok(mut last) = self.last_failed_gateway.lock() {
                    *last = (attempts.len() == 1).then(|| attempts[0].gateway.label());
                }
                Error::Transport(format!(
                    "all {} candidate(s) failed; last: {}",
                    attempts.len(),
                    attempts
                        .last()
                        .and_then(|a| a.error.as_deref())
                        .unwrap_or("(none)")
                ))
            }
        }
    }

    // ---------------------------------------------------------------- status

    /// Admission, budget and canopy state. Refreshes a stale canopy or member set as needed.
    pub async fn status(&self) -> Status {
        let epoch_seconds = self.epoch_seconds();
        let epoch = self.current_epoch();
        let mut status = Status {
            version: crate::VERSION.into(),
            network: self.config.network.name.clone(),
            state: "ready".into(),
            admitted: None,
            finalized: None,
            leaf: self.identity.as_ref().map(|i| short(&i.leaf)),
            admission_set: None,
            tier: self.identity.as_ref().map(|_| self.tier()),
            epoch,
            epoch_seconds,
            epoch_resets_in_seconds: self.resets_in().as_secs(),
            slots_used: None,
            slots_left: None,
            canopy: CanopyStatus::default(),
            tor_ready: self.tor_bootstraps() > 0,
            last_error: self.last_error.lock().ok().and_then(|e| e.clone()),
            problems: Vec::new(),
            nodes: Vec::new(),
            queue: QueueStatus::default(),
            plan: None,
        };
        let mut demo = None;
        let mut incidents = Vec::new();
        if self.signers().is_some() {
            match self.canopy_snapshot().await {
                Ok(snapshot) => {
                    let eligible = match self.candidates(443).await {
                        Ok((gateways, _, _)) => gateways.len(),
                        Err(error) => {
                            status.canopy.error = Some(error.to_string());
                            0
                        }
                    };
                    let age = now_secs().saturating_sub(snapshot.dir.issued);
                    status.canopy = CanopyStatus {
                        nodes: snapshot.dir.gateways.len(),
                        eligible,
                        issued: Some(snapshot.dir.issued),
                        age_seconds: Some(age),
                        from_last_known_good: snapshot.from_cache,
                        stale: self.canopy_is_stale(snapshot.from_cache, age),
                        error: status.canopy.error.take().or(snapshot.fresh_error.clone()),
                    };
                    demo = snapshot.demo;
                    incidents = snapshot.incidents;
                    if eligible == 0 {
                        status.state = "degraded".into();
                    }
                    status.nodes = self.nodes_status().await;
                }
                Err(error) => {
                    status.canopy.error = Some(error.to_string());
                    status.state = "degraded".into();
                }
            }
        }
        status.tor_ready = self.tor_bootstraps() > 0;
        let Some(identity) = &self.identity else {
            status.state = "no_identity".into();
            status.problems = problems_for(&status, None, &incidents);
            return status;
        };
        let mut admission_error = None;
        match self.admitted_members(&identity.leaf, demo.as_ref()).await {
            Ok((_, set)) => {
                status.admitted = Some(true);
                status.finalized = Some(true);
                status.admission_set = Some(set);
            }
            Err(error @ Error::NotFinalized { .. }) => {
                if let Error::NotFinalized { set, .. } = &error {
                    status.admission_set = Some(set.clone());
                }
                status.admitted = Some(false);
                status.finalized = Some(false);
                status.state = "not_finalized".into();
                admission_error = Some(error);
            }
            Err(error @ Error::NotAdmitted { .. }) => {
                if let Error::NotAdmitted { set, .. } = &error {
                    status.admission_set = Some(set.clone());
                }
                status.admitted = Some(false);
                status.state = "not_admitted".into();
                admission_error = Some(error);
            }
            Err(error) => {
                status.state = "degraded".into();
                status.last_error = Some(error.to_json()["error"].clone());
                admission_error = Some(error);
            }
        }
        if let Ok(Some(path)) = self.slot_path(identity) {
            if let Ok(used) = slot::peek(&path, epoch) {
                let tier = self.tier();
                status.slots_used = Some(used);
                status.slots_left = Some(tier.saturating_sub(used));
                if used >= tier && status.state == "ready" {
                    status.state = "budget_exhausted".into();
                }
            }
        }
        status.problems = problems_for(&status, admission_error.as_ref(), &incidents);
        status.queue = self.queue_status();
        status.plan = Some(self.plan(1));
        status
    }
}

/// Build the `problems[]` an agent reads before retrying: the state's cause and fix, canopy
/// sources that fell back, the last error, and the operators' open incidents (newest first).
fn problems_for(
    status: &Status,
    admission_error: Option<&Error>,
    incidents: &[crate::incidents::Incident],
) -> Vec<Problem> {
    let mut out = Vec::new();
    let plain = |kind: &str, code: &str, e: crate::error::Explanation| Problem {
        kind: kind.into(),
        code: code.into(),
        cause: e.cause,
        fix: e.fix,
        component: None,
        instance: None,
        since: None,
    };
    match status.state.as_str() {
        "ready" => {}
        "no_identity" => out.push(plain(
            "state",
            "no_identity",
            crate::error::Explanation {
                cause: "no identity file is configured, so there is nothing to prove with".into(),
                fix: "run `shadenet init`, or pass `--identity <file>` to the identity a sponsor gave you".into(),
            },
        )),
        "budget_exhausted" => out.push(plain(
            "state",
            "budget_exhausted",
            Error::BudgetExhausted {
                detail: format!(
                    "{} of {} slots used this epoch",
                    status.slots_used.unwrap_or_default(),
                    status.tier.unwrap_or_default()
                ),
                retry_after: Duration::from_secs(status.epoch_resets_in_seconds),
            }
            .explain(),
        )),
        state => {
            if let Some(error) = admission_error {
                out.push(plain("state", state, error.explain()));
            } else if state == "degraded" {
                out.push(plain(
                    "state",
                    "degraded",
                    crate::error::Explanation {
                        cause: status
                            .canopy
                            .error
                            .clone()
                            .unwrap_or_else(|| "no eligible node in the canopy".into()),
                        fix: "run `shadenet doctor`; it names the Elder, RPC or artifact mismatch".into(),
                    },
                ));
            }
        }
    }
    if status.canopy.from_last_known_good {
        out.push(plain(
            "canopy",
            "from_last_known_good",
            crate::error::Explanation {
                cause: format!(
                    "no Elder Tree answered over Tor; the client is using its last verified canopy ({}s old){}",
                    status.canopy.age_seconds.unwrap_or_default(),
                    status
                        .canopy
                        .error
                        .as_deref()
                        .map(|e| format!(": {e}"))
                        .unwrap_or_default()
                ),
                fix: "tunnels still work against the cached nodes; if this persists for more than 15 minutes, check Tor with `shadenet doctor`".into(),
            },
        ));
    } else if let Some(error) = &status.canopy.error {
        if status.canopy.issued.is_some() {
            out.push(plain(
                "canopy",
                "partial",
                crate::error::Explanation {
                    cause: format!("one canopy source failed or fell back: {error}"),
                    fix: "nothing to do; the other Elder served a fresh canopy. Persistent: `shadenet doctor`".into(),
                },
            ));
        }
    }
    if let Some(last) = &status.last_error {
        let code = last["code"].as_str().unwrap_or("error");
        if !out.iter().any(|p| p.code == code) {
            out.push(Problem {
                kind: "last_error".into(),
                code: code.into(),
                cause: last["cause"].as_str().unwrap_or("").to_string(),
                fix: last["fix"].as_str().unwrap_or("").to_string(),
                component: None,
                instance: None,
                since: None,
            });
        }
    }
    let mut open: Vec<&crate::incidents::Incident> = incidents.iter().collect();
    open.sort_by_key(|i| std::cmp::Reverse(i.since));
    for incident in open {
        out.push(Problem {
            kind: "incident".into(),
            code: incident.id.clone(),
            cause: format!(
                "{} ({}): {}",
                incident.instance, incident.severity, incident.summary
            ),
            fix: match incident.component.as_str() {
                "elder" => "tunnels keep working from the cached canopy and the other Elder; nothing to do".into(),
                "node" => "the client skips a node that fails and picks another; expect one slow retry".into(),
                "rpc" => "member-set reads fall back to the next RPC in the record; `shadenet doctor --rpc` shows which".into(),
                _ => "operator-declared; retry later if requests fail".into(),
            },
            component: Some(incident.component.clone()),
            instance: Some(incident.instance.clone()),
            since: Some(incident.since),
        });
    }
    out
}

fn health_path(config: &Config) -> Option<PathBuf> {
    config
        .health_cache
        .clone()
        .or_else(|| config.cache_dir.as_ref().map(|dir| dir.join("health.json")))
}

fn filter_rates(
    gateways: &mut Vec<shadenet_proto::GatewayEntry>,
    expected: &shadenet_proto::CanonicalRate,
) {
    gateways.retain(|gateway| {
        gateway
            .caps
            .as_ref()
            .and_then(|caps| shadenet_proto::canonical_caps(caps).rate)
            .is_some_and(|actual| actual == *expected)
    });
}

fn short(leaf: &str) -> String {
    if leaf.len() > 12 {
        format!("{}..", &leaf[..12])
    } else {
        leaf.to_string()
    }
}

/// Split `host:port` and validate the port.
pub fn target_port(target: &str) -> Result<u16, Error> {
    let (host, port) = target
        .rsplit_once(':')
        .ok_or_else(|| Error::Config(format!("target {target:?} must be host:port")))?;
    if host.is_empty() || target.len() > 512 {
        return Err(Error::Config(format!("target {target:?} has no host")));
    }
    port.parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .ok_or_else(|| Error::Config(format!("target {target:?} has an invalid port")))
}

/// Parse `<addr[:port]>` into (onion without suffix, port).
pub fn parse_onion_addr(addr: &str, default_port: u16) -> Result<(String, u16), String> {
    let (host, port) = match addr.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h, port),
            Err(_) => (addr, default_port),
        },
        None => (addr, default_port),
    };
    let onion = host.trim_end_matches(".onion").to_string();
    if onion.is_empty() {
        return Err(format!("empty onion address in {addr:?}"));
    }
    Ok((onion, port))
}

fn mulberry32(seed: u32) -> impl FnMut() -> f64 {
    let mut a = seed;
    move || {
        a = a.wrapping_add(0x6D2B_79F5);
        let mut t = a;
        t = (t ^ (t >> 15)).wrapping_mul(t | 1);
        t ^= t.wrapping_add((t ^ (t >> 7)).wrapping_mul(t | 61));
        (((t ^ (t >> 14)) as f64) / 4_294_967_296.0).fract()
    }
}

/// 16 bytes from the OS RNG as 32 hex characters (the JS client's `randomBytes(16)`).
fn random_nonce() -> String {
    let mut out = [0u8; 16];
    if getrandom::fill(&mut out).is_err() {
        // The nonce needs uniqueness, not secrecy. Fall back to time and a counter.
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        out[..8].copy_from_slice(&now_ms().to_le_bytes());
        out[8..].copy_from_slice(&COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    }
    hex::encode(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_and_onions_parse_strictly() {
        assert_eq!(target_port("example.com:443").unwrap(), 443);
        assert!(target_port("example.com").is_err());
        assert!(target_port(":443").is_err());
        assert!(target_port("example.com:0").is_err());
        assert!(target_port("example.com:99999").is_err());
        assert_eq!(
            parse_onion_addr("abc.onion:8080", 80).unwrap(),
            ("abc".into(), 8080)
        );
        assert_eq!(parse_onion_addr("abc", 80).unwrap(), ("abc".into(), 80));
        assert!(parse_onion_addr(".onion", 80).is_err());
    }

    fn outcome(issued: u64, onions: &[&str]) -> dircache::LoadOutcome {
        dircache::LoadOutcome {
            dir: Directory {
                version: 1,
                issued,
                gateways: onions
                    .iter()
                    .map(|onion| shadenet_proto::GatewayEntry {
                        onion: onion.to_string(),
                        pubkey: String::new(),
                        weight: if issued > 100 { 7 } else { 1 },
                        health: "up".into(),
                        operator: None,
                        staked: None,
                        caps: None,
                        caps_sig: None,
                    })
                    .collect(),
                signer: None,
                signature: None,
                signers: None,
                signatures: None,
                threshold: None,
            },
            demo: None,
            source: dircache::Source::Fresh,
            fresh_error: None,
            announced: HashMap::new(),
            dropped: Vec::new(),
        }
    }

    fn announced(mut outcome: dircache::LoadOutcome, ts: &[(&str, u64)]) -> dircache::LoadOutcome {
        outcome.announced = ts
            .iter()
            .map(|(onion, ts)| ((*onion).to_string(), *ts))
            .collect();
        outcome
    }

    #[test]
    fn canopies_merge_keeps_the_newest_announce() {
        let (dir, _) = merge_canopies(vec![
            announced(
                outcome(100, &["a.onion", "b.onion"]),
                &[("a.onion", 50), ("b.onion", 60)],
            ),
            announced(
                outcome(200, &["a.onion", "b.onion", "c.onion"]),
                &[("a.onion", 40)],
            ),
        ]);
        let weight = |onion: &str| {
            dir.gateways
                .iter()
                .find(|g| g.onion == onion)
                .map(|g| g.weight)
        };
        assert_eq!(dir.gateways.len(), 3);
        // a: the older directory carries the newer announce.
        assert_eq!(weight("a.onion"), Some(1));
        // b: an entry with an announce beats one without, even from an older directory.
        assert_eq!(weight("b.onion"), Some(1));
        assert_eq!(weight("c.onion"), Some(7));
        assert_eq!(dir.issued, 200);
    }

    #[test]
    fn canopies_merge_into_a_union_and_the_newest_entry_wins() {
        let (dir, _) = merge_canopies(vec![
            outcome(100, &["a.onion", "b.onion"]),
            outcome(200, &["b.onion", "c.onion"]),
        ]);
        let onions: Vec<_> = dir.gateways.iter().map(|g| g.onion.as_str()).collect();
        assert_eq!(onions, vec!["b.onion", "c.onion", "a.onion"]);
        assert_eq!(dir.issued, 200);
        // The shared node comes from the newer directory.
        assert_eq!(dir.gateways[0].weight, 7);
    }

    fn pinned(configure: impl FnOnce(crate::ConfigBuilder) -> crate::ConfigBuilder) -> Client {
        let builder = Config::builder()
            .cache_dir(None)
            .discovery(Discovery::Onions(vec!["a".repeat(56)]));
        Client::new(configure(builder).build().unwrap()).unwrap()
    }

    /// #369 M0: a node this machine runs (or the user lists) exits from the user's own IP, so
    /// canopy selection never offers it, and an all-own canopy fails closed.
    #[tokio::test]
    async fn canopy_selection_skips_own_nodes_and_fails_closed_when_only_own_remain() {
        let path = PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/testdata/lkg_dir_100.json"
        ));
        let signers = include_str!("testdata/lkg_signer.txt").trim().to_string();
        let canopy: serde_json::Value =
            serde_json::from_str(include_str!("testdata/lkg_dir_100.json")).unwrap();
        let onions: Vec<String> = canopy["gateways"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["onion"].as_str().unwrap().to_string())
            .collect();
        let client = |avoid: Vec<String>| {
            let config = Config::builder()
                .cache_dir(None)
                .discovery(Discovery::CanopyFile {
                    path: path.clone(),
                    signers: signers.clone(),
                })
                .members(Members::File(PathBuf::from("members.json")))
                .detect_own_nodes(false)
                .avoid_nodes(avoid)
                .build()
                .unwrap();
            Client::new(config).unwrap()
        };
        let all = client(Vec::new()).candidates(443).await.unwrap().0;
        assert_eq!(all.len(), onions.len());
        let (picked, _, _) = client(vec![onions[0].to_uppercase()])
            .candidates(443)
            .await
            .unwrap();
        assert_eq!(picked.len(), onions.len() - 1);
        assert!(picked
            .iter()
            .all(|g| Client::onion_of(g).as_deref() != Some(onions[0].trim_end_matches(".onion"))));
        let refusal = client(onions.clone()).candidates(443).await.unwrap_err();
        assert!(
            matches!(&refusal, Error::NoEligibleNode(d) if d.starts_with(shadenet_proto::REASON_ONLY_OWN_NODES)),
            "{refusal}"
        );
    }

    #[test]
    fn a_pinned_onion_finds_the_records_member_source() {
        // #250: `--onion` with nothing but the network record used to end in "no member source".
        let record = crate::Network::bundled("sepolia")
            .unwrap()
            .public_profile()
            .unwrap();
        let client = pinned(|builder| builder);
        assert!(client.public_profile().is_none(), "no canopy path");
        let key = client.member_key(None).unwrap().unwrap();
        assert_eq!(key.contract, record.contract);
        assert_eq!(key.rpc_urls, record.rpc_urls);
        assert_eq!(key.from_block, record.deploy_block);
        assert_eq!(key.block_tag, "finalized");
        assert_eq!(key.chain_id, Some(record.chain_id));
        assert_eq!(client.epoch_seconds(), record.rate_policy.epoch_seconds);
        // The tier stays what it was off the zero-configuration path: the identity file's, else 8.
        assert_eq!(client.tier(), crate::profile::LEGACY_DEFAULT_LIMIT);

        // The same holds for a record loaded from a path (`--network <path>`).
        let mut staging: serde_json::Value =
            serde_json::from_str(crate::profile::SEPOLIA_DEPLOYMENT).unwrap();
        staging["network"] = "sepolia-staging".into();
        staging["admission"]["roots"]["staked"]["contract"] =
            "0x3333333333333333333333333333333333333333".into();
        staging["admission"]["roots"]["staked"]["deployBlock"] = 12_345.into();
        let network = crate::Network::from_json("sepolia-staging", &staging.to_string()).unwrap();
        let client = pinned(|builder| builder.network(network));
        let key = client.member_key(None).unwrap().unwrap();
        assert_eq!(key.contract, "0x3333333333333333333333333333333333333333");
        assert_eq!(key.from_block, 12_345);
        assert_eq!(key.rpc_urls, record.rpc_urls);
    }

    #[test]
    fn an_explicit_contract_and_rpc_prove_under_the_records_policy() {
        // #249: `--onion --contract <the record's set> --rpc-url <url>` used to prove against
        // the 120 s epoch, read at `latest` and replay the log from block 0.
        let record = crate::Network::bundled("sepolia")
            .unwrap()
            .public_profile()
            .unwrap();
        let client = pinned(|builder| {
            builder
                .members(Members::Contract(record.contract.to_ascii_lowercase()))
                .rpc_url(Some("https://rpc.example".into()))
        });
        let key = client.member_key(None).unwrap().unwrap();
        assert_eq!(key.rpc_urls, vec!["https://rpc.example".to_string()]);
        assert_eq!(key.from_block, record.deploy_block);
        assert_eq!(key.block_tag, "finalized");
        // An RPC of one's own for the record's set still has to be on the record's chain.
        assert_eq!(key.chain_id, Some(11_155_111));
        assert_eq!(client.epoch_seconds(), 60);
        assert_eq!(client.tier(), crate::profile::LEGACY_DEFAULT_LIMIT);

        // A contract the record does not name gets the policy's epoch and nothing else from
        // the record: its deploy block and RPC are not ours to guess.
        let client = pinned(|builder| {
            builder
                .members(Members::Contract(
                    "0x1111111111111111111111111111111111111111".into(),
                ))
                .rpc_url(Some("https://rpc.example".into()))
        });
        let key = client.member_key(None).unwrap().unwrap();
        assert_eq!(key.from_block, 0);
        assert_eq!(key.block_tag, "latest");
        assert_eq!(key.chain_id, None);
        assert_eq!(client.epoch_seconds(), 60);
        assert_eq!(client.tier(), crate::profile::LEGACY_DEFAULT_LIMIT);
    }

    #[tokio::test]
    async fn an_rpc_on_another_chain_is_skipped_for_the_next_one() {
        // #478 MN1: the record's set is read on the record's chain. The first endpoint here
        // serves mainnet: it is asked for its chain id and nothing else, and the next is read.
        use crate::leaves::tests::empty_set_on;
        let record_chain = crate::Network::bundled("sepolia")
            .unwrap()
            .public_profile()
            .unwrap()
            .chain_id;
        let (mainnet, mainnet_asked) = empty_set_on(serde_json::json!("0x1"));
        let (sepolia, sepolia_asked) =
            empty_set_on(serde_json::json!(format!("0x{record_chain:x}")));
        let client = pinned(|builder| builder.rpc_url(Some(format!("{mainnet},{sepolia}"))));
        let key = client.member_key(None).unwrap().unwrap();
        assert_eq!(key.chain_id, Some(record_chain));
        let set = client.fetch_members(&key).await.unwrap();
        assert_eq!(set.live_count, 0);
        assert_eq!(*mainnet_asked.lock().unwrap(), ["eth_chainId"]);
        assert_eq!(
            sepolia_asked.lock().unwrap()[..2],
            ["eth_chainId", "eth_getBlockByNumber"]
        );

        // No endpoint on the record's chain: the read fails and says what each one reported.
        let (holesky, holesky_asked) = empty_set_on(serde_json::json!("0x4268"));
        let client = pinned(|builder| builder.rpc_url(Some(format!("{mainnet},{holesky}"))));
        let key = client.member_key(None).unwrap().unwrap();
        let error = client.fetch_members(&key).await.unwrap_err().to_string();
        assert!(
            error.contains("reports chain id 1,") && error.contains("reports chain id 17000,"),
            "{error}"
        );
        assert_eq!(*holesky_asked.lock().unwrap(), ["eth_chainId"]);
    }

    #[test]
    fn a_members_file_behind_a_pinned_onion_is_still_the_legacy_path() {
        let client = pinned(|builder| builder.members(Members::File("members.json".into())));
        assert!(client.member_key(None).unwrap().is_none());
        assert_eq!(client.epoch_seconds(), LEGACY_EPOCH_SECONDS);
        assert_eq!(client.tier(), crate::profile::LEGACY_DEFAULT_LIMIT);
        // An invited leaf with no members file still has no member source.
        let client = pinned(|builder| builder.leaf_source(Some("invited".into())));
        assert!(client
            .member_key(None)
            .unwrap_err()
            .to_string()
            .contains("no member source"));
    }

    #[test]
    fn a_foreign_canopy_never_gets_the_records_set_by_default() {
        // `--bootnode-onion E --signer S` lists nodes that do not read this record's set; a
        // production proof must not be sent there on a default. "No member source", as before.
        let config = Config::builder()
            .cache_dir(None)
            .discovery(Discovery::ElderTree {
                onion: "x".repeat(56),
                signers: "ab".into(),
            })
            .build()
            .unwrap();
        let client = Client::new(config).unwrap();
        let error = client.member_key(None).unwrap_err().to_string();
        assert!(
            error.ends_with("no member source: pass a members file or a contract"),
            "{error}"
        );
        assert_eq!(client.epoch_seconds(), LEGACY_EPOCH_SECONDS);
    }

    #[test]
    fn a_record_that_fails_its_check_is_reported_not_worked_around() {
        let mut broken: serde_json::Value =
            serde_json::from_str(crate::profile::SEPOLIA_DEPLOYMENT).unwrap();
        broken["admission"]["roots"]["staked"]
            .as_object_mut()
            .unwrap()
            .remove("deployBlock");
        let network = crate::Network::from_json("broken", &broken.to_string()).unwrap();
        let contract = network.deployment.staked.as_ref().unwrap().contract.clone();
        // `--onion` alone: the client builds (status without an identity still works) and the
        // member lookup names the record's problem.
        let client = pinned(|builder| builder.network(network.clone()));
        let error = client.member_key(None).unwrap_err().to_string();
        assert!(
            error.contains("no member source: record broken does not hold up (staked admission root has no deployBlock)"),
            "{error}"
        );
        assert!(error.contains("deployBlock"), "{error}");
        // `--contract <the record's set>`: nothing else can be meant, so the client refuses to
        // build instead of reading at `latest` from block 0.
        let error = Client::new(
            Config::builder()
                .cache_dir(None)
                .discovery(Discovery::Onions(vec!["a".repeat(56)]))
                .network(network)
                .members(Members::Contract(contract))
                .build()
                .unwrap(),
        )
        .err()
        .expect("refused")
        .to_string();
        assert!(
            error.contains("record broken") && error.contains("deployBlock"),
            "{error}"
        );
    }

    // ---- #253: the budget queue, a book that is opening, and the epoch's proof slot ----

    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const NODE: &str = "ucnkl5d2m5myal7zkx4nyljkcss4thjdx2l7qzasp74tqncvutypp3ad";
    const TARGET: &str = "example.com:443";
    const EPOCH: u64 = 29_847_374;

    /// The Tor isolation group a dial used (#380).
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Group {
        /// The base dialer (warm-up dials).
        Base,
        /// `isolated()`: a fresh group, numbered in the order they were handed out.
        Tunnel(usize),
        /// `isolated_with(..)`: a book's group.
        Book(crate::isolation::CircuitIsolation),
    }

    /// A node that accepts every envelope: a session initialization gets the policy echo, a
    /// ticket spend opens a tunnel. `dial` is how long an onion rendezvous takes.
    struct BookNode {
        dial: Duration,
        books: Arc<AtomicUsize>,
        spends: Arc<AtomicUsize>,
        /// Session initializations still to refuse `payload-limit` before accepting.
        refuse: Arc<AtomicUsize>,
        group: Group,
        /// Groups handed out by `isolated()` so far.
        tunnel_groups: Arc<AtomicUsize>,
        /// Every dial: its group and the book digest its envelope carried.
        dials: Arc<StdMutex<Vec<(Group, String)>>>,
        /// Every byte a tunnel carried to the node after its envelope.
        forwarded: Arc<StdMutex<Vec<u8>>>,
    }

    impl BookNode {
        fn in_group(&self, group: Group) -> Arc<dyn transport::Dialer> {
            Arc::new(Self {
                dial: self.dial,
                books: Arc::clone(&self.books),
                spends: Arc::clone(&self.spends),
                refuse: Arc::clone(&self.refuse),
                group,
                tunnel_groups: Arc::clone(&self.tunnel_groups),
                dials: Arc::clone(&self.dials),
                forwarded: Arc::clone(&self.forwarded),
            })
        }
    }

    impl transport::Dialer for BookNode {
        fn dial<'a>(&'a self, _gateway: &'a Gateway) -> transport::DialFuture<'a> {
            Box::pin(async move {
                if !self.dial.is_zero() {
                    tokio::time::sleep(self.dial).await;
                }
                let (client, mut node) = tokio::io::duplex(64 * 1024);
                let (books, spends) = (Arc::clone(&self.books), Arc::clone(&self.spends));
                let refuse = Arc::clone(&self.refuse);
                let (group, dials) = (self.group, Arc::clone(&self.dials));
                let forwarded = Arc::clone(&self.forwarded);
                tokio::spawn(async move {
                    let mut line = Vec::new();
                    let mut byte = [0_u8; 1];
                    while node.read_exact(&mut byte).await.is_ok() && byte[0] != b'\n' {
                        line.push(byte[0]);
                    }
                    let Ok(envelope) = serde_json::from_slice::<serde_json::Value>(&line) else {
                        return;
                    };
                    let book = envelope
                        .pointer("/session/ticketBookDigest")
                        .or_else(|| envelope.pointer("/ticket/book"))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default();
                    dials.lock().unwrap().push((group, book.to_string()));
                    let reply = match envelope.get("session") {
                        Some(_)
                            if refuse
                                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                                    n.checked_sub(1)
                                })
                                .is_ok() =>
                        {
                            serde_json::json!({ "ok": false, "err": shadenet_proto::REASON_PAYLOAD_LIMIT })
                        }
                        Some(session) => {
                            books.fetch_add(1, Ordering::SeqCst);
                            let class = &shadenet_proto::session::RESEARCH_V1;
                            serde_json::json!({ "ok": true, "session": {
                                "ticketBookDigest": session["ticketBookDigest"],
                                "policy": {
                                    "class": class.class,
                                    "tickets": class.tickets,
                                    "maxPayloadBytes": class.max_payload_bytes,
                                    "lifetimeMs": class.lifetime_ms,
                                    "idleTimeoutMs": class.idle_timeout_ms,
                                    "maxConcurrentStreams": class.max_concurrent_streams,
                                },
                            }})
                        }
                        None => {
                            assert!(envelope.get("ticket").is_some(), "one proof, one book");
                            spends.fetch_add(1, Ordering::SeqCst);
                            serde_json::json!({ "ok": true })
                        }
                    };
                    let _ = node.write_all(format!("{reply}\n").as_bytes()).await;
                    // Hold the stream until the client drops its end.
                    let mut rest = [0_u8; 64];
                    while let Ok(n @ 1..) = node.read(&mut rest).await {
                        forwarded.lock().unwrap().extend_from_slice(&rest[..n]);
                    }
                });
                Ok(Box::pin(client) as BoxStream)
            })
        }

        fn isolated(&self) -> Arc<dyn transport::Dialer> {
            self.in_group(Group::Tunnel(
                self.tunnel_groups.fetch_add(1, Ordering::SeqCst),
            ))
        }

        fn isolated_with(
            &self,
            isolation: crate::isolation::CircuitIsolation,
        ) -> Arc<dyn transport::Dialer> {
            self.in_group(Group::Book(isolation))
        }

        fn successful_bootstraps(&self) -> usize {
            0
        }
    }

    /// A tier-1 member with session tickets on, one pinned node and a clock the test owns.
    struct Rig {
        client: Arc<Client>,
        dir: PathBuf,
        cursor: PathBuf,
        /// The epoch of every proof built, in order.
        proofs: Arc<StdMutex<Vec<u64>>>,
        books: Arc<AtomicUsize>,
        spends: Arc<AtomicUsize>,
        refuse: Arc<AtomicUsize>,
        dials: Arc<StdMutex<Vec<(Group, String)>>>,
        forwarded: Arc<StdMutex<Vec<u8>>>,
    }

    impl Rig {
        fn new(
            name: &str,
            queue_max_wait: Option<Duration>,
            dial: Duration,
            clock: impl Fn() -> u64 + Send + Sync + 'static,
        ) -> Self {
            Self::with_limit(name, queue_max_wait, dial, clock, 1)
        }

        fn with_limit(
            name: &str,
            queue_max_wait: Option<Duration>,
            dial: Duration,
            clock: impl Fn() -> u64 + Send + Sync + 'static,
            limit: u64,
        ) -> Self {
            Self::with_circuits(name, queue_max_wait, dial, clock, limit, false)
        }

        fn with_circuits(
            name: &str,
            queue_max_wait: Option<Duration>,
            dial: Duration,
            clock: impl Fn() -> u64 + Send + Sync + 'static,
            limit: u64,
            circuit_per_tunnel: bool,
        ) -> Self {
            let dir =
                std::env::temp_dir().join(format!("shadenet-queue-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("members.json"), r#"{"members":["123"]}"#).unwrap();
            std::fs::write(dir.join("verification_key.json"), b"{}").unwrap();
            let cursor = dir.join("cursor.json");
            let config = Config::builder()
                .cache_dir(None)
                .discovery(Discovery::Onions(vec![NODE.into()]))
                .members(Members::File(dir.join("members.json")))
                .identity(Some(Identity::Material {
                    secret: Zeroizing::new("1".into()),
                    leaf: "123".into(),
                    limit: Some(limit),
                }))
                .slots(Slots::Cursor(cursor.clone()))
                .circuits_dir(Some(dir.clone()))
                .epoch_seconds(Some(60))
                .session_tickets(true)
                .queue_max_wait(queue_max_wait)
                .circuit_per_tunnel(circuit_per_tunnel)
                .build()
                .unwrap();
            let proofs = Arc::new(StdMutex::new(Vec::new()));
            let (books, spends) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
            let built = Arc::clone(&proofs);
            let prover = transport::BlockingProver::with_function(2, move |input| {
                built.lock().unwrap().push(input.epoch);
                Ok(shadenet_rln::prover::BuiltEnvelope {
                    target: input.target,
                    nonce: input.nonce,
                    epoch: input.epoch.to_string(),
                    rln_identifier: input.rln_identifier,
                    proof: serde_json::json!({}),
                    public_signals: serde_json::json!([]),
                    nullifier: "2".into(),
                    external_nullifier: "3".into(),
                    share_x: "4".into(),
                    share_y: "5".into(),
                })
            });
            let refuse = Arc::new(AtomicUsize::new(0));
            let dials = Arc::new(StdMutex::new(Vec::new()));
            let forwarded = Arc::new(StdMutex::new(Vec::new()));
            let dialer = BookNode {
                dial,
                books: Arc::clone(&books),
                spends: Arc::clone(&spends),
                refuse: Arc::clone(&refuse),
                group: Group::Base,
                tunnel_groups: Arc::new(AtomicUsize::new(0)),
                dials: Arc::clone(&dials),
                forwarded: Arc::clone(&forwarded),
            };
            let mut client = Client::with_transport(
                config,
                transport::Client::with_components(Arc::new(dialer), Arc::new(prover)),
            )
            .unwrap();
            client.clock = Arc::new(clock);
            Self {
                client: Arc::new(client),
                dir,
                cursor,
                proofs,
                books,
                spends,
                refuse,
                dials,
                forwarded,
            }
        }

        fn members(&self, leaves: &[&str]) {
            let members: Vec<&str> = leaves.to_vec();
            std::fs::write(
                self.dir.join("members.json"),
                serde_json::json!({ "members": members }).to_string(),
            )
            .unwrap();
        }

        fn connect(&self) -> tokio::task::JoinHandle<Result<Tunnel, Error>> {
            let client = Arc::clone(&self.client);
            tokio::spawn(async move { client.connect(TARGET).await })
        }

        fn proofs(&self) -> Vec<u64> {
            self.proofs.lock().unwrap().clone()
        }

        fn budget_errors(&self) -> u64 {
            self.client
                .metrics()
                .errors
                .get("budget_exhausted")
                .copied()
                .unwrap_or(0)
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// A clock the test moves by hand, starting one second before the end of [`EPOCH`].
    fn hand_clock() -> (Arc<AtomicU64>, impl Fn() -> u64 + Send + Sync + 'static) {
        let now = Arc::new(AtomicU64::new(EPOCH * 60 + 59));
        let read = Arc::clone(&now);
        (now, move || read.load(Ordering::SeqCst))
    }

    /// Let every spawned task run to its next wait. Time is paused in these tests and this
    /// task never idles here, so no timer fires meanwhile.
    async fn settle() {
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
    }

    /// Yield until `done`, which may depend on a blocking slot or proof job finishing.
    async fn until(mut done: impl FnMut() -> bool) {
        let started = Instant::now();
        while !done() {
            assert!(started.elapsed() < Duration::from_secs(30), "stuck");
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_that_waited_behind_an_opening_book_is_requeued_not_refused() {
        // #253. The queue lets a burst through on the estimate (one proof, six tickets); the
        // requests then wait behind the first one while its book opens. One the book has no
        // ticket for finds the epoch's proof slot spent. It used to be refused with the plain
        // "used 1/1 tunnels" when the onion dial of that book had outlasted the queue's max
        // wait, although it had not been held for budget at all.
        let (now, clock) = hand_clock();
        let rig = Rig::new(
            "requeue",
            Some(Duration::from_millis(1500)),
            Duration::ZERO,
            clock,
        );
        // Another request holds the session gate: its book is opening.
        let gate = rig.client.session_init_gate.lock().await;
        let request = rig.connect();
        settle().await;
        assert!(!request.is_finished());
        assert_eq!(
            rig.client.queue_depth(),
            0,
            "let through on the estimate, not queued"
        );
        // That request's proof took the epoch's only slot, its tickets went to others, and its
        // onion dial took longer than the queue's max wait.
        assert_eq!(slot::allocate(&rig.cursor, EPOCH, 1).unwrap(), 0);
        tokio::time::sleep(Duration::from_millis(1600)).await;
        drop(gate);

        until(|| rig.client.queue_depth() == 1 || request.is_finished()).await;
        assert!(
            !request.is_finished(),
            "refused instead of held for the next epoch"
        );
        assert!(rig.proofs().is_empty(), "no second proof in a spent epoch");
        assert_eq!(slot::peek(&rig.cursor, EPOCH).unwrap(), 1);

        // The boundary passes: the held request opens the next book and rides its first ticket.
        now.store((EPOCH + 1) * 60, Ordering::SeqCst);
        let tunnel = request
            .await
            .unwrap()
            .expect("served from the next epoch's book");
        assert_eq!(tunnel.epoch, EPOCH + 1);
        assert!(tunnel.session.is_some());
        assert!(
            tunnel.waited >= Duration::from_secs(1),
            "{:?}",
            tunnel.waited
        );
        assert_eq!(rig.proofs(), vec![EPOCH + 1]);
        assert_eq!(slot::peek(&rig.cursor, EPOCH + 1).unwrap(), 1);
        assert_eq!(rig.books.load(Ordering::SeqCst), 1);
        assert_eq!(rig.spends.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_held_request_is_refused_by_the_queue_once_its_wait_is_used_up() {
        // The same lost race with no boundary in reach: one attempt, one hold, then the
        // queue's own refusal with its ETA. No retry loop, and no proof in the spent epoch.
        let (_now, clock) = hand_clock();
        let rig = Rig::new(
            "held",
            Some(Duration::from_millis(1500)),
            Duration::ZERO,
            clock,
        );
        let gate = rig.client.session_init_gate.lock().await;
        let request = rig.connect();
        settle().await;
        slot::allocate(&rig.cursor, EPOCH, 1).unwrap();
        drop(gate);
        let error = request.await.unwrap().err().expect("the epoch never ends");
        match &error {
            Error::BudgetExhausted { detail, .. } => {
                assert!(detail.contains("queued ahead"), "{detail}");
                assert!(detail.contains("used 1/1 tunnels"), "{detail}");
            }
            other => panic!("expected budget_exhausted, got {other}"),
        }
        assert_eq!(rig.budget_errors(), 2, "the lost race and the refusal");
        assert!(rig.proofs().is_empty());
        assert_eq!(rig.client.queue_depth(), 0);
    }

    // ---- task 71: a book opened ahead of the first request ----

    #[tokio::test(start_paused = true)]
    async fn a_preopened_book_carries_the_next_request_without_a_second_proof() {
        let (_now, clock) = hand_clock();
        let rig = Rig::with_limit("preopen", None, Duration::ZERO, clock, 8);
        let opened = rig.client.preopen_book().await.unwrap();
        assert!(opened.is_some(), "a book was opened ahead of any request");
        assert_eq!(rig.books.load(Ordering::SeqCst), 1);
        assert_eq!(
            rig.spends.load(Ordering::SeqCst),
            0,
            "a pre-open spends no ticket"
        );
        assert_eq!(rig.proofs().len(), 1);
        // The request starts at a ticket: no proof, no initialization.
        let tunnel = rig.client.connect(TARGET).await.unwrap();
        assert!(tunnel.session.is_some());
        assert_eq!(rig.books.load(Ordering::SeqCst), 1);
        assert_eq!(rig.spends.load(Ordering::SeqCst), 1);
        assert_eq!(rig.proofs().len(), 1);
        // A live book with tickets left: nothing to pre-open.
        assert_eq!(rig.client.preopen_book().await.unwrap(), None);
        assert_eq!(rig.proofs().len(), 1);
    }

    // ---- #380: one Tor circuit per book (ADR 0011) ----

    /// Twelve requests in a row at one node: two books of six tickets. Returns every dial's
    /// group and book digest, in order.
    async fn twelve_requests(name: &str, circuit_per_tunnel: bool) -> Vec<(Group, String)> {
        let (_now, clock) = hand_clock();
        let rig = Rig::with_circuits(name, None, Duration::ZERO, clock, 8, circuit_per_tunnel);
        for _ in 0..12 {
            let tunnel = rig.client.connect(TARGET).await.unwrap();
            assert!(tunnel.session.is_some());
        }
        assert_eq!(rig.books.load(Ordering::SeqCst), 2);
        assert_eq!(rig.spends.load(Ordering::SeqCst), 12);
        let dials = rig.dials.lock().unwrap().clone();
        assert_eq!(dials.len(), 14, "two initializations and twelve spends");
        dials
    }

    #[tokio::test(start_paused = true)]
    async fn every_dial_of_a_book_shares_its_group_and_two_books_never_do() {
        let dials = twelve_requests("circuit-per-book", false).await;
        let mut books: Vec<(String, Group)> = Vec::new();
        for (group, book) in &dials {
            assert!(
                matches!(group, Group::Book(_)),
                "a book's dial in its own group: {group:?}"
            );
            match books.iter().find(|(digest, _)| digest == book) {
                Some((_, first)) => assert_eq!(group, first, "one group for all of book {book}"),
                None => books.push((book.clone(), *group)),
            }
        }
        assert_eq!(books.len(), 2);
        assert_ne!(books[0].1, books[1].1, "two books, two groups");
    }

    #[tokio::test(start_paused = true)]
    async fn circuit_per_tunnel_gives_every_dial_its_own_group() {
        let dials = twelve_requests("circuit-per-tunnel", true).await;
        let groups: Vec<Group> = dials.iter().map(|(group, _)| *group).collect();
        assert!(groups.iter().all(|g| matches!(g, Group::Tunnel(_))));
        for (i, a) in groups.iter().enumerate() {
            assert!(!groups[i + 1..].contains(a), "{a:?} used twice");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn preopen_keeps_the_last_proof_of_the_epoch_for_a_request() {
        // Tier 1 has one proof per epoch: a pre-open would leave none for the request.
        let (_now, clock) = hand_clock();
        let rig = Rig::new("preopen-tier1", None, Duration::ZERO, clock);
        assert_eq!(rig.client.preopen_book().await.unwrap(), None);
        assert_eq!(rig.books.load(Ordering::SeqCst), 0);
        assert!(rig.proofs().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn the_proof_is_for_the_epoch_in_which_the_wait_behind_the_book_ended() {
        // No queue here: one attempt. The request arrives in EPOCH and waits behind a book
        // that takes past the boundary to open. Its proof slot must come from the epoch it
        // proves in, not the one it arrived in, whose slot the other request spent.
        let (now, clock) = hand_clock();
        let rig = Rig::new("epoch", None, Duration::ZERO, clock);
        let gate = rig.client.session_init_gate.lock().await;
        let request = rig.connect();
        settle().await;
        slot::allocate(&rig.cursor, EPOCH, 1).unwrap();
        now.store((EPOCH + 1) * 60 + 5, Ordering::SeqCst);
        drop(gate);
        let tunnel = request.await.unwrap().expect("the new epoch has its slot");
        assert_eq!(tunnel.epoch, EPOCH + 1);
        assert_eq!(rig.proofs(), vec![EPOCH + 1]);
        assert_eq!(rig.budget_errors(), 0);

        // The limit is what it was: one proof per epoch at tier 1. Five more tunnels ride the
        // book's tickets, the seventh needs a second proof in the same epoch and is refused.
        for _ in 0..5 {
            let tunnel = rig.client.connect(TARGET).await.unwrap();
            assert!(tunnel.session.is_some());
        }
        let error = rig.client.connect(TARGET).await.err().expect("spent");
        assert!(
            matches!(&error, Error::BudgetExhausted { detail, .. } if detail.contains(&format!("used 1/1 tunnels in epoch {}", EPOCH + 1))),
            "{error}"
        );
        assert_eq!(rig.proofs(), vec![EPOCH + 1]);
        assert_eq!(rig.spends.load(Ordering::SeqCst), 6);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slot_spent_in_the_new_epoch_is_a_budget_refusal_not_a_cursor_rollback() {
        // While the request waited, the boundary passed and the new epoch's slot was spent too
        // (another process of the same member). Proving for the epoch it arrived in would be
        // an `EpochRollback` from the slot cursor, a 500; it is a spent budget, a 429.
        let (now, clock) = hand_clock();
        let rig = Rig::new("rollback", None, Duration::ZERO, clock);
        let gate = rig.client.session_init_gate.lock().await;
        let request = rig.connect();
        settle().await;
        slot::allocate(&rig.cursor, EPOCH + 1, 1).unwrap();
        now.store((EPOCH + 1) * 60 + 5, Ordering::SeqCst);
        drop(gate);
        let error = request.await.unwrap().err().expect("spent");
        assert_eq!(error.code(), "budget_exhausted", "{error}");
        assert!(rig.proofs().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn the_member_set_is_read_after_the_wait_behind_the_book() {
        // A registration finalizes while the request waits behind another request's book. The
        // set it proves against must be the one current after the wait: a set from before it
        // is older than the nodes' root freshness and would be refused `wrong-group-root`,
        // which at tier 1 burns the epoch's only slot. No queue here: one attempt.
        let (now, clock) = hand_clock();
        let rig = Rig::new("members", None, Duration::ZERO, clock);
        rig.members(&["1"]);
        let gate = rig.client.session_init_gate.lock().await;
        let request = rig.connect();
        settle().await;
        assert!(
            !request.is_finished(),
            "parked behind the book, not refused on a stale set"
        );
        rig.members(&["1", "123"]);
        now.store((EPOCH + 1) * 60 + 5, Ordering::SeqCst);
        drop(gate);
        let tunnel = request
            .await
            .unwrap()
            .expect("the finalized set is read after the wait");
        assert_eq!(tunnel.epoch, EPOCH + 1);
        assert_eq!(rig.proofs(), vec![EPOCH + 1]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refusal_that_lands_after_the_boundary_holds_the_request_for_its_own_epoch() {
        // The node refuses the proof's payload allowance (`payload-limit`) and the answer comes
        // back after the boundary. The request proved for EPOCH, so it is held until EPOCH is
        // over, which it already is: the next attempt opens at once in the new epoch. Holding it
        // for the clock's epoch would cost a whole extra epoch.
        let start = tokio::time::Instant::now();
        let rig = Rig::new(
            "payload",
            Some(Duration::from_secs(120)),
            Duration::from_secs(20),
            move || EPOCH * 60 + 50 + start.elapsed().as_secs(),
        );
        rig.refuse.store(1, Ordering::SeqCst);
        let tunnel = rig
            .client
            .connect(TARGET)
            .await
            .expect("served in the next epoch");
        // Proved for EPOCH at +0 s, refused at +20 s (EPOCH + 1 since +10 s), proved again at
        // once for EPOCH + 1 and served at +60 s: nothing was held for budget.
        assert_eq!(rig.proofs(), vec![EPOCH, EPOCH + 1]);
        assert_eq!(tunnel.epoch, EPOCH + 1);
        assert!(
            tunnel.waited < Duration::from_secs(1),
            "{:?}",
            tunnel.waited
        );
        assert!(
            start.elapsed() < Duration::from_secs(70),
            "{:?}",
            start.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_proxys_earlier_wait_counts_toward_the_max_and_the_total() {
        // The proxy holds a request with `wait_for_budget` before it takes a setup permit and
        // connects. That time is part of the one `--max-wait`, and the tunnel reports the sum.
        let (now, clock) = hand_clock();
        let rig = Rig::new(
            "already",
            Some(Duration::from_millis(1500)),
            Duration::ZERO,
            clock,
        );
        slot::allocate(&rig.cursor, EPOCH, 1).unwrap();
        // 1.0 s already waited and a boundary 1 s away: the hold would exceed 1.5 s.
        let error = rig
            .client
            .connect_after_wait(
                TARGET,
                Duration::from_millis(1500),
                Duration::from_secs(1),
                std::future::pending(),
            )
            .await
            .err()
            .expect("refused by the queue");
        assert!(
            matches!(&error, Error::BudgetExhausted { detail, .. } if detail.contains("queued ahead")),
            "{error}"
        );
        // 0.3 s already waited: held to the boundary, and the total includes both.
        let client = Arc::clone(&rig.client);
        let request = tokio::spawn(async move {
            client
                .connect_after_wait(
                    TARGET,
                    Duration::from_millis(1500),
                    Duration::from_millis(300),
                    std::future::pending(),
                )
                .await
        });
        until(|| rig.client.queue_depth() == 1 || request.is_finished()).await;
        now.store((EPOCH + 1) * 60, Ordering::SeqCst);
        let tunnel = request
            .await
            .unwrap()
            .expect("served")
            .expect("never abandoned");
        assert!(
            tunnel.waited >= Duration::from_millis(1400),
            "{:?}",
            tunnel.waited
        );
        assert_eq!(tunnel.epoch, EPOCH + 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_held_request_that_is_dropped_leaves_the_queue() {
        let (_now, clock) = hand_clock();
        let rig = Rig::new(
            "dropped",
            Some(Duration::from_secs(120)),
            Duration::ZERO,
            clock,
        );
        slot::allocate(&rig.cursor, EPOCH, 1).unwrap();
        let request = rig.connect();
        until(|| rig.client.queue_depth() == 1 || request.is_finished()).await;
        assert!(!request.is_finished(), "held for the next epoch");
        request.abort();
        assert!(request.await.is_err_and(|e| e.is_cancelled()));
        assert_eq!(rig.client.queue_depth(), 0);
        assert!(rig.proofs().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn an_abandoned_request_held_after_a_lost_race_spends_nothing() {
        // The estimate lets the request through, it waits behind an opening book, and finds the
        // epoch's slot spent: it is held again. Its client hangs up during that second hold.
        let (now, clock) = hand_clock();
        let rig = Rig::new(
            "abandoned",
            Some(Duration::from_secs(120)),
            Duration::ZERO,
            clock,
        );
        let gate = rig.client.session_init_gate.lock().await;
        let (hang_up, closed) = tokio::sync::oneshot::channel::<()>();
        let client = Arc::clone(&rig.client);
        let request = tokio::spawn(async move {
            client
                .connect_after_wait(TARGET, Duration::from_secs(120), Duration::ZERO, async {
                    let _ = closed.await;
                })
                .await
        });
        settle().await;
        slot::allocate(&rig.cursor, EPOCH, 1).unwrap();
        drop(gate);
        until(|| rig.client.queue_depth() == 1 || request.is_finished()).await;
        assert!(!request.is_finished(), "held again for the next epoch");

        hang_up.send(()).unwrap();
        let opened = request.await.unwrap().expect("not an error");
        assert!(opened.is_none(), "abandoned, not opened");
        assert_eq!(rig.client.queue_depth(), 0);
        now.store((EPOCH + 1) * 60, Ordering::SeqCst);
        settle().await;
        assert!(rig.proofs().is_empty(), "no proof for a client that left");
        assert_eq!(slot::peek(&rig.cursor, EPOCH + 1).unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_proxy_client_that_hangs_up_while_queued_spends_nothing() {
        use base64::Engine as _;
        use tokio::io::AsyncWriteExt as _;

        let (now, clock) = hand_clock();
        let rig = Rig::new(
            "proxy-hangup",
            Some(Duration::from_secs(120)),
            Duration::ZERO,
            clock,
        );
        slot::allocate(&rig.cursor, EPOCH, 1).unwrap();
        let token = "a".repeat(32);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(crate::proxy::serve(
            Arc::clone(&rig.client),
            listener,
            crate::proxy::ProxyConfig::new(address.to_string(), token.clone()),
        ));
        let credentials =
            base64::engine::general_purpose::STANDARD.encode(format!("shadenet:{token}"));
        let mut local = tokio::net::TcpStream::connect(address).await.unwrap();
        local
            .write_all(
                format!("CONNECT {TARGET} HTTP/1.1\r\nHost: {TARGET}\r\nProxy-Authorization: Basic {credentials}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        until(|| rig.client.queue_depth() == 1).await;

        drop(local);
        until(|| rig.client.queue_depth() == 0).await;
        now.store((EPOCH + 1) * 60, Ordering::SeqCst);
        settle().await;
        assert!(rig.proofs().is_empty(), "no proof for a client that left");
        assert_eq!(slot::peek(&rig.cursor, EPOCH + 1).unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_proxy_client_that_half_closes_after_early_bytes_is_served() {
        // `nc -N`: the client sends its first bytes (a TLS hello) while queued, then shuts its
        // write side. That is not a hang-up: it gets its 200, the bytes reach the node and the
        // tunnel carries the half-close.
        use base64::Engine as _;
        use tokio::io::AsyncWriteExt as _;

        let (now, clock) = hand_clock();
        let rig = Rig::new(
            "proxy-half-close",
            Some(Duration::from_secs(120)),
            Duration::ZERO,
            clock,
        );
        slot::allocate(&rig.cursor, EPOCH, 1).unwrap();
        let token = "a".repeat(32);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(crate::proxy::serve(
            Arc::clone(&rig.client),
            listener,
            crate::proxy::ProxyConfig::new(address.to_string(), token.clone()),
        ));
        let credentials =
            base64::engine::general_purpose::STANDARD.encode(format!("shadenet:{token}"));
        let mut local = tokio::net::TcpStream::connect(address).await.unwrap();
        local
            .write_all(
                format!("CONNECT {TARGET} HTTP/1.1\r\nHost: {TARGET}\r\nProxy-Authorization: Basic {credentials}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        until(|| rig.client.queue_depth() == 1).await;

        local.write_all(b"HELLO").await.unwrap();
        local.shutdown().await.unwrap();
        // Give the proxy time to read the bytes and the end of the stream.
        for _ in 0..5 {
            std::thread::sleep(std::time::Duration::from_millis(20));
            settle().await;
        }
        assert_eq!(rig.client.queue_depth(), 1, "still held, not abandoned");

        now.store((EPOCH + 1) * 60, Ordering::SeqCst);
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(30), local.read_to_end(&mut response))
            .await
            .expect("the tunnel ends once the node closes")
            .unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(
            response.starts_with("HTTP/1.1 200 Connection Established\r\n"),
            "{response}"
        );
        assert_eq!(rig.forwarded.lock().unwrap().as_slice(), b"HELLO");
        assert_eq!(rig.proofs(), vec![EPOCH + 1]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_twelve_request_burst_at_tier_one_is_served_by_two_books() {
        // The rehearsal's burst (docs/STAGING-REHEARSAL.md section 12): twelve CONNECTs at
        // tier 1, 60 s epochs, the default two-epoch max wait, onion dials of 20 s each. All
        // twelve are let through on the estimate and wait behind the first book. The seventh
        // gets no ticket 140 s in, past the max wait: it opens the second book in the epoch
        // that is current by then. Before the fix it asked for the first epoch's slot and was
        // refused "used 1/1 tunnels".
        let start = tokio::time::Instant::now();
        let rig = Rig::new(
            "burst",
            Some(Duration::from_secs(120)),
            Duration::from_secs(20),
            move || EPOCH * 60 + start.elapsed().as_secs(),
        );
        let gate = rig.client.session_init_gate.lock().await;
        let mut requests = Vec::new();
        for _ in 0..12 {
            requests.push(rig.connect());
            settle().await;
        }
        assert_eq!(rig.client.queue_depth(), 0);
        drop(gate);
        let mut epochs = Vec::new();
        for (index, request) in requests.into_iter().enumerate() {
            let tunnel = request
                .await
                .unwrap()
                .unwrap_or_else(|error| panic!("request {index} was refused: {error}"));
            assert!(tunnel.session.is_some());
            epochs.push(tunnel.epoch);
        }
        assert_eq!(rig.books.load(Ordering::SeqCst), 2, "two proofs, two books");
        assert_eq!(rig.spends.load(Ordering::SeqCst), 12);
        assert_eq!(rig.proofs(), vec![EPOCH, EPOCH + 2], "one proof per epoch");
        assert_eq!(rig.budget_errors(), 0);
        assert!(epochs
            .iter()
            .all(|epoch| (EPOCH..=EPOCH + 4).contains(epoch)));
    }

    // ---- #411: the straggler deadline over several Elders ----

    /// Elders served in memory: each onion answers `GET /directory` after its delay with the
    /// next canopy of its script (the last one once the script is down to it), and every other
    /// path with a 404.
    struct Elders(HashMap<String, (Duration, Script)>);

    /// The canopies one in-memory Elder serves, in order.
    type Script = Arc<StdMutex<std::collections::VecDeque<String>>>;

    impl transport::Dialer for Elders {
        fn dial<'a>(&'a self, gateway: &'a Gateway) -> transport::DialFuture<'a> {
            Box::pin(async move {
                let Gateway::Onion { onion, .. } = gateway else {
                    return Err("not an onion".to_string());
                };
                let (delay, script) = self.0.get(onion).cloned().ok_or("unknown Elder")?;
                let (client, mut elder) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut byte = [0_u8; 1];
                    while !request.ends_with(b"\r\n\r\n")
                        && elder.read_exact(&mut byte).await.is_ok()
                    {
                        request.push(byte[0]);
                    }
                    let reply = if request.starts_with(b"GET /directory ") {
                        let canopy = {
                            let mut script = script.lock().unwrap();
                            if script.len() > 1 {
                                script.pop_front().unwrap()
                            } else {
                                script.front().cloned().unwrap_or_default()
                            }
                        };
                        tokio::time::sleep(delay).await;
                        format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{canopy}")
                    } else {
                        "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n".to_string()
                    };
                    let _ = elder.write_all(reply.as_bytes()).await;
                    let _ = elder.shutdown().await;
                });
                Ok(Box::pin(client) as BoxStream)
            })
        }

        fn isolated(&self) -> Arc<dyn transport::Dialer> {
            unreachable!("a canopy fetch dials on the base transport")
        }

        fn successful_bootstraps(&self) -> usize {
            0
        }
    }

    fn onion_of_seed(seed: u8) -> String {
        shadenet_proto::pubkey_to_onion(&shadenet_proto::ed25519_public_key(&[seed; 32]))
    }

    /// A canopy signed by `seed`, issued now, listing one legacy entry per node seed.
    /// `expired` adds to every entry an announce that is long past `MAX_ENTRY_AGE`.
    fn signed_canopy(seed: u8, nodes: &[u8], expired: bool) -> String {
        signed_canopy_at(seed, nodes, expired, now_secs())
    }

    /// [`signed_canopy`] issued at `issued`.
    fn signed_canopy_at(seed: u8, nodes: &[u8], expired: bool, issued: u64) -> String {
        let key = [seed; 32];
        let mut dir = outcome(issued, &[]).dir;
        for node in nodes {
            let mut entry = outcome(0, &["node"]).dir.gateways.remove(0);
            entry.onion = onion_of_seed(*node);
            entry.pubkey = hex::encode(shadenet_proto::ed25519_public_key(&[*node; 32]));
            dir.gateways.push(entry);
        }
        dir.signer = Some(hex::encode(shadenet_proto::ed25519_public_key(&key)));
        let signature =
            shadenet_proto::ed25519_sign(&shadenet_proto::canonical_directory_bytes(&dir), &key);
        let gateways: Vec<serde_json::Value> = dir
            .gateways
            .iter()
            .zip(nodes.iter())
            .map(|(g, node_seed)| {
                let mut entry = serde_json::json!({
                    "onion": g.onion, "pubkey": g.pubkey, "weight": g.weight, "health": g.health,
                });
                if expired {
                    let nonce = "00".repeat(16);
                    let ann = shadenet_proto::Announce {
                        v: 1,
                        onion: g.onion.clone(),
                        weight: g.weight,
                        ts: 1,
                        nonce: nonce.clone(),
                        onion_sig: None,
                        operator: None,
                        operator_sig: None,
                        caps: None,
                        caps_sig: None,
                    };
                    let sig = shadenet_proto::ed25519_sign(
                        &shadenet_proto::canonical_announce_bytes(&ann),
                        &[*node_seed; 32],
                    );
                    entry["announce"] = serde_json::json!({
                        "v": 1,
                        "onion": g.onion,
                        "weight": g.weight,
                        "ts": 1,
                        "nonce": nonce,
                        "onionSig": hex::encode(sig),
                    });
                }
                entry
            })
            .collect();
        serde_json::json!({
            "version": dir.version, "issued": dir.issued, "gateways": gateways,
            "signer": dir.signer, "signature": hex::encode(signature),
        })
        .to_string()
    }

    /// A client of a two-Elder network (signer seeds 1 and 2), each Elder answering with
    /// its canopy after its delay.
    fn two_elders(first: (Duration, String), second: (Duration, String)) -> Client {
        two_elders_cached(first, second, None)
    }

    fn two_elders_cached(
        first: (Duration, String),
        second: (Duration, String),
        cache_dir: Option<PathBuf>,
    ) -> Client {
        two_elders_scripted(
            (first.0, vec![first.1]),
            (second.0, vec![second.1]),
            cache_dir,
        )
    }

    /// A two-Elder client whose Elders serve their canopies in script order, one per fetch.
    fn two_elders_scripted(
        first: (Duration, Vec<String>),
        second: (Duration, Vec<String>),
        cache_dir: Option<PathBuf>,
    ) -> Client {
        let mut record: serde_json::Value =
            serde_json::from_str(crate::profile::SEPOLIA_DEPLOYMENT).unwrap();
        let mut served = HashMap::new();
        let mut elders = Vec::new();
        for (seed, answer) in [(1_u8, first), (2, second)] {
            let onion = onion_of_seed(seed);
            let mut elder = record["elder"].clone();
            elder["onion"] = onion.clone().into();
            elder["canopySigner"] =
                hex::encode(shadenet_proto::ed25519_public_key(&[seed; 32])).into();
            elders.push(elder);
            let (delay, script) = answer;
            served.insert(
                onion.trim_end_matches(".onion").to_string(),
                (delay, Arc::new(StdMutex::new(script.into()))),
            );
        }
        record["elder"] = elders[0].clone();
        record["elders"] = elders.into();
        let config = Config::builder()
            .cache_dir(cache_dir)
            .network(crate::Network::from_json("two-elders", &record.to_string()).unwrap())
            .members(Members::File(PathBuf::from("members.json")))
            .detect_own_nodes(false)
            .build()
            .unwrap();
        let prover = transport::BlockingProver::with_function(1, |_| Err("unused".into()));
        Client::with_transport(
            config,
            transport::Client::with_components(Arc::new(Elders(served)), Arc::new(prover)),
        )
        .unwrap()
    }

    async fn listed_nodes(client: &Client) -> Vec<String> {
        let canopy = client.canopy.lock().await;
        let dir = &canopy.as_ref().expect("a canopy").dir;
        dir.gateways.iter().map(|g| g.onion.clone()).collect()
    }

    const NOW: Duration = Duration::ZERO;

    /// The JS rule (`fetchCanopiesFromElders`): once one Elder serves a live canopy, the
    /// others have `ELDER_DEADLINE` to answer, instead of holding the refresh for the whole
    /// `tor_timeout`.
    #[tokio::test(start_paused = true)]
    async fn a_live_canopy_gives_the_other_elders_the_straggler_deadline() {
        let slow = Duration::from_secs(60);
        let client = two_elders(
            (NOW, signed_canopy(1, &[10], false)),
            (slow, signed_canopy(2, &[20], false)),
        );
        let started = tokio::time::Instant::now();
        client.refresh_canopy().await.unwrap();
        assert_eq!(
            started.elapsed(),
            ELDER_DEADLINE,
            "the straggler is not waited for"
        );
        assert_eq!(listed_nodes(&client).await, vec![onion_of_seed(10)]);
        let snapshot = client.canopy_snapshot().await.unwrap();
        let problem = snapshot.fresh_error.expect("the straggler is reported");
        assert!(problem.contains("no answer within 3s"), "{problem}");

        // An Elder that answers inside the deadline joins the union.
        let client = two_elders(
            (NOW, signed_canopy(1, &[10], false)),
            (Duration::from_secs(2), signed_canopy(2, &[20], false)),
        );
        client.refresh_canopy().await.unwrap();
        assert_eq!(listed_nodes(&client).await.len(), 2);
    }

    /// #411 (review round 2): the deadline can fire while a source's canopy is still being
    /// verified on the blocking pool. Dropping the waiting future does not stop that task, so
    /// it must not write the last-known-good cache; only the answers the refresh keeps do.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_canopy_dropped_at_the_deadline_during_verification_never_reaches_the_cache() {
        let dir =
            std::env::temp_dir().join(format!("shadenet-deadline-verify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let client = two_elders_cached(
            (NOW, signed_canopy(1, &[10], false)),
            (NOW, signed_canopy(2, &[20], false)),
            Some(dir.clone()),
        );
        let slow_signers = hex::encode(shadenet_proto::ed25519_public_key(&[2; 32]));
        let (release, held) = std::sync::mpsc::channel::<()>();
        let (finished, done) = std::sync::mpsc::channel::<()>();
        let held = Arc::new(StdMutex::new(held));
        let finished = Arc::new(StdMutex::new(finished));
        let hook: VerifyHook = Arc::new(move |signers: &str, stage| {
            if signers != slow_signers {
                return;
            }
            match stage {
                VerifyStage::Before => {
                    let _ = held.lock().unwrap().recv();
                }
                // Sent after the canopy is resolved: the task has nothing left to do that
                // could touch the cache.
                VerifyStage::Resolved => {
                    let _ = finished.lock().unwrap().send(());
                }
            }
        });
        *client.verify_hook.lock().unwrap() = Some(hook);

        let started = std::time::Instant::now();
        client.refresh_canopy().await.unwrap();
        assert!(started.elapsed() >= ELDER_DEADLINE);
        assert_eq!(listed_nodes(&client).await, vec![onion_of_seed(10)]);
        let problem = client
            .canopy
            .lock()
            .await
            .as_ref()
            .unwrap()
            .fresh_error
            .clone();
        assert!(problem.unwrap().contains("no answer within 3s"));

        // The dropped verification now runs to completion on the blocking pool; `done` fires
        // once it has resolved its canopy, the last step that could have written the cache.
        release.send(()).unwrap();
        done.recv_timeout(Duration::from_secs(10)).unwrap();

        let cache_of = |seed: u8| {
            let source = CanopySource::Elder {
                onion: onion_of_seed(seed),
                signers: hex::encode(shadenet_proto::ed25519_public_key(&[seed; 32])),
            };
            client.canopy_cache_path(&source, false).unwrap()
        };
        assert!(cache_of(1).exists(), "the kept answer is cached");
        assert!(
            !cache_of(2).exists(),
            "the answer dropped at the deadline left no rollback floor behind"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #411 (review round 3): two refreshes overlap. The older one passes its floor checks
    /// first, then waits on its cache commit while the newer one fetches, commits and publishes.
    /// When the older one resumes it must not install its canopy or health set over the newer
    /// ones, and its late cache commit must not move the cache back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_overlapping_older_refresh_never_replaces_the_newer_canopy() {
        let dir =
            std::env::temp_dir().join(format!("shadenet-overlap-refresh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let older = now_secs();
        let newer = older + 1;
        let client = Arc::new(two_elders_scripted(
            (
                NOW,
                vec![
                    signed_canopy_at(1, &[10], false, older),
                    signed_canopy_at(1, &[11], false, newer),
                ],
            ),
            (
                NOW,
                vec![
                    signed_canopy_at(2, &[20], false, older),
                    signed_canopy_at(2, &[21], false, newer),
                ],
            ),
            Some(dir.clone()),
        ));

        // The first commit of the older canopy reports that it got there, then waits.
        let (at_commit, reached) = std::sync::mpsc::channel::<()>();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let gate = Arc::new(StdMutex::new(Some((at_commit, held))));
        let hook: CommitHook = Arc::new(move |_signers: &str, issued| {
            if issued != older {
                return;
            }
            if let Some((at_commit, held)) = gate.lock().unwrap().take() {
                at_commit.send(()).unwrap();
                held.recv().unwrap();
            }
        });
        *client.commit_hook.lock().unwrap() = Some(hook);

        let first = {
            let client = client.clone();
            tokio::spawn(async move { client.refresh_canopy().await })
        };
        tokio::task::spawn_blocking(move || reached.recv_timeout(Duration::from_secs(10)))
            .await
            .unwrap()
            .expect("the older refresh reached its cache commit");

        client.refresh_canopy().await.unwrap();
        let mut expected = vec![onion_of_seed(11), onion_of_seed(21)];
        expected.sort();
        let mut listed = listed_nodes(&client).await;
        listed.sort();
        assert_eq!(listed, expected, "the newer refresh published");

        release.send(()).unwrap();
        first.await.unwrap().unwrap();

        let mut listed = listed_nodes(&client).await;
        listed.sort();
        assert_eq!(
            listed, expected,
            "the older refresh did not replace the newer canopy"
        );
        assert_eq!(
            client.canopy.lock().await.as_ref().unwrap().dir.issued,
            newer
        );
        let health: Vec<String> = {
            let health = client.health.lock().unwrap();
            let mut onions: Vec<String> = health.1.iter().cloned().collect();
            onions.sort();
            onions
        };
        assert_eq!(health, expected, "the health set is the newer canopy's");
        for seed in [1_u8, 2] {
            let signers = hex::encode(shadenet_proto::ed25519_public_key(&[seed; 32]));
            let source = CanopySource::Elder {
                onion: onion_of_seed(seed),
                signers: signers.clone(),
            };
            let path = client.canopy_cache_path(&source, false).unwrap();
            let cached = std::fs::read_to_string(&path).unwrap();
            let cached = dircache::parse_and_verify_document(&cached, &signers).unwrap();
            assert_eq!(cached.dir.issued, newer, "the cache kept the newer canopy");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #411: a just-restarted Elder answers first with an empty or all-expired canopy. It
    /// neither starts the deadline nor stands for the fleet; the slower Elder is waited for.
    #[tokio::test(start_paused = true)]
    async fn an_empty_or_all_expired_first_canopy_does_not_start_the_deadline() {
        let slow = Duration::from_secs(10);
        for (what, hollow) in [
            ("empty", signed_canopy(1, &[], false)),
            ("all-expired", signed_canopy(1, &[10], true)),
        ] {
            let client = two_elders((NOW, hollow), (slow, signed_canopy(2, &[20], false)));
            let started = tokio::time::Instant::now();
            client.refresh_canopy().await.unwrap();
            assert_eq!(
                listed_nodes(&client).await,
                vec![onion_of_seed(20)],
                "{what}: the slower healthy Elder's node is listed"
            );
            assert_eq!(started.elapsed(), slow, "{what}");
        }
    }

    #[test]
    fn nonces_are_32_hex_and_distinct() {
        let a = random_nonce();
        let b = random_nonce();
        assert_eq!(a.len(), 32);
        assert!(hex::decode(&a).is_ok());
        assert_ne!(a, b);
    }
}

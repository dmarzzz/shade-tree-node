use std::sync::Mutex;

use shadenet_rln::replay::{ACTIVE_COUNT_SELECTOR, REGISTERED, REMOVED};

use super::*;
use crate::leaves::tests::fake_rpc;

const SET: &str = "0x1111111111111111111111111111111111111111";
pub(crate) const FROM: u64 = 1_000;

/// A staked set on a chain an endpoint serves, with the faults a public pool has.
#[derive(Default)]
pub(crate) struct Chain {
    pub(crate) chain_id: u64,
    pub(crate) head: u64,
    /// `finalized` is this many blocks behind `latest`.
    pub(crate) unfinalized: u64,
    /// Every reorganization so far: blocks from this height on got other hashes than before.
    forks: Vec<u64>,
    /// (block, leaf, registered)
    pub(crate) events: Vec<(u64, u64, bool)>,
    /// The events and views of PaidAccessSet instead of StakedReputationSet.
    paid: bool,
    /// `eth_getLogs` windows wider than this come back empty.
    drops_wider_than: Option<u64>,
    /// This many `eth_getLogs` answers come back empty.
    drops_next: usize,
    /// The answer to an `eth_call` of these selectors by block hash.
    pub(crate) by_hash: Option<(Vec<&'static str>, Value)>,
    /// The `hash` of every header, in place of the true one.
    pub(crate) header_hash: Option<Value>,
    /// No `currentRoot()`.
    rootless: bool,
    /// The chain forks here once the next logs are read.
    forks_while_reading: Option<u64>,
    /// First block of every `eth_getLogs`.
    pub(crate) scans: Vec<u64>,
    pub(crate) calls_by_number: usize,
}

fn quantity(value: &Value) -> u64 {
    u64::from_str_radix(value.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

impl Chain {
    fn hash(&self, block: u64) -> String {
        let fork = (self.forks.iter())
            .rposition(|from| block >= *from)
            .map_or(0, |last| last + 1);
        format!("0x{fork:032x}{block:032x}")
    }

    fn logs(&self) -> Vec<Value> {
        let mut slots = 0;
        let mut logs = Vec::new();
        for (index, (block, leaf, registered)) in self.events.iter().enumerate() {
            let mut topics = vec![
                json!(match (self.paid, *registered) {
                    (false, true) => REGISTERED[1],
                    (false, false) => REMOVED[0],
                    (true, true) => REGISTERED[2],
                    (true, false) => REMOVED[4],
                }),
                json!(format!("0x{leaf:064x}")),
            ];
            // PaidAccessSet does not index the slot.
            if *registered && !self.paid {
                topics.push(json!(format!("0x{slots:064x}")));
                slots += 1;
            }
            logs.push(json!({
                "blockNumber": format!("0x{block:x}"),
                "logIndex": format!("0x{index:x}"),
                "topics": topics,
            }));
        }
        logs
    }

    fn truth_at(&self, block: u64) -> DiscoveredMembers {
        let mut logs = self.logs();
        logs.retain(|log| quantity(&log["blockNumber"]) <= block);
        reconstruct(&logs, 1).unwrap()
    }

    fn truth(&self) -> DiscoveredMembers {
        self.truth_at(self.head)
    }

    fn reply(&mut self, method: &str, params: &Value) -> Value {
        match method {
            "eth_chainId" => json!(format!("0x{:x}", self.chain_id)),
            "eth_getBlockByNumber" => {
                let block = match params[0].as_str().unwrap() {
                    "finalized" => self.head - self.unfinalized,
                    "latest" => self.head,
                    _ => quantity(&params[0]),
                };
                if block > self.head {
                    return Value::Null;
                }
                let hash = self.header_hash.clone();
                let hash = hash.unwrap_or_else(|| json!(self.hash(block)));
                json!({"number": format!("0x{block:x}"), "hash": hash})
            }
            "eth_call" => {
                let selector = params[0]["data"].as_str().unwrap();
                let block = if params[1].is_string() {
                    self.calls_by_number += 1;
                    quantity(&params[1])
                } else {
                    if let Some((selectors, answer)) = &self.by_hash {
                        if selectors.contains(&selector) {
                            return answer.clone();
                        }
                    }
                    let hash = params[1]["blockHash"].as_str().unwrap();
                    let block = u64::from_str_radix(&hash[34..], 16).unwrap();
                    assert_eq!(hash, self.hash(block));
                    block
                };
                let truth = self.truth_at(block);
                let word = match selector {
                    NEXT_INDEX_SELECTOR => BigUint::from(truth.document.members.len()),
                    ACTIVE_COUNT_SELECTOR if !self.paid => BigUint::from(truth.live_count),
                    CURRENT_ROOT_SELECTOR if !self.rootless => truth.root.parse().unwrap(),
                    _ => return json!("0x"),
                };
                json!(format!("0x{:0>64}", word.to_str_radix(16)))
            }
            "eth_getLogs" => {
                let from = quantity(&params[0]["fromBlock"]);
                let to = quantity(&params[0]["toBlock"]);
                self.scans.push(from);
                if let Some(fork) = self.forks_while_reading.take() {
                    self.forks.push(fork);
                    self.drops_next += 1;
                }
                if self.drops_next > 0 {
                    self.drops_next -= 1;
                    return json!([]);
                }
                if self.drops_wider_than.is_some_and(|max| to - from + 1 > max) {
                    return json!([]);
                }
                self.logs()
                    .into_iter()
                    .filter(|log| (from..=to).contains(&quantity(&log["blockNumber"])))
                    .collect()
            }
            _ => panic!("unexpected {method}"),
        }
    }
}

pub(crate) struct Endpoint {
    pub(crate) chain: Arc<Mutex<Chain>>,
    pub(crate) url: String,
    asked: Arc<Mutex<Vec<String>>>,
}

type Synced = Result<(Arc<DiscoveredMembers>, Option<Checkpoint>), String>;

impl Endpoint {
    pub(crate) fn new(chain: Chain) -> Self {
        let chain = Arc::new(Mutex::new(chain));
        let served = Arc::clone(&chain);
        let (url, asked) =
            fake_rpc(move |method, params| served.lock().unwrap().reply(method, params));
        Self { chain, url, asked }
    }

    pub(crate) fn change(&self, change: impl FnOnce(&mut Chain)) {
        change(&mut self.chain.lock().unwrap());
    }

    /// One read: its result, the number of RPC calls and the first block of each log page.
    fn sync(&self, base: Option<&Checkpoint>) -> (Synced, usize, Vec<u64>) {
        self.asked.lock().unwrap().clear();
        self.change(|chain| chain.scans.clear());
        let result = sync(&self.url, &id(), "finalized", base);
        let calls = self.asked.lock().unwrap().len();
        let scans = self.chain.lock().unwrap().scans.clone();
        (result, calls, scans)
    }

    fn assert_true_set(&self, set: &DiscoveredMembers) {
        let truth = self.chain.lock().unwrap().truth();
        assert_eq!(set.document.members, truth.document.members);
        assert_eq!(set.live_count, truth.live_count);
        assert_eq!(set.root, truth.root);
    }
}

fn id() -> SetId {
    SetId {
        chain_id: Some(1),
        contract: SET.into(),
        from_block: FROM,
        rln_identifier: 1,
    }
}

/// Three registrations and one exit, `blocks` blocks after the deployment.
pub(crate) fn staked(blocks: u64) -> Chain {
    Chain {
        chain_id: 1,
        head: FROM + blocks - 1,
        events: vec![
            (1_100, 11, true),
            (1_200, 22, true),
            (1_300, 11, false),
            (1_400, 33, true),
        ],
        ..Chain::default()
    }
}

#[test]
fn rpc_calls_per_read() {
    // 540,000 blocks: 54 log pages of 10,000.
    let endpoint = Endpoint::new(staked(540_000));
    let (cold, cold_calls, _) = endpoint.sync(None);
    let (set, checkpoint) = cold.unwrap();
    endpoint.assert_true_set(&set);
    let base = checkpoint.unwrap();

    endpoint.change(|chain| chain.head += 3);
    let (unchanged, unchanged_calls, scans) = endpoint.sync(Some(&base));
    let (set, checkpoint) = unchanged.unwrap();
    endpoint.assert_true_set(&set);
    assert!(scans.is_empty());
    let base = checkpoint.unwrap();

    endpoint.change(|chain| {
        chain.head += 3;
        chain.events.push((chain.head, 44, true));
    });
    let (grown, grown_calls, scans) = endpoint.sync(Some(&base));
    let (set, checkpoint) = grown.unwrap();
    endpoint.assert_true_set(&set);
    assert_eq!(set.live_count, 3);
    assert_eq!(scans, [base.block + 1]);
    let base = checkpoint.unwrap();

    // The block with the last registration is replaced by one with another registration.
    endpoint.change(|chain| {
        chain.forks.push(chain.head);
        chain.events.pop();
        chain.events.push((chain.head, 55, true));
        chain.head += 1;
    });
    let (reorg, reorg_calls, scans) = endpoint.sync(Some(&base));
    let (set, _) = reorg.unwrap();
    endpoint.assert_true_set(&set);
    assert!(!set.document.members.contains(&"44".to_string()));
    assert_eq!(scans[0], FROM);

    println!("RPC calls: cold {cold_calls}, unchanged {unchanged_calls}, one new member {grown_calls}, reorg {reorg_calls}");
    // Chain id, head and two contract words are asked every time. A changed set adds the
    // checkpoint's header and the new logs; a reorganized one that header and the whole log.
    assert_eq!(cold_calls, 4 + 54);
    assert_eq!(unchanged_calls, 4);
    assert_eq!(grown_calls, 4 + 1 + 1);
    assert_eq!(reorg_calls, 4 + 1 + 55);
}

#[test]
fn every_read_of_a_random_history_equals_the_full_replay() {
    for seed in 1..=6u64 {
        let mut state = seed;
        let mut rand = |below: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (state >> 33) % below
        };
        let endpoint = Endpoint::new(staked(500));
        let mut base = None;
        for turn in 0..12 {
            endpoint.change(|chain| {
                let live: Vec<u64> = (chain.truth().document.members.iter())
                    .filter_map(|member| member.parse().ok())
                    .collect();
                match rand(5) {
                    0 => {}
                    1 => chain.head += 1 + rand(20),
                    2 => {
                        chain.head += 1 + rand(20);
                        chain.events.push((chain.head, 1_000 + turn, true));
                    }
                    3 => {
                        chain.head += 1;
                        if let Some(leaf) = live.last() {
                            chain.events.push((chain.head, *leaf, false));
                        }
                    }
                    _ => {
                        // Drop the newest event and replace its block and everything after it.
                        if let Some((block, ..)) = chain.events.pop() {
                            chain.forks.push(block);
                            chain.events.push((block, 2_000 + turn, true));
                        }
                    }
                }
            });
            let (result, ..) = endpoint.sync(base.as_ref());
            let (set, checkpoint) = result.unwrap();
            endpoint.assert_true_set(&set);
            base = checkpoint;
            assert!(base.is_some(), "seed {seed} turn {turn}");
        }
    }
}

#[test]
fn dropped_logs_never_become_a_set_or_a_checkpoint() {
    let endpoint = Endpoint::new(staked(500));
    let base = endpoint.sync(None).0.unwrap().1.unwrap();
    // An exit leaves nextIndex alone; only the root shows that its log is missing.
    endpoint.change(|chain| {
        chain.head += 1;
        chain.events.push((chain.head, 33, false));
        chain.drops_next = 1;
    });
    let (healed, _, scans) = endpoint.sync(Some(&base));
    endpoint.assert_true_set(&healed.unwrap().0);
    assert_eq!(scans, [base.block + 1, FROM], "the full read follows");

    endpoint.change(|chain| chain.drops_wider_than = Some(0));
    for base in [None, Some(&base)] {
        let error = endpoint.sync(base).0.unwrap_err();
        assert!(is_incomplete(&error), "{error}");
        assert!(error.contains("currentRoot"), "{error}");
    }
    endpoint.change(|chain| chain.drops_wider_than = Some(100));
    endpoint.assert_true_set(&endpoint.sync(None).0.unwrap().0);
}

#[test]
fn a_reorg_during_the_read_is_an_error() {
    let endpoint = Endpoint::new(staked(500));
    endpoint.change(|chain| chain.forks_while_reading = Some(chain.head));
    let error = endpoint.sync(None).0.unwrap_err();
    assert!(error.contains("changed during the member read"), "{error}");
}

/// Replies to an `eth_call` by block hash after which nothing may be read by number.
pub(crate) fn failed_replies() -> Vec<Value> {
    let errors = [
        json!({"code": -32001, "message": "resource unavailable"}),
        json!({"code": -32000, "message": "header not found"}),
        json!({"code": -32000, "message": "unknown block"}),
        json!({"code": -32602, "message": "invalid params: header not found"}),
        json!({"code": -32602, "message": "invalid params", "data": "block not found"}),
        json!({"code": -32602, "message": "invalid params", "data": "execution timeout"}),
        json!({"code": -32602, "message": "invalid argument 1", "data": {"reason": "missing trie node"}}),
        json!({"code": -32005, "message": "too many requests"}),
        // A missing block outweighs a revert or a refused form, wherever either is named.
        json!({"code": -32001, "message": "execution reverted"}),
        json!({"code": "-32001", "message": "execution reverted"}),
        json!({"code": -32001, "message": "execution reverted", "data": "header not found"}),
        json!({"code": 3, "message": "execution reverted", "data": "header not found"}),
        json!({"code": 3, "message": "execution reverted: unknown block"}),
        json!({"code": 3, "message": "execution reverted", "data": {"code": -32001}}),
        json!({"code": 3, "message": "execution reverted", "data": {"error": "BlockNotFound"}}),
        json!({"code": -32000, "message": "block could not be found", "data": "Reverted 0x"}),
        json!({"code": -32602, "message": "cannot unmarshal object", "data": "header not found"}),
        // Not an error object at all, or one without an integer code and a message.
        json!("execution reverted"),
        json!({"message": "execution reverted"}),
        json!({"code": null, "message": "execution reverted"}),
        json!({"code": "3", "message": "execution reverted"}),
        json!({"code": 3.5, "message": "execution reverted"}),
        json!({"code": 3, "data": "execution reverted"}),
        json!({"code": 3, "message": ["execution reverted"]}),
        // A property name is not evidence, whatever it says.
        json!({"code": -32005, "message": "too many requests", "data": {"revertReason": null}}),
        json!({"code": -32015, "message": "VM execution error.", "data": {"reverted": "0x"}}),
        // Rate limits, timeouts and internal errors that use the words of a revert or a refusal.
        json!({"code": -32005, "message": "rate limited, request reverted to the free tier"}),
        json!({"code": -32005, "message": "execution reverted"}),
        json!({"code": -32005, "message": "limit exceeded", "data": "Reverted 0x"}),
        json!({"code": -32000, "message": "execution timeout, state reverted"}),
        json!({"code": -32000, "message": "execution reverted_by_proxy after timeout"}),
        json!({"code": -32015, "message": "VM execution error.", "data": "OutOfGas"}),
        json!({"code": -32015, "message": "VM execution error."}),
        json!({"code": -32603, "message": "cannot decode upstream response"}),
        json!({"code": -32603, "message": "json: cannot unmarshal object into Go value of type string"}),
        json!({"code": -32603, "message": "invalid type: map, expected string"}),
        json!({"code": -32603, "message": "internal error", "data": "unsupported block type"}),
        json!({"code": -32603, "message": "invalid argument 1: hex string without 0x prefix"}),
        // Invalid parameters, but not said to be the block, or not a text any client is known for.
        json!({"code": -32602, "message": "invalid params"}),
        json!({"code": -32602, "message": "invalid argument"}),
        json!({"code": -32602, "message": "invalid argument 0: hex string without 0x prefix"}),
        json!({"code": -32602, "message": "invalid argument 1: json: cannot unmarshal object into Go value of type string"}),
    ];
    let malformed = [
        Value::Null,
        json!(7),
        json!(true),
        json!([]),
        json!({"word": "0x"}),
        json!(""),
        json!("0x0"),
        json!(format!("0x{:063x}", 1)),
        json!(format!("0x{:065x}", 1)),
        json!(format!("{:064x}", 1)),
        json!(format!("0x{}", "zz".repeat(32))),
        json!(format!("0x+{:063x}", 1)),
    ];
    (errors.into_iter().map(|error| json!({ "error": error })))
        .chain(malformed)
        .collect()
}

#[test]
fn a_failed_read_by_hash_is_never_read_by_number_instead() {
    let endpoint = Endpoint::new(staked(500));
    let mut wrong = Vec::new();
    for reply in failed_replies() {
        for selector in [NEXT_INDEX_SELECTOR, CURRENT_ROOT_SELECTOR] {
            endpoint.change(|chain| {
                chain.by_hash = Some((vec![selector], reply.clone()));
                chain.calls_by_number = 0;
            });
            let (result, _, scans) = endpoint.sync(None);
            let by_number = endpoint.chain.lock().unwrap().calls_by_number;
            if result.is_ok() || !scans.is_empty() || by_number != 0 {
                wrong.push(format!("{selector} {reply}: {by_number} calls by number"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Header hashes that are neither a hash nor absent.
pub(crate) fn malformed_hashes() -> Vec<Value> {
    vec![
        json!(7),
        json!(false),
        json!({}),
        json!(""),
        json!("0x"),
        json!(format!("0x{:063x}", 1)),
        json!(format!("{:064x}", 1)),
        json!(format!("0x{}", "zz".repeat(32))),
    ]
}

#[test]
fn a_malformed_header_hash_is_an_error_and_an_absent_one_is_not() {
    let endpoint = Endpoint::new(staked(500));
    let mut wrong = Vec::new();
    for hash in malformed_hashes() {
        endpoint.change(|chain| chain.header_hash = Some(hash.clone()));
        let (result, _, scans) = endpoint.sync(None);
        if result.is_ok() || !scans.is_empty() {
            wrong.push(hash.to_string());
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(endpoint.chain.lock().unwrap().calls_by_number, 0);

    endpoint.change(|chain| chain.header_hash = Some(Value::Null));
    let (set, checkpoint) = endpoint.sync(None).0.unwrap();
    endpoint.assert_true_set(&set);
    assert!(checkpoint.is_none());
}

#[test]
fn a_set_the_root_cannot_confirm_is_read_whole_and_not_checkpointed() {
    // An endpoint that refuses the block-hash form, or reports a revert, is read by number
    // throughout, as before. Each error is what the source of the named client builds.
    for error in [
        // geth v1.9.5, the last without EIP-1898: rpc/json.go parseArgumentArray around the
        // error of rpc/types.go BlockNumber.UnmarshalJSON (common/hexutil ErrMissingPrefix).
        json!({"code": -32602, "message": "invalid argument 1: hex string without 0x prefix"}),
        // Parity v2.5.13, before EIP-1898: rpc/src/v1/types/block_number.rs `expecting`, in the
        // "Invalid params: {}." of jsonrpc-core 14.0.3 Params::parse.
        json!({"code": -32602, "message": "Invalid params: invalid type: map, expected a block number or 'latest', 'earliest' or 'pending'."}),
        // geth internal/ethapi/errors.go newRevertError; erigon v2.60.10 ethapi NewRevertError;
        // nethermind master EthRpcModule.TransactionExecutor.cs CreateResultWrapper.
        json!({"code": 3, "message": "execution reverted", "data": "0x"}),
        json!({"code": 3, "message": "execution reverted: no such view", "data": "0x08c379a0"}),
        // reth v1.9.0 rpc-eth-types/src/error/mod.rs RevertError: no data for an empty revert.
        json!({"code": 3, "message": "execution reverted"}),
        // geth v1.9.15 internal/ethapi/api.go Call: an empty revert is a plain error.
        json!({"code": -32000, "message": "execution reverted"}),
        // besu 24.12.0 RpcErrorType.REVERT_ERROR, with JsonRpcError.getMessage adding the reason.
        json!({"code": -32000, "message": "Execution reverted", "data": "0x"}),
        json!({"code": -32000, "message": "Execution reverted: no such view", "data": "0x08c379a0"}),
        // OpenEthereum v3.0.0 rpc/src/v1/helpers/errors.rs `vm`.
        json!({"code": -32015, "message": "VM execution error.", "data": "Reverted 0x"}),
        // nethermind 1.25.4 and 1.31.0 Evm/TransactionSubstate.cs: a revert without output.
        json!({"code": -32015, "message": "VM execution error.", "data": "revert"}),
    ] {
        let selectors = vec![NEXT_INDEX_SELECTOR, CURRENT_ROOT_SELECTOR];
        let endpoint = Endpoint::new(Chain {
            by_hash: Some((selectors, json!({ "error": error }))),
            ..staked(500)
        });
        let (set, checkpoint) = endpoint.sync(None).0.unwrap();
        endpoint.assert_true_set(&set);
        assert!(checkpoint.is_none());
        assert_eq!(endpoint.chain.lock().unwrap().calls_by_number, 2);
    }
    // So is a contract without currentRoot(), even when a checkpoint is offered.
    let endpoint = Endpoint::new(staked(500));
    let base = endpoint.sync(None).0.unwrap().1.unwrap();
    endpoint.change(|chain| chain.rootless = true);
    let (result, _, scans) = endpoint.sync(Some(&base));
    let (set, checkpoint) = result.unwrap();
    endpoint.assert_true_set(&set);
    assert!(checkpoint.is_none());
    assert_eq!(scans, [FROM]);
}

#[test]
fn a_checkpoint_file_is_private_and_a_bad_one_is_not_trusted() {
    let dir = std::env::temp_dir().join(format!("shadenet-member-sync-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = id().path_in(&dir);
    let endpoint = Endpoint::new(staked(500));
    let saved = endpoint.sync(None).0.unwrap().1.unwrap();
    saved.save(&path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let loaded = Checkpoint::load(&path, &id()).unwrap();
    let (result, calls, _) = endpoint.sync(Some(&loaded));
    endpoint.assert_true_set(&result.unwrap().0);
    assert_eq!(calls, 4);

    // Another chain, contract, start block or identifier: ignored, and in another file.
    for other in [
        SetId {
            chain_id: Some(2),
            ..id()
        },
        SetId {
            contract: SET.replace('1', "2"),
            ..id()
        },
        SetId {
            from_block: FROM + 1,
            ..id()
        },
        SetId {
            rln_identifier: 2,
            ..id()
        },
    ] {
        assert!(Checkpoint::load(&path, &other).is_none(), "{other:?}");
        assert_ne!(other.path_in(&dir), path);
    }

    let good = std::fs::read_to_string(&path).unwrap();
    let edited = |edit: fn(&mut Value)| {
        let mut file: Value = serde_json::from_str(&good).unwrap();
        edit(&mut file);
        file.to_string()
    };
    for bad in [
        String::new(),
        good[..good.len() / 2].to_string(),
        edited(|file| file["version"] = json!(2)),
        edited(|file| file["block"] = json!(1)),
        edited(|file| file["block_hash"] = json!("0x12")),
        edited(|file| file["members"][1] = json!("0x16")),
        edited(|file| file["members"][1] = json!("not a leaf")),
    ] {
        std::fs::write(&path, &bad).unwrap();
        assert!(Checkpoint::load(&path, &id()).is_none(), "{bad}");
    }

    // Well-formed but wrong: loaded, contradicted by the contract, rebuilt from the deployment.
    std::fs::write(&path, edited(|file| file["members"][1] = json!("99"))).unwrap();
    endpoint.change(|chain| chain.head += 1);
    let wrong = Checkpoint::load(&path, &id()).unwrap();
    let (result, _, scans) = endpoint.sync(Some(&wrong));
    endpoint.assert_true_set(&result.unwrap().0);
    assert_eq!(scans.last(), Some(&FROM));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn overlapping_saves_leave_only_complete_private_files() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = std::env::temp_dir().join(format!("shadenet-member-race-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = id().path_in(&dir);
    let endpoint = Endpoint::new(staked(500));
    let small = endpoint.sync(None).0.unwrap().1.unwrap();
    endpoint.change(|chain| {
        chain.head += 1;
        let head = chain.head;
        chain
            .events
            .extend((0..200).map(|n| (head, 1_000 + n, true)));
    });
    let large = endpoint.sync(Some(&small)).0.unwrap().1.unwrap();
    let sizes = [&small, &large].map(|set| set.members.document.members.len());
    small.save(&path).unwrap();

    let writing = AtomicBool::new(true);
    let failures = std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                while writing.load(Ordering::Relaxed) {
                    let body = std::fs::read(&path).unwrap();
                    let file: CheckpointFile = serde_json::from_slice(&body).unwrap();
                    assert!(sizes.contains(&file.members.len()));
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
                        assert_eq!(mode & 0o777, 0o600);
                    }
                }
            });
        }
        let writers: Vec<_> = (0..8)
            .map(|n| {
                let set = if n % 2 == 0 { &small } else { &large };
                let path = &path;
                scope.spawn(move || -> Vec<String> {
                    (0..25).filter_map(|_| set.save(path).err()).collect()
                })
            })
            .collect();
        let failures: Vec<_> = writers.into_iter().map(|writer| writer.join()).collect();
        writing.store(false, Ordering::Relaxed);
        failures
    });
    let failures: Vec<String> = failures.into_iter().flat_map(Result::unwrap).collect();
    assert!(
        failures.is_empty(),
        "{} of 200 saves failed, first: {}",
        failures.len(),
        failures[0]
    );
    assert!(Checkpoint::load(&path, &id()).is_some());
    let left = std::fs::read_dir(&dir).unwrap().count();
    assert_eq!(left, 1, "no temporary file stays behind");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_paid_access_set_is_read_incrementally_too() {
    // No indexed slot, no activeCount(), and a leaf that comes back after its removal.
    let endpoint = Endpoint::new(Chain {
        paid: true,
        ..staked(500)
    });
    let (set, base) = endpoint.sync(None).0.unwrap();
    endpoint.assert_true_set(&set);
    let base = base.unwrap();
    endpoint.change(|chain| {
        chain.events.push((chain.head + 1, 22, false));
        chain.events.push((chain.head + 2, 11, true));
        chain.head += 2;
    });
    let (result, calls, scans) = endpoint.sync(Some(&base));
    let (set, checkpoint) = result.unwrap();
    endpoint.assert_true_set(&set);
    assert_eq!(set.document.members[2..], ["33", "11"]);
    assert_eq!(set.live_count, 2);
    assert!(checkpoint.is_some());
    assert_eq!((calls, scans), (6, vec![base.block + 1]));
}

/// Live, read-only: `SHADENET_LIVE_RPC=<url> cargo test -p shadenet --lib live_sepolia -- --ignored
/// --nocapture`. One cold read and one refresh of the bundled Sepolia set.
#[test]
#[ignore = "reads a public Sepolia endpoint"]
fn live_sepolia_cold_read_and_refresh() {
    let url = std::env::var("SHADENET_LIVE_RPC").expect("SHADENET_LIVE_RPC");
    let profile = crate::Network::bundled("sepolia")
        .unwrap()
        .public_profile()
        .unwrap();
    let id = SetId {
        chain_id: Some(profile.chain_id),
        contract: profile.contract.to_ascii_lowercase(),
        from_block: profile.deploy_block,
        rln_identifier: 1,
    };
    let start = std::time::Instant::now();
    let (set, checkpoint) = sync(&url, &id, "finalized", None).unwrap();
    println!(
        "cold: {:?}, {} slots, {} live, root {}",
        start.elapsed(),
        set.document.members.len(),
        set.live_count,
        set.root
    );
    let checkpoint = checkpoint.expect("confirmed by currentRoot");
    let start = std::time::Instant::now();
    let (again, _) = sync(&url, &id, "finalized", Some(&checkpoint)).unwrap();
    println!("refresh: {:?}", start.elapsed());
    assert_eq!(again.root, set.root);
}

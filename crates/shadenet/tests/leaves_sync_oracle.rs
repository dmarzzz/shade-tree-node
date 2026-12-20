use num_bigint::BigUint;
use serde_json::{json, Value};
use shadenet::leaves::*;
use shadenet_rln::replay::{REGISTERED, REMOVED};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
    time::Instant,
};

#[derive(Default)]
struct Chain {
    hashes: Vec<u64>,
    logs: Vec<Value>,
    counters: bool,
    root: bool,
    paid: bool,
    missing: Option<usize>,
    mismatch: usize,
    reject_hash: bool,
    active_error: Option<Value>,
    sibling_pages: usize,
    numeric_calls: usize,
    slots: u64,
    live: u64,
    starts: Vec<u64>,
    prune: Option<u64>,
}
fn number(v: &Value) -> u64 {
    u64::from_str_radix(&v.as_str().unwrap()[2..], 16).unwrap()
}
impl Chain {
    fn event(&mut self, id: u64, add: bool) {
        let n = self.hashes.len();
        let topic = if add { REGISTERED[0] } else { REMOVED[0] };
        let mut log = json!({"blockNumber":format!("0x{n:x}"),"logIndex":format!("0x{:x}",self.logs.len()),"topics":[topic,format!("0x{id:x}"),format!("0x{:x}",self.slots)]});
        if self.paid {
            log["topics"] = json!([
                if add { REGISTERED[2] } else { REMOVED[4] },
                format!("0x{id:064x}")
            ]);
        }
        self.logs.extend([log.clone(), log]);
        if add {
            self.slots += 1;
            self.live += 1
        } else {
            self.live -= 1
        }
    }
    fn reply(&mut self, q: &Value) -> Value {
        let p = &q["params"];
        match q["method"].as_str().unwrap() {
            "eth_chainId" => json!("0x1"),
            "eth_getBlockByNumber" => {
                let tagged = p[0] == "latest" || p[0] == "pending";
                let n = if tagged {
                    self.hashes.len()
                } else {
                    number(&p[0]) as usize
                };
                if p[0] == "pending" {
                    return json!({"number":format!("0x{n:x}"),"hash":null});
                }
                if !tagged && self.missing == Some(n) {
                    return Value::Null;
                }
                if !tagged && n == self.hashes.len() && self.mismatch > 0 {
                    self.mismatch -= 1;
                    self.hashes[n - 1] += 1;
                }
                json!({"number":format!("0x{n:x}"),"hash":format!("0x{:064x}",self.hashes[n-1])})
            }
            "eth_call" => {
                // PaidAccessSet has nextIndex and currentRoot but no activeCount.
                let selector = p[0]["data"].as_str().unwrap();
                let word = match selector {
                    NEXT_INDEX_SELECTOR if self.counters || self.paid => {
                        Some(BigUint::from(self.slots))
                    }
                    ACTIVE_COUNT_SELECTOR if self.counters && !self.paid => {
                        Some(BigUint::from(self.live))
                    }
                    CURRENT_ROOT_SELECTOR if self.root => {
                        let root = reconstruct(&self.logs, 1).unwrap().root;
                        BigUint::parse_bytes(root.as_bytes(), 10)
                    }
                    _ => None,
                };
                word.map_or(json!("0x"), |w| {
                    json!(format!("0x{:0>64}", w.to_str_radix(16)))
                })
            }
            "eth_getLogs" => {
                let a = number(&p[0]["fromBlock"]);
                let b = number(&p[0]["toBlock"]);
                self.starts.push(a);
                if self.prune.is_some_and(|width| b - a + 1 > width) {
                    return json!([]);
                }
                let mut page: Vec<_> = self
                    .logs
                    .iter()
                    .rev()
                    .filter(|l| (a..=b).contains(&number(&l["blockNumber"])))
                    .cloned()
                    .collect();
                if self.sibling_pages > 0 {
                    self.sibling_pages -= 1;
                    for log in &mut page {
                        if number(&log["blockNumber"]) == b {
                            log["blockHash"] = json!(format!("0x{:064x}", 0xbb));
                            log["topics"][1] = json!("0x99");
                        }
                    }
                }
                Value::Array(page)
            }
            _ => panic!(),
        }
    }
}
fn serve(chain: Arc<Mutex<Chain>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut socket = stream.unwrap();
            let mut reader = BufReader::new(&socket);
            let mut size = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line.trim().is_empty() {
                    break;
                }
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    size = n.trim().parse().unwrap()
                }
            }
            let mut buf = vec![0; size];
            reader.read_exact(&mut buf).unwrap();
            let q: Value = serde_json::from_slice(&buf).unwrap();
            let body = {
                let mut c = chain.lock().unwrap();
                let call = q["method"] == "eth_call";
                let at = &q["params"][1];
                let mut error = None;
                if call && at.is_string() {
                    c.numeric_calls += 1;
                }
                if call && at.is_object() {
                    assert_eq!(
                        at["blockHash"],
                        format!("0x{:064x}", c.hashes.last().unwrap())
                    );
                    if c.reject_hash {
                        error = Some(json!({"code":-32602,"message":"invalid params"}));
                    } else if q["params"][0]["data"] == ACTIVE_COUNT_SELECTOR {
                        error = c.active_error.clone();
                    }
                }
                if let Some(error) = error {
                    json!({"id":q["id"],"jsonrpc":"2.0","error":error})
                } else {
                    json!({"id":q["id"],"jsonrpc":"2.0","result":c.reply(&q)})
                }
            }
            .to_string();
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        }
    });
    url
}
#[test]
fn canonical_after_every_sync() {
    let state = Arc::new(Mutex::new(Chain::default()));
    let url = serve(state.clone());
    let path = std::env::temp_dir().join(format!("members-oracle-{}.json", std::process::id()));
    let fetch = || {
        fetch_members_incremental(
            &url,
            "0x1111111111111111111111111111111111111111",
            1,
            "latest",
            1,
            Some(1),
            &path,
        )
    };
    for seed in 1..=100u64 {
        let mut rng = seed;
        let mut rand = || {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            rng >> 32
        };
        let id = rand() + 1;
        // Counters, currentRoot only, or neither view.
        let counters = seed % 3 == 1;
        let root = seed % 3 == 2;
        let verified = counters || root;
        *state.lock().unwrap() = Chain {
            counters,
            root,
            ..Default::default()
        };
        let mut actions = [1, 2, 3, 4, 5, 6, 7, 8];
        for i in (1..actions.len()).rev() {
            actions.swap(i, rand() as usize % (i + 1));
        }
        for (turn, step) in std::iter::once(0).chain(actions).enumerate() {
            let mut c = state.lock().unwrap();
            let old = c.hashes.len() as u64;
            c.starts.clear();
            let h = rand();
            let fresh = id + turn as u64;
            match step {
                0 => {
                    c.hashes.extend([rand(), h]);
                    c.event(id, true)
                }
                1 => {}
                2 => c.hashes.extend(vec![h; (rand() % 4 + 1) as usize]),
                3 | 8 => {
                    c.hashes.push(h);
                    let before = reconstruct(&c.logs, 1).unwrap();
                    // Each generated removal is followed by a fresh admission.
                    let live = before.document.members.last().unwrap().parse().unwrap();
                    c.event(live, false);
                    if step == 8 {
                        for log in c.logs.iter_mut().rev().take(2) {
                            log["topics"][0] = json!(REMOVED[3]);
                        }
                    }
                    c.event(fresh, true);
                }
                4 => {
                    *c.hashes.last_mut().unwrap() = h;
                    c.logs.retain(|l| number(&l["blockNumber"]) < old);
                    let prior = reconstruct(&c.logs, 1).unwrap();
                    c.slots = prior.document.members.len() as u64;
                    c.live = prior.live_count as u64;
                    c.event(fresh, true);
                }
                5 | 6 => {
                    // Replace the entire branch, either beyond or below the prior tip.
                    let len = if step == 5 { old + 1 } else { old - 1 };
                    c.hashes = (0..len).map(|_| rand()).collect();
                    c.logs.clear();
                    c.slots = 0;
                    c.live = 0;
                    c.event(fresh, true);
                }
                _ => {
                    c.hashes.push(h);
                    c.event(fresh, true)
                }
            }
            let full = reconstruct(&c.logs, 1).unwrap();
            drop(c);
            let start = Instant::now();
            let cp = fetch().unwrap();
            let elapsed = start.elapsed();
            assert_eq!(cp.members, full.document.members);
            assert_eq!(cp.live_count, full.live_count);
            assert_eq!(cp.root, full.root);
            let c = state.lock().unwrap();
            if seed == 1 && step < 2 {
                println!("step {step}: {:?}, {} log calls", elapsed, c.starts.len())
            }
            if !verified {
                // Nothing the contract says can confirm a checkpoint: every read is a full scan.
                assert!(cp.block_hash.is_empty());
                assert_eq!(c.starts, [1]);
                continue;
            }
            match step {
                1 | 2 => assert!(c.starts.is_empty()),
                3 | 7 | 8 => assert_eq!(c.starts, [old + 1]),
                _ => assert_eq!(c.starts, [1]),
            }
        }
    }
    for field in ["root", "live_count", "json"] {
        let mut cp = load_checkpoint(&path).unwrap();
        match field {
            "root" => cp.root = "0".into(),
            "live_count" => cp.live_count += 1,
            _ => {}
        }
        save_checkpoint(&path, &cp).unwrap();
        if field == "json" {
            fs::write(&path, "{").unwrap()
        }
        state.lock().unwrap().starts.clear();
        fetch().unwrap();
        assert_eq!(state.lock().unwrap().starts, [1]);
    }
    let expected_live = state.lock().unwrap().live + 1;
    let before = fs::read(&path).unwrap();
    {
        let mut c = state.lock().unwrap();
        c.counters = true;
        c.hashes.extend(100..300);
        c.event(99999999999, true);
        c.prune = Some(0);
    }
    assert!(is_incomplete(&fetch().unwrap_err()));
    assert_eq!(before, fs::read(&path).unwrap());
    state.lock().unwrap().prune = Some(64);
    assert_eq!(fetch().unwrap().live_count as u64, expected_live);
    fs::remove_file(path).unwrap();
}

fn fetcher(
    url: String,
    path: std::path::PathBuf,
) -> impl Fn() -> Result<MembersCheckpoint, String> {
    move || {
        fetch_members_incremental(
            &url,
            "0x1111111111111111111111111111111111111111",
            1,
            "latest",
            1,
            Some(1),
            &path,
        )
    }
}

#[test]
fn paid_suffix_and_root_verified_recovery() {
    // PaidAccessSet: nextIndex and currentRoot, no activeCount. A slash keeps nextIndex.
    let state = Arc::new(Mutex::new(Chain {
        paid: true,
        root: true,
        hashes: vec![1],
        ..Default::default()
    }));
    let url = serve(state.clone());
    let path = std::env::temp_dir().join(format!("paid-oracle-{}.json", std::process::id()));
    let fetch = fetcher(url, path.clone());
    state.lock().unwrap().event(42, true);
    let base = fetch().unwrap();
    assert!(!base.block_hash.is_empty());
    for (height, index) in [(1, 1), (3, 1), (2, 0)] {
        let log = json!({"blockNumber":format!("0x{height:x}"),"topics":[REGISTERED[0],"0x43",format!("0x{index:x}")]});
        assert!(apply_logs_incremental(&base, &[log], 2, format!("0x{:064x}", 2)).is_err());
    }
    {
        let mut c = state.lock().unwrap();
        assert_eq!(c.numeric_calls, 0);
        c.hashes.push(2);
        c.event(42, false);
        c.event(43, true);
    }
    let paid = fetch().unwrap();
    {
        let mut c = state.lock().unwrap();
        assert_eq!(c.starts, [1, 2]);
        assert_eq!(paid.members[1], "43");
        assert_eq!(paid.live_count, 1);
        assert_eq!(paid.root, reconstruct(&c.logs, 1).unwrap().root);
        // A block without membership events: currentRoot confirms the checkpoint, no log read.
        c.hashes.push(3);
        c.starts.clear();
    }
    let advanced = fetch().unwrap();
    assert!(state.lock().unwrap().starts.is_empty());
    assert_eq!(advanced.last_block, 3);
    assert_eq!(advanced.block_hash, format!("0x{:064x}", 3));
    assert_eq!(advanced.root, paid.root);
    let saved = fs::read(&path).unwrap();
    {
        // The slash at block 4 moves the root but not nextIndex; every log page comes back empty.
        let mut c = state.lock().unwrap();
        c.hashes.push(4);
        c.event(43, false);
        c.prune = Some(0);
    }
    let error = fetch().unwrap_err();
    assert!(is_incomplete(&error), "{error}");
    assert!(error.contains("currentRoot"), "{error}");
    assert_eq!(fs::read(&path).unwrap(), saved);
    {
        let mut c = state.lock().unwrap();
        c.prune = None;
        c.starts.clear();
    }
    // First healthy read, with the block-3 checkpoint still on disk.
    let healed = fetch().unwrap();
    {
        let c = state.lock().unwrap();
        assert_eq!(c.starts, [4]);
        let full = reconstruct(&c.logs, 1).unwrap();
        assert_eq!(healed.root, full.root);
        assert_eq!(healed.members, full.document.members);
        assert_eq!(healed.live_count, 0);
        assert_eq!(load_checkpoint(&path).unwrap().root, full.root);
    }
    // A wrong root already on disk at the current tip is rebuilt from deployment, not trusted.
    let stale = MembersCheckpoint {
        last_block: 4,
        block_hash: format!("0x{:064x}", 4),
        ..serde_json::from_slice(&saved).unwrap()
    };
    save_checkpoint(&path, &stale).unwrap();
    state.lock().unwrap().starts.clear();
    let rebuilt = fetch().unwrap();
    assert_eq!(state.lock().unwrap().starts, [1]);
    assert_eq!(rebuilt.root, healed.root);
    assert_eq!(rebuilt.live_count, 0);
    fs::remove_file(path).unwrap();
}

#[test]
fn unverifiable_set_is_never_checkpointed() {
    // No activeCount and no currentRoot: a replay cannot be checked, so none is reused.
    let state = Arc::new(Mutex::new(Chain {
        paid: true,
        root: true,
        hashes: vec![1],
        ..Default::default()
    }));
    let url = serve(state.clone());
    let path = std::env::temp_dir().join(format!("rootless-oracle-{}.json", std::process::id()));
    let fetch = fetcher(url, path.clone());
    state.lock().unwrap().event(42, true);
    fetch().unwrap();
    {
        let mut c = state.lock().unwrap();
        c.hashes.extend([2, 3]);
        c.event(42, false);
        c.event(43, true);
    }
    assert_eq!(fetch().unwrap().last_block, 3);
    let saved = fs::read(&path).unwrap();
    {
        let mut c = state.lock().unwrap();
        c.root = false;
        c.hashes.push(4);
        c.event(43, false);
        c.prune = Some(0);
        c.starts.clear();
    }
    // The dropped removal cannot be detected, but the result is not promoted to a checkpoint.
    let blind = fetch().unwrap();
    assert!(blind.block_hash.is_empty());
    assert_eq!(fs::read(&path).unwrap(), saved);
    assert_eq!(state.lock().unwrap().starts, [1]);
    {
        let mut c = state.lock().unwrap();
        c.prune = None;
        c.starts.clear();
    }
    // First healthy read, with the block-3 checkpoint still on disk: a full scan.
    let healed = fetch().unwrap();
    let c = state.lock().unwrap();
    assert_eq!(c.starts, [1]);
    let full = reconstruct(&c.logs, 1).unwrap();
    assert_eq!(healed.root, full.root);
    assert_eq!(healed.members, full.document.members);
    assert_eq!(healed.live_count, 0);
    assert!(healed.block_hash.is_empty());
    assert_eq!(fs::read(&path).unwrap(), saved);
    fs::remove_file(path).unwrap();
}

#[test]
fn pool_header_fallbacks_and_bounded_reorg_retry() {
    let state = Arc::new(Mutex::new(Chain {
        hashes: vec![1],
        root: true,
        ..Default::default()
    }));
    let url = serve(state.clone());
    let path = std::env::temp_dir().join(format!("pool-oracle-{}.json", std::process::id()));
    let fetch = |tag| {
        fetch_members_incremental(
            &url,
            "0x1111111111111111111111111111111111111111",
            1,
            tag,
            1,
            Some(1),
            &path,
        )
    };
    fetch("latest").unwrap();
    {
        let mut c = state.lock().unwrap();
        c.hashes.push(2);
        c.event(42, true);
        c.missing = Some(1);
    }
    assert_eq!(fetch("latest").unwrap().live_count, 1);
    let saved = fs::read(&path).unwrap();
    {
        let mut c = state.lock().unwrap();
        assert_eq!(c.starts, [1, 1]);
        c.hashes.push(3);
        c.event(43, true);
        c.missing = Some(3);
    }
    for tag in ["pending", "latest"] {
        let cp = fetch(tag).unwrap();
        assert!(cp.block_hash.is_empty());
        assert_eq!(cp.live_count, 2);
        assert_eq!(fs::read(&path).unwrap(), saved);
    }
    {
        let mut c = state.lock().unwrap();
        assert_eq!(c.starts, [1, 1, 1, 3]);
        c.missing = None;
        c.mismatch = 1;
        c.starts.clear();
    }
    assert_eq!(fetch("latest").unwrap().block_hash, format!("0x{:064x}", 4));
    {
        let mut c = state.lock().unwrap();
        assert_eq!(c.starts, [3, 1]);
        c.hashes.push(5);
        c.event(44, true);
        c.mismatch = 2;
        c.starts.clear();
    }
    assert!(fetch("latest").unwrap_err().contains("chain changed"));
    {
        let mut c = state.lock().unwrap();
        assert_eq!(c.starts, [4, 1]);
        c.counters = true;
        c.reject_hash = true;
        c.numeric_calls = 0;
    }
    fetch("latest").unwrap();
    assert_eq!(state.lock().unwrap().numeric_calls, 2);
    fs::remove_file(path).unwrap();
}

#[test]
fn sibling_tip_logs_retry_cold_without_overwriting_checkpoint() {
    let state = Arc::new(Mutex::new(Chain {
        hashes: vec![1],
        counters: true,
        ..Default::default()
    }));
    let url = serve(state.clone());
    let path = std::env::temp_dir().join(format!("sibling-oracle-{}.json", std::process::id()));
    let fetch = || {
        fetch_members_incremental(
            &url,
            "0x1111111111111111111111111111111111111111",
            1,
            "latest",
            1,
            Some(1),
            &path,
        )
    };
    fetch().unwrap();
    let saved = fs::read(&path).unwrap();
    {
        let mut c = state.lock().unwrap();
        c.hashes.push(0xaa);
        c.event(42, true);
        for log in &mut c.logs {
            log["blockHash"] = json!(format!("0x{:064X}", 0xaa));
        }
        c.sibling_pages = 2;
        c.starts.clear();
    }
    assert!(fetch().unwrap_err().contains("conflicting tip log"));
    assert_eq!(fs::read(&path).unwrap(), saved);
    {
        let mut c = state.lock().unwrap();
        assert_eq!(c.starts, [2, 1]);
        c.starts.clear();
        c.sibling_pages = 1;
    }
    let cp = fetch().unwrap();
    let c = state.lock().unwrap();
    assert_eq!(c.starts, [2, 1]);
    assert_eq!(
        cp.members,
        reconstruct(&c.logs, 1).unwrap().document.members
    );
    fs::remove_file(path).unwrap();
}

#[test]
fn missing_hash_never_downgrades_counter_pair() {
    let state = Arc::new(Mutex::new(Chain {
        hashes: vec![1],
        counters: true,
        ..Default::default()
    }));
    let url = serve(state.clone());
    let path = std::env::temp_dir().join(format!("counter-oracle-{}.json", std::process::id()));
    let fetch = || {
        fetch_members_incremental(
            &url,
            "0x1111111111111111111111111111111111111111",
            1,
            "latest",
            1,
            Some(1),
            &path,
        )
    };
    for error in [
        json!({"code":-32001,"message":"resource unavailable"}),
        json!({"code":-32000,"message":"unknown block"}),
        json!({"code":-32602,"message":"invalid params: header not found"}),
        json!({"code":-32000,"message":"block not found"}),
        json!({"code":-32602,"message":"Invalid params","data":"header not found"}),
        json!({"code":-32602,"message":"block hash is unknown"}),
        json!({"code":-32602,"message":"invalid argument 1","data":{"reason":"missing trie node"}}),
        json!({"code":-32602,"message":"invalid params","data":"execution timeout"}),
        json!({"code":-32602,"message":"invalid params: state pruned"}),
    ] {
        let message = error["message"].as_str().unwrap().to_owned();
        state.lock().unwrap().active_error = Some(error);
        assert!(fetch().unwrap_err().contains(&message));
        assert_eq!(state.lock().unwrap().numeric_calls, 0);
        assert!(!path.exists());
    }
    for error in [
        json!({"code":-32602,"message":"invalid params"}),
        json!({"code":-32602,"message":"Invalid params","data":"json: cannot unmarshal object into Go value of type string"}),
        json!({"code":-32602,"message":"invalid argument 1: json: cannot unmarshal object into Go value of type string"}),
    ] {
        {
            let mut c = state.lock().unwrap();
            c.active_error = Some(error);
            c.numeric_calls = 0;
        }
        fetch().unwrap();
        assert_eq!(state.lock().unwrap().numeric_calls, 2);
        fs::remove_file(&path).unwrap();
    }
}

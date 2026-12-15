//! Native membership-set discovery for the Rust client.
//!
//! Replays the same StakedReputationSet/PaidAccessSet events as
//! `lib/root-provider.mjs`, preserving append order and zero-in-place removals.

use num_bigint::BigUint;
use serde_json::{json, Value};
use shadenet_rln::replay::range_error;
pub use shadenet_rln::replay::{
    apply_logs_incremental, is_incomplete, reconstruct, DiscoveredMembers, MembersCheckpoint,
    MembersDocument, ACTIVE_COUNT_SELECTOR, ALL_TOPICS, CURRENT_ROOT_SELECTOR, NEXT_INDEX_SELECTOR,
};

const MIN_CHUNK: u64 = 64;

/// A minimal blocking JSON-RPC client (public within the crate for `doctor`).
pub(crate) struct Rpc {
    client: reqwest::blocking::Client,
    url: String,
    id: u64,
}

impl Rpc {
    pub(crate) fn new(url: &str) -> Result<Self, String> {
        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .map_err(|e| format!("build RPC client: {e}"))?;
        Ok(Self {
            client,
            url: url.to_string(),
            id: 0,
        })
    }

    pub(crate) fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        self.id += 1;
        let response = self
            .client
            .post(&self.url)
            .json(&json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params}))
            .send()
            .map_err(|e| format!("{method}: RPC transport failed: {e}"))?;
        if !response.status().is_success() {
            return Err(format!("{method}: RPC HTTP {}", response.status()));
        }
        let body: Value = response
            .json()
            .map_err(|e| format!("{method}: invalid RPC JSON: {e}"))?;
        if let Some(error) = body.get("error") {
            return Err(format!("{method}: RPC error {error}"));
        }
        body.get("result")
            .cloned()
            .ok_or_else(|| format!("{method}: RPC response missing result"))
    }
}

/// What the contract itself says about its member set at the pinned block.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Verification {
    /// `(nextIndex, activeCount)`: the staked set's slot and live counters.
    Counters(u64, u64),
    /// `currentRoot()` in decimal, for a set without `activeCount()` (PaidAccessSet).
    Root(String, Option<u64>),
    /// Neither view answered: a replay cannot be told apart from one with dropped logs, so it
    /// is never promoted to a reusable checkpoint.
    Unverified,
}

impl Verification {
    /// True when the contract confirms `cp` as the member set at the pinned block.
    fn confirms(&self, cp: &MembersCheckpoint) -> bool {
        match self {
            Self::Counters(next_index, active) => {
                (cp.next_index(), cp.active_count()) == (*next_index, *active)
            }
            Self::Root(root, next) => cp.root == *root && next.is_none_or(|n| n == cp.next_index()),
            Self::Unverified => false,
        }
    }

    /// Reject a replay the contract disagrees with as an incomplete log scan.
    fn check(&self, set: DiscoveredMembers, to: u64) -> Result<DiscoveredMembers, String> {
        match self {
            Self::Counters(next_index, active)
                if set.document.members.len() as u64 != *next_index
                    || set.live_count as u64 != *active =>
            {
                Err(format!(
                    "incomplete member log: {} slots and {} live members replayed from logs, but the contract reports nextIndex {next_index} and activeCount {active} at block {to} (the RPC dropped logs)",
                    set.document.members.len(),
                    set.live_count
                ))
            }
            Self::Root(root, next) if set.root != *root || next.is_some_and(|n| n != set.document.members.len() as u64) => Err(format!(
                "incomplete member log: root {} replayed from logs, but the contract reports currentRoot {root} and nextIndex {next:?} at block {to} (the RPC dropped logs)",
                set.root
            )),
            _ => Ok(set),
        }
    }
}

/// The contract's own account of its member set at `block`. Every view is read with one block
/// selector: the hash when known, the number only when the endpoint rejects the hash form.
fn contract_verification(
    rpc: &mut Rpc,
    address: &str,
    block: &str,
    target: &str,
) -> Result<Verification, String> {
    if !target.is_empty() {
        match read_verification(rpc, address, json!({"blockHash":target})) {
            Err(error) if unsupported_hash_parameter(&error) => (),
            result => return result,
        }
    }
    read_verification(rpc, address, json!(block))
}

/// Error texts that mean the endpoint does not have the block (or its state). Falling back to
/// a block number there could read a sibling block at the same height.
const MISSING_BLOCK: &[&str] = &[
    "is unknown",
    "unknown block hash",
    "unknown block",
    "unknown header",
    "header not found",
    "block not found",
    "not found",
    "missing block",
    "missing header",
    "missing trie node",
    "pruned",
    "not available",
    "does not exist",
];

/// Error texts that say the request's shape was refused, not the block it named.
const PARAMETER_FORMAT: &[&str] = &[
    "cannot unmarshal",
    "unmarshal",
    "cannot decode",
    "invalid type",
    "expected string",
    "unsupported block identifier",
    "unsupported block parameter",
];

/// True only when an `eth_call` error says the endpoint does not accept the EIP-1898
/// `{"blockHash": ..}` selector. Anything that may mean a missing block fails closed.
fn unsupported_hash_parameter(error: &str) -> bool {
    let Some(raw) = error.strip_prefix("eth_call: RPC error ") else {
        return false;
    };
    let Ok(details) = serde_json::from_str::<Value>(raw) else {
        return false;
    };
    let message = details["message"]
        .as_str()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let data = match &details["data"] {
        Value::Null => String::new(),
        Value::String(text) => text.trim().to_ascii_lowercase(),
        value => value.to_string().to_ascii_lowercase(),
    };
    let names = |text: &str, needles: &[&str]| needles.iter().any(|needle| text.contains(needle));
    // Some providers report missing blocks as invalid parameters, in the message or the data.
    if details["code"] == -32001 || names(&message, MISSING_BLOCK) || names(&data, MISSING_BLOCK) {
        return false;
    }
    // Detail that is not about the parameter's format may mean anything; do not guess.
    if !data.is_empty() {
        return names(&data, PARAMETER_FORMAT);
    }
    // Older nodes reject the object selector without giving a reason.
    (details["code"] == -32602 && matches!(message.as_str(), "invalid params" | "invalid argument"))
        || names(&message, PARAMETER_FORMAT)
}

/// One 32-byte word from a view, or `None` when the contract has no such view.
fn read_word(
    rpc: &mut Rpc,
    address: &str,
    selector: &str,
    at: &Value,
) -> Result<Option<BigUint>, String> {
    let result = rpc.call("eth_call", json!([{ "to": address, "data": selector }, at]));
    let word = match result {
        Ok(Value::String(word)) => word,
        Ok(_) => return Ok(None),
        Err(error) if error.to_ascii_lowercase().contains("revert") => return Ok(None),
        Err(error) => return Err(error),
    };
    let raw = word.trim_start_matches("0x");
    if raw.len() != 64 {
        return Ok(None);
    }
    BigUint::parse_bytes(raw.as_bytes(), 16)
        .map(Some)
        .ok_or_else(|| format!("contract view is not a number: {word}"))
}

fn read_verification(rpc: &mut Rpc, address: &str, at: Value) -> Result<Verification, String> {
    let mut counter = |selector: &str| -> Result<Option<u64>, String> {
        let Some(value) = read_word(rpc, address, selector, &at)? else {
            return Ok(None);
        };
        match value.to_u64_digits().as_slice() {
            [] => Ok(Some(0)),
            [n] => Ok(Some(*n)),
            _ => Err(format!("contract counter out of range: 0x{value:x}")),
        }
    };
    // An append followed by a slash can restore the old root but still consume a slot.
    let next = counter(NEXT_INDEX_SELECTOR)?;
    if let Some(n) = next {
        if let Some(active) = counter(ACTIVE_COUNT_SELECTOR)? {
            return Ok(Verification::Counters(n, active));
        }
    }
    // A big-endian uint256 word, compared in the decimal form the replay reports.
    Ok(match read_word(rpc, address, CURRENT_ROOT_SELECTOR, &at)? {
        Some(root) => Verification::Root(root.to_str_radix(10), next),
        None => Verification::Unverified,
    })
}

/// Prefix of the error for an endpoint that serves another chain than the caller named.
const WRONG_CHAIN: &str = "wrong chain: ";

/// True when [`fetch_members_on_chain`] refused the endpoint for serving another chain.
pub fn is_wrong_chain(error: &str) -> bool {
    error.starts_with(WRONG_CHAIN)
}

/// Refuse an endpoint that is not on chain `expected`, before a block or a log is read from it.
/// A set's address says nothing about the chain: the same deployer and nonce give the same
/// address on two chains, and an endpoint for the other one answers every later call with that
/// chain's members. An answer that is not a hex chain id is an error as well.
fn require_chain(rpc: &mut Rpc, expected: u64) -> Result<(), String> {
    let answer = rpc.call("eth_chainId", json!([]))?;
    let reported = answer
        .as_str()
        .and_then(|quantity| quantity.strip_prefix("0x"))
        .filter(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        .ok_or_else(|| format!("eth_chainId returned {answer}, which is not a chain id"))?;
    if reported != expected {
        return Err(format!(
            "{WRONG_CHAIN}the endpoint reports chain id {reported}, the member set is on chain id {expected}"
        ));
    }
    Ok(())
}

/// Replay a member set from `rpc_url` without asking which chain the endpoint serves. For a set
/// whose chain is known (every set a network record names), use [`fetch_members_on_chain`].
pub fn fetch_members(
    rpc_url: &str,
    contract: &str,
    from_block: u64,
    block_tag: &str,
    rln_identifier: u64,
) -> Result<DiscoveredMembers, String> {
    fetch_members_on_chain(
        rpc_url,
        contract,
        from_block,
        block_tag,
        rln_identifier,
        None,
    )
}

/// [`fetch_members`] for a set on a known chain: with `expected_chain_id`, an endpoint whose
/// `eth_chainId` differs is refused before anything else is read from it (see
/// [`is_wrong_chain`]), so a caller with a list of endpoints moves on to the next one.
pub fn fetch_members_on_chain(
    rpc_url: &str,
    contract: &str,
    from_block: u64,
    block_tag: &str,
    rln_identifier: u64,
    expected_chain_id: Option<u64>,
) -> Result<DiscoveredMembers, String> {
    sync(
        rpc_url,
        contract,
        from_block,
        block_tag,
        rln_identifier,
        expected_chain_id,
        Cache::Disabled,
    )
    .map(|(cp, _)| cp.to_discovered())
}

use std::{fs, io::Write, path::Path};

fn valid_hash(s: &str) -> bool {
    s.len() == 66 && s.starts_with("0x") && s[2..].bytes().all(|b| b.is_ascii_hexdigit())
}
fn hash(block: &Value) -> Result<String, String> {
    block["hash"]
        .as_str()
        .filter(|s| valid_hash(s))
        .map(str::to_ascii_lowercase)
        .ok_or_else(|| "missing or invalid block hash".into())
}

pub fn load_checkpoint(path: &Path) -> Option<MembersCheckpoint> {
    let cp: MembersCheckpoint = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    cp.validate().ok()?;
    valid_hash(&cp.block_hash).then_some(cp)
}
pub fn save_checkpoint(path: &Path, cp: &MembersCheckpoint) -> std::io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static ID: AtomicU64 = AtomicU64::new(0);
    let tmp = path.with_extension(format!(
        "{}.{}.tmp",
        std::process::id(),
        ID.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = fs::File::create_new(&tmp)?;
    let result = (|| {
        file.write_all(&serde_json::to_vec(cp)?)?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

pub fn fetch_members_incremental(
    rpc_url: &str,
    contract: &str,
    from_block: u64,
    block_tag: &str,
    rln_identifier: u64,
    expected_chain_id: Option<u64>,
    path: &Path,
) -> Result<MembersCheckpoint, String> {
    let base = load_checkpoint(path);
    let (cp, _) = sync(
        rpc_url,
        contract,
        from_block,
        block_tag,
        rln_identifier,
        expected_chain_id,
        Cache::Verified(base.as_ref()),
    )?;
    if cp.last_block >= from_block && !cp.block_hash.is_empty() {
        save_checkpoint(path, &cp).map_err(|e| e.to_string())?;
    }
    Ok(cp)
}

pub(crate) enum Cache<'a> {
    Disabled,
    Verified(Option<&'a MembersCheckpoint>),
}
/// The member set at `block_tag`, and whether the contract confirmed it. `false` means neither
/// the counters nor the root answered, so the replay may be missing logs the RPC dropped: the
/// caller may use it once but must not keep it in any cache.
pub(crate) fn sync(
    rpc_url: &str,
    contract: &str,
    from_block: u64,
    block_tag: &str,
    rln_identifier: u64,
    expected_chain_id: Option<u64>,
    cache: Cache<'_>,
) -> Result<(MembersCheckpoint, bool), String> {
    let address = contract.to_ascii_lowercase();
    if address.len() != 42 || !address.starts_with("0x") || hex::decode(&address[2..]).is_err() {
        return Err(format!("not an Ethereum address: {contract}"));
    }
    let mut rpc = Rpc::new(rpc_url)?;
    if let Some(expected) = expected_chain_id {
        require_chain(&mut rpc, expected)?;
    }
    let mut retry = false;
    'scan: loop {
        let block = rpc.call("eth_getBlockByNumber", json!([block_tag, false]))?;
        let to_hex = block
            .get("number")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("eth_getBlockByNumber({block_tag}) returned no block"))?;
        let to = u64::from_str_radix(to_hex.trim_start_matches("0x"), 16)
            .map_err(|_| format!("bad block number: {to_hex}"))?;
        let (target, base) = match cache {
            Cache::Disabled => (String::new(), None),
            Cache::Verified(_) if block["hash"].is_null() => (String::new(), None),
            Cache::Verified(_) if retry => (hash(&block)?, None),
            Cache::Verified(cp) => (hash(&block)?, cp),
        };
        let checkpoint = |set: DiscoveredMembers| MembersCheckpoint {
            version: 1,
            chain_id: expected_chain_id,
            contract: address.clone(),
            rln_identifier,
            from_block,
            last_block: to,
            block_hash: target.clone(),
            members: set.document.members,
            live_count: set.live_count,
            root: set.root,
        };
        if from_block > to {
            // Nothing is replayed before the deployment block, so there is nothing to confirm.
            return reconstruct(&[], rln_identifier).map(|set| (checkpoint(set), true));
        }
        let verification = contract_verification(&mut rpc, &address, to_hex, &target)?;
        let verified = verification != Verification::Unverified;
        let mut prefix = None;
        // An unverified set is always rebuilt from deployment: no earlier result is trusted.
        let base = base.filter(|_| verified);
        if let Some(cp) = base.filter(|c| {
            c.chain_id == expected_chain_id
                && c.contract == address
                && c.from_block == from_block
                && c.rln_identifier == rln_identifier
                && c.last_block >= from_block
        }) {
            if to == cp.last_block && target == cp.block_hash && verification.confirms(cp) {
                return Ok((cp.clone(), true));
            }
            if to > cp.last_block {
                let height = format!("0x{:x}", cp.last_block);
                let anchor = rpc
                    .call("eth_getBlockByNumber", json!([height, false]))
                    .unwrap_or(Value::Null);
                if anchor["number"] == height && hash(&anchor).ok().as_ref() == Some(&cp.block_hash)
                {
                    // Every admission increments both counters and moves the root. Only an exit
                    // or active slash decreases activeCount; withdrawal and a second removal
                    // leave the tree alone. A paid slash leaves nextIndex but moves the root.
                    if verification.confirms(cp) {
                        return Ok((
                            MembersCheckpoint {
                                last_block: to,
                                block_hash: target,
                                ..cp.clone()
                            },
                            true,
                        ));
                    }
                    prefix = Some(cp);
                }
            }
        }
        let start = prefix.map_or(from_block, |cp| cp.last_block + 1);
        let mut chunk = 10_000u64;
        loop {
            let logs = scan_logs(&mut rpc, &address, start, to, &mut chunk)?;
            // A stable header does not guarantee that the log backend saw the same tip.
            if !target.is_empty()
                && logs.iter().any(|log| {
                    let Some(hash) = log.get("blockHash") else {
                        return false;
                    };
                    let height = log["blockNumber"].as_str().and_then(|n| {
                        let digits = n
                            .strip_prefix("0x")
                            .or_else(|| n.strip_prefix("0X"))
                            .unwrap_or(n);
                        u64::from_str_radix(digits, 16).ok()
                    });
                    height == Some(to)
                        && !hash
                            .as_str()
                            .is_some_and(|h| h.eq_ignore_ascii_case(&target))
                })
            {
                if retry {
                    return Err("chain changed during member scan: conflicting tip log".into());
                }
                retry = true;
                continue 'scan;
            }
            let replayed = match prefix {
                Some(cp) => apply_logs_incremental(cp, &logs, to, target.clone())
                    .map(|cp| cp.to_discovered()),
                None => reconstruct(&logs, rln_identifier),
            };
            let outcome = replayed.and_then(|set| verification.check(set, to));
            match outcome {
                Ok(set) => {
                    if !target.is_empty() {
                        let tip = rpc.call("eth_getBlockByNumber", json!([to_hex, false]))?;
                        if tip.is_null() {
                            // Empty hashes mark usable results that must not be checkpointed.
                            let mut cp = checkpoint(set);
                            cp.block_hash.clear();
                            return Ok((cp, verified));
                        }
                        if tip["number"] != to_hex || hash(&tip)? != target {
                            if !retry {
                                retry = true;
                                continue 'scan;
                            }
                            return Err("chain changed during member scan".into());
                        }
                    }
                    let mut cp = checkpoint(set);
                    if !verified {
                        cp.block_hash.clear();
                    }
                    return Ok((cp, verified));
                }
                // A public RPC pool can answer a wide eth_getLogs with a silently empty page: smaller
                // pages reach a backend that has the history. Give up only at the floor.
                Err(error) if is_incomplete(&error) && chunk > MIN_CHUNK => {
                    chunk = (chunk / 2).max(MIN_CHUNK);
                }
                // The suffix may sit on a base that no longer matches: rebuild once from deployment.
                Err(error) if is_incomplete(&error) && prefix.is_some() && !retry => {
                    retry = true;
                    continue 'scan;
                }
                Err(error) if is_incomplete(&error) => {
                    return Err(format!("{error}; {rpc_url} returned partial history even in {chunk}-block pages, use another RPC"));
                }
                Err(error) => return Err(error),
            }
        }
    }
}

fn scan_logs(
    rpc: &mut Rpc,
    address: &str,
    from_block: u64,
    to: u64,
    chunk: &mut u64,
) -> Result<Vec<Value>, String> {
    let mut cursor = from_block;
    let mut logs = Vec::new();
    while cursor <= to {
        let end = to.min(cursor.saturating_add(*chunk - 1));
        let filter = json!({
            "address": address,
            "topics": [ALL_TOPICS],
            "fromBlock": format!("0x{cursor:x}"),
            "toBlock": format!("0x{end:x}"),
        });
        match rpc.call("eth_getLogs", json!([filter])) {
            Ok(Value::Array(mut page)) => {
                logs.append(&mut page);
                if end == to {
                    break;
                }
                cursor = end + 1;
            }
            Ok(_) => return Err("eth_getLogs returned a non-array result".into()),
            Err(e) if range_error(&e) && *chunk > 8 => {
                *chunk = (*chunk / 2).max(8);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(logs)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    const SET: &str = "0x1111111111111111111111111111111111111111";

    /// A JSON-RPC endpoint on loopback. `reply` gives the `result` for a method and its
    /// params. The methods asked are recorded in order, so a test can say what an endpoint was
    /// asked and what it never was.
    pub(crate) fn fake_rpc(
        mut reply: impl FnMut(&str, &Value) -> Value + Send + 'static,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&asked);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut buf = vec![0u8; 65536];
                let mut total = 0;
                while total < buf.len() {
                    let n = stream.read(&mut buf[total..]).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    total += n;
                    let text = String::from_utf8_lossy(&buf[..total]);
                    if let Some(idx) = text.find("\r\n\r\n") {
                        let len: usize = text
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if total >= idx + 4 + len {
                            break;
                        }
                    }
                }
                let text = String::from_utf8_lossy(&buf[..total]).to_string();
                let body_start = text.find("\r\n\r\n").map(|i| i + 4).unwrap_or(text.len());
                let request: Value =
                    serde_json::from_str(&text[body_start..]).unwrap_or(Value::Null);
                let Some(method) = request["method"].as_str() else {
                    continue;
                };
                seen.lock().unwrap().push(method.to_string());
                let result = reply(method, &request["params"]);
                let body = json!({"jsonrpc":"2.0","id":request["id"],"result":result}).to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        (url, asked)
    }

    /// An endpoint that answers `eth_chainId` with `chain` and holds an empty set at block 100.
    pub(crate) fn empty_set_on(chain: Value) -> (String, Arc<Mutex<Vec<String>>>) {
        fake_rpc(move |method, _| match method {
            "eth_chainId" => chain.clone(),
            "eth_getBlockByNumber" => json!({"number": "0x64","hash":format!("0x{:064x}",100)}),
            "eth_call" => json!(format!("0x{:064x}", 0)),
            "eth_getLogs" => json!([]),
            _ => Value::Null,
        })
    }

    #[test]
    fn an_endpoint_on_another_chain_is_refused_before_any_block_or_log_read() {
        // A mainnet endpoint offered for a Sepolia set, the reverse, and a development chain.
        for (reported, expected) in [("0x1", 11_155_111), ("0xaa36a7", 1), ("0x7a69", 1)] {
            let (url, asked) = empty_set_on(json!(reported));
            let error =
                fetch_members_on_chain(&url, SET, 10, "finalized", 1, Some(expected)).unwrap_err();
            assert!(is_wrong_chain(&error), "{error}");
            assert!(
                error.contains(&format!("the member set is on chain id {expected}")),
                "{error}"
            );
            assert_eq!(*asked.lock().unwrap(), ["eth_chainId"], "{reported}");
        }
    }

    #[test]
    fn an_endpoint_on_the_named_chain_is_asked_once_and_then_read() {
        let (url, asked) = empty_set_on(json!("0xaa36a7"));
        let set = fetch_members_on_chain(&url, SET, 10, "finalized", 1, Some(11_155_111)).unwrap();
        assert_eq!(set.live_count, 0);
        let asked = asked.lock().unwrap();
        assert_eq!(asked[..2], ["eth_chainId", "eth_getBlockByNumber"]);
        assert!(asked.iter().any(|method| method == "eth_getLogs"));
        assert_eq!(
            asked
                .iter()
                .filter(|method| *method == "eth_chainId")
                .count(),
            1
        );
    }

    #[test]
    fn an_answer_that_is_not_a_chain_id_is_refused_before_any_read() {
        let answers = [
            Value::Null,
            json!(11_155_111),
            json!("11155111"),
            json!("aa36a7"),
            json!("0x"),
            json!("0xzz"),
            json!("0x+aa36a7"),
            json!("0X1"),
            json!("0x1ffffffffffffffff"),
            json!(["0xaa36a7"]),
            json!({"chainId": "0xaa36a7"}),
        ];
        for answer in answers {
            let (url, asked) = empty_set_on(answer.clone());
            let error = fetch_members_on_chain(&url, SET, 10, "finalized", 1, Some(11_155_111))
                .unwrap_err();
            assert!(error.contains("not a chain id"), "{answer}: {error}");
            assert!(!is_wrong_chain(&error), "{answer}: {error}");
            assert_eq!(*asked.lock().unwrap(), ["eth_chainId"], "{answer}");
        }
    }

    #[test]
    fn a_set_with_no_named_chain_is_read_without_the_question() {
        let (url, asked) = empty_set_on(json!("0x1"));
        let set = fetch_members(&url, SET, 10, "finalized", 1).unwrap();
        assert_eq!(set.live_count, 0);
        assert!(!asked
            .lock()
            .unwrap()
            .iter()
            .any(|method| method == "eth_chainId"));
    }
}

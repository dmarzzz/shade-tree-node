//! Membership-set replay shared by every reader: the StakedReputationSet / PaidAccessSet
//! events in append order with zero-in-place removals, matching `lib/root-provider.mjs`.

use std::collections::HashMap;

use num_bigint::BigUint;
use serde::Serialize;
use serde_json::Value;

use crate::tree::{fr_to_dec, parse_fr, MerkleTree, TREE_DEPTH};

pub const REGISTERED: &[&str] = &[
    "0x0dbb6a3ed41d8f3d21e481b86d0e8bbf65a630b7dc4c5ee6c2c1a74561841e6d",
    "0x509c8735bf3647b16c92625a43b5459d0b51845aa0f3ec846f9d24594e7b824b",
    "0x829b3fd9a2105b78eea5138f4d692eb507be107a9b265a9456ea94fb2db9f992",
    "0x9b776d199f09c774f5b205c9bc2ac6f40d508c347aaea919867eeaf06ebef0e9",
];
pub const REMOVED: &[&str] = &[
    "0x971e754215411b0ec07054d759063d876d53872b7d4b37294744e5a776604f37",
    "0x8f2d81dd61a3f7ff90ea7265e45192f03f643615dd2458e287d84aaac222ffe9",
    "0x707cd9719d0c14265b9e456f7add99095401f907e570e5cdd65a92920947c450",
    "0x0a39eb0fcb6a37e10a529e106ae887cbd1721626fa57900170ed0c2437af3797",
    "0xac0c8be2061774c705c517af2a774ab5cb33a2d7fe7054dd4a2728433026029c",
];
// `nextIndex()` and `activeCount()` of StakedReputationSet: the contract's own slot and live
// counters. A reconstruction that disagrees with them was built from an incomplete log
// scan (M7 rehearsal 2026-09-30: a public RPC pool answered a 10 000-block eth_getLogs with an
// EMPTY array from a pruned backend, so the client built a 3-slot tree, presented a root no
// node knew, and every tunnel was refused `gate:wrong-group-root`). PaidAccessSet has no
// `activeCount()`; see `CURRENT_ROOT_SELECTOR`.
pub const NEXT_INDEX_SELECTOR: &str = "0xfc7e9c6f";
pub const ACTIVE_COUNT_SELECTOR: &str = "0x4331ed1f";
// `currentRoot()` of both sets: the depth-20 Poseidon2 root the contract keeps in storage slot 3,
// updated on every append and zero-in-place removal with the same zero value and hash as the
// off-chain tree. PaidAccessSet has no `activeCount()`, so a reader checks its replayed root
// against this word instead (a dropped slash leaves `nextIndex` unchanged but moves the root).
pub const CURRENT_ROOT_SELECTOR: &str = "0xfdab463d";

/// Every membership event topic a reader filters on.
pub const ALL_TOPICS: &[&str] = &[
    REGISTERED[0],
    REGISTERED[1],
    REMOVED[0],
    REMOVED[1],
    REMOVED[2],
    REMOVED[3],
    REGISTERED[2],
    REGISTERED[3],
    REMOVED[4],
];

#[derive(Debug, Clone, Serialize)]
pub struct MembersDocument {
    pub version: u64,
    pub members: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DiscoveredMembers {
    pub document: MembersDocument,
    pub live_count: usize,
    pub root: String,
}

fn hex_number(value: &str) -> Option<BigUint> {
    let hex = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    BigUint::parse_bytes(hex.as_bytes(), 16)
}

fn log_order(log: &Value) -> (BigUint, BigUint) {
    let zero = || BigUint::from(0u8);
    (
        log.get("blockNumber")
            .and_then(Value::as_str)
            .and_then(hex_number)
            .unwrap_or_else(zero),
        log.get("logIndex")
            .and_then(Value::as_str)
            .and_then(hex_number)
            .unwrap_or_else(zero),
    )
}

/// An error whose cause is a partial log scan (a gap in the contract's append-only indices or a
/// disagreement with its counters). The fetcher retries such a scan with smaller pages.
pub fn is_incomplete(error: &str) -> bool {
    error.starts_with("incomplete member log:")
}

pub fn reconstruct(logs: &[Value], rln_identifier: u64) -> Result<DiscoveredMembers, String> {
    replay(logs, rln_identifier, None)
}

#[derive(Clone, Debug, Serialize, serde::Deserialize)]
pub struct MembersCheckpoint {
    pub version: u64,
    pub chain_id: Option<u64>,
    pub contract: String,
    pub rln_identifier: u64,
    pub from_block: u64,
    pub last_block: u64,
    pub block_hash: String,
    pub members: Vec<String>,
    pub live_count: usize,
    pub root: String,
}
impl MembersCheckpoint {
    pub fn next_index(&self) -> u64 {
        self.members.len() as u64
    }
    pub fn active_count(&self) -> u64 {
        self.live_count as u64
    }
    pub fn to_discovered(&self) -> DiscoveredMembers {
        DiscoveredMembers {
            document: MembersDocument {
                version: 2,
                members: self.members.clone(),
            },
            live_count: self.live_count,
            root: self.root.clone(),
        }
    }
    pub fn validate(&self) -> Result<(), String> {
        replay(&[], self.rln_identifier, Some(self)).map(|_| ())
    }
}

/// Replay a disjoint suffix. The caller verifies chain ancestry before advancing.
pub fn apply_logs_incremental(
    base: &MembersCheckpoint,
    logs: &[Value],
    new_last_block: u64,
    new_block_hash: String,
) -> Result<MembersCheckpoint, String> {
    if new_last_block <= base.last_block {
        return Err("checkpoint did not advance".into());
    }
    for log in logs {
        let (height, _) = log_order(log);
        if height <= BigUint::from(base.last_block) || height > BigUint::from(new_last_block) {
            return Err(format!("membership log outside delta at block {height}"));
        }
    }
    let set = replay(logs, base.rln_identifier, Some(base))?;
    Ok(MembersCheckpoint {
        last_block: new_last_block,
        block_hash: new_block_hash,
        members: set.document.members,
        live_count: set.live_count,
        root: set.root,
        ..base.clone()
    })
}

fn build_tree(id: &BigUint, members: &[String]) -> Result<MerkleTree, String> {
    let fields = members
        .iter()
        .map(|m| parse_fr(m).map_err(|e| format!("member set from RPC: {e}")))
        .collect::<Result<Vec<_>, _>>()?;
    MerkleTree::try_new(id, TREE_DEPTH, &fields)
}

fn replay(
    logs: &[Value],
    rln_identifier: u64,
    base: Option<&MembersCheckpoint>,
) -> Result<DiscoveredMembers, String> {
    let id = BigUint::from(rln_identifier);
    let mut members = base.map(|b| b.members.clone()).unwrap_or_default();
    let mut tree = build_tree(&id, &members)?;
    let zero = fr_to_dec(&tree.zero_value());
    let mut live = HashMap::new();
    if let Some(b) = base {
        for (i, m) in members.iter().enumerate() {
            if *m != fr_to_dec(&tree.leaf(i)) || (*m != zero && live.insert(m.clone(), i).is_some())
            {
                return Err("invalid checkpoint leaf".into());
            }
        }
        if b.version != 1
            || b.last_block < b.from_block
            || b.live_count != live.len()
            || b.root != fr_to_dec(&tree.root())
        {
            return Err("invalid member checkpoint".into());
        }
    }
    let mut ordered = logs.to_vec();
    ordered.sort_by_key(log_order);

    for log in &ordered {
        let topics = log
            .get("topics")
            .and_then(Value::as_array)
            .ok_or_else(|| "membership log missing topics".to_string())?;
        let topic0 = topics
            .first()
            .and_then(Value::as_str)
            .ok_or_else(|| "membership log missing topic0".to_string())?
            .to_ascii_lowercase();
        let commitment_hex = topics
            .get(1)
            .and_then(Value::as_str)
            .ok_or_else(|| "membership log missing indexed commitment".to_string())?;
        let commitment = hex_number(commitment_hex)
            .ok_or_else(|| "membership log has invalid commitment".to_string())?
            .to_str_radix(10);
        if REGISTERED.contains(&topic0.as_str()) {
            if live.contains_key(&commitment) {
                continue;
            }
            // MemberRegistered(uint256 indexed commitment, uint64 indexed index, uint256 limit):
            // the contract's slot for this leaf. A register that lands past the next free slot
            // means the scan skipped earlier registrations; appending it would build a tree no
            // node shares.
            if let Some(topic) = topics.get(2) {
                let index = topic
                    .as_str()
                    .and_then(hex_number)
                    .ok_or("invalid registration index")?;
                let expected = BigUint::from(members.len());
                if index != expected {
                    return Err(format!(
                        "incomplete member log: registration of slot {index} arrived with {expected} slots replayed"
                    ));
                }
            }
            if members.len() >= 1usize << TREE_DEPTH || commitment == zero {
                return Err("invalid member slot".into());
            }
            let field = parse_fr(&commitment).map_err(|e| format!("member set from RPC: {e}"))?;
            if base.is_some() {
                tree.insert(field);
            }
            live.insert(commitment.clone(), members.len());
            members.push(commitment);
        } else if REMOVED.contains(&topic0.as_str()) {
            if let Some(index) = live.remove(&commitment) {
                if base.is_some() {
                    tree.remove(index);
                }
                members[index] = zero.clone();
            }
        }
    }
    // Bulk construction avoids walking a full path per historical event.
    if base.is_none() {
        tree = build_tree(&id, &members)?;
    }
    Ok(DiscoveredMembers {
        document: MembersDocument {
            version: 2,
            members,
        },
        live_count: live.len(),
        root: fr_to_dec(&tree.root()),
    })
}

/// Texts that on their own mean "this `eth_getLogs` window is too wide or returns too much".
const RANGE_NEEDLES: [&str; 12] = [
    "block range",
    "range is too",
    "range too",
    "too many results",
    "response size",
    "limit exceeded",
    "query timeout",
    "exceed maximum",
    // QuickNode "limited to a 10,000 blocks range", 1RPC "limited to 0 - 50 blocks range".
    "blocks range",
    // dRPC "ranges over 100 blocks are not supported on free plan".
    "ranges over",
    // Infura and MEV Blocker "query returned more than 10000 results".
    "returned more than",
    // geth and Erigon "query exceeds max results 10000".
    "max results",
];

/// Texts that name a limit without saying what is limited. They count only when the message also
/// talks about a range (Tatum "Requested range is over limit of 100", MEV Blocker "range 49999
/// exceeds limit of 10000"), so "gas exceeds limit of 30000000" or a request quota is not taken
/// for a cap: halving the page would not help there, and the endpoint should fail over.
const RANGE_LIMIT_NEEDLES: [&str; 2] = ["exceeds limit", "over limit"];

/// True when an RPC refused an `eth_getLogs` window for its size; the caller halves the page.
///
/// There is no standard error code for this, so the match is on the provider's text. Every text
/// this has to recognise, and every near miss it has to leave alone, is in
/// `testdata/log-range-errors.json`. The JS twin (`isLogRangeError` in
/// `packages/node/lib/root-provider.mjs`) is tested against the same file, so the two cannot
/// drift on a listed text.
pub fn range_error(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    let has = |needles: &[&str]| needles.iter().any(|needle| lower.contains(needle));
    has(&RANGE_NEEDLES) || (lower.contains("range") && has(&RANGE_LIMIT_NEEDLES))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn log(topic: &str, commitment: u64, block: u64, index: u64) -> Value {
        json!({
            "blockNumber": format!("0x{block:x}"),
            "logIndex": format!("0x{index:x}"),
            "topics": [topic, format!("0x{commitment:064x}")],
        })
    }

    fn log_v4(commitment: u64, index: u64, block: u64) -> Value {
        json!({
            "blockNumber": format!("0x{block:x}"),
            "logIndex": "0x0",
            "topics": [REGISTERED[1], format!("0x{commitment:064x}"), format!("0x{index:064x}")],
        })
    }

    /// `testdata/log-range-errors.json`, the list the JS matcher's selftest reads too.
    const RANGE_VECTORS: &str = include_str!("../../../testdata/log-range-errors.json");

    fn vector_texts(list: &str) -> Vec<String> {
        let doc: Value = serde_json::from_str(RANGE_VECTORS).expect("range vectors are JSON");
        doc[list]
            .as_array()
            .unwrap_or_else(|| panic!("range vectors: {list} is not an array"))
            .iter()
            .map(|entry| {
                entry["text"]
                    .as_str()
                    .unwrap_or_else(|| panic!("range vectors: a {list} entry has no text"))
                    .to_string()
            })
            .collect()
    }

    /// The shapes a provider's text reaches `range_error` in: bare, inside the client's error
    /// line (`crates/shadenet/src/leaves.rs` prints the JSON-RPC error object), and inside the
    /// node's (`crates/shadenet-service/src/rpc.rs` prints the message after the method).
    fn as_seen_by_callers(text: &str) -> [String; 3] {
        [
            text.to_string(),
            format!(
                "eth_getLogs: RPC error {}",
                json!({"code": -32000, "message": text})
            ),
            format!("eth_getLogs: {text}"),
        ]
    }

    #[test]
    fn range_error_matches_every_listed_cap_text() {
        let caps = vector_texts("rangeCap");
        // An emptied or renamed list must fail here, not pass with nothing checked.
        assert!(caps.len() >= 20, "only {} cap texts listed", caps.len());
        let broad = vector_texts("broadByDesign");
        assert!(!broad.is_empty(), "no broad-by-design texts listed");
        for text in caps.iter().chain(broad.iter()) {
            for seen in as_seen_by_callers(text) {
                assert!(range_error(&seen), "not taken for a range cap: {seen}");
            }
        }
        // The five mainnet texts this list was extended for, spelled out so that dropping one
        // from the file is caught as well.
        for text in [
            "ranges over 100 blocks are not supported on free plan",
            "eth_getLogs is limited to 0 - 50 blocks range",
            "Requested range is over limit of 100",
            "range 49999 exceeds limit of 10000",
            "query returned more than 10000 results",
        ] {
            assert!(
                caps.iter().any(|listed| listed.as_str() == text),
                "not listed: {text}"
            );
            assert!(range_error(text), "{text}");
        }
        assert!(
            range_error("RANGE 5 EXCEEDS LIMIT OF 4"),
            "match is case blind"
        );
    }

    #[test]
    fn range_error_leaves_unrelated_errors_alone() {
        let others = vector_texts("notRangeCap");
        assert!(others.len() >= 25, "only {} negatives listed", others.len());
        for text in &others {
            for seen in as_seen_by_callers(text) {
                assert!(!range_error(&seen), "taken for a range cap: {seen}");
            }
        }
        // A limit phrase counts only next to the word "range".
        assert!(!range_error("exceeds limit"));
        assert!(!range_error("over limit"));
        assert!(!range_error("range"));
        assert!(!range_error(""));
    }

    #[test]
    fn a_register_past_the_next_slot_is_an_incomplete_scan() {
        // Slots 0..4 dropped by the RPC: the first log seen claims slot 5.
        let err = reconstruct(&[log_v4(555, 5, 10)], 1).unwrap_err();
        assert!(is_incomplete(&err), "{err}");
        assert!(err.contains("slot 5"), "{err}");
        // A complete scan replays the contract's indices exactly.
        let ok = reconstruct(&[log_v4(111, 0, 1), log_v4(222, 1, 2)], 1).unwrap();
        assert_eq!(
            ok.document.members,
            vec!["111".to_string(), "222".to_string()]
        );
        // A reorg echo (an index already replayed) is tolerated, as before.
        let echo = reconstruct(&[log_v4(111, 0, 1), log_v4(111, 0, 1)], 1).unwrap();
        assert_eq!(echo.document.members.len(), 1);
    }

    #[test]
    fn replay_preserves_append_order_and_zeroes_removals() {
        let logs = vec![
            log(REGISTERED[0], 111, 1, 0),
            log(REMOVED[2], 111, 3, 0),
            log(REGISTERED[1], 222, 2, 0),
            log(REGISTERED[0], 111, 4, 0),
        ];
        let out = reconstruct(&logs, 1).unwrap();
        assert_eq!(out.live_count, 2);
        assert_eq!(out.document.version, 2);
        assert_eq!(out.document.members.len(), 3);
        assert_ne!(out.document.members[0], "0");
        assert_eq!(out.document.members[1], "222");
        assert_eq!(out.document.members[2], "111");
    }
}

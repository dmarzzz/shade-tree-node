//! Incremental reads of a member set.
//!
//! The first read replays the whole event log. When the contract's `nextIndex()` and
//! `currentRoot()` confirm the result it becomes a [`Checkpoint`], and the next read asks for
//! those two words first: if they still match, no log is read; if not, only the logs after the
//! checkpoint are. The root commits to every leaf and `nextIndex` to the number of slots, so the
//! pair identifies the ordered set. Anything that does not add up (a reorganized checkpoint block,
//! a dropped log) ends in a full read, and a set the contract did not confirm is never kept as a
//! checkpoint.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use shadenet_rln::replay::{
    reconstruct_onto, CONTRACT_GROUP_ID, CURRENT_ROOT_SELECTOR, NEXT_INDEX_SELECTOR,
};

use crate::leaves::{self, is_incomplete, reconstruct, DiscoveredMembers, Rpc};

const FILE_VERSION: u64 = 1;

/// What makes two reads reads of the same set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SetId {
    pub(crate) chain_id: Option<u64>,
    /// Lower-case.
    pub(crate) contract: String,
    pub(crate) from_block: u64,
    pub(crate) rln_identifier: u64,
}

impl SetId {
    /// The set's checkpoint file in `dir`, one per set.
    pub(crate) fn path_in(&self, dir: &Path) -> PathBuf {
        let id = format!(
            "{:?}|{}|{}|{}",
            self.chain_id, self.contract, self.from_block, self.rln_identifier
        );
        let digest = <sha2::Sha256 as sha2::Digest>::digest(id.as_bytes());
        dir.join(format!("members-{}.json", &hex::encode(digest)[..16]))
    }
}

/// A member set the contract confirmed at one block.
#[derive(Clone, Debug)]
pub(crate) struct Checkpoint {
    id: SetId,
    block: u64,
    block_hash: String,
    members: Arc<DiscoveredMembers>,
    /// The block of the private file that holds these members, `None` while there is none.
    saved: Option<u64>,
}

/// The file form. The root and the live count are recomputed on load, not stored.
#[derive(Serialize, Deserialize)]
struct CheckpointFile {
    version: u64,
    set: SetId,
    block: u64,
    block_hash: String,
    members: Vec<String>,
}

impl Checkpoint {
    /// Write this checkpoint to `path` unless the file `base` came from or went to will do: it
    /// holds the same members and is less than one log page behind. A failed write is tried again
    /// at the next read.
    pub(crate) fn persist(&mut self, path: &Path, base: Option<&Self>) {
        self.saved = base
            .filter(|base| base.members.document.members == self.members.document.members)
            .and_then(|base| base.saved);
        let current = |saved| self.block.saturating_sub(saved) < leaves::FIRST_CHUNK;
        if self.saved.is_some_and(current) {
            return;
        }
        match self.save(path) {
            Ok(()) => self.saved = Some(self.block),
            Err(error) => tracing::debug!(%error, "member checkpoint not written"),
        }
    }

    /// The checkpoint at `path`, or `None` for a file that is missing, damaged or about another
    /// set. A loaded checkpoint is only a starting point: [`sync`] returns nothing built on it
    /// that the contract has not confirmed. One that others could open counts as not saved, so the
    /// next [`Self::persist`] replaces it.
    pub(crate) fn load(path: &Path, id: &SetId) -> Option<Self> {
        let file: CheckpointFile = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
        if file.version != FILE_VERSION
            || file.set != *id
            || file.block < id.from_block
            || !leaves::is_block_hash(&file.block_hash)
        {
            return None;
        }
        let members = reconstruct_onto(&file.members, &[], id.rln_identifier).ok()?;
        Some(Self {
            id: file.set,
            block: file.block,
            block_hash: file.block_hash.to_ascii_lowercase(),
            members: Arc::new(members),
            saved: is_private(path).then_some(file.block),
        })
    }

    /// Replace the file at `path` (mode 0600, written beside it and renamed).
    pub(crate) fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let body = serde_json::to_string(&CheckpointFile {
            version: FILE_VERSION,
            set: self.id.clone(),
            block: self.block,
            block_hash: self.block_hash.clone(),
            members: self.members.document.members.clone(),
        })
        .map_err(|e| e.to_string())?;
        crate::identity::replace_file(path, &body).map_err(|e| e.to_string())
    }
}

#[cfg(unix)]
fn is_private(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|file| file.permissions().mode() & 0o077 == 0)
}

#[cfg(not(unix))]
fn is_private(_: &Path) -> bool {
    true
}

/// `nextIndex()` and `currentRoot()` at one block hash.
struct ContractState {
    next_index: BigUint,
    root: String,
}

impl ContractState {
    fn confirms(&self, set: &DiscoveredMembers) -> bool {
        self.root == set.root && self.next_index == BigUint::from(set.document.members.len())
    }
}

/// Why the two words could not be read by block hash.
enum Unread {
    /// The contract has no such view, or the endpoint does not take a block hash in `eth_call`.
    Unsupported,
    Failed(String),
}

fn contract_state(rpc: &mut Rpc, address: &str, hash: &str) -> Result<ContractState, Unread> {
    let mut word = |selector: &str| {
        let params = json!([{ "to": address, "data": selector }, { "blockHash": hash }]);
        match rpc.call("eth_call", params) {
            // No data: nothing at the address answers this selector.
            Ok(Value::String(word)) if word == "0x" => Err(Unread::Unsupported),
            // A word has the form of a block hash. Anything else is a broken answer.
            Ok(reply) => reply
                .as_str()
                .filter(|word| leaves::is_block_hash(word))
                .and_then(|word| BigUint::parse_bytes(&word.as_bytes()[2..], 16))
                .ok_or_else(|| {
                    Unread::Failed(format!("eth_call returned {reply}, which is not a word"))
                }),
            Err(error) if is_unsupported(&error) => Err(Unread::Unsupported),
            Err(error) => Err(Unread::Failed(error)),
        }
    };
    Ok(ContractState {
        next_index: word(NEXT_INDEX_SELECTOR)?,
        root: word(CURRENT_ROOT_SELECTOR)?.to_str_radix(10),
    })
}

/// True when an `eth_call` by block hash failed because of its form, or because the contract has
/// no such view. Every other error is a failure, above all one that may mean the endpoint lacks
/// the block: reading by number instead could answer from another block at the same height. So a
/// sign of a missing block anywhere in the error outweighs everything else it says, and only the
/// errors known clients build for a revert or a refused form count (the tests name the sources).
fn is_unsupported(error: &str) -> bool {
    const MISSING_BLOCK: [&str; 11] = [
        "-32001",
        "unknown",
        "not found",
        "notfound",
        "not be found",
        "missing",
        "pruned",
        "not available",
        "unavailable",
        "does not exist",
        "not canonical",
    ];
    /// geth 1.9.5 and Parity 2.5.13, the block-hash object being the second parameter of `eth_call`.
    const REFUSED_FORM: [&str; 2] = [
        "invalid argument 1: hex string without 0x prefix",
        "invalid params: invalid type: map, expected a block number or 'latest', 'earliest' or 'pending'.",
    ];
    let Some(answer) = error
        .strip_prefix("eth_call: RPC error ")
        .and_then(|answer| serde_json::from_str::<Value>(answer).ok())
    else {
        return false;
    };
    let (Some(code), Some(message)) = (answer["code"].as_i64(), answer["message"].as_str()) else {
        return false;
    };
    let text = answer.to_string().to_ascii_lowercase();
    if MISSING_BLOCK.iter().any(|sign| text.contains(sign)) {
        return false;
    }
    let message = message.to_ascii_lowercase();
    match code {
        3 | -32000 => message
            .strip_prefix("execution reverted")
            .is_some_and(|reason| reason.is_empty() || reason.starts_with(':')),
        // OpenEthereum and older Nethermind name the revert only in `data`.
        -32015 => {
            let data = answer["data"].as_str().unwrap_or_default();
            message == "vm execution error." && (data == "revert" || data.starts_with("Reverted "))
        }
        -32602 => answer["data"].is_null() && REFUSED_FORM.contains(&message.as_str()),
        _ => false,
    }
}

/// The member set of `id` at `block_tag`, read from `base` onwards when that is possible, and the
/// checkpoint for the next read. The checkpoint is `None` when the contract could not confirm the
/// set by root; the set was then read whole, by block number, as [`leaves::fetch_members_on_chain`]
/// reads it.
pub(crate) fn sync(
    rpc_url: &str,
    id: &SetId,
    block_tag: &str,
    base: Option<&Checkpoint>,
) -> Result<(Arc<DiscoveredMembers>, Option<Checkpoint>), String> {
    let (mut rpc, address) = leaves::open(rpc_url, &id.contract, id.chain_id)?;
    let rpc = &mut rpc;
    let head = leaves::pinned_head(rpc, block_tag)?;
    if id.from_block > head.number {
        return Ok((Arc::new(reconstruct(&[], id.rln_identifier)?), None));
    }
    let by_hash = head
        .hash
        .as_deref()
        .filter(|_| id.rln_identifier == CONTRACT_GROUP_ID);
    let read = match by_hash {
        Some(hash) => contract_state(rpc, &address, hash).map(|state| (hash, state)),
        None => Err(Unread::Unsupported),
    };
    let (hash, state) = match read {
        Ok(read) => read,
        Err(Unread::Failed(error)) => return Err(error),
        Err(Unread::Unsupported) => {
            tracing::debug!(rpc = %rpc_url, "no root at a block hash; reading the whole member log by block number");
            let set =
                leaves::read_by_number(rpc, &address, id.from_block, &head, id.rln_identifier)?;
            return Ok((Arc::new(set), None));
        }
    };
    let confirmed = |members: Arc<DiscoveredMembers>| {
        let checkpoint = Checkpoint {
            id: id.clone(),
            block: head.number,
            block_hash: hash.to_string(),
            members: Arc::clone(&members),
            saved: None,
        };
        Ok((members, Some(checkpoint)))
    };

    if let Some(base) = base.filter(|base| base.id == *id) {
        if state.confirms(&base.members) {
            return confirmed(Arc::clone(&base.members));
        }
        if base.block < head.number && is_canonical(rpc, base)? {
            let mut chunk = leaves::FIRST_CHUNK;
            let logs = leaves::scan_logs(rpc, &address, base.block + 1, head.number, &mut chunk)?;
            match reconstruct_onto(&base.members.document.members, &logs, id.rln_identifier) {
                Ok(set) if state.confirms(&set) => return confirmed(Arc::new(set)),
                Err(error) if !is_incomplete(&error) => return Err(error),
                // A dropped log, or a base that was wrong: start over from the deployment.
                _ => {
                    tracing::debug!(rpc = %rpc_url, "new member logs do not reach the contract's root; reading the whole log")
                }
            }
        }
    }

    let set = leaves::read_whole_log(
        rpc,
        &address,
        id.from_block,
        head.number,
        id.rln_identifier,
        |rpc, set| {
            if state.confirms(set) {
                return Ok(());
            }
            // Logs are read by number. If that height now holds another block they may be the
            // other block's, and smaller pages would not change that.
            let now = leaves::header(rpc, &head.hex)?.and_then(|now| now.hash);
            if now.as_deref() != Some(hash) {
                return Err(format!(
                    "block {} changed during the member read",
                    head.number
                ));
            }
            Err(format!(
                "incomplete member log: {} slots with root {} replayed from logs, but the contract reports nextIndex {} and currentRoot {} at block {} (the RPC dropped logs)",
                set.document.members.len(),
                set.root,
                state.next_index,
                state.root,
                head.number
            ))
        },
    )?;
    confirmed(Arc::new(set))
}

/// True when the chain still holds the checkpoint's block. A missing block counts as gone.
fn is_canonical(rpc: &mut Rpc, base: &Checkpoint) -> Result<bool, String> {
    let now = leaves::header(rpc, &format!("0x{:x}", base.block))?;
    Ok(now.is_some_and(|now| {
        now.number == base.block && now.hash.as_deref() == Some(base.block_hash.as_str())
    }))
}

#[cfg(test)]
#[path = "member_sync_tests.rs"]
pub(crate) mod tests;

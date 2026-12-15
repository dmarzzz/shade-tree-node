//! The invited member set: `{"members":[leaf,...]}` turned into the depth-20 Poseidon tree
//! root a proof must name (`packages/node/lib/rln.mjs` `loadGroup`). The file is reloaded
//! when it changes on disk.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use ark_bn254::Fr;
use num_bigint::BigUint;
use serde::Deserialize;
use shadenet_rln::tree::{fr_to_dec, parse_fr, MerkleTree};

use crate::error::Error;

const TREE_DEPTH: usize = 20;
const POLL_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Deserialize)]
struct MembersFile {
    members: Vec<String>,
}

struct WorkingTree {
    tree: MerkleTree,
    slots: usize,
    ordered: Vec<Fr>,
}

struct State {
    generation: u64,
    root: String,
    leaves: HashSet<String>,
    modified: Option<SystemTime>,
}

pub struct MemberSet {
    path: PathBuf,
    rln_identifier: BigUint,
    reload: Mutex<WorkingTree>,
    state: RwLock<State>,
}

impl MemberSet {
    pub fn load(path: PathBuf, rln_identifier: BigUint) -> Result<Self, Error> {
        let (ordered, modified) = read(&path)?;
        let tree = MerkleTree::new(&rln_identifier, TREE_DEPTH, &ordered);
        let state = State {
            root: fr_to_dec(&tree.root()),
            leaves: ordered.iter().map(fr_to_dec).collect(),
            generation: 0,
            modified,
        };
        tracing::info!(
            "invited member set: {} leaves from {}",
            state.leaves.len(),
            path.display()
        );
        Ok(Self {
            path,
            rln_identifier,
            reload: Mutex::new(WorkingTree {
                slots: ordered.len(),
                tree,
                ordered,
            }),
            state: RwLock::new(state),
        })
    }

    /// The root a proof may name.
    pub fn root(&self) -> String {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .root
            .clone()
    }

    pub fn has_leaf(&self, leaf: &str) -> bool {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .leaves
            .contains(leaf)
    }

    /// Reload the file whenever its modification time changes.
    pub(crate) async fn watch(self: Arc<Self>) {
        loop {
            tokio::time::sleep(POLL_INTERVAL).await;
            let modified = std::fs::metadata(&self.path)
                .and_then(|m| m.modified())
                .ok();
            let unchanged = {
                let state = self.state.read().unwrap_or_else(|e| e.into_inner());
                modified.is_none() || state.modified == modified
            };
            if unchanged {
                continue;
            }
            if let Err(e) = self.reload_now() {
                tracing::warn!("invited member set not reloaded: {e}");
            }
        }
    }
    pub fn has_root(&self, root: &str) -> bool {
        self.state.read().unwrap_or_else(|e| e.into_inner()).root == root
    }
    pub fn reload_now(&self) -> Result<(), Error> {
        // Read without locks. Retry stale snapshots if another writer published
        // during I/O. Only writers contend for the persistent tree.
        let (mut state, generation, ordered, modified, leaves, rebuild) = loop {
            let generation = self
                .state
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .generation;
            let (ordered, modified) = read(&self.path)?;
            let leaves = ordered.iter().map(fr_to_dec).collect::<HashSet<_>>();
            let lock = self.reload.lock();
            // A panic could have left a path partially updated.
            let rebuild = lock.is_err();
            let guard = lock.unwrap_or_else(|e| e.into_inner());
            if self
                .state
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .generation
                == generation
            {
                break (guard, generation, ordered, modified, leaves, rebuild);
            }
        };
        let old = state.ordered.len();
        let edits = ordered
            .iter()
            .zip(&state.ordered)
            .filter(|(a, b)| a != b)
            .count();
        // Trailing group-zero slots are equivalent to absent children. Reuse
        // them on regrowth, but compact after a large contraction.
        if !rebuild
            && edits + ordered.len().abs_diff(old) <= (ordered.len() / 4).max(1)
            && state.slots <= ordered.len().saturating_mul(2).max(1)
        {
            for i in ordered.len()..old {
                state.tree.remove(i);
            }
            for (i, &leaf) in ordered.iter().enumerate() {
                if i >= state.slots {
                    state.tree.insert(leaf);
                    state.slots += 1;
                } else if i >= old || state.ordered[i] != leaf {
                    state.tree.update(i, leaf);
                }
            }
        } else {
            state.slots = ordered.len();
            state.tree = MerkleTree::new(&self.rln_identifier, TREE_DEPTH, &ordered);
        }
        state.ordered = ordered;
        let count = leaves.len();
        let next = State {
            generation: generation + 1,
            root: fr_to_dec(&state.tree.root()),
            leaves,
            modified,
        };
        let previous = {
            let mut published = self.state.write().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *published, next)
        };
        self.reload.clear_poison();
        drop(state);
        drop(previous);
        tracing::info!("invited member set reloaded: {} leaves", count);
        Ok(())
    }
}
fn read(path: &PathBuf) -> Result<(Vec<Fr>, Option<SystemTime>), Error> {
    let modified = std::fs::metadata(path).and_then(|m| m.modified()).ok();
    let bytes = std::fs::read(path).map_err(|source| Error::ReadFile {
        path: path.clone(),
        source,
    })?;
    let file: MembersFile = serde_json::from_slice(&bytes).map_err(|source| Error::ParseJson {
        path: path.clone(),
        source,
    })?;
    let leaves = file
        .members
        .iter()
        .enumerate()
        .map(|(index, leaf)| {
            parse_fr(leaf).map_err(|e| Error::FileContent {
                path: path.clone(),
                message: format!("members[{index}]: {e}"),
            })
        })
        .collect::<Result<Vec<Fr>, _>>()?;
    if leaves.len() > 1 << TREE_DEPTH {
        return Err(Error::FileContent {
            path: path.clone(),
            message: "members exceed tree capacity".into(),
        });
    }
    Ok((leaves, modified))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_repo_member_file_has_one_root_and_its_leaves() {
        let path = PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../group/members.json"
        ));
        let set = MemberSet::load(path.clone(), BigUint::from(1_u8)).unwrap();
        assert!(!set.root().is_empty());
        let file: MembersFile = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert!(set.has_leaf(&file.members[0]));
        assert!(!set.has_leaf("1"));
    }
}

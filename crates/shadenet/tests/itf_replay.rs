use serde_json::{json, Value};
use std::{collections::BTreeSet, fs, path::Path};

fn trace(name: &str) -> Vec<Value> {
    fn decode(v: &mut Value) {
        match v {
            Value::Object(m) if m.contains_key("#bigint") => {
                *v = json!(m["#bigint"].as_str().unwrap().parse::<i64>().unwrap())
            }
            Value::Object(m) => m.values_mut().for_each(decode),
            Value::Array(a) => a.iter_mut().for_each(decode),
            _ => (),
        }
    }
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../specs/formal/itf/{name}.itf.json"));
    let mut doc: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    decode(&mut doc);
    let states = doc["states"].as_array().unwrap();
    assert_eq!(states.len(), 41);
    states.clone()
}
fn num(v: &Value) -> u64 {
    v.as_u64().unwrap()
}
use shadenet::slot;
struct Scratch(std::path::PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "live")]
fn compare(tree: &shadenet_rln::tree::MerkleTree, chain: &[Value], members: &[u64]) {
    use shadenet_rln::{
        replay::{reconstruct, REGISTERED, REMOVED},
        tree::{fr_to_dec, MerkleTree},
    };
    let logs: Vec<_> = chain.iter().enumerate().map(|(i,b)| {
        let topic = if b["remove"] == true { REMOVED[0] } else { REGISTERED[0] };
        json!({
            "blockNumber": format!("0x{:x}", i + 1),
            "logIndex": "0x0",
            "transactionIndex": "0x0",
            "topics": [topic, format!("0x{:064x}", num(&b["leaf"])), format!("0x{:064x}", num(&b["index"]))]
        })
    }).collect();
    let full = reconstruct(&logs, 1).unwrap();
    let leaves: Vec<_> = members
        .iter()
        .map(|&x| if x == 0 { tree.zero_value() } else { x.into() })
        .collect();
    let cold = MerkleTree::new(&1u64.into(), 20, &leaves);
    assert_eq!(tree.root(), cold.root());
    assert_eq!(fr_to_dec(&tree.root()), full.root);
    assert_eq!(full.live_count, members.iter().filter(|&&x| x != 0).count());
    assert_eq!(full.document.members.len(), members.len());
    for (i, &leaf) in leaves.iter().enumerate() {
        assert_eq!(tree.leaf(i), leaf);
        assert_eq!(full.document.members[i], fr_to_dec(&leaf));
    }
}

struct FailSave<'a>(&'a Path);

impl slot::SlotStore for FailSave<'_> {
    fn read(&self) -> Result<Option<Vec<u8>>, slot::Error> {
        match fs::read(self.0) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(slot::Error::Unavailable(e.to_string())),
        }
    }

    fn replace(&mut self, _: &[u8]) -> Result<(), slot::Error> {
        Err(slot::Error::Unavailable("injected save failure".into()))
    }
}

#[cfg(unix)]
fn fail_locked_save(path: &Path, epoch: u64, before: Option<&[u8]>) {
    use std::io::ErrorKind::NotFound;

    let dir = path.parent().unwrap();
    // TEMP_ID starts at zero and is shared by both tests. Even in parallel,
    // three replays of 40 transitions use at most two IDs per transition
    // (failed save plus retry), so block every possible create_new target.
    let pid = std::process::id();
    let blockers = (0..3 * 40 * 2).map(|id| dir.join(format!(".{pid}-{id}.slot-state.tmp")));
    for temp in blockers.clone() {
        fs::File::create_new(temp).unwrap();
    }
    assert!(matches!(
        slot::allocate(path, epoch, 3),
        Err(slot::Error::Unavailable(msg)) if msg.contains("cannot create temporary state")
    ));
    match before {
        Some(bytes) => assert_eq!(fs::read(path).unwrap(), bytes),
        None => assert_eq!(fs::symlink_metadata(path).unwrap_err().kind(), NotFound),
    }
    let fence = path.with_extension("lock");
    assert_eq!(fs::symlink_metadata(fence).unwrap_err().kind(), NotFound);
    // The guard persists, but the failed writer must no longer hold it.
    let guard = fs::File::open(path.with_extension("lock.guard")).unwrap();
    guard.try_lock().unwrap();
    for temp in blockers {
        fs::remove_file(temp).unwrap();
    }
    for entry in fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name();
        assert!(
            !name.as_encoded_bytes().ends_with(b".slot-state.tmp"),
            "leftover {name:?}"
        );
    }
}

fn replay(states: &[Value], hits: &mut BTreeSet<String>) {
    let dir = std::env::temp_dir().join(format!(
        "slot-itf-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    fs::create_dir(&dir).unwrap();
    let scratch = Scratch(dir);
    let path = scratch.0.join("cursor");
    let mut disk = json!({"epoch":0,"nextSlot":0});
    let mut burns = vec![];
    let mut chain: Vec<Value> = vec![];
    let mut members: Vec<u64> = vec![];
    let mut height = 0usize;
    let mut anchor = 0;
    let mut serial = 0;
    #[cfg(feature = "live")]
    let empty = || shadenet_rln::tree::MerkleTree::new(&1u64.into(), 20, &[]);
    #[cfg(feature = "live")]
    let mut tree = empty();
    for (step, s) in states.iter().enumerate() {
        let e = &s["event"];
        let op = e["op"].as_str().unwrap();
        let result = e["result"].as_str().unwrap();
        assert_eq!(op == "init", step == 0);
        assert_eq!(s["previous"], disk);
        let mut slot_id = json!(-1);
        let mut rollback = false;
        match op {
            "init" => (),
            "reserve" => {
                let epoch = num(&e["epoch"]);
                let saved = num(&disk["epoch"]);
                let before = fs::read(&path).ok();
                let peek = slot::peek(&path, epoch);
                if result == "CrashBeforeSave" {
                    let next = peek.unwrap();
                    assert_eq!(epoch, saved);
                    assert!(next < 3);
                    assert!(matches!(
                        slot::allocate_with(&mut FailSave(&path), epoch, 3),
                        Err(slot::Error::Unavailable(msg)) if msg == "injected save failure"
                    ));
                    assert_eq!(fs::read(&path).ok(), before);
                    #[cfg(unix)]
                    fail_locked_save(&path, epoch, before.as_deref());
                    // Retry on a copy so the trace cursor stays unadvanced.
                    let retry = scratch.0.join("retry");
                    if let Some(bytes) = &before {
                        fs::write(&retry, bytes).unwrap();
                    }
                    assert_eq!(slot::allocate(&retry, epoch, 3).unwrap(), next);
                    fs::remove_file(retry).unwrap();
                } else {
                    match slot::allocate(&path, epoch, 3) {
                        Ok(id) => {
                            assert!(matches!(result, "Allocated" | "CrashAfterSave"));
                            assert_eq!(id, peek.unwrap());
                            assert!(id < 3);
                            slot_id = json!(id);
                            disk = json!({"epoch":epoch,"nextSlot":id+1});
                            assert!(!burns.contains(&(epoch * 3 + id)));
                            burns.push(epoch * 3 + id);
                        }
                        Err(slot::Error::EpochRollback {
                            saved: old,
                            current,
                        }) => {
                            assert_eq!(result, "EpochRollback");
                            assert!(matches!(
                                peek,
                                Err(slot::Error::EpochRollback { saved: s, current: c })
                                    if (s, c) == (saved, epoch)
                            ));
                            assert_eq!((old, current), (saved, epoch));
                            assert!(saved > epoch)
                        }
                        Err(slot::Error::Exhausted { epoch: old, limit }) => {
                            assert_eq!(result, "Exhausted");
                            assert_eq!((old, limit, peek.unwrap()), (epoch, 3, 3))
                        }
                        Err(err) => panic!("{err}"),
                    }
                }
                if slot_id == -1 {
                    assert_eq!(fs::read(&path).ok(), before)
                }
                hits.insert(result.into());
            }
            "register" | "remove" => {
                serial += 1;
                let keep = num(&e["keep"]) as usize;
                assert!(keep <= chain.len());
                chain.truncate(keep);
                let block = s["chain"][keep].clone();
                assert_eq!(block["remove"], op == "remove");
                assert_eq!(block["hash"], serial);
                chain.push(block);
                rollback =
                    height > 0 && chain.get(height - 1).map(|b| num(&b["hash"])) != Some(anchor);
                if rollback {
                    hits.insert("rollback".into());
                    members.clear();
                    height = 0;
                    #[cfg(feature = "live")]
                    {
                        tree = empty();
                    }
                }
                for b in &chain[height..] {
                    let i = num(&b["index"]) as usize;
                    let leaf = num(&b["leaf"]);
                    assert_ne!(leaf, 0);
                    if b["remove"] == true {
                        assert_eq!(members[i], leaf);
                        members[i] = 0;
                        #[cfg(feature = "live")]
                        tree.remove(i);
                    } else {
                        assert_eq!(i, members.len());
                        assert_eq!(b["leaf"], b["hash"]);
                        members.push(leaf);
                        #[cfg(feature = "live")]
                        assert_eq!(tree.insert(leaf.into()), i);
                    }
                    height += 1;
                    anchor = num(&b["hash"]);
                }
                #[cfg(feature = "live")]
                compare(&tree, &chain, &members);
                hits.insert(op.into());
            }
            _ => panic!("{op}"),
        }
        if op != "reserve" {
            assert_eq!(result, "ok")
        }
        assert_eq!(slot_id, e["slot"], "slot at state {step}");
        assert_eq!(e["rollback"], rollback);
        assert_eq!(s["disk"], disk);
        assert_eq!(
            slot::peek(&path, num(&disk["epoch"])).unwrap(),
            num(&disk["nextSlot"])
        );
        assert_eq!(s["burns"], json!(burns));
        assert_eq!(s["serial"], serial);
        assert_eq!(s["chain"], json!(chain));
        assert_eq!(
            s["checkpoint"],
            json!({"lastBlock":height,"blockHash":anchor,"members":members,"nextIndex":members.len(),"activeCount":members.iter().filter(|&&x|x!=0).count()})
        );
    }
}
#[test]
fn client_traces() {
    let mut hits = BTreeSet::new();
    for seed in [42, 1337] {
        replay(&trace(&format!("client_slot_sync-{seed}")), &mut hits)
    }
    for w in [
        "Allocated",
        "CrashBeforeSave",
        "CrashAfterSave",
        "EpochRollback",
        "Exhausted",
        "register",
        "remove",
        "rollback",
    ] {
        assert!(hits.contains(w), "missing {w}")
    }
}
#[test]
#[should_panic(expected = "slot at state")]
fn rejects_wrong_burn() {
    let mut states = trace("client_slot_sync-42");
    states
        .iter_mut()
        .find(|s| s["event"]["result"] == "Allocated")
        .unwrap()["event"]["slot"] = json!(99);
    replay(&states, &mut BTreeSet::new())
}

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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::remove_dir_all(&self.0).unwrap()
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
// chmod would prevent mkdir of the lock itself. Force create_new to collide
// inside Unix save instead, including under root. Cover every possible TEMP_ID
// in this test binary (two 41-state traces plus the negative control and retries).
#[cfg(unix)]
fn fail_save(path: &Path, epoch: u64, next: u64) {
    let dir = path.parent().unwrap();
    let pid = std::process::id();
    let blockers: Vec<_> = (0..256)
        .map(|id| {
            let p = dir.join(format!(".{pid}-{id}-{}.slot-state.tmp", next + 1));
            fs::File::create_new(&p).unwrap();
            p
        })
        .collect();
    let err = slot::allocate(path, epoch, 3).unwrap_err();
    assert!(
        matches!(err,slot::Error::Unavailable(ref msg) if msg.contains("cannot create temporary state")),
        "{err}"
    );
    // save cleans up the one name it tried. Remove only our remaining fixtures.
    let mut removed = 0;
    for p in blockers {
        if p.try_exists().unwrap() {
            fs::remove_file(p).unwrap();
        } else {
            removed += 1;
        }
    }
    assert_eq!(removed, 1);
    assert!(fs::read_dir(dir).unwrap().all(|f| !f
        .unwrap()
        .file_name()
        .to_string_lossy()
        .ends_with(".slot-state.tmp")));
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
                let next = slot::peek(&path, epoch).unwrap();
                if result == "CrashBeforeSave" {
                    assert_eq!(epoch, saved);
                    assert!(next < 3);
                    #[cfg(unix)]
                    fail_save(&path, epoch, next);
                    // Other platforms use different publication mechanisms. On all
                    // platforms verify retry on a copy, leaving the trace unadvanced.
                    assert_eq!(fs::read(&path).ok(), before);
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
                            assert_eq!(id, next);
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
                            assert_eq!((old, current), (saved, epoch));
                            assert!(saved > epoch)
                        }
                        Err(slot::Error::Exhausted { epoch: old, limit }) => {
                            assert_eq!(result, "Exhausted");
                            assert_eq!((old, limit, next), (epoch, 3, 3))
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

use shadenet_node::det::*;
use std::{collections::HashMap, fs, path::Path, sync::Arc, time::Duration};
fn open(p: &Path, c: &Arc<ManualClock>) -> SpentSet {
    SpentSet::new_with_clock(1, Duration::from_millis(50), Some(p.into()), c.clone()).unwrap()
}
fn share(x: u8) -> Share {
    Share {
        x: x.to_string(),
        y: "7".into(),
    }
}
#[test]
fn differential() {
    for seed in 1..=200u64 {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("spent");
        let c = Arc::new(ManualClock::new(5000));
        let mut set = open(&p, &c);
        let mut live = HashMap::<String, (u8, u64, bool)>::new();
        let mut saved = live.clone();
        let mut r = seed;
        for step in 0..80 {
            r = r.wrapping_mul(6364136223846793005).wrapping_add(1);
            let n = ((r >> 40) % 5).to_string();
            let now = c.now_ms();
            match r >> 60 {
                0..=8 => {
                    let x = 1 + ((r >> 32) % 2) as u8;
                    let expected = match live.get_mut(&n) {
                        None => {
                            live.insert(n.clone(), (x, now, false));
                            Admission::First
                        }
                        Some((_, _, true)) => Admission::Refused("rate-slashed"),
                        Some((first, _, slash)) if *first != x => {
                            *slash = true;
                            Admission::OverSpend {
                                first: share(*first),
                                second: share(x),
                            }
                        }
                        Some((_, at, _)) if now <= *at + 50 => Admission::Replay,
                        _ => Admission::Refused("replayed-envelope"),
                    };
                    assert_eq!(
                        set.admit(&n, share(x), None),
                        expected,
                        "seed {seed} step {step}"
                    );
                }
                9 | 10 => c.advance_ms(r % 1500),
                11 => c.set_wall_ms(r % 12000),
                12..=14 => {
                    live.retain(|_, v| v.1 + 2000 >= now);
                    saved = live.clone();
                    if r >> 60 == 12 {
                        set.compact().unwrap()
                    } else {
                        set.flush_checked().unwrap()
                    }
                }
                _ => {
                    drop(set);
                    set = open(&p, &c);
                    live = saved.clone();
                    live.retain(|_, v| v.1 + 2000 >= now);
                }
            }
            for i in 0..5 {
                let k = i.to_string();
                assert_eq!(
                    set.is_known(&k),
                    live.contains_key(&k),
                    "seed {seed} step {step}"
                );
            }
        }
    }
}
#[test]
fn recovery_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("spent");
    let w = dir.path().join("spent.wal");
    let c = Arc::new(ManualClock::new(100));
    fs::write(&p,br#"{"version":1,"entries":[{"n":"9","xs":["1"],"first":{"x":"1","y":"7"},"slashed":false,"at":100}],"envs":[["9|1|",100]]}"#).unwrap();
    let s = open(&p, &c);
    assert!(!w.exists());
    assert_eq!(s.admit("9", share(1), None), Admission::Replay);
    s.admit("1", share(1), None);
    s.admit("1", share(2), None);
    s.admit("2", share(1), None);
    s.flush_checked().unwrap();
    drop(s);
    let good = fs::read(&w).unwrap();
    let verify = || {
        let s = open(&p, &c);
        assert!(s.is_known("9"));
        assert_eq!(
            s.admit("1", share(1), None),
            Admission::Refused("rate-slashed")
        );
        assert_eq!(s.admit("2", share(1), None), Admission::Replay);
        assert_eq!(fs::read(&w).unwrap(), good);
    };
    fs::write(dir.path().join(".spent-orphan.tmp"), b"{").unwrap();
    verify();
    let mut next = good.split_inclusive(|b| *b == 10).next().unwrap().to_vec();
    let len = next.len();
    next[len - 2] ^= 1;
    for tail in [&next[..3], &next[..len - 1], &next[..], &[0; 16]] {
        fs::write(&w, [good.as_slice(), tail].concat()).unwrap();
        verify();
    }
    for i in [len - 1, len + 5] {
        let mut bad = good.clone();
        bad[i] ^= 1;
        fs::write(&w, bad).unwrap();
        assert!(
            SpentSet::new_with_clock(1, Duration::ZERO, Some(p.clone()), c.clone())
                .err()
                .unwrap()
                .contains("interior WAL")
        );
    }
    fs::write(&w, &good).unwrap();
    open(&p, &c).compact().unwrap();
    assert!(fs::read(&w).unwrap().is_empty());
    fs::write(&w, &good).unwrap();
    verify();
}
#[test]
#[ignore = "manual release measurement"]
fn timing() {
    for n in [1000, 10000] {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("spent");
        let s = open(&p, &Arc::new(ManualClock::new(100)));
        for i in 1..=n {
            s.admit(&i.to_string(), share(1), None);
        }
        let start = std::time::Instant::now();
        s.flush_checked().unwrap();
        let wal = start.elapsed();
        let start = std::time::Instant::now();
        s.compact().unwrap();
        println!("{n} WAL {wal:?} snapshot {:?}", start.elapsed());
    }
}
#[test]
fn a_restored_strict_prefix_of_the_old_journal_is_skipped() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("spent");
    let w = d.path().join("spent.wal");
    let c = Arc::new(ManualClock::new(100));
    let s = open(&p, &c);
    for n in ["1", "2", "3"] {
        s.admit(n, share(1), None);
        s.flush_checked().unwrap();
    }
    let old = fs::read(&w).unwrap();
    s.admit("2", share(2), None);
    s.compact().unwrap();
    drop(s);
    let frames: Vec<&[u8]> = old.split_inclusive(|b| *b == 10).collect();
    assert_eq!(frames.len(), 3);
    for keep in 1..frames.len() {
        // A backup restore brings back only the first frames of the pre-compaction journal.
        fs::write(&w, frames[..keep].concat()).unwrap();
        let s = open(&p, &c);
        for n in ["1", "2", "3"] {
            assert!(s.is_known(n), "keep {keep}");
        }
        assert_eq!(
            s.admit("2", share(1), None),
            Admission::Refused("rate-slashed"),
            "the stale prefix does not undo the snapshot's slash"
        );
        s.admit("4", share(1), None);
        s.flush_checked().unwrap();
        drop(s);
        let s = open(&p, &c);
        assert!(s.is_known("4"), "appends after the stale prefix replay");
        assert_eq!(
            s.admit("2", share(1), None),
            Admission::Refused("rate-slashed")
        );
        drop(s);
        open(&p, &c).compact().unwrap();
        let s = open(&p, &c);
        assert!(s.is_known("4"));
        assert!(fs::read(&w).unwrap().is_empty());
    }
}
#[test]
fn failed_append_retains_the_batch() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("spent");
    let w = d.path().join("spent.wal");
    let c = Arc::new(ManualClock::new(100));
    let s = open(&p, &c);
    s.admit("1", share(1), None);
    fs::create_dir(&w).unwrap();
    assert!(s.flush_checked().is_err());
    fs::remove_dir(&w).unwrap();
    s.admit("1", share(2), None);
    s.flush_checked().unwrap();
    drop(s);
    assert_eq!(
        open(&p, &c).admit("1", share(1), None),
        Admission::Refused("rate-slashed")
    );
}

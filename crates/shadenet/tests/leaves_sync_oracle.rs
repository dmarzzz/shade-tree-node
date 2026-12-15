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
        let log = json!({"blockNumber":format!("0x{n:x}"),"logIndex":format!("0x{:x}",self.logs.len()),"topics":[topic,format!("0x{id:x}"),format!("0x{:x}",self.slots)]});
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
                let n = if p[0] == "latest" {
                    self.hashes.len()
                } else {
                    number(&p[0]) as usize
                };
                json!({"number":format!("0x{n:x}"),"hash":format!("0x{:064x}",self.hashes[n-1])})
            }
            "eth_call" if !self.counters => json!("0x"),
            "eth_call" => json!(format!(
                "0x{:064x}",
                if p[0]["data"] == NEXT_INDEX_SELECTOR {
                    self.slots
                } else {
                    self.live
                }
            )),
            "eth_getLogs" => {
                let a = number(&p[0]["fromBlock"]);
                let b = number(&p[0]["toBlock"]);
                self.starts.push(a);
                if self.prune.is_some_and(|width| b - a + 1 > width) {
                    return json!([]);
                }
                json!(self
                    .logs
                    .iter()
                    .rev()
                    .filter(|l| (a..=b).contains(&number(&l["blockNumber"])))
                    .collect::<Vec<_>>())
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
            let result = chain.lock().unwrap().reply(&q);
            let body = json!({"id":q["id"],"jsonrpc":"2.0","result":result}).to_string();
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
        let counters = seed % 2 == 1;
        *state.lock().unwrap() = Chain {
            counters,
            ..Default::default()
        };
        for step in 0..8 {
            let mut c = state.lock().unwrap();
            let old = c.hashes.len() as u64;
            c.starts.clear();
            let h = rand();
            match step {
                0 => {
                    c.hashes.push(h);
                    c.event(id, true)
                }
                1 => {}
                2 => c.hashes.extend(vec![h; (rand() % 4 + 1) as usize]),
                3 => {
                    c.hashes.push(h);
                    c.event(id + 1, true);
                    c.event(id, false)
                }
                4 => {
                    *c.hashes.last_mut().unwrap() = h;
                    c.logs.truncate(2);
                    c.slots = 1;
                    c.live = 1;
                    c.event(id + 2, true)
                }
                5 => {
                    c.hashes.fill(h);
                    c.hashes.push(rand());
                    c.logs.clear();
                    c.slots = 0;
                    c.live = 0;
                    c.event(id + 3, true)
                }
                6 => {
                    c.hashes.truncate(1);
                    c.logs.clear();
                    c.slots = 0;
                    c.live = 0
                }
                _ => {
                    c.hashes.push(h);
                    c.event(id + 4, true)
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
            match step {
                1 => assert!(c.starts.is_empty()),
                2 if counters => assert!(c.starts.is_empty()),
                2 | 3 | 7 => assert_eq!(c.starts, [old + 1]),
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
    assert_eq!(fetch().unwrap().live_count, 2);
    fs::remove_file(path).unwrap();
}

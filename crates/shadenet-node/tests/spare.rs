//! The spare-bandwidth mode on the running binary: the wire refusal while paused, a feed that
//! goes quiet, busy and quiet again under a live tunnel, and the monthly cap.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use shadenet_rln::prover::{build_envelope, EnvelopeInput};
use shadenet_rln::tree::{fr_to_dec, parse_fr, rate_commitment};

const SECRET: &str = "111";
const LIMIT: u64 = 8;
const EPOCH_SECONDS: u64 = 120;
const PAUSED: &str = "{\"ok\":false,\"err\":\"upstream:relay-paused\"}\n";
/// Passes the version gate and the egress policy and stops at the missing proof, so the answer
/// says whether the pause let it through.
const PROBE_OPEN: &str = "{\"ok\":false,\"err\":\"gate:no-proof\"}\n";

fn leaf() -> String {
    fr_to_dec(&rate_commitment(parse_fr(SECRET).unwrap(), LIMIT))
}

fn now() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
}

fn envelope(target: &str) -> Value {
    let nonce = "00112233445566778899aabbccddeeff";
    let built = build_envelope(&EnvelopeInput {
        identity_secret: SECRET.into(),
        member_leaf: leaf(),
        members: vec![leaf()],
        target: target.into(),
        nonce: nonce.into(),
        signal: None,
        epoch: now().as_secs() / EPOCH_SECONDS,
        rln_identifier: "1".into(),
        user_message_limit: LIMIT,
        message_id: 0,
        circuits_dir: None,
    })
    .expect("prove");
    json!({
        "v": 4,
        "artifact": shadenet_rln::artifacts::verify_embedded().unwrap().artifact_id,
        "proof": {
            "snarkProof": { "proof": built.proof, "publicSignals": built.public_signals },
            "epoch": built.epoch,
            "rlnIdentifier": built.rln_identifier,
        },
        "nullifier": built.nullifier,
        "externalNullifier": built.external_nullifier,
        "share": { "x": built.share_x, "y": built.share_y },
        "target": built.target,
        "nonce": built.nonce,
    })
}

/// Echoes everything until the peer closes, and counts the bytes that reached it.
fn echo() -> (String, Arc<AtomicU64>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap().to_string();
    let received = Arc::new(AtomicU64::new(0));
    let total = Arc::clone(&received);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let total = Arc::clone(&total);
            std::thread::spawn(move || {
                let mut buf = [0_u8; 4096];
                while let Ok(n @ 1..) = stream.read(&mut buf) {
                    total.fetch_add(n as u64, Ordering::SeqCst);
                    if stream.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    (target, received)
}

struct Node {
    child: Child,
    port: u16,
}

impl Node {
    fn spawn(dir: &Path, target: &str, env: &[(&str, &str)]) -> Self {
        let members = dir.join("members.json");
        std::fs::write(&members, json!({"members": [leaf()]}).to_string()).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_shadenet-node"))
            .env_remove("SHADENET_LOG")
            .env("SHADE_TREE_GATEWAY_PORT", "0")
            .env("SHADE_TREE_LOG_FORMAT", "text")
            .env("SHADE_TREE_MEMBERS_FILE", &members)
            .env("SHADE_TREE_EGRESS_ALLOW", target)
            .env("SHADE_TREE_ALLOW_PRIVATE_TARGETS", "1")
            .env("SHADE_TREE_EPOCH_SECONDS", EPOCH_SECONDS.to_string())
            .env("SHADE_TREE_SPARE", "on")
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn shadenet-node");
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let port = loop {
            let line = lines
                .next()
                .expect("node exited before announcing its port")
                .expect("read stderr");
            if let Some(rest) = line.split("gateway up on 127.0.0.1:").nth(1) {
                break rest.trim().parse().expect("port");
            }
        };
        std::thread::spawn(move || {
            for line in lines.map_while(Result::ok) {
                eprintln!("[node:{port}] {line}");
            }
        });
        Self { child, port }
    }

    fn open(&self, envelope: &Value) -> (String, BufReader<TcpStream>) {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        stream
            .write_all(format!("{envelope}\n").as_bytes())
            .expect("write");
        let mut reader = BufReader::new(stream);
        let mut ack = String::new();
        reader.read_line(&mut ack).expect("read ack");
        (ack, reader)
    }

    fn probe(&self, target: &str) -> String {
        self.open(&json!({"v": 4, "target": target})).0
    }

    /// Poll until the probe answers `want`; returns how long that took.
    fn wait_for(&self, target: &str, want: &str) -> Duration {
        let started = Instant::now();
        while self.probe(target) != want {
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "never answered {want}"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
        started.elapsed()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn round_trip(stream: &mut BufReader<TcpStream>, bytes: &[u8]) {
    stream.get_mut().write_all(bytes).expect("write");
    let mut back = vec![0_u8; bytes.len()];
    stream.read_exact(&mut back).expect("the tunnel is alive");
    assert_eq!(back, bytes);
}

/// A router hook: rewrites the feed every second with a WAN counter moving at `rate`.
struct Feed {
    rate: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}

impl Feed {
    fn start(path: PathBuf) -> Self {
        let rate = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (r, s) = (Arc::clone(&rate), Arc::clone(&stop));
        std::thread::spawn(move || {
            let (mut total, mut last) = (1_000_000.0, now());
            while !s.load(Ordering::Relaxed) {
                let at = now();
                total += r.load(Ordering::Relaxed) as f64 * (at - last).as_secs_f64();
                last = at;
                let text = json!({"ts": at.as_secs_f64(), "rxBytes": total as u64, "txBytes": 0});
                let temp = path.with_extension("tmp");
                if std::fs::write(&temp, text.to_string()).is_ok() {
                    let _ = std::fs::rename(&temp, &path);
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        });
        Self { rate, stop }
    }
}

impl Drop for Feed {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[test]
fn without_a_signal_or_hours_every_kind_of_new_work_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let node = Node::spawn(dir.path(), "*:443", &[]);
    assert_eq!(node.probe("example.com:443"), PAUSED);
    assert_eq!(node.open(&json!({"v": 4, "session": {}})).0, PAUSED);
    // the version gate still answers first
    assert!(node
        .open(&json!({"v": 9}))
        .0
        .contains("unsupported-version"));
}

#[test]
fn quiet_busy_quiet_keeps_the_open_tunnel() {
    let dir = tempfile::tempdir().unwrap();
    let (target, _) = echo();
    let path = dir.path().join("wan.json");
    let feed = Feed::start(path.clone());
    let signal = format!("file:{}", path.display());
    let node = Node::spawn(
        dir.path(),
        &target,
        &[
            ("SHADE_TREE_SPARE_SIGNAL", &signal),
            ("SHADE_TREE_SPARE_QUIET_BELOW", "10k"),
            ("SHADE_TREE_SPARE_BUSY_ABOVE", "100k"),
            ("SHADE_TREE_SPARE_QUIET_SECONDS", "10"),
        ],
    );
    assert_eq!(node.probe(&target), PAUSED, "nothing is known at start");
    node.wait_for(&target, PROBE_OPEN);
    let (ack, mut tunnel) = node.open(&envelope(&target));
    assert_eq!(ack, "{\"ok\":true}\n");
    round_trip(&mut tunnel, b"while quiet");

    feed.rate.store(5_000_000, Ordering::Relaxed);
    node.wait_for(&target, PAUSED);
    round_trip(&mut tunnel, b"while paused");

    feed.rate.store(0, Ordering::Relaxed);
    let cooldown = node.wait_for(&target, PROBE_OPEN);
    assert!(
        cooldown >= Duration::from_secs(9),
        "resumed in {cooldown:?}"
    );
    round_trip(&mut tunnel, b"after the cooldown");
}

#[test]
fn the_monthly_cap_closes_open_tunnels_and_refuses_the_next() {
    let dir = tempfile::tempdir().unwrap();
    let (target, received) = echo();
    let usage = dir.path().join("usage.json");
    // 10 kB of line left: the echo of 1 kB (2 kB relayed, 4.4 kB of line) fits, the next 8 kB
    // do not. The month is one the clock never passes, so the count cannot start over when the
    // test runs across the end of a real one.
    const CAP: u64 = 1_000_000_000;
    const LEFT: u64 = 10_000;
    std::fs::write(
        &usage,
        json!({"schema": "shadenet-spare-usage-v1", "month": "9999-12", "lineBytes": CAP - LEFT})
            .to_string(),
    )
    .unwrap();
    let node = Node::spawn(
        dir.path(),
        &target,
        &[
            ("SHADE_TREE_SPARE_HOURS", "00:00-24:00"),
            ("SHADE_TREE_SPARE_MONTHLY_GB", "1"),
            ("SHADE_TREE_SPARE_STATE_FILE", usage.to_str().unwrap()),
        ],
    );
    let (ack, mut tunnel) = node.open(&envelope(&target));
    assert_eq!(ack, "{\"ok\":true}\n", "quiet hours admit without a signal");
    round_trip(&mut tunnel, &[7_u8; 1000]);
    tunnel.get_mut().write_all(&[8_u8; 8000]).unwrap();
    let mut rest = Vec::new();
    // an orderly end or a reset; a tunnel left open would run into the read timeout
    if let Err(e) = tunnel.read_to_end(&mut rest) {
        assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset, "{e}");
    }
    assert_eq!(node.probe(&target), PAUSED);
    let relayed = received.load(Ordering::SeqCst) + 1000 + rest.len() as u64;
    assert!(relayed >= 2000, "the first echo went through");
    assert!(
        relayed * 22 <= LEFT * 10,
        "{relayed} payload bytes passed the cap"
    );
    let saved: Value = serde_json::from_slice(&std::fs::read(&usage).unwrap()).unwrap();
    assert_eq!(
        saved["lineBytes"], CAP,
        "reserved on disk up to the cap, not past it"
    );
}

#[test]
fn a_bad_setting_stops_startup() {
    let output = Command::new(env!("CARGO_BIN_EXE_shadenet-node"))
        .env(
            "SHADE_TREE_MEMBERS_FILE",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../group/members.json"),
        )
        .env("SHADE_TREE_SPARE", "on")
        .env("SHADE_TREE_SPARE_QUIET_BELOW", "quietish")
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("spare_quiet_below"));
}

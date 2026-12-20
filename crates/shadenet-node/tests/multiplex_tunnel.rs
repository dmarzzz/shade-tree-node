//! Concurrent admission and aggregate slot accounting through the node binary.
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use shadenet_proto::session::{
    build_ticket_book, encode_ticket_secret, session_signal, TicketBook,
};
use shadenet_proto::{ed25519_public_key, pubkey_to_onion};
use shadenet_rln::prover::{build_envelope, BuiltEnvelope, EnvelopeInput};
use shadenet_rln::tree::{fr_to_dec, parse_fr, rate_commitment};

const SECRET: &str = "111";
const LIMIT: u64 = 8;
const EPOCH_SECONDS: u64 = 120;
const SEED: [u8; 32] = [9_u8; 32];

fn leaf() -> String {
    fr_to_dec(&rate_commitment(parse_fr(SECRET).unwrap(), LIMIT))
}

fn onion() -> String {
    pubkey_to_onion(&ed25519_public_key(&SEED))
}

fn epoch_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / EPOCH_SECONDS
}

fn artifact_id() -> String {
    shadenet_rln::artifacts::verify_embedded()
        .expect("embedded artifacts match the lock")
        .artifact_id
}

struct Session {
    secrets: Vec<[u8; 32]>,
    book: TicketBook,
    nonce: String,
    class: &'static str,
    proof: BuiltEnvelope,
}

fn open_session(class: &'static str, slot: u64, tag: u8, epoch: u64) -> Session {
    let secrets: Vec<[u8; 32]> = (1..=6_u8).map(|i| [i.wrapping_mul(tag); 32]).collect();
    let book = build_ticket_book(&secrets).unwrap();
    let nonce = format!("{:032x}", u128::from(tag) * 7919);
    let signal = session_signal(&onion(), class, &nonce, &book.ticket_book_digest).unwrap();
    let proof = build_envelope(&EnvelopeInput {
        identity_secret: SECRET.into(),
        member_leaf: leaf(),
        members: vec![leaf()],
        target: "unused:443".into(),
        nonce: nonce.clone(),
        signal: Some(signal),
        epoch,
        rln_identifier: "1".into(),
        user_message_limit: LIMIT,
        message_id: slot,
        circuits_dir: None,
    })
    .expect("prove");
    Session {
        secrets,
        book,
        nonce,
        class,
        proof,
    }
}

fn init_envelope(session: &Session) -> Value {
    let built = &session.proof;
    json!({
        "v": 4,
        "artifact": artifact_id(),
        "proof": {
            "snarkProof": { "proof": built.proof, "publicSignals": built.public_signals },
            "epoch": built.epoch,
            "rlnIdentifier": built.rln_identifier,
        },
        "nullifier": built.nullifier,
        "externalNullifier": built.external_nullifier,
        "share": { "x": built.share_x, "y": built.share_y },
        "session": {
            "v": 1,
            "class": session.class,
            "gateway": onion(),
            "nonce": session.nonce,
            "ticketCommitments": session.book.commitments,
            "ticketBookDigest": session.book.ticket_book_digest,
        },
    })
}

fn ticket_envelope(session: &Session, index: usize, target: &str, request_nonce: &str) -> Value {
    json!({
        "v": 4,
        "ticket": {
            "v": 1,
            "book": session.book.ticket_book_digest,
            "i": index,
            "t": encode_ticket_secret(&session.secrets[index]),
            "n": request_nonce,
        },
        "target": target,
    })
}

struct Node {
    child: Child,
    port: u16,
    dir: PathBuf,
}

impl Node {
    fn spawn(sink: std::net::SocketAddr, env: &[(&str, &str)]) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "shadenet-node-session-{}-{}",
            std::process::id(),
            sink.port()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let members = dir.join("members.json");
        std::fs::write(&members, json!({"members": [leaf()]}).to_string()).unwrap();
        let identity = dir.join("identity.local.json");
        std::fs::write(
            &identity,
            json!({
                "label": "test",
                "onion": onion(),
                "pub": hex::encode(ed25519_public_key(&SEED)),
                "seed": hex::encode(SEED),
            })
            .to_string(),
        )
        .unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_shadenet-node"));
        command
            .env_remove("SHADENET_LOG")
            .env("SHADE_TREE_GATEWAY_PORT", "0")
            .env("SHADE_TREE_LOG_FORMAT", "text")
            .env("SHADE_TREE_LOG_LEVEL", "debug")
            .env("SHADE_TREE_MEMBERS_FILE", &members)
            .env("SHADE_TREE_EGRESS_ALLOW", sink.to_string())
            .env("SHADE_TREE_ALLOW_PRIVATE_TARGETS", "1")
            .env("SHADE_TREE_EPOCH_SECONDS", EPOCH_SECONDS.to_string())
            .env("SHADE_TREE_SESSION_TICKETS", "1")
            .env("SHADE_TREE_GW_IDENTITY", &identity)
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = command.spawn().expect("spawn shadenet-node");
        let stderr = child.stderr.take().expect("stderr is piped");
        let mut lines = BufReader::new(stderr).lines();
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
        Self { child, port, dir }
    }

    fn open(&self, envelope: &Value, early: &[u8]) -> (String, BufReader<TcpStream>) {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut bytes = serde_json::to_vec(envelope).unwrap();
        bytes.push(b'\n');
        bytes.extend_from_slice(early);
        stream.write_all(&bytes).expect("write");
        let mut reader = BufReader::new(stream);
        let mut ack = String::new();
        reader.read_line(&mut ack).expect("read ack");
        (ack, reader)
    }

    fn ack(&self, envelope: &Value) -> String {
        self.open(envelope, b"").0
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn setup(limit: &str, idle_ms: &str) -> (TcpListener, Node, Session) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let node = Node::spawn(
        listener.local_addr().unwrap(),
        &[
            ("SHADE_TREE_TUNNEL_MAX_PAYLOAD_BYTES", limit),
            ("SHADE_TREE_TUNNEL_IDLE_TIMEOUT_MS", idle_ms),
        ],
    );
    let session = open_session("research-v2", 0, 7, epoch_now());
    assert!(node
        .ack(&init_envelope(&session))
        .starts_with("{\"ok\":true"));
    (listener, node, session)
}

fn accept(listener: &TcpListener) -> TcpStream {
    // A successful ticket ack means the node already connected to this listener.
    listener.set_nonblocking(true).unwrap();
    let stream = listener.accept().unwrap().0;
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
}

#[test]
fn four_streams_spend_one_combined_allowance() {
    let (listener, node, session) = setup("17", "10000");
    let target = listener.local_addr().unwrap().to_string();
    let ticket = |i| ticket_envelope(&session, i, &target, "0123456789abcdef0123456789abcdef");
    let mut streams = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..4)
            .map(|i| {
                let envelope = ticket(i);
                let node = &node;
                scope.spawn(move || node.open(&envelope, b""))
            })
            .collect();
        workers
            .into_iter()
            .map(|w| {
                let (ack, stream) = w.join().unwrap();
                assert_eq!(ack, "{\"ok\":true}\n");
                stream
            })
            .collect::<Vec<_>>()
    });
    let mut peers: Vec<_> = (0..4).map(|_| accept(&listener)).collect();
    // Confirm delivery on every stream before crossing the boundary, independent of accept order.
    for stream in &mut streams {
        stream.get_mut().write_all(b"ping").unwrap();
    }
    for peer in &mut peers {
        let mut buf = [0; 4];
        peer.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
    }
    peers[0].write_all(b"reply").unwrap();
    let mut reply = Vec::new();
    for mut stream in streams {
        stream.read_to_end(&mut reply).unwrap();
    }
    assert_eq!(reply, b"r");
    assert!(!node.ack(&ticket(4)).starts_with("{\"ok\":true"));
}

#[test]
fn simultaneous_duplicates_admit_once() {
    let (listener, node, session) = setup("4096", "30000");
    let target = listener.local_addr().unwrap().to_string();
    let ticket = |i| ticket_envelope(&session, i, &target, "0123456789abcdef0123456789abcdef");
    let barrier = std::sync::Barrier::new(8);
    let envelope = ticket(0);
    let mut winners = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    node.open(&envelope, b"")
                })
            })
            .collect();
        workers
            .into_iter()
            .filter_map(|worker| {
                let (ack, stream) = worker.join().unwrap();
                if ack == "{\"ok\":true}\n" {
                    Some(stream)
                } else {
                    assert!(
                        ack.contains("ticket-inflight") || ack.contains("ticket-spent"),
                        "{ack}"
                    );
                    None
                }
            })
            .collect::<Vec<_>>()
    });
    assert_eq!(winners.len(), 1);
    let mut peer = accept(&listener);
    winners[0].get_mut().write_all(b"a").unwrap();
    let mut byte = [0];
    peer.read_exact(&mut byte).unwrap();
    winners[0]
        .get_mut()
        .shutdown(std::net::Shutdown::Write)
        .unwrap();
    assert_eq!(peer.read(&mut byte).unwrap(), 0);
}

#[test]
fn fin_releases_a_full_book_slot() {
    check_release(false);
}

#[test]
fn reset_releases_a_full_book_slot() {
    check_release(true);
}

fn check_release(reset: bool) {
    let (listener, node, session) = setup("4096", "30000");
    let target = listener.local_addr().unwrap().to_string();
    let ticket = |i| ticket_envelope(&session, i, &target, "0123456789abcdef0123456789abcdef");
    let started = std::time::Instant::now();
    let mut held = Vec::new();
    for i in 0..4 {
        let (ack, stream) = node.open(&ticket(i), b"x");
        assert_eq!(ack, "{\"ok\":true}\n");
        let mut peer = accept(&listener);
        peer.read_exact(&mut [0]).unwrap();
        held.push((stream, peer));
    }
    let refusal: Value = serde_json::from_str(&node.ack(&ticket(4))).unwrap();
    assert_eq!(refusal["err"], "session-streams");
    let (mut stream, peer) = held.pop().unwrap();
    if reset {
        peer.set_nonblocking(true).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let peer = tokio::net::TcpStream::from_std(peer).unwrap();
            peer.set_zero_linger().unwrap();
        });
    } else {
        peer.shutdown(std::net::Shutdown::Write).unwrap();
    }
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    // Socket EOF can precede the final pump join. Allow only that brief
    // scheduling race, never a wait for the idle timeout.
    let closed = std::time::Instant::now();
    loop {
        let ack: Value = serde_json::from_str(&node.ack(&ticket(4))).unwrap();
        assert!(closed.elapsed() < Duration::from_millis(500), "{ack}");
        if ack["ok"] == true {
            break;
        }
        assert_eq!(ack["err"], "session-streams");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn silent_destination_times_out() {
    let (listener, node, session) = setup("4096", "1000");
    let target = listener.local_addr().unwrap().to_string();
    let ticket = |i| ticket_envelope(&session, i, &target, "0123456789abcdef0123456789abcdef");
    let mut byte = [0];
    let (ack, mut stream) = node.open(&ticket(3), b"y");
    assert_eq!(ack, "{\"ok\":true}\n");
    let mut peer = accept(&listener);
    peer.read_exact(&mut byte).unwrap();
    assert_eq!(stream.read(&mut byte).unwrap(), 0);
    assert_eq!(peer.read(&mut byte).unwrap(), 0);
    assert_eq!(node.ack(&ticket(4)), "{\"ok\":true}\n");
}

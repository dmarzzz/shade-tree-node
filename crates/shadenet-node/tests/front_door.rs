//! The `shadenet-node` front door, every command short of `run` (which needs a real Tor),
//! driven as a child process against a temp state directory, a file record and a stub JSON-RPC
//! server. Mirrors `packages/node/bin/shadenet-node.selftest.mjs`.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::Value;

const STAGING: &str = include_str!("../../../network/sepolia-staging/deployment.json");
const PRODUCTION: &str = include_str!("../../../network/sepolia/deployment.json");

struct Work {
    dir: PathBuf,
    state: PathBuf,
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn work() -> Work {
    let dir = std::env::temp_dir().join(format!("shadenet-front-door-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    Work {
        state: dir.join("state"),
        dir,
    }
}

struct Run {
    code: i32,
    out: String,
    err: String,
}

fn cli(state: &Path, args: &[&str], env: &[(&str, &str)]) -> Run {
    let output = Command::new(env!("CARGO_BIN_EXE_shadenet-node"))
        .args(args)
        .env_remove("SHADENET_LOG")
        .env("SHADENET_STATE", state)
        .env("SHADENET_RECORD", "")
        .env("SHADENET_SETS", "")
        .env("SHADE_TREE_LOG_FORMAT", "text")
        .envs(env.iter().copied())
        .output()
        .expect("run shadenet-node");
    Run {
        code: output.status.code().unwrap_or(-1),
        out: String::from_utf8_lossy(&output.stdout).to_string(),
        err: String::from_utf8_lossy(&output.stderr).to_string(),
    }
}

/// A stub JSON-RPC server: `answer` maps a method to the reply member (`"result":...` or
/// `"error":...`), and every request is counted.
fn stub(answer: fn(&str) -> String) -> (String, Arc<AtomicUsize>) {
    rpc_stub(move |request| answer(request["method"].as_str().unwrap_or("")))
}

fn rpc_stub(answer: impl Fn(&Value) -> String + Send + 'static) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let mut raw = Vec::new();
            let mut chunk = [0_u8; 4096];
            loop {
                let n = match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                raw.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&raw);
                if let Some(head_end) = text.find("\r\n\r\n") {
                    let length: usize = text
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if raw.len() >= head_end + 4 + length {
                        break;
                    }
                }
            }
            seen.fetch_add(1, Ordering::Relaxed);
            let text = String::from_utf8_lossy(&raw);
            let body = text.split("\r\n\r\n").nth(1).unwrap_or("{}");
            let request: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let reply = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},{}}}",
                request["id"],
                answer(&request)
            );
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
                    reply.len()
                )
                .as_bytes(),
            );
        }
    });
    (format!("http://127.0.0.1:{port}"), hits)
}

/// An operator's own Sepolia node: chain id 11155111, a fixed head, the `finalized` tag and
/// `eth_getProof` at that block.
fn own_node(method: &str) -> String {
    match method {
        "eth_chainId" => "\"result\":\"0xaa36a7\"".into(),
        "eth_blockNumber" => "\"result\":\"0xb44f00\"".into(),
        "eth_getBlockByNumber" => "\"result\":{\"number\":\"0xb44ec0\"}".into(),
        "eth_getProof" => r#""result":{"storageProof":[{"key":"0x3","proof":["0xc0"]}]}"#.into(),
        _ => "\"result\":null".into(),
    }
}

/// A public pool: no `finalized` block, and proofs only near the head.
fn shallow_node(method: &str) -> String {
    match method {
        "eth_chainId" => "\"result\":\"0xaa36a7\"".into(),
        "eth_blockNumber" => "\"result\":\"0xb44f00\"".into(),
        "eth_getBlockByNumber" => "\"result\":{\"number\":\"0xb44ec0\"}".into(),
        _ => "\"error\":{\"code\":-32000,\"message\":\"SENTINEL_PROVIDER: maximum proof window\"}"
            .into(),
    }
}

fn findings_text(report: &Value) -> String {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            format!(
                "{} {}",
                f["level"].as_str().unwrap(),
                f["what"].as_str().unwrap()
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_front_door_commands_behave_like_the_javascript_ones() {
    let work = work();
    let state = &work.state;
    let rpc_url = stub(own_node).0;
    let staging: Value = serde_json::from_str(STAGING).unwrap();
    let production: Value = serde_json::from_str(PRODUCTION).unwrap();
    let mut record = staging.clone();
    record["admission"]["roots"]["staked"]["rpcUrls"] = serde_json::json!([rpc_url]);
    record["admission"]["roots"]["staked"]["rpcUrl"] = Value::String(rpc_url.clone());
    let record_path = work.dir.join("record.json");
    std::fs::write(&record_path, record.to_string()).unwrap();
    let mut retired = record.clone();
    retired["status"] = Value::String("retired".into());
    let retired_path = work.dir.join("retired.json");
    std::fs::write(&retired_path, retired.to_string()).unwrap();
    let record_arg = record_path.display().to_string();

    // help lists every knob
    let help = cli(state, &["help"], &[]);
    assert_eq!(help.code, 0);
    for knob in [
        "SHADENET_RECORD",
        "SHADENET_SETS",
        "SHADENET_OPERATOR_SIG",
        "SHADENET_POW",
        "SHADENET_PROFILE",
        "SHADENET_CONNS",
        "SHADENET_SESSIONS",
        "SHADENET_BANDWIDTH",
        "SHADENET_EGRESS_JITTER_MS",
        "SHADENET_DENY_FILE",
        "SHADENET_CANARY",
    ] {
        assert!(help.out.contains(knob), "{knob} missing from help");
    }

    // run without a record refuses with the one-line reason, exit 2
    let run = cli(state, &["run"], &[]);
    assert_eq!(run.code, 2, "{}", run.err);
    assert!(run.err.contains("set SHADENET_RECORD"), "{}", run.err);

    // identity mints once and is stable
    let identity = cli(state, &["identity"], &[]);
    assert_eq!(identity.code, 0, "{}", identity.err);
    let id: Value = serde_json::from_str(&identity.out).unwrap();
    let onion = id["onion"].as_str().unwrap().to_string();
    assert_eq!(onion.len(), 62);
    assert!(onion.ends_with(".onion"));
    assert!(state.join("hs-gateway/identity.local.json").exists());
    let again: Value = serde_json::from_str(&cli(state, &["identity"], &[]).out).unwrap();
    assert_eq!(again["onion"], onion, "identity is reused, never re-minted");

    // authorize signs the onion where the key lives; the signature recovers the operator
    let key_file = work.dir.join("operator.key");
    std::fs::write(
        &key_file,
        "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let authorized = cli(
        state,
        &[
            "authorize",
            "--onion",
            &onion,
            "--key-file",
            &key_file.display().to_string(),
        ],
        &[],
    );
    assert_eq!(authorized.code, 0, "{}", authorized.err);
    let auth: Value = serde_json::from_str(&authorized.out).unwrap();
    let operator = auth["SHADENET_OPERATOR"].as_str().unwrap().to_string();
    let sig = auth["SHADENET_OPERATOR_SIG"].as_str().unwrap().to_string();
    assert_eq!(operator, "0x70997970C51812dc3A010C7d01b50e0d17dc79C8");
    assert!(shadenet_proto::verify_operator_sig(&onion, &operator, &sig));
    assert_eq!(
        cli(state, &["authorize"], &[]).code,
        2,
        "authorize needs --onion and --key-file"
    );

    // check: the operator pair is verified against the minted onion; the stub RPC answers;
    // the derived env is printed with secrets redacted
    let sets = format!(
        "{}@{}",
        production["admission"]["roots"]["staked"]["contract"]
            .as_str()
            .unwrap(),
        production["admission"]["roots"]["staked"]["deployBlock"]
    );
    let check = cli(
        state,
        &["check", "--json"],
        &[
            ("SHADENET_RECORD", &record_arg),
            ("SHADENET_OPERATOR", &operator),
            ("SHADENET_OPERATOR_SIG", &sig),
            ("SHADENET_SETS", &sets),
        ],
    );
    let report: Value = serde_json::from_str(&check.out)
        .unwrap_or_else(|e| panic!("{e}: {} / {}", check.out, check.err));
    let text = findings_text(&report);
    assert!(text.contains("ok record sepolia-staging"), "{text}");
    assert!(
        text.contains(&format!("ok rpc {rpc_url}: chain 11155111, head 11816704")),
        "{text}"
    );
    assert!(text.contains("ok operator 0x7099"), "{text}");
    assert!(text.contains("authorised this onion"), "{text}");
    assert!(text.contains("ok proof artifact rln-"), "{text}");
    assert!(text.contains("GiB free"), "{text}");
    let failed = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["level"] == "fail");
    assert_eq!(report["ok"], !failed);
    assert_eq!(check.code, if failed { 1 } else { 0 });
    assert_eq!(
        report["env"]["SHADE_TREE_GROUP_CONTRACT"],
        format!(
            "{},{}",
            staging["admission"]["roots"]["staked"]["contract"]
                .as_str()
                .unwrap(),
            production["admission"]["roots"]["staked"]["contract"]
                .as_str()
                .unwrap()
        ),
        "sets: the record's set first, then the extra one"
    );
    assert_eq!(report["env"]["SHADE_TREE_RPC_URL"], rpc_url);
    assert!(
        report["env"]["SHADE_TREE_GW_OPERATOR_SIG"]
            .as_str()
            .unwrap()
            .ends_with('…'),
        "secrets are redacted in the report"
    );
    assert_eq!(report["knobs"]["operator_sig"], "…");
    // a wrong signature is a FAIL finding
    let bad_sig = format!("0x{}", "11".repeat(65));
    let bad = cli(
        state,
        &["check", "--json"],
        &[
            ("SHADENET_RECORD", &record_arg),
            ("SHADENET_OPERATOR", &operator),
            ("SHADENET_OPERATOR_SIG", &bad_sig),
        ],
    );
    let bad: Value = serde_json::from_str(&bad.out).unwrap();
    assert!(findings_text(&bad).contains("fail operator_sig does not recover"));

    // node.toml is read from the state dir; env beats it; the plan prints the mapped knob
    std::fs::write(
        state.join("node.toml"),
        "[node]\nweight = 42\nregion = \"eu\"\n",
    )
    .unwrap();
    let toml = cli(
        state,
        &["check", "--json"],
        &[("SHADENET_RECORD", &record_arg), ("SHADENET_WEIGHT", "7")],
    );
    let toml: Value = serde_json::from_str(&toml.out).unwrap();
    assert_eq!(toml["env"]["SHADE_TREE_GW_WEIGHT"], "7");
    assert_eq!(toml["env"]["SHADE_TREE_GATEWAY_REGION"], "eu");
    assert!(findings_text(&toml).contains("node.toml read from"));
    std::fs::remove_file(state.join("node.toml")).unwrap();

    // the home profile presets the knobs the operator left alone; an explicit knob still wins
    let home = cli(
        state,
        &["check", "--json"],
        &[
            ("SHADENET_RECORD", &record_arg),
            ("SHADENET_PROFILE", "home"),
            ("SHADENET_WEIGHT", "25"),
        ],
    );
    let home: Value = serde_json::from_str(&home.out).unwrap();
    assert_eq!(home["knobs"]["profile"], "home");
    assert_eq!(home["env"]["SHADE_TREE_GW_WEIGHT"], "25");
    assert_eq!(home["env"]["SHADE_TREE_MAX_CONNS"], "32");
    assert_eq!(home["env"]["SHADE_TREE_SESSION_MAX"], "4");
    assert_eq!(
        home["env"]["SHADE_TREE_BANDWIDTH_BYTES_PER_SECOND"],
        "2097152"
    );
    assert_eq!(home["env"]["SHADE_TREE_CANARY"], "1");
    let plain = cli(
        state,
        &["check", "--json"],
        &[("SHADENET_RECORD", &record_arg)],
    );
    let plain: Value = serde_json::from_str(&plain.out).unwrap();
    assert!(plain["env"].get("SHADE_TREE_MAX_CONNS").is_none());
    let human = cli(
        state,
        &["check"],
        &[
            ("SHADENET_RECORD", &record_arg),
            ("SHADENET_PROFILE", "home"),
        ],
    );
    assert!(human.out.contains("(profile home)"), "{}", human.out);

    // the human report names the plan and says ready or not
    let human = cli(state, &["check"], &[("SHADENET_RECORD", &record_arg)]);
    assert!(human.out.contains("would run (cwd"), "{}", human.out);
    assert!(
        human.out.contains("result: ready to run") || human.out.contains("result: not ready"),
        "{}",
        human.out
    );

    // a retired record is refused as not joinable
    let retired = cli(
        state,
        &["check"],
        &[("SHADENET_RECORD", &retired_path.display().to_string())],
    );
    assert_eq!(retired.code, 1);
    assert!(retired.out.contains("not joinable"), "{}", retired.out);
    assert!(
        retired.out.contains("only live or staging"),
        "{}",
        retired.out
    );

    // a bad knob is a FAIL finding, not a crash
    let bad_knob = cli(
        state,
        &["check", "--json"],
        &[("SHADENET_RECORD", &record_arg), ("SHADENET_WEIGHT", "0")],
    );
    assert_eq!(bad_knob.code, 1);
    let bad_knob: Value = serde_json::from_str(&bad_knob.out).unwrap();
    assert!(findings_text(&bad_knob).contains("fail config: weight"));

    // status with nothing running: not running, exit 1 under --quiet
    assert_eq!(cli(state, &["status", "--quiet"], &[]).code, 1);
    let status: Value = serde_json::from_str(&cli(state, &["status"], &[]).out).unwrap();
    assert_eq!(status["running"], false);
    std::fs::write(
        state.join("status.json"),
        serde_json::json!({"stateDir": state, "onion": "x.onion", "pids": {}, "stoppedAt": "2026-10-01T00:00:00Z"}).to_string(),
    )
    .unwrap();
    assert_eq!(
        cli(state, &["status", "--quiet"], &[]).code,
        1,
        "a stopped node is not running"
    );

    // retire with nothing to retire says so
    let retire = cli(state, &["retire"], &[]);
    assert_eq!(retire.code, 1);
    assert!(retire.err.contains("nothing to retire"), "{}", retire.err);

    // unknown command
    let unknown = cli(state, &["frobnicate"], &[]);
    assert_eq!(unknown.code, 2);
    assert!(unknown.err.contains("SHADENET_RECORD"), "{}", unknown.err);
}

/// Issue #478 (MN1): an operator who points the node at their own Ethereum node must have
/// `check` test that endpoint, since it is the one the node will read through. The record's
/// public list is not in use then and is never dialed.
#[test]
fn check_probes_the_rpc_in_use_not_the_records_list() {
    let dir = std::env::temp_dir().join(format!("shadenet-check-rpc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let state = dir.join("state");
    let (record_rpc, record_hits) = stub(own_node);
    let (own_rpc, own_hits) = stub(own_node);
    let mut record: Value = serde_json::from_str(STAGING).unwrap();
    record["admission"]["roots"]["staked"]["rpcUrls"] = serde_json::json!([record_rpc]);
    record["admission"]["roots"]["staked"]["rpcUrl"] = Value::String(record_rpc.clone());
    let record_path = dir.join("record.json");
    std::fs::write(&record_path, record.to_string()).unwrap();
    let record_arg = record_path.display().to_string();
    let check = |env: &[(&str, &str)]| -> (Value, String) {
        let mut all = vec![("SHADENET_RECORD", record_arg.as_str())];
        all.extend_from_slice(env);
        let run = cli(&state, &["check", "--json"], &all);
        let report: Value = serde_json::from_str(&run.out)
            .unwrap_or_else(|e| panic!("{e}: {} / {}", run.out, run.err));
        let text = findings_text(&report);
        (report, text)
    };

    // either spelling of the override: only the operator's endpoint is dialed and reported
    for name in ["SHADENET_RPC_URL", "SHADE_TREE_RPC_URL"] {
        record_hits.store(0, Ordering::Relaxed);
        own_hits.store(0, Ordering::Relaxed);
        let (report, text) = check(&[(name, &own_rpc)]);
        assert_eq!(
            record_hits.load(Ordering::Relaxed),
            0,
            "{name}: the record's RPC is not in use and must not be dialed\n{text}"
        );
        assert!(own_hits.load(Ordering::Relaxed) > 0, "{name}: {text}");
        assert!(
            text.contains(&format!(
                "ok rpc {own_rpc}: chain 11155111, head 11816704, finalized 11816640"
            )),
            "{name}: {text}"
        );
        assert!(
            text.contains(&format!("ok rpc: 1 endpoint from {name} ")),
            "{name}: {text}"
        );
        assert!(!text.contains(&record_rpc), "{name}: {text}");
        assert_eq!(report["env"][name], own_rpc);
    }

    for url in [&own_rpc, &stub(shallow_node).0] {
        let auth = format!(
            "{}/SENTINEL_PATH?q=SENTINEL_QUERY",
            url.replace("http://", "http://test:SENTINEL_PASS@")
        );
        for args in [vec!["check"], vec!["check", "--json"]] {
            let run = cli(
                &state,
                &args,
                &[
                    ("SHADENET_RECORD", &record_arg),
                    ("SHADENET_RPC_URL", &auth),
                    ("SHADE_TREE_ROOT_PROVIDER", "light"),
                ],
            );
            assert!(!format!("{}{}", run.out, run.err).contains("SENTINEL"));
            assert!(run.out.contains(url));
            assert_eq!(run.out.contains("serves eth_getProof"), url == &own_rpc);
        }
    }
    // no override: the record's list is what the node uses, so it is what check probes
    record_hits.store(0, Ordering::Relaxed);
    let (_, text) = check(&[]);
    assert!(
        text.contains(&format!(
            "ok rpc {record_rpc}: chain 11155111, head 11816704, finalized 11816640"
        )),
        "{text}"
    );
    assert!(record_hits.load(Ordering::Relaxed) > 0);

    // a list is probed entry by entry, in the order the node fails over
    let down = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port())
    };
    record_hits.store(0, Ordering::Relaxed);
    let list = format!("{down}, {own_rpc}");
    let (report, text) = check(&[("SHADENET_RPC_URL", &list)]);
    assert!(text.contains(&format!("warn rpc {down}: ")), "{text}");
    assert!(text.contains(&format!("ok rpc {own_rpc}: chain")), "{text}");
    assert!(
        text.contains("ok rpc: 2 endpoints from SHADENET_RPC_URL "),
        "{text}"
    );
    assert!(!text.contains("fail no usable RPC"), "{text}");
    assert_eq!(
        report["env"]["SHADENET_RPC_URL"],
        format!("{down},{own_rpc}")
    );

    // the operator's endpoint down is a FAIL even while the record's public list answers
    let (report, text) = check(&[("SHADENET_RPC_URL", &down)]);
    assert!(
        text.contains("fail no usable RPC in SHADENET_RPC_URL"),
        "{text}"
    );
    assert_eq!(report["ok"], false);
    assert_eq!(record_hits.load(Ordering::Relaxed), 0, "{text}");

    for raw in [
        "",
        ",",
        "ftp://RPC_SENTINEL",
        "http:///missing-host",
        "http://localhost/#fragment",
    ] {
        let (report, _) = check(&[("SHADE_TREE_RPC_URL", raw)]);
        assert_eq!(report["ok"], false);
        assert_eq!(record_hits.load(Ordering::Relaxed), 0);
    }
    let malformed = stub(|method| {
        if method == "eth_blockNumber" {
            r#""result":"0x00""#.into()
        } else {
            own_node(method)
        }
    })
    .0;
    let empty = stub(|method| {
        if method == "eth_getProof" {
            r#""result":{"storageProof":[]}"#.into()
        } else {
            own_node(method)
        }
    })
    .0;
    let null = stub(|method| {
        if method == "eth_getProof" {
            r#""result":{"storageProof":null}"#.into()
        } else {
            own_node(method)
        }
    })
    .0;
    let (_, text) = check(&[
        (
            "SHADENET_RPC_URL",
            &format!("{malformed},{empty},{null},{own_rpc}"),
        ),
        ("SHADE_TREE_ROOT_PROVIDER", "light"),
    ]);
    for bad in [malformed, empty, null] {
        assert!(text.contains(&format!("warn rpc {bad}:")));
    }
    assert!(text.contains(&format!("ok rpc {own_rpc}: serves eth_getProof")));
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = requests.clone();
    let (bound, _) = rpc_stub(move |request| {
        let method = request["method"].as_str().unwrap();
        if method == "eth_getProof" {
            seen.lock().unwrap().push(request["params"].clone());
        }
        own_node(method)
    });
    let a = format!("0x{}", "ab".repeat(20));
    let b = format!("0x{}", "cd".repeat(20));
    check(&[
        ("SHADENET_RPC_URL", &bound),
        ("SHADE_TREE_ROOT_PROVIDER", "light"),
        ("SHADENET_GROUP_CONTRACT", &format!("{a},{b}")),
        ("SHADENET_CONFIRMATIONS", "6"),
    ]);
    let slot = format!("0x{:064x}", 3);
    assert_eq!(
        *requests.lock().unwrap(),
        vec![
            serde_json::json!([a, [slot], "0xb44efa"]),
            serde_json::json!([b, [slot], "0xb44efa"])
        ]
    );
    // the light root provider needs eth_getProof at the finalized block
    let (_, text) = check(&[
        ("SHADENET_RPC_URL", &own_rpc),
        ("SHADE_TREE_ROOT_PROVIDER", "light"),
    ]);
    assert!(
        text.contains(&format!(
            "ok rpc {own_rpc}: serves eth_getProof at finalized block 11816640"
        )),
        "{text}"
    );
    let (shallow, _) = stub(shallow_node);
    let (_, text) = check(&[
        ("SHADENET_RPC_URL", &shallow),
        ("SHADE_TREE_ROOT_PROVIDER", "light"),
    ]);
    assert!(
        text.contains(&format!(
            "warn rpc {shallow}: no eth_getProof at finalized block 11816640"
        )) && text.contains("provider error")
            && text.contains("fail no usable RPC in SHADENET_RPC_URL"),
        "{text}"
    );
    // a node that reads head minus N never asks for the finalized tag
    let (no_finalized, _) = stub(|method| match method {
        "eth_chainId" => "\"result\":\"0xaa36a7\"".into(),
        "eth_blockNumber" => "\"result\":\"0xb44f00\"".into(),
        _ => "\"result\":null".into(),
    });
    let (_, text) = check(&[("SHADENET_RPC_URL", &no_finalized)]);
    assert!(
        text.contains(&format!("warn rpc {no_finalized}: no `finalized` block"))
            && text.contains("fail no usable RPC in SHADENET_RPC_URL"),
        "{text}"
    );
    let (_, text) = check(&[
        ("SHADENET_RPC_URL", &no_finalized),
        ("SHADE_TREE_CONFIRMATIONS", "6"),
    ]);
    assert!(
        text.contains(&format!(
            "ok rpc {no_finalized}: chain 11155111, head 11816704"
        )) && !text.contains("finalized"),
        "{text}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

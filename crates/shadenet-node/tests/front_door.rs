//! The `shadenet-node` front door, every command short of `run` (which needs a real Tor),
//! driven as a child process against a temp state directory, a file record and a stub JSON-RPC
//! server. Mirrors `packages/node/bin/shadenet-node.selftest.mjs`.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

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

/// A stub Sepolia RPC: chain id 11155111, a fixed head.
fn stub_rpc() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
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
            let text = String::from_utf8_lossy(&raw);
            let body = text.split("\r\n\r\n").nth(1).unwrap_or("{}");
            let request: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let result = match request["method"].as_str() {
                Some("eth_chainId") => "0xaa36a7",
                Some("eth_blockNumber") => "0xb44f00",
                _ => "null",
            };
            let reply = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":\"{result}\"}}",
                request["id"]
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
    format!("http://127.0.0.1:{port}")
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
    let rpc_url = stub_rpc();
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
        "SHADENET_DENY_FILE",
        "SHADENET_CANARY",
        "SHADENET_BRIDGES",
        "SHADENET_BRIDGE_HELPER",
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

    // bridge material never reaches check's stdout, stderr or JSON (#421): not through the
    // client alias SHADE_TREE_BRIDGES in the derived env, not from a malformed line, and not
    // from a delimiter-only override, which is refused rather than read as no bridges
    let marker = "Zq9BridgeMarkerCert";
    let fp = "0123456789ABCDEF0123456789ABCDEF01234567";
    let line = format!("obfs4 198.51.100.77:9443 {fp} cert={marker} iat-mode=0");
    let broken = format!("obfs4 198.51.100.77:0 {fp} cert={marker}");
    for (json, extra) in [
        (true, vec![("SHADE_TREE_BRIDGES", line.as_str())]),
        (false, vec![("SHADE_TREE_BRIDGES", line.as_str())]),
        (true, vec![("SHADENET_BRIDGES", broken.as_str())]),
        (false, vec![("SHADENET_BRIDGES", broken.as_str())]),
        (true, vec![("SHADENET_BRIDGES", ",")]),
    ] {
        let mut env = vec![("SHADENET_RECORD", record_arg.as_str())];
        env.extend(extra.iter().copied());
        let args: &[&str] = if json {
            &["check", "--json"]
        } else {
            &["check"]
        };
        let run = cli(state, args, &env);
        for stream in [&run.out, &run.err] {
            assert!(!stream.contains(marker), "{extra:?}: {stream}");
            assert!(!stream.contains("198.51.100.77"), "{extra:?}: {stream}");
            assert!(!stream.contains(fp), "{extra:?}: {stream}");
        }
        if extra[0].0 == "SHADENET_BRIDGES" {
            assert_eq!(run.code, 1, "a bad bridge value fails check: {}", run.out);
        }
    }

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

/// `shadenet-node` with `env` (OS strings, so a value need not be UTF-8) over a clean
/// environment: the test runner's own variables are never changed.
fn cli_os(state: &Path, args: &[&str], env: &[(&str, &std::ffi::OsStr)]) -> Run {
    let mut command = Command::new(env!("CARGO_BIN_EXE_shadenet-node"));
    command.args(args).current_dir(state);
    for (key, _) in std::env::vars_os() {
        if let Some(key) = key.to_str() {
            if key.starts_with("SHADENET_") || key.starts_with("SHADE_TREE_") {
                command.env_remove(key);
            }
        }
    }
    let output = command
        .env("SHADENET_STATE", state)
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

/// Without a record the node runs against a Tor it does not start, so it cannot apply bridges:
/// every bridge input, readable or not, is refused before anything else (#421).
#[test]
fn the_advanced_layer_refuses_bridge_settings_it_cannot_apply() {
    let dir = std::env::temp_dir().join(format!("shadenet-advanced-br-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state = dir.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let marker = "Zq9AdvancedMarker";
    let line =
        format!("obfs4 198.51.100.77:9443 0123456789ABCDEF0123456789ABCDEF01234567 cert={marker}");
    let members = dir.join("members.json");
    std::fs::write(&members, "[]").unwrap();
    let mut cases: Vec<(&str, Vec<(&str, std::ffi::OsString)>)> = vec![
        ("empty", vec![("SHADENET_BRIDGES", "".into())]),
        ("lines", vec![("SHADENET_BRIDGES", line.clone().into())]),
        (
            "legacy lines",
            vec![("SHADE_TREE_BRIDGES", line.clone().into())],
        ),
        (
            "malformed",
            vec![("SHADENET_BRIDGES", format!("nonsense {marker}").into())],
        ),
        (
            "helper",
            vec![("SHADENET_BRIDGE_HELPER", "/usr/bin/obfs4proxy".into())],
        ),
        (
            "with members",
            vec![
                ("SHADENET_BRIDGES", line.clone().into()),
                ("SHADE_TREE_MEMBERS_FILE", members.clone().into_os_string()),
            ],
        ),
    ];
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt as _;
        let mut raw = line.clone().into_bytes();
        raw.push(0xff);
        cases.push((
            "not utf-8",
            vec![(
                "SHADENET_BRIDGES",
                std::ffi::OsString::from_vec(raw.clone()),
            )],
        ));
        cases.push((
            "helper not utf-8",
            vec![("SHADENET_BRIDGE_HELPER", std::ffi::OsString::from_vec(raw))],
        ));
    }
    for (what, env) in &cases {
        let env: Vec<(&str, &std::ffi::OsStr)> =
            env.iter().map(|(k, v)| (*k, v.as_os_str())).collect();
        let run = cli_os(&state, &["run"], &env);
        assert_eq!(run.code, 2, "{what}: {}", run.err);
        let expected = if what.contains("not utf-8") {
            "not valid UTF-8"
        } else if *what == "legacy lines" {
            "use SHADENET_BRIDGES"
        } else {
            "only apply to the Tor this node starts itself"
        };
        assert!(run.err.contains(expected), "{what}: {}", run.err);
        for stream in [&run.out, &run.err] {
            assert!(
                !stream.contains(marker) && !stream.contains("198.51.100.77"),
                "{what}: {stream}"
            );
            assert!(!stream.contains("panicked"), "{what}: {stream}");
        }
    }
    // node.toml bridges count too
    std::fs::write(state.join("node.toml"), format!("bridges = [\"{line}\"]\n")).unwrap();
    let run = cli_os(
        &state,
        &["run"],
        &[("SHADE_TREE_MEMBERS_FILE", members.as_os_str())],
    );
    assert_eq!(run.code, 2, "{}", run.err);
    assert!(
        run.err
            .contains("only apply to the Tor this node starts itself"),
        "{}",
        run.err
    );
    std::fs::write(state.join("node.toml"), "bridges = []").unwrap();
    assert!(cli_os(&state, &["run"], &[])
        .err
        .contains("only apply to the Tor"));
    std::fs::remove_file(state.join("node.toml")).unwrap();
    // control: without bridge settings the advanced layer gets past the bridge check
    let run = cli_os(&state, &["run"], &[]);
    assert!(!run.err.contains("only apply to the Tor"), "{}", run.err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn record_backed_node_rejects_both_legacy_bridge_names_before_reading_record() {
    let state = std::env::temp_dir().join(format!("shadenet-record-alias-{}", std::process::id()));
    std::fs::create_dir_all(&state).unwrap();
    let marker = "Zq9AliasMarker";
    let os = std::ffi::OsStr::new;
    for (legacy, canonical) in [
        ("SHADE_TREE_BRIDGES", "SHADENET_BRIDGES"),
        ("SHADE_TREE_BRIDGE_HELPER", "SHADENET_BRIDGE_HELPER"),
    ] {
        let run = cli_os(
            &state,
            &["run"],
            &[
                ("SHADENET_RECORD", os("missing.json")),
                (legacy, os(marker)),
            ],
        );
        assert_eq!(run.code, 2);
        assert!(
            run.err.contains(&format!("use {canonical}")) && !run.err.contains(marker),
            "{}",
            run.err
        );
    }
    for helper in ["", "  "] {
        let run = cli_os(
            &state,
            &["run"],
            &[
                ("SHADENET_RECORD", os("missing.json")),
                ("SHADENET_BRIDGE_HELPER", os(helper)),
            ],
        );
        assert_eq!(run.code, 2);
        assert!(run.err.contains("set without bridges"), "{}", run.err);
    }
    std::fs::remove_dir_all(state).unwrap();
}

/// `check` with a bridge variable that is not UTF-8: a named error, no panic, no bytes (#421).
#[cfg(unix)]
#[test]
fn check_reports_a_bridge_variable_that_is_not_utf8_without_its_bytes() {
    use std::os::unix::ffi::OsStrExt as _;
    let dir = std::env::temp_dir().join(format!("shadenet-check-utf8-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state = dir.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let mut raw =
        b"obfs4 198.51.100.77:9443 0123456789ABCDEF0123456789ABCDEF01234567 cert=Zq9CheckMarker"
            .to_vec();
    raw.push(0xfe);
    let bad = std::ffi::OsStr::from_bytes(&raw);
    for key in ["SHADENET_STATE", "SHADENET_RECORD"] {
        for cmd in ["identity", "retire", "run"] {
            let run = cli_os(&state, &[cmd], &[(key, bad)]);
            assert_ne!(run.code, 0);
            assert!(
                run.err.contains(key)
                    && run.err.contains("not valid UTF-8")
                    && !run.err.contains("Zq9CheckMarker"),
                "{}",
                run.err
            );
            assert!(!state.join("hs-gateway").exists());
            assert!(!state.join("shadenet-node").exists());
        }
    }
    let path = state.join("node.toml");
    std::os::unix::fs::symlink("missing", &path).unwrap();
    let run = cli_os(&state, &["identity"], &[]);
    assert_ne!(run.code, 0);
    assert!(run.err.contains("node.toml"));
    assert!(!state.join("hs-gateway").exists());
    std::fs::remove_file(path).unwrap();
    let offline = cli_os(&state, &["identity"], &[("SHADENET_WEIGHT", bad)]);
    assert_eq!(offline.code, 0, "{}", offline.err);
    for key in [
        "SHADENET_BRIDGES",
        "SHADENET_BRIDGE_HELPER",
        "SHADE_TREE_BRIDGES",
    ] {
        for args in [&["check"][..], &["check", "--json"][..]] {
            let run = cli_os(
                &state,
                args,
                &[
                    (
                        "SHADENET_RECORD",
                        std::ffi::OsStr::new("/nonexistent/record.json"),
                    ),
                    (key, bad),
                ],
            );
            assert_eq!(run.code, 1, "{key}: {}{}", run.out, run.err);
            let both = format!("{}{}", run.out, run.err);
            assert!(
                both.contains(&format!("{key}: set but not valid UTF-8")),
                "{key}: {both}"
            );
            assert!(
                !both.contains("Zq9CheckMarker") && !both.contains("198.51.100.77"),
                "{both}"
            );
            assert!(
                !both.contains("panicked") && !both.contains('\u{fffd}'),
                "{both}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

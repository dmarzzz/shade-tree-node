//! Tor bridges (#421) at the binary's edges, driven as a child process so the test runner's own
//! environment is never changed: `shadenet run` refuses before it contacts the proxy or starts
//! the agent, and a bridge variable that is not valid UTF-8 is a value-free error, not "unset".

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const BRIDGE: &str = "192.0.2.7:443 0123456789ABCDEF0123456789ABCDEF01234567";
const TOKEN: &str = "0123456789abcdefghijklmnopqrstuvwxyzABCD";
const MARKER: &str = "Zq9RunBridgeMarker";

fn scratch(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("shadenet-bridges-it-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A stand-in `shadenet proxy` that answers every health check with 204 and counts connections.
fn recording_proxy() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&seen);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            counter.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0_u8; 2048];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
        }
    });
    (addr, seen)
}

/// `shadenet` with a clean bridge environment, a config file in `dir`, and `env` on top.
fn shadenet(dir: &Path, args: &[&str], env: &[(&str, &std::ffi::OsStr)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_shadenet"));
    command
        .args(args)
        .env("XDG_CONFIG_HOME", dir)
        .env("HOME", dir);
    for (key, _) in std::env::vars_os() {
        if let Some(key) = key.to_str() {
            let upper = key.to_ascii_uppercase();
            if upper.starts_with("SHADENET_") || upper.starts_with("SHADE_TREE_") {
                command.env_remove(key);
            }
        }
    }
    for (key, value) in env {
        command.env(key, value);
    }
    command.output().expect("run shadenet")
}

/// A child command that leaves a file behind if it ever starts.
fn sentinel_child(dir: &Path) -> (PathBuf, Vec<String>) {
    let sentinel = dir.join("child-started");
    let program = if cfg!(windows) { "cmd" } else { "/bin/sh" };
    let args = if cfg!(windows) {
        vec![
            program.to_string(),
            "/C".into(),
            format!("type nul > \"{}\"", sentinel.display()),
        ]
    } else {
        vec![
            program.to_string(),
            "-c".into(),
            format!("touch '{}'", sentinel.display()),
        ]
    };
    (sentinel, args)
}

fn assert_refused(output: &Output, sentinel: &Path, seen: &AtomicUsize, what: &str) {
    std::thread::sleep(Duration::from_millis(150));
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(2), "{what}: {stderr}");
    assert!(!sentinel.exists(), "{what}: the child started");
    assert_eq!(
        seen.load(Ordering::SeqCst),
        0,
        "{what}: the proxy was contacted"
    );
    for stream in [&stderr, &stdout] {
        assert!(!stream.contains(MARKER), "{what}: {stream}");
        assert!(!stream.contains("192.0.2.7"), "{what}: {stream}");
        assert!(!stream.contains("panicked"), "{what}: {stream}");
    }
}

#[test]
fn run_never_contacts_the_proxy_or_starts_the_child_when_bridges_are_configured() {
    let dir = scratch("run");
    let (listen, seen) = recording_proxy();
    let config_dir = dir.join("shadenet");
    std::fs::create_dir_all(&config_dir).unwrap();
    let helper = if cfg!(windows) {
        "C:/usr/bin/obfs4proxy"
    } else {
        "/usr/bin/obfs4proxy"
    };
    let line = format!("obfs4 {BRIDGE} cert={MARKER} iat-mode=0");
    let proxy_url = format!("http://{listen}");
    type Case<'a> = (&'a str, String, Vec<(&'a str, String)>);
    let cases: Vec<Case> = vec![
        (
            "env lines",
            String::new(),
            vec![("SHADENET_BRIDGES", line.clone())],
        ),
        (
            "legacy env lines",
            String::new(),
            vec![("SHADE_TREE_BRIDGES", line.clone())],
        ),
        (
            "malformed env",
            String::new(),
            vec![("SHADENET_BRIDGES", format!("nonsense {MARKER}"))],
        ),
        (
            "delimiter-only env",
            String::new(),
            vec![("SHADENET_BRIDGES", ",".into())],
        ),
        (
            "helper only env",
            String::new(),
            vec![("SHADENET_BRIDGE_HELPER", helper.into())],
        ),
        (
            "empty env",
            String::new(),
            vec![("SHADE_TREE_BRIDGES", String::new())],
        ),
        ("empty list", "bridges = []\n".into(), vec![]),
        (
            "blank helper",
            String::new(),
            vec![("SHADENET_BRIDGE_HELPER", "  ".into())],
        ),
        ("config lines", format!("bridges = [\"{line}\"]\n"), vec![]),
        (
            "config helper only",
            format!("bridge_helper = \"{helper}\"\n"),
            vec![],
        ),
        (
            "unreadable config",
            format!("bridges = \"{line}\"\n"),
            vec![],
        ),
    ];
    for (what, config, env) in cases {
        let _ = std::fs::remove_file(config_dir.join("config.toml"));
        if !config.is_empty() {
            std::fs::write(config_dir.join("config.toml"), &config).unwrap();
        }
        let (sentinel, child) = sentinel_child(&dir);
        let mut args = vec!["run", "--proxy", proxy_url.as_str(), "--"];
        args.extend(child.iter().map(String::as_str));
        let mut all: Vec<(&str, &std::ffi::OsStr)> =
            vec![("SHADENET_PROXY_TOKEN", std::ffi::OsStr::new(TOKEN))];
        all.extend(
            env.iter()
                .map(|(k, v)| (*k, std::ffi::OsStr::new(v.as_str()))),
        );
        let output = shadenet(&dir, &args, &all);
        if what == "unreadable config" {
            // the config file is read before dispatch: still no proxy and no child
            std::thread::sleep(Duration::from_millis(150));
            assert_ne!(output.status.code(), Some(0), "{what}");
            assert!(!sentinel.exists(), "{what}: the child started");
            assert_eq!(seen.load(Ordering::SeqCst), 0, "{what}");
            assert!(!String::from_utf8_lossy(&output.stderr).contains(MARKER));
        } else {
            assert_refused(&output, &sentinel, &seen, what);
        }
    }
    #[cfg(unix)]
    {
        let path = config_dir.join("config.toml");
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("missing", &path).unwrap();
        let (sentinel, child) = sentinel_child(&dir);
        let mut args = vec!["run", "--proxy", proxy_url.as_str(), "--"];
        args.extend(child.iter().map(String::as_str));
        let out = shadenet(&dir, &args, &[]);
        assert_refused(&out, &sentinel, &seen, "dangling default config");
        assert!(String::from_utf8_lossy(&out.stderr).contains("read config"));
    }
    // control: with no bridge setting the same wrapper does check the proxy and start the child
    let _ = std::fs::remove_file(config_dir.join("config.toml"));
    let (sentinel, child) = sentinel_child(&dir);
    let mut args = vec!["run", "--proxy", proxy_url.as_str(), "--"];
    args.extend(child.iter().map(String::as_str));
    let output = shadenet(
        &dir,
        &args,
        &[("SHADENET_PROXY_TOKEN", std::ffi::OsStr::new(TOKEN))],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(sentinel.exists(), "the control child did not start");
    assert!(
        seen.load(Ordering::SeqCst) >= 1,
        "the control never checked the proxy"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn protected_proxy_token_and_bridge_variables_require_utf8_before_fallback() {
    use std::os::unix::ffi::OsStrExt as _;
    let dir = scratch("utf8");
    let (listen, seen) = recording_proxy();
    let token = dir.join("token");
    std::fs::write(&token, TOKEN).unwrap();
    let mut raw = format!("obfs4 {BRIDGE} cert={MARKER}").into_bytes();
    raw.push(0xff);
    let bad = std::ffi::OsStr::from_bytes(&raw);
    for key in [
        "SHADENET_BRIDGES",
        "SHADE_TREE_BRIDGES",
        "SHADENET_BRIDGE_HELPER",
        "SHADE_TREE_BRIDGE_HELPER",
        "SHADENET_PROXY_URL",
        "SHADE_TREE_PROXY_TOKEN",
    ] {
        let (sentinel, child) = sentinel_child(&dir);
        let mut args = vec!["run", "--"];
        args.extend(child.iter().map(String::as_str));
        let output = shadenet(
            &dir,
            &args,
            &[
                ("SHADENET_LISTEN", std::ffi::OsStr::new(&listen)),
                ("SHADENET_PROXY_TOKEN_FILE", token.as_os_str()),
                (key, bad),
            ],
        );
        assert_refused(&output, &sentinel, &seen, key);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(key), "{key}: {stderr}");
        assert!(stderr.contains("not valid UTF-8"), "{key}: {stderr}");
        assert!(!output.stderr.contains(&0xff), "{key}: raw bytes echoed");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The live one-shot commands: an unreadable bridge variable is a usage error before any
/// running proxy is probed, never a silent direct client.
#[cfg(all(unix, feature = "live"))]
#[test]
fn live_commands_refuse_an_unreadable_bridge_variable_before_the_proxy() {
    use std::os::unix::ffi::OsStrExt as _;
    let dir = scratch("live");
    let (listen, seen) = recording_proxy();
    let token = dir.join("proxy-token");
    std::fs::write(&token, format!("{TOKEN}\n")).unwrap();
    let mut raw = format!("{BRIDGE} {MARKER}").into_bytes();
    raw.push(0xfe);
    let bad = std::ffi::OsStr::from_bytes(&raw);
    for (key, args) in [
        ("SHADENET_BRIDGES", vec!["status", "--json"]),
        ("SHADE_TREE_BRIDGES", vec!["plan"]),
        (
            "SHADENET_BRIDGE_HELPER",
            vec!["fetch", "https://example.com/"],
        ),
    ] {
        let output = shadenet(
            &dir,
            &args,
            &[
                ("SHADENET_LISTEN", std::ffi::OsStr::new(&listen)),
                ("SHADENET_PROXY_TOKEN_FILE", token.as_os_str()),
                (key, bad),
            ],
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_ne!(output.status.code(), Some(0), "{key}: {stderr}");
        assert!(stderr.contains("not valid UTF-8"), "{key}: {stderr}");
        assert!(
            !stderr.contains(MARKER) && !stderr.contains("panicked"),
            "{stderr}"
        );
        assert!(!output.stderr.contains(&0xfe), "{key}: raw bytes echoed");
    }
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(seen.load(Ordering::SeqCst), 0, "a running proxy was probed");
    let _ = std::fs::remove_dir_all(&dir);
}

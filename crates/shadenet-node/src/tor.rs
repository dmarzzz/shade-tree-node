//! C Tor as a child process (`packages/node/lib/node-supervisor.mjs`): the same `torrc` the
//! JavaScript supervisor wrote, started before the node serves and stopped after it drains.
//! A Tor that exits on its own ends the node, so the container's restart policy brings both
//! back together.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use shadenet::bridges::Settings;
use shadenet_service::onion;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::oneshot;

pub(crate) const DEFAULT_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(180);
const STOP_GRACE: Duration = Duration::from_secs(5);
const MAX_STREAMS: u32 = 512;

/// What `tor --version` and `tor --list-modules` say about the Tor on PATH.
pub(crate) struct Info {
    pub(crate) version: String,
    pub(crate) pow: bool,
}

/// `None` when `tor` is not on PATH.
pub(crate) fn info() -> Option<Info> {
    let version = std::process::Command::new("tor")
        .arg("--version")
        .output()
        .ok()
        .filter(|out| out.status.success())?;
    let version = String::from_utf8_lossy(&version.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    let modules = std::process::Command::new("tor")
        .arg("--list-modules")
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).to_string())
        .unwrap_or_default();
    let pow = modules
        .lines()
        .any(|line| line.trim_start().starts_with("pow:") && line.contains("yes"));
    Some(Info { version, pow })
}

pub(crate) struct TorrcSettings<'a> {
    pub(crate) state_dir: &'a Path,
    pub(crate) hs_dir: &'a Path,
    pub(crate) gateway_port: u16,
    pub(crate) socks_port: u16,
    pub(crate) pow: bool,
    pub(crate) fleet_tally_port: Option<u16>,
    /// `notice` (the default) or `info` for the file log at `<state>/tor.log`.
    pub(crate) log_level: &'a str,
    /// Bridge lines and their transports' helper programs (`SHADENET_BRIDGES`); empty for none.
    pub(crate) bridges: &'a Settings,
}

/// `UseBridges 1`, one `ClientTransportPlugin` per distinct helper program and one `Bridge` per
/// line. Nothing when no bridge is configured, so the torrc stays what it always was. A helper
/// path that is not one lossless `torrc` token is an error, never written.
fn bridge_lines(bridges: &Settings) -> Result<Vec<String>, String> {
    if bridges.is_empty() {
        return Ok(Vec::new());
    }
    let mut lines = vec!["UseBridges 1".to_string()];
    for (path, transports) in bridges.programs() {
        let program = shadenet::bridges::torrc_helper_path(path)?;
        lines.push(format!(
            "ClientTransportPlugin {} exec {program}",
            transports.join(",")
        ));
    }
    for line in &bridges.lines {
        lines.push(format!("Bridge {}", line.as_str()));
    }
    Ok(lines)
}

/// Distinguishes the temporary siblings of concurrent writers in one process.
static TEMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Write a generated `torrc` atomically and never through a symlink: a fresh temporary sibling
/// (named for this process and this call, created exclusively; on Unix with mode 0600 and
/// `O_NOFOLLOW`), then renamed over `path`. The file may hold private bridge lines (#421), so a
/// previous, wider-mode or symlinked file is replaced rather than reused. Only a temporary file
/// this call created is ever removed. Off Unix no private ACL is set: the file takes the
/// directory's default permissions.
pub(crate) fn write_private_torrc(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write as _;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    // a name already taken (a leftover, or something planted) is skipped, never removed
    let mut created = None;
    let mut last_error = None;
    for _ in 0..16 {
        let sequence = TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let temp = path.with_file_name(format!(".{name}.{}.{sequence}.tmp", std::process::id()));
        match options.open(&temp) {
            Ok(file) => {
                created = Some((temp, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last_error = Some(e),
            Err(e) => return Err(format!("write {}: {e}", path.display())),
        }
    }
    let Some((temp, mut file)) = created else {
        let e = last_error.map_or_else(|| "no free temporary name".to_string(), |e| e.to_string());
        return Err(format!("write {}: {e}", path.display()));
    };
    let result = file
        .write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            drop(file);
            std::fs::rename(&temp, path)
        });
    if result.is_err() {
        // ours: created exclusively above by this call
        let _ = std::fs::remove_file(&temp);
    }
    result.map_err(|e| format!("write {}: {e}", path.display()))
}

/// The `torrc` text, byte for byte what the JavaScript supervisor wrote.
pub(crate) fn render_torrc(settings: &TorrcSettings<'_>) -> Result<String, String> {
    let level = if settings.log_level == "info" {
        "info"
    } else {
        "notice"
    };
    let mut lines = vec![
        "# shadenet-node: written at every start; edit node.toml or SHADENET_*, not this file."
            .to_string(),
        format!("DataDirectory {}", settings.state_dir.join("tor").display()),
        format!("SocksPort 127.0.0.1:{}", settings.socks_port),
        "ClientOnly 0".to_string(),
        "Log notice stdout".to_string(),
        format!(
            "Log {level} file {}",
            settings.state_dir.join("tor.log").display()
        ),
        "AvoidDiskWrites 1".to_string(),
        format!("HiddenServiceDir {}", settings.hs_dir.display()),
        format!("HiddenServicePort 80 127.0.0.1:{}", settings.gateway_port),
    ];
    if let Some(port) = settings.fleet_tally_port {
        lines.push(format!("HiddenServicePort {port} 127.0.0.1:{port}"));
    }
    lines.push(format!(
        "HiddenServicePoWDefensesEnabled {}",
        u8::from(settings.pow)
    ));
    lines.push(format!("HiddenServiceMaxStreams {MAX_STREAMS}"));
    lines.push("HiddenServiceMaxStreamsCloseCircuit 1".to_string());
    lines.extend(bridge_lines(settings.bridges)?);
    Ok(format!("{}\n", lines.join("\n")))
}

/// `tor --verify-config -f <torrc>`: `Ok` when it verifies. Without bridges the error is Tor's
/// `[warn]`/`[err]` lines. With bridges it is a fixed summary (a line count and fixed
/// categories): Tor's prose can quote a bridge line in forms no filter can be sure to catch,
/// so none of it is relayed (#421).
pub(crate) fn verify_config(torrc: &Path, bridges: &Settings) -> Result<(), String> {
    let out = std::process::Command::new("tor")
        .args(["--verify-config", "-f"])
        .arg(torrc)
        .output()
        .map_err(|e| format!("could not run tor: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Err(verify_failure(&text, !bridges.is_empty()))
}

/// What a failed `--verify-config` reports, separated for tests.
fn verify_failure(text: &str, bridged: bool) -> String {
    let problems: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("[warn]") || line.contains("[err]"))
        .collect();
    if !bridged {
        return problems.join("; ");
    }
    let mut categories: Vec<&'static str> = problems.iter().map(|line| category(line)).collect();
    categories.sort_unstable();
    categories.dedup();
    format!(
        "{} warning or error line(s) ({}); Tor's text is not shown while bridges are configured, run `tor --verify-config -f <torrc>` yourself to read it",
        problems.len(),
        if categories.is_empty() {
            "none recognised".to_string()
        } else {
            categories.join(", ")
        }
    )
}

/// A fixed, value-free label for a Tor warning. Chosen from the text, never copied from it.
fn category(line: &str) -> &'static str {
    let lower = line.to_ascii_lowercase();
    if lower.contains("transport") || lower.contains("managed proxy") {
        "pluggable transport"
    } else if lower.contains("bridge") {
        "bridge"
    } else if lower.contains("bootstrap") || lower.contains("connect") || lower.contains("network")
    {
        "network"
    } else {
        "other"
    }
}

fn interesting(line: &str) -> bool {
    if line.contains("[warn]") || line.contains("[err]") {
        return true;
    }
    ["0%", "5%", "10%", "25%", "50%", "75%", "90%", "100%"]
        .iter()
        .any(|pct| line.contains(&format!("Bootstrapped {pct}")))
}

fn strip_timestamp(line: &str) -> &str {
    line.find('[').map_or(line, |i| &line[i..])
}

/// The percentage from Tor's `Bootstrapped 50% (loading_descriptors): ...`, when both have
/// the shape Tor gives them: a number up to 100 and a lower-case identifier.
fn bootstrap_progress(line: &str) -> Option<u8> {
    let rest = &line[line.find("Bootstrapped ")? + "Bootstrapped ".len()..];
    let (percent, rest) = rest.split_once("% (")?;
    let percent: u8 = percent.parse().ok().filter(|p| *p <= 100)?;
    let tag = rest.split_once(')')?.0;
    let well_formed = !tag.is_empty()
        && tag.len() <= 40
        && tag.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    well_formed.then_some(percent)
}

/// The log line relayed for one line of Tor output, if any. Without bridges: Tor's warnings
/// and bootstrap milestones as Tor wrote them. With bridges: only the parsed bootstrap
/// percentage, and for a warning a fixed severity and category; no Tor text.
fn relayed(line: &str, bridged: bool) -> Option<String> {
    if !interesting(line) {
        return None;
    }
    if !bridged {
        return Some(strip_timestamp(line).to_string());
    }
    let severity = if line.contains("[err]") {
        Some("error")
    } else if line.contains("[warn]") {
        Some("warning")
    } else {
        None
    };
    match severity {
        Some(severity) => Some(format!(
            "{severity} ({}); text not shown while bridges are configured, see <state>/tor.log",
            category(line)
        )),
        None => bootstrap_progress(line).map(|percent| format!("bootstrapped {percent}%")),
    }
}

pub(crate) struct Tor {
    child: Child,
}

/// Start Tor from a freshly written `torrc` and wait for `Bootstrapped 100%`.
pub(crate) async fn start(settings: &TorrcSettings<'_>, timeout: Duration) -> Result<Tor, String> {
    let torrc = settings.state_dir.join("torrc");
    onion::make_private_dir(&settings.state_dir.join("tor"))?;
    let _ = std::fs::remove_file(settings.state_dir.join("tor.log"));
    write_private_torrc(&torrc, &render_torrc(settings)?)?;
    let mut child = Command::new("tor")
        .arg("-f")
        .arg(&torrc)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("could not start tor: {e}"))?;
    let (bootstrapped_tx, bootstrapped_rx) = oneshot::channel();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let bridged = !settings.bridges.is_empty();
    tokio::spawn(async move {
        let mut bootstrapped = Some(bootstrapped_tx);
        let mut stdout = stdout.map(|s| BufReader::new(s).lines());
        let mut stderr = stderr.map(|s| BufReader::new(s).lines());
        loop {
            let line = tokio::select! {
                line = async { match stdout.as_mut() { Some(lines) => lines.next_line().await, None => std::future::pending().await } } => line,
                line = async { match stderr.as_mut() { Some(lines) => lines.next_line().await, None => std::future::pending().await } } => line,
            };
            let Ok(Some(line)) = line else {
                break;
            };
            if line.trim().is_empty() {
                continue;
            }
            if let Some(text) = relayed(&line, bridged) {
                tracing::info!("[tor] {text}");
            }
            if line.contains("Bootstrapped 100%") {
                if let Some(tx) = bootstrapped.take() {
                    let _ = tx.send(());
                }
            }
        }
    });
    let mut tor = Tor { child };
    tokio::select! {
        outcome = bootstrapped_rx => {
            if outcome.is_err() {
                let code = tor.child.wait().await.ok().and_then(|s| s.code());
                return Err(format!("tor exited with {} before bootstrapping", code.map_or("a signal".to_string(), |c| c.to_string())));
            }
        }
        () = tokio::time::sleep(timeout) => {
            tor.stop().await;
            return Err("tor did not bootstrap within the timeout (outbound to the Tor network blocked? a network that blocks Tor needs SHADENET_BRIDGES, see docs/HOME-NODE.md)".into());
        }
    }
    Ok(tor)
}

impl Tor {
    pub(crate) fn pid(&self) -> Option<u32> {
        self.child.id()
    }

    /// Resolves when Tor exits on its own, with its exit code when it has one.
    pub(crate) async fn exited(&mut self) -> Option<i32> {
        self.child.wait().await.ok().and_then(|s| s.code())
    }

    /// SIGTERM, a short grace, then SIGKILL.
    pub(crate) async fn stop(&mut self) {
        #[cfg(unix)]
        if let Some(pid) = self.child.id() {
            // SAFETY: kill(2) with a pid this process spawned and still owns; it has no
            // memory-safety preconditions.
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGTERM);
            }
        }
        if tokio::time::timeout(STOP_GRACE, self.child.wait())
            .await
            .is_err()
        {
            let _ = self.child.kill().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_torrc_matches_the_javascript_supervisor() {
        let text = render_torrc(&TorrcSettings {
            state_dir: Path::new("/state"),
            hs_dir: Path::new("/state/hs-gateway"),
            gateway_port: 8443,
            socks_port: 9050,
            pow: false,
            fleet_tally_port: None,
            log_level: "notice",
            bridges: &Settings::default(),
        })
        .unwrap();
        assert_eq!(
            text,
            "# shadenet-node: written at every start; edit node.toml or SHADENET_*, not this file.\n\
DataDirectory /state/tor\n\
SocksPort 127.0.0.1:9050\n\
ClientOnly 0\n\
Log notice stdout\n\
Log notice file /state/tor.log\n\
AvoidDiskWrites 1\n\
HiddenServiceDir /state/hs-gateway\n\
HiddenServicePort 80 127.0.0.1:8443\n\
HiddenServicePoWDefensesEnabled 0\n\
HiddenServiceMaxStreams 512\n\
HiddenServiceMaxStreamsCloseCircuit 1\n"
        );
        let with_tally = render_torrc(&TorrcSettings {
            state_dir: Path::new("/state"),
            hs_dir: Path::new("/state/hs-gateway"),
            gateway_port: 8443,
            socks_port: 9050,
            pow: true,
            fleet_tally_port: Some(8444),
            log_level: "info",
            bridges: &Settings::default(),
        })
        .unwrap();
        assert!(with_tally.contains(
            "HiddenServicePort 8444 127.0.0.1:8444\nHiddenServicePoWDefensesEnabled 1\n"
        ));
        assert!(with_tally.contains("Log info file /state/tor.log\n"));
    }

    const FP: &str = "0123456789ABCDEF0123456789ABCDEF01234567";

    fn torrc_with(bridges: &Settings) -> String {
        render_torrc(&TorrcSettings {
            state_dir: Path::new("/state"),
            hs_dir: Path::new("/state/hs-gateway"),
            gateway_port: 8443,
            socks_port: 9050,
            pow: false,
            fleet_tally_port: None,
            log_level: "notice",
            bridges,
        })
        .unwrap()
    }

    fn knobs_with(pairs: &[(&str, &str)]) -> crate::knobs::Resolved {
        let mut all = vec![("SHADENET_RECORD", "/tmp/record.json")];
        all.extend_from_slice(pairs);
        crate::knobs::resolve(
            &|name| {
                all.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| (*v).to_string())
            },
            &std::collections::BTreeMap::new(),
        )
    }

    #[test]
    fn shadenet_bridges_writes_use_bridges_the_lines_and_the_transport_plugins() {
        let none = torrc_with(&Settings::default());
        assert!(!none.contains("Bridge") && !none.contains("ClientTransportPlugin"));

        let value = format!(
            "Bridge 192.0.2.7:443 {FP}, obfs4 192.0.2.8:9001 {FP} cert=AbC+/d iat-mode=0,webtunnel [2001:db8::1]:443 {FP} url=https://example.com/p"
        );
        let resolved = knobs_with(&[("SHADENET_BRIDGES", &value)]);
        assert!(resolved.errors.is_empty(), "{:?}", resolved.errors);
        let lines = shadenet::bridges::parse_list(&resolved.knobs.bridges).unwrap();
        let find = |name: &str| match name {
            "obfs4proxy" => Some(std::path::PathBuf::from("/usr/bin/obfs4proxy")),
            "webtunnel-client" => Some(std::path::PathBuf::from("/usr/bin/webtunnel-client")),
            _ => None,
        };
        let settings = Settings::resolve_with(lines.clone(), None, &find, &|_| true).unwrap();
        let text = torrc_with(&settings);
        assert!(
            text.starts_with(&none),
            "the bridge lines follow the unchanged torrc"
        );
        assert_eq!(
            &text[none.len()..],
            format!(
                "UseBridges 1\n\
ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy\n\
ClientTransportPlugin webtunnel exec /usr/bin/webtunnel-client\n\
Bridge 192.0.2.7:443 {FP}\n\
Bridge obfs4 192.0.2.8:9001 {FP} cert=AbC+/d iat-mode=0\n\
Bridge webtunnel [2001:db8::1]:443 {FP} url=https://example.com/p\n"
            )
        );

        // one helper program for both transports is one plugin line
        let lyrebird = Settings::resolve_with(
            lines.clone(),
            Some(Path::new("/usr/bin/lyrebird")),
            &|_| None,
            &|_| true,
        )
        .unwrap();
        assert!(torrc_with(&lyrebird)
            .contains("\nClientTransportPlugin obfs4,webtunnel exec /usr/bin/lyrebird\n"));

        // a plain bridge needs no plugin line
        let plain =
            Settings::resolve_with(lines[..1].to_vec(), None, &|_| None, &|_| false).unwrap();
        assert_eq!(
            &torrc_with(&plain)[none.len()..],
            format!("UseBridges 1\nBridge 192.0.2.7:443 {FP}\n")
        );

        // a transport whose helper program is not installed is named, not written
        let missing = Settings::resolve_with(lines, None, &|_| None, &|_| true).unwrap_err();
        assert!(
            missing.contains("the obfs4 transport needs obfs4proxy or lyrebird on PATH"),
            "{missing}"
        );
    }

    #[test]
    fn malformed_and_newline_injected_bridge_lines_never_reach_the_torrc() {
        for (value, needle) in [
            (
                format!("192.0.2.7:443 {FP}\nSocksPort 0.0.0.0:9050"),
                "bridges: bridge list contains a control character",
            ),
            (
                format!("192.0.2.7:443 {FP}\r\nHiddenServiceDir /tmp/x"),
                "bridges: bridge list contains a control character",
            ),
            (
                format!("192.0.2.7:443 {FP},bridge.example.com:443 {FP}"),
                "bridges: bridge line 2 must start with",
            ),
            (
                "192.0.2.7:443".to_string(),
                "bridges: bridge line 1 needs the bridge's 40-hex fingerprint",
            ),
            (
                format!("192.0.2.7:443 {FP} cert=x"),
                "bridges: bridge line 1 has key=value arguments but names no transport",
            ),
        ] {
            let resolved = knobs_with(&[("SHADENET_BRIDGES", &value)]);
            let text = resolved.errors.join("\n");
            assert!(text.contains(needle), "{value:?}: {text}");
            assert!(!text.contains(FP), "the error repeats the line: {text}");
            assert!(
                resolved.knobs.bridge_settings().is_err(),
                "{value:?} resolves to settings"
            );
        }
        for (helper, needle) in [
            (
                "obfs4proxy",
                "bridge_helper: bridge helper \"obfs4proxy\" must be an absolute path",
            ),
            (
                "/usr/bin/obfs4proxy\nSocksPort 0.0.0.0:9050",
                "bridge_helper: bridge helper path must not contain control characters",
            ),
            (
                "/opt/my pt/obfs4proxy",
                "bridge_helper: bridge helper path contains whitespace",
            ),
        ] {
            let line = format!("obfs4 192.0.2.8:9001 {FP} cert=x");
            let resolved = knobs_with(&[
                ("SHADENET_BRIDGES", &line),
                ("SHADENET_BRIDGE_HELPER", helper),
            ]);
            let text = resolved.errors.join("\n");
            assert!(text.contains(needle), "{helper:?}: {text}");
            assert!(resolved.knobs.bridge_settings().is_err());
        }
        let alone = knobs_with(&[("SHADENET_BRIDGE_HELPER", "/usr/bin/obfs4proxy")]);
        assert!(alone
            .errors
            .join("\n")
            .contains("bridge_helper: set without bridges"));
        // the knob table never prints a bridge line
        let line = format!("192.0.2.7:443 {FP}");
        let shown = knobs_with(&[("SHADENET_BRIDGES", &line)]);
        let rows = shown.knobs.display_rows();
        let row = rows.iter().find(|(key, _)| *key == "bridges").unwrap();
        assert_eq!(row.1, "1 line(s), not shown");
    }

    #[test]
    fn a_delimiter_only_or_control_padded_override_never_erases_the_bridges() {
        let line = format!("192.0.2.7:443 {FP}");
        let toml = std::collections::BTreeMap::from([("bridges".to_string(), line.clone())]);
        let with_toml = |value: &str| {
            let all = [
                ("SHADENET_RECORD", "/tmp/record.json"),
                ("SHADENET_BRIDGES", value),
            ];
            crate::knobs::resolve(
                &|name| {
                    all.iter()
                        .find(|(k, _)| *k == name)
                        .map(|(_, v)| (*v).to_string())
                },
                &toml,
            )
        };
        assert!(with_toml("").errors.is_empty(), "unset keeps node.toml");
        assert_eq!(
            with_toml("")
                .knobs
                .bridge_settings_with(&|_| None, &|_| true)
                .unwrap()
                .lines
                .len(),
            1
        );
        for value in [",", " , ", "   "] {
            let resolved = with_toml(value);
            let text = resolved.errors.join("\n");
            assert!(text.contains("names no bridge line"), "{value:?}: {text}");
            assert!(resolved
                .knobs
                .bridge_settings_with(&|_| None, &|_| true)
                .is_err());
        }
        // leading or trailing control bytes are not trimmed away before validation
        for value in [
            format!("{line}\n"),
            format!("\r{line}"),
            format!("{line}\u{0b}"),
        ] {
            let resolved = with_toml(&value);
            assert!(
                resolved.errors.join("\n").contains("control character"),
                "{value:?}: {:?}",
                resolved.errors
            );
        }
    }

    #[test]
    fn a_helper_found_on_path_that_tor_cannot_execute_as_one_token_is_refused() {
        let line = format!("obfs4 192.0.2.8:9001 {FP} cert=x");
        let resolved = knobs_with(&[("SHADENET_BRIDGES", &line)]);
        assert!(resolved.errors.is_empty(), "{:?}", resolved.errors);
        for found in [
            "/opt/my pt/obfs4proxy",
            "/opt/pt#1/obfs4proxy",
            "/opt/pt/obfs4proxy\\",
        ] {
            let find = |name: &str| (name == "obfs4proxy").then(|| std::path::PathBuf::from(found));
            let error = resolved
                .knobs
                .bridge_settings_with(&find, &|_| true)
                .unwrap_err();
            assert!(error.contains("cannot carry"), "{found:?}: {error}");
        }
        // the renderer refuses on its own too, even for settings built by hand
        let settings = Settings {
            lines: shadenet::bridges::parse_list(&line).unwrap(),
            helpers: vec![("obfs4".into(), "/opt/my pt/obfs4proxy".into())],
        };
        assert!(render_torrc(&TorrcSettings {
            state_dir: Path::new("/state"),
            hs_dir: Path::new("/state/hs-gateway"),
            gateway_port: 8443,
            socks_port: 9050,
            pow: false,
            fleet_tally_port: None,
            log_level: "notice",
            bridges: &settings,
        })
        .is_err());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;
            let lossy = std::ffi::OsStr::from_bytes(b"/opt/p\xfft/obfs4proxy");
            let find = |name: &str| (name == "obfs4proxy").then(|| std::path::PathBuf::from(lossy));
            let error = resolved
                .knobs
                .bridge_settings_with(&find, &|_| true)
                .unwrap_err();
            assert!(error.contains("UTF-8"), "{error}");
        }
    }

    #[test]
    fn bridged_tor_diagnostics_relay_no_tor_text() {
        let marker = "Zq9MarkerCertValue";
        let lowered = FP.to_ascii_lowercase();
        let spaced = "0123 4567 89AB CDEF 0123 4567 89AB CDEF 0123 4567";
        let ts = "Dec 11 10:00:00.000";
        let lines = [
            format!(
                "{ts} [warn] Bridge line 'obfs4 198.51.100.77:9443 {FP} cert={marker}' refused"
            ),
            // a short PT argument, a reformatted fingerprint, an address Tor rewrote
            format!("{ts} [warn] Managed proxy obfs4: arg iat-mode=1 x=ab"),
            format!("{ts} [warn] Bridge ${lowered} ~ unreachable"),
            format!("{ts} [err] Could not connect to bridge {spaced} at 198.51.100.077"),
            format!("{ts} [warn] arbitrary text {marker} 2001:db8::77"),
            format!("{ts} [notice] Bootstrapped 10% (conn_done{marker}): at 198.51.100.77"),
            format!("{ts} [notice] Bootstrapped 50% (loading_descriptors): via 198.51.100.77"),
        ];
        let shown: Vec<String> = lines.iter().filter_map(|l| relayed(l, true)).collect();
        let all = shown.join("\n");
        for secret in [
            marker,
            FP,
            lowered.as_str(),
            spaced,
            "198.51.100",
            "2001:db8",
            "iat-mode",
            "x=ab",
            "~",
        ] {
            assert!(!all.contains(secret), "{secret} in {all}");
        }
        assert!(all.contains("warning (bridge)"), "{all}");
        assert!(all.contains("warning (pluggable transport)"), "{all}");
        assert!(all.contains("error (bridge)"), "{all}");
        assert!(all.contains("warning (other)"), "{all}");
        // a malformed tag is dropped; a well-formed one releases only its percentage
        assert!(!all.contains("10%"), "{all}");
        assert!(shown.iter().any(|line| line == "bootstrapped 50%"), "{all}");
        assert_eq!(
            relayed(
                "Bootstrapped 50% (custom_bridge_fingerprint_tag): private",
                true
            )
            .as_deref(),
            Some("bootstrapped 50%")
        );
        // without bridges, the lines are Tor's own, as before
        assert_eq!(
            relayed(&lines[6], false).unwrap(),
            "[notice] Bootstrapped 50% (loading_descriptors): via 198.51.100.77"
        );
        assert_eq!(bootstrap_progress("Bootstrapped 101% (done): x"), None);
        assert_eq!(bootstrap_progress("Bootstrapped 100% (done): x"), Some(100));

        let verify = lines.join("\n");
        let bridged = verify_failure(&verify, true);
        for secret in [marker, FP, lowered.as_str(), "198.51.100", "x=ab"] {
            assert!(!bridged.contains(secret), "{bridged}");
        }
        assert!(
            bridged.starts_with("5 warning or error line(s) ("),
            "{bridged}"
        );
        assert!(verify_failure(&verify, false).contains("[warn] Bridge line"));
    }

    #[cfg(unix)]
    #[test]
    fn the_torrc_is_written_owner_only_atomically_and_never_through_a_symlink() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("shadenet-torrc-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        // fresh, under a permissive umask
        let old = unsafe { libc::umask(0o022) };
        let fresh = dir.join("torrc");
        write_private_torrc(&fresh, "Bridge secret\n").unwrap();
        assert_eq!(mode(&fresh), 0o600);
        // a previous world-readable file is replaced, not reused
        let check = dir.join("torrc.check");
        std::fs::write(&check, "old\n").unwrap();
        std::fs::set_permissions(&check, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private_torrc(&check, "Bridge secret\n").unwrap();
        assert_eq!(mode(&check), 0o600);
        assert_eq!(std::fs::read_to_string(&check).unwrap(), "Bridge secret\n");
        // a symlink at the destination is replaced; its target is never written
        let target = dir.join("elsewhere");
        std::fs::write(&target, "untouched\n").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        let link = dir.join("torrc.link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        write_private_torrc(&link, "Bridge secret\n").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");
        assert!(!std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(mode(&link), 0o600);
        // a symlink planted at the next temporary name is neither followed nor removed
        let next = TEMP_COUNTER.load(std::sync::atomic::Ordering::Relaxed);
        let planted = dir.join(format!(".torrc2.{}.{next}.tmp", std::process::id()));
        std::os::unix::fs::symlink(&target, &planted).unwrap();
        write_private_torrc(&dir.join("torrc2"), "Bridge secret\n").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");
        assert_eq!(mode(&dir.join("torrc2")), 0o600);
        assert!(std::fs::symlink_metadata(&planted)
            .unwrap()
            .file_type()
            .is_symlink());
        // concurrent writers to one path each use their own temporary file
        let shared = dir.join("torrc3");
        let writers: Vec<_> = (0..8)
            .map(|i| {
                let shared = shared.clone();
                std::thread::spawn(move || write_private_torrc(&shared, &format!("Bridge {i}\n")))
            })
            .collect();
        for writer in writers {
            writer.join().unwrap().unwrap();
        }
        assert_eq!(mode(&shared), 0o600);
        assert!(std::fs::read_to_string(&shared)
            .unwrap()
            .starts_with("Bridge "));
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".torrc3."))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        unsafe { libc::umask(old) };
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_warnings_and_milestones_are_logged() {
        assert!(interesting("Oct 27 10:00:00.000 [notice] Bootstrapped 50% (loading_descriptors): Loading relay descriptors"));
        assert!(interesting("Oct 27 10:00:00.000 [warn] Something odd"));
        assert!(!interesting(
            "Oct 27 10:00:00.000 [notice] Bootstrapped 40% (loading_descriptors)"
        ));
        assert!(!interesting(
            "Oct 27 10:00:00.000 [notice] Opening Socks listener"
        ));
        assert_eq!(strip_timestamp("Oct 27 10:00:00.000 [warn] x"), "[warn] x");
    }
}

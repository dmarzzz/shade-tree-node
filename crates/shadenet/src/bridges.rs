//! Tor bridge lines (#421): for a network that blocks Tor.
//!
//! One strict parser for both sides, so the client (embedded Arti, behind the `bridges` cargo
//! feature) and the node (C Tor, a generated `torrc`) accept exactly the same lines. A line is
//! what BridgeDB and a bridge operator hand out, with or without the leading `Bridge` word:
//!
//! ```text
//! 192.0.2.7:443 0123456789ABCDEF0123456789ABCDEF01234567
//! obfs4 192.0.2.8:9001 0123456789ABCDEF0123456789ABCDEF01234567 cert=... iat-mode=0
//! webtunnel [2001:db8::1]:443 0123456789ABCDEF0123456789ABCDEF01234567 url=https://example.com/x
//! ```
//!
//! Every line names a numeric address and the bridge's 40-hex fingerprint. Anything else is
//! refused, control characters first: a line is copied into a `torrc`, where a newline would
//! start a directive of the writer's choosing.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// How to build a client that can use bridges.
pub const FEATURE_HINT: &str =
    "this build has no bridge support; build with `--features bridges` (cargo build --release -p shadenet-cli --features bridges)";

/// One validated bridge line, normalised to single spaces and no leading `Bridge`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    transport: Option<String>,
    text: String,
}

impl Line {
    /// The pluggable transport the line needs (`obfs4`, `webtunnel`), `None` for a plain bridge.
    pub fn transport(&self) -> Option<&str> {
        self.transport.as_deref()
    }

    /// The line without the `Bridge` word: what Arti parses and what follows `Bridge ` in a torrc.
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

fn is_fingerprint(word: &str) -> bool {
    word.len() == 40 && word.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_transport_name(word: &str) -> bool {
    // a C identifier, as Tor's pt-spec has it
    word.bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Parse one bridge line. The error never repeats the line: a private bridge is a secret.
pub fn parse_line(raw: &str) -> Result<Line, String> {
    if raw.chars().any(|c| c.is_control() && c != '\t') {
        return Err("contains a control character (a bridge line is one line)".into());
    }
    if !raw.is_ascii() {
        return Err("contains a non-ASCII character".into());
    }
    let mut words: Vec<&str> = raw.split_ascii_whitespace().collect();
    if words
        .first()
        .is_some_and(|word| word.eq_ignore_ascii_case("bridge"))
    {
        words.remove(0);
    }
    let Some(first) = words.first().copied() else {
        return Err("is empty".into());
    };
    let (transport, rest) = if first.parse::<SocketAddr>().is_ok() {
        (None, &words[..])
    } else if is_transport_name(first) {
        (Some(first.to_string()), &words[1..])
    } else {
        return Err("must start with a transport name or a numeric address:port".into());
    };
    let Some(address) = rest.first() else {
        return Err("has no address:port".into());
    };
    if address.parse::<SocketAddr>().is_err() {
        return Err("needs a numeric address:port (IPv4 a.b.c.d:port or IPv6 [addr]:port)".into());
    }
    match rest.get(1) {
        Some(word) if is_fingerprint(word) => {}
        _ => return Err("needs the bridge's 40-hex fingerprint after the address".into()),
    }
    let arguments = &rest[2..];
    if transport.is_none() && !arguments.is_empty() {
        return Err("has key=value arguments but names no transport".into());
    }
    for argument in arguments {
        match argument.split_once('=') {
            Some((key, _)) if !key.is_empty() => {}
            _ => return Err("has a transport argument that is not key=value".into()),
        }
    }
    Ok(Line {
        transport,
        text: words.join(" "),
    })
}

/// Validate a list of lines (a `config.toml` array, repeated `--bridge` flags).
pub fn parse_lines<S: AsRef<str>>(lines: &[S]) -> Result<Vec<Line>, String> {
    lines
        .iter()
        .enumerate()
        .map(|(index, line)| {
            parse_line(line.as_ref()).map_err(|e| format!("bridge line {} {e}", index + 1))
        })
        .collect()
}

/// Split the `SHADENET_BRIDGES` form: lines separated by commas. A control character is not a
/// separator, so a value with a newline in it is refused rather than read as two lines.
pub fn split_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .filter(|part| !part.trim().is_empty())
        .map(|part| part.trim_matches(' ').to_string())
        .collect()
}

/// [`split_list`] then [`parse_lines`].
pub fn parse_list(raw: &str) -> Result<Vec<Line>, String> {
    parse_lines(&split_list(raw))
}

/// The helper programs that speak `transport`, in the order they are looked for on PATH.
pub fn helper_names(transport: &str) -> &'static [&'static str] {
    match transport {
        "obfs4" => &["obfs4proxy", "lyrebird"],
        "webtunnel" => &["webtunnel-client", "lyrebird"],
        _ => &[],
    }
}

/// The first executable called `name` on PATH.
pub fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable(candidate))
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// Bridge lines with the helper program each transport runs through.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    pub lines: Vec<Line>,
    /// `(transport, helper path)`, one entry per transport the lines name, in first-use order.
    pub helpers: Vec<(String, PathBuf)>,
}

impl Settings {
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// Pair every transport in `lines` with its helper: `helper` when given (one program for
    /// every transport, as `lyrebird` is), else the first of [`helper_names`] on PATH.
    pub fn resolve(lines: Vec<Line>, helper: Option<&Path>) -> Result<Self, String> {
        Self::resolve_with(lines, helper, &find_on_path, &is_executable)
    }

    /// [`Settings::resolve`] with the PATH lookup and the file check injected, for tests.
    pub fn resolve_with(
        lines: Vec<Line>,
        helper: Option<&Path>,
        find: &dyn Fn(&str) -> Option<PathBuf>,
        executable: &dyn Fn(&Path) -> bool,
    ) -> Result<Self, String> {
        if let Some(helper) = helper {
            let text = helper.to_string_lossy();
            if !helper.is_absolute() {
                return Err(format!("bridge helper {text:?} must be an absolute path"));
            }
            if text.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(
                    "bridge helper path must not contain whitespace or control characters".into(),
                );
            }
        }
        let mut helpers: Vec<(String, PathBuf)> = Vec::new();
        for transport in lines.iter().filter_map(Line::transport) {
            if helpers.iter().any(|(name, _)| name == transport) {
                continue;
            }
            let path = match helper {
                Some(helper) if executable(helper) => helper.to_path_buf(),
                Some(helper) => {
                    return Err(format!(
                        "bridge helper {} is not an executable file",
                        helper.display()
                    ))
                }
                None => {
                    let names = helper_names(transport);
                    if names.is_empty() {
                        return Err(format!(
                            "no known helper program for the {transport} transport; name one with SHADENET_BRIDGE_HELPER (an absolute path)"
                        ));
                    }
                    names.iter().find_map(|name| find(name)).ok_or_else(|| {
                        format!(
                            "the {transport} transport needs {} on PATH (or SHADENET_BRIDGE_HELPER set to its absolute path)",
                            names.join(" or ")
                        )
                    })?
                }
            };
            helpers.push((transport.to_string(), path));
        }
        Ok(Self { lines, helpers })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "0123456789ABCDEF0123456789ABCDEF01234567";

    #[test]
    fn plain_obfs4_and_webtunnel_lines_parse_and_normalise() {
        let plain = parse_line(&format!("Bridge 192.0.2.7:443 {FP}")).unwrap();
        assert_eq!(plain.transport(), None);
        assert_eq!(plain.as_str(), format!("192.0.2.7:443 {FP}"));
        let obfs4 = parse_line(&format!(
            "  obfs4   192.0.2.8:9001 {FP}\tcert=AbC+/d iat-mode=0 "
        ))
        .unwrap();
        assert_eq!(obfs4.transport(), Some("obfs4"));
        assert_eq!(
            obfs4.as_str(),
            format!("obfs4 192.0.2.8:9001 {FP} cert=AbC+/d iat-mode=0")
        );
        let webtunnel = parse_line(&format!(
            "bridge webtunnel [2001:db8::1]:443 {FP} url=https://example.com/p?a=b ver=0.0.1"
        ))
        .unwrap();
        assert_eq!(webtunnel.transport(), Some("webtunnel"));
        assert!(webtunnel
            .as_str()
            .starts_with("webtunnel [2001:db8::1]:443 "));
    }

    #[test]
    fn malformed_and_injected_lines_are_refused_without_echoing_them() {
        for (line, needle) in [
            (String::new(), "is empty"),
            ("Bridge".to_string(), "is empty"),
            (format!("192.0.2.7 {FP}"), "numeric address:port"),
            (format!("bridge.example.com:443 {FP}"), "must start with"),
            (
                format!("obfs4 bridge.example.com:443 {FP}"),
                "numeric address:port",
            ),
            ("obfs4".to_string(), "no address:port"),
            ("192.0.2.7:443".to_string(), "40-hex fingerprint"),
            ("192.0.2.7:443 0123".to_string(), "40-hex fingerprint"),
            (format!("192.0.2.7:443 {FP} cert=x"), "names no transport"),
            (
                format!("obfs4 192.0.2.7:443 {FP} iat-mode"),
                "not key=value",
            ),
            (format!("obfs4 192.0.2.7:443 {FP} =x"), "not key=value"),
            (format!("ob-fs4 192.0.2.7:443 {FP}"), "must start with"),
            (
                format!("192.0.2.7:443 {FP}\nSocksPort 0.0.0.0:9050"),
                "control character",
            ),
            (format!("192.0.2.7:443 {FP}\r"), "control character"),
            (format!("192.0.2.7:443 {FP}\0"), "control character"),
            (format!("192.0.2.7:443 {FP}\u{a0}"), "non-ASCII"),
        ] {
            let error = parse_line(&line).unwrap_err();
            assert!(error.contains(needle), "{line:?}: {error}");
            assert!(!error.contains(FP), "the error repeats the line: {error}");
        }
    }

    #[test]
    fn a_list_is_comma_separated_and_a_newline_is_never_a_separator() {
        let lines = parse_list(&format!(
            " 192.0.2.7:443 {FP} , obfs4 192.0.2.8:9001 {FP} cert=x ,, "
        ))
        .unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1].transport(), Some("obfs4"));
        assert!(parse_list("").unwrap().is_empty());
        let injected =
            parse_list(&format!("192.0.2.7:443 {FP}\nBridge 192.0.2.9:443 {FP}")).unwrap_err();
        assert_eq!(
            injected,
            "bridge line 1 contains a control character (a bridge line is one line)"
        );
        let second = parse_list(&format!("192.0.2.7:443 {FP},nonsense")).unwrap_err();
        assert!(second.starts_with("bridge line 2 "), "{second}");
    }

    #[test]
    fn every_transport_gets_a_helper_or_a_named_reason() {
        let lines = parse_list(&format!(
            "192.0.2.7:443 {FP},obfs4 192.0.2.8:9001 {FP} cert=x,obfs4 192.0.2.9:9001 {FP} cert=y,webtunnel 192.0.2.10:443 {FP} url=https://example.com/"
        ))
        .unwrap();
        let find = |name: &str| (name == "lyrebird").then(|| PathBuf::from("/usr/bin/lyrebird"));
        let settings = Settings::resolve_with(lines.clone(), None, &find, &|_| true).unwrap();
        assert_eq!(
            settings.helpers,
            vec![
                ("obfs4".to_string(), PathBuf::from("/usr/bin/lyrebird")),
                ("webtunnel".to_string(), PathBuf::from("/usr/bin/lyrebird")),
            ]
        );
        assert_eq!(settings.lines.len(), 4);

        let only_obfs4 =
            |name: &str| (name == "obfs4proxy").then(|| PathBuf::from("/usr/bin/obfs4proxy"));
        let missing =
            Settings::resolve_with(lines.clone(), None, &only_obfs4, &|_| true).unwrap_err();
        assert_eq!(
            missing,
            "the webtunnel transport needs webtunnel-client or lyrebird on PATH (or SHADENET_BRIDGE_HELPER set to its absolute path)"
        );

        let explicit = Settings::resolve_with(
            lines.clone(),
            Some(Path::new("/opt/pt/lyrebird")),
            &|_| None,
            &|_| true,
        )
        .unwrap();
        assert!(explicit
            .helpers
            .iter()
            .all(|(_, path)| path == Path::new("/opt/pt/lyrebird")));
        for (helper, needle) in [
            ("lyrebird", "must be an absolute path"),
            ("/opt/my pt/lyrebird", "whitespace or control"),
            (
                "/opt/pt/lyrebird\nSocksPort 0.0.0.0:9050",
                "whitespace or control",
            ),
        ] {
            let error =
                Settings::resolve_with(lines.clone(), Some(Path::new(helper)), &|_| None, &|_| {
                    true
                })
                .unwrap_err();
            assert!(error.contains(needle), "{helper:?}: {error}");
        }
        let absent = Settings::resolve_with(
            lines,
            Some(Path::new("/opt/pt/lyrebird")),
            &|_| None,
            &|_| false,
        )
        .unwrap_err();
        assert_eq!(
            absent,
            "bridge helper /opt/pt/lyrebird is not an executable file"
        );

        let snowflake =
            parse_list(&format!("snowflake 192.0.2.3:80 {FP} fronts=a.example")).unwrap();
        let unknown = Settings::resolve_with(snowflake, None, &|_| None, &|_| true).unwrap_err();
        assert!(unknown.contains("no known helper program for the snowflake transport"));

        // plain bridges need no helper at all, and an unused helper is not looked at
        let plain = parse_list(&format!("192.0.2.7:443 {FP}")).unwrap();
        let settings = Settings::resolve_with(plain, None, &|_| None, &|_| false).unwrap();
        assert!(settings.helpers.is_empty() && !settings.is_empty());
    }
}

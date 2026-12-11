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
///
/// The accepted grammar is the part of a bridge line that survives a `torrc` unchanged: C Tor
/// reads `#` in an unquoted value as the start of a comment and a trailing `\` as a line
/// continuation (`confline.c`), so neither is accepted anywhere in a line.
pub fn parse_line(raw: &str) -> Result<Line, String> {
    if raw.chars().any(|c| c.is_control() && c != '\t') {
        return Err("contains a control character (a bridge line is one line)".into());
    }
    if !raw.is_ascii() {
        return Err("contains a non-ASCII character".into());
    }
    if raw.contains('#') || raw.contains('\\') {
        return Err("contains `#` or `\\`, which a Tor configuration cannot carry".into());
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
    match address.parse::<SocketAddr>() {
        Err(_) => {
            return Err(
                "needs a numeric address:port (IPv4 a.b.c.d:port or IPv6 [addr]:port)".into(),
            )
        }
        // Tor refuses port 0 and logs the endpoint it refused: catch it here, unprinted
        Ok(address) if address.port() == 0 => return Err("has port 0".into()),
        Ok(_) => {}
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

/// [`parse_lines`], then refuse a non-empty list on a build without the `bridges` feature, so a
/// caller asked to use bridges never dials Tor directly instead.
pub fn check_lines<S: AsRef<str>>(lines: &[S]) -> Result<Vec<Line>, String> {
    let parsed = parse_lines(lines)?;
    if !parsed.is_empty() && !cfg!(feature = "bridges") {
        return Err(format!(
            "{} bridge line(s) are configured but {FEATURE_HINT}",
            parsed.len()
        ));
    }
    Ok(parsed)
}

/// Split the `SHADENET_BRIDGES` form: lines separated by commas. The raw value is checked
/// before anything is trimmed or split, so a control character is never a separator and never
/// trimmed away. A value that is set but names no line (`,`, blanks) is an error, not "no
/// bridges": an override meant to configure bridges must not erase a valid policy below it.
pub fn split_list(raw: &str) -> Result<Vec<String>, String> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if raw.chars().any(|c| c.is_control() && c != '\t') {
        return Err("bridge list contains a control character (a bridge line is one line)".into());
    }
    let parts: Vec<String> = raw
        .split(',')
        .filter(|part| !part.trim().is_empty())
        .map(|part| part.trim().to_string())
        .collect();
    if parts.is_empty() {
        return Err("bridge list is set but names no bridge line; unset it for no bridges".into());
    }
    Ok(parts)
}

/// [`split_list`] then [`parse_lines`].
pub fn parse_list(raw: &str) -> Result<Vec<Line>, String> {
    parse_lines(&split_list(raw)?)
}

/// The helper programs that speak `transport`, in the order they are looked for on PATH.
pub fn helper_names(transport: &str) -> &'static [&'static str] {
    match transport {
        "obfs4" => &["obfs4proxy", "lyrebird"],
        "webtunnel" => &["webtunnel-client", "lyrebird"],
        _ => &[],
    }
}

/// The extensions an executable name may carry on this platform: none first, then `PATHEXT`
/// on Windows (default `.COM;.EXE;.BAT;.CMD`); none elsewhere.
pub fn executable_extensions(windows: bool, pathext: Option<&str>) -> Vec<String> {
    let mut exts = vec![String::new()];
    if windows {
        exts.extend(
            pathext
                .unwrap_or(".COM;.EXE;.BAT;.CMD")
                .split(';')
                .filter(|ext| ext.starts_with('.') && ext.len() > 1)
                .map(str::to_ascii_lowercase),
        );
    }
    exts
}

/// The first executable called `name` (with one of `extensions`) in the `path` list. Relative
/// directories are skipped: the working directory is no place to find a program Tor runs.
pub fn find_in_path(
    path: &std::ffi::OsStr,
    name: &str,
    extensions: &[String],
    executable: &dyn Fn(&Path) -> bool,
) -> Option<PathBuf> {
    std::env::split_paths(path)
        .filter(|dir| dir.is_absolute())
        .flat_map(|dir| {
            extensions
                .iter()
                .map(move |ext| dir.join(format!("{name}{ext}")))
                .collect::<Vec<_>>()
        })
        .find(|candidate| executable(candidate))
}

/// The first executable called `name` on PATH (`name.exe` and the rest of `PATHEXT` on Windows).
pub fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let pathext = std::env::var("PATHEXT").ok();
    let extensions = executable_extensions(cfg!(windows), pathext.as_deref());
    find_in_path(&path, name, &extensions, &is_executable)
}

/// The helper path as the single `torrc` token C Tor will execute, or why it cannot be one.
///
/// C Tor splits the `ClientTransportPlugin` value on whitespace into argv (`config.c`), reads
/// `#` as a comment and a trailing `\` as a continuation in an unquoted value, and ends a
/// directive at a newline (`confline.c`). Quoting is no fix, so a path that cannot be written
/// losslessly as one token is refused. Applies to every resolved helper, explicit or from PATH.
pub fn torrc_helper_path(path: &Path) -> Result<&str, String> {
    let Some(text) = path.to_str() else {
        return Err(
            "bridge helper path is not valid UTF-8, so a Tor configuration cannot name it".into(),
        );
    };
    if !path.is_absolute() {
        return Err("bridge helper path must be absolute".into());
    }
    if text
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '#' | '\\' | '"'))
    {
        return Err(
            "bridge helper path contains whitespace, a control character, `#`, `\\` or `\"`, which a Tor configuration cannot carry as one program path; install the helper under a plain path or set SHADENET_BRIDGE_HELPER to one".into(),
        );
    }
    Ok(text)
}

/// A regular file with an execute bit (any regular file off Unix). The program, its directory
/// and PATH are local trust inputs: whoever can write them decides what runs.
pub fn is_executable(path: &Path) -> bool {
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
    /// Several transports may share one helper (`lyrebird`); consumers group per distinct path.
    pub helpers: Vec<(String, PathBuf)>,
}

impl Settings {
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// The helpers grouped per distinct program, each with the transports it serves.
    pub fn programs(&self) -> Vec<(&Path, Vec<&str>)> {
        let mut programs: Vec<(&Path, Vec<&str>)> = Vec::new();
        for (transport, path) in &self.helpers {
            match programs.iter_mut().find(|(program, _)| program == path) {
                Some((_, transports)) => transports.push(transport),
                None => programs.push((path, vec![transport])),
            }
        }
        programs
    }

    /// Every helper path can be written into a `torrc` as the program C Tor will execute.
    pub fn check_torrc(&self) -> Result<(), String> {
        for (_, path) in &self.helpers {
            torrc_helper_path(path)?;
        }
        Ok(())
    }

    /// `text` with every word of every bridge line (address, IP, fingerprint, argument value)
    /// replaced by `<bridge>`, for diagnostics from programs that may quote them (C Tor).
    pub fn scrub(&self, text: &str) -> String {
        let mut words: Vec<String> = Vec::new();
        for line in &self.lines {
            let skip = usize::from(line.transport.is_some());
            for word in line.text.split(' ').skip(skip) {
                words.push(word.to_string());
                if let Some((_, value)) = word.split_once('=') {
                    if value.len() >= 4 {
                        words.push(value.to_string());
                    }
                }
                if let Ok(address) = word.parse::<SocketAddr>() {
                    words.push(address.ip().to_string());
                }
            }
        }
        words.sort_by_key(|w| std::cmp::Reverse(w.len()));
        words.dedup();
        let mut out = text.to_string();
        for word in words.iter().filter(|w| !w.is_empty()) {
            out = out.replace(word.as_str(), "<bridge>");
        }
        out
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
            // Arti takes the path literally (a Windows `Program Files` path is fine there);
            // the stricter C Tor rule is `check_torrc`, applied by the node's renderer.
            if text.chars().any(char::is_control) {
                return Err("bridge helper path must not contain control characters".into());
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
            "bridge list contains a control character (a bridge line is one line)"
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
            (
                "/opt/pt/lyrebird\nSocksPort 0.0.0.0:9050",
                "control characters",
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

    #[test]
    fn torrc_comment_and_continuation_bytes_and_port_zero_are_refused() {
        for (line, needle) in [
            (format!("obfs4 192.0.2.8:9001 {FP} cert=ab#cd"), "`#`"),
            (format!("obfs4 192.0.2.8:9001 {FP} cert=abcd\\"), "`#` or"),
            (format!("obfs4 192.0.2.8:9001 {FP} #cert=x"), "`#`"),
            (format!("192.0.2.7:0 {FP}"), "port 0"),
            (format!("obfs4 [2001:db8::1]:0 {FP} cert=x"), "port 0"),
        ] {
            let error = parse_line(&line).unwrap_err();
            assert!(error.contains(needle), "{line:?}: {error}");
            assert!(!error.contains(FP) && !error.contains("192.0.2"), "{error}");
        }
        // what is accepted round-trips: two records stay two, arguments survive byte for byte
        let a = format!("obfs4 192.0.2.8:9001 {FP} cert=AbC+/d=\"q\" iat-mode=0");
        let b = format!("webtunnel 192.0.2.9:443 {FP} url=https://example.com/p?a=b&c=d");
        let lines = parse_list(&format!("{a},{b}")).unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].as_str(), a);
        assert_eq!(lines[1].as_str(), b);
    }

    #[test]
    fn a_set_list_that_names_no_line_is_an_error_not_no_bridges() {
        assert_eq!(split_list("").unwrap(), Vec::<String>::new());
        for raw in [",", " , ,", "   ", "\t"] {
            let error = split_list(raw).unwrap_err();
            assert!(error.contains("names no bridge line"), "{raw:?}: {error}");
        }
        // a control character is refused before trimming can strip it
        for raw in [
            format!("192.0.2.7:443 {FP}\n"),
            format!("\r192.0.2.7:443 {FP}"),
            format!("192.0.2.7:443 {FP}\u{0b}"),
        ] {
            let error = split_list(&raw).unwrap_err();
            assert!(error.contains("control character"), "{raw:?}: {error}");
        }
    }

    #[test]
    fn the_torrc_helper_path_is_one_lossless_token() {
        assert_eq!(
            torrc_helper_path(Path::new("/usr/bin/obfs4proxy")).unwrap(),
            "/usr/bin/obfs4proxy"
        );
        for bad in [
            "/opt/my pt/lyrebird",
            "/opt/pt/lyrebird\nSocksPort 0.0.0.0:9050",
            "/opt/pt#x/lyrebird",
            "/opt/pt/lyrebird\\",
            "/opt/\"pt\"/lyrebird",
            "/opt/pt/lyre\tbird",
            "relative/lyrebird",
        ] {
            assert!(torrc_helper_path(Path::new(bad)).is_err(), "{bad:?}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;
            let lossy = std::ffi::OsStr::from_bytes(b"/opt/pt\xff/lyrebird");
            let error = torrc_helper_path(Path::new(lossy)).unwrap_err();
            assert!(error.contains("UTF-8"), "{error}");
        }
    }

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "shadenet-bridges-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    fn executable_at(path: &Path) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_helper_found_on_a_real_path_is_checked_like_an_explicit_one() {
        let dir = scratch("path");
        let spaced = dir.join("my pt");
        let hashed = dir.join("pt#x");
        executable_at(&spaced.join("obfs4proxy"));
        executable_at(&hashed.join("lyrebird"));
        let plain = dir.join("plain");
        executable_at(&plain.join("lyrebird"));
        let exts = executable_extensions(false, None);
        let lines = parse_list(&format!("obfs4 192.0.2.8:9001 {FP} cert=x")).unwrap();
        for (path_dirs, expect_ok) in [
            (vec![spaced.clone()], false),
            (vec![hashed.clone()], false),
            (vec![PathBuf::from("relative"), plain.clone()], true),
        ] {
            let path = std::env::join_paths(&path_dirs).unwrap();
            let find = |name: &str| find_in_path(&path, name, &exts, &is_executable);
            let settings = Settings::resolve_with(lines.clone(), None, &find, &is_executable)
                .expect("found on PATH");
            assert_eq!(settings.check_torrc().is_ok(), expect_ok, "{path_dirs:?}");
        }
        // a non-executable file on PATH is not found
        let dead = dir.join("dead");
        std::fs::create_dir_all(&dead).unwrap();
        std::fs::write(dead.join("obfs4proxy"), "").unwrap();
        let path = std::env::join_paths([&dead]).unwrap();
        assert!(find_in_path(&path, "obfs4proxy", &exts, &is_executable).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_style_installs_are_found_by_their_extension() {
        let exts = executable_extensions(true, Some(".COM;.EXE;.BAT;;bogus"));
        assert_eq!(exts, vec!["", ".com", ".exe", ".bat"]);
        assert_eq!(executable_extensions(false, Some(".EXE")), vec![""]);
        let dir = scratch("win");
        let program_files = dir.join("Program Files").join("Tor Browser");
        std::fs::create_dir_all(&program_files).unwrap();
        std::fs::write(program_files.join("lyrebird.exe"), "MZ").unwrap();
        let path = std::env::join_paths([&program_files]).unwrap();
        let regular = |p: &Path| p.is_file();
        let found = find_in_path(&path, "lyrebird", &exts, &regular).unwrap();
        assert_eq!(found, program_files.join("lyrebird.exe"));
        // Arti takes the path literally, so the client resolves it; C Tor cannot carry it
        let lines = parse_list(&format!("obfs4 192.0.2.8:9001 {FP} cert=x")).unwrap();
        let settings = Settings::resolve_with(lines, Some(&found), &|_| None, &regular).unwrap();
        assert!(settings.check_torrc().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scrub_removes_every_identifying_word() {
        let marker = "Zq9MarkerCertValue";
        let lines = parse_list(&format!(
            "obfs4 198.51.100.77:9443 {FP} cert={marker} iat-mode=0"
        ))
        .unwrap();
        let settings = Settings {
            lines,
            helpers: Vec::new(),
        };
        let tor = format!(
            "[warn] Bridge line 198.51.100.77:9443 {FP} cert={marker} refused (198.51.100.77)"
        );
        let scrubbed = settings.scrub(&tor);
        for secret in [marker, FP, "198.51.100.77"] {
            assert!(!scrubbed.contains(secret), "{scrubbed}");
        }
        assert!(scrubbed.contains("[warn]"));
    }
}

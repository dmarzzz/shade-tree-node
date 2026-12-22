//! Spare-bandwidth mode (`SHADENET_SPARE=on`, issue #475): the node takes new relay work only
//! while the connection it shares is quiet, and stops taking it when the household comes back.
//!
//! Three parts, each testable without the others:
//!
//! - [`Sampler`] turns readings of a cumulative counter or a rate feed into one number, the
//!   household's rate, with this node's own relay traffic taken out. Without that subtraction a
//!   node that fills the spare capacity would read its own traffic as a busy household, pause,
//!   see quiet, resume, and flip forever.
//! - [`Controller`] is the state machine: two thresholds, a dwell before admission, the
//!   quiet-hours fallback. It takes the time as an argument and does no IO.
//! - [`Meter`] is the monthly data cap. Bytes are debited before they are forwarded, out of an
//!   allowance that is on disk before it is used, so neither concurrent tunnels nor a crash can
//!   carry the month past the cap.
//!
//! A pause stops new tunnels and new session books only. Open tunnels keep the shape they were
//! admitted with, and a live book may still spend its tickets (a book lives 90 s), because
//! cutting them would punish the member for the household's timing. The monthly cap is the one
//! hard stop: at it, open tunnels close too.
//!
//! Everything that is unknown reads as "do not admit": no reading yet, a stale or malformed
//! feed, a counter that went backwards, a clock that cannot be read, a usage file that cannot be
//! written. Nothing here inspects a packet or tells one device from another, and a measured rate
//! is never logged.

use std::collections::VecDeque;
use std::future::Future;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use shadenet_service::clock;
use shadenet_service::metrics::Registry;
use tokio::sync::watch;

use crate::knobs::parse_bandwidth;
use crate::status::Status;
use crate::tunnel::{Cap, Close};

/// The wire refusal while paused. The `upstream:` prefix is what makes the clients already
/// deployed carry on: the Rust client, and the JavaScript client for a plain tunnel (not for a
/// new session book), take an `upstream:*` refusal to another node, while the Rust client treats a reason it does not know (and
/// `too-many-connections`) as final. It is sent before the proof is looked at, so this node
/// records no spend; the retry elsewhere can still cost the client a second slot.
pub(crate) const REASON_RELAY_PAUSED: &str = "upstream:relay-paused";

const POLL: Duration = Duration::from_secs(5);
/// A read that takes longer than this counts as a failed read, so a hung mount cannot freeze
/// the controller in the admitting state.
const READ_TIMEOUT: Duration = Duration::from_secs(2);
const FEED_MAX_BYTES: u64 = 4096;
/// Two samples closer than this are not turned into a rate: feeds stamp whole seconds, and one
/// second of rounding on a one-second span is a 100% error.
const MIN_SPAN_MS: u64 = 4_000;
/// How far ahead of this host's clock a feed's timestamp may be.
const MAX_SKEW_MS: u64 = 5_000;
/// Bytes on the line per relayed payload byte in each direction: Tor cells, TLS and TCP/IP
/// headers. An estimate; what it misses stays counted as household traffic.
const LINE_OVERHEAD: f64 = 1.1;
/// Line bytes per ten payload bytes against the monthly cap: both crossings, with
/// [`LINE_OVERHEAD`]. Whole numbers, so that the ceiling is exact.
const LINE_PER_TEN: u64 = 22;
/// Line bytes put on disk as used ahead of their use. A crash over-counts by at most this much,
/// and a node relaying 10 Mbit/s writes the file about every three seconds.
const RESERVE_BYTES: u64 = 8_000_000;
const HISTORY_MAX: usize = 2048;
/// How often `status.json` is refreshed while the state stands still.
const STATUS_EVERY_MS: u64 = 60_000;

const DEFAULT_QUIET_BELOW: u64 = 128 * 1024;
const DEFAULT_BUSY_FACTOR: u64 = 4;
const DEFAULT_QUIET_SECONDS: u64 = 600;
const DEFAULT_STALE_SECONDS: u64 = 60;
const DEFAULT_HOURS_BANDWIDTH: u64 = 256 * 1024;
const MIN_SECONDS: u64 = 10;
const MAX_SECONDS: u64 = 86_400;
const MAX_STALE_SECONDS: u64 = 3_600;
const GB: u64 = 1_000_000_000;
const STATE_SCHEMA: &str = "shadenet-spare-usage-v1";

// ---------------------------------------------------------------- settings

/// The settings as text, the same from the knobs and from the `SHADE_TREE_SPARE*` variables.
#[derive(Debug, Clone, Default)]
pub(crate) struct Raw {
    pub(crate) enabled: String,
    pub(crate) signal: String,
    pub(crate) quiet_below: String,
    pub(crate) busy_above: String,
    pub(crate) quiet_seconds: String,
    pub(crate) stale_seconds: String,
    pub(crate) hours: String,
    pub(crate) hours_bandwidth: String,
    pub(crate) monthly_gb: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Source {
    /// A JSON file the operator's router hook rewrites (see [`parse_feed`]).
    File(PathBuf),
    /// This host's own interface counters. Named explicitly only: on most home networks they
    /// miss every other device.
    Interface(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Settings {
    pub(crate) source: Option<Source>,
    pub(crate) quiet_below: u64,
    pub(crate) busy_above: u64,
    pub(crate) quiet_window: Duration,
    pub(crate) stale: Duration,
    pub(crate) hours: Hours,
    pub(crate) hours_bandwidth: u64,
    pub(crate) monthly_bytes: Option<u64>,
}

impl Raw {
    /// Every setting with its variable name (without the prefix) and `node.toml` key.
    pub(crate) fn fields(&self) -> [(&'static str, &'static str, &str); 9] {
        [
            ("SPARE", "spare", &self.enabled),
            ("SPARE_SIGNAL", "spare_signal", &self.signal),
            ("SPARE_QUIET_BELOW", "spare_quiet_below", &self.quiet_below),
            ("SPARE_BUSY_ABOVE", "spare_busy_above", &self.busy_above),
            (
                "SPARE_QUIET_SECONDS",
                "spare_quiet_seconds",
                &self.quiet_seconds,
            ),
            (
                "SPARE_STALE_SECONDS",
                "spare_stale_seconds",
                &self.stale_seconds,
            ),
            ("SPARE_HOURS", "spare_hours", &self.hours),
            (
                "SPARE_HOURS_BANDWIDTH",
                "spare_hours_bandwidth",
                &self.hours_bandwidth,
            ),
            ("SPARE_MONTHLY_GB", "spare_monthly_gb", &self.monthly_gb),
        ]
    }

    /// The settings that do nothing because the mode is off. Worth a warning: a monthly cap
    /// that is set and not enforced is a surprise.
    pub(crate) fn ignored(&self) -> Vec<&'static str> {
        if self.is_on() {
            return Vec::new();
        }
        self.fields()
            .into_iter()
            .skip(1)
            .filter(|(_, _, value)| !value.trim().is_empty())
            .map(|(_, key, _)| key)
            .collect()
    }

    pub(crate) fn is_on(&self) -> bool {
        matches!(
            self.enabled.trim().to_ascii_lowercase().as_str(),
            "on" | "1" | "true" | "yes"
        )
    }

    /// `Ok(None)` when the mode is off; otherwise the settings or every problem at once. A bad
    /// value is refused rather than replaced by a default: a mistyped threshold or cap that
    /// silently became another number is what the operator would find on the bill.
    pub(crate) fn parse(&self) -> Result<Option<Settings>, Vec<String>> {
        let enabled = self.enabled.trim().to_ascii_lowercase();
        if !self.is_on() {
            return match enabled.as_str() {
                "" | "off" | "0" | "false" | "no" => Ok(None),
                other => Err(vec![format!("spare: on or off (got {other})")]),
            };
        }
        let mut errors = Vec::new();
        let source = parse_source(&self.signal).unwrap_or_else(|e| {
            errors.push(e);
            None
        });
        let quiet_below = rate(
            "spare_quiet_below",
            &self.quiet_below,
            DEFAULT_QUIET_BELOW,
            &mut errors,
        );
        let busy_above = rate(
            "spare_busy_above",
            &self.busy_above,
            quiet_below.saturating_mul(DEFAULT_BUSY_FACTOR),
            &mut errors,
        );
        if errors.is_empty() && busy_above <= quiet_below {
            errors.push(format!(
                "spare_busy_above: must be above spare_quiet_below, the gap is what keeps the node from flipping (got {busy_above} and {quiet_below} bytes per second)"
            ));
        }
        let quiet_seconds = seconds(
            "spare_quiet_seconds",
            &self.quiet_seconds,
            DEFAULT_QUIET_SECONDS,
            MAX_SECONDS,
            &mut errors,
        );
        let stale_seconds = seconds(
            "spare_stale_seconds",
            &self.stale_seconds,
            DEFAULT_STALE_SECONDS.min(quiet_seconds - 1),
            MAX_STALE_SECONDS,
            &mut errors,
        );
        // Otherwise two readings with silence between them would pass for a quiet window.
        if stale_seconds >= quiet_seconds {
            errors.push(format!(
                "spare_stale_seconds: must be below spare_quiet_seconds (got {stale_seconds} and {quiet_seconds})"
            ));
        }
        let hours = Hours::parse(&self.hours).unwrap_or_else(|e| {
            errors.push(e);
            Hours::default()
        });
        let hours_bandwidth = rate(
            "spare_hours_bandwidth",
            &self.hours_bandwidth,
            DEFAULT_HOURS_BANDWIDTH,
            &mut errors,
        );
        let monthly = self.monthly_gb.trim();
        let monthly_bytes = if monthly.is_empty() {
            None
        } else {
            match monthly
                .parse::<u64>()
                .ok()
                .and_then(|gb| gb.checked_mul(GB))
            {
                Some(bytes) => (bytes > 0).then_some(bytes),
                None => {
                    errors.push(format!(
                        "spare_monthly_gb: a whole number of GB (10^9 bytes), 0 = no cap (got {monthly})"
                    ));
                    None
                }
            }
        };
        if !errors.is_empty() {
            return Err(errors);
        }
        Ok(Some(Settings {
            source,
            quiet_below,
            busy_above,
            quiet_window: Duration::from_secs(quiet_seconds),
            stale: Duration::from_secs(stale_seconds),
            hours,
            hours_bandwidth,
            monthly_bytes,
        }))
    }
}

fn rate(key: &str, raw: &str, default: u64, errors: &mut Vec<String>) -> u64 {
    if raw.trim().is_empty() {
        return default;
    }
    match parse_bandwidth(raw) {
        Some(value) if value > 0 => value,
        _ => {
            errors.push(format!(
                "{key}: bytes per second above 0 with an optional k or m suffix (got {})",
                raw.trim()
            ));
            default
        }
    }
}

fn seconds(key: &str, raw: &str, default: u64, max: u64, errors: &mut Vec<String>) -> u64 {
    let raw = raw.trim();
    if raw.is_empty() {
        return default;
    }
    match raw.parse::<u64>() {
        Ok(value) if (MIN_SECONDS..=max).contains(&value) => value,
        _ => {
            errors.push(format!("{key}: seconds {MIN_SECONDS}..{max} (got {raw})"));
            default
        }
    }
}

fn parse_source(raw: &str) -> Result<Option<Source>, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    if let Some(path) = raw.strip_prefix("file:") {
        if Path::new(path).is_absolute() {
            return Ok(Some(Source::File(PathBuf::from(path))));
        }
    } else if let Some(name) = raw.strip_prefix("interface:") {
        // the name becomes a path component under /sys/class/net, so no separator and no dot
        // directory gets through; 15 bytes is the kernel's own limit
        let ok = (1..=15).contains(&name.len())
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if ok {
            return Ok(Some(Source::Interface(name.to_string())));
        }
    }
    Err(format!(
        "spare_signal: file:/absolute/path or interface:<name> (got {raw})"
    ))
}

impl Settings {
    /// One line for the startup log and `check`.
    pub(crate) fn describe(&self) -> String {
        let signal = match &self.source {
            Some(Source::File(path)) => format!("signal file {}", path.display()),
            Some(Source::Interface(name)) => {
                format!("signal interface {name} (this host's counters only)")
            }
            None => "no signal".into(),
        };
        let fallback = if self.hours.is_empty() {
            "paused without a signal".to_string()
        } else {
            format!(
                "quiet hours {} at {} bytes/s without a signal",
                self.hours, self.hours_bandwidth
            )
        };
        let cap = self
            .monthly_bytes
            .map_or("no monthly cap".into(), |b| format!("{} GB/month", b / GB));
        format!(
            "{signal}; admit after {}s below {} bytes/s, pause at {} bytes/s; {fallback}; {cap}",
            self.quiet_window.as_secs(),
            self.quiet_below,
            self.busy_above
        )
    }

    /// True when no combination of events can make this node admit.
    pub(crate) fn never_admits(&self) -> bool {
        self.source.is_none() && self.hours.is_empty()
    }
}

// ---------------------------------------------------------------- quiet hours

/// Daily windows in local time, as minutes of the day: start inclusive, end exclusive. A window
/// whose start is after its end runs over midnight.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Hours(Vec<(u16, u16)>);

impl std::fmt::Display for Hours {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, (start, end)) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(
                f,
                "{:02}:{:02}-{:02}:{:02}",
                start / 60,
                start % 60,
                end / 60,
                end % 60
            )?;
        }
        Ok(())
    }
}

impl Hours {
    fn parse(raw: &str) -> Result<Self, String> {
        let minute = |text: &str| -> Option<u16> {
            let (h, m) = text.trim().split_once(':')?;
            let digits = |s: &str| s.len() == 2 && s.bytes().all(|b| b.is_ascii_digit());
            if !digits(h) || !digits(m) {
                return None;
            }
            let (h, m): (u16, u16) = (h.parse().ok()?, m.parse().ok()?);
            (m < 60 && (h < 24 || (h == 24 && m == 0))).then_some(h * 60 + m)
        };
        let mut windows = Vec::new();
        for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match part
                .split_once('-')
                .and_then(|(a, b)| Some((minute(a)?, minute(b)?)))
            {
                Some((start, end)) if start != end && start < 1440 => windows.push((start, end)),
                _ => {
                    return Err(format!(
                        "spare_hours: HH:MM-HH:MM in local time, comma-separated (got {part})"
                    ))
                }
            }
        }
        Ok(Self(windows))
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn contains(&self, minute: u16) -> bool {
        self.0.iter().any(|(start, end)| {
            if start < end {
                (*start..*end).contains(&minute)
            } else {
                minute >= *start || minute < *end
            }
        })
    }
}

/// The local minute of the day, following `TZ` and the system zone (and so daylight saving).
/// `None` reads as outside every window.
#[cfg(unix)]
fn local_minute(now_ms: u64) -> Option<u16> {
    let secs = libc::time_t::try_from(now_ms / 1000).ok()?;
    // SAFETY: an all-zero `tm` is a valid value of the plain C struct (integers and, on some
    // systems, a zone pointer that may be null).
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers refer to live locals for the length of the call, and localtime_r
    // writes only into the `tm` it is given.
    if unsafe { libc::localtime_r(&secs, &mut tm) }.is_null() {
        return None;
    }
    u16::try_from(tm.tm_hour * 60 + tm.tm_min).ok()
}

#[cfg(not(unix))]
fn local_minute(_now_ms: u64) -> Option<u16> {
    None
}

// ---------------------------------------------------------------- the signal

#[derive(Debug, Clone, Copy, PartialEq)]
enum Values {
    /// Bytes since some earlier moment; a rate needs two of them.
    Counters { down: u64, up: u64 },
    /// Average bytes per second since the feed's previous write.
    Rates { down: f64, up: f64 },
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Sample {
    ts_ms: u64,
    values: Values,
    /// Whether this node's own traffic is part of the figures (true for a WAN counter).
    includes_node: bool,
}

/// The feed file: `{"ts": <unix seconds>, "rxBytes": n, "txBytes": n}` with the WAN port's
/// cumulative counters, or `{"ts": ..., "downBytesPerSecond": n, "upBytesPerSecond": n}`.
/// `"includesNode": false` says the figures leave this node's traffic out. The file is outside
/// input: anything else is an error and never a rate of zero, which would read as quiet.
fn parse_feed(text: &str) -> Result<Sample, String> {
    let value: Value = serde_json::from_str(text).map_err(|_| "not JSON".to_string())?;
    let object = value.as_object().ok_or("not a JSON object")?;
    let ts = object
        .get("ts")
        .and_then(Value::as_f64)
        .filter(|ts| (0.0..1e12).contains(ts))
        .ok_or("ts must be unix seconds")?;
    let includes_node = match object.get("includesNode") {
        None => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("includesNode must be true or false".into()),
    };
    let has = |key: &str| object.contains_key(key);
    let counters = has("rxBytes") || has("txBytes");
    let rates = has("downBytesPerSecond") || has("upBytesPerSecond");
    let values = match (counters, rates) {
        (true, false) => {
            let count = |key: &str| {
                object
                    .get(key)
                    .and_then(Value::as_u64)
                    .ok_or(format!("{key} must be a whole number of bytes"))
            };
            Values::Counters {
                down: count("rxBytes")?,
                up: count("txBytes")?,
            }
        }
        (false, true) => {
            let rate = |key: &str| {
                object
                    .get(key)
                    .and_then(Value::as_f64)
                    .filter(|v| v.is_finite() && *v >= 0.0)
                    .ok_or(format!("{key} must be a number, 0 or more"))
            };
            Values::Rates {
                down: rate("downBytesPerSecond")?,
                up: rate("upBytesPerSecond")?,
            }
        }
        _ => {
            return Err(
                "needs rxBytes and txBytes, or downBytesPerSecond and upBytesPerSecond".into(),
            )
        }
    };
    Ok(Sample {
        ts_ms: (ts * 1000.0) as u64,
        values,
        includes_node,
    })
}

/// A bounded read of a regular file. The type is checked on the open descriptor, so the file
/// cannot be swapped between the check and the read. A symlink as the last component is refused,
/// and a FIFO without a writer does not block the open.
fn read_small(path: &Path) -> Result<String, String> {
    let describe = |e: std::io::Error| e.to_string();
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = options.open(path).map_err(describe)?;
    if !file.metadata().map_err(describe)?.is_file() {
        return Err("not a regular file".into());
    }
    let mut text = String::new();
    file.take(FEED_MAX_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(describe)?;
    if text.len() as u64 > FEED_MAX_BYTES {
        return Err(format!("larger than {FEED_MAX_BYTES} bytes"));
    }
    Ok(text)
}

impl Source {
    fn read(&self) -> Result<Sample, String> {
        match self {
            Self::File(path) => parse_feed(&read_small(path)?),
            Self::Interface(name) => {
                let dir = Path::new("/sys/class/net").join(name).join("statistics");
                let count = |file: &str| -> Result<u64, String> {
                    read_small(&dir.join(file))?
                        .trim()
                        .parse()
                        .map_err(|_| format!("{file} is not a number"))
                };
                Ok(Sample {
                    ts_ms: clock::now_ms(),
                    values: Values::Counters {
                        down: count("rx_bytes")?,
                        up: count("tx_bytes")?,
                    },
                    includes_node: true,
                })
            }
        }
    }

    /// Whether the signal can be read right now, for `check`.
    pub(crate) fn probe(&self) -> Result<(), String> {
        self.read().map(|_| ())
    }
}

/// The household's rate as of one feed write.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Reading {
    ts_ms: u64,
    /// Bytes per second in the busier direction.
    rate: f64,
    /// False when an earlier step already returned this reading.
    fresh: bool,
}

/// Household bytes per second in the busier direction, from consecutive samples.
struct Sampler {
    stale_ms: u64,
    baseline: Option<Sample>,
    reading: Option<Reading>,
    /// `(unix ms, payload bytes relayed so far)`, one per tick, to line this node's own traffic
    /// up with the feed's timestamps.
    relayed: VecDeque<(u64, u64)>,
}

impl Sampler {
    fn new(stale: Duration) -> Self {
        Self {
            stale_ms: u64::try_from(stale.as_millis()).unwrap_or(u64::MAX),
            baseline: None,
            reading: None,
            relayed: VecDeque::new(),
        }
    }

    /// Payload bytes relayed up to `ts_ms`, interpolated between ticks.
    fn relayed_at(&self, ts_ms: u64) -> f64 {
        let mut before: Option<(u64, u64)> = None;
        for &(at, total) in &self.relayed {
            if at >= ts_ms {
                return match before {
                    Some((from, base)) if at > from => {
                        let part = (ts_ms - from) as f64 / (at - from) as f64;
                        base as f64 + (total.saturating_sub(base)) as f64 * part
                    }
                    _ => total as f64,
                };
            }
            before = Some((at, total));
        }
        before.map_or(0.0, |(_, total)| total as f64)
    }

    fn in_date(&self, ts_ms: u64, now_ms: u64) -> bool {
        ts_ms <= now_ms.saturating_add(MAX_SKEW_MS) && now_ms.saturating_sub(ts_ms) <= self.stale_ms
    }

    /// Drop what is known and measure from `baseline` on.
    fn restart(&mut self, baseline: Option<Sample>) {
        self.baseline = baseline;
        self.reading = None;
    }

    /// Fold one read in and return the latest reading while it is in date. `None` is a failed
    /// read. A feed that has not ticked yet leaves the last reading standing; a failed read, a
    /// counter reset or a timestamp from the future ends it at once.
    fn observe(&mut self, now_ms: u64, relayed: u64, sample: Option<Sample>) -> Option<Reading> {
        // a wall clock that stepped back would leave the history out of order
        if self.relayed.back().is_some_and(|(at, _)| *at > now_ms) {
            self.relayed.clear();
            self.restart(None);
        }
        self.relayed.push_back((now_ms, relayed));
        if let Some(reading) = &mut self.reading {
            reading.fresh = false;
        }
        match sample {
            Some(sample) if self.in_date(sample.ts_ms, now_ms) => self.fold(sample, now_ms),
            // merely old: the reading runs out by its own timestamp
            Some(sample)
                if sample.ts_ms <= now_ms
                    && self.baseline.is_none_or(|b| b.ts_ms <= sample.ts_ms) => {}
            _ => self.restart(None),
        }
        // Keep one entry at or before the start of the next window to interpolate from. A feed
        // clock that leads moves that start back by up to the allowed skew.
        let keep_from = self
            .baseline
            .map_or(now_ms, |b| b.ts_ms)
            .saturating_sub(MAX_SKEW_MS);
        while self.relayed.len() > HISTORY_MAX
            || self.relayed.get(1).is_some_and(|(at, _)| *at <= keep_from)
        {
            self.relayed.pop_front();
        }
        self.reading.filter(|r| self.in_date(r.ts_ms, now_ms))
    }

    fn fold(&mut self, sample: Sample, now_ms: u64) {
        let Some(base) = self.baseline else {
            self.baseline = Some(sample);
            return;
        };
        let comparable = match (base.values, sample.values) {
            // a counter that went backwards: a router reboot or a 32-bit wrap
            (Values::Counters { down: d0, up: u0 }, Values::Counters { down: d1, up: u1 }) => {
                d1 >= d0 && u1 >= u0
            }
            (Values::Rates { .. }, Values::Rates { .. }) => true,
            _ => false,
        };
        // The figures cannot be compared, the feed went back in time, or it was silent so long
        // that the average over the gap says nothing about now: start over from here.
        if !comparable || sample.ts_ms < base.ts_ms || sample.ts_ms - base.ts_ms > self.stale_ms {
            self.restart(Some(sample));
            return;
        }
        let span_ms = sample.ts_ms - base.ts_ms;
        if span_ms < MIN_SPAN_MS {
            return;
        }
        self.baseline = Some(sample);
        let span = span_ms as f64 / 1000.0;
        let (down, up) = match (base.values, sample.values) {
            (Values::Counters { down: d0, up: u0 }, Values::Counters { down: d1, up: u1 }) => {
                let rate = |from: u64, to: u64| to.saturating_sub(from) as f64 / span;
                (rate(d0, d1), rate(u0, u1))
            }
            (_, Values::Rates { down, up }) => (down, up),
            _ => return,
        };
        // Every relayed byte comes in once and goes out once, so the node adds the same amount
        // to both directions. The history ends now: with a feed clock that leads, both ends of
        // the window move back together, or it would cover less than the span it is divided by.
        let own = if sample.includes_node {
            let end = sample.ts_ms.min(now_ms);
            let start = end.saturating_sub(span_ms);
            let bytes = self.relayed_at(end) - self.relayed_at(start);
            bytes.max(0.0) / span * LINE_OVERHEAD
        } else {
            0.0
        };
        self.reading = Some(Reading {
            ts_ms: sample.ts_ms,
            rate: (down.max(up) - own).max(0.0),
            fresh: true,
        });
    }
}

// ---------------------------------------------------------------- the state machine

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    /// Admitting: the household has been quiet for the whole window.
    Quiet,
    /// Admitting on the schedule, at the conservative cap, with no signal to go by.
    QuietHours,
    Busy,
    /// Below the busy threshold, but not yet quiet for the whole window.
    Settling,
    SignalMissing,
    OutsideHours,
    DataCap,
}

impl State {
    const ALL: [Self; 7] = [
        Self::Quiet,
        Self::QuietHours,
        Self::Busy,
        Self::Settling,
        Self::SignalMissing,
        Self::OutsideHours,
        Self::DataCap,
    ];

    pub(crate) fn admits(self) -> bool {
        matches!(self, Self::Quiet | Self::QuietHours)
    }

    fn label(self) -> &'static str {
        match self {
            Self::Quiet => "quiet",
            Self::QuietHours => "quiet-hours",
            Self::Busy => "busy",
            Self::Settling => "settling",
            Self::SignalMissing => "signal-missing",
            Self::OutsideHours => "outside-hours",
            Self::DataCap => "data-cap",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Signal {
    NotConfigured,
    Missing,
    Rate(Reading),
}

struct Controller {
    quiet_below: f64,
    busy_above: f64,
    window: Duration,
    state: State,
    /// The first reading of the current quiet run: when it came, and its feed timestamp.
    quiet_since: Option<(Duration, u64)>,
    missing_since: Option<Duration>,
}

impl Controller {
    fn new(settings: &Settings) -> Self {
        Self {
            quiet_below: settings.quiet_below as f64,
            busy_above: settings.busy_above as f64,
            window: settings.quiet_window,
            state: State::SignalMissing,
            quiet_since: None,
            missing_since: None,
        }
    }

    /// `now` is monotonic time since the controller started.
    fn step(&mut self, now: Duration, signal: Signal, in_hours: bool, capped: bool) -> State {
        match signal {
            Signal::Rate(reading) => {
                self.missing_since = None;
                if reading.rate < self.quiet_below {
                    self.quiet_since.get_or_insert((now, reading.ts_ms));
                } else {
                    self.quiet_since = None;
                }
            }
            Signal::Missing => {
                self.quiet_since = None;
                self.missing_since.get_or_insert(now);
            }
            Signal::NotConfigured => {}
        }
        let elapsed = |since: Duration| now.saturating_sub(since) >= self.window;
        // Time alone never completes the window. It takes a new reading, from a feed whose own
        // clock has covered the window too, so a feed that stopped cannot open the node.
        let settled = |reading: Reading| {
            reading.fresh
                && self.quiet_since.is_some_and(|(since, ts_ms)| {
                    let covered = Duration::from_millis(reading.ts_ms.saturating_sub(ts_ms));
                    elapsed(since) && covered >= self.window
                })
        };
        let on_schedule = in_hours && self.state == State::QuietHours;
        self.state = if capped {
            State::DataCap
        } else {
            match signal {
                Signal::Rate(reading) if reading.rate >= self.busy_above => State::Busy,
                // between the thresholds an admitting node stays admitting: the hysteresis
                Signal::Rate(reading) if self.state == State::Quiet || settled(reading) => {
                    State::Quiet
                }
                // the signal came back during quiet hours and does not say busy
                Signal::Rate(_) if on_schedule => State::QuietHours,
                Signal::Rate(_) => State::Settling,
                // A signal that just died may have died while the household was busy, so the
                // schedule takes over only after the same window a quiet reading would need.
                Signal::Missing
                    if on_schedule || (in_hours && self.missing_since.is_some_and(elapsed)) =>
                {
                    State::QuietHours
                }
                Signal::Missing => State::SignalMissing,
                Signal::NotConfigured if in_hours => State::QuietHours,
                Signal::NotConfigured => State::OutsideHours,
            }
        };
        self.state
    }
}

// ---------------------------------------------------------------- the monthly cap

struct Usage {
    /// `YYYY-MM`, UTC.
    month: String,
    /// Debited so far, before the bytes are forwarded.
    line_bytes: u64,
    /// The count the file is known to hold, or more than it was: `line_bytes` may grow up to
    /// here without another write.
    reserved: u64,
    /// Whether the last write of the file worked. While it did not, nothing is granted.
    writable: bool,
}

/// Counts relayed bytes: the running total the sampler subtracts, and the month's use of the
/// line against the cap.
pub(crate) struct Meter {
    relayed: AtomicU64,
    limit: Option<u64>,
    usage: Mutex<Usage>,
    /// True while nothing may be forwarded: the cap is reached or the file cannot be written.
    closed: watch::Sender<bool>,
    file: Option<PathBuf>,
    /// Held over every write of the file, and taken before `usage`.
    disk: Mutex<()>,
    /// Keeps the tunnels waiting for one reservation off the blocking threads.
    queue: tokio::sync::Mutex<()>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// What relaying `payload` bytes costs on the line, rounded up.
fn line_cost(payload: u64) -> u64 {
    payload.saturating_mul(LINE_PER_TEN).div_ceil(10)
}

/// The most payload whose [`line_cost`] fits in `line`.
fn payload_within(line: u64) -> u64 {
    line.saturating_mul(10) / LINE_PER_TEN
}

/// Replace the usage file so that the new count survives a power cut, not only a crash of the
/// process: the contents are synced before the rename and the directory after it.
fn write_usage(path: &Path, month: &str, line_bytes: u64) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let temp = path.with_extension("json.tmp");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    let text = json!({"schema": STATE_SCHEMA, "month": month, "lineBytes": line_bytes});
    file.write_all(format!("{text}\n").as_bytes())?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&temp, path)?;
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

fn month_of(now_ms: u64) -> String {
    clock::iso_date(now_ms).chars().take(7).collect()
}

fn read_usage(path: &Path) -> Result<Option<(String, u64)>, String> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let month = value["month"].as_str().filter(|m| {
        m.len() == 7
            && m.bytes().enumerate().all(|(i, b)| {
                if i == 4 {
                    b == b'-'
                } else {
                    b.is_ascii_digit()
                }
            })
    });
    match (month, value["lineBytes"].as_u64()) {
        (Some(month), Some(used)) if value["schema"] == STATE_SCHEMA => {
            Ok(Some((month.to_string(), used)))
        }
        // Starting from zero would hand out the month's allowance a second time.
        _ => Err(format!(
            "{}: not a spare-bandwidth usage file; repair it, or delete it to start this month's count from zero",
            path.display()
        )),
    }
}

impl Meter {
    fn open(limit: Option<u64>, file: Option<PathBuf>, now_ms: u64) -> Result<Self, String> {
        // the file matters only to the cap; without one nothing is read or written
        let file = file.filter(|_| limit.is_some());
        let saved = match &file {
            Some(path) => read_usage(path)?,
            None => None,
        };
        let (month, line_bytes) = saved.unwrap_or_else(|| (month_of(now_ms), 0));
        let meter = Self {
            relayed: AtomicU64::new(0),
            limit,
            usage: Mutex::new(Usage {
                month,
                line_bytes,
                reserved: line_bytes,
                writable: true,
            }),
            closed: watch::channel(false).0,
            file,
            disk: Mutex::new(()),
            queue: tokio::sync::Mutex::new(()),
        };
        meter.roll(now_ms);
        // a file that cannot be written is found here and not by the first tunnel
        meter.flush();
        Ok(meter)
    }

    /// Count payload bytes the node just relayed, for the sampler. The cap was charged by
    /// [`Meter::grant`] before they went out.
    pub(crate) fn add(&self, bytes: u64) {
        self.relayed.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Debit up to `want` payload bytes from the month and return how many may be forwarded;
    /// fewer than asked for means the tunnel has to end. Each byte crosses the operator's line
    /// twice (in from one side, out to the other), and a provider's data cap counts both,
    /// headers included.
    pub(crate) async fn grant(self: &Arc<Self>, want: usize) -> usize {
        loop {
            if let Some(granted) = self.try_grant(want) {
                return granted;
            }
            let _turn = self.queue.lock().await;
            // the tunnel ahead in the queue may have reserved enough for this one
            if let Some(granted) = self.try_grant(want) {
                return granted;
            }
            // The whole reservation runs in the blocking task, so a tunnel that is dropped here
            // leaves no half-done write behind.
            let meter = Arc::clone(self);
            let reserve = move || meter.reserve(line_cost(want as u64));
            if tokio::task::spawn_blocking(reserve).await.is_err() {
                return 0;
            }
        }
    }

    /// `None` when the bytes fit under the cap but not under what is reserved on disk.
    fn try_grant(&self, want: usize) -> Option<usize> {
        let Some(limit) = self.limit else {
            return Some(want);
        };
        let mut usage = lock(&self.usage);
        if !usage.writable {
            return Some(0);
        }
        let room = payload_within(limit.saturating_sub(usage.line_bytes));
        let granted = usize::try_from(room).map_or(want, |room| room.min(want));
        let after = usage.line_bytes.saturating_add(line_cost(granted as u64));
        if after > usage.reserved {
            return None;
        }
        usage.line_bytes = after;
        self.publish(&usage);
        Some(granted)
    }

    /// Put at least `line` more bytes on disk as used, then allow their use.
    fn reserve(&self, line: u64) {
        let Some(limit) = self.limit else {
            return;
        };
        let _disk = lock(&self.disk);
        let (month, ceiling) = {
            let usage = lock(&self.usage);
            let ahead = usage.line_bytes.saturating_add(line.max(RESERVE_BYTES));
            (usage.month.clone(), ahead.min(limit).max(usage.reserved))
        };
        let written = self.write(&month, ceiling);
        let mut usage = lock(&self.usage);
        // a month that began during the write has nothing reserved yet
        if written.is_ok() && usage.month == month {
            usage.reserved = ceiling;
        }
        self.written(&mut usage, written);
    }

    /// Write the exact count, giving back what was reserved and not used.
    fn flush(&self) {
        let _disk = lock(&self.disk);
        self.settle();
    }

    /// Try the file again after a failed write. Skipped while another write is in progress, so
    /// a hung disk does not collect waiting threads.
    fn retry(&self) {
        let _disk = match self.disk.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            Err(TryLockError::WouldBlock) => return,
        };
        self.settle();
    }

    /// With `disk` held: lower the file to the exact count. The reservation goes first, so
    /// nothing is granted above the count while it is being written, or if that fails.
    fn settle(&self) {
        let (month, count) = {
            let mut usage = lock(&self.usage);
            usage.reserved = usage.line_bytes;
            (usage.month.clone(), usage.line_bytes)
        };
        let written = self.write(&month, count);
        self.written(&mut lock(&self.usage), written);
    }

    fn write(&self, month: &str, line_bytes: u64) -> std::io::Result<()> {
        match &self.file {
            Some(path) => write_usage(path, month, line_bytes),
            None => Ok(()),
        }
    }

    /// Record how a write went. Logged on a change only: a retry comes every tick.
    fn written(&self, usage: &mut Usage, result: std::io::Result<()>) {
        match &result {
            Err(e) if usage.writable => tracing::error!(
                "spare bandwidth: monthly usage not written: {e}; nothing is relayed until it can be"
            ),
            Ok(()) if !usage.writable => {
                tracing::info!("spare bandwidth: monthly usage can be written again");
            }
            _ => {}
        }
        usage.writable = result.is_ok();
        self.publish(usage);
    }

    /// Publish whether anything may be forwarded; called with `usage` locked, so the last
    /// change is the one that stands.
    fn publish(&self, usage: &Usage) {
        let exhausted = self
            .limit
            .is_some_and(|limit| payload_within(limit.saturating_sub(usage.line_bytes)) == 0);
        let closed = exhausted || !usage.writable;
        self.closed.send_if_modified(|current| {
            let changed = *current != closed;
            *current = closed;
            changed
        });
    }

    /// Start a new count when the month moves forward. A clock that jumps back keeps the
    /// current count, so a bad clock cannot refill the allowance.
    fn roll(&self, now_ms: u64) {
        let month = month_of(now_ms);
        let mut usage = lock(&self.usage);
        if month > usage.month {
            usage.month = month;
            usage.line_bytes = 0;
            // the file still holds the old month, so the first grant writes the new one
            usage.reserved = 0;
        }
        self.publish(&usage);
    }

    fn is_closed(&self) -> bool {
        *self.closed.borrow()
    }

    fn is_writable(&self) -> bool {
        lock(&self.usage).writable
    }

    fn used(&self) -> u64 {
        lock(&self.usage).line_bytes
    }
}

// ---------------------------------------------------------------- the node's side

/// What a connection asks for; the label of the refusal counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Work {
    Tunnel,
    Session,
    /// A ticket of a book opened earlier: part of an existing session.
    Ticket,
}

impl Work {
    fn label(self) -> &'static str {
        match self {
            Self::Tunnel => "tunnel",
            Self::Session => "session",
            Self::Ticket => "ticket",
        }
    }
}

/// The state every connection reads. The [`Engine`] is its only writer.
pub(crate) struct Spare {
    paused: watch::Sender<bool>,
    /// The latest admission was on the schedule. Kept through a pause for the tickets of books
    /// opened under it.
    conservative: AtomicBool,
    line_cap: Option<Arc<Cap>>,
    hours_cap: Arc<Cap>,
    meter: Arc<Meter>,
    registry: Arc<Registry>,
}

impl Spare {
    /// Whether this work may start; a refusal is counted. The data cap is read here directly,
    /// so it holds from the byte that reached it and not from the next tick.
    pub(crate) fn admit(&self, work: Work) -> bool {
        let open = !self.meter.is_closed() && (work == Work::Ticket || !*self.paused.borrow());
        if !open {
            // Not `tunnels_total{result="drop"}`: the drop-rate alerts read that one as members
            // failing the gate, and a pause is the node working as configured.
            self.registry
                .counter("shade_tree_spare_refusals_total", &[("work", work.label())]);
        }
        open
    }

    /// The rate cap for a tunnel starting now. It holds the cap for its whole life, so a later
    /// change of state never reshapes it.
    pub(crate) fn cap(&self) -> Option<Arc<Cap>> {
        if self.conservative.load(Ordering::Relaxed) {
            Some(Arc::clone(&self.hours_cap))
        } else {
            self.line_cap.clone()
        }
    }

    pub(crate) fn meter(&self) -> Arc<Meter> {
        Arc::clone(&self.meter)
    }

    /// True while paused; the heartbeat announces every change.
    pub(crate) fn paused(&self) -> watch::Receiver<bool> {
        self.paused.subscribe()
    }

    /// Run a relay until it ends or the monthly cap closes it. The cap goes first: once it is
    /// reached, a relay with more to do is not polled again.
    pub(crate) async fn bound(&self, relay: impl Future<Output = Close>) -> Close {
        let mut closed = self.meter.closed.subscribe();
        // the sender lives in `self.meter`, so the wait ends only when the meter closes
        let capped = async { closed.wait_for(|closed| *closed).await.is_ok() };
        tokio::select! {
            biased;
            _ = capped => Close::DataCap,
            close = relay => close,
        }
    }

    /// Write the month's usage; called once more after the last tunnel closed.
    pub(crate) fn flush(&self) {
        self.meter.flush();
    }
}

/// The periodic side: reads the signal, steps the controller, publishes the result.
pub(crate) struct Engine {
    source: Option<Source>,
    hours: Hours,
    monthly_bytes: Option<u64>,
    sampler: Sampler,
    controller: Controller,
    shared: Arc<Spare>,
    status: Option<Arc<Status>>,
    started: Instant,
    published: Option<State>,
    since_ms: u64,
    status_ms: u64,
    last_error: Option<String>,
}

pub(crate) fn build(
    settings: Settings,
    usage_file: Option<PathBuf>,
    line_cap: Option<Arc<Cap>>,
    registry: Arc<Registry>,
    status: Option<Arc<Status>>,
) -> Result<(Arc<Spare>, Engine), String> {
    let meter = Meter::open(settings.monthly_bytes, usage_file, clock::now_ms())?;
    let shared = Arc::new(Spare {
        paused: watch::channel(true).0,
        conservative: AtomicBool::new(false),
        hours_cap: Arc::new(Cap::under(settings.hours_bandwidth, line_cap.clone())),
        line_cap,
        meter: Arc::new(meter),
        registry,
    });
    let engine = Engine {
        sampler: Sampler::new(settings.stale),
        controller: Controller::new(&settings),
        source: settings.source,
        hours: settings.hours,
        monthly_bytes: settings.monthly_bytes,
        shared: Arc::clone(&shared),
        status,
        started: Instant::now(),
        published: None,
        since_ms: clock::now_ms(),
        status_ms: 0,
        last_error: None,
    };
    Ok((shared, engine))
}

impl Engine {
    async fn read(&self) -> Option<Result<Sample, String>> {
        let source = self.source.clone()?;
        let read = tokio::task::spawn_blocking(move || source.read());
        Some(match tokio::time::timeout(READ_TIMEOUT, read).await {
            Ok(Ok(result)) => result,
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("read timed out".into()),
        })
    }

    pub(crate) async fn tick(&mut self) {
        if !self.shared.meter.is_writable() {
            let meter = Arc::clone(&self.shared.meter);
            let retry = tokio::task::spawn_blocking(move || meter.retry());
            // the meter stays closed until a write has worked, however long this one takes
            let _ = tokio::time::timeout(READ_TIMEOUT, retry).await;
        }
        let sample = self.read().await;
        let now_ms = clock::now_ms();
        self.advance(now_ms, self.started.elapsed(), sample, local_minute(now_ms));
    }

    pub(crate) async fn run(mut self) {
        loop {
            tokio::time::sleep(POLL).await;
            self.tick().await;
        }
    }

    /// One step with every input given: the clocks, the read and the local minute.
    fn advance(
        &mut self,
        now_ms: u64,
        elapsed: Duration,
        sample: Option<Result<Sample, String>>,
        minute: Option<u16>,
    ) -> State {
        self.shared.meter.roll(now_ms);
        let signal = match sample {
            None => Signal::NotConfigured,
            Some(result) => {
                let error = result.as_ref().err().cloned();
                if error != self.last_error {
                    match &error {
                        Some(e) => tracing::warn!("spare bandwidth: signal not readable: {e}"),
                        None => tracing::info!("spare bandwidth: signal readable again"),
                    }
                    self.last_error = error;
                }
                let relayed = self.shared.meter.relayed.load(Ordering::Relaxed);
                match self.sampler.observe(now_ms, relayed, result.ok()) {
                    Some(reading) => Signal::Rate(reading),
                    None => Signal::Missing,
                }
            }
        };
        let in_hours = minute.is_some_and(|minute| self.hours.contains(minute));
        let capped = self.shared.meter.is_closed();
        let state = self.controller.step(elapsed, signal, in_hours, capped);
        self.publish(now_ms, state, signal);
        state
    }

    fn publish(&mut self, now_ms: u64, state: State, signal: Signal) {
        let shared = &self.shared;
        if state.admits() {
            shared
                .conservative
                .store(state == State::QuietHours, Ordering::Relaxed);
        }
        let paused = !state.admits();
        shared.paused.send_if_modified(|current| {
            let changed = *current != paused;
            *current = paused;
            changed
        });
        let changed = self.published != Some(state);
        let registry = &shared.registry;
        let bit = |on: bool| if on { 1.0 } else { 0.0 };
        if changed {
            // no rate in the log line: that would be a record of the household's activity
            if self.published.map(State::admits) != Some(state.admits()) {
                tracing::info!(
                    state = state.label(),
                    "spare bandwidth: {}",
                    if paused {
                        "paused, new sessions are refused and open ones finish"
                    } else {
                        "admitting new sessions"
                    }
                );
                if self.published.is_some() {
                    registry.counter(
                        "shade_tree_spare_transitions_total",
                        &[("to", if paused { "paused" } else { "admitting" })],
                    );
                }
            }
            self.published = Some(state);
            self.since_ms = now_ms;
            for each in State::ALL {
                registry.gauge(
                    "shade_tree_spare_state",
                    &[("state", each.label())],
                    bit(each == state),
                );
            }
        }
        registry.gauge("shade_tree_spare_admitting", &[], bit(!paused));
        if signal != Signal::NotConfigured {
            let rate = match signal {
                Signal::Rate(reading) => Some(reading.rate),
                _ => None,
            };
            registry.gauge("shade_tree_spare_signal_up", &[], bit(rate.is_some()));
            registry.gauge(
                "shade_tree_spare_household_bytes_per_second",
                &[],
                rate.unwrap_or(0.0).round(),
            );
        }
        let used = shared.meter.used();
        if let Some(limit) = self.monthly_bytes {
            registry.gauge("shade_tree_spare_month_used_bytes", &[], used as f64);
            registry.gauge("shade_tree_spare_month_limit_bytes", &[], limit as f64);
        }
        if changed || now_ms.saturating_sub(self.status_ms) >= STATUS_EVERY_MS {
            self.status_ms = now_ms;
            if let Some(status) = &self.status {
                status.set_spare(json!({
                    "state": state.label(),
                    "admitting": !paused,
                    "since": clock::iso(self.since_ms),
                    "monthUsedBytes": self.monthly_bytes.map(|_| used),
                    "monthLimitBytes": self.monthly_bytes,
                }));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-09-21T14:13:20Z.
    const T0: u64 = 1_790_000_000_000;
    const NOON: Option<u16> = Some(12 * 60);
    const NIGHT: Option<u16> = Some(2 * 60);

    fn raw() -> Raw {
        Raw {
            enabled: "on".into(),
            signal: "file:/feed.json".into(),
            quiet_below: "1000".into(),
            busy_above: "4000".into(),
            quiet_seconds: "60".into(),
            stale_seconds: "30".into(),
            ..Raw::default()
        }
    }

    fn settings(raw: &Raw) -> Settings {
        raw.parse().unwrap().unwrap()
    }

    fn errors(raw: &Raw) -> String {
        raw.parse().unwrap_err().join("\n")
    }

    fn registry() -> Arc<Registry> {
        Arc::new(Registry::new("node", "0", "0", crate::metrics::DEFINITIONS))
    }

    fn counters(ts_ms: u64, down: u64, up: u64) -> Sample {
        Sample {
            ts_ms,
            values: Values::Counters { down, up },
            includes_node: true,
        }
    }

    /// An engine on a simulated clock: one feed write and one step every five seconds.
    struct Sim {
        engine: Engine,
        spare: Arc<Spare>,
        registry: Arc<Registry>,
        at: u64,
        down: u64,
        minute: Option<u16>,
        /// How far the router's clock is ahead of the node's.
        lead_ms: u64,
    }

    impl Sim {
        fn new(raw: &Raw) -> Self {
            let registry = registry();
            let (spare, engine) =
                build(settings(raw), None, None, Arc::clone(&registry), None).unwrap();
            Self {
                engine,
                spare,
                registry,
                at: 0,
                down: 1_000_000,
                minute: NOON,
                lead_ms: 0,
            }
        }

        fn advance(&mut self, sample: Option<Result<Sample, String>>) -> State {
            let state = self.engine.advance(
                T0 + self.at * 1000,
                Duration::from_secs(self.at),
                sample,
                self.minute,
            );
            self.at += 5;
            state
        }

        /// The WAN counter moved at `rate` bytes per second since the last step.
        fn at_rate(&mut self, rate: u64) -> State {
            self.down += rate * 5;
            let sample = counters(T0 + self.at * 1000 + self.lead_ms, self.down, 0);
            self.advance(Some(Ok(sample)))
        }

        fn unreadable(&mut self) -> State {
            self.advance(Some(Err("gone".into())))
        }

        /// Quiet from a cold start until the node admits.
        fn settle(&mut self) {
            for _ in 0..20 {
                if self.at_rate(100) == State::Quiet {
                    return;
                }
            }
            panic!("never admitted");
        }
    }

    #[test]
    fn quiet_busy_quiet_admits_backs_off_and_resumes_after_the_cooldown() {
        let mut sim = Sim::new(&raw());
        assert!(!sim.spare.admit(Work::Tunnel), "closed before any reading");
        assert_eq!(
            sim.at_rate(100),
            State::SignalMissing,
            "one sample is no rate"
        );
        for _ in 0..12 {
            assert_eq!(sim.at_rate(100), State::Settling);
            assert!(!sim.spare.admit(Work::Tunnel));
        }
        assert_eq!(sim.at_rate(100), State::Quiet, "quiet for the whole 60 s");
        assert!(sim.spare.admit(Work::Tunnel) && sim.spare.admit(Work::Session));

        assert_eq!(
            sim.at_rate(5000),
            State::Busy,
            "the first busy reading pauses"
        );
        assert!(!sim.spare.admit(Work::Tunnel) && !sim.spare.admit(Work::Session));
        assert!(sim.spare.admit(Work::Ticket), "a live book may finish");

        for _ in 0..12 {
            assert_eq!(sim.at_rate(100), State::Settling);
        }
        assert_eq!(sim.at_rate(100), State::Quiet);
        let text = sim.registry.render();
        assert!(text.contains("shade_tree_spare_transitions_total{to=\"paused\"} 1\n"));
        assert!(text.contains("shade_tree_spare_transitions_total{to=\"admitting\"} 2\n"));
        assert!(text.contains("shade_tree_spare_state{state=\"quiet\"} 1\n"));
        assert!(text.contains("shade_tree_spare_state{state=\"busy\"} 0\n"));
        assert!(text.contains("shade_tree_spare_household_bytes_per_second 100\n"));
    }

    #[test]
    fn rates_around_a_threshold_do_not_flip_the_state() {
        let mut sim = Sim::new(&raw());
        sim.settle();
        for i in 0..100 {
            let rate = if i % 2 == 0 { 900 } else { 3900 };
            assert_eq!(sim.at_rate(rate), State::Quiet, "below the busy threshold");
        }
        assert_eq!(
            sim.at_rate(4000),
            State::Busy,
            "the threshold itself is busy"
        );
        for i in 0..100 {
            // never below the quiet threshold for a whole window
            let rate = if i % 6 == 0 { 1000 } else { 100 };
            assert_eq!(sim.at_rate(rate), State::Settling);
        }
    }

    #[test]
    fn the_nodes_own_traffic_is_not_household_traffic() {
        let mut sim = Sim::new(&raw());
        sim.settle();
        for _ in 0..50 {
            // 10 kB/s relayed is 11 kB/s on the line, far above the busy threshold
            sim.spare.meter.add(50_000);
            assert_eq!(sim.at_rate(11_000 + 500), State::Quiet);
        }
        sim.spare.meter.add(50_000);
        assert_eq!(
            sim.at_rate(11_000 + 5_000),
            State::Busy,
            "the household still shows through the node's traffic"
        );
    }

    #[test]
    fn a_router_clock_that_leads_does_not_hide_the_nodes_own_traffic() {
        for lead_ms in [0, 2_000, 4_500] {
            let mut sim = Sim::new(&raw());
            sim.lead_ms = lead_ms;
            sim.settle();
            for i in 0..50 {
                // bursts, so a window shifted or shortened by the lead would show
                let payload = if i % 2 == 0 { 100_000 } else { 0 };
                sim.spare.meter.add(payload);
                let own = payload * 11 / 10 / 5;
                assert_eq!(sim.at_rate(own + 500), State::Quiet, "lead {lead_ms} ms");
                let rate = sim.engine.sampler.reading.unwrap().rate;
                assert!((rate - 500.0).abs() < 1.0, "lead {lead_ms} ms: {rate}");
            }
            sim.spare.meter.add(50_000);
            assert_eq!(sim.at_rate(11_000 + 5_000), State::Busy);
        }
    }

    #[test]
    fn a_quiet_reading_and_then_a_frozen_feed_never_admits() {
        for (quiet, stale) in [("10", ""), ("11", "10"), ("60", ""), ("60", "59")] {
            for lead_ms in [0, 4_500] {
                let mut sim = Sim::new(&Raw {
                    quiet_seconds: quiet.into(),
                    stale_seconds: stale.into(),
                    ..raw()
                });
                sim.lead_ms = lead_ms;
                sim.at_rate(100);
                let frozen = counters(T0 + sim.at * 1000 + lead_ms, sim.down + 500, 0);
                assert_eq!(sim.advance(Some(Ok(frozen))), State::Settling);
                let mut last = State::Settling;
                for _ in 0..40 {
                    last = sim.advance(Some(Ok(frozen)));
                    assert!(!last.admits(), "{quiet}/{stale} lead {lead_ms}: {last:?}");
                }
                assert_eq!(last, State::SignalMissing);
            }
        }
    }

    #[test]
    fn only_a_new_reading_past_the_window_completes_it() {
        let mut controller = Controller::new(&settings(&raw()));
        let mut step = |at: u64, ts: u64, fresh: bool| {
            let reading = Reading {
                ts_ms: T0 + ts * 1000,
                rate: 100.0,
                fresh,
            };
            controller.step(Duration::from_secs(at), Signal::Rate(reading), false, false)
        };
        assert_eq!(step(0, 0, true), State::Settling);
        assert_eq!(step(500, 0, false), State::Settling, "a repeated reading");
        assert_eq!(step(505, 59, true), State::Settling, "feed time too short");
        assert_eq!(step(510, 60, false), State::Settling, "not a new one");
        assert_eq!(step(515, 60, true), State::Quiet);
        assert_eq!(step(520, 60, false), State::Quiet, "admitting stays so");
    }

    #[test]
    fn a_stale_or_missing_signal_fails_closed_without_quiet_hours() {
        let mut sim = Sim::new(&raw());
        for _ in 0..50 {
            assert_eq!(sim.unreadable(), State::SignalMissing);
        }
        assert!(!sim.spare.admit(Work::Tunnel));
        sim.settle();
        assert_eq!(sim.unreadable(), State::SignalMissing, "at the first error");
        assert!(!sim.spare.admit(Work::Tunnel));
        // and the way back is the whole window again
        assert_ne!(sim.at_rate(100), State::Quiet);
        assert_ne!(sim.at_rate(100), State::Quiet);
        sim.settle();

        // a file that is readable but not rewritten may only be late: its last reading stands
        // for the 30 s it is in date, and no longer
        let frozen = counters(T0 + (sim.at - 5) * 1000, sim.down, 0);
        for _ in 0..6 {
            assert_eq!(sim.advance(Some(Ok(frozen))), State::Quiet);
        }
        assert_eq!(sim.advance(Some(Ok(frozen))), State::SignalMissing);

        // a counter reset ends an admission at once too
        sim.settle();
        sim.down = 0;
        assert_eq!(sim.at_rate(100), State::SignalMissing);
        assert!(!sim.spare.admit(Work::Tunnel));
    }

    #[test]
    fn a_counter_reset_and_a_future_timestamp_are_not_readings() {
        let mut sampler = Sampler::new(Duration::from_secs(30));
        let at = |s: u64| T0 + s * 1000;
        let mut rate = |s: u64, sample: Option<Sample>| {
            sampler
                .observe(at(s), 0, sample)
                .map(|reading| (reading.rate, reading.fresh))
        };
        assert_eq!(rate(0, Some(counters(at(0), 9000, 0))), None);
        assert_eq!(
            rate(10, Some(counters(at(10), 10, 0))),
            None,
            "a router reboot is not a quiet line"
        );
        let good = counters(at(20), 20_010, 50_000);
        assert_eq!(
            rate(20, Some(good)),
            Some((5000.0, true)),
            "the busier direction counts"
        );
        assert_eq!(
            rate(25, Some(good)),
            Some((5000.0, false)),
            "a feed that has not ticked keeps its reading"
        );
        assert_eq!(rate(30, Some(counters(at(30), 0, 0))), None, "a reset");
        assert_eq!(
            rate(40, Some(counters(at(40), 1000, 0))),
            Some((100.0, true))
        );
        assert_eq!(rate(45, None), None, "a failed read");
        assert_eq!(
            rate(46, Some(counters(at(40), 1000, 0))),
            None,
            "and the old reading does not come back"
        );
        assert_eq!(
            rate(50, Some(counters(at(50), 2000, 0))),
            Some((100.0, true))
        );
        assert_eq!(
            rate(55, Some(counters(at(4000), 2000, 0))),
            None,
            "a timestamp from the future"
        );
    }

    #[test]
    fn quiet_hours_stand_in_for_a_missing_signal() {
        // no signal configured: the schedule alone decides
        let mut plan = Raw {
            signal: String::new(),
            hours: "01:00-06:30".into(),
            hours_bandwidth: "1000".into(),
            ..raw()
        };
        let mut sim = Sim::new(&plan);
        assert_eq!(sim.advance(None), State::OutsideHours);
        assert!(!sim.spare.admit(Work::Tunnel));
        assert!(sim.spare.cap().is_none(), "no line cap was configured");
        sim.minute = NIGHT;
        assert_eq!(sim.advance(None), State::QuietHours);
        assert!(sim.spare.admit(Work::Tunnel));
        assert!(sim.spare.cap().is_some(), "the conservative cap applies");
        sim.minute = Some(6 * 60 + 30);
        assert_eq!(
            sim.advance(None),
            State::OutsideHours,
            "the end is exclusive"
        );
        sim.minute = None;
        assert_eq!(sim.advance(None), State::OutsideHours, "no local time");

        // a signal that dies has to stay dead for the window before the schedule takes over
        plan.signal = "file:/feed.json".into();
        let mut sim = Sim::new(&plan);
        sim.minute = NIGHT;
        assert_eq!(sim.at_rate(9000), State::SignalMissing);
        assert_eq!(sim.at_rate(9000), State::Busy);
        let mut waited = 0;
        while sim.unreadable() != State::QuietHours {
            waited += 5;
            assert!(waited < 200, "the schedule never took over");
        }
        assert!(waited >= 60, "took over after {waited} s");
        // the signal wins as soon as it is back
        sim.at_rate(9000);
        assert_eq!(sim.at_rate(9000), State::Busy);
    }

    #[test]
    fn windows_wrap_over_midnight() {
        let hours = Hours::parse("23:00-07:00, 12:30-13:00").unwrap();
        for (h, m, inside) in [
            (22, 59, false),
            (23, 0, true),
            (23, 59, true),
            (0, 0, true),
            (6, 59, true),
            (7, 0, false),
            (12, 29, false),
            (12, 30, true),
            (13, 0, false),
        ] {
            assert_eq!(hours.contains(h * 60 + m), inside, "{h:02}:{m:02}");
        }
        assert_eq!(hours.to_string(), "23:00-07:00,12:30-13:00");
        let evening = Hours::parse("22:00-24:00").unwrap();
        assert!(evening.contains(1439) && !evening.contains(0));
        let always = Hours::parse("00:00-24:00").unwrap();
        assert!((0..1440).all(|minute| always.contains(minute)));
        assert!(Hours::parse("").unwrap().is_empty());
        for bad in [
            "7-9",
            "07:00",
            "07:00-07:00",
            "25:00-26:00",
            "24:00-01:00",
            "07:60-08:00",
            "24:01-02:00",
            "+7:00-08:00",
            "a-b",
        ] {
            assert!(Hours::parse(bad).is_err(), "{bad}");
        }
        assert!(local_minute(clock::now_ms()).is_none_or(|minute| minute < 1440));
    }

    #[test]
    fn settings_are_checked_together_and_off_by_default() {
        assert_eq!(Raw::default().parse(), Ok(None));
        let on = Raw {
            enabled: "on".into(),
            ..Raw::default()
        };
        let defaults = settings(&on);
        assert!(defaults.never_admits(), "no signal and no hours: paused");
        assert_eq!(defaults.quiet_below, 128 * 1024);
        assert_eq!(defaults.busy_above, 512 * 1024);
        assert_eq!(defaults.quiet_window, Duration::from_secs(600));
        assert_eq!(defaults.stale, Duration::from_secs(60));
        assert_eq!(defaults.monthly_bytes, None);
        assert!(defaults.describe().contains("paused without a signal"));

        let text = errors(&Raw {
            enabled: "on".into(),
            signal: "/feed.json".into(),
            quiet_below: "0".into(),
            busy_above: "fast".into(),
            quiet_seconds: "5".into(),
            stale_seconds: "soon".into(),
            hours: "late".into(),
            hours_bandwidth: "0".into(),
            monthly_gb: "1.5".into(),
        });
        for key in [
            "spare_signal:",
            "spare_quiet_below:",
            "spare_busy_above:",
            "spare_quiet_seconds:",
            "spare_stale_seconds:",
            "spare_hours:",
            "spare_hours_bandwidth:",
            "spare_monthly_gb:",
        ] {
            assert!(text.contains(key), "missing {key} in {text}");
        }
        let maybe = Raw {
            enabled: "maybe".into(),
            ..Raw::default()
        };
        assert!(errors(&maybe).contains("spare: on or off"));
        let inverted = Raw {
            busy_above: "1000".into(),
            ..raw()
        };
        assert!(errors(&inverted).contains("must be above spare_quiet_below"));
        for stale in ["60", "61"] {
            let slow = Raw {
                stale_seconds: stale.into(),
                ..raw()
            };
            assert!(errors(&slow).contains("must be below spare_quiet_seconds"));
        }
        for (quiet, stale) in [("10", 9), ("60", 59), ("61", 60), ("600", 60)] {
            let short = Raw {
                quiet_seconds: quiet.into(),
                stale_seconds: String::new(),
                ..raw()
            };
            assert_eq!(settings(&short).stale, Duration::from_secs(stale));
        }
        for bad in [
            "interface:",
            "interface:../eth0",
            "interface:..",
            "file:feed.json",
            "eth0",
        ] {
            assert!(parse_source(bad).is_err(), "{bad}");
        }
        assert_eq!(
            parse_source("interface:eth0.2"),
            Ok(Some(Source::Interface("eth0.2".into())))
        );
    }

    #[test]
    fn a_feed_is_outside_input_and_never_reads_as_quiet_by_accident() {
        let sample = parse_feed(r#"{"ts": 1790000000, "rxBytes": 5, "txBytes": 6}"#).unwrap();
        assert_eq!(sample, counters(T0, 5, 6));
        let rates = parse_feed(
            r#"{"ts": 1790000000.5, "downBytesPerSecond": 1.5, "upBytesPerSecond": 0, "includesNode": false}"#,
        )
        .unwrap();
        assert_eq!(rates.ts_ms, T0 + 500);
        assert!(!rates.includes_node);
        for bad in [
            "",
            "null",
            "[]",
            "{",
            r#"{"ts": 1790000000}"#,
            r#"{"rxBytes": 5, "txBytes": 6}"#,
            r#"{"ts": "1790000000", "rxBytes": 5, "txBytes": 6}"#,
            r#"{"ts": -1, "rxBytes": 5, "txBytes": 6}"#,
            r#"{"ts": 1790000000, "rxBytes": 5}"#,
            r#"{"ts": 1790000000, "rxBytes": -5, "txBytes": 6}"#,
            r#"{"ts": 1790000000, "rxBytes": 5.5, "txBytes": 6}"#,
            r#"{"ts": 1790000000, "downBytesPerSecond": -1, "upBytesPerSecond": 0}"#,
            r#"{"ts": 1790000000, "downBytesPerSecond": null, "upBytesPerSecond": 0}"#,
            r#"{"ts": 1790000000, "rxBytes": 5, "txBytes": 6, "includesNode": "no"}"#,
            r#"{"ts": 1790000000, "rxBytes": 5, "txBytes": 6, "upBytesPerSecond": 0}"#,
        ] {
            assert!(parse_feed(bad).is_err(), "{bad}");
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("feed.json");
        assert!(Source::File(path.clone()).probe().is_err(), "missing");
        assert!(
            Source::File(dir.path().into()).probe().is_err(),
            "a directory"
        );
        std::fs::write(&path, " ".repeat(5000)).unwrap();
        assert!(Source::File(path).probe().unwrap_err().contains("larger"));
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_or_a_fifo_is_refused_without_blocking() {
        use std::os::unix::ffi::OsStrExt as _;
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.json");
        std::fs::write(&real, r#"{"ts": 1790000000, "rxBytes": 5, "txBytes": 6}"#).unwrap();
        assert!(Source::File(real.clone()).probe().is_ok());
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(Source::File(link).probe().is_err(), "a symlink");

        let fifo = dir.path().join("fifo.json");
        let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `name` is a NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let (done, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(Source::File(fifo).probe()));
        let probe = result
            .recv_timeout(Duration::from_secs(5))
            .expect("the open does not wait for a writer");
        assert!(probe.unwrap_err().contains("not a regular file"));
    }

    fn open_meter(limit: u64, file: &Path, now_ms: u64) -> Result<Arc<Meter>, String> {
        Meter::open(Some(limit), Some(file.into()), now_ms).map(Arc::new)
    }

    fn on_disk(file: &Path) -> u64 {
        read_usage(file).unwrap().unwrap().1
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interface_counters_are_readable_through_the_sysfs_links() {
        assert_eq!(Source::Interface("lo".into()).probe(), Ok(()));
    }

    #[test]
    fn line_costs_round_against_the_node() {
        assert_eq!(line_cost(1000), 2200);
        assert_eq!(line_cost(1), 3);
        for line in 0..1000 {
            let payload = payload_within(line);
            assert!(line_cost(payload) <= line && line_cost(payload + 1) > line);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tunnels_side_by_side_cannot_pass_the_cap() {
        let dir = tempfile::tempdir().unwrap();
        // several reservations long, and not a multiple of the chunk
        let limit = 3 * RESERVE_BYTES + 12_345;
        let meter = open_meter(limit, &dir.path().join("usage.json"), T0).unwrap();
        let mut tunnels = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let meter = Arc::clone(&meter);
            tunnels.spawn(async move {
                let mut forwarded = 0;
                loop {
                    let granted = meter.grant(16_384).await;
                    forwarded += granted as u64;
                    if granted < 16_384 {
                        return forwarded;
                    }
                }
            });
        }
        let mut forwarded = 0;
        while let Some(each) = tunnels.join_next().await {
            forwarded += each.unwrap();
        }
        assert!(line_cost(forwarded) <= limit, "{forwarded} payload bytes");
        assert!(
            line_cost(forwarded) > limit - 2_000,
            "and the allowance is used"
        );
        assert!(meter.is_closed() && meter.used() <= limit);
        assert_eq!(meter.grant(1).await, 0);
    }

    #[tokio::test]
    async fn a_crash_never_gives_used_allowance_back() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("usage.json");
        let limit = 4 * RESERVE_BYTES;
        let (mut forwarded, mut starts) = (0, 0);
        loop {
            // dropped without a flush at the end of each round: a crash
            let meter = open_meter(limit, &file, T0).unwrap();
            if meter.is_closed() {
                break;
            }
            starts += 1;
            let before = meter.used();
            for _ in 0..3 {
                forwarded += meter.grant(100_000).await as u64;
                assert!(on_disk(&file) >= meter.used(), "on disk before its use");
            }
            assert!(on_disk(&file) <= before + RESERVE_BYTES, "a bounded loss");
            assert!(on_disk(&file) >= line_cost(forwarded));
        }
        assert_eq!(starts, 4, "each crash costs at most one reservation");
        assert!(line_cost(forwarded) <= limit);
    }

    #[tokio::test]
    async fn a_count_that_cannot_be_written_stops_forwarding() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("usage.json");
        // a directory in the place of the temporary file fails the write, for root as well
        let block = dir.path().join("usage.json.tmp");
        let meter = open_meter(GB, &file, T0).unwrap();
        assert_eq!(meter.grant(1000).await, 1000);
        std::fs::create_dir(&block).unwrap();
        let mut granted = 1000;
        while !meter.is_closed() {
            granted += meter.grant(100_000).await as u64;
            assert!(line_cost(granted) <= RESERVE_BYTES, "past what is on disk");
        }
        assert!(!meter.is_writable());
        assert_eq!(meter.grant(1).await, 0);
        assert_eq!(meter.used(), line_cost(granted), "a refusal is not charged");
        assert!(on_disk(&file) >= meter.used());
        meter.retry();
        meter.roll(T0);
        assert!(meter.is_closed(), "still blocked");
        assert!(
            open_meter(GB, &file, T0).unwrap().is_closed(),
            "a node that starts like this starts closed"
        );

        std::fs::remove_dir(&block).unwrap();
        meter.retry();
        assert!(!meter.is_closed());
        assert_eq!(on_disk(&file), meter.used());
        assert_eq!(meter.grant(1000).await, 1000);
    }

    #[tokio::test]
    async fn the_monthly_cap_survives_a_restart_and_a_clock_that_jumps_back() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("usage.json");
        let open = |now| open_meter(10_000, &file, now);
        let meter = open(T0).unwrap();
        assert_eq!(meter.grant(1000).await, 1000);
        assert_eq!(
            meter.used(),
            2200,
            "both crossings of the line, with overhead"
        );
        meter.flush();
        let meter = open(T0).unwrap();
        assert_eq!(meter.used(), 2200);
        assert!(!meter.is_closed());
        assert_eq!(meter.grant(4000).await, 3545, "what 7800 line bytes carry");
        assert!(meter.is_closed(), "at once, not at the next tick");
        meter.flush();
        let meter = open(T0).unwrap();
        assert!(meter.is_closed(), "from the start after a restart");
        meter.roll(T0 - 40 * 86_400_000);
        assert!(meter.is_closed(), "an earlier month refills nothing");
        meter.roll(T0 + 15 * 86_400_000);
        assert!(!meter.is_closed());
        assert_eq!(meter.used(), 0);
        assert_eq!(meter.grant(1000).await, 1000);
        let (month, reserved) = read_usage(&file).unwrap().unwrap();
        assert_eq!((month.as_str(), reserved), ("2026-10", 10_000));
        for bad in [
            "",
            "{}",
            r#"{"schema":"x","month":"2026-09","lineBytes":1}"#,
        ] {
            std::fs::write(&file, bad).unwrap();
            assert!(open(T0).is_err(), "a damaged count is not zero: {bad}");
        }
    }

    #[tokio::test]
    async fn a_pause_leaves_open_tunnels_alone_and_the_monthly_cap_ends_them() {
        let mut sim = Sim::new(&Raw {
            monthly_gb: "1".into(),
            ..raw()
        });
        sim.settle();
        let spare = Arc::clone(&sim.spare);
        let tunnel = tokio::spawn(async move { spare.bound(std::future::pending()).await });
        assert_eq!(sim.at_rate(9000), State::Busy);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!tunnel.is_finished(), "a pause does not close a tunnel");
        assert!(sim.spare.meter.grant(GB as usize).await < GB as usize);
        let close = tokio::time::timeout(Duration::from_secs(5), tunnel)
            .await
            .expect("the cap closes the tunnel")
            .unwrap();
        assert_eq!(close, Close::DataCap);
        assert!(!sim.spare.admit(Work::Ticket), "not even a live book");
        assert_eq!(sim.at_rate(100), State::DataCap);
    }
}

//! Where an admitted request spent its time inside the node, phase by phase.
//!
//! The two older histograms (`verify_seconds`, `upstream_connect_seconds`) each cover one step and
//! say nothing about the rest: how long the envelope took to arrive after the connection was
//! accepted, how long a proof waited for a verifier slot, DNS, or writing the ack. A [`Phases`]
//! is carried through one request and every admitted request reports all of its steps to
//! `shade_tree_gateway_phase_seconds{path,phase}`, to a debug log line, and, when the operator
//! turns `SHADE_TREE_TIMING_ECHO` on, to the client inside the ack so a measurement harness can
//! line the node's own clock up against what the client saw. Only durations leave the node; no
//! target, no address and no wall-clock time is recorded.

use std::time::{Duration, Instant};

use shadenet_service::metrics::Registry;

/// The histogram every admitted request reports to.
pub(crate) const METRIC: &str = "shade_tree_gateway_phase_seconds";

/// One request's clock. `mark` closes the span since the last mark and names it.
pub(crate) struct Phases {
    path: &'static str,
    start: Instant,
    last: Instant,
    spans: Vec<(&'static str, Duration)>,
}

impl Phases {
    /// Starts at `accepted`, the moment the connection was accepted.
    pub(crate) fn begin(accepted: Instant) -> Self {
        Self {
            path: "tunnel",
            start: accepted,
            last: accepted,
            spans: Vec::with_capacity(8),
        }
    }

    /// Which admission path this request took: `tunnel`, `session` or `ticket`.
    pub(crate) fn path(&mut self, path: &'static str) {
        self.path = path;
    }

    fn add(&mut self, phase: &'static str, span: Duration) {
        match self.spans.iter_mut().find(|(name, _)| *name == phase) {
            Some((_, total)) => *total += span,
            None => self.spans.push((phase, span)),
        }
    }

    /// Everything since the last mark belongs to `phase`.
    pub(crate) fn mark(&mut self, phase: &'static str) {
        let now = Instant::now();
        self.add(phase, now.duration_since(self.last));
        self.last = now;
    }

    /// Everything since the last mark is split: `first_span` of it belongs to `first`, the rest
    /// to `rest`. Used where one await holds two steps (a queue wait, then the work).
    pub(crate) fn mark_split(
        &mut self,
        first: &'static str,
        first_span: Duration,
        rest: &'static str,
    ) {
        let now = Instant::now();
        let whole = now.duration_since(self.last);
        let first_span = first_span.min(whole);
        self.add(first, first_span);
        self.add(rest, whole - first_span);
        self.last = now;
    }

    /// The phases so far as a JSON object of milliseconds, with the path and the total since
    /// accept: `{"path":"ticket","read":412.3,"dns":2.1,"connect":18.0,"total":432.9}`.
    pub(crate) fn echo(&self) -> String {
        let mut out = format!("{{\"path\":\"{}\"", self.path);
        for (phase, span) in &self.spans {
            out.push_str(&format!(",\"{phase}\":{:.1}", span.as_secs_f64() * 1000.0));
        }
        out.push_str(&format!(
            ",\"total\":{:.1}}}",
            self.last.duration_since(self.start).as_secs_f64() * 1000.0
        ));
        out
    }

    /// Report an admitted request: one histogram sample per phase plus the total, and one debug
    /// line.
    pub(crate) fn record(&self, registry: &Registry) {
        for (phase, span) in &self.spans {
            registry.observe_with(
                METRIC,
                &[("path", self.path), ("phase", phase)],
                span.as_secs_f64(),
            );
        }
        registry.observe_with(
            METRIC,
            &[("path", self.path), ("phase", "total")],
            self.last.duration_since(self.start).as_secs_f64(),
        );
        tracing::debug!(timing = %self.echo(), "admission timing");
    }
}

/// `ack` with `"timing":<timing>` added as its last key. Every ack the node writes is a JSON
/// object, and clients read it as one and ignore keys they do not know.
pub(crate) fn with_timing(ack: &str, timing: &str) -> String {
    match ack.strip_suffix('}') {
        Some(head) => format!("{head},\"timing\":{timing}}}"),
        None => ack.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marks_add_up_to_the_total_and_repeated_phases_accumulate() {
        let start = Instant::now();
        let mut phases = Phases::begin(start);
        phases.path("ticket");
        phases.mark("read");
        phases.mark_split("verify_wait", Duration::from_secs(3600), "verify");
        phases.mark("read");
        let sum: Duration = phases.spans.iter().map(|(_, span)| *span).sum();
        assert_eq!(sum, phases.last.duration_since(start));
        // a wait longer than the whole span is clamped, so the work never goes negative
        assert_eq!(
            phases.spans.iter().find(|(n, _)| *n == "verify").unwrap().1,
            Duration::ZERO
        );
        assert_eq!(phases.spans.iter().filter(|(n, _)| *n == "read").count(), 1);
    }

    #[test]
    fn the_echo_is_json_and_rides_any_ack_as_its_last_key() {
        let mut phases = Phases::begin(Instant::now());
        phases.path("session");
        phases.mark("read");
        phases.mark("verify");
        let echo: serde_json::Value = serde_json::from_str(&phases.echo()).unwrap();
        assert_eq!(echo["path"], "session");
        assert!(
            echo["read"].is_number() && echo["verify"].is_number() && echo["total"].is_number()
        );
        for ack in [
            "{\"ok\":true}",
            "{\"ok\":true,\"session\":{\"ticketBookDigest\":\"ab\",\"policy\":{\"tickets\":6}}}",
            "{\"ok\":true,\"receipt\":{\"v\":1,\"sig\":\"00\"}}",
        ] {
            let timed: serde_json::Value =
                serde_json::from_str(&with_timing(ack, &phases.echo())).unwrap();
            let plain: serde_json::Value = serde_json::from_str(ack).unwrap();
            assert_eq!(timed["ok"], true);
            assert_eq!(timed["timing"]["path"], "session");
            for (key, value) in plain.as_object().unwrap() {
                assert_eq!(&timed[key], value, "the ack's own keys are untouched");
            }
        }
    }

    #[test]
    fn an_admitted_request_reports_every_phase_and_the_total() {
        let registry = Registry::new("node", "0", "0", crate::metrics::DEFINITIONS);
        let mut phases = Phases::begin(Instant::now());
        phases.mark("read");
        phases.mark("connect");
        phases.record(&registry);
        let text = registry.render();
        for phase in ["read", "connect", "total"] {
            assert!(
                text.contains(&format!(
                    "shade_tree_gateway_phase_seconds_count{{path=\"tunnel\",phase=\"{phase}\"}} 1"
                )),
                "{phase} missing from:\n{text}"
            );
        }
    }
}

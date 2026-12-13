//! One chronological incident view merged from independent sources (Go's `internal/timeline`):
//! process starts, unified-log errors, install history. It reads only.
//!
//! A source is a [`Source`]; the ones the CLI uses are built here over closures that fetch
//! their data, so the caller wires the process table, `log show` and `system_profiler` to its own
//! seams. Collection is best effort: a failing source is reported and the others still count.
//! [`window`] reads an absolute range with the stored sources (alerts, snapshots, crash reports,
//! host metrics) and per-source counts.

pub mod window;

use std::io::{self, Write};

use jiff::{Timestamp, tz::TimeZone};
use serde::{Deserialize, Serialize};
use spectra_base::gojson::{self, GoDuration, GoTime};
use spectra_base::proc::CancelToken;
use spectra_host::process;
use spectra_macos::logquery::{LogEntry, Query};
use spectra_macos::updates::InstallEntry;

/// An event's importance (Go's `Severity`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warn,
    Error,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warn => "warn",
            Severity::Error => "error",
        }
    }
}

/// One thing that happened at a point in time (Go's `Event`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub time: GoTime,
    pub source: String,
    pub severity: Severity,
    pub summary: String,
    /// What the event is about, so a viewer can open it without matching on `summary`. Only a
    /// [`window`] report carries it; the `--since` timeline keeps its recorded shape.
    #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
    pub ref_: Option<Ref>,
}

/// The thing behind an event: a crash report, snapshot or alert by id, a process by pid and
/// start time, or a recorded artifact by id with its file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ref {
    pub kind: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pid: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_time: Option<GoTime>,
    /// The file an artifact was written to.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub path: String,
}

/// Produces events at or after a cutoff (Go's `Source`).
pub trait Source {
    /// Identifies the source, such as `process` or `log`.
    fn name(&self) -> &str;
    /// This source's events no earlier than `since`.
    fn events(&self, since: Timestamp) -> Result<Vec<Event>, String>;
    /// This source's events, series and truncation within `w`; by default [`Source::events`]
    /// from `w.from`, which the window report then bounds by `w.until`.
    fn window(&self, w: &window::Window) -> Result<window::Batch, String> {
        Ok(window::Batch { events: self.events(w.from.instant)?, ..window::Batch::default() })
    }
}

/// Events in chronological order (Go's `Timeline`). `Merge` of nothing prints `null` for Go's nil
/// slice; every timeline [`collect`] and [`report`] return prints `[]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Timeline {
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub events: Vec<Event>,
}

/// Go's `Merge`: the groups as one timeline sorted ascending by time, ties broken by source then
/// summary.
pub fn merge(groups: impl IntoIterator<Item = Vec<Event>>) -> Timeline {
    let mut events: Vec<Event> = groups.into_iter().flatten().collect();
    events
        .sort_by(|a, b| a.time.instant.cmp(&b.time.instant).then_with(|| a.source.cmp(&b.source)).then_with(|| a.summary.cmp(&b.summary)));
    Timeline { events }
}

impl Timeline {
    /// Go's `Since`: the events at or after `cutoff`.
    pub fn since(&self, cutoff: Timestamp) -> Timeline {
        Timeline { events: self.events.iter().filter(|e| e.time.instant >= cutoff).cloned().collect() }
    }

    /// Go's `Render`: aligned text in `tz`, with each source's fields stripped of control bytes
    /// so a source's data cannot inject terminal escape sequences. The first write error (a
    /// broken pipe) ends it.
    pub fn render(&self, w: &mut dyn Write, tz: &TimeZone) -> io::Result<()> {
        if self.events.is_empty() {
            return writeln!(w, "(no events in the window)");
        }
        for e in &self.events {
            let dt = tz.to_datetime(e.time.instant);
            let mut line = format!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}  {:<5}  ",
                dt.year(),
                dt.month(),
                dt.day(),
                dt.hour(),
                dt.minute(),
                dt.second(),
                e.severity.as_str()
            )
            .into_bytes();
            let clean = sanitize(&e.source);
            let source = truncate_field(clean.as_bytes(), 8);
            line.extend_from_slice(source);
            line.extend(std::iter::repeat_n(b' ', 8usize.saturating_sub(rune_count(source))));
            line.extend_from_slice(b"  ");
            line.extend_from_slice(sanitize(&e.summary).as_bytes());
            line.push(b'\n');
            w.write_all(&line)?;
        }
        Ok(())
    }
}

/// Go's `Collect`: the events of every source within `[since, ∞)`, merged, and each failing
/// source's `name: error`. It never stops early; [`collect_until`] takes Go's `ctx`.
pub fn collect(since: Timestamp, sources: &[&dyn Source]) -> (Timeline, Vec<String>) {
    collect_until(since, sources, &CancelToken::new())
}

/// [`collect`] that checks `cancel` before each source, as Go checks `ctx`: once it is cancelled,
/// each source not yet asked is reported as `name: context canceled` instead.
pub fn collect_until(since: Timestamp, sources: &[&dyn Source], cancel: &CancelToken) -> (Timeline, Vec<String>) {
    let mut groups = Vec::new();
    let mut errs = Vec::new();
    for s in sources {
        if cancel.is_cancelled() {
            errs.push(format!("{}: {CONTEXT_CANCELED}", s.name()));
            continue;
        }
        match s.events(since) {
            Ok(events) => groups.push(events),
            Err(e) => errs.push(format!("{}: {e}", s.name())),
        }
    }
    let mut timeline = merge(groups).since(since);
    for e in &mut timeline.events {
        e.ref_ = None;
    }
    (timeline, errs)
}

/// Go's `context.Canceled` text.
const CONTEXT_CANCELED: &str = "context canceled";

/// Go's `Report`: [`collect`] over the window ending at `now` and reaching back `since`. It is
/// what `spectra timeline --json` prints and what the daemon's `timeline.report` returns.
pub fn report(since: GoDuration, now: Timestamp, sources: &[&dyn Source]) -> (Timeline, Vec<String>) {
    report_until(since, now, sources, &CancelToken::new())
}

/// [`report`] over [`collect_until`].
pub fn report_until(since: GoDuration, now: Timestamp, sources: &[&dyn Source], cancel: &CancelToken) -> (Timeline, Vec<String>) {
    let cutoff = now.checked_sub(jiff::SignedDuration::from_nanos(since.0)).unwrap_or(Timestamp::MIN);
    collect_until(cutoff, sources, cancel)
}

/// Go's `sanitize`: drops C0 and C1 control characters and turns a tab into a space.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .filter_map(|c| match c {
            '\t' => Some(' '),
            c if (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32)) => None,
            c => Some(c),
        })
        .collect()
}

/// The first `n` bytes of `s`, which may end inside a character, as Go's `s[:n]` does.
fn truncate_field(s: &[u8], n: usize) -> &[u8] {
    &s[..s.len().min(n)]
}

/// Go's `utf8.RuneCount`: each byte of an invalid sequence counts as one rune.
fn rune_count(mut b: &[u8]) -> usize {
    let mut n = 0;
    loop {
        match std::str::from_utf8(b) {
            Ok(s) => return n + s.chars().count(),
            Err(e) => {
                let (valid, rest) = b.split_at(e.valid_up_to());
                n += std::str::from_utf8(valid).map_or(0, |s| s.chars().count());
                let bad = e.error_len().unwrap_or(rest.len());
                n += bad;
                b = &rest[bad..];
            }
        }
    }
}

/// Reports processes that started inside the window (Go's `ProcessStartSource`).
pub struct ProcessStartSource<F: Fn() -> Vec<process::Info>> {
    pub procs: F,
}

impl<F: Fn() -> Vec<process::Info>> Source for ProcessStartSource<F> {
    fn name(&self) -> &str {
        "process"
    }

    fn events(&self, since: Timestamp) -> Result<Vec<Event>, String> {
        Ok((self.procs)()
            .into_iter()
            .filter(|p| !p.start_time.is_zero() && p.start_time.instant >= since)
            .map(|p| {
                let name = if p.command.is_empty() { &p.bsd_name } else { &p.command };
                Event {
                    time: p.start_time,
                    source: "process".into(),
                    severity: Severity::Info,
                    summary: format!("{name} [{}] started", p.pid),
                    ref_: Some(Ref { kind: "process".into(), pid: p.pid, start_time: Some(p.start_time), ..Ref::default() }),
                }
            })
            .collect())
    }
}

/// Reports unified-log errors and faults, macOS only (Go's `LogSource`). `run` runs the query;
/// it is given [`Query`] with `start`, `end` (from `now`), `min_level` and `allow_long_window`
/// set. Without an end, `log show` is passed `--end 0001-01-01`.
pub struct LogSource<F: Fn(&Query) -> Result<Vec<LogEntry>, String>, N: Fn() -> Timestamp> {
    pub run: F,
    pub now: N,
}

impl<F: Fn(&Query) -> Result<Vec<LogEntry>, String>, N: Fn() -> Timestamp> Source for LogSource<F, N> {
    fn name(&self) -> &str {
        "log"
    }

    fn events(&self, since: Timestamp) -> Result<Vec<Event>, String> {
        let q =
            Query { start: Some(since), end: Some((self.now)()), min_level: "error".into(), allow_long_window: true, ..Query::default() };
        Ok((self.run)(&q)?
            .into_iter()
            .map(|e| {
                let summary = if e.process.is_empty() { e.event_message.clone() } else { format!("{}: {}", e.process, e.event_message) };
                Event { severity: log_severity(&e), time: e.timestamp, source: "log".into(), summary, ref_: None }
            })
            .collect())
    }

    /// The query ends at `w.until`; a read that reached `log show`'s row cap says it was cut.
    fn window(&self, w: &window::Window) -> Result<window::Batch, String> {
        let until = w.until.instant;
        let bounded = LogSource { run: &self.run, now: move || until };
        let events = bounded.events(w.from.instant)?;
        let cap = spectra_macos::logquery::DEFAULT_MAX_ROWS;
        let truncated = i64::try_from(events.len()).unwrap_or(i64::MAX) >= cap;
        Ok(window::Batch { events, truncated, cap, ..window::Batch::default() })
    }
}

/// An exact match: `default` contains `fault` as a substring, so a substring test is wrong.
fn log_severity(e: &LogEntry) -> Severity {
    let kind = if e.message_type.is_empty() { e.log_type.to_lowercase() } else { e.message_type.to_lowercase() };
    if kind == "fault" || kind == "error" { Severity::Error } else { Severity::Warn }
}

/// Reports software installs, from macOS install history (Go's `InstallSource`).
pub struct InstallSource<F: Fn() -> Result<Vec<InstallEntry>, String>> {
    pub fetch: F,
}

impl<F: Fn() -> Result<Vec<InstallEntry>, String>> Source for InstallSource<F> {
    fn name(&self) -> &str {
        "update"
    }

    fn events(&self, since: Timestamp) -> Result<Vec<Event>, String> {
        Ok((self.fetch)()?
            .into_iter()
            .filter(|e| !e.install_date.is_zero() && e.install_date.instant >= since)
            .map(|e| {
                let mut summary = format!("installed {}", e.name);
                if !e.version.is_empty() {
                    summary.push(' ');
                    summary.push_str(&e.version);
                }
                Event { time: e.install_date, source: "update".into(), severity: Severity::Info, summary, ref_: None }
            })
            .collect())
    }
}

#[cfg(test)]
mod tests;

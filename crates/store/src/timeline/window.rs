//! The timeline over an absolute range (`spectra timeline --from --until`): every source's events
//! in `[from, until]`, downsampled metric series, and one entry per source saying how many events
//! it gave, whether a cap cut it, or why it could not finish. A failing source never fails the
//! report.

use std::collections::BTreeMap;

use jiff::{SignedDuration, Timestamp, tz::Offset};
use serde::{Deserialize, Serialize};
use spectra_base::goduration::format_duration;
use spectra_base::gojson::{self, GoDuration, GoTime};
use spectra_base::proc::CancelToken;
use spectra_host::artifact::Record;
use spectra_macos::crashquery::{self, Swept};

use super::{CONTEXT_CANCELED, Event, Ref, Severity, Source, merge};
use crate::store::{AlertRow, SnapshotRow};

/// The window a source is asked for, and the width of a metric bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub from: GoTime,
    pub until: GoTime,
    pub bucket: GoDuration,
}

/// What one source gave for a window.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Batch {
    pub events: Vec<Event>,
    pub series: Vec<Series>,
    /// Whether `cap` cut the read short.
    pub truncated: bool,
    /// The most rows the source reads, or 0 when it has no cap.
    pub cap: i64,
}

/// One metric over time: `[time, value]` points, one per bucket that had samples.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Series {
    pub name: String,
    pub points: Vec<(GoTime, f64)>,
}

/// How one source did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SourceStat {
    pub source: String,
    pub count: i64,
    pub truncated: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub cap: i64,
    /// Why the source gave nothing, when it failed.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub error: String,
}

/// What `spectra timeline --from --until --json` prints.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub from: GoTime,
    pub until: GoTime,
    pub bucket: String,
    pub events: Vec<Event>,
    pub series: Vec<Series>,
    pub sources: Vec<SourceStat>,
}

impl Report {
    /// One `source: error` per failed source, as the `--since` timeline reports them.
    pub fn errors(&self) -> Vec<String> {
        self.sources.iter().filter(|s| !s.error.is_empty()).map(|s| format!("{}: {}", s.source, s.error)).collect()
    }
}

/// The bucket that gives about [`TARGET_POINTS`] points over `[from, until]`, in whole minutes
/// and never under one.
pub fn default_bucket(from: Timestamp, until: Timestamp) -> GoDuration {
    const MINUTE: i64 = 60_000_000_000;
    let span = until.duration_since(from).as_nanos().max(0);
    let per = i64::try_from(span / i128::from(TARGET_POINTS)).unwrap_or(i64::MAX);
    let minutes = per / MINUTE + i64::from(per % MINUTE != 0);
    GoDuration(minutes.max(1).saturating_mul(MINUTE))
}

/// The points a default bucket aims for: a week in 34-minute buckets, a day in five-minute ones.
const TARGET_POINTS: i64 = 300;

/// Every source over `w`, checking `cancel` before each: a source not asked once it is cancelled
/// reports `context canceled`.
pub fn report(w: &Window, sources: &[&dyn Source], cancel: &CancelToken) -> Report {
    let mut groups = Vec::new();
    let mut series = Vec::new();
    let mut stats = Vec::new();
    for s in sources {
        let mut stat = SourceStat { source: s.name().to_string(), ..SourceStat::default() };
        if cancel.is_cancelled() {
            stat.error = CONTEXT_CANCELED.to_string();
            stats.push(stat);
            continue;
        }
        match s.window(w) {
            Ok(b) => {
                let events: Vec<Event> =
                    b.events.into_iter().filter(|e| e.time.instant >= w.from.instant && e.time.instant <= w.until.instant).collect();
                stat.count = i64::try_from(events.len()).unwrap_or(i64::MAX);
                (stat.truncated, stat.cap) = (b.truncated, b.cap);
                groups.push(events);
                series.extend(b.series);
            }
            Err(e) => stat.error = e,
        }
        stats.push(stat);
    }
    Report { from: w.from, until: w.until, bucket: format_duration(w.bucket), events: merge(groups).events, series, sources: stats }
}

/// A source that cannot run here, named so the caller who asked for it learns why.
pub struct Unavailable {
    pub name: &'static str,
    pub why: String,
}

impl Source for Unavailable {
    fn name(&self) -> &str {
        self.name
    }

    fn events(&self, _since: Timestamp) -> Result<Vec<Event>, String> {
        Err(self.why.clone())
    }
}

/// Whether a read of `n` rows reached `cap`.
fn at_cap(n: usize, cap: i64) -> bool {
    cap > 0 && i64::try_from(n).unwrap_or(i64::MAX) >= cap
}

/// The daemon's alerts: each one's raise, acknowledgement and clearing is an event. `fetch`
/// returns the newest `cap` alerts by when they fired among those with any of the three in the
/// window.
pub struct AlertSource<F: Fn(&Window) -> Result<Vec<AlertRow>, String>> {
    pub fetch: F,
    pub cap: i64,
}

impl<F: Fn(&Window) -> Result<Vec<AlertRow>, String>> AlertSource<F> {
    fn alert_events(a: &AlertRow) -> Vec<Event> {
        let event = |time: GoTime, severity: Severity, verb: &str| Event {
            time,
            source: "alert".into(),
            severity,
            summary: format!("{verb}: {}", a.title),
            ref_: Some(Ref { kind: "alert".into(), id: a.id.clone(), ..Ref::default() }),
        };
        let raised = match a.severity.as_str() {
            "critical" => Severity::Error,
            "warn" => Severity::Warn,
            _ => Severity::Info,
        };
        let mut out = vec![event(a.fired_at, raised, "alert raised")];
        out.extend(a.acked_at.filter(|t| !t.is_zero()).map(|t| event(t, Severity::Info, "alert acknowledged")));
        out.extend(a.resolved_at.filter(|t| !t.is_zero()).map(|t| event(t, Severity::Info, "alert cleared")));
        out
    }
}

impl<F: Fn(&Window) -> Result<Vec<AlertRow>, String>> Source for AlertSource<F> {
    fn name(&self) -> &str {
        "alert"
    }

    fn events(&self, since: Timestamp) -> Result<Vec<Event>, String> {
        Ok(self.window(&since_window(since))?.events)
    }

    fn window(&self, w: &Window) -> Result<Batch, String> {
        let rows = (self.fetch)(w)?;
        let truncated = at_cap(rows.len(), self.cap);
        Ok(Batch { events: rows.iter().flat_map(Self::alert_events).collect(), truncated, cap: self.cap, ..Batch::default() })
    }
}

/// A window from `since` to the end of time, for a source asked through [`Source::events`].
fn since_window(since: Timestamp) -> Window {
    Window { from: GoTime::utc(since), until: GoTime::utc(Timestamp::MAX), bucket: GoDuration(0) }
}

/// Stored snapshots and baselines. `fetch` returns the newest `cap` taken in the window.
pub struct SnapshotSource<F: Fn(&Window) -> Result<Vec<SnapshotRow>, String>> {
    pub fetch: F,
    pub cap: i64,
}

impl<F: Fn(&Window) -> Result<Vec<SnapshotRow>, String>> Source for SnapshotSource<F> {
    fn name(&self) -> &str {
        "snapshot"
    }

    fn events(&self, since: Timestamp) -> Result<Vec<Event>, String> {
        Ok(self.window(&since_window(since))?.events)
    }

    fn window(&self, w: &Window) -> Result<Batch, String> {
        let rows = (self.fetch)(w)?;
        let truncated = at_cap(rows.len(), self.cap);
        let events = rows
            .iter()
            .map(|r| {
                let kind = if r.kind.is_empty() { "snapshot".to_string() } else { format!("{} snapshot", r.kind) };
                let label = [&r.name, &r.tag].into_iter().find(|s| !s.is_empty()).map_or(r.id.clone(), |s| format!("{s} ({})", r.id));
                Event {
                    time: r.taken_at,
                    source: "snapshot".into(),
                    severity: Severity::Info,
                    summary: format!("{kind} {label}"),
                    ref_: Some(Ref { kind: "snapshot".into(), id: r.id.clone(), ..Ref::default() }),
                }
            })
            .collect();
        Ok(Batch { events, truncated, cap: self.cap, ..Batch::default() })
    }
}

/// Recorded artifacts (heap dumps, samples, flame graphs, captures) from the artifact manifest.
/// `fetch` returns every record; the newest `cap` created in the window are kept.
pub struct ArtifactSource<F: Fn() -> Result<Vec<Record>, String>> {
    pub fetch: F,
    pub cap: i64,
}

/// A record's event: its kind, the process it is about, and its command.
fn artifact_event(r: &Record) -> Event {
    let mut summary = r.kind.clone();
    if r.pid > 0 {
        summary.push_str(&format!(" of pid {}", r.pid));
    }
    if !r.command.is_empty() {
        summary.push_str(&format!(" ({})", r.command));
    }
    Event {
        time: r.created_at,
        source: "artifact".into(),
        severity: Severity::Info,
        summary,
        ref_: Some(Ref { kind: "artifact".into(), id: r.id.clone(), pid: r.pid, path: r.path.clone(), ..Ref::default() }),
    }
}

impl<F: Fn() -> Result<Vec<Record>, String>> Source for ArtifactSource<F> {
    fn name(&self) -> &str {
        "artifact"
    }

    fn events(&self, since: Timestamp) -> Result<Vec<Event>, String> {
        Ok(self.window(&since_window(since))?.events)
    }

    fn window(&self, w: &Window) -> Result<Batch, String> {
        let mut rows: Vec<Record> = (self.fetch)()?
            .into_iter()
            .filter(|r| r.created_at.instant >= w.from.instant && r.created_at.instant <= w.until.instant)
            .collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r.created_at.instant));
        let limit = usize::try_from(self.cap).unwrap_or(usize::MAX);
        let truncated = self.cap > 0 && rows.len() > limit;
        if self.cap > 0 {
            rows.truncate(limit);
        }
        Ok(Batch { events: rows.iter().map(artifact_event).collect(), truncated, cap: self.cap, ..Batch::default() })
    }
}

/// Crash, hang and memory-kill (jetsam) reports. `fetch` returns the parsed reports; a report
/// whose time does not parse is left out.
pub struct CrashSource<F: Fn() -> Result<Vec<Swept>, String>> {
    pub fetch: F,
}

/// A report's event: a memory kill is an error, a hang a warning, anything else a crash.
fn crash_event(s: &Swept) -> Option<Event> {
    let at = crashquery::ipstime::parse(&s.report.time)?;
    let instant = Timestamp::new(at.secs, i32::try_from(at.nsec).ok()?).ok()?;
    let offset = Offset::from_seconds(i32::try_from(at.offset_seconds()).ok()?).ok()?;
    let r = &s.report;
    let (severity, summary) = match crashquery::classify_memory_kill(r) {
        Some(k) => (Severity::Error, format!("{} killed: {}", r.process, k.reason)),
        None if r.kind == "hang" => (Severity::Warn, format!("{} hang", r.process)),
        None if r.exception.is_empty() => (Severity::Error, format!("{} {}", r.process, r.kind)),
        None => (Severity::Error, format!("{} {}: {}", r.process, r.kind, r.exception)),
    };
    Some(Event {
        time: GoTime { instant, offset },
        source: "crash".into(),
        severity,
        summary,
        ref_: Some(Ref { kind: "crash".into(), id: s.file.clone(), ..Ref::default() }),
    })
}

impl<F: Fn() -> Result<Vec<Swept>, String>> Source for CrashSource<F> {
    fn name(&self) -> &str {
        "crash"
    }

    fn events(&self, since: Timestamp) -> Result<Vec<Event>, String> {
        Ok((self.fetch)()?.iter().filter_map(crash_event).filter(|e| e.time.instant >= since).collect())
    }
}

/// How a metric's samples in one bucket become its point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Agg {
    Mean,
    /// The worst reading, for a level such as memory pressure where a mean hides a spike.
    Max,
}

/// One reading of one metric.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Metric {
    pub name: &'static str,
    pub value: f64,
    pub agg: Agg,
}

/// Hands each stored reading in `[from, until]`, oldest first, to the visitor.
pub type MetricScan<'a> = dyn FnMut(Timestamp, &[Metric]) + 'a;

/// The daemon's stored host metrics, as one downsampled series per metric. `scan` visits every
/// stored sample in the window; this source keeps one running sum per bucket, so a week of
/// samples costs a few hundred points.
pub struct MetricSource<S: Fn(&Window, &mut MetricScan<'_>) -> Result<(), String>> {
    pub scan: S,
}

#[derive(Clone, Copy)]
struct Acc {
    sum: f64,
    n: u32,
    max: f64,
    agg: Agg,
}

impl<S: Fn(&Window, &mut MetricScan<'_>) -> Result<(), String>> Source for MetricSource<S> {
    fn name(&self) -> &str {
        "metric"
    }

    fn events(&self, _since: Timestamp) -> Result<Vec<Event>, String> {
        Ok(Vec::new())
    }

    fn window(&self, w: &Window) -> Result<Batch, String> {
        let width = w.bucket.0.max(1);
        let start = w.from.instant;
        // name -> bucket index -> running aggregate; BTreeMaps keep both in order.
        let mut acc: BTreeMap<&'static str, BTreeMap<i128, Acc>> = BTreeMap::new();
        (self.scan)(w, &mut |at, metrics| {
            let off = at.duration_since(start).as_nanos();
            if off < 0 {
                return;
            }
            let idx = off / i128::from(width);
            for m in metrics.iter().filter(|m| m.value.is_finite()) {
                let a = acc.entry(m.name).or_default().entry(idx).or_insert(Acc { sum: 0.0, n: 0, max: f64::MIN, agg: m.agg });
                a.sum += m.value;
                a.n += 1;
                a.max = a.max.max(m.value);
            }
        })?;
        let series = acc
            .into_iter()
            .map(|(name, buckets)| Series {
                name: name.to_string(),
                points: buckets
                    .into_iter()
                    .map(|(idx, a)| {
                        let at = bucket_start(start, idx, width);
                        let v = match a.agg {
                            Agg::Mean => a.sum / f64::from(a.n),
                            Agg::Max => a.max,
                        };
                        (GoTime { instant: at, offset: w.from.offset }, round2(v))
                    })
                    .collect(),
            })
            .collect();
        Ok(Batch { series, ..Batch::default() })
    }
}

/// The start of bucket `idx`, in `i128` nanoseconds so a wide range never wraps.
fn bucket_start(start: Timestamp, idx: i128, width: i64) -> Timestamp {
    let nanos = idx.saturating_mul(i128::from(width));
    let secs = i64::try_from(nanos / 1_000_000_000).unwrap_or(i64::MAX);
    let sub = i32::try_from(nanos % 1_000_000_000).unwrap_or(0);
    start.checked_add(SignedDuration::new(secs, sub)).unwrap_or(Timestamp::MAX)
}

/// Two decimals: a chart needs no more, and the JSON stays small.
fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests;

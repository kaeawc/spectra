//! Java Flight Recorder recordings on disk, read with the JDK's `jfr` tool (Go's
//! `jfr_summary.go` and `jfr_events.go`): `jfr summary`, `jfr view <view>` tables, and the
//! incident analysis that combines them into findings.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use spectra_base::gojson;
use spectra_base::proc::Runner;
use spectra_host::goerr;

use super::output;
use crate::goio::go_string;
use crate::recording::{self, Analysis, Analyzer, Artifact, Finding, Row, Table, View};

pub const VIEW_GC_PAUSES: &str = "gc-pauses";
pub const VIEW_ALLOCATION_SITE: &str = "allocation-by-site";
pub const VIEW_HOT_METHODS: &str = "hot-methods";
pub const VIEW_MONITOR_BLOCKED: &str = "monitor-blocked";
pub const VIEW_FILE_IO: &str = "file-io";
pub const VIEW_SOCKET_IO: &str = "socket-io";

/// `jfr summary <recording>`, parsed (Go's `JFRSummary`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Summary {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub version: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub chunks: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub start: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub duration: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub metadata: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub events: Vec<EventSummary>,
}

/// One event row of a summary (Go's `JFREventSummary`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EventSummary {
    #[serde(rename = "type")]
    pub event_type: String,
    pub count: i64,
    pub size_bytes: i64,
}

/// `spectra jvm jfr analyze --json` (Go's `JFRAnalysis`).
pub type JfrAnalysis = Analysis<Summary>;

/// Go's `SummarizeJFR`: `jfr summary <path>`, parsed. `Err` is the runner's error text.
pub fn summarize(path: &str, runner: &dyn Runner) -> Result<Summary, String> {
    let out = output(runner, "jfr", &["summary", path])?;
    Ok(parse_summary(path, &go_string(&out)))
}

/// Go's `ParseJFRSummary`.
pub fn parse_summary(path: &str, out: &str) -> Summary {
    let mut summary = Summary { path: path.to_string(), ..Summary::default() };
    for raw in out.split('\n') {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let (key, val) = (k.trim(), v.trim());
            match spectra_macos::gostrings::go_to_lower(key).as_str() {
                "version" => summary.version = val.to_string(),
                "chunks" => summary.chunks = goerr::parse_int(&val.replace(',', "")).unwrap_or_else(|e| e.value),
                "start" => summary.start = val.to_string(),
                "duration" => summary.duration = val.to_string(),
                _ => {
                    summary.metadata.insert(key.to_string(), val.to_string());
                }
            }
            continue;
        }
        if let Some(event) = parse_event_summary(line) {
            summary.events.push(event);
        }
    }
    summary
}

fn parse_event_summary(line: &str) -> Option<EventSummary> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 3 {
        return None;
    }
    let count = parse_jfr_int(fields[fields.len() - 2])?;
    let size = parse_jfr_int(fields[fields.len() - 1])?;
    let event_type = fields[..fields.len() - 2].join(" ");
    if event_type.is_empty() || event_type == "Event Type" {
        return None;
    }
    Some(EventSummary { event_type, count, size_bytes: size })
}

fn parse_jfr_int(s: &str) -> Option<i64> {
    goerr::parse_int(&s.replace(',', "")).ok()
}

/// Go's `ViewJFR`: `jfr view <view> <path>`, its tables parsed.
pub fn view(path: &str, view: &str, runner: &dyn Runner) -> Result<View, String> {
    let out = output(runner, "jfr", &["view", view, path])?;
    Ok(parse_view(path, view, &go_string(&out)))
}

/// Go's `jfrColumnSplit` (`\s{2,}`, ASCII whitespace as RE2's `\s` is).
static COLUMN_SPLIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\t\n\x0C\r ]{2,}").expect("column regex"));

/// Go's `ParseJFRView`: each table is a header line above a dashed separator, rows until a blank
/// line or the next separator; a non-header line before it is the table's title.
pub fn parse_view(path: &str, view: &str, out: &str) -> View {
    let mut result = View { path: path.to_string(), view: view.to_string(), raw: out.to_string(), ..View::default() };
    let lines: Vec<&str> = out.split('\n').collect();
    let mut title = String::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i].trim();
        if line.is_empty() {
            i += 1;
            continue;
        }
        if is_separator(line) && i > 0 {
            let columns = split_columns(lines[i - 1].trim());
            if columns.len() < 2 {
                i += 1;
                continue;
            }
            let (table, next) = parse_table(&lines, i, std::mem::take(&mut title), columns);
            result.tables.push(table);
            i = next + 1;
            continue;
        }
        if !is_likely_header(line) {
            title = line.to_string();
        }
        i += 1;
    }
    result
}

/// The rows below the separator at `sep`, and the index Go's loop resumes from (before its `i++`).
fn parse_table(lines: &[&str], sep: usize, title: String, columns: Vec<String>) -> (Table, usize) {
    let mut table = Table { title, columns, ..Table::default() };
    let mut resume = sep;
    for j in sep + 1..lines.len() {
        let row_line = lines[j].trim();
        if row_line.is_empty() {
            resume = j;
            break;
        }
        if is_separator(row_line) {
            resume = j - 1;
            break;
        }
        let values = split_columns(row_line);
        if values.is_empty() {
            continue;
        }
        let row: Row = table.columns.iter().zip(&values).map(|(c, v)| (c.clone(), v.clone())).collect();
        if !row.is_empty() {
            table.rows.push(row);
        }
        if j == lines.len() - 1 {
            resume = j;
        }
    }
    (table, resume)
}

fn split_columns(line: &str) -> Vec<String> {
    let line = line.trim();
    if line.is_empty() {
        return Vec::new();
    }
    COLUMN_SPLIT.split(line).map(str::to_string).collect()
}

fn is_separator(line: &str) -> bool {
    !line.is_empty() && line.chars().all(|c| c == '-' || c == ' ') && line.contains("---")
}

fn is_likely_header(line: &str) -> bool {
    split_columns(line).len() > 1
}

/// Go's `defaultJFRAnalysisViews`: the standard incident set.
pub fn default_analysis_views() -> Vec<String> {
    [VIEW_GC_PAUSES, VIEW_ALLOCATION_SITE, VIEW_HOT_METHODS, VIEW_MONITOR_BLOCKED, VIEW_FILE_IO, VIEW_SOCKET_IO]
        .iter()
        .map(|v| v.to_string())
        .collect()
}

/// Go's `AnalyzeJFR`: the summary, each view (`views`, or the incident set when empty), and the
/// findings drawn from them. `Err` is Go's text.
pub fn analyze(path: &str, views: &[String], runner: &dyn Runner) -> Result<JfrAnalysis, String> {
    let views = if views.is_empty() { default_analysis_views() } else { views.to_vec() };
    let summary = summarize(path, runner).map_err(|e| format!("summarize jfr: {e}"))?;
    let mut analysis = JfrAnalysis {
        artifact: Artifact { path: path.to_string(), kind: "jfr".into(), runtime: "jvm".into(), architecture: "java".into() },
        ..JfrAnalysis::default()
    };
    for v in &views {
        analysis.views.push(view(path, v, runner).map_err(|e| format!("view {v}: {e}"))?);
    }
    analysis.narrative = build_narrative(&summary, &analysis.views);
    analysis.summary = Some(summary);
    Ok(analysis)
}

/// Go's `JFRAnalyzer`: [`analyze`] as a [`recording::Analyzer`].
pub struct JfrAnalyzer<'a> {
    pub runner: &'a dyn Runner,
    pub views: Vec<String>,
}

impl Analyzer<Summary> for JfrAnalyzer<'_> {
    fn analyze_recording(&self, path: &str, opts: &recording::Options) -> Result<JfrAnalysis, String> {
        let views = if opts.views.is_empty() { &self.views } else { &opts.views };
        analyze(path, views, self.runner)
    }
}

/// Go's `BuildJFRNarrative`: event counts and each view's first row as findings.
pub fn build_narrative(summary: &Summary, views: &[View]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let counts: BTreeMap<&str, i64> = summary.events.iter().map(|e| (e.event_type.as_str(), e.count)).collect();
    let count = |k: &str| counts.get(k).copied().unwrap_or(0);
    if count("jdk.GarbageCollection") > 0 || count("jdk.GCPhasePause") > 0 {
        findings.push(Finding {
            area: "gc".into(),
            severity: "info".into(),
            summary: "GC pause events are present in the recording.".into(),
            detail: format!("GarbageCollection={} GCPhasePause={}", count("jdk.GarbageCollection"), count("jdk.GCPhasePause")),
        });
    }
    if count("jdk.ObjectAllocationInNewTLAB") > 0 || count("jdk.ObjectAllocationOutsideTLAB") > 0 {
        findings.push(Finding {
            area: "allocation".into(),
            severity: "info".into(),
            summary: "Allocation events are present and can be correlated with pause windows.".into(),
            detail: format!(
                "ObjectAllocationInNewTLAB={} ObjectAllocationOutsideTLAB={}",
                count("jdk.ObjectAllocationInNewTLAB"),
                count("jdk.ObjectAllocationOutsideTLAB")
            ),
        });
    }
    for v in views {
        let Some(top) = v.tables.iter().find_map(|t| t.rows.first()) else { continue };
        let (area, severity, summary) = match v.view.as_str() {
            VIEW_GC_PAUSES => ("gc", "info", "Top GC pause view has entries."),
            VIEW_ALLOCATION_SITE => ("allocation", "info", "Top allocation site view has entries."),
            VIEW_HOT_METHODS => ("methods", "info", "Method profiling samples are present."),
            VIEW_MONITOR_BLOCKED => ("locks", "warning", "Monitor blocking events are present."),
            VIEW_FILE_IO => ("file-io", "info", "File I/O events are present."),
            VIEW_SOCKET_IO => ("socket-io", "info", "Socket I/O events are present."),
            _ => continue,
        };
        let detail = top.iter().map(|(k, val)| format!("{k}={val}")).collect::<Vec<_>>().join(" ");
        findings.push(Finding { area: area.into(), severity: severity.into(), summary: summary.into(), detail });
    }
    findings
}

#[cfg(test)]
mod tests;

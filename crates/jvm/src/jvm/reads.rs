//! The per-pid reads `spectra jvm <cmd> --json` prints, with the CLI's error text, so the daemon
//! can return both unchanged (Go's `reads.go`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use spectra_base::gojson::{self, GoTime};
use spectra_base::proc::Runner;

use super::codesource::CodeSource;
use super::threads::{parse_thread_dump, summarize_threads};
use crate::threadinspect::{Snapshot, Summary};

/// `spectra jvm thread-dump --json` (Go's `ThreadDumpReport`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ThreadDumpReport {
    pub summary: Summary,
    pub dump: Snapshot,
    /// A frame's class → its jar or class file, for the classes found cheaply.
    #[serde(skip_serializing_if = "gojson::nil_or_empty", skip_deserializing)]
    pub code_sources: Option<BTreeMap<String, CodeSource>>,
}

/// Go's `CaptureThreadDump`: `Thread.print` against `pid`, with the CLI's error text.
pub fn capture_thread_dump(pid: i64, runner: &dyn Runner) -> Result<Vec<u8>, String> {
    super::jcmd::thread_dump(pid, runner).map_err(|e| format!("thread-dump failed for PID {pid}: {e}"))
}

/// Go's `NewThreadDumpReport`: a raw `Thread.print` capture, parsed and summarized.
pub fn new_thread_dump_report(raw: &[u8], captured_at: GoTime) -> ThreadDumpReport {
    let dump = parse_thread_dump(&String::from_utf8_lossy(raw), captured_at);
    ThreadDumpReport { summary: summarize_threads(&dump), dump, code_sources: None }
}

/// Go's `ReadGCStats`: one `jstat -gc` sample, with the CLI's error text.
pub fn read_gc_stats(pid: i64, runner: &dyn Runner) -> Result<super::GcStats, String> {
    super::jstat::collect_gc_stats(pid, runner).map_err(|e| format!("gc-stats failed for PID {pid}: {e}"))
}

/// How many classes `heap-histogram` ranks when the caller asks for none (Go's
/// `DefaultHistogramSuspects`).
pub const DEFAULT_HISTOGRAM_SUSPECTS: i64 = 20;

/// `spectra jvm heap-histogram --json` and `heap-hprof --json` (Go's `HeapHistogramReport`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HeapHistogramReport {
    pub histogram: crate::heap::Histogram,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub suspects: Vec<crate::heap::Suspect>,
}

/// Go's `HeapHistogramSnapshot`: `GC.class_histogram`, parsed.
pub fn heap_histogram_snapshot(pid: i64, runner: &dyn Runner) -> Result<crate::heap::Histogram, String> {
    let out = super::jcmd::heap_histogram(pid, runner)?;
    crate::heap::parse_histogram(&crate::goio::go_string(&out))
}

/// Go's `ReadHeapHistogram`: `GC.class_histogram` with its largest classes ranked (`suspects <=
/// 0` selects [`DEFAULT_HISTOGRAM_SUSPECTS`]), with the CLI's error text.
pub fn read_heap_histogram(pid: i64, suspects: i64, runner: &dyn Runner) -> Result<HeapHistogramReport, String> {
    let hist = heap_histogram_snapshot(pid, runner).map_err(|e| format!("heap-histogram failed for PID {pid}: {e}"))?;
    let n = if suspects <= 0 { DEFAULT_HISTOGRAM_SUSPECTS } else { suspects };
    let suspects = crate::heap::rank_histogram_suspects(&hist, n);
    Ok(HeapHistogramReport { histogram: hist, suspects })
}

/// Go's `ErrNMTDisabledHint`: [`super::nmt::ERR_DISABLED`] with the restart advice.
pub const NMT_DISABLED_HINT: &str =
    "native memory tracking is not enabled; restart the JVM with -XX:NativeMemoryTracking=summary (or =detail for call sites)";

/// Go's `captureNMT`: `VM.native_memory <mode>`, with the CLI's error text.
fn capture_nmt(pid: i64, mode: &str, runner: &dyn Runner) -> Result<String, String> {
    let out = super::nmt::native_memory(pid, mode, runner).map_err(|e| format!("nmt {mode} failed for PID {pid}: {e}"))?;
    Ok(crate::goio::go_string(&out))
}

/// Go's `ReadNMTSummary`: `spectra jvm nmt --json`.
pub fn read_nmt_summary(pid: i64, runner: &dyn Runner) -> Result<super::nmt::Breakdown, String> {
    let b = super::nmt::parse_summary(&capture_nmt(pid, "summary", runner)?);
    if !b.enabled {
        return Err(NMT_DISABLED_HINT.into());
    }
    Ok(b)
}

/// Go's `ReadNMTDetail`: `spectra jvm nmt detail --json`.
pub fn read_nmt_detail(pid: i64, runner: &dyn Runner) -> Result<super::nmt::Detail, String> {
    let d = super::nmt::parse_detail(&capture_nmt(pid, "detail", runner)?);
    if !d.summary.enabled {
        return Err(NMT_DISABLED_HINT.into());
    }
    Ok(d)
}

/// Go's `ReadNMTDiff`: `spectra jvm nmt diff --json`, growth since `nmt baseline`.
pub fn read_nmt_diff(pid: i64, runner: &dyn Runner) -> Result<super::nmt::Diff, String> {
    let out = capture_nmt(pid, "summary.diff", runner)?;
    super::nmt::parse_summary_diff(&out).map_err(|e| format!("nmt diff: {e} (run `spectra jvm nmt baseline <pid>` first)"))
}

/// One of the NMT reads (Go's `ReadNMT` result); it writes as the read's own JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum NmtRead {
    Summary(super::nmt::Breakdown),
    Detail(super::nmt::Detail),
    Diff(super::nmt::Diff),
}

/// Go's `ReadNMT`: `summary` (or empty), `detail` or `diff`. `baseline` is not a read: it changes
/// the JVM's state.
pub fn read_nmt(pid: i64, mode: &str, runner: &dyn Runner) -> Result<NmtRead, String> {
    match mode {
        "summary" | "" => read_nmt_summary(pid, runner).map(NmtRead::Summary),
        "detail" => read_nmt_detail(pid, runner).map(NmtRead::Detail),
        "diff" => read_nmt_diff(pid, runner).map(NmtRead::Diff),
        _ => Err(format!("unknown nmt mode {}", spectra_host::goerr::quote(mode))),
    }
}

//! The per-pid reads `spectra jvm <cmd> --json` prints, with the CLI's error text, so the daemon
//! can return both unchanged (Go's `reads.go`).

use std::collections::BTreeMap;

use serde::Serialize;
use spectra_base::gojson::{self, GoTime};
use spectra_base::proc::Runner;

use super::codesource::CodeSource;
use super::threads::{parse_thread_dump, summarize_threads};
use crate::threadinspect::{Snapshot, Summary};

/// `spectra jvm thread-dump --json` (Go's `ThreadDumpReport`).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct ThreadDumpReport {
    pub summary: Summary,
    pub dump: Snapshot,
    /// A frame's class → its jar or class file, for the classes found cheaply.
    #[serde(skip_serializing_if = "gojson::nil_or_empty")]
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

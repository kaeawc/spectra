//! The `process, inspect_app, snapshot, triage` tool handlers (Go's `toolProcess`,
//! `toolInspectApp`, `toolSnapshot` and `toolTriage` in `internal/mcp/tools.go`).
//!
//! `process operation=history` asks the running daemon (`history.rs`); the Rust daemon does not
//! serve `process.history` yet (#809), so against it the call fails like any daemon error.
//!
//! `process` collects through `spectra_host::process::collect_all` rather than `spectra_cli::process::collect`:
//! the tool filters by bundle paths and sorts as Go's handler does, which the CLI's options do
//! not. `snapshot create` and `triage`'s bundle snapshot capture with the server's policy
//! (`LiveSnapshot::capture_served`: no detect cache, one footprint cache kept across calls) and
//! `create` saves like Go's `saveSnapshot` (no auto-prune, no name); `list` and `get` read the
//! local database.

use serde::Serialize;
use spectra_host::process::Info;

use crate::registry::Registry;
use crate::result::{ToolResult, tool_text};
use crate::tools::{Deps, Envelope};

mod history;
mod inspect;
mod process;
mod snapshot;
#[cfg(test)]
mod tests;
mod triage;

/// Registers this module's tools.
pub fn register(reg: &mut Registry, deps: &Deps) {
    let d = deps.clone();
    let _ = reg.register_job("process", move |ctx, raw| process::tool(&d.bind(ctx), ctx, raw), process::validate);
    let d = deps.clone();
    let _ = reg.register("inspect_app", move |ctx, raw| inspect::tool(&d.bind(ctx), ctx, raw));
    let d = deps.clone();
    let _ = reg.register_job("snapshot", move |ctx, raw| snapshot::tool(&d.bind(ctx), ctx, raw), snapshot::validate);
    let d = deps.clone();
    let _ = reg.register_job("triage", move |ctx, raw| triage::tool(&d.bind(ctx), ctx, raw), triage::validate);
}

/// A tool's envelope with its evidence and next actions: Go's `toolText(toolEnvelope{...})`.
fn envelope<R: Serialize>(deps: &Deps, summary: String, evidence: Vec<String>, next_actions: Vec<String>, raw: Option<R>) -> ToolResult {
    tool_text(&Envelope { summary, evidence, next_actions, raw, timestamp: deps.now() })
}

/// A Go slice that is nil when empty, so it writes `null` where Go's `Raw: nilSlice` does.
fn nil_if_empty<T>(v: Vec<T>) -> Option<Vec<T>> {
    (!v.is_empty()).then_some(v)
}

/// Go's `sortProcesses`: largest RSS first, then lowest pid; stable.
fn sort_processes(procs: &mut [Info]) {
    procs.sort_by(|a, b| b.rss_kib.cmp(&a.rss_kib).then(a.pid.cmp(&b.pid)));
}

/// Go's `summarizeProcesses`: one line per process, at most `limit` (0 or less is all).
fn summarize_processes(procs: &[Info], limit: usize) -> Vec<String> {
    let n = if limit == 0 || limit > procs.len() { procs.len() } else { limit };
    procs
        .iter()
        .take(n)
        .map(|p| {
            format!(
                "pid={} ppid={} cpu={:.1} rss={}KiB threads={} cmd={} app={}",
                p.pid, p.ppid, p.cpu_pct, p.rss_kib, p.thread_count, p.command, p.app_path
            )
        })
        .collect()
}

//! `logs` (a bounded unified-log or journal query) and `updates` (macOS install history and install-log
//! entries, or the package manager's log on Linux): Go's `toolLogs` and `toolUpdates`.

use serde_json::value::RawValue;
use spectra_base::gojson::{GoDuration, GoTime};
use spectra_base::hostos::Unsupported;
use spectra_macos::logquery::Query;
use spectra_macos::updates::{self, LogError};

use crate::args::{Arg, Ty, decode_args};
use crate::ctx::CallCtx;
use crate::registry::Registry;
use crate::result::{ToolResult, tool_error};
use crate::tools::{Deps, Envelope, unsupported};
use spectra_base::hostos::Kind;

const LOGS_ARGS: &[Arg] = &[
    Arg::new("process", "Process", Ty::Str),
    Arg::new("subsystem", "Subsystem", Ty::Str),
    Arg::new("predicate", "Predicate", Ty::Str),
    Arg::new("min_level", "MinLevel", Ty::Str),
    Arg::new("last_seconds", "LastSeconds", Ty::Int),
    Arg::new("max_rows", "MaxRows", Ty::Int),
    Arg::new("allow_long_window", "AllowLongWindow", Ty::Bool),
    Arg::new("allow_unsafe_predicate", "AllowUnsafePredicate", Ty::Bool),
];

const UPDATES_ARGS: &[Arg] = &[
    Arg::new("operation", "Operation", Ty::Str),
    Arg::new("process", "Process", Ty::Str),
    Arg::new("grep", "Grep", Ty::Str),
    Arg::new("max_lines", "MaxLines", Ty::Int),
];

const NANOS_PER_SECOND: i64 = 1_000_000_000;

pub fn register(reg: &mut Registry, deps: &Deps) {
    let d = deps.clone();
    let _ = reg.register("logs", move |ctx: &CallCtx, raw: Option<&RawValue>| logs(&d.bind(ctx), ctx, raw));
    let d = deps.clone();
    let _ = reg.register("updates", move |ctx: &CallCtx, raw: Option<&RawValue>| updates(&d.bind(ctx), ctx, raw));
}

/// Go's `toolLogs`: `logquery.Run`, which reads the systemd journal on Linux.
fn logs(d: &Deps, _ctx: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode_args(raw, LOGS_ARGS) {
        Ok(a) => a,
        Err(e) => return tool_error(e),
    };
    let last_seconds = a.int("last_seconds");
    let query = Query {
        predicate: a.string("predicate"),
        process: a.string("process"),
        subsystem: a.string("subsystem"),
        min_level: a.string("min_level"),
        // Go's `time.Duration(p.LastSeconds) * time.Second` wraps on overflow.
        last: if last_seconds > 0 { GoDuration(last_seconds.wrapping_mul(NANOS_PER_SECOND)) } else { GoDuration(0) },
        max_rows: a.int("max_rows"),
        allow_long_window: a.bool("allow_long_window"),
        allow_unsafe_predicate: a.bool("allow_unsafe_predicate"),
        ..Query::default()
    };
    match spectra_cli::logs::collect(&d.cli, &spectra_cli::logs::Options { query, grep: String::new() }) {
        Ok(result) if d.os() == Kind::Linux => d.envelope("ran bounded journal query", Some(&result)),
        Ok(result) => d.envelope("ran bounded unified-log query", Some(&result)),
        Err(e) => tool_error(e.message),
    }
}

/// Go's `toolUpdates`.
fn updates(d: &Deps, _ctx: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode_args(raw, UPDATES_ARGS) {
        Ok(a) => a,
        Err(e) => return tool_error(e),
    };
    match a.string("operation").as_str() {
        // On Linux there is no install history: the log is what the tool reads by default.
        "" if d.os() == Kind::Linux => install_log(d, &a.string("process"), &a.string("grep"), a.int("max_lines")),
        "history" | "" => history(d),
        "log" => install_log(d, &a.string("process"), &a.string("grep"), a.int("max_lines")),
        other => tool_error(format!("unknown updates operation: {other}")),
    }
}

/// `updates.Collect`: `system_profiler`'s install history, unfiltered.
fn history(d: &Deps) -> ToolResult {
    let os = d.os();
    if os != Kind::Darwin {
        return unsupported(&Unsupported::new("macOS install history", os), "");
    }
    let now = d.cli.clock.now();
    let collected = GoTime { instant: now, offset: d.cli.tz.to_offset(now) };
    match updates::collect(os, d.cli.runner.as_ref(), collected) {
        Ok(history) => tool_text_envelope(
            d,
            "collected macOS install/update history",
            vec!["Use updates operation=log for install.log line detail.".to_string()],
            &history,
        ),
        Err(e) => tool_error(e),
    }
}

/// `updates.QueryInstallLog`: no look-back window, unlike `spectra updates`, which defaults to
/// 30 days.
fn install_log(d: &Deps, process: &str, grep: &str, max_lines: i64) -> ToolResult {
    let q = updates::Query {
        os: d.os(),
        process: process.to_string(),
        grep: grep.to_string(),
        max_lines,
        tz: Some(d.cli.tz.clone()),
        ..updates::Query::default()
    };
    match updates::query_install_log(d.cli.fs.as_ref(), &q) {
        Ok(result) if d.os() == Kind::Linux => d.envelope("queried package manager log", Some(&result)),
        Ok(result) => d.envelope("queried macOS install log", Some(&result)),
        Err(LogError::Unsupported(u)) => unsupported(&u, ""),
        Err(LogError::NeedsFullDiskAccess) => tool_error("needs full disk access"),
        Err(LogError::Denied(path)) => tool_error(format!("read {path}: permission denied ({})", updates::LINUX_DENIED_REMEDIATION)),
    }
}

fn tool_text_envelope<R: serde::Serialize>(d: &Deps, summary: &str, next_actions: Vec<String>, raw: &R) -> ToolResult {
    crate::result::tool_text(&Envelope {
        summary: summary.to_string(),
        evidence: Vec::new(),
        next_actions,
        raw: Some(raw),
        timestamp: d.now(),
    })
}

//! The `process` tool (Go's `toolProcess` and `validateProcessArgs`).

use std::io;
use std::time::Duration;

use serde::Serialize;
use serde_json::value::RawValue;
use spectra_base::gojson::GoDuration;
use spectra_base::hostos::{Kind, Unsupported};
use spectra_base::proc::{Cmd, RunError, Runner};
use spectra_host::process::{self, CollectOptions, ReportFiles, build_tree, run_sample_report};
use spectra_macos::nativeprofile::Files;

use super::{envelope, nil_if_empty, sort_processes, summarize_processes};
use crate::args::{Arg, Ty, decode_args};
use crate::artifacts::{self, KIND_SAMPLE};
use crate::ctx::CallCtx;
use crate::registry::not_ported;
use crate::result::{ToolResult, tool_error};
use crate::tools::{Deps, unsupported};
use crate::wire::go_duration;

/// Go's `maxCaptureSeconds`: bounds `process sample` and `jvm flamegraph` captures.
pub(super) const MAX_CAPTURE_SECONDS: i64 = 60;

const ARGS: &[Arg] = &[
    Arg::new("operation", "Operation", Ty::Str),
    Arg::new("pid", "PID", Ty::Int),
    Arg::new("bundles", "Bundles", Ty::Strs),
    Arg::new("paths", "Paths", Ty::Strs),
    Arg::new("deep", "Deep", Ty::Bool),
    Arg::new("limit", "Limit", Ty::Int),
    Arg::new("duration_seconds", "DurationSeconds", Ty::Int),
    Arg::new("interval_millis", "IntervalMillis", Ty::Int),
    Arg::new("include_raw", "IncludeRaw", Ty::Bool),
];

/// The struct Go's `validateProcessArgs` decodes.
const JOB_ARGS: &[Arg] = &[
    Arg::new("operation", "Operation", Ty::Str),
    Arg::new("pid", "PID", Ty::Int),
    Arg::new("duration_seconds", "DurationSeconds", Ty::Int),
    Arg::new("interval_millis", "IntervalMillis", Ty::Int),
];

pub(super) fn tool(deps: &Deps, ctx: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode_args(raw, ARGS) {
        Ok(a) => a,
        Err(e) => return tool_error(e),
    };
    let mut bundles = a.strings("bundles");
    bundles.extend(a.strings("paths"));
    let deep = a.bool("deep");
    let include_raw = a.bool("include_raw");
    match a.string("operation").as_str() {
        "list" | "" => list(deps, bundles, deep, a.int("limit"), include_raw),
        "tree" => {
            let procs = collect(deps, bundles, false);
            envelope(deps, "built process tree".into(), Vec::new(), Vec::new(), Some(nil_if_empty(build_tree(&procs))))
        }
        "by_app" => by_app(deps, bundles, deep, include_raw),
        "sample" => sample(deps, ctx, a.int("pid"), a.int("duration_seconds"), a.int("interval_millis")),
        "history" => {
            if a.int("pid") <= 0 {
                return tool_error("process history requires pid");
            }
            // The daemon's process history (#809).
            not_ported("process")
        }
        other => tool_error(format!("unknown process operation: {other}")),
    }
}

fn collect(deps: &Deps, bundle_paths: Vec<String>, deep: bool) -> Vec<process::Info> {
    process::collect_all(&deps.cli.process_seams(deps.os()), &CollectOptions { bundle_paths, deep })
}

fn list(deps: &Deps, bundles: Vec<String>, deep: bool, limit: i64, include_raw: bool) -> ToolResult {
    let mut procs = collect(deps, bundles, deep);
    sort_processes(&mut procs);
    if let Ok(n) = usize::try_from(limit)
        && n > 0
        && n < procs.len()
    {
        procs.truncate(n);
    }
    let evidence = summarize_processes(&procs, 10);
    let summary = format!("collected {} process(es)", procs.len());
    envelope(deps, summary, evidence, Vec::new(), include_raw.then(|| nil_if_empty(procs)))
}

fn by_app(deps: &Deps, bundles: Vec<String>, deep: bool, include_raw: bool) -> ToolResult {
    if let Some(res) = deps.darwin_only("processes by .app bundle", "use operation=list or tree, or the lineage and owner tools") {
        return res;
    }
    if bundles.is_empty() {
        return tool_error("process by_app requires paths or bundles");
    }
    let n = bundles.len();
    let procs = collect(deps, bundles, deep);
    let evidence = summarize_processes(&procs, 20);
    envelope(deps, format!("collected processes for {n} app bundle(s)"), evidence, Vec::new(), include_raw.then(|| nil_if_empty(procs)))
}

/// Go's `toolProcessSample`: a `sample(1)` capture of `pid`, answered as an envelope and saved as
/// a `resource_link` artifact.
fn sample(deps: &Deps, call: &CallCtx, pid: i64, duration_seconds: i64, interval_millis: i64) -> ToolResult {
    if pid == 0 {
        return tool_error("process sample requires pid");
    }
    if !(0..=MAX_CAPTURE_SECONDS).contains(&duration_seconds) {
        return tool_error(format!("duration_seconds must be 1..{MAX_CAPTURE_SECONDS}"));
    }
    if deps.os() != Kind::Darwin {
        return unsupported(&Unsupported::new("process sampling (sample(1))", deps.os()), "");
    }
    let duration = if duration_seconds == 0 { 1 } else { duration_seconds };
    let interval = if interval_millis <= 0 { 10 } else { interval_millis };
    let total = Duration::from_secs(u64::try_from(duration).unwrap_or(1));
    let tick = call.progress.as_ref().map(|p| {
        p.elapsed(
            &call.cancel,
            total,
            Box::new(move |e, t| {
                format!("sampling pid {pid}: {} of {}", go_duration(round_100ms(e)), go_duration(GoDuration::from_std(t).0))
            }),
        )
    });
    let captured = capture(deps, pid, duration, interval);
    drop(tick);
    let report = match captured {
        Ok(r) => r,
        Err(e) => return tool_error(e),
    };
    let raw = SampleRaw { output: String::from_utf8_lossy(&report).into_owned(), pid };
    let res = envelope(deps, format!("sampled pid {pid} for {duration}s"), Vec::new(), Vec::new(), Some(raw));
    let link = deps.artifacts.save(KIND_SAMPLE, &format!("sample-{pid}"), ".txt", &format!("Sample report for pid {pid}"), &report);
    artifacts::with_links(res, link)
}

/// Go's `map[string]interface{}{"pid": pid, "output": out}`, whose keys Go writes sorted.
#[derive(Serialize)]
struct SampleRaw {
    output: String,
    pid: i64,
}

/// Go's `sampleProcess` on macOS: `sample <pid> <seconds> <ms> -file <temp>` and the report read
/// back; a failure keeps what `sample` printed.
fn capture(deps: &Deps, pid: i64, duration: i64, interval: i64) -> Result<Vec<u8>, String> {
    let files = ReportOver(deps.cli.native.as_ref());
    let timeout = Duration::from_secs(u64::try_from(duration).unwrap_or(1) + 5);
    let run = |name: &str, args: &[String]| run_combined(deps.cli.runner.as_ref(), name, args, timeout);
    let args = [pid.to_string(), duration.to_string(), interval.to_string()];
    let (report, printed, err) = run_sample_report(&files, &run, &args);
    match err {
        Some(e) => Err(format!("sample pid {pid}: {e}: {}", String::from_utf8_lossy(&printed).trim())),
        None => Ok(report),
    }
}

/// Go's `exec.Cmd.CombinedOutput`: what the tool printed on either stream, and Go's text for how
/// it failed.
fn run_combined(runner: &dyn Runner, name: &str, args: &[String], timeout: Duration) -> (Vec<u8>, Option<String>) {
    match runner.run(&Cmd::new(name, args.iter().cloned()).timeout(timeout)) {
        Ok(o) => {
            let err = match o.exit_code {
                0 => None,
                c if c < 0 => Some("signal: killed".to_string()),
                c => Some(format!("exit status {c}")),
            };
            let mut out = o.stdout;
            out.extend_from_slice(&o.stderr);
            (out, err)
        }
        Err(RunError::TimedOut { .. } | RunError::Cancelled { .. }) => (Vec::new(), Some("signal: killed".to_string())),
        Err(e) => (Vec::new(), Some(spectra_macos::xpcattr::go_run_error(name, &e))),
    }
}

/// The sample report's file over the command layer's [`Files`].
struct ReportOver<'a>(&'a dyn Files);

impl ReportFiles for ReportOver<'_> {
    fn create_temp(&self, pattern: &str) -> io::Result<String> {
        self.0.create_temp(pattern).map_err(io::Error::other)
    }

    fn read_file(&self, path: &str) -> io::Result<Vec<u8>> {
        self.0.read_report(path).map_err(io::Error::other)
    }

    fn remove(&self, path: &str) -> io::Result<()> {
        self.0.remove(path).map_err(io::Error::other)
    }
}

/// Go's `Duration.Round(100 * time.Millisecond)` of a non-negative elapsed time, in nanoseconds.
fn round_100ms(d: Duration) -> i64 {
    const M: i64 = 100_000_000;
    let e = GoDuration::from_std(d).0;
    let r = e % M;
    if r + r < M { e - r } else { e.saturating_add(M - r) }
}

/// Go's `validateProcessArgs`: `job_start` wraps `process` only for `sample`.
pub(super) fn validate(raw: Option<&RawValue>) -> Result<String, ToolResult> {
    let a = decode_args(raw, JOB_ARGS).map_err(tool_error)?;
    let op = a.string("operation");
    if op != "sample" {
        return Err(tool_error(format!("job_start wraps process only for operation sample, not {}", crate::wire::quote(&op))));
    }
    if a.int("pid") == 0 {
        return Err(tool_error("process sample requires pid"));
    }
    if !(0..=MAX_CAPTURE_SECONDS).contains(&a.int("duration_seconds")) {
        return Err(tool_error(format!("duration_seconds must be 1..{MAX_CAPTURE_SECONDS}")));
    }
    Ok(op)
}

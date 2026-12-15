//! The `load, orphans, lineage, devices, owner, spawns, idle` tool handlers
//! (`internal/mcp/report_tools.go`, and the `job_start` checks in `job_tools.go`).
//!
//! These answer with exactly the document the matching CLI command prints with `--json` (no
//! summary envelope), built by the same command layer function, so agents parse one shape
//! whichever way they ask. Nothing here signals or kills a process.
//!
//! Go bounds each call with a `context.WithTimeout` (a minute for `load`, 30s for `orphans`,
//! `lineage`, `devices` and `owner`, the trace length plus 15s for `spawns`); here
//! [`crate::tools::deadline`] holds those values and the registry applies them.
//! Go's server also shares one CPU tracker between `load` and `idle`, so a later call diffs
//! against a reading the server already holds instead of sleeping through its window; this
//! build samples afresh every call.

use std::time::Duration;

use serde_json::value::RawValue;
use spectra_base::gojson::GoDuration;
use spectra_cli::api::Ctx;
use spectra_cli::flags::goconv;
use spectra_cli::{devices, idle, load, orphans, owner, spawns};
use spectra_host::hostload::{self, resolve, resolve_roots};
use spectra_host::owner::TargetKind;
use spectra_host::process::{self, CollectOptions, Skeleton};
use spectra_host::spawntrace::{self, TraceReport};

use crate::args::{Arg, Args, Ty, decode_args};
use crate::ctx::CallCtx;
use crate::registry::Registry;
use crate::result::{ToolResult, tool_error, tool_text};
use crate::tools::{Deps, abs_roots};
use crate::wire::go_duration;

mod seams;

/// Go's `loadMaxTop`.
const LOAD_MAX_TOP: i64 = 50;
/// Go's `spawnsMaxSeconds`: `tools/call` blocks the server for the trace.
const SPAWNS_MAX_SECONDS: i64 = 30;
/// Go's `spawnsMinIntervalMS`.
const SPAWNS_MIN_INTERVAL_MS: i64 = 50;
/// Go's `spawnsMaxEvents`.
const SPAWNS_MAX_EVENTS: usize = 5000;
/// Go's `defaultSpawnsSeconds`.
const DEFAULT_SPAWNS_SECONDS: i64 = 10;
/// Go's `spawnsTimeoutSlack`: how long past its trace a `spawns` call may run.
const SPAWNS_TIMEOUT_SLACK: Duration = Duration::from_secs(15);
/// Go's `idleMaxWindow`: the call blocks for the window.
const IDLE_MAX_WINDOW: Duration = Duration::from_secs(30);

const LOAD_ARGS: &[Arg] = &[
    Arg::new("roots", "Roots", Ty::Strs),
    Arg::new("max_load_per_cpu", "MaxLoadPerCPU", Ty::PtrFloat),
    Arg::new("min_free_gb", "MinFreeGB", Ty::PtrFloat),
    Arg::new("backoff_free_gb", "BackoffFreeGB", Ty::PtrFloat),
    Arg::new("path", "Path", Ty::Str),
    Arg::new("min_free_disk_gb", "MinFreeDiskGB", Ty::PtrFloat),
    Arg::new("backoff_free_disk_gb", "BackoffFreeDiskGB", Ty::PtrFloat),
    Arg::new("top", "Top", Ty::PtrInt),
];
const ORPHANS_ARGS: &[Arg] =
    &[Arg::new("roots", "Roots", Ty::Strs), Arg::new("min_age", "MinAge", Ty::Str), Arg::new("no_daemon", "NoDaemon", Ty::Bool)];
/// `validateOrphansArgs` decodes a struct without `no_daemon`: a mistyped one passes `job_start`
/// and fails when the job runs.
const ORPHANS_JOB_ARGS: &[Arg] = &[Arg::new("roots", "Roots", Ty::Strs), Arg::new("min_age", "MinAge", Ty::Str)];
const LINEAGE_ARGS: &[Arg] = &[Arg::new("pid", "PID", Ty::Int)];
const OWNER_ARGS: &[Arg] = &[Arg::new("target", "Target", Ty::Str), Arg::new("under", "Under", Ty::Strs)];
const SPAWNS_ARGS: &[Arg] = &[
    Arg::new("pid", "PID", Ty::Int),
    Arg::new("duration_seconds", "DurationSeconds", Ty::PtrInt),
    Arg::new("interval_millis", "IntervalMillis", Ty::PtrInt),
];
/// `validateSpawnsArgs` lists the fields in another order.
const SPAWNS_JOB_ARGS: &[Arg] = &[
    Arg::new("duration_seconds", "DurationSeconds", Ty::PtrInt),
    Arg::new("interval_millis", "IntervalMillis", Ty::PtrInt),
    Arg::new("pid", "PID", Ty::Int),
];
const IDLE_ARGS: &[Arg] = &[
    Arg::new("roots", "Roots", Ty::Strs),
    Arg::new("pids", "PIDs", Ty::Ints),
    Arg::new("min_age", "MinAge", Ty::Str),
    Arg::new("max_cpu", "MaxCPU", Ty::PtrFloat),
    Arg::new("window", "Window", Ty::Str),
];
const DEVICES_ARGS: &[Arg] = &[
    Arg::new("roots", "Roots", Ty::Strs),
    Arg::new("start_adb", "StartADB", Ty::Bool),
    Arg::new("all_simulators", "AllSimulators", Ty::Bool),
];

/// Registers this module's tools.
pub fn register(reg: &mut Registry, deps: &Deps) {
    let d = deps.clone();
    let _ = reg.register_job("load", move |c, raw| load(&d.bind(c), c, raw), |raw| checked(load_options(raw)));
    let d = deps.clone();
    let _ = reg.register_job("orphans", move |c, raw| orphans(&d.bind(c), c, raw), |raw| checked(orphans_options(raw, ORPHANS_JOB_ARGS)));
    let d = deps.clone();
    let _ = reg.register("lineage", move |c, raw| lineage(&d.bind(c), c, raw));
    let d = deps.clone();
    let _ = reg.register("devices", move |c, raw| devices(&d.bind(c), c, raw));
    let d = deps.clone();
    let _ = reg.register("owner", move |c, raw| owner(&d.bind(c), c, raw));
    let d = deps.clone();
    let _ = reg.register_job("spawns", move |c, raw| spawns(&d.bind(c), c, raw), |raw| checked(spawns_options(raw, SPAWNS_JOB_ARGS)));
    let d = deps.clone();
    let _ = reg.register_job("idle", move |c, raw| idle(&d.bind(c), c, raw), |raw| checked(idle_options(raw)));
}

/// What `job_start` does with a wrapped tool's argument check: the error is the tool's own,
/// the operation is empty (these tools have one).
fn checked<T>(r: Result<T, String>) -> Result<String, ToolResult> {
    r.map(|_| String::new()).map_err(tool_error)
}

/// The `Option` a `*T` argument sets (Go's `setIf`).
fn set_if<T>(dst: &mut T, v: Option<T>) {
    if let Some(v) = v {
        *dst = v;
    }
}

/// Go's `durationArg`: `def` when `v` is empty, else `time.ParseDuration(v)` with the argument
/// named in its error.
fn duration_arg(name: &str, v: &str, def: GoDuration) -> Result<GoDuration, String> {
    if v.is_empty() {
        return Ok(def);
    }
    goconv::parse_duration(v).map_err(|e| format!("{name}: {e}"))
}

/// A duration known not to be negative.
fn std_duration(d: GoDuration) -> Duration {
    Duration::from_nanos(u64::try_from(d.0).unwrap_or(0))
}

fn go_ns(d: Duration) -> i64 {
    i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)
}

/// Go's `json.Marshal` refuses a NaN or infinity where serde would write `null`.
fn finite(values: &[f64]) -> Option<ToolResult> {
    let bad = values.iter().copied().find(|v| !v.is_finite())?;
    Some(tool_error(format!("marshal tool result: json: unsupported value: {}", hostload::verdict::fmt_f(bad, 0))))
}

// --- load -------------------------------------------------------------------------------

/// Go's `toolLoad` argument checks, shared with `validateLoadArgs`.
fn load_options(raw: Option<&RawValue>) -> Result<load::Options, String> {
    let a = decode_args(raw, LOAD_ARGS)?;
    let mut opts = load::Options { roots: a.strings("roots"), path: a.string("path"), ..load::Options::default() };
    set_if(&mut opts.max_load_per_cpu, a.opt_float("max_load_per_cpu"));
    set_if(&mut opts.min_free_gb, a.opt_float("min_free_gb"));
    set_if(&mut opts.backoff_free_gb, a.opt_float("backoff_free_gb"));
    set_if(&mut opts.min_free_disk_gb, a.opt_float("min_free_disk_gb"));
    set_if(&mut opts.backoff_free_disk_gb, a.opt_float("backoff_free_disk_gb"));
    set_if(&mut opts.top, a.opt_int("top"));
    opts.validate().map_err(|e| e.to_string())?;
    if opts.top > LOAD_MAX_TOP {
        return Err(format!("top must be 1..{LOAD_MAX_TOP}"));
    }
    abs_roots("roots", &opts.roots)?;
    Ok(opts)
}

fn load(deps: &Deps, call: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let opts = match load_options(raw) {
        Ok(o) => o,
        Err(e) => return tool_error(e),
    };
    call.step("reading load and memory");
    let ctx = seams::for_call(&deps.cli, call, true);
    match spectra_cli::load::collect(&ctx, &opts) {
        Ok(rep) => {
            let mut values =
                vec![rep.load1, rep.load_limit, rep.min_free_gb, rep.backoff_free_gb, rep.min_free_disk_gb, rep.backoff_free_disk_gb];
            if let Some(v) = rep.host_cpu_pct {
                values.push(v);
            }
            finite(&values).unwrap_or_else(|| tool_text(&rep))
        }
        Err(e) => tool_error(format!("load: {e}")),
    }
}

// --- orphans ----------------------------------------------------------------------------

/// Go's `toolOrphans` argument checks; `fields` is the struct decoded (the handler's, or
/// `validateOrphansArgs`'s).
fn orphans_options(raw: Option<&RawValue>, fields: &[Arg]) -> Result<orphans::Options, String> {
    let a = decode_args(raw, fields)?;
    let roots = a.strings("roots");
    // The server's own cwd is arbitrary, so unlike the CLI there is no current-directory default.
    if roots.is_empty() {
        return Err("roots is required".to_string());
    }
    abs_roots("roots", &roots)?;
    let default = GoDuration::from_std(spectra_host::orphans::DEFAULT_MIN_AGE);
    let min_age = duration_arg("min_age", &a.string("min_age"), default)?;
    if min_age.0 < 0 {
        return Err("min_age must not be negative".to_string());
    }
    Ok(orphans::Options { roots, min_age: std_duration(min_age), no_daemon: a.bool("no_daemon") })
}

fn orphans(deps: &Deps, _call: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let opts = match orphans_options(raw, ORPHANS_ARGS) {
        Ok(o) => o,
        Err(e) => return tool_error(e),
    };
    match spectra_cli::orphans::collect(&deps.cli, &opts) {
        Ok(rep) => tool_text(&rep),
        Err(e) => tool_error(format!("orphans: {e}")),
    }
}

// --- lineage ----------------------------------------------------------------------------

fn lineage(deps: &Deps, _call: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode_args(raw, LINEAGE_ARGS) {
        Ok(a) => a,
        Err(e) => return tool_error(e),
    };
    let pid = a.int("pid");
    if pid <= 0 {
        return tool_error("pid must be a positive integer");
    }
    match spectra_cli::lineage::collect(&deps.cli, &spectra_cli::lineage::Options { pid }) {
        Ok(res) => tool_text(&res),
        Err(e) => tool_error(format!("lineage: {e}")),
    }
}

// --- owner ------------------------------------------------------------------------------

fn owner(deps: &Deps, _call: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode_args(raw, OWNER_ARGS) {
        Ok(a) => a,
        Err(e) => return tool_error(e),
    };
    let (target, under) = (a.string("target"), a.strings("under"));
    if target.is_empty() == under.is_empty() {
        return tool_error("pass exactly one of target or under");
    }
    let mut opts = owner::Options::default();
    if !under.is_empty() {
        if let Err(e) = abs_roots("under", &under) {
            return tool_error(e);
        }
        let dirs = spectra_host::owner::abs_dirs(&under, "/");
        opts.under = true;
        opts.args = under;
        return match spectra_cli::owner::collect(&deps.cli, &opts) {
            // Go's `BuildUnderReport`: the directories fall back to the ones asked about.
            Ok(owner::Answer::Under(mut res)) => {
                if res.dirs.is_empty() {
                    res.dirs = dirs;
                }
                tool_text(&res)
            }
            Ok(other) => tool_text(&other),
            Err(e) => tool_error(format!("owner: {e}")),
        };
    }
    let t = match spectra_host::owner::parse_target(&target, "") {
        Ok(t) => t,
        Err(e) => return tool_error(format!("owner: {e}")),
    };
    if t.kind == TargetKind::Path && !t.path.starts_with('/') {
        return tool_error("owner: a path target must be absolute");
    }
    opts.args = vec![target];
    match spectra_cli::owner::collect(&deps.cli, &opts) {
        Ok(res) => tool_text(&res),
        Err(e) => tool_error(format!("owner: {e}")),
    }
}

// --- spawns -----------------------------------------------------------------------------

/// Go's `toolSpawns` argument checks; `fields` is the struct decoded (the handler's, or
/// `validateSpawnsArgs`'s).
fn spawns_options(raw: Option<&RawValue>, fields: &[Arg]) -> Result<spawns::Options, String> {
    let a = decode_args(raw, fields)?;
    let mut opts =
        spawns::Options { pid: a.int("pid"), duration: GoDuration(DEFAULT_SPAWNS_SECONDS * 1_000_000_000), ..spawns::Options::default() };
    if let Some(secs) = a.opt_int("duration_seconds") {
        if !(1..=SPAWNS_MAX_SECONDS).contains(&secs) {
            return Err(format!("duration_seconds must be 1..{SPAWNS_MAX_SECONDS}"));
        }
        opts.duration = GoDuration(secs * 1_000_000_000);
    }
    if let Some(ms) = a.opt_int("interval_millis") {
        if ms < SPAWNS_MIN_INTERVAL_MS {
            return Err(format!("interval_millis must be at least {SPAWNS_MIN_INTERVAL_MS}"));
        }
        // `time.Duration(ms) * time.Millisecond` wraps for a value past the range.
        opts.interval = GoDuration(ms.wrapping_mul(1_000_000));
    }
    spawntrace::validate(&opts).map_err(|e| format!("spawns: {e}"))?;
    Ok(opts)
}

/// A `spawns` call's deadline: its trace (the default trace when the arguments are invalid,
/// which fail at once) plus [`SPAWNS_TIMEOUT_SLACK`].
pub(super) fn spawns_deadline(raw: Option<&RawValue>) -> Duration {
    let trace = spawns_options(raw, SPAWNS_ARGS).map_or(GoDuration(DEFAULT_SPAWNS_SECONDS * 1_000_000_000), |o| o.duration);
    std_duration(trace) + SPAWNS_TIMEOUT_SLACK
}

/// Go's `spawntrace.Trace` over the call's seams (the CLI's `spawns::collect`), driven by the
/// call's cancellation instead of Ctrl-C and reporting how far the trace is.
fn trace(ctx: &Ctx, call: &CallCtx, opts: &spawns::Options) -> Result<TraceReport, spawntrace::TraceError> {
    let os = ctx.os.resolve();
    // Spawn tracing needs only pid, ppid, command and start time: skip per-process libproc detail
    // and the physical-memory lookup.
    let source = Skeleton(ctx.processes.as_ref());
    let seams = process::Seams { source: &source, ..ctx.process_seams(os) };
    let procs = || process::collect_all(&seams, &CollectOptions::default());
    let interrupted = || call.is_cancelled();
    let format = |d: i64| goconv::format_duration(GoDuration(d));
    let deps = spawntrace::Deps {
        collect: &procs,
        clock: ctx.clock.as_ref(),
        sleeper: ctx.sleeper.as_ref(),
        interrupted: &interrupted,
        tz: &ctx.tz,
        format_duration: &format,
        self_pid: ctx.system.pid(),
    };
    let total = opts.duration;
    let mut report = |elapsed: Duration, events: i64| {
        let elapsed = elapsed.min(std_duration(total));
        let shown = round_100ms(elapsed);
        call.report(
            elapsed.as_secs_f64(),
            std_duration(total).as_secs_f64(),
            &format!("traced {} of {}; {events} event(s)", go_duration(go_ns(shown)), go_duration(total.0)),
        );
    };
    spawntrace::trace(opts, &deps, SPAWNS_MAX_EVENTS, Some(&mut report))
}

/// Go's `Duration.Round(100 * time.Millisecond)`: halves round up.
fn round_100ms(d: Duration) -> Duration {
    const STEP: u128 = 100_000_000;
    let ns = d.as_nanos();
    Duration::from_nanos(u64::try_from((ns + STEP / 2) / STEP * STEP).unwrap_or(u64::MAX))
}

fn spawns(deps: &Deps, call: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let opts = match spawns_options(raw, SPAWNS_ARGS) {
        Ok(o) => o,
        Err(e) => return tool_error(e),
    };
    let ctx = seams::for_call(&deps.cli, call, false);
    match trace(&ctx, call, &opts) {
        Ok(rep) => tool_text(&rep),
        Err(e) => tool_error(format!("spawns: {e}")),
    }
}

// --- idle -------------------------------------------------------------------------------

/// Go's `idleOptions`: the CLI defaults and the MCP-only bounds. Roots or pids are required (no
/// cwd default), roots are absolute, and the window is capped because the call blocks for it.
fn idle_options(raw: Option<&RawValue>) -> Result<idle::Options, String> {
    let a = decode_args(raw, IDLE_ARGS)?;
    let (roots, pids) = (a.strings("roots"), a.ints("pids"));
    if roots.is_empty() && pids.is_empty() {
        return Err("pass roots or pids".to_string());
    }
    abs_roots("roots", &roots)?;
    let mut opts = idle::Options { roots, pids, ..idle::Options::default() };
    set_if(&mut opts.max_cpu, a.opt_float("max_cpu"));
    let min_age = duration_arg("min_age", &a.string("min_age"), GoDuration::from_std(opts.min_age))?;
    let window = duration_arg("window", &a.string("window"), GoDuration::from_std(opts.window))?;
    if window.0 > go_ns(IDLE_MAX_WINDOW) {
        return Err(format!("window must be at most {}", go_duration(go_ns(IDLE_MAX_WINDOW))));
    }
    // A negative age or window is out of range for Validate as much as a short one.
    if min_age.0 < 0 {
        return Err(idle_invalid());
    }
    opts.min_age = std_duration(min_age);
    opts.window = std_duration(window);
    opts.validate()?;
    Ok(opts)
}

/// Go's `ErrInvalidOptions` for idle, which `Validate` wraps.
fn idle_invalid() -> String {
    "invalid idle options: need min_age >= 0, max_cpu > 0, window >= 100ms, timeout > window".to_string()
}

fn idle(deps: &Deps, call: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let opts = match idle_options(raw) {
        Ok(o) => o,
        Err(e) => return tool_error(e),
    };
    let ctx = seams::for_call(&deps.cli, call, false);
    let tick = call.progress.as_ref().map(|p| {
        p.elapsed(
            &call.cancel,
            opts.window,
            Box::new(|e, total| format!("sampling CPU: {} of {}", go_duration(go_ns(round_100ms(e))), go_duration(go_ns(total)))),
        )
    });
    let res = spectra_cli::idle::collect(&ctx, &opts);
    drop(tick);
    match res {
        Ok(rep) => finite(&[rep.max_cpu_pct]).unwrap_or_else(|| tool_text(&rep)),
        Err(e) => tool_error(format!("idle: {e}")),
    }
}

// --- devices ----------------------------------------------------------------------------

fn devices(deps: &Deps, _call: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let a: Args = match decode_args(raw, DEVICES_ARGS) {
        Ok(a) => a,
        Err(e) => return tool_error(e),
    };
    let roots = a.strings("roots");
    if let Err(e) = abs_roots("roots", &roots) {
        return tool_error(e);
    }
    let ctx = &*deps.cli;
    let abs = |p: &str| resolve::abs(p, ctx.load.cwd().as_deref());
    let eval = |p: &str| resolve::eval_symlinks(ctx.fs.as_ref(), p).ok();
    let opts = devices::Options {
        roots: resolve_roots(&roots, Some(&abs), Some(&eval)),
        start_adb: a.bool("start_adb"),
        all_simulators: a.bool("all_simulators"),
    };
    tool_text(&spectra_cli::devices::collect(ctx, &opts))
}

#[cfg(test)]
mod tests;

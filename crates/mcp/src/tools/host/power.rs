//! `power`: battery and thermal state, or a per-pid energy-impact ranking (Go's `toolPower` and
//! `toolPowerImpact`).

use std::time::Duration;

use serde_json::value::RawValue;
use spectra_base::clock::Sleeper;
use spectra_base::gojson::GoDuration;
use spectra_base::proc::CancelToken;
use spectra_host::process::{self, CollectOptions};
use spectra_host::sysinfo::energy_impact::{self, DEFAULT_WEIGHTS};
use spectra_host::sysinfo::power::{collect_assertions, collect_power};
use spectra_host::sysinfo::rusage::{EnergySampler, SampleError};

use crate::args::{Arg, Ty};
use crate::ctx::{CallCtx, Cancel};
use crate::result::{ToolResult, tool_error, tool_text};
use crate::tools::host::{decode, unsupported_sentinel};
use crate::tools::{Deps, Envelope};
use crate::wire::go_duration;

const ARGS: &[Arg] = &[
    Arg::new("operation", "Operation", Ty::Str),
    Arg::new("pids", "Pids", Ty::Ints),
    Arg::new("duration_seconds", "DurationSeconds", Ty::Int),
    Arg::new("limit", "Limit", Ty::Int),
];

/// Go's `sysinfo.ErrRusageUnsupported`.
const RUSAGE_UNSUPPORTED: &str = "proc_pid_rusage unsupported on this platform";

pub(super) fn power(deps: &Deps, ctx: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode(raw, ARGS) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let operation = a.string("operation");
    match operation.as_str() {
        "state" | "" => state(deps),
        "impact" => impact(deps, ctx, a.ints("pids"), a.int("duration_seconds"), a.int("limit")),
        _ => tool_error(format!("unknown power operation: {operation}")),
    }
}

fn state(deps: &Deps) -> ToolResult {
    let cli = &deps.cli;
    let state = collect_power(deps.os(), cli.runner.as_ref(), cli.fs.as_ref());
    let summary = if state.has_battery == Some(false) {
        "collected power state: no battery (AC power)"
    } else {
        "collected battery and thermal state"
    };
    tool_text(&Envelope {
        summary: summary.to_string(),
        evidence: Vec::new(),
        next_actions: vec!["Use power operation=impact to rank processes by energy use.".to_string()],
        raw: Some(&state),
        timestamp: deps.now(),
    })
}

fn impact(deps: &Deps, ctx: &CallCtx, mut pids: Vec<i64>, duration_seconds: i64, limit: i64) -> ToolResult {
    let cli = &deps.cli;
    let duration_seconds = if duration_seconds <= 0 { 1 } else { duration_seconds };
    if pids.is_empty() {
        let procs = process::collect_all(&cli.process_seams(deps.os()), &CollectOptions::default());
        pids.extend(procs.iter().map(|p| p.pid).filter(|&pid| pid > 0));
    }
    let total = Duration::from_secs(u64::try_from(duration_seconds).unwrap_or(u64::MAX));
    let cancel = CancelToken::new();
    if ctx.is_cancelled() {
        cancel.cancel();
    }
    let sleeper = CancelSleeper { inner: cli.sleeper.as_ref(), cancel: ctx.cancel.clone() };
    let sampler = EnergySampler { interval: total, reader: cli.rusage.as_ref(), sleeper: &sleeper, cancel: Some(cancel) };
    // Held across the sample: the guard stops the ticker when it drops (Go's `stop()`).
    let progress = ctx.progress.as_ref().map(|p| p.elapsed(&ctx.cancel, total, Box::new(progress_message)));
    let sampled = sampler.sample(&pids);
    drop(progress);
    let deltas = match sampled {
        Ok(d) => d,
        Err(SampleError::Unsupported) => return unsupported_sentinel(deps, RUSAGE_UNSUPPORTED),
        Err(e @ SampleError::Canceled) => return tool_error(e.to_string()),
    };
    let inputs: Vec<_> = deltas.iter().map(energy_impact::from_rusage).collect();
    let mut rows = energy_impact::score_impacts(&inputs, &collect_assertions(cli.runner.as_ref()), &DEFAULT_WEIGHTS);
    if let Ok(n) = usize::try_from(limit)
        && n > 0
        && n < rows.len()
    {
        rows.truncate(n);
    }
    deps.envelope(format!("ranked {} process(es) by energy impact over {duration_seconds}s", rows.len()), Some(&rows))
}

/// Go's `fmt.Sprintf("%s: %s of %s", label, e.Round(100*time.Millisecond), total)`.
pub(super) fn progress_message(elapsed: Duration, total: Duration) -> String {
    format!("sampling energy: {} of {}", go_duration(round_100ms(elapsed)), go_duration(nanos(total)))
}

fn nanos(d: Duration) -> i64 {
    GoDuration::from_std(d).0
}

/// Go's `Duration.Round(100 * time.Millisecond)` of a non-negative elapsed time, in nanoseconds.
fn round_100ms(d: Duration) -> i64 {
    const M: i64 = 100_000_000;
    let e = nanos(d);
    let r = e % M;
    if r + r < M { e - r } else { e.saturating_add(M - r) }
}

/// Waits in short slices of the call's sleeper so a cancelled call stops waiting (Go's
/// `defaultSleep` selects on `ctx.Done()`).
struct CancelSleeper<'a> {
    inner: &'a dyn Sleeper,
    cancel: Cancel,
}

impl Sleeper for CancelSleeper<'_> {
    fn sleep(&self, d: Duration) {
        const SLICE: Duration = Duration::from_millis(20);
        let mut left = d;
        while !left.is_zero() && !self.cancel.is_cancelled() {
            let step = left.min(SLICE);
            self.inner.sleep(step);
            left -= step;
        }
    }
}

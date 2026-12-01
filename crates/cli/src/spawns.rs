//! `spectra spawns` (`cmd/spectra/spawns.go`): traces process starts and exits live by polling
//! the process table, to catch short-lived children a one-shot listing misses (a build tool that
//! forks a thousand `sh` a second, a respawn loop).
//!
//! The poll loop is driven by the context's clock and sleeper, so a recorded run replays from a
//! sequence of process-table snapshots.

use std::cell::RefCell;
use std::time::Duration;

use spectra_base::gojson::{self, GoDuration};
use spectra_host::process::{self, CollectOptions, Skeleton};
use spectra_host::spawntrace::{self, Config, Event, KIND_EXIT, LOOP_THRESHOLD, OptionsError, POLLING_NOTE, Summary};

use crate::api::{Cli, Ctx};
use crate::flags::{FlagSet, goconv};

pub use spectra_host::spawntrace::{Options, TraceError, TraceReport};

/// Go's `format` of a `time.Duration`, for the summary.
fn dur(d: i64) -> String {
    goconv::format_duration(GoDuration(d))
}

/// Go's `spawntrace.Trace` over `ctx`'s seams (Go's `DefaultDeps`): a whole bounded trace in one
/// document, keeping at most `max_events` events (0 keeps all). `opts` must already be valid.
pub fn collect(ctx: &Ctx, opts: &Options, max_events: usize) -> Result<TraceReport, TraceError> {
    let os = ctx.os.resolve();
    // Spawn tracing needs only pid, ppid, command and start time: skip per-process libproc detail
    // and the physical-memory lookup.
    let source = Skeleton(ctx.processes.as_ref());
    let seams = process::Seams { source: &source, ..ctx.process_seams(os) };
    let procs = || process::collect_all(&seams, &CollectOptions::default());
    let interrupted = || ctx.interrupt.raised();
    let deps = spawntrace::Deps {
        collect: &procs,
        clock: ctx.clock.as_ref(),
        sleeper: ctx.sleeper.as_ref(),
        interrupted: &interrupted,
        tz: &ctx.tz,
        format_duration: &dur,
        self_pid: ctx.system.pid(),
    };
    spawntrace::trace(opts, &deps, max_events, None)
}

const USAGE_HEAD: &str = "usage: spectra spawns [--interval 250ms] [--duration 10s] [--pid N] [--json]

Trace process starts and exits live by polling the process table.
";

/// Go's `runSpawns`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    cli.ctx.interrupt.catch();
    let ctx = cli.ctx;
    let os = ctx.os.resolve();
    let source = Skeleton(ctx.processes.as_ref());
    let seams = process::Seams { source: &source, ..ctx.process_seams(os) };
    let procs = || process::collect_all(&seams, &CollectOptions::default());
    let interrupted = || ctx.interrupt.raised();
    let hooks = Hooks { collect: &procs, interrupted: &interrupted, ctx, self_pid: ctx.system.pid() };
    run_with(cli, args, &hooks)
}

/// The seams `runSpawnsWithIO` needs (Go's `spawnsDeps`).
pub struct Hooks<'a> {
    pub collect: &'a dyn Fn() -> Vec<process::Info>,
    pub interrupted: &'a dyn Fn() -> bool,
    pub ctx: &'a Ctx,
    pub self_pid: i64,
}

/// Go's `runSpawnsWithIO`.
pub fn run_with(cli: &mut Cli<'_>, args: &[String], hooks: &Hooks<'_>) -> i32 {
    let def = Options::default();
    let mut fs = FlagSet::new("spectra spawns");
    fs.set_usage(Box::new(|fs, out| {
        let _ = out.write_all(USAGE_HEAD.as_bytes());
        let _ = writeln!(
            out,
            "Note: {POLLING_NOTE}. Lifetimes are approximate (start times have 1s resolution).\n--interval must not exceed --duration. With --pid, an unknown pid is an error;\nif that process exits mid-trace its tracked descendants are still followed.\n"
        );
        fs.print_defaults(out);
    }));
    let interval = fs.duration("interval", def.interval, "Polling interval (processes shorter than this can be missed)");
    let duration = fs.duration("duration", def.duration, "How long to trace (Ctrl-C stops early)");
    let pid = fs.int("pid", 0, "Only trace this process and its descendants");
    let as_json = fs.bool("json", false, "Emit one JSON object per event line and a final summary object");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let opts = Options { interval: interval.get(), duration: duration.get(), pid: pid.get() };
    let verr = spawntrace::validate(&opts);
    if fs.narg() != 0 || verr == Err(OptionsError::Invalid) {
        let _ = writeln!(
            cli.stderr,
            "spawns: --interval and --duration must be positive, --pid must not be negative, and no arguments are accepted"
        );
        return 2;
    }
    if verr.is_err() {
        let _ = writeln!(cli.stderr, "spawns: --interval must not exceed --duration");
        return 2;
    }

    let ctx = hooks.ctx;
    let as_json = as_json.get();
    // Go's `write`: the first write error is kept and later output is skipped.
    let stdout = RefCell::new(&mut *cli.stdout);
    let stderr = RefCell::new(&mut *cli.stderr);
    let werr: RefCell<Option<String>> = RefCell::new(None);
    let write = |s: &str| {
        if werr.borrow().is_none()
            && let Err(e) = stdout.borrow_mut().write_all(s.as_bytes())
        {
            *werr.borrow_mut() = Some(spectra_host::goerr::errno_text(&e));
        }
    };
    let mut emit = |e: Event| {
        if as_json {
            match gojson::to_vec(&e) {
                Ok(b) => write(&format!("{}\n", String::from_utf8_lossy(&b))),
                Err(e) => *werr.borrow_mut() = Some(e.to_string()),
            }
            return;
        }
        write(&format!("{}\n", format_event(&e)));
    };
    let mut notify = |msg: &str| {
        if as_json {
            let _ = writeln!(stderr.borrow_mut(), "spawns: {msg}");
            return;
        }
        write(&format!("NOTE: {msg}\n"));
    };
    let mut cfg = Config {
        collect: hooks.collect,
        clock: ctx.clock.as_ref(),
        sleeper: ctx.sleeper.as_ref(),
        interrupted: hooks.interrupted,
        tz: &ctx.tz,
        format_duration: &dur,
        interval: Duration::from_nanos(u64::try_from(opts.interval.0).unwrap_or(0)),
        duration: Duration::from_nanos(u64::try_from(opts.duration.0).unwrap_or(0)),
        root: opts.pid,
        ignore_children_of: hooks.self_pid,
        emit: &mut emit,
        notify: Some(&mut notify),
        progress: None,
    };
    let sum = spawntrace::run(&mut cfg);

    if sum.root_not_found {
        let _ = writeln!(stderr.borrow_mut(), "spawns: pid {} not found in the process table", opts.pid);
        return 1;
    }
    if as_json {
        match gojson::to_vec(&sum) {
            Ok(b) => write(&format!("{}\n", String::from_utf8_lossy(&b))),
            Err(e) => *werr.borrow_mut() = Some(e.to_string()),
        }
    } else {
        write(&format_summary(&sum));
    }
    if let Some(e) = werr.borrow().as_ref() {
        let _ = writeln!(stderr.borrow_mut(), "spawns: write output: {e}");
        return 1;
    }
    0
}

/// Go's `Duration.Seconds`.
fn seconds(d: i64) -> f64 {
    (d / 1_000_000_000) as f64 + (d % 1_000_000_000) as f64 / 1e9
}

/// Go's `formatSpawnEvent`.
fn format_event(e: &Event) -> String {
    let (tag, extra) =
        if e.kind == KIND_EXIT { ("EXIT ", format!("  lived ~{:.1}s", seconds(e.lifetime))) } else { ("START", String::new()) };
    let chain = if e.chain.is_empty() { "-".to_string() } else { e.chain.join(" < ") };
    let dt = e.time.offset.to_datetime(e.time.instant);
    format!(
        "{:02}:{:02}:{:02}.{:03} {tag} pid={} ppid={} {}  (parents: {chain}){extra}",
        dt.hour(),
        dt.minute(),
        dt.second(),
        dt.subsec_nanosecond() / 1_000_000,
        e.pid,
        e.ppid,
        e.command
    )
}

fn cut_title(title: &str, shown: usize, total: i64) -> String {
    if total > shown as i64 { format!("{title} (top {shown} of {total} distinct)") } else { title.to_string() }
}

/// Go's `formatSpawnSummary`.
fn format_summary(s: &Summary) -> String {
    use std::fmt::Write as _;
    let mut b = String::new();
    let _ = writeln!(
        b,
        "\nSummary: {} started, {} exited over {} ({} polls, effective interval {}, {} ticks skipped)",
        s.starts,
        s.exits,
        dur(s.duration),
        s.polls,
        dur(spawntrace::summary::round_ms(s.effective_interval)),
        s.skipped_ticks
    );
    let _ = writeln!(b, "Note: {}.", s.note);
    let section = |b: &mut String, title: &str, counts: &[spawntrace::Count]| {
        if counts.is_empty() {
            return;
        }
        let _ = writeln!(b, "{title}:");
        for c in counts {
            let _ = writeln!(b, "  {:4}  {}", c.count, c.name);
        }
    };
    if s.root_exited {
        b.push_str("Scoped root exited during the trace; its tracked descendants were still followed.\n");
    }
    section(&mut b, &cut_title("Spawns per parent", s.by_parent.len(), s.by_parent_total), &s.by_parent);
    section(&mut b, &cut_title("Spawns per command", s.by_command.len(), s.by_command_total), &s.by_command);
    if !s.shortest.is_empty() {
        b.push_str("Shortest-lived:\n");
        for l in &s.shortest {
            let _ = writeln!(b, "  {:>10}  {} (pid {})", dur(spawntrace::summary::round_ms(l.lifetime)), l.command, l.pid);
        }
    }
    if !s.loops.is_empty() {
        let _ = writeln!(b, "Respawn loops (>= {LOOP_THRESHOLD} starts of one command under one parent):");
        for l in &s.loops {
            let _ = writeln!(b, "  {:4}x  {} under {}", l.count, l.command, l.parent);
        }
    }
    b
}

#[cfg(test)]
mod tests;

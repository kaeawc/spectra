//! `spectra memtrace <pid>` (`cmd/spectra/memtrace.go`): samples a process's resident memory
//! (optionally its whole subtree) over time and says whether it is growing. The poll loop runs on
//! the context's clock and sleeper and stops early on Ctrl-C, printing what it collected.

use std::cell::RefCell;
use std::io::Write;

use spectra_base::gojson::{Encoder, GoDuration};
use spectra_host::memtrace::{
    self, Config, EXIT_ZOMBIE, Error, MIN_SAMPLES, PATTERN_SAWTOOTH, Sample, TraceResult, VERDICT_INSUFFICIENT, VERDICT_UNREADABLE,
};
use spectra_host::process::{self, CollectOptions, Info, Skeleton};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::{FlagSet, goconv};

/// What `spectra memtrace` traces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    pub pid: i64,
    /// Also sum and track the whole descendant subtree.
    pub tree: bool,
    pub interval: GoDuration,
    pub duration: GoDuration,
}

/// The seams a trace polls through (Go's `memtraceDeps`).
pub struct Hooks<'a> {
    pub collect: &'a dyn Fn() -> Vec<Info>,
    pub ctx: &'a Ctx,
}

/// Go's `memtrace.Run` over `ctx`'s seams (Go's `defaultMemtraceDeps`), emitting each sample to
/// `emit` as it is taken.
pub fn trace(hooks: &Hooks<'_>, opts: &Options, emit: Option<&mut dyn FnMut(&Sample)>) -> Result<TraceResult, Error> {
    let ctx = hooks.ctx;
    let cancelled = || ctx.interrupt.raised();
    // Go's select on the timer and the context: a wait already cancelled ends at once.
    let sleep = |d: GoDuration| {
        if cancelled() {
            return Err(());
        }
        ctx.sleeper.sleep(std::time::Duration::from_nanos(u64::try_from(d.0).unwrap_or(0)));
        if cancelled() { Err(()) } else { Ok(()) }
    };
    let cfg = Config {
        collect: hooks.collect,
        sleep: &sleep,
        cancelled: &cancelled,
        clock: ctx.clock.as_ref(),
        pid: opts.pid,
        tree: opts.tree,
        interval: opts.interval,
        duration: opts.duration,
    };
    memtrace::run(&cfg, emit)
}

/// The process table memtrace polls: pid, ppid, command, RSS and start time, without libproc
/// details or the physical-memory reading.
fn with_collect<R>(ctx: &Ctx, f: impl FnOnce(&dyn Fn() -> Vec<Info>) -> R) -> R {
    let os = ctx.os.resolve();
    let source = Skeleton(ctx.processes.as_ref());
    let seams = process::Seams { source: &source, ..ctx.process_seams(os) };
    f(&|| process::collect_all(&seams, &CollectOptions::default()))
}

/// What [`crate::memtrace::collect`] runs.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<TraceResult, Error> {
    with_collect(ctx, |collect| trace(&Hooks { collect, ctx }, opts, None))
}

const SHORT_USAGE: &str = "usage: spectra memtrace <pid> [--tree] [--duration 60s] [--interval 2s] [--json]";

const USAGE: &str = "usage: spectra memtrace <pid> [--tree] [--duration 60s] [--interval 2s] [--json]

Sample a process's resident memory over time and say whether it is growing.

The growth rate is the Theil-Sen slope (median of pairwise slopes), so one
spike or where the first and last samples land does not move it. The verdict
compares slope x span with max(5% of median RSS, 1 MiB): growing, shrinking
or steady. Two or more full cycles with swings of 10% of the median are a
sawtooth, judged by its troughs (\"growing under a sawtooth\" when they rise);
with fewer than 3 troughs the all-sample trend decides, and the trough and
peak changes must agree with it.
unreadable means every reading was 0; insufficient means fewer than 5
samples, so --duration must be at least 4 x --interval.

";

/// The `memtrace` command.
pub const COMMAND: Command =
    Command::new("memtrace", 560, "Sample a process's RSS over time (optionally its whole subtree) and say whether it is growing", run);

/// Go's `runMemtrace`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    cli.ctx.interrupt.catch();
    let ctx = cli.ctx;
    with_collect(ctx, |collect| run_with(cli, args, &Hooks { collect, ctx }))
}

/// Go's `parseMemtraceArgs`: the pid before or after the flags.
fn parse_args(fs: &mut FlagSet, args: &[String], stderr: &mut dyn Write) -> Option<String> {
    fs.parse(args, stderr).ok()?;
    let rest = fs.args().to_vec();
    let Some(pid) = rest.first() else {
        let _ = writeln!(stderr, "{SHORT_USAGE}");
        return None;
    };
    fs.parse(&rest[1..], stderr).ok()?;
    if fs.narg() != 0 {
        let _ = writeln!(stderr, "memtrace: exactly one pid is accepted");
        return None;
    }
    Some(pid.clone())
}

/// Go's `errWriter`: the first write error is kept and later writes are skipped.
struct Latch<'a> {
    w: &'a mut dyn Write,
    err: Option<String>,
}

impl Latch<'_> {
    fn write(&mut self, s: &str) {
        if self.err.is_none()
            && let Err(e) = self.w.write_all(s.as_bytes())
        {
            self.err = Some(spectra_host::goerr::errno_text(&e));
        }
    }
}

/// Go's `runMemtraceWithIO`.
pub fn run_with(cli: &mut Cli<'_>, args: &[String], hooks: &Hooks<'_>) -> i32 {
    let mut fs = FlagSet::new("spectra memtrace");
    fs.set_usage(Box::new(|fs, out| {
        let _ = out.write_all(USAGE.as_bytes());
        fs.print_defaults(out);
    }));
    let tree = fs.bool("tree", false, "Also sum and track the whole descendant subtree");
    let duration = fs.duration("duration", GoDuration(60_000_000_000), "How long to sample (Ctrl-C stops early)");
    let interval = fs.duration("interval", GoDuration(2_000_000_000), "Sampling interval");
    let as_json = fs.bool("json", false, "Emit one JSON object");
    let Some(pid_arg) = parse_args(&mut fs, args, cli.stderr) else { return 2 };
    let pid = match goconv::parse_int(&pid_arg) {
        Ok(p) if p > 0 => p,
        _ => {
            let _ = writeln!(cli.stderr, "memtrace: invalid pid {}", goconv::quote(&pid_arg));
            return 2;
        }
    };
    let opts = Options { pid, tree: tree.get(), interval: interval.get(), duration: duration.get() };
    if opts.interval.0 <= 0 || opts.duration.0 <= 0 {
        let _ = writeln!(cli.stderr, "memtrace: --interval and --duration must be positive");
        return 2;
    }
    let n = memtrace::max_samples(opts.duration, opts.interval);
    if n < MIN_SAMPLES {
        let _ = writeln!(
            cli.stderr,
            "memtrace: hint: --duration {} at --interval {} gives at most {n} samples; a verdict needs {MIN_SAMPLES} (duration >= {} intervals)",
            goconv::format_duration(opts.duration),
            goconv::format_duration(opts.interval),
            MIN_SAMPLES - 1
        );
    }

    let as_json = as_json.get();
    let out = RefCell::new(Latch { w: &mut *cli.stdout, err: None });
    let mut emit = |s: &Sample| out.borrow_mut().write(&format_sample(s, opts.tree));
    let res = trace(hooks, &opts, if as_json { None } else { Some(&mut emit) });
    let res = match res {
        Ok(r) => r,
        Err(Error::NotFound(_)) => {
            let _ = writeln!(cli.stderr, "memtrace: pid {pid} not found in the process table");
            return 1;
        }
        Err(e) => {
            let _ = writeln!(cli.stderr, "memtrace: {e}");
            return 1;
        }
    };
    let mut out = out.into_inner();
    if as_json {
        match (Encoder { indent: true, escape_html: true }).encode_to_vec(&res) {
            Ok(b) => out.write(&String::from_utf8_lossy(&b)),
            Err(e) => out.err = Some(e.to_string()),
        }
    } else {
        out.write(&format_summary(&res));
    }
    if let Some(e) = out.err {
        let _ = writeln!(cli.stderr, "memtrace: write output: {e}");
        return 1;
    }
    0
}

/// Go's `printMemtraceSample`.
pub fn format_sample(s: &Sample, tree: bool) -> String {
    let mut line = format!("{:7.1}s  rss {:10} KiB", s.elapsed_ms as f64 / 1000.0, s.rss_kib);
    if tree {
        line += &format!("  subtree {:10} KiB  {} processes", s.subtree_rss_kib, s.processes);
    }
    line + "\n"
}

/// Go's `printMemtraceSummary`.
pub fn format_summary(r: &TraceResult) -> String {
    use std::fmt::Write as _;
    let s = &r.summary;
    let mut b = String::new();
    let _ = writeln!(b, "\nSummary for {} (pid {}) over {:.1}s", r.command, r.pid, r.duration_ms as f64 / 1000.0);
    if s.exited {
        b.push_str(if s.exit_reason == EXIT_ZOMBIE {
            "process exited (zombie, not yet reaped); showing what was collected.\n"
        } else {
            "Process exited during the trace; showing what was collected.\n"
        });
    }
    let _ = writeln!(
        b,
        "  samples: {}\n  min: {} KiB  max: {} KiB\n  first: {} KiB  last: {} KiB",
        s.samples, s.min_kib, s.max_kib, s.first_kib, s.last_kib
    );
    let _ = writeln!(
        b,
        "  net change: {:+} KiB\n  growth rate: {:+.1} KiB/min\n  verdict: {}",
        s.net_change_kib,
        s.growth_kib_per_min,
        verdict_text(&s.verdict, &s.pattern)
    );
    if s.verdict == VERDICT_INSUFFICIENT {
        let _ = writeln!(b, "  (need at least {MIN_SAMPLES} samples for a verdict)");
    }
    if r.polls_failed > 0 || r.polls_skipped > 0 {
        let _ = writeln!(b, "  polls: {} failed, {} skipped (a collection overran its deadline)", r.polls_failed, r.polls_skipped);
    }
    if r.tree && s.samples > 0 {
        let _ = writeln!(
            b,
            "  subtree: {} KiB -> {} KiB ({:+.1} KiB/min, {})",
            s.subtree_first_kib,
            s.subtree_last_kib,
            s.subtree_growth_min,
            verdict_text(&s.subtree_verdict, &s.subtree_pattern)
        );
    }
    if !r.growers.is_empty() {
        b.push_str("Top descendants by RSS growth:\n");
        for g in &r.growers {
            let _ = writeln!(b, "  {:6}  {:<20}  {} -> {} KiB ({:+})", g.pid, g.command, g.first_kib, g.last_kib, g.grow_kib);
        }
    }
    b
}

/// Go's `memtraceVerdictText`.
fn verdict_text(verdict: &str, pattern: &str) -> String {
    if verdict == VERDICT_UNREADABLE {
        format!("{verdict} (no memory readings)")
    } else if pattern == PATTERN_SAWTOOTH {
        format!("{verdict} under a sawtooth")
    } else {
        verdict.to_string()
    }
}

#[cfg(test)]
mod tests;

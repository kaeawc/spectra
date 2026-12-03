//! `spectra network top` (`cmd/spectra/network_top.go`): which processes are using the network
//! right now, ranked by the bytes they moved over a window. `nettop` measures each interval on
//! macOS and `ss` is polled on Linux, both through `ctx.runner`; the window runs on `ctx.clock`
//! and `ctx.sleeper`, and Ctrl-C (`ctx.interrupt`) ends it early, killing the tool run in flight.
//! The summary is enriched with the user, full command, working directory and remote endpoints of
//! each process from the process table, `lsof` and the connection listing.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, Write};

use spectra_base::gojson::GoDuration;
use spectra_host::hostload::Host as LoadHost;
use spectra_host::lineage::{self, Node};
use spectra_host::netstate::{self, Connection};
use spectra_host::nettop::{self, Collect, Config, Emit, Ref, Report, Source, Tick};
use spectra_host::process::{self, CollectOptions, Details, Info, ProcessSource};

use crate::api::{Cli, Ctx};
use crate::flags::FlagSet;
use crate::flags::goconv::format_duration;
use crate::process::{dash_if_empty, truncate};

const USAGE: &str = "usage: spectra network top [--duration 10s] [--interval 1s] [--top 10] [--pid N] [--json]";

const HELP: &str = "Show which processes are using the network right now: measure the bytes each
process moves every interval and rank processes by bytes moved over the
window. Ctrl-C ends early and still prints the summary (before the first interval
completes it prints an empty summary marked interrupted and exits 0).

macOS runs one `nettop -d -L 2` per interval, so --interval and --duration
are rounded up to whole seconds and an interval cut short by Ctrl-C is
dropped; remote endpoints are the connections open at the end of the window.
Linux diffs per-socket TCP counters from `ss -tinpeH` (sockets identified by
their sk: cookie); --interval must be at least 100ms; remote endpoints are
those whose sockets moved the most bytes in the window.

\"started\" lists processes whose first interval with traffic came after the
first measured interval; \"stopped\" those whose last came before the last
measured interval. A failed interval counts as neither.

";

/// Shown when Ctrl-C ended the window before any interval completed.
pub const INTERRUPTED_NOTE: &str = "interrupted before the first interval completed; no samples were taken";

/// Which processes `--pid` counts where; text, JSON and help all say the same.
pub const PID_SCOPE_NOTE: &str = "--pid: per-interval lines count the target and the descendants alive at the start; the summary also counts descendants alive at the end, so a child that started and exited inside the window is not included";

/// What [`crate::network::top::report`] reads (the flags of `spectra network top`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// How long to sample.
    pub duration: GoDuration,
    /// The sampling interval.
    pub interval: GoDuration,
    /// Processes to list.
    pub top: i64,
    /// Only this pid and its descendants; 0 for all.
    pub pid: i64,
}

impl Default for Options {
    fn default() -> Options {
        Options { duration: GoDuration(10_000_000_000), interval: GoDuration(1_000_000_000), top: 10, pid: 0 }
    }
}

/// Why a window could not be summarized. [`Error::exit_code`] is the exit code; the display is
/// what Go prints after `network top: `.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// No source on this OS.
    Unsupported(String),
    /// `--interval` is shorter than the source accepts.
    IntervalTooShort { min: GoDuration, tool: &'static str },
    /// `--pid` is not in the process table.
    PidNotFound(i64),
    /// The window measured nothing.
    Run(nettop::Error),
}

impl Error {
    pub fn exit_code(&self) -> i32 {
        if matches!(self, Error::IntervalTooShort { .. }) { 2 } else { 1 }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Unsupported(e) => f.write_str(e),
            Error::IntervalTooShort { min, tool } => {
                write!(f, "--interval must be at least {} with {tool}\n{USAGE}", format_duration(*min))
            }
            Error::PidNotFound(pid) => write!(f, "pid {pid} not found in the process table"),
            Error::Run(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

/// Called once before sampling with the tool, the rounded options and the interval asked for.
pub type OnStart<'a> = Box<dyn FnMut(&str, &Options, GoDuration) + 'a>;

/// What the window reports as it runs (the text mode's progress lines).
#[derive(Default)]
pub struct Progress<'a> {
    /// Called once before sampling with the tool, the rounded options and the interval asked for.
    pub start: Option<OnStart<'a>>,
    /// Receives each interval's rate.
    pub tick: Option<Emit<'a>>,
}

/// The process table without libproc details (Go's `DetailCollector` returning nil and
/// `MemoryBytes` 0): only pids, parents, users and commands matter here.
struct NoDetails<'a>(&'a dyn ProcessSource);

impl ProcessSource for NoDetails<'_> {
    fn details(&self, _pids: &[i64]) -> BTreeMap<i64, Details> {
        BTreeMap::new()
    }
    fn memory_bytes(&self) -> u64 {
        0
    }
    fn page_size(&self) -> u64 {
        self.0.page_size()
    }
    fn argv(&self, pid: i64) -> Result<Vec<String>, String> {
        self.0.argv(pid)
    }
}

/// Go's `deps.procs`.
fn list_processes(ctx: &Ctx) -> Vec<Info> {
    let source = NoDetails(ctx.processes.as_ref());
    let seams = process::Seams { source: &source, ..ctx.process_seams(ctx.os.resolve()) };
    process::collect_all(&seams, &CollectOptions::default())
}

/// The `--pid` subtree: the target plus every descendant seen in any process table read
/// (Go's `topScope`); `start` freezes the subtree of the first read.
struct Scope {
    pid: i64,
    pids: BTreeSet<i64>,
    start: BTreeSet<i64>,
}

impl Scope {
    /// Adds the target's subtree in `procs`; false when the target is not there.
    fn extend(&mut self, procs: &[Info]) -> bool {
        if self.pid <= 0 {
            return true;
        }
        let Ok(res) = lineage::build(procs, self.pid) else { return false };
        fn walk(n: &Node, out: &mut BTreeSet<i64>) {
            out.insert(n.pid);
            for c in &n.children {
                walk(c, out);
            }
        }
        walk(&res.tree, &mut self.pids);
        true
    }

    fn includes(&self, pid: i64) -> bool {
        self.pids.contains(&pid)
    }
}

/// The report of one window (Go's `runNetworkTopWithIO` after flag parsing). An interrupted
/// window before its first interval is an empty report marked so, not an error.
pub fn collect(ctx: &Ctx, opts: &Options, mut progress: Progress<'_>) -> Result<Report, Error> {
    ctx.interrupt.catch();
    let src = nettop::source_for(ctx.os).map_err(|e| Error::Unsupported(e.to_string()))?;
    if src.min_interval > 0 && opts.interval.0 < src.min_interval {
        return Err(Error::IntervalTooShort { min: GoDuration(src.min_interval), tool: src.tool });
    }
    let before = list_processes(ctx);
    let mut scope = Scope { pid: opts.pid, pids: BTreeSet::new(), start: BTreeSet::new() };
    if opts.pid > 0 && !scope.extend(&before) {
        return Err(Error::PidNotFound(opts.pid));
    }
    let asked = opts.interval;
    let rounded = Options { interval: GoDuration(src.round(opts.interval.0)), duration: GoDuration(src.round(opts.duration.0)), ..*opts };
    scope.start = scope.pids.clone();
    if let Some(start) = &mut progress.start {
        start(src.tool, &rounded, asked);
    }
    let trace = match run_window(ctx, &src, &rounded, &scope, progress.tick.take()) {
        Ok(t) => t,
        Err(nettop::Error::Interrupted(_)) => return Ok(interrupted(&src, &rounded)),
        Err(e) => return Err(Error::Run(e)),
    };
    let after = list_processes(ctx);
    scope.extend(&after);
    let include = |pid: i64| scope.includes(pid);
    let mut rep = nettop::summarize(&trace, (opts.pid > 0).then_some(&include as &dyn Fn(i64) -> bool), opts.top);
    rep.basis = src.basis.to_string();
    rep.remotes_basis = nettop::remotes_basis_for(src.basis).to_string();
    rep.pid = opts.pid;
    rep.limitations.extend(nettop::limitations(src.basis));
    if opts.pid > 0 {
        rep.limitations.push(PID_SCOPE_NOTE.to_string());
    }
    enrich(ctx, &mut rep, &before, &after);
    Ok(rep)
}

fn run_window(ctx: &Ctx, src: &Source, opts: &Options, scope: &Scope, tick: Option<Emit<'_>>) -> Result<nettop::Trace, nettop::Error> {
    let interrupt = ctx.interrupt.as_ref();
    let cancelled = || interrupt.raised();
    let runner = ctx.runner.as_ref();
    let collect = if src.measures {
        Collect::Measure(Box::new(move |d| nettop::with_cancel(&cancelled, |tok| nettop::nettop_measure(runner, d, tok))))
    } else {
        Collect::Sample(Box::new(move || nettop::with_cancel(&cancelled, |tok| nettop::ss_sample(runner, tok))))
    };
    let start = scope.start.clone();
    let cfg = Config {
        collect,
        tool: src.tool.to_string(),
        clock: ctx.clock.as_ref(),
        sleeper: ctx.sleeper.as_ref(),
        cancelled: &cancelled,
        interval: opts.interval.0,
        duration: opts.duration.0,
        emit: tick,
        emit_include: (scope.pid > 0).then(|| Box::new(move |pid| start.contains(&pid)) as Box<dyn Fn(i64) -> bool>),
    };
    nettop::run(cfg)
}

/// Go's `printInterruptedNetworkTop` report: zero duration, marked interrupted.
fn interrupted(src: &Source, opts: &Options) -> Report {
    Report {
        interval_ms: opts.interval.0 / 1_000_000,
        basis: src.basis.to_string(),
        remotes_basis: nettop::remotes_basis_for(src.basis).to_string(),
        pid: opts.pid,
        limitations: vec![INTERRUPTED_NOTE.to_string()],
        ..Report::default()
    }
}

/// Go's `enrichNetworkTop`: user, full command name, cwd and remote endpoints, best effort.
fn enrich(ctx: &Ctx, rep: &mut Report, before: &[Info], after: &[Info]) {
    if rep.processes.is_empty() {
        return;
    }
    let by_pid: BTreeMap<i64, &Info> = before.iter().chain(after).map(|p| (p.pid, p)).collect();
    let mut pids = Vec::with_capacity(rep.processes.len());
    let mut need_remotes = false;
    for p in &mut rep.processes {
        if let Some(info) = by_pid.get(&p.pid) {
            p.user = info.user.clone();
            // nettop truncates names to 15 characters; the table's name wins only when it
            // extends the sampled one.
            if p.command.is_empty() || (info.command.len() > p.command.len() && info.command.starts_with(&p.command)) {
                p.command = info.command.clone();
            }
        }
        pids.push(p.pid);
        need_remotes = need_remotes || p.remotes.is_empty();
    }
    let host = LoadHost { os: ctx.os, runner: ctx.runner.as_ref(), fs: ctx.fs.as_ref(), cpus: 0, cgroup_pid: 0 };
    let cwds = host.cwds(&pids);
    for p in &mut rep.processes {
        p.cwd = cwds.get(&p.pid).cloned().unwrap_or_default();
    }
    if need_remotes {
        fill_remotes(rep, &netstate::collect_connections(ctx.runner.as_ref()));
    }
}

/// Go's `fillRemotes`: established TCP first, then the rest, at most [`nettop::MAX_REMOTES`].
pub fn fill_remotes(rep: &mut Report, conns: &[Connection]) {
    let mut by_pid: BTreeMap<i64, Vec<String>> = BTreeMap::new();
    for pass in 0..2 {
        for c in conns {
            if c.remote_addr.is_empty() || (c.state == "established") != (pass == 0) {
                continue;
            }
            let list = by_pid.entry(c.pid).or_default();
            if list.len() < nettop::MAX_REMOTES && !list.contains(&c.remote_addr) {
                list.push(c.remote_addr.clone());
            }
        }
    }
    let mut missing = 0;
    for p in &mut rep.processes {
        if p.remotes.is_empty() {
            p.remotes = by_pid.get(&p.pid).cloned().unwrap_or_default();
        }
        if p.remotes.is_empty() {
            missing += 1;
        }
    }
    if rep.remotes_basis == nettop::REMOTES_END_SNAPSHOT {
        rep.limitations.push(format!("remote endpoints are the connections open at the end of the window (one listing), not necessarily those that moved the bytes; {missing} listed process(es) had none open then"));
    } else if missing > 0 {
        rep.limitations.push(format!("{missing} listed process(es) had no socket with a known remote that moved bytes; their remote endpoints come from one connection listing at the end"));
    }
}

/// Go's `parseNetworkTopFlags`: the options and JSON mode, or the exit code of a usage error.
fn parse_flags(args: &[String], stderr: &mut dyn Write) -> Result<(Options, bool), i32> {
    let d = Options::default();
    let mut fs = FlagSet::new("spectra network top");
    fs.set_usage(Box::new(|fs, out| {
        let _ = write!(out, "{USAGE}\n\n{HELP}");
        fs.print_defaults(out);
    }));
    let duration = fs.duration("duration", d.duration, "How long to sample (Ctrl-C stops early)");
    let interval = fs.duration("interval", d.interval, "Sampling interval");
    let top = fs.int("top", d.top, "Number of processes to list");
    let pid = fs.int(
        "pid",
        0,
        "Only this pid and its descendants (per-interval lines: descendants alive at the start; summary: also those alive at the end)",
    );
    let as_json = fs.bool("json", false, "Emit one JSON object");
    if fs.parse(args, stderr).is_err() {
        return Err(2);
    }
    let o = Options { duration: duration.get(), interval: interval.get(), top: top.get(), pid: pid.get() };
    let msg = if fs.narg() != 0 {
        format!("network top: unexpected argument {}\n{USAGE}", crate::flags::goconv::quote(fs.arg(0)))
    } else if o.duration.0 <= 0 || o.interval.0 <= 0 {
        "network top: --duration and --interval must be positive".to_string()
    } else if o.top <= 0 {
        "network top: --top must be positive".to_string()
    } else if o.pid < 0 {
        "network top: --pid must be positive".to_string()
    } else {
        return Ok((o, as_json.get()));
    };
    let _ = writeln!(stderr, "{msg}");
    Err(2)
}

/// A writer that keeps the first error and refuses everything after it (Go's `errWriter`).
struct Latch<'a> {
    w: &'a mut dyn Write,
    err: Option<io::Error>,
}

impl Write for Latch<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(e) = &self.err {
            return Err(io::Error::new(e.kind(), e.to_string()));
        }
        self.w.write(buf).inspect_err(|e| self.err = Some(io::Error::new(e.kind(), e.to_string())))
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        if let Some(e) = &self.err {
            return Err(io::Error::new(e.kind(), e.to_string()));
        }
        self.w.write_all(buf).inspect_err(|e| self.err = Some(io::Error::new(e.kind(), e.to_string())))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}

/// Go's `runNetworkTopWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let (opts, as_json) = match parse_flags(args, cli.stderr) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let ctx = cli.ctx;
    let out = RefCell::new(Latch { w: &mut *cli.stdout, err: None });
    let progress = if as_json {
        Progress::default()
    } else {
        Progress {
            start: Some(Box::new(|tool: &str, o: &Options, asked: GoDuration| {
                let _ = write_header(&mut *out.borrow_mut(), tool, o, asked);
            })),
            tick: Some(Box::new(|t: &Tick| {
                let _ = write_tick(&mut *out.borrow_mut(), t);
            })),
        }
    };
    let result = collect(ctx, &opts, progress);
    let mut out = out.into_inner();
    let rep = match result {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "network top: {e}");
            return e.exit_code();
        }
    };
    if as_json {
        super::encode(&mut out, &rep);
    } else {
        let _ = write_report(&mut out, &rep);
    }
    if let Some(e) = out.err {
        let _ = writeln!(cli.stderr, "network top: write output: {e}");
        return 1;
    }
    0
}

/// Go's `printNetworkTopHeader`.
fn write_header(w: &mut dyn Write, tool: &str, o: &Options, asked: GoDuration) -> io::Result<()> {
    writeln!(w, "Sampling {tool} every {} for {} (Ctrl-C to stop early)", format_duration(o.interval), format_duration(o.duration))?;
    if o.interval != asked {
        writeln!(w, "  interval rounded up from {}: {tool} takes whole seconds", format_duration(asked))?;
    }
    if o.pid > 0 {
        writeln!(w, "  {PID_SCOPE_NOTE}")?;
    }
    Ok(())
}

/// Go's `printNetworkTopTick`.
fn write_tick(w: &mut dyn Write, t: &Tick) -> io::Result<()> {
    writeln!(
        w,
        "{:7.1}s  in {:>12}  out {:>12}  {} active",
        t.elapsed_ms as f64 / 1000.0,
        human_rate(t.in_rate),
        human_rate(t.out_rate),
        t.active
    )
}

/// Go's `printNetworkTopReport`.
pub fn write_report(w: &mut dyn Write, r: &Report) -> io::Result<()> {
    write!(w, "\nNetwork top over {:.1}s ({} samples, basis {})", r.duration_ms as f64 / 1000.0, r.samples, r.basis)?;
    if r.pid > 0 {
        write!(w, ", pid {} and descendants", r.pid)?;
    }
    let t = &r.totals;
    writeln!(
        w,
        "\n  total: in {} (avg {})  out {} (avg {})  peak {}  {} active process(es)",
        human_size(t.bytes_in),
        human_rate(t.avg_in_rate),
        human_size(t.bytes_out),
        human_rate(t.avg_out_rate),
        human_rate(t.peak_total_rate),
        t.active_processes
    )?;
    if r.samples_failed > 0 || r.samples_skipped > 0 {
        writeln!(w, "  samples: {} failed, {} skipped (a sample overran its deadline)", r.samples_failed, r.samples_skipped)?;
    }
    if r.samples == 0 {
        writeln!(w, "  {INTERRUPTED_NOTE}")?;
    } else if r.processes.is_empty() {
        writeln!(w, "  no process moved any bytes in the window")?;
    } else {
        write_table(w, &r.processes, &r.remotes_basis)?;
    }
    write_refs(w, "started using the network after the first interval", &r.started)?;
    write_refs(w, "stopped using the network before the last interval", &r.stopped)?;
    if !r.limitations.is_empty() {
        writeln!(w, "Limitations:")?;
        for l in &r.limitations {
            writeln!(w, "  - {l}")?;
        }
    }
    Ok(())
}

fn write_table(w: &mut dyn Write, ps: &[nettop::Process], remotes_basis: &str) -> io::Result<()> {
    let remotes = if remotes_basis == nettop::REMOTES_END_SNAPSHOT { "REMOTES (open at end of window)" } else { "REMOTES" };
    writeln!(
        w,
        "\n  {:>7}  {:<20}  {:<10}  {:>9}  {:>9}  {:>11}  {:>11}  {:>11}  {:>11}  {remotes}",
        "PID", "COMMAND", "USER", "IN", "OUT", "AVG IN", "AVG OUT", "PEAK IN", "PEAK OUT"
    )?;
    for p in ps {
        writeln!(
            w,
            "  {:>7}  {:<20}  {:<10}  {:>9}  {:>9}  {:>11}  {:>11}  {:>11}  {:>11}  {}",
            p.pid,
            truncate(&p.command, 20),
            truncate(&dash_if_empty(&p.user), 10),
            human_size(p.bytes_in),
            human_size(p.bytes_out),
            human_rate(p.avg_in_rate),
            human_rate(p.avg_out_rate),
            human_rate(p.peak_in_rate),
            human_rate(p.peak_out_rate),
            p.remotes.join(" ")
        )?;
        if !p.cwd.is_empty() {
            writeln!(w, "  {:>7}  cwd {}", "", p.cwd)?;
        }
    }
    writeln!(w)
}

fn write_refs(w: &mut dyn Write, label: &str, refs: &[Ref]) -> io::Result<()> {
    if refs.is_empty() {
        return Ok(());
    }
    let parts: Vec<String> = refs.iter().map(|r| format!("{} ({})", r.command, r.pid)).collect();
    writeln!(w, "  {label}: {}", parts.join(", "))
}

/// Go's `humanRate`.
pub fn human_rate(r: f64) -> String {
    const K: f64 = 1024.0;
    if r >= K * K * K {
        format!("{:.1} GB/s", r / (K * K * K))
    } else if r >= K * K {
        format!("{:.1} MB/s", r / (K * K))
    } else if r >= K {
        format!("{:.1} KB/s", r / K)
    } else {
        format!("{r:.0} B/s")
    }
}

/// Go's `humanSize` (`cmd/spectra/inspect.go`).
pub fn human_size(n: i64) -> String {
    const K: i64 = 1024;
    if n >= K * K * K {
        format!("{:.1} GB", n as f64 / (K * K * K) as f64)
    } else if n >= K * K {
        format!("{:.0} MB", n as f64 / (K * K) as f64)
    } else if n >= K {
        format!("{:.0} KB", n as f64 / K as f64)
    } else {
        format!("{n} B")
    }
}

/// What `spectra network top` reports: processes ranked by the bytes they moved over the window,
/// sampled on `ctx.clock` until it ends or Ctrl-C (Go's `nettop.Run` and `Summarize`, enriched).
pub fn report(ctx: &Ctx, opts: Options) -> Result<spectra_host::nettop::Report, Error> {
    collect(ctx, &opts, Progress::default())
}

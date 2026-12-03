//! `spectra idle` (`cmd/spectra/idle.go`): long-idle holders under a root. Processes that have
//! been alive a while while they and all their descendants used almost no CPU over a sample
//! window, with what they are waiting on where that is cheap to read. Evidence only; nothing is
//! ever killed.
//!
//! It asks the per-user daemon first (its CPU tracker answers without sleeping through the
//! window) and measures in this process when none answers or `--no-daemon` is given.

use std::cell::RefCell;
use std::io::Write;
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use spectra_base::gojson::{Encoder, GoDuration};
use spectra_host::hostload::resolve;
use spectra_host::idle::{self, HostSampler, ReportDeps, WaitReader};
use spectra_host::owner::{Deadline, Finder};
use spectra_host::process::{self, CollectOptions, NoDetails};

use crate::api::{Cli, Ctx};
use crate::command::{Command, Interface};
use crate::flags::{FlagSet, Value, goconv};

pub use spectra_host::idle::{Report, ReportOptions as Options};

const EXIT_NONE: i32 = 0;
const EXIT_ERROR: i32 = 1;
const EXIT_USAGE: i32 = 2;
const EXIT_FOUND: i32 = 3;

const USAGE_HEAD: &str = "Usage: spectra idle [--root DIR]... [--pids N,N] [flags]

List long-idle holders: processes whose working directory is under a root (or
that are named by --pids) that have been alive longer than --min-age while
they and all their descendants used under --max-cpu percent of one CPU, summed,
over a --window sample. Each is shown with its parent chain, its descendants,
and what it is waiting on where that is cheap to read (Linux wchan; open files
named like locks). Evidence only; nothing is ever killed.

Flags:
";

const USAGE_TAIL: &str = "
Exit codes:
  0  no idle holders found
  3  idle holders found
  1  runtime or output error (including reaching --timeout, CPU that could
     not be measured over a window, and a --root that is not a directory)
  2  usage
";

/// What a long-lived caller adds to [`collect`].
#[derive(Default)]
pub struct Extras<'a> {
    /// An earlier CPU reading (the daemon's tracker's), so Linux need not sleep through the window.
    pub baseline: Option<&'a dyn Fn(Duration) -> Option<spectra_host::hostload::Baseline>>,
    /// A pid whose ancestors and descendants are left out as the CLI's own are; `None` is this
    /// process.
    pub pid: Option<i64>,
}

/// Go's `idle.BuildReport` over `ctx`'s seams (Go's `HostReportDeps`). `Err` is what Go prints
/// after `spectra idle: `.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Report, String> {
    collect_with(ctx, opts, &Extras::default())
}

/// [`collect`] for a daemon call: with its tracker's baseline and the caller as the excluded pid.
pub fn collect_with(ctx: &Ctx, opts: &Options, extras: &Extras<'_>) -> Result<Report, String> {
    let os = ctx.os.resolve();
    let source = NoDetails(ctx.processes.as_ref());
    let seams = process::Seams { source: &source, ..ctx.process_seams(os) };
    let procs = || process::collect_all(&seams, &CollectOptions::default());
    let end = ctx.clock.now() + opts.timeout;
    let deadline = Deadline { clock: ctx.clock.as_ref(), end };
    let cancelled = || deadline.err().map(str::to_string);
    let sampler = HostSampler {
        os,
        runner: ctx.runner.as_ref(),
        fs: ctx.fs.as_ref(),
        cpus: ctx.load.cpus(),
        collect: &procs,
        clock: ctx.clock.as_ref(),
        sleeper: ctx.sleeper.as_ref(),
        cancelled: &cancelled,
        baseline: extras.baseline,
    };
    let sample = |w: Duration| sampler.sample(w);
    let euid = ctx.system.euid();
    let eval_path = |p: &str| resolve::eval_symlinks(ctx.fs.as_ref(), p);
    let no_procs = Vec::new;
    let finder = Finder {
        os,
        runner: ctx.runner.as_ref(),
        fs: ctx.fs.as_ref(),
        proc_fs: "",
        is_root: euid == 0,
        uid: euid,
        self_pid: 0,
        exclude_pid: 0,
        eval_symlinks: &eval_path,
        procs: &no_procs,
        deadline: Some(deadline),
    };
    let cwds = |procs: &[process::Info]| finder.cwds(procs).map_err(|e| e.0);
    let reader = WaitReader { os, runner: ctx.runner.as_ref(), fs: ctx.fs.as_ref(), proc_fs: "" };
    let waits = |pids: &[i64]| reader.read(pids);
    let matcher = RefCell::new(finder.new_cwd_matcher());
    let under = |cwd: &str, roots: &[String]| matcher.borrow_mut().under(cwd, roots);
    let stat = |p: &str| ctx.fs.metadata(Path::new(p));
    let now = || process::in_zone(&ctx.tz, ctx.clock.now());
    let getwd = || ctx.load.cwd().ok_or_else(|| "getwd: no such file or directory".to_string());
    let abs = |p: &str| resolve::abs(p, ctx.load.cwd().as_deref());
    let eval = |p: &str| resolve::eval_symlinks(ctx.fs.as_ref(), p).ok();
    let timeout = opts.timeout;
    let timeout_err =
        || deadline.err().map(|e| format!("gave up after --timeout {}: {e}", goconv::format_duration(GoDuration::from_std(timeout))));
    let deps = ReportDeps {
        sample: &sample,
        cwds: &cwds,
        waits: &waits,
        under: Some(&under),
        stat: Some(&stat),
        now: &now,
        pid: extras.pid.unwrap_or_else(|| ctx.system.pid()),
        getwd: &getwd,
        abs: &abs,
        eval_symlinks: &eval,
        timeout_err: &timeout_err,
    };
    idle::build_report(opts, &deps)
}

/// Go's `parsePIDList`: a comma-separated list of positive pids; empty input yields none.
fn parse_pid_list(raw: &str) -> Result<Vec<i64>, String> {
    let mut pids = Vec::new();
    for field in raw.split(',') {
        let field = field.trim();
        if field.is_empty() {
            continue;
        }
        match spectra_host::goerr::parse_int(field) {
            Ok(p) if p > 0 => pids.push(p),
            _ => return Err(format!("invalid pid {}", goconv::quote(field))),
        }
    }
    Ok(pids)
}

/// Go's `stringList`: a repeatable string flag.
struct StringList(Rc<RefCell<Vec<String>>>);

impl Value for StringList {
    fn set(&mut self, s: &str) -> Result<(), String> {
        self.0.borrow_mut().push(s.to_string());
        Ok(())
    }

    fn string(&self) -> String {
        self.0.borrow().join(",")
    }
}

/// The `idle` command.
pub const COMMAND: Command =
    Command::new("idle", 470, "Find long-idle holders under a root: alive, near 0% CPU, no busy descendants (exit 3 when found)", run)
        .interfaces(&[Interface::json(
            150,
            "idle",
            "spectra.idle",
            1,
            &[
                "idle",
                "--json",
                "[--root <dir>]...",
                "[--pids <pid,...>]",
                "[--min-age <duration>]",
                "[--max-cpu <pct>]",
                "[--window <duration>]",
                "[--timeout <duration>]",
            ],
        )]);

/// Go's `runIdle`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let ctx = cli.ctx;
    run_with(cli, args, &|opts| crate::api::idle(ctx, opts.clone()))
}

fn duration(d: GoDuration) -> Duration {
    Duration::from_nanos(u64::try_from(d.0).unwrap_or(0))
}

/// Go's `runIdleWithIO`: `build` is the scan over whichever host it is given.
pub fn run_with(cli: &mut Cli<'_>, args: &[String], build: &dyn Fn(&Options) -> Result<Report, String>) -> i32 {
    let def = Options::default();
    let mut fs = FlagSet::new("spectra idle");
    fs.set_usage(Box::new(|fs, out| {
        let _ = out.write_all(USAGE_HEAD.as_bytes());
        fs.print_defaults(out);
        let _ = out.write_all(USAGE_TAIL.as_bytes());
    }));
    let as_json = fs.bool("json", false, "Emit JSON instead of text");
    let min_age = fs.duration("min-age", GoDuration::from_std(def.min_age), "Only processes alive at least this long");
    let max_cpu = fs.float64("max-cpu", def.max_cpu, "Idle means the process plus descendants used under this percent of one CPU");
    let window = fs.duration("window", GoDuration::from_std(def.window), "CPU sample window");
    let timeout = fs.duration("timeout", GoDuration::from_std(def.timeout), "Give up (exit 1) after this long");
    let pids = fs.string("pids", "", "Comma-separated pids to check (with or instead of --root)");
    let roots = Rc::new(RefCell::new(Vec::new()));
    fs.var(
        "root",
        "Directory whose processes are checked (repeatable; default: the current directory unless --pids)",
        Box::new(StringList(Rc::clone(&roots))),
    );
    let no_daemon = fs.bool("no-daemon", false, "Measure in this process instead of asking the running daemon (also SPECTRA_NO_DAEMON=1)");
    if fs.parse(args, cli.stderr).is_err() {
        return EXIT_USAGE;
    }
    let usage_err = |cli: &mut Cli<'_>| {
        let _ = writeln!(
            cli.stderr,
            "spectra idle: invalid arguments (need --max-cpu > 0, --window >= 100ms, --timeout > --window; see --help)"
        );
        EXIT_USAGE
    };
    if fs.narg() > 0 || min_age.get().0 < 0 {
        return usage_err(cli);
    }
    let mut opts = Options {
        roots: roots.borrow().clone(),
        pids: Vec::new(),
        min_age: duration(min_age.get()),
        max_cpu: max_cpu.get(),
        window: duration(window.get()),
        timeout: duration(timeout.get()),
    };
    // A window or timeout below zero reads as zero here, which validation rejects as it does there.
    if opts.validate().is_err() {
        return usage_err(cli);
    }
    match parse_pid_list(&pids.get()) {
        Ok(p) => opts.pids = p,
        Err(e) => {
            let _ = writeln!(cli.stderr, "spectra idle: {e}");
            return EXIT_USAGE;
        }
    }
    let from_daemon = if no_daemon.get() || cli.no_daemon { None } else { crate::reports::idle_via_daemon(cli.ctx, &opts, cli.stderr) };
    let rep = match from_daemon {
        Some(r) => r,
        None => match build(&opts) {
            Ok(r) => r,
            Err(e) => {
                let _ = writeln!(cli.stderr, "spectra idle: {e}");
                return EXIT_ERROR;
            }
        },
    };
    if as_json.get() {
        // Go's encoder fails on a NaN or infinity where serde_json would write null.
        if !rep.max_cpu_pct.is_finite() {
            let _ = writeln!(cli.stderr, "json: unsupported value: {}", spectra_host::hostload::verdict::fmt_f(rep.max_cpu_pct, 0));
            return EXIT_ERROR;
        }
        if let Err(e) = (Encoder { indent: true, escape_html: true }).encode(&mut *cli.stdout, &rep) {
            let _ = writeln!(cli.stderr, "{e}");
            return EXIT_ERROR;
        }
    } else {
        let _ = print_idle(cli.stdout, &rep);
    }
    if rep.result.holders.is_empty() { EXIT_NONE } else { EXIT_FOUND }
}

fn or_dash(s: &str) -> &str {
    if s.is_empty() { "-" } else { s }
}

fn join_ints(ns: &[i64]) -> String {
    ns.iter().map(i64::to_string).collect::<Vec<_>>().join(",")
}

/// Go's `truncate`: at most `n` runes, the last an ellipsis when cut.
fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    let head: String = s.chars().take(n - 1).collect();
    format!("{head}\u{2026}")
}

fn age(secs: i64) -> String {
    goconv::format_duration(GoDuration(secs.wrapping_mul(1_000_000_000)))
}

/// Go's `printIdle`.
fn print_idle(w: &mut dyn Write, rep: &Report) -> std::io::Result<()> {
    let res = &rep.result;
    let mut scope = rep.roots.join(", ");
    if !rep.pids.is_empty() {
        if !scope.is_empty() {
            scope += " and ";
        }
        scope += &format!("pids {}", join_ints(&rep.pids));
    }
    if res.holders.is_empty() {
        writeln!(
            w,
            "No idle holders under {scope} (checked {}: {} busy, {} younger than {}s, {} unmeasured).",
            res.checked, res.busy, res.young, rep.min_age_seconds, res.unmeasured
        )?;
    } else {
        writeln!(
            w,
            "Idle holders under {scope} (alive >= {}s, tree CPU < {:.2}% over {}ms):",
            rep.min_age_seconds, rep.max_cpu_pct, rep.window_ms
        )?;
    }
    for h in &res.holders {
        print_holder(w, h)?;
    }
    if !res.missing_pids.is_empty() {
        writeln!(w, "Not running: {}.", join_ints(&res.missing_pids))?;
    }
    if rep.incomplete {
        writeln!(w, "Note: result may be incomplete: {}.", rep.hint)?;
    }
    Ok(())
}

fn print_holder(w: &mut dyn Write, h: &idle::Holder) -> std::io::Result<()> {
    writeln!(
        w,
        "  {}  {}  {}  age {}  cpu {:.2}% (tree {:.2}%)",
        h.pid,
        or_dash(&h.user),
        or_dash(&h.command),
        age(h.age_seconds),
        h.cpu_pct,
        h.tree_cpu_pct
    )?;
    if !h.cwd.is_empty() {
        writeln!(w, "      cwd: {}", h.cwd)?;
    }
    if !h.command_line.is_empty() {
        writeln!(w, "      cmd: {}", truncate(&h.command_line, 120))?;
    }
    print_wait(w, "      ", h.wait.as_ref())?;
    if !h.chain.is_empty() {
        let parts: Vec<String> = h.chain.iter().map(|l| format!("{} ({})", l.command, l.pid)).collect();
        writeln!(w, "      parents: {}", parts.join(" <- "))?;
    }
    for d in &h.descendants {
        writeln!(w, "      child {}  {}  cpu {:.2}%", d.pid, or_dash(&d.command), d.cpu_pct)?;
        print_wait(w, "        ", d.wait.as_ref())?;
    }
    if h.descendants_total > h.descendants.len() as i64 {
        writeln!(w, "      ... {} more descendants", h.descendants_total - h.descendants.len() as i64)?;
    }
    Ok(())
}

fn print_wait(w: &mut dyn Write, indent: &str, wt: Option<&idle::Wait>) -> std::io::Result<()> {
    let Some(wt) = wt else { return Ok(()) };
    if !wt.wchan.is_empty() {
        writeln!(w, "{indent}waiting in: {}", wt.wchan)?;
    }
    for l in &wt.lock_files {
        writeln!(w, "{indent}lock file: {l}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;

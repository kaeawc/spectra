//! `spectra load` (`cmd/spectra/load.go`): can this machine take another job, and if not, who is
//! using it? An admit/hold/backoff verdict from the 1-minute load and available memory, with
//! CPU and RSS attributed to processes, families, repo worktrees, CI runners and booted
//! simulators and emulators. It asks the per-user daemon first (its CPU tracker answers without
//! sleeping through the window) and measures in this process when none answers or `--no-daemon`
//! is given.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::io::Write;
use std::path::Path;
use std::rc::Rc;

use spectra_base::gojson::{Encoder, GoDuration};
use spectra_host::hostload::{
    self, Cgroup, CgroupCpu, Device, Host, InvalidOptions, ProcRow, Report as HostReport, ReportDeps, RootSpotlight, SpotlightProbe,
    resolve,
};
use spectra_host::process::{self, CollectOptions, Details, ProcessSource};

use crate::api::{Cli, Ctx};
use crate::command::{Command, Interface};
use crate::flags::{FlagSet, Value, goconv};

pub use spectra_host::hostload::ReportOptions as Options;

/// What [`crate::load::collect`] returns: the `spectra load --json` document.
pub type Report = HostReport;

/// Why there is no report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The options are out of range (a usage error on the command line).
    Invalid(InvalidOptions),
    /// Load could not be read; Go's text.
    Measure(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Invalid(e) => e.fmt(f),
            Error::Measure(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for Error {}

/// The process table without macOS libproc details, which the load check does not need (Go's
/// `DetailCollector` returning nothing); every other fact comes from the context's source.
struct NoDetails<'a>(&'a dyn ProcessSource);

impl ProcessSource for NoDetails<'_> {
    fn details(&self, _pids: &[i64]) -> BTreeMap<i64, Details> {
        BTreeMap::new()
    }

    fn memory_bytes(&self) -> u64 {
        self.0.memory_bytes()
    }

    fn page_size(&self) -> u64 {
        self.0.page_size()
    }

    fn argv(&self, pid: i64) -> Result<Vec<String>, String> {
        self.0.argv(pid)
    }
}

/// What a long-lived caller adds to [`collect`].
#[derive(Default)]
pub struct Extras<'a> {
    /// An earlier CPU reading (the daemon's tracker's), so Linux need not sleep through the window.
    pub baseline: Option<&'a dyn Fn(std::time::Duration) -> Option<hostload::Baseline>>,
    /// Whose cgroup the report describes; zero is this process's.
    pub cgroup_pid: i64,
    /// Asks the tracker behind `baseline` to read this cgroup directory's `cpu.stat` with every
    /// reading, so a later baseline carries the first reading of the cgroup CPU check's window.
    pub watch_cgroup_cpu: Option<&'a dyn Fn(&str)>,
}

/// Go's `hostload.BuildReport` over `ctx`'s seams (Go's `DefaultReportDeps`).
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Report, Error> {
    collect_with(ctx, opts, &Extras::default())
}

/// [`collect`] for a daemon call: with its tracker's baseline and the caller's cgroup.
pub fn collect_with(ctx: &Ctx, opts: &Options, extras: &Extras<'_>) -> Result<Report, Error> {
    opts.validate().map_err(Error::Invalid)?;
    let os = ctx.os.resolve();
    let host = Host { os, runner: ctx.runner.as_ref(), fs: ctx.fs.as_ref(), cpus: ctx.load.cpus(), cgroup_pid: extras.cgroup_pid };
    if let Some(watch) = extras.watch_cgroup_cpu
        && let Some(src) = host.cgroup_cpu_source()
    {
        watch(&src.stat_dir);
    }
    let source = NoDetails(ctx.processes.as_ref());
    let seams = process::Seams { source: &source, ..ctx.process_seams(os) };
    let procs = || process::collect_all(&seams, &CollectOptions::default());
    let exists = |p: &str| ctx.fs.symlink_metadata(Path::new(p)).is_ok();
    let abs = |p: &str| resolve::abs(p, ctx.load.cwd().as_deref());
    let eval = |p: &str| resolve::eval_symlinks(ctx.fs.as_ref(), p).ok();
    let read_file = |p: &str| ctx.fs.read(Path::new(p)).ok();
    let size = |p: &str| ctx.load.root_size(p);
    let deps = ReportDeps {
        host,
        load: ctx.load.as_ref(),
        procs: &procs,
        exists: Some(&exists),
        clock: ctx.clock.as_ref(),
        tz: &ctx.tz,
        sleeper: Some(ctx.sleeper.as_ref()),
        baseline: extras.baseline,
        abs: Some(&abs),
        eval_symlinks: Some(&eval),
        spotlight: SpotlightProbe::for_host(
            os,
            ctx.runner.as_ref(),
            ctx.clock.as_ref(),
            Box::new(&exists),
            Box::new(read_file),
            Box::new(size),
        ),
    };
    hostload::build_report(opts, &deps).map_err(Error::Measure)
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

const USAGE_HEAD: &str = "Usage: spectra load [flags]\n\nCan this machine take another job, and if not, who is using it?\n\nFlags:\n";
const USAGE_TAIL: &str = "
Exit codes:
  0  admit    load, memory and free disk space are within limits
  3  hold     1-minute load is at or above its limit, available memory is below
             --min-free-gb, free disk space on --path is below --min-free-disk-gb,
             or available memory or free disk space could not be read
  4  backoff  available memory is below --backoff-free-gb or free disk space on
             --path is below --backoff-free-disk-gb
  1  error
  2  usage
";

/// The `load` command.
pub const COMMAND: Command =
    Command::new("load", 220, "Admit, hold or back off a new job from load and memory, with per-worktree attribution", run).interfaces(&[
        Interface::json(
            100,
            "load",
            "spectra.load",
            1,
            &[
                "load",
                "--json",
                "[--top <n>]",
                "[--root <dir>]...",
                "[--max-load-per-cpu <x>]",
                "[--min-free-gb <gib>]",
                "[--backoff-free-gb <gib>]",
                "[--path <dir>]",
                "[--min-free-disk-gb <gib>]",
                "[--backoff-free-disk-gb <gib>]",
                "[--sample <duration>]",
            ],
        ),
    ]);

/// Go's `runLoad`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra load");
    fs.set_usage(Box::new(|fs, out| {
        let _ = out.write_all(USAGE_HEAD.as_bytes());
        fs.print_defaults(out);
        let _ = out.write_all(USAGE_TAIL.as_bytes());
    }));
    let as_json = fs.bool("json", false, "Emit JSON instead of text");
    let def = Options::default();
    let top = fs.int("top", def.top, "Rows per top table");
    let roots = Rc::new(RefCell::new(Vec::new()));
    fs.var(
        "root",
        "Directory holding worktrees; cause is \"roots\" when load leads there (repeatable)",
        Box::new(StringList(Rc::clone(&roots))),
    );
    let max_load = fs.float64("max-load-per-cpu", def.max_load_per_cpu, "Hold when 1-minute load is at or above this times the CPU count");
    let min_free = fs.float64(
        "min-free-gb",
        def.min_free_gb,
        "Hold when available memory is below this many GiB (also held when memory cannot be read)",
    );
    let path = fs.string("path", "", "Directory whose volume's free space is checked and reported (required when a disk threshold is set)");
    let min_free_disk = fs.float64(
        "min-free-disk-gb",
        def.min_free_disk_gb,
        "Hold when the volume of --path has less than this many GiB free (also held when it cannot be read)",
    );
    let backoff_disk =
        fs.float64("backoff-free-disk-gb", def.backoff_free_disk_gb, "Back off when the volume of --path has less than this many GiB free");
    let sample = fs.duration(
        "sample",
        def.sample,
        "Window for per-process CPU on Linux (between two /proc readings) and host CPU on Linux and macOS; 0 disables sampling",
    );
    let backoff = fs.float64("backoff-free-gb", def.backoff_free_gb, "Back off when available memory is below this many GiB");
    let boot_window =
        fs.duration("boot-window", def.boot_window, "Count a simulator or emulator as booted recently when it started within this window");
    let no_daemon = fs.bool("no-daemon", false, "Measure in this process instead of asking the running daemon (also SPECTRA_NO_DAEMON=1)");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let opts = Options {
        top: top.get(),
        roots: roots.borrow().clone(),
        max_load_per_cpu: max_load.get(),
        min_free_gb: min_free.get(),
        backoff_free_gb: backoff.get(),
        path: path.get(),
        min_free_disk_gb: min_free_disk.get(),
        backoff_free_disk_gb: backoff_disk.get(),
        sample: sample.get(),
        boot_window: boot_window.get(),
    };
    if fs.narg() > 0 || opts.validate().is_err() {
        let _ = writeln!(cli.stderr, "spectra load: invalid arguments (see --help)");
        return 2;
    }
    let from_daemon = if no_daemon.get() || cli.no_daemon { None } else { crate::reports::load_via_daemon(cli.ctx, &opts, cli.stderr) };
    let rep = match from_daemon {
        Some(r) => r,
        None => match collect(cli.ctx, &opts) {
            Ok(r) => r,
            Err(e) => {
                let _ = writeln!(cli.stderr, "spectra load: {e}");
                return 1;
            }
        },
    };
    if as_json.get() {
        // Go's json.NewEncoder(stdout) with SetIndent("", "  "), which fails on a NaN or
        // infinity (a flag can set one) where serde_json would write null.
        if let Some(bad) = [rep.load1, rep.load_limit, rep.min_free_gb, rep.backoff_free_gb, rep.min_free_disk_gb, rep.backoff_free_disk_gb]
            .into_iter()
            .chain(rep.host_cpu_pct)
            .find(|v| !v.is_finite())
        {
            let _ = writeln!(cli.stderr, "spectra load: json: unsupported value: {}", hostload::verdict::fmt_f(bad, 0));
            return 1;
        }
        if let Err(e) = (Encoder { indent: true, escape_html: true }).encode(&mut *cli.stdout, &rep) {
            let _ = writeln!(cli.stderr, "spectra load: {e}");
            return 1;
        }
        return rep.exit_code;
    }
    write_text(cli.stdout, &rep);
    rep.exit_code
}

fn mb(kib: i64) -> f64 {
    kib as f64 / 1024.0
}

fn f(v: f64, prec: usize) -> String {
    hostload::verdict::fmt_f(v, prec)
}

/// Go's `writeLoadText`.
pub fn write_text(w: &mut dyn Write, r: &Report) {
    let _ = writeln!(w, "verdict  {}  {}", r.verdict.to_uppercase(), r.reason);
    let _ = writeln!(w, "load     {}  {} CPUs, limit {}", f(r.load1, 2), r.cpus, f(r.load_limit, 2));
    match r.available_gb {
        Some(a) => {
            let _ = writeln!(w, "memory   {} GiB available  min {}, backoff {}", f(a, 1), f(r.min_free_gb, 1), f(r.backoff_free_gb, 1));
        }
        None => {
            let _ = writeln!(w, "memory   unknown  min {}, backoff {}", f(r.min_free_gb, 1), f(r.backoff_free_gb, 1));
        }
    }
    if !r.disk_path.is_empty() {
        match r.disk_free_bytes {
            Some(b) => {
                let _ = writeln!(
                    w,
                    "disk     {} GiB free on {}  min {}, backoff {}",
                    f(gib(b), 1),
                    r.disk_path,
                    f(r.min_free_disk_gb, 1),
                    f(r.backoff_free_disk_gb, 1)
                );
            }
            None => {
                let _ = writeln!(
                    w,
                    "disk     unknown  on {}  min {}, backoff {}",
                    r.disk_path,
                    f(r.min_free_disk_gb, 1),
                    f(r.backoff_free_disk_gb, 1)
                );
            }
        }
    }
    write_cgroup(w, r);
    match r.cpu_basis.as_str() {
        "window" => {
            let _ = writeln!(w, "cpu      measured over a {} ms window", r.cpu_window_ms);
        }
        "recent" => {
            let _ = writeln!(w, "cpu      recent average (ps decaying average)");
        }
        _ => {
            let _ = writeln!(w, "cpu      lifetime average (no recent window)");
        }
    }
    if let Some(p) = r.host_cpu_pct {
        let window = if r.host_cpu_window_ms > 0 { r.host_cpu_window_ms } else { r.cpu_window_ms };
        if window > 0 {
            let _ = writeln!(w, "host-cpu {}% busy over a {} ms window", f(p, 1), window);
        } else {
            let _ = writeln!(w, "host-cpu {}% busy", f(p, 1));
        }
    }
    let _ = writeln!(w, "cause    {}  {}", r.cause.kind, r.cause.detail);
    for n in &r.notes {
        let _ = writeln!(w, "note     {n}");
    }
    write_rows(w, "top-cpu", &r.top_cpu);
    write_rows(w, "top-rss", &r.top_rss);
    for fam in &r.families {
        let _ = writeln!(
            w,
            "family   {:5.1}% cpu  {:7.0} MiB  {:3} procs  {} ({})",
            fam.cpu_pct,
            mb(fam.rss_kib),
            fam.members,
            fam.name,
            fam.kind
        );
    }
    for d in &r.dirs {
        let _ = writeln!(w, "dir      {:5.1}% cpu  {:7.0} MiB  {:3} procs  {}", d.cpu_pct, mb(d.rss_kib), d.procs, d.dir);
    }
    if r.unknown.procs > 0 {
        let u = &r.unknown;
        let _ = writeln!(w, "dir      {:5.1}% cpu  {:7.0} MiB  {:3} procs  {} (cwd unreadable)", u.cpu_pct, mb(u.rss_kib), u.procs, u.dir);
    }
    write_devices(w, &r.devices);
    write_spotlight(w, &r.spotlight);
    let _ = writeln!(w, "elapsed  {} ms", r.elapsed_ms);
}

fn gib(b: u64) -> f64 {
    b as f64 / (1u64 << 30) as f64
}

fn write_cgroup(w: &mut dyn Write, r: &Report) {
    if let Some(cg) = &r.cgroup {
        let _ = writeln!(w, "{}", cgroup_line(cg, r));
    }
    if let Some(c) = &r.cgroup_cpu {
        let _ = writeln!(w, "{}", cgroup_cpu_line(c));
    }
}

/// The cgroup's own CPU check (#1032), on a second `cgroup` line.
fn cgroup_cpu_line(c: &CgroupCpu) -> String {
    let mut line = format!("cgroup   cpu {}", c.verdict.to_uppercase());
    if let Some(p) = c.pressure_some_avg10 {
        line += &format!("  psi cpu {p:.2}%");
    }
    if let Some(t) = c.throttled_ratio {
        line += &format!("  throttled {:.0}% of periods", t * 100.0);
    }
    if let Some(u) = c.usage_ratio {
        line += &format!("  usage {:.0}% of quota", u * 100.0);
    }
    if let Some(q) = c.quota_cpus {
        line += &format!("  quota {q:.2}");
    }
    line
}

fn cgroup_line(cg: &Cgroup, r: &Report) -> String {
    let mut line = format!("cgroup   v{} {}", cg.version, cg.path);
    if let Some(q) = cg.cpu_quota_cpus {
        line += &format!("  cpu quota {q:.2}");
    }
    if let Some(limit) = cg.memory_limit_bytes {
        line += &format!("  memory limit {:.1} GiB", gib(limit));
        if let Some(avail) = cg.memory_available_bytes {
            line += &format!(" ({:.1} available)", gib(avail));
        }
    }
    if let Some(high) = cg.memory_high_bytes {
        line += &format!("  memory high {:.1} GiB", gib(high));
    }
    if let Some(c) = r.effective_cpus {
        line += &format!("  effective {c:.2} CPUs");
    }
    if let Some(a) = r.effective_available_bytes {
        line += &format!("  effective {:.1} GiB available", gib(a));
    }
    if let (Some(c), Some(m)) = (cg.cpu_pressure, cg.memory_pressure) {
        line += &format!("  psi cpu {c:.2}% memory {m:.2}%");
    }
    line
}

/// Go's `time.Duration(seconds) * time.Second`, which wraps on overflow.
fn seconds(s: i64) -> String {
    goconv::format_duration(GoDuration(s.wrapping_mul(1_000_000_000)))
}

pub(crate) fn write_devices(w: &mut dyn Write, d: &hostload::Devices) {
    let _ = writeln!(
        w,
        "devices  {} booted ({} simulators, {} emulators), {} in the last {}",
        d.booted,
        d.simulators,
        d.emulators,
        d.booted_recently,
        seconds(d.boot_window_seconds)
    );
    for dev in &d.list {
        let _ = writeln!(w, "{}", device_line(dev));
    }
    for rd in &d.by_root {
        let _ = writeln!(w, "devices  {}: {} booted, {} recently", rd.root, rd.booted, rd.booted_recently);
    }
}

fn device_line(dev: &Device) -> String {
    let mut line = format!(
        "device   {:<9} {}  pid {}  {:3} procs  {:5.1}% cpu  age {}",
        dev.kind,
        dev.id,
        dev.pid,
        dev.members,
        dev.cpu_pct,
        seconds(dev.age_seconds)
    );
    if dev.recent {
        line += "  recent";
    }
    if !dev.root.is_empty() {
        line += &format!("  root {}", dev.root);
    }
    line
}

fn write_spotlight(w: &mut dyn Write, roots: &[RootSpotlight]) {
    for rs in roots {
        if !rs.unsupported.is_empty() {
            let _ = writeln!(w, "spotlight {}  {}", rs.root, rs.unsupported);
            continue;
        }
        let excl = match rs.excluded {
            None => "unknown",
            Some(true) => "yes",
            Some(false) => "no",
        };
        let vol =
            rs.volume.as_ref().map_or_else(|| "volume unknown".to_string(), |v| format!("volume {} {}", v.mount_point, v.status.as_str()));
        let _ = writeln!(w, "spotlight {}  excluded {excl}  {vol}", rs.root);
        let _ = writeln!(w, "hint     {}", rs.hint);
    }
}

fn write_rows(w: &mut dyn Write, label: &str, rows: &[ProcRow]) {
    for p in rows {
        let _ = writeln!(w, "{:<8} {:6}  {:5.1}% cpu  {:7.0} MiB  {}  {}", label, p.pid, p.cpu_pct, mb(p.rss_kib), p.command, p.dir);
    }
}

#[cfg(test)]
mod tests;

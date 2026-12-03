//! `spectra orphans` (`cmd/spectra/orphans.go`): leftover processes from worktrees and finished
//! jobs, those whose parent is pid 1 and whose working directory is under a root. Nothing is ever
//! killed.

use std::cell::RefCell;
use std::io::{self, Write};
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;

use spectra_base::gojson::{Encoder, GoDuration, GoTime};
use spectra_base::proc::CancelToken;
use spectra_host::classify::{self, Classifier, Input, Role};
use spectra_host::hostload::{Host, resolve};
use spectra_host::orphans::origin::OriginSource;
use spectra_host::orphans::{self, Ancestor, DEFAULT_MIN_AGE, Group, Process, ReportDeps};
use spectra_host::process::{self, CollectOptions, NoDetails};

use crate::api::{Cli, Ctx};
use crate::command::{Command, Interface};
use crate::flags::{FlagSet, Value, goconv};

pub use spectra_host::orphans::{Report, ReportOptions as Options};

const USAGE_HEAD: &str = "Usage: spectra orphans [flags]

Find leftover processes from worktrees and finished jobs: parent is pid 1 and
the working directory is under a root. Nothing is ever killed. PPID 1 also
covers tools that daemonize on purpose and anything started with nohup/disown,
so the list is evidence, not a kill list, and a candidate with descendants may
be the parent of live work. Known daemonize-by-design tools are listed
separately and left out of the exit code and --pids.

Flags:
";

const USAGE_TAIL: &str = "
Exit codes:
  0  no orphans found
  3  non-daemon orphans found
  1  runtime or output error
  2  usage
";

/// Go's `orphans.BuildReport` over `ctx`'s seams (Go's `DefaultReportDeps`). `Err` is what Go
/// prints after `spectra orphans: `.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Report, String> {
    let os = ctx.os.resolve();
    let source = NoDetails(ctx.processes.as_ref());
    let seams = process::Seams { source: &source, ..ctx.process_seams(os) };
    let procs = || process::collect_all(&seams, &CollectOptions::default());
    let host = Host { os, runner: ctx.runner.as_ref(), fs: ctx.fs.as_ref(), cpus: ctx.load.cpus(), cgroup_pid: 0 };
    let cwds = |pids: &[i64]| host.cwds_raw(pids);
    let stat = |p: &str| ctx.fs.symlink_metadata(Path::new(p)).map(|_| ());
    let now = || process::in_zone(&ctx.tz, ctx.clock.now());
    let getwd = || ctx.load.cwd().ok_or_else(|| "getwd: no such file or directory".to_string());
    let abs = |p: &str| resolve::abs(p, ctx.load.cwd().as_deref());
    let eval = |p: &str| resolve::eval_symlinks(ctx.fs.as_ref(), p).ok();
    let classifier = Classifier::new(classify::Options {
        os,
        runner: Arc::clone(&ctx.runner),
        fs: Arc::clone(&ctx.fs),
        store: None,
        workers: 0,
        max_scan_bytes: 0,
        proc_fs: String::new(),
        arch: String::new(),
    });
    // Dead ancestors have no executable to inspect: classify from the recorded name and argv only,
    // which keeps codesign out.
    let roles = |inputs: &[Input]| -> Vec<Role> {
        let (res, _) = classifier.classify(inputs, &|_| Vec::new(), &CancelToken::new());
        res.iter().map(|c| c.role).collect()
    };
    let disabled = spectra_host::orphans::origin::FixedOrigins(OriginSource {
        unavailable: "daemon access is disabled (SPECTRA_NO_DAEMON)".to_string(),
        ..OriginSource::default()
    });
    let origins: &dyn spectra_host::orphans::OriginsSource = if daemon_disabled(ctx) { &disabled } else { ctx.origins.as_ref() };
    let deps = ReportDeps {
        os,
        procs: &procs,
        cwds: &cwds,
        stat: &stat,
        now: &now,
        getwd: &getwd,
        pid: ctx.system.pid(),
        abs: Some(&abs),
        eval_symlinks: Some(&eval),
        origins: Some(origins),
        roles: Some(&roles),
    };
    orphans::build_report(opts, &deps)
}

/// Go's `watchclient.Disabled`: `SPECTRA_NO_DAEMON` is `1` or `true` in any case.
fn daemon_disabled(ctx: &Ctx) -> bool {
    ctx.env.var("SPECTRA_NO_DAEMON").is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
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

/// The `orphans` command.
pub const COMMAND: Command =
    Command::new("orphans", 240, "Find leftover processes (parent pid 1) whose working directory is under a worktree root", run)
        .interfaces(&[Interface::json(
            110,
            "orphans",
            "spectra.orphans",
            1,
            &["orphans", "--json", "[--root <dir>]...", "[--min-age <duration>]"],
        )]);

/// Go's `runOrphans`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let ctx = cli.ctx;
    run_with(cli, args, &|opts| crate::api::orphans(ctx, opts.clone()))
}

/// Go's `runOrphansWithIO`: `build` is the scan over whichever host it is given.
pub fn run_with(cli: &mut Cli<'_>, args: &[String], build: &dyn Fn(&Options) -> Result<Report, String>) -> i32 {
    let mut fs = FlagSet::new("spectra orphans");
    fs.set_usage(Box::new(|fs, out| {
        let _ = out.write_all(USAGE_HEAD.as_bytes());
        fs.print_defaults(out);
        let _ = out.write_all(USAGE_TAIL.as_bytes());
    }));
    let as_json = fs.bool("json", false, "Emit JSON instead of text");
    let min_age = fs.duration("min-age", GoDuration::from_std(DEFAULT_MIN_AGE), "Ignore processes younger than this");
    let show_pids = fs.bool("pids", false, "Print a space-separated pid line for non-daemon candidates (review before use)");
    let no_daemon = fs.bool("no-daemon", false, "Do not ask the running daemon for recorded spawn origins");
    let roots = Rc::new(RefCell::new(Vec::new()));
    fs.var("root", "Directory holding worktrees (repeatable; default: the current directory)", Box::new(StringList(Rc::clone(&roots))));
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() > 0 || min_age.get().0 < 0 {
        let _ = writeln!(cli.stderr, "spectra orphans: invalid arguments (see --help)");
        return 2;
    }
    let opts = Options {
        roots: roots.borrow().clone(),
        min_age: std::time::Duration::from_nanos(u64::try_from(min_age.get().0).unwrap_or(0)),
        no_daemon: no_daemon.get() || cli.no_daemon,
    };
    let rep = match build(&opts) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "spectra orphans: {e}");
            return 1;
        }
    };
    if let Err(e) = write_orphans(cli.stdout, &rep, as_json.get(), show_pids.get(), &cli.ctx.tz) {
        let _ = writeln!(cli.stderr, "spectra orphans: write output: {e}");
        return 1;
    }
    if rep.total > 0 { 3 } else { 0 }
}

/// Go's `errWriter`: latches the first write error so the printers can stay linear.
struct LatchWriter<'a> {
    w: &'a mut dyn Write,
    err: Option<io::Error>,
}

impl Write for LatchWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(e) = &self.err {
            return Err(io::Error::new(e.kind(), e.to_string()));
        }
        match self.w.write(buf) {
            Ok(n) => Ok(n),
            Err(e) => {
                let copy = io::Error::new(e.kind(), e.to_string());
                self.err = Some(e);
                Err(copy)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}

fn write_orphans(w: &mut dyn Write, rep: &Report, as_json: bool, show_pids: bool, tz: &jiff::tz::TimeZone) -> io::Result<()> {
    if as_json {
        return Encoder { indent: true, escape_html: true }.encode(w, rep).map_err(io::Error::other);
    }
    let mut ew = LatchWriter { w, err: None };
    for g in &rep.groups {
        write_group(&mut ew, g, tz);
    }
    write_daemons(&mut ew, &rep.groups, tz);
    let _ = write!(ew, "{} candidate processes", rep.total);
    if rep.daemon_total > 0 {
        let _ = write!(ew, ", {} probably intentional", rep.daemon_total);
    }
    if rep.skipped > 0 {
        let _ = write!(ew, ", {} skipped (cwd unreadable)", rep.skipped);
    }
    let _ = writeln!(ew);
    for l in &rep.limitations {
        let _ = writeln!(ew, "note: {l}");
    }
    let pids = rep.pids();
    if show_pids && !pids.is_empty() {
        let strs: Vec<String> = pids.iter().map(i64::to_string).collect();
        let _ = writeln!(ew, "pids: {}", strs.join(" "));
    }
    ew.err.map_or(Ok(()), Err)
}

fn write_group(ew: &mut dyn Write, g: &Group, tz: &jiff::tz::TimeZone) {
    let rows: Vec<&Process> = g.processes.iter().filter(|p| !p.daemon_by_design).collect();
    if rows.is_empty() {
        return;
    }
    let removed = if g.worktree_removed { "  [worktree removed]" } else { "" };
    let _ = writeln!(
        ew,
        "{}{removed}  (root {})  {} processes  {:.0} MB incl. descendants",
        g.worktree,
        g.root,
        rows.len(),
        g.rss_kib as f64 / 1024.0
    );
    for p in rows {
        write_row(ew, p, tz);
    }
}

fn write_daemons(ew: &mut dyn Write, groups: &[Group], tz: &jiff::tz::TimeZone) {
    let mut header = false;
    for g in groups {
        for p in g.processes.iter().filter(|p| p.daemon_by_design) {
            if !header {
                let _ = writeln!(ew, "Probably intentional (daemonize by design):");
                header = true;
            }
            write_row(ew, p, tz);
        }
    }
}

const COMMAND_MAX: usize = 120;

/// Go's `truncateCommand`: at most 120 runes, the last an ellipsis when cut.
fn truncate_command(s: &str) -> String {
    if s.chars().count() <= COMMAND_MAX {
        return s.to_string();
    }
    let head: String = s.chars().take(COMMAND_MAX - 1).collect();
    format!("{head}\u{2026}")
}

fn age(secs: i64) -> String {
    goconv::format_duration(GoDuration(secs.wrapping_mul(1_000_000_000)))
}

fn write_row(ew: &mut dyn Write, p: &Process, tz: &jiff::tz::TimeZone) {
    let flag = if p.cwd_missing {
        "  [cwd missing]"
    } else if p.cwd_unreadable {
        "  [cwd unreadable]"
    } else {
        ""
    };
    let _ = writeln!(
        ew,
        "  {:6}  {:<10}  {:>8}  {:7.0} MB  {:5.1}% cpu  {}  {}  +{} descendants, {:.0} MB{flag}",
        p.pid,
        p.user,
        age(p.age_seconds),
        p.rss_kib as f64 / 1024.0,
        p.cpu_pct,
        truncate_command(&p.command_line),
        p.cwd,
        p.descendants,
        p.subtree_rss_kib as f64 / 1024.0,
    );
    let Some(o) = p.origin.as_ref().filter(|o| o.known) else { return };
    let Some(parent) = o.parent.as_ref() else { return };
    let _ = write!(ew, "          origin: {}", describe(parent, tz));
    if let Some(s) = o.session.as_ref().filter(|s| s.depth != parent.depth && o.agent.as_ref().is_none_or(|a| a.depth != s.depth)) {
        let _ = write!(ew, "; session: {}", describe(s, tz));
    }
    if let Some(a) = o.agent.as_ref().filter(|a| a.depth != parent.depth) {
        let _ = write!(ew, "; agent: {}", describe(a, tz));
    }
    let _ = writeln!(ew);
}

/// Go's `describeAncestor`.
fn describe(a: &Ancestor, tz: &jiff::tz::TimeZone) -> String {
    let cmd = if a.command_line.is_empty() { &a.command } else { &a.command_line };
    let mut s = format!("{} (pid {}", truncate_command(cmd), a.pid);
    if !a.role.is_empty() {
        s += &format!(", {}", a.role);
    }
    if a.alive {
        s += ", alive";
    } else if let Some(at) = &a.exited_at {
        s += &format!(", exited by {}", local_date_time(at, tz));
    }
    s += ")";
    if !a.cwd.is_empty() {
        s += &format!(" in {}", a.cwd);
    }
    s
}

/// Go's `t.Local().Format("2006-01-02 15:04:05")`, with `tz` as the local zone.
fn local_date_time(t: &GoTime, tz: &jiff::tz::TimeZone) -> String {
    let dt = tz.to_offset(t.instant).to_datetime(t.instant);
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute(), dt.second())
}

#[cfg(test)]
mod tests;

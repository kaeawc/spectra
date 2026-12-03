//! `spectra fswatch <path>` (`cmd/spectra/fswatch.go`): watches a directory tree by polling and
//! reports which files and directories keep changing, naming the processes that hold the
//! busiest files open when the watch ends. The poll loop runs on the context's clock and sleeper
//! and stops early on Ctrl-C, still printing the summary.

use std::io::Write;
use std::time::Duration;

use spectra_base::gojson::{Encoder, GoDuration, GoTime};
use spectra_host::fswatch::{self, Config, DEFAULT_MAX_ENTRIES, Event, FsTree, Holder, LIMITATIONS, Observer, Quiet, Tree, WatchResult};
use spectra_host::hostload::resolve;
use spectra_host::owner::{self, Deadline, Finder, TargetKind};
use spectra_host::pressure::gopath;
use spectra_host::process::CollectOptions;

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;

/// What `spectra fswatch` watches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    pub root: String,
    pub interval: GoDuration,
    pub duration: GoDuration,
    pub top: usize,
    pub max_entries: i64,
    /// Total time for naming holders of the busiest files; zero disables the lookup.
    pub holders_timeout: GoDuration,
}

/// Names the processes holding a path, by a deadline: the holders and whether the answer may
/// miss some (Go's `fswatchDeps.holders`).
pub type HolderLookup<'a> = &'a dyn Fn(&str, jiff::Timestamp) -> Result<(Vec<Holder>, bool), String>;

/// The seams a watch reads through (Go's `fswatchDeps`).
pub struct Hooks<'a> {
    pub tree: &'a dyn Tree,
    pub holders: HolderLookup<'a>,
    pub ctx: &'a Ctx,
}

/// Go's `fswatchHolders`: `owner`'s path lookup over `ctx`'s seams.
pub fn find_holders(ctx: &Ctx, path: &str, end: jiff::Timestamp) -> Result<(Vec<Holder>, bool), String> {
    let os = ctx.os.resolve();
    let seams = ctx.process_seams(os);
    let procs = || spectra_host::process::collect_all(&seams, &CollectOptions::default());
    let eval = |p: &str| resolve::eval_symlinks(ctx.fs.as_ref(), p);
    let euid = ctx.system.euid();
    let finder = Finder {
        os,
        runner: ctx.runner.as_ref(),
        fs: ctx.fs.as_ref(),
        proc_fs: "",
        is_root: euid == 0,
        uid: euid,
        self_pid: ctx.system.pid(),
        exclude_pid: 0,
        eval_symlinks: &eval,
        procs: &procs,
        deadline: Some(Deadline { clock: ctx.clock.as_ref(), end }),
    };
    let abs = resolve::abs(path, ctx.load.cwd().as_deref()).ok_or_else(|| format!("resolve {path}: working directory unknown"))?;
    let target = owner::Target { kind: TargetKind::Path, raw: path.to_string(), path: abs, ..owner::Target::default() };
    let res = finder.find(&target).map_err(|e| format!("owner lookup: {e}"))?;
    let hs = res
        .holders
        .iter()
        .map(|h| Holder { pid: h.pid, command: h.command.clone(), mode: format!("{} {}", h.hold, h.mode).trim().to_string() })
        .collect();
    Ok((hs, res.incomplete))
}

/// Go's `fswatch.Run` and `attributeHolders` over `hooks`, sending events and warnings to `obs`.
pub fn watch(hooks: &Hooks<'_>, opts: &Options, obs: &mut dyn Observer) -> Result<WatchResult, fswatch::TakeError> {
    let ctx = hooks.ctx;
    let interrupted = || ctx.interrupt.raised();
    // Go's select on the timer and the context: a wait already cancelled ends at once.
    let sleep = |d: GoDuration| {
        if interrupted() {
            return Err(());
        }
        ctx.sleeper.sleep(Duration::from_nanos(u64::try_from(d.0).unwrap_or(0)));
        if interrupted() { Err(()) } else { Ok(()) }
    };
    let cfg = Config {
        root: opts.root.clone(),
        interval: opts.interval,
        duration: opts.duration,
        top: opts.top,
        max_entries: opts.max_entries,
        tree: hooks.tree,
        clock: ctx.clock.as_ref(),
        tz: &ctx.tz,
        sleep: &sleep,
        interrupted: &interrupted,
    };
    let mut res = fswatch::run(&cfg, obs)?;
    if opts.holders_timeout.0 > 0 {
        attribute_holders(ctx, &mut res, hooks.holders, opts.holders_timeout);
    }
    Ok(res)
}

/// The most busiest files that get a holder lookup; each one costs a full owner scan.
const MAX_HOLDER_FILES: usize = 5;

/// Go's `attributeHolders`: holders for the busiest files that are still regular files, within
/// one overall timeout. Anything short of a complete answer sets `holders_incomplete`, so a
/// missing holder is never read as "nobody has it open".
fn attribute_holders(ctx: &Ctx, res: &mut WatchResult, lookup: HolderLookup<'_>, timeout: GoDuration) {
    let end = ctx.clock.now() + Duration::from_nanos(u64::try_from(timeout.0).unwrap_or(0));
    let done = || {
        if ctx.interrupt.raised() { Some("context canceled") } else { (ctx.clock.now() >= end).then_some("context deadline exceeded") }
    };
    let summary = &mut res.summary;
    for (i, f) in summary.busiest_files.iter_mut().enumerate() {
        if !f.exists || i >= MAX_HOLDER_FILES {
            continue;
        }
        if let Some(why) = done() {
            summary.holders_incomplete = true;
            f.holder_error = format!("holder lookup skipped: {why}");
            continue;
        }
        let r = lookup(&f.path, end);
        if let Some(why) = done() {
            // The lookup outlived the timeout; Go stops waiting for it.
            summary.holders_incomplete = true;
            f.holder_error = format!("holder lookup timed out: {why}");
            continue;
        }
        match r {
            Err(e) => {
                summary.holders_incomplete = true;
                f.holder_error = e;
            }
            Ok((hs, incomplete)) => {
                summary.holders_incomplete |= incomplete;
                f.holders = hs;
            }
        }
    }
}

/// What [`crate::fswatch::collect`] runs: the real tree and owner lookups, no streaming.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<WatchResult, fswatch::TakeError> {
    let tree = FsTree(ctx.fs.as_ref());
    let holders = |p: &str, end| find_holders(ctx, p, end);
    watch(&Hooks { tree: &tree, holders: &holders, ctx }, opts, &mut Quiet)
}

const USAGE: &str =
    "usage: spectra fswatch <path> [--duration 30s] [--interval 1s] [--top 10] [--max-entries N] [--holders-timeout 10s] [--json]";

/// The `fswatch` command.
pub const COMMAND: Command =
    Command::new("fswatch", 150, "Watch a directory tree by polling and report which files and directories keep changing", run);

/// Go's `runFswatch`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    cli.ctx.interrupt.catch();
    let ctx = cli.ctx;
    let tree = FsTree(ctx.fs.as_ref());
    let holders = |p: &str, end| find_holders(ctx, p, end);
    run_with(cli, args, &Hooks { tree: &tree, holders: &holders, ctx })
}

/// Go's `fswatchRoot`: the cleaned argument, unless it would traverse somewhere other than the
/// real target (as `link/..` does when `link` is a symlink); then the properly resolved root.
pub fn fswatch_root(ctx: &Ctx, arg: &str) -> String {
    let clean = gopath::clean(arg);
    let Ok(resolved) = fswatch::resolve_root(ctx.fs.as_ref(), ctx.load.cwd().as_deref(), arg) else { return clean };
    match resolve::eval_symlinks(ctx.fs.as_ref(), &clean) {
        Ok(lex) if lex == resolved => clean,
        _ => resolved,
    }
}

/// Go's `errWriter` behind the streamed lines: the first write error is kept and later writes
/// are skipped.
struct Latch<'a> {
    w: &'a mut dyn Write,
    err: Option<String>,
    stream: bool,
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

impl Observer for Latch<'_> {
    fn event(&mut self, e: &Event) {
        if self.stream {
            self.write(&format!("{}\n", format_event(e)));
        }
    }

    fn warning(&mut self, msg: &str) {
        if self.stream {
            self.write(&format!("warning: {msg}\n"));
        }
    }
}

/// Go's `runFswatchWithIO`.
pub fn run_with(cli: &mut Cli<'_>, args: &[String], hooks: &Hooks<'_>) -> i32 {
    let mut fs = FlagSet::new("spectra fswatch");
    fs.set_usage(Box::new(|fs, out| {
        let _ = write!(
            out,
            "{USAGE}\n\nWatch a directory tree by polling and report what keeps changing.\nNote: {}.\n\n",
            LIMITATIONS[..2].join("; ")
        );
        fs.print_defaults(out);
    }));
    let duration = fs.duration("duration", GoDuration(30_000_000_000), "How long to watch (Ctrl-C stops early)");
    let interval = fs.duration("interval", GoDuration(1_000_000_000), "Polling interval");
    let top = fs.int("top", 10, "Show the top N busiest files and directories");
    let max_entries = fs.int("max-entries", DEFAULT_MAX_ENTRIES, "Maximum tracked entries before the tree is reported as truncated");
    let holders_timeout = fs.duration(
        "holders-timeout",
        GoDuration(10_000_000_000),
        "Total time allowed for naming holders of the busiest files (0 disables holder lookup)",
    );
    let as_json = fs.bool("json", false, "Emit one JSON object at the end instead of streaming text");

    // Flags before or after the single path argument.
    let mut paths = Vec::new();
    let mut rest = args.to_vec();
    loop {
        if fs.parse(&rest, cli.stderr).is_err() {
            return 2;
        }
        if fs.narg() == 0 {
            break;
        }
        paths.push(fs.arg(0).to_string());
        rest = fs.args()[1..].to_vec();
    }
    let (duration, interval, top, max_entries, holders_timeout) =
        (duration.get(), interval.get(), top.get(), max_entries.get(), holders_timeout.get());
    if paths.len() != 1 || duration.0 <= 0 || interval.0 <= 0 || top < 1 || max_entries < 1 || holders_timeout.0 < 0 {
        let _ = writeln!(
            cli.stderr,
            "fswatch: exactly one <path> is required; --duration, --interval, --top and --max-entries must be positive and --holders-timeout must not be negative\n{USAGE}"
        );
        return 2;
    }
    if interval.0 > duration.0 {
        let _ = writeln!(cli.stderr, "fswatch: --interval must not exceed --duration");
        return 2;
    }
    let opts = Options {
        root: fswatch_root(hooks.ctx, &paths[0]),
        interval,
        duration,
        top: usize::try_from(top).unwrap_or(usize::MAX),
        max_entries,
        holders_timeout,
    };
    let as_json = as_json.get();
    let mut out = Latch { w: &mut *cli.stdout, err: None, stream: !as_json };
    let res = watch(hooks, &opts, &mut out);
    let res = match res {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "fswatch: {e}");
            return 1;
        }
    };
    if as_json {
        match (Encoder { indent: true, escape_html: true }).encode_to_vec(&res) {
            Ok(b) => out.write(&String::from_utf8_lossy(&b)),
            Err(e) => out.err = Some(e.to_string()),
        }
    } else {
        out.write(&format_summary(&res));
    }
    if let Some(e) = out.err {
        let _ = writeln!(cli.stderr, "fswatch: write output: {e}");
        return 1;
    }
    0
}

/// Go's `e.Time.Format("15:04:05.000")`.
fn clock_time(t: &GoTime) -> String {
    let dt = t.offset.to_datetime(t.instant);
    format!("{:02}:{:02}:{:02}.{:03}", dt.hour(), dt.minute(), dt.second(), dt.subsec_nanosecond() / 1_000_000)
}

/// Go's `formatFswatchEvent`.
pub fn format_event(e: &Event) -> String {
    format!("{}  {:<8} {:<7} {:>10} B  {}", clock_time(&e.time), e.kind, e.entry_kind, e.size, e.path)
}

/// Go's `printFswatchSummary`.
pub fn format_summary(r: &WatchResult) -> String {
    use std::fmt::Write as _;
    let s = &r.summary;
    let mut b = String::new();
    let _ = writeln!(
        b,
        "\nSummary: {} events ({} created, {} modified, {} removed) under {} over {}ms ({} polls, interval {}ms, {} entries tracked)",
        s.total_events,
        s.counts.created,
        s.counts.modified,
        s.counts.removed,
        r.root,
        r.duration_ms,
        r.polls,
        r.interval_ms,
        s.tracked_entries
    );
    if !r.ended_reason.is_empty() {
        let _ = writeln!(b, "WATCH ENDED EARLY: {}", r.ended_reason);
    }
    if r.polls_failed > 0 {
        let _ = writeln!(b, "{} polls failed to read the root and were skipped", r.polls_failed);
    }
    if !s.truncation_note.is_empty() {
        let _ = writeln!(b, "TRUNCATED: {}", s.truncation_note);
    }
    if s.events_dropped > 0 {
        let _ = writeln!(b, "{} events were counted but not retained in the event list", s.events_dropped);
    }
    if !s.busiest_files.is_empty() {
        let _ = writeln!(b, "Busiest files (top {} of {}):", s.busiest_files.len(), s.distinct_files);
        for f in &s.busiest_files {
            let _ = writeln!(b, "  {:5}  {}", f.events, f.path);
            for h in &f.holders {
                let _ = writeln!(b, "         held by pid {} {} ({})", h.pid, h.command, h.mode);
            }
            if !f.holder_error.is_empty() {
                let _ = writeln!(b, "         holders unavailable: {}", f.holder_error);
            }
        }
    }
    if s.holders_incomplete {
        b.push_str(
            "Holders may be incomplete (not root, lookup timed out or was skipped); an empty list does not mean nobody has the file open\n",
        );
    }
    if !s.busiest_dirs.is_empty() {
        let _ = writeln!(b, "Busiest directories (top {} of {}):", s.busiest_dirs.len(), s.distinct_dirs);
        for d in &s.busiest_dirs {
            let _ = writeln!(b, "  {:5}  {}", d.events, d.path);
        }
    }
    b.push_str("Limitations:\n");
    for l in &r.limits {
        let _ = writeln!(b, "  - {l}");
    }
    b
}

#[cfg(test)]
mod tests;

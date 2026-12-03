//! `spectra crash` (`cmd/spectra/crash.go`, `crash_list.go`, `crash_signatures.go`,
//! `crash_oom.go`): the post-mortem readiness audit, `.ips` decoding (`inspect`, `resource`) and
//! the DiagnosticReports sweeps (`list`, `signatures`, `oom`), through
//! `spectra_macos::crashreport`, `crashquery` and `crashready`. Reports, binaries and dSYMs are
//! read through `ctx.fs`; `sysctl`, `defaults`, `atos` and `mdfind` run through `ctx.runner`.
//! `crash state` needs the snapshot store, which is not ported yet.

use std::io::{self, Write};
use std::path::Path;

use serde::Serialize;
use spectra_base::hostos::{Kind, Unsupported};
use spectra_macos::crashquery::{self, ListResult, OomKill, OomResult, Signature, SignaturesResult, Summary};
use spectra_macos::crashready::{self, AppDebug, LiveHost};
use spectra_macos::crashreport::{self, Report, SourceLineOptions};
use spectra_macos::detect::{self, Deps, gopath};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::{FlagSet, goconv};
use crate::process::truncate;
use crate::web::encode_json;

pub mod state;

const SUBCOMMANDS: &str = "readiness, inspect, resource, list, signatures, state, oom";

/// What [`crate::api::crash_list`], [`crate::api::crash_signatures`] and
/// [`crate::api::crash_oom`] sweep.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SweepOptions {
    /// A directory of `.ips` reports (walked with `Retired/` and dotfiles).
    pub dir: String,
    /// At most this many rows; all when `<= 0`.
    pub limit: i64,
}

/// What [`crate::api::crash_inspect`] decodes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InspectOptions {
    pub path: String,
    /// Resolve frames to `file:line` with atos and dSYMs (macOS).
    pub source_lines: bool,
}

/// Why [`crate::api::crash_readiness`] has no report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadinessError {
    /// The audit reads macOS-only state.
    Unsupported(Unsupported),
    /// The app could not be inspected: Go's `inspect <path>: <err>`.
    Inspect(String),
}

/// The DiagnosticReports directory for `ctx` (Go's `defaultDiagnosticReportsDir`): empty off
/// macOS or without `$HOME`.
pub fn default_dir(ctx: &Ctx, os: Kind) -> String {
    crashquery::default_dir(os, &ctx.env.var("HOME").unwrap_or_default())
}

/// The source-line resolver's seams over `ctx` (Go's `defaultSourceLineOptions`).
pub fn source_line_options(ctx: &Ctx) -> SourceLineOptions<'_> {
    SourceLineOptions {
        os: ctx.os,
        runner: ctx.runner.as_ref(),
        fs: ctx.fs.as_ref(),
        home: ctx.env.var("HOME").unwrap_or_default(),
        timeout: std::time::Duration::ZERO,
    }
}

/// The `.ips` files under a directory, read through `ctx.fs`, walked and swept only while the
/// call's token (if any) is not cancelled.
struct CtxSource<'a> {
    ctx: &'a Ctx,
    dir: String,
}

impl crashquery::Source for CtxSource<'_> {
    fn list(&self) -> Result<Vec<String>, String> {
        let files = crashquery::find_ips_files_until(self.ctx.fs.as_ref(), &self.dir, &|| canceled(self.ctx));
        if canceled(self.ctx) { Err("context canceled".to_string()) } else { Ok(files) }
    }

    fn read(&self, path: &str) -> std::io::Result<Vec<u8>> {
        self.ctx.fs.read(Path::new(path))
    }

    fn canceled(&self) -> bool {
        canceled(self.ctx)
    }
}

/// Whether the daemon call `ctx` belongs to has been cancelled (its deadline passed or its client
/// went away).
fn canceled(ctx: &Ctx) -> bool {
    ctx.cancel.as_ref().is_some_and(|t| t.is_cancelled())
}

fn source<'a>(ctx: &'a Ctx, dir: &str) -> CtxSource<'a> {
    CtxSource { ctx, dir: dir.to_string() }
}

/// Go's `crashquery.List` over `opts.dir`.
pub fn collect_list(ctx: &Ctx, opts: &SweepOptions) -> Result<ListResult, String> {
    crashquery::list(&source(ctx, &opts.dir), opts.limit)
}

/// Go's `crashquery.Signatures` over `opts.dir`.
pub fn collect_signatures(ctx: &Ctx, opts: &SweepOptions) -> Result<SignaturesResult, String> {
    crashquery::signatures(&source(ctx, &opts.dir), opts.limit)
}

/// Go's `crashquery.OOM` over `opts.dir`.
pub fn collect_oom(ctx: &Ctx, opts: &SweepOptions) -> Result<OomResult, String> {
    crashquery::oom(&source(ctx, &opts.dir), opts.limit)
}

/// Go's `crashquery.Inspect`: the decoded report, source lines when asked, and each image checked
/// against the binary on disk.
pub fn collect_inspect(ctx: &Ctx, opts: &InspectOptions) -> Result<Report, String> {
    let stop = || canceled(ctx);
    let iopts = crashquery::InspectOptions {
        fs: ctx.fs.as_ref(),
        source_lines: opts.source_lines,
        source: source_line_options(ctx),
        canceled: &stop,
    };
    crashquery::inspect(&opts.path, &iopts)
}

/// Go's `crashquery.Load` of one report.
pub fn load(ctx: &Ctx, path: &str) -> Result<Report, String> {
    crashquery::load(path, &|p| ctx.fs.read(Path::new(p)))
}

/// Go's `runCrashReadiness` after its flags: the audit of this machine and, with `app`, that
/// bundle (inspected as `spectra inspect` does).
pub fn collect_readiness(ctx: &Ctx, app: &str) -> Result<crashready::Report, ReadinessError> {
    let os = ctx.os.resolve();
    if os != Kind::Darwin {
        return Err(ReadinessError::Unsupported(Unsupported::new("crash-readiness audit", os)));
    }
    let mut debug = None;
    if !app.is_empty() {
        let deps = Deps { fs: ctx.fs.as_ref(), runner: ctx.runner.as_ref(), env: ctx.env.as_ref(), tz: &ctx.tz, now: ctx.clock.now() };
        let opts = detect::Options { scan_network: false, assess_gatekeeper: false, os: Kind::Darwin };
        let res = detect::detect_with(app, &opts, &deps).map_err(|e| ReadinessError::Inspect(format!("inspect {app}: {e}")))?;
        let base = gopath::base(&res.path);
        debug = Some(AppDebug {
            name: base.strip_suffix(".app").unwrap_or(&base).to_string(),
            hardened_runtime: res.hardened_runtime,
            get_task_allow: res.entitlements.iter().any(|e| e == "get-task-allow"),
        });
    }
    let host = LiveHost { runner: ctx.runner.as_ref(), fs: ctx.fs.as_ref(), limit: std::sync::Arc::clone(&ctx.core_limit) };
    Ok(crashready::evaluate(&host, debug.as_ref()))
}

/// The `crash` command.
pub const COMMAND: Command = Command::new("crash", 600, "Audit post-mortem readiness (can this machine produce a debuggable crash?)", run);

/// Go's `runCrashWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let (sub, rest) = match args.first() {
        Some(a) if !a.starts_with('-') => (a.as_str(), &args[1..]),
        _ => ("", args),
    };
    match sub {
        "" | "readiness" => run_readiness(cli, rest),
        "inspect" => run_inspect(cli, rest),
        "resource" => run_resource(cli, rest),
        "list" => run_list(cli, rest),
        "signatures" => run_signatures(cli, rest),
        "oom" => run_oom(cli, rest),
        "state" => state::run(cli, rest),
        other => {
            let _ = writeln!(cli.stderr, "unknown crash subcommand {} (want: {SUBCOMMANDS})", goconv::quote(other));
            2
        }
    }
}

/// A flag set whose usage is `lines`, one per line (Go's custom `fs.Usage`).
fn flag_set(name: &str, lines: &'static [&'static str]) -> FlagSet {
    let mut fs = FlagSet::new(name);
    fs.set_usage(Box::new(move |_, out| {
        for l in lines {
            let _ = writeln!(out, "{l}");
        }
    }));
    fs
}

/// Parses `args` and requires `want` positional arguments; `Err` is the exit code.
fn parse(cli: &mut Cli<'_>, fs: &mut FlagSet, args: &[String], want: usize) -> Result<(), i32> {
    if fs.parse(args, cli.stderr).is_err() {
        return Err(2);
    }
    if fs.narg() != want {
        fs.usage(cli.stderr);
        return Err(2);
    }
    Ok(())
}

fn run_resource(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = flag_set(
        "crash resource",
        &[
            "usage: spectra crash resource [--json] <report.ips>",
            "Decode an EXC_RESOURCE / watchdog resource-limit kill (CPU, wakeups, I/O, memory).",
        ],
    );
    let as_json = fs.bool("json", false, "output JSON");
    if let Err(code) = parse(cli, &mut fs, args, 1) {
        return code;
    }
    let report = match crate::api::crash_resource(cli.ctx, fs.arg(0)) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        return encode_json(cli, &report);
    }
    let _ = write_resource(cli.stdout, &report);
    0
}

fn or_dash(s: &str) -> &str {
    if s.is_empty() { "-" } else { s }
}

/// Go's `renderCrashResource`.
pub fn write_resource(w: &mut dyn Write, r: &Report) -> io::Result<()> {
    let Some(res) = &r.resource else {
        write!(w, "{} is not a resource-limit kill", r.process)?;
        if !r.exception.is_empty() {
            write!(w, " (exception {})", r.exception)?;
        }
        writeln!(w, ".")?;
        return writeln!(w, "Use `spectra crash inspect` for a full decode.");
    };
    writeln!(w, "{} — resource-limit kill: {}", r.process, res.flavor)?;
    writeln!(w, "  {}", res.explanation)?;
    if !res.limit.is_empty() || !res.observed.is_empty() || !res.window.is_empty() {
        writeln!(w, "  limit={}  observed={}  window={}", or_dash(&res.limit), or_dash(&res.observed), or_dash(&res.window))?;
    }
    if !res.detail.is_empty() {
        writeln!(w, "  detail: {}", res.detail)?;
    }
    for t in r.threads.iter().filter(|t| t.triggered) {
        write!(w, "\noffending thread {}", t.index)?;
        if !t.queue.is_empty() {
            write!(w, " ({})", t.queue)?;
        }
        writeln!(w)?;
        for (i, f) in t.frames.iter().enumerate() {
            writeln!(w, "  {i:>2}  {f}")?;
        }
    }
    Ok(())
}

fn run_inspect(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = flag_set(
        "crash inspect",
        &[
            "usage: spectra crash inspect [--json] [--all] [--source-lines] <report.ips>",
            "Decode a macOS .ips crash report into a readable summary.",
        ],
    );
    let as_json = fs.bool("json", false, "output JSON");
    let all = fs.bool("all", false, "show every thread (default: the faulting thread only)");
    let source_lines = fs.bool("source-lines", false, "resolve frames to source file:line with atos and dSYMs (macOS)");
    if let Err(code) = parse(cli, &mut fs, args, 1) {
        return code;
    }
    let path = fs.arg(0).to_string();
    if as_json.get() {
        return match crate::api::crash_inspect(cli.ctx, InspectOptions { path, source_lines: source_lines.get() }) {
            Ok(r) => encode_json(cli, &r),
            Err(e) => {
                let _ = writeln!(cli.stderr, "{e}");
                1
            }
        };
    }
    let mut report = match load(cli.ctx, &path) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if source_lines.get() {
        report.resolve_source_lines(&source_line_options(cli.ctx));
    }
    if let Some(u) = &report.source_lines_unsupported {
        let _ = writeln!(cli.stderr, "spectra crash inspect: --source-lines skipped: {}", u.message);
    }
    let _ = write_report(cli.stdout, &report, all.get());
    0
}

/// Go's `renderCrashReport`.
pub fn write_report(w: &mut dyn Write, r: &Report, all_threads: bool) -> io::Result<()> {
    write!(w, "{}", r.process)?;
    if !r.version.is_empty() {
        write!(w, " {}", r.version)?;
    }
    writeln!(w, "  [{}]", r.kind)?;
    if !r.os_version.is_empty() {
        writeln!(w, "  os:        {}", r.os_version)?;
    }
    if !r.time.is_empty() {
        writeln!(w, "  time:      {}", r.time)?;
    }
    if !r.exception.is_empty() {
        write!(w, "  exception: {}", r.exception)?;
        if !r.exception_detail.is_empty() {
            write!(w, " — {}", r.exception_detail)?;
        }
        writeln!(w)?;
    }
    if !r.termination.is_empty() {
        writeln!(w, "  reason:    {}", r.termination)?;
    }
    if !r.codes.is_empty() {
        writeln!(w, "  codes:     {}", r.codes)?;
    }
    for t in r.threads.iter().filter(|t| all_threads || t.triggered) {
        let mut label = format!("Thread {}", t.index);
        if !t.queue.is_empty() {
            label.push_str(&format!(" ({})", t.queue));
        }
        if t.triggered {
            label.push_str("  <-- crashed");
        }
        writeln!(w, "\n{label}")?;
        for (i, f) in t.frames.iter().enumerate() {
            writeln!(w, "  {i:>2}  {f}{}", frame_source(t, i))?;
        }
    }
    if !all_threads && r.threads.len() > 1 {
        writeln!(w, "\n({} threads total; pass --all to show them)", r.threads.len())?;
    }
    Ok(())
}

/// Go's `frameSource`: `  at file:line[:col]` once `--source-lines` resolved a path that exists.
pub fn frame_source(t: &crashreport::Thread, i: usize) -> String {
    let Some(d) = t.frame_details.get(i) else { return String::new() };
    if d.file.is_empty() || d.line == 0 {
        return String::new();
    }
    if d.column > 0 { format!("  at {}:{}:{}", d.file, d.line, d.column) } else { format!("  at {}:{}", d.file, d.line) }
}

const READINESS_ELSEWHERE: &str = "crash inspect/resource/state and --dir reports still work";

fn run_readiness(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = flag_set(
        "crash readiness",
        &[
            "usage: spectra crash readiness [--json] [/path/to/App.app]",
            "Audit whether this machine (and optionally one app) can produce a debuggable crash.",
        ],
    );
    let as_json = fs.bool("json", false, "output JSON");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let app = if fs.narg() > 0 { fs.arg(0).to_string() } else { String::new() };
    let report = match crate::api::crash_readiness(cli.ctx, &app) {
        Ok(r) => r,
        Err(ReadinessError::Unsupported(u)) => {
            return crate::unsupported::report(cli, "crash readiness", &u, READINESS_ELSEWHERE, as_json.get());
        }
        Err(ReadinessError::Inspect(e)) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        return encode_json(cli, &report);
    }
    let _ = write_readiness(cli.stdout, &report);
    0
}

/// Go's `crashStatusLabel`.
pub fn status_label(s: &str) -> &'static str {
    match s {
        crashready::STATUS_CRITICAL => "CRIT",
        crashready::STATUS_WARN => "warn",
        _ => "ok",
    }
}

/// Go's `renderCrashReadiness`.
pub fn write_readiness(w: &mut dyn Write, r: &crashready::Report) -> io::Result<()> {
    let mut header = "Post-mortem readiness".to_string();
    if !r.app.is_empty() {
        header.push_str(&format!(" — {}", r.app));
    }
    writeln!(w, "{header}")?;
    // Go's len counts bytes, so the em dash rules three.
    writeln!(w, "{}", "-".repeat(header.len()))?;
    for c in &r.checks {
        writeln!(w, "[{:<4}] {}", status_label(c.status), c.name)?;
        writeln!(w, "        {}", c.detail)?;
        if !c.fix.is_empty() {
            writeln!(w, "        fix: {}", c.fix)?;
        }
    }
    let (warn, crit) = r.counts();
    let verdict = if crit > 0 {
        "NOT ready: a crash here may leave nothing debuggable"
    } else {
        "ready: a crash here should leave debuggable evidence"
    };
    writeln!(w, "\n{verdict} ({warn} warning(s), {crit} critical)")
}

/// Go's `requireCrashDir`: reports, and returns false, when no reports directory is known.
fn require_dir(cli: &mut Cli<'_>, cmd: &str, dir: &str) -> bool {
    if !dir.is_empty() {
        return true;
    }
    if cli.os != Kind::Darwin {
        let u = Unsupported::new(crashquery::REPORTS_FEATURE, cli.os);
        let _ = writeln!(cli.stderr, "spectra {cmd}: {u}; pass --dir with a directory of .ips reports");
    } else {
        let _ = writeln!(cli.stderr, "spectra {cmd}: cannot resolve the home directory; pass --dir");
    }
    false
}

/// The flags `list`, `signatures` and `oom` share; `Err` is the exit code.
fn sweep_flags(
    cli: &mut Cli<'_>,
    args: &[String],
    cmd: &str,
    limit_usage: &str,
    usage: &'static [&'static str],
) -> Result<(bool, SweepOptions), i32> {
    let mut fs = flag_set(cmd, usage);
    let as_json = fs.bool("json", false, "output JSON");
    let limit = fs.int("limit", crashquery::DEFAULT_LIMIT, limit_usage);
    let dir = fs.string("dir", &default_dir(cli.ctx, cli.os), "DiagnosticReports directory");
    parse(cli, &mut fs, args, 0)?;
    if !require_dir(cli, cmd, &dir.get()) {
        return Err(1);
    }
    Ok((as_json.get(), SweepOptions { dir: dir.get(), limit: limit.get() }))
}

fn sweep_failed(cli: &mut Cli<'_>, e: &str) -> i32 {
    let _ = writeln!(cli.stderr, "{e}");
    1
}

fn run_list(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let usage = &[
        "usage: spectra crash list [--json] [--limit N] [--dir <path>]",
        "List the .ips crash reports macOS has collected, newest first.",
    ];
    let (as_json, opts) = match sweep_flags(cli, args, "crash list", "maximum reports to show", usage) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let res = match crate::api::crash_list(cli.ctx, opts) {
        Ok(r) => r,
        Err(e) => return sweep_failed(cli, &e),
    };
    if as_json {
        return encode_json(cli, &res.summaries);
    }
    let _ = write_list(cli.stdout, &res.summaries, res.total, res.skipped);
    0
}

/// Go's `renderCrashList`.
pub fn write_list(w: &mut dyn Write, summaries: &[Summary], total: usize, skipped: usize) -> io::Result<()> {
    if total == 0 {
        return writeln!(w, "No crash reports found ({skipped} skipped).");
    }
    write!(w, "Crash reports ({} shown of {total}", summaries.len())?;
    if skipped > 0 {
        write!(w, ", {skipped} skipped")?;
    }
    writeln!(w, "):")?;
    for s in summaries {
        let when = if s.at.is_zero() { s.time.clone() } else { s.at.format_minute() };
        writeln!(w, "  {when:<16}  {:<28} {:<8} {}", truncate(&s.process, 28), s.kind, s.exception)?;
        let detail = list_detail(s);
        if !detail.is_empty() {
            writeln!(w, "      {detail}")?;
        }
    }
    Ok(())
}

/// Go's `crashListDetail`: the incident id and the source file.
fn list_detail(s: &Summary) -> String {
    let mut detail = String::new();
    if !s.incident.is_empty() {
        detail = format!("incident {}", s.incident);
    }
    if !s.file.is_empty() {
        if !detail.is_empty() {
            detail.push_str(" · ");
        }
        detail.push_str(&s.file);
    }
    detail
}

fn run_signatures(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let usage = &[
        "usage: spectra crash signatures [--json] [--limit N] [--dir <path>]",
        "Group crash reports into recurring signatures, ranked by occurrence.",
    ];
    let (as_json, opts) = match sweep_flags(cli, args, "crash signatures", "maximum signatures to show", usage) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let res = match crate::api::crash_signatures(cli.ctx, opts) {
        Ok(r) => r,
        Err(e) => return sweep_failed(cli, &e),
    };
    if as_json {
        return encode_json(cli, &res.signatures);
    }
    let _ = write_signatures(cli.stdout, &res.signatures, res.total);
    0
}

fn short_when(at: &crashquery::ipstime::IpsTime, raw: &str) -> String {
    if at.is_zero() { raw.to_string() } else { at.format_minute() }
}

/// Go's `renderCrashSignatures`.
pub fn write_signatures(w: &mut dyn Write, sigs: &[Signature], total: usize) -> io::Result<()> {
    if sigs.is_empty() {
        return writeln!(w, "No crash reports found.");
    }
    writeln!(w, "Crash signatures ({} distinct, {total} report(s)):", sigs.len())?;
    for s in sigs {
        writeln!(w, "  [{}×] {}  {}  {}", s.count, s.process, s.exception, s.top_frame)?;
        let mut detail = String::new();
        if !s.first.is_empty() {
            detail = format!("first {} · last {}", short_when(&s.first_at, &s.first), short_when(&s.last_at, &s.last));
        }
        if !s.sample.is_empty() {
            if !detail.is_empty() {
                detail.push_str(" · ");
            }
            detail.push_str(&format!("e.g. {}", s.sample));
        }
        if !detail.is_empty() {
            writeln!(w, "        {detail}")?;
        }
    }
    Ok(())
}

/// The `--json` value of `crash oom`: Go's nil slice, `null`, when there are no kills.
pub(crate) struct Kills<'a>(pub(crate) &'a [OomKill]);

impl Serialize for Kills<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        spectra_macos::crashreport::null_if_empty(self.0, s)
    }
}

fn run_oom(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let usage = &[
        "usage: spectra crash oom [--json] [--limit N] [--dir <path>]",
        "List memory / OOM terminations (EXC_RESOURCE memory limits and jetsam kills).",
    ];
    let (as_json, opts) = match sweep_flags(cli, args, "crash oom", "maximum kills to show", usage) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let res = match crate::api::crash_oom(cli.ctx, opts) {
        Ok(r) => r,
        Err(e) => return sweep_failed(cli, &e),
    };
    if as_json {
        return encode_json(cli, &Kills(&res.kills));
    }
    let _ = write_oom(cli.stdout, &res.kills, res.total);
    0
}

/// Go's `renderOOM`.
pub fn write_oom(w: &mut dyn Write, kills: &[OomKill], total: usize) -> io::Result<()> {
    if kills.is_empty() {
        return writeln!(w, "No memory/OOM kills among {total} report(s).");
    }
    writeln!(w, "Memory / OOM kills ({} of {total} report(s)):", kills.len())?;
    for k in kills {
        let when = if k.at.is_zero() { k.time.clone() } else { k.at.format_minute() };
        writeln!(w, "  {when:<16}  {:<24} {}{}", truncate(&k.process, 24), k.reason, oom_limit_note(k))?;
        if !k.file.is_empty() {
            writeln!(w, "        {}", k.file)?;
        }
    }
    Ok(())
}

fn oom_limit_note(k: &OomKill) -> String {
    if k.limit.is_empty() && k.observed.is_empty() {
        return String::new();
    }
    format!(" (limit {}, observed {})", or_dash(&k.limit), or_dash(&k.observed))
}

#[cfg(test)]
mod tests;

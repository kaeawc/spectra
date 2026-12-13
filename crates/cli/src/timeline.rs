//! `spectra timeline` (`cmd/spectra/timeline.go`, with Go's `timeline.HostSources`): process
//! starts, unified-log errors and installs merged into one chronological incident view. With
//! `--from`, `--until`, `--source` or `--bucket` it reads an absolute range instead, adding the
//! stored alerts, snapshots, crash reports and host metrics ([`window`]).

pub mod window;

use spectra_base::gojson::{Encoder, GoDuration, GoTime};
use spectra_base::hostos::Kind;
use spectra_host::classify::is_kernel_thread;
use spectra_host::process::{self, CollectOptions};
use spectra_macos::logquery;
use spectra_macos::updates;
use spectra_store::timeline::{self, InstallSource, LogSource, ProcessStartSource, Source, Timeline};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;

/// What [`crate::timeline::collect`] reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// The window reaching back from now; positive.
    pub since: GoDuration,
}

impl Default for Options {
    fn default() -> Options {
        Options { since: GoDuration(3_600_000_000_000) }
    }
}

/// What [`crate::timeline::collect`] reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub timeline: Timeline,
    /// One `source: error` per source that failed; the others still count.
    pub errors: Vec<String>,
    /// Why some sources were left out (off macOS), or empty.
    pub note: String,
}

/// The production sources for `kind` (Go's `timeline.HostSources`), and the note about what was
/// left out. Process starts work everywhere; log errors come from the unified log on macOS and
/// the systemd journal on Linux; install history is macOS only.
pub fn host_sources<'a>(ctx: &'a Ctx, kind: Kind) -> (Vec<Box<dyn Source + 'a>>, String) {
    let os = kind.resolve();
    let mut sources = vec![process_source(ctx, os)];
    if !matches!(os, Kind::Darwin | Kind::Linux) {
        let note = format!("unified-log errors and install history are macOS-only; showing process starts only ({os})");
        return (sources, note);
    }
    sources.push(log_source(ctx, os));
    if os == Kind::Linux {
        return (sources, format!("install history is macOS-only; showing process starts and journal errors ({os})"));
    }
    sources.push(install_source(ctx, os));
    (sources, String::new())
}

/// Process starts from the process table.
pub(crate) fn process_source(ctx: &Ctx, os: Kind) -> Box<dyn Source + '_> {
    Box::new(ProcessStartSource { procs: move || user_processes(ctx, os) })
}

/// Log errors from the unified log (macOS) or the systemd journal (Linux).
pub(crate) fn log_source(ctx: &Ctx, os: Kind) -> Box<dyn Source + '_> {
    Box::new(LogSource {
        run: move |q: &logquery::Query| {
            let q = logquery::Query { os, ..q.clone() };
            match logquery::run(ctx.runner.as_ref(), ctx.clock.as_ref(), &q) {
                Ok(res) => Ok(res.entries.unwrap_or_default()),
                Err(e) => Err(crate::logs::error_text(&e).0),
            }
        },
        now: move || ctx.clock.now(),
    })
}

/// Installs from macOS install history.
pub(crate) fn install_source(ctx: &Ctx, os: Kind) -> Box<dyn Source + '_> {
    Box::new(InstallSource {
        fetch: move || {
            let now = ctx.clock.now();
            let collected = GoTime { instant: now, offset: ctx.tz.to_offset(now) };
            updates::collect(os, ctx.runner.as_ref(), collected).map(|h| h.entries.unwrap_or_default())
        },
    })
}

/// The process table without Linux kernel threads, which all "start" at boot and say nothing
/// about an incident.
fn user_processes(ctx: &Ctx, os: Kind) -> Vec<process::Info> {
    let mut procs = process::collect_all(&ctx.process_seams(os), &CollectOptions::default());
    if os == Kind::Linux {
        procs.retain(|p| !is_kernel_thread(&p.executable_path, p.pid, p.ppid, &p.full_command_line));
    }
    procs
}

/// Go's `timeline.Report` over `sources`.
pub fn collect_with(ctx: &Ctx, opts: &Options, sources: &[&dyn Source]) -> Report {
    let (timeline, errors) = timeline::report(opts.since, ctx.clock.now(), sources);
    Report { timeline, errors, note: String::new() }
}

/// The events of the last `opts.since` from the production sources.
pub fn collect(ctx: &Ctx, opts: &Options) -> Report {
    let (sources, note) = host_sources(ctx, ctx.os);
    let refs: Vec<&dyn Source> = sources.iter().map(|s| s.as_ref()).collect();
    Report { note, ..collect_with(ctx, opts, &refs) }
}

/// The `timeline` command.
pub const COMMAND: Command =
    Command::new("timeline", 540, "Chronological incident timeline: process starts, unified-log errors, and installs", run);

/// Go's `runTimeline`: the note about omitted sources comes before anything else, even a flag
/// error.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let (sources, note) = host_sources(cli.ctx, cli.ctx.os);
    if !note.is_empty() {
        let _ = writeln!(cli.stderr, "timeline: {note}");
    }
    let refs: Vec<&dyn Source> = sources.iter().map(|s| s.as_ref()).collect();
    run_with(cli, args, &refs)
}

/// Go's `runTimelineWithIO`; a range flag reads [`window`]'s sources instead of `sources`.
pub fn run_with(cli: &mut Cli<'_>, args: &[String], sources: &[&dyn Source]) -> i32 {
    let mut fs = FlagSet::new("spectra timeline");
    let since = fs.duration("since", Options::default().since, "Only show events within this window (e.g. 30m, 2h)");
    let as_json = fs.bool("json", false, "Emit JSON instead of a text timeline");
    let range = window::Flags::define(&mut fs);
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if range.any_set(&fs) {
        if fs.narg() != 0 {
            let _ = writeln!(
                cli.stderr,
                "usage: spectra timeline [--from <rfc3339>] [--until <rfc3339>] [--source a,b] [--bucket <dur>] [--json]"
            );
            return 2;
        }
        return window::run(cli, &fs, since.get(), &range, as_json.get());
    }
    if since.get().0 <= 0 {
        let _ = writeln!(cli.stderr, "timeline: --since must be positive");
        return 2;
    }
    if fs.narg() != 0 {
        let _ = writeln!(cli.stderr, "usage: spectra timeline [--since <dur>] [--json]");
        return 2;
    }
    let report = collect_with(cli.ctx, &Options { since: since.get() }, sources);
    for e in &report.errors {
        let _ = writeln!(cli.stderr, "timeline: {e}");
    }
    if as_json.get() {
        if let Err(e) = (Encoder { indent: true, escape_html: true }).encode(&mut *cli.stdout, &report.timeline) {
            let _ = writeln!(cli.stderr, "timeline: write output: {e}");
            return 1;
        }
        return 0;
    }
    if let Err(e) = report.timeline.render(cli.stdout, &cli.ctx.tz) {
        let _ = writeln!(cli.stderr, "timeline: write output: {e}");
        return 1;
    }
    0
}

#[cfg(test)]
mod tests;

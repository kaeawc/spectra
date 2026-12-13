//! `spectra timeline --from <t> --until <t> [--source a,b] [--bucket <d>]`: the timeline over an
//! absolute range, with the stored sources the `--since` timeline does not read (daemon alerts,
//! snapshots, crash reports, host metrics) and one entry per source saying how it did.

use std::cell::OnceCell;
use std::rc::Rc;

use serde::Deserialize;
use spectra_base::gojson::{Encoder, GoDuration, GoTime};
use spectra_base::hostos::Kind;
use spectra_base::proc::CancelToken;
use spectra_daemon::daemoninventory::TimelineRange;
use spectra_host::artifact::{self, JsonStore, Reads, Store as _};
use spectra_macos::crashquery;
use spectra_store::store::{self, Db};
use spectra_store::timeline::window::{
    self, Agg, AlertSource, ArtifactSource, CrashSource, Metric, MetricScan, MetricSource, Report, SnapshotSource, Unavailable, Window,
};
use spectra_store::timeline::{Source, Timeline};

use crate::api::{Cli, Ctx};
use crate::flags::{FlagSet, Handle};

/// Every source name `--source` takes, in the order a report lists them.
pub const SOURCES: &[&str] = &["process", "log", "update", "alert", "snapshot", "crash", "metric", "artifact"];

/// The most alerts read: `alerts.list`'s own limit.
pub const ALERT_CAP: i64 = 2000;
/// The most snapshots read, newest first, from the window.
pub const SNAPSHOT_CAP: i64 = 100;
/// The most recorded artifacts read, newest first, from the window.
pub const ARTIFACT_CAP: i64 = 1000;

/// The range flags; setting any of them turns the command into a range read.
pub struct Flags {
    from: Handle<String>,
    until: Handle<String>,
    source: Handle<String>,
    bucket: Handle<GoDuration>,
}

impl Flags {
    pub fn define(fs: &mut FlagSet) -> Flags {
        Flags {
            from: fs.string("from", "", "Start of an absolute range (RFC3339); defaults to --until minus --since"),
            until: fs.string("until", "", "End of an absolute range (RFC3339); defaults to now"),
            source: fs.string(
                "source",
                "",
                "Comma-separated sources for a range read: process, log, update, alert, snapshot, crash, metric, artifact",
            ),
            bucket: fs.duration("bucket", GoDuration(0), "Metric bucket width for a range read; defaults to about 300 points"),
        }
    }

    /// Whether any range flag was given.
    pub fn any_set(&self, fs: &FlagSet) -> bool {
        is_set(fs, &["bucket", "from", "source", "until"])
    }
}

fn is_set(fs: &FlagSet, names: &[&str]) -> bool {
    let mut set = false;
    fs.visit(|f| set |= names.contains(&f.name.as_str()));
    set
}

/// What a range read covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    pub from: GoTime,
    pub until: GoTime,
    /// Zero picks [`window::default_bucket`].
    pub bucket: GoDuration,
    /// The sources asked for; empty is every one this OS has.
    pub sources: Vec<String>,
}

impl Options {
    /// The range from `from` and `until` text (`until` empty is now, `from` empty is `since`
    /// before `until`), checked.
    pub fn parse(ctx: &Ctx, from: &str, until: &str, since: GoDuration, bucket: GoDuration, sources: &str) -> Result<Options, String> {
        let time = |s: &str, name: &str| {
            (!s.is_empty()).then(|| GoTime::parse_rfc3339(s).map_err(|_| format!("--{name} must be an RFC3339 time"))).transpose()
        };
        let sources = sources.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect();
        Options::build(ctx, time(from, "from")?, time(until, "until")?, since, bucket, sources)
    }

    /// The range a daemon `timeline.report` call names, checked as the flags are.
    pub fn from_range(ctx: &Ctx, r: &TimelineRange) -> Result<Options, String> {
        Options::build(ctx, r.from, r.until, r.since, r.bucket, r.sources.clone())
    }

    fn build(
        ctx: &Ctx,
        from: Option<GoTime>,
        until: Option<GoTime>,
        since: GoDuration,
        bucket: GoDuration,
        sources: Vec<String>,
    ) -> Result<Options, String> {
        let until = until.unwrap_or_else(|| {
            let now = ctx.clock.now();
            GoTime { instant: now, offset: ctx.tz.to_offset(now) }
        });
        let from = match from {
            Some(from) => from,
            None if since.0 <= 0 => return Err("--since must be positive".into()),
            None => {
                let instant = until.instant.checked_sub(jiff::SignedDuration::from_nanos(since.0)).unwrap_or(jiff::Timestamp::MIN);
                GoTime { instant, offset: until.offset }
            }
        };
        if from.instant >= until.instant {
            return Err("--from must be before --until".into());
        }
        if bucket.0 < 0 {
            return Err("--bucket must be positive".into());
        }
        if let Some(bad) = sources.iter().find(|s| !SOURCES.contains(&s.as_str())) {
            return Err(format!("unknown source {} (want {})", spectra_host::goerr::quote(bad), SOURCES.join(", ")));
        }
        Ok(Options { from, until, bucket, sources })
    }

    fn window(&self) -> Window {
        let bucket = if self.bucket.0 > 0 { self.bucket } else { window::default_bucket(self.from.instant, self.until.instant) };
        Window { from: self.from, until: self.until, bucket }
    }
}

/// The daemon's database, opened on first use and shared by the stored sources. No database yet
/// is no history, not an error; a range read never creates one.
struct Stored<'a> {
    ctx: &'a Ctx,
    db: OnceCell<Result<Option<Db>, String>>,
    /// Stops a metric scan when the caller goes away.
    cancel: CancelToken,
}

impl Stored<'_> {
    fn with<T>(&self, empty: T, f: impl FnOnce(&Db) -> Result<T, String>) -> Result<T, String> {
        let db = self.db.get_or_init(|| {
            // The daemon keeps alerts and host samples where `SPECTRA_WATCH_DB` says, if set.
            let path = match self.ctx.env.var("SPECTRA_WATCH_DB") {
                Some(p) if !p.is_empty() => std::path::PathBuf::from(p),
                _ => store::default_path(self.ctx.env.as_ref()).map_err(|e| format!("resolve store path: {e}"))?,
            };
            let disk = self.ctx.local.path(&path);
            if !disk.exists() {
                return Ok(None);
            }
            Db::open(&disk).map(Some).map_err(|e| format!("open store {}: {e}", path.display()))
        });
        match db {
            Ok(Some(db)) => f(db),
            Ok(None) => Ok(empty),
            Err(e) => Err(e.clone()),
        }
    }
}

/// The fields of a stored host-watch sample the metric series use.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Reading {
    load1: f64,
    memory_pressure: String,
    swap_used_mb: f64,
    mem_free_pct: f64,
    host_cpu_pct: Option<f64>,
}

impl Reading {
    fn metrics(&self) -> Vec<Metric> {
        let mut out = vec![
            Metric { name: "load1", value: self.load1, agg: Agg::Mean },
            Metric { name: "mem_free_pct", value: self.mem_free_pct, agg: Agg::Mean },
            Metric { name: "swap_used_mb", value: self.swap_used_mb, agg: Agg::Mean },
        ];
        let level = match self.memory_pressure.as_str() {
            "normal" => Some(0.0),
            "warn" => Some(1.0),
            "critical" => Some(2.0),
            _ => None,
        };
        out.extend(level.map(|value| Metric { name: "memory_pressure", value, agg: Agg::Max }));
        out.extend(self.host_cpu_pct.map(|value| Metric { name: "cpu_percent", value, agg: Agg::Mean }));
        out
    }
}

/// Visits every stored sample in `w`; one that does not decode is skipped. Once `cancel` is set
/// the scan stops and fails with `context canceled`.
fn scan_metrics(db: &Db, w: &Window, visit: &mut MetricScan<'_>, cancel: &CancelToken) -> Result<(), String> {
    db.scan_host_samples(w.from, w.until, &mut |at, json| {
        if cancel.is_cancelled() {
            return false;
        }
        if let Ok(r) = serde_json::from_slice::<Reading>(json) {
            visit(at.instant, &r.metrics());
        }
        true
    })
    .map_err(|e| e.to_string())?;
    if cancel.is_cancelled() { Err("context canceled".into()) } else { Ok(()) }
}

/// The sources `wanted` names, or every one `kind` has when it names none. A source asked for
/// by name that this OS lacks reports why instead of being left out. A stored scan stops once
/// `cancel` is set.
pub fn sources<'a>(ctx: &'a Ctx, kind: Kind, wanted: &[String], cancel: &CancelToken) -> Vec<Box<dyn Source + 'a>> {
    let os = kind.resolve();
    let stored = Rc::new(Stored { ctx, db: OnceCell::new(), cancel: cancel.clone() });
    let names: Vec<&str> = if wanted.is_empty() {
        SOURCES.iter().copied().filter(|n| supported(n, os)).collect()
    } else {
        SOURCES.iter().copied().filter(|n| wanted.iter().any(|w| w == n)).collect()
    };
    names.into_iter().map(|n| source(ctx, os, n, &stored)).collect()
}

/// Whether `os` has the source named `name` (the store-backed ones are everywhere).
fn supported(name: &str, os: Kind) -> bool {
    match name {
        "log" => matches!(os, Kind::Darwin | Kind::Linux),
        "update" | "crash" => os == Kind::Darwin,
        _ => true,
    }
}

fn source<'a>(ctx: &'a Ctx, os: Kind, name: &'static str, stored: &Rc<Stored<'a>>) -> Box<dyn Source + 'a> {
    if !supported(name, os) {
        let what = if name == "log" { "log errors are macOS and Linux only" } else { "this source is macOS-only" };
        return Box::new(Unavailable { name, why: format!("{what} ({os})") });
    }
    match name {
        "process" => super::process_source(ctx, os),
        "log" => super::log_source(ctx, os),
        "update" => super::install_source(ctx, os),
        "alert" => {
            let s = Rc::clone(stored);
            Box::new(AlertSource {
                fetch: move |w: &Window| {
                    s.with(Vec::new(), |db| db.list_alerts_between(w.from, w.until, ALERT_CAP).map_err(|e| e.to_string()))
                },
                cap: ALERT_CAP,
            })
        }
        "snapshot" => {
            let s = Rc::clone(stored);
            Box::new(SnapshotSource {
                fetch: move |w: &Window| {
                    s.with(Vec::new(), |db| db.list_snapshots_between(w.from, w.until, SNAPSHOT_CAP as usize).map_err(|e| e.to_string()))
                },
                cap: SNAPSHOT_CAP,
            })
        }
        "metric" => {
            let s = Rc::clone(stored);
            Box::new(MetricSource {
                scan: move |w: &Window, visit: &mut MetricScan<'_>| s.with((), |db| scan_metrics(db, w, visit, &s.cancel)),
            })
        }
        "crash" => {
            let cancel = stored.cancel.clone();
            Box::new(CrashSource {
                fetch: move || {
                    let dir = crate::crash::default_dir(ctx, os);
                    // A missing directory is no history; one that cannot be read is an error.
                    match ctx.fs.read_dir(std::path::Path::new(&dir)) {
                        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                            return Err(spectra_host::goerr::path_error("open", &dir, &e));
                        }
                        _ => {}
                    }
                    let canceled = || cancel.is_cancelled();
                    let files = crashquery::find_ips_files_until(ctx.fs.as_ref(), &dir, &canceled);
                    if canceled() {
                        return Err("context canceled".into());
                    }
                    Ok(crashquery::sweep_until(&files, &|p| ctx.fs.read(std::path::Path::new(p)), &canceled)?.0)
                },
            })
        }
        "artifact" => Box::new(ArtifactSource { fetch: move || artifact_records(ctx), cap: ARTIFACT_CAP }),
        _ => Box::new(Unavailable { name, why: format!("unknown source {name}") }),
    }
}

/// Every record in the artifact manifest (`~/.spectra/artifacts.json`). No `$HOME` or no
/// manifest yet is no history; a range read never writes one.
fn artifact_records(ctx: &Ctx) -> Result<Vec<artifact::Record>, String> {
    let Ok(path) = artifact::default_manifest_path(ctx.env.as_ref()) else {
        return Ok(Vec::new());
    };
    JsonStore::new(path, Reads::Fs(ctx.fs.as_ref()), ctx.artifacts.as_ref()).list()
}

/// The range read over `sources`.
pub fn collect_with(opts: &Options, sources: &[&dyn Source], cancel: &CancelToken) -> Report {
    window::report(&opts.window(), sources, cancel)
}

/// The range read over the sources `opts` names.
pub fn collect(ctx: &Ctx, opts: &Options, cancel: &CancelToken) -> Report {
    let built = sources(ctx, ctx.os, &opts.sources, cancel);
    let refs: Vec<&dyn Source> = built.iter().map(|s| s.as_ref()).collect();
    collect_with(opts, &refs, cancel)
}

/// The command once a range flag is set.
pub fn run(cli: &mut Cli<'_>, fs: &FlagSet, since: GoDuration, flags: &Flags, as_json: bool) -> i32 {
    if is_set(fs, &["since"]) && !flags.from.get().is_empty() {
        let _ = writeln!(cli.stderr, "timeline: --since and --from cannot be combined");
        return 2;
    }
    let opts = match Options::parse(cli.ctx, &flags.from.get(), &flags.until.get(), since, flags.bucket.get(), &flags.source.get()) {
        Ok(o) => o,
        Err(e) => {
            let _ = writeln!(cli.stderr, "timeline: {e}");
            return 2;
        }
    };
    let report = collect(cli.ctx, &opts, &CancelToken::new());
    write_report(cli, &report, as_json)
}

/// Prints `report`: failures and caps to stderr, then the JSON or the text timeline.
pub fn write_report(cli: &mut Cli<'_>, report: &Report, as_json: bool) -> i32 {
    for e in report.errors() {
        let _ = writeln!(cli.stderr, "timeline: {e}");
    }
    for s in report.sources.iter().filter(|s| s.truncated) {
        let _ = writeln!(cli.stderr, "timeline: {}: stopped at its cap of {}", s.source, s.cap);
    }
    let written = if as_json {
        (Encoder { indent: true, escape_html: true }).encode(&mut *cli.stdout, report).map_err(|e| e.to_string())
    } else {
        Timeline { events: report.events.clone() }.render(cli.stdout, &cli.ctx.tz).map_err(|e| e.to_string())
    };
    if let Err(e) = written {
        let _ = writeln!(cli.stderr, "timeline: write output: {e}");
        return 1;
    }
    0
}

#[cfg(test)]
mod tests;

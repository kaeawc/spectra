//! `spectra anomalies` (`cmd/spectra/anomalies.go`): processes whose latest RSS deviates from
//! their rolling baseline, over the 1-minute aggregates the daemon stored.

use std::collections::BTreeMap;
use std::io::{self, Write};

use spectra_base::gojson::Encoder;
use spectra_host::process::{self, CollectOptions};
use spectra_store::anomaly::{self, Finding, Point, Series};
use spectra_store::store::{Db, ProcessMetricRow};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;

/// How many of the newest aggregates the command reads (Go's `GetAllProcessMetrics` limit).
const METRIC_ROWS: i64 = 20_000;

/// What [`crate::anomalies::collect`] reads (the flags of `spectra anomalies`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Options {
    /// The z-score threshold; positive.
    pub z: f64,
    /// Baseline points required before a process is flagged; at least 2.
    pub min_samples: i64,
}

impl Default for Options {
    fn default() -> Options {
        Options { z: 3.0, min_samples: 5 }
    }
}

/// What [`crate::anomalies::collect`] reports.
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    /// Sorted by descending absolute z-score.
    pub findings: Vec<Finding>,
    /// The command of every process running now, by pid.
    pub names: BTreeMap<i64, String>,
}

/// Why the analysis did not run, and the exit code Go gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub message: String,
    pub code: i32,
}

fn fail(code: i32, message: impl Into<String>) -> Error {
    Error { message: message.into(), code }
}

/// Where the metrics come from (Go's `metricsLoader`).
pub type MetricsLoader<'a> = dyn Fn() -> Result<Vec<ProcessMetricRow>, String> + 'a;

/// Where the running processes' names come from (Go's `nameResolver`).
pub type NameResolver<'a> = dyn Fn() -> BTreeMap<i64, String> + 'a;

/// Go's `defaultMetricsLoader`: the newest aggregates in `~/.spectra/spectra.db`.
pub fn load_metrics(ctx: &Ctx) -> Result<Vec<ProcessMetricRow>, String> {
    let path = spectra_store::store::default_path(ctx.env.as_ref()).map_err(|e| format!("resolve store path: {e}"))?;
    let db = Db::open(&ctx.local.path(&path)).map_err(|e| format!("open store {}: {e}", path.display()))?;
    db.get_all_process_metrics(METRIC_ROWS).map_err(|e| format!("query process metrics: {e}"))
}

/// Go's `defaultNameResolver`.
pub fn resolve_names(ctx: &Ctx) -> BTreeMap<i64, String> {
    let seams = ctx.process_seams(ctx.os.resolve());
    process::collect_all(&seams, &CollectOptions::default()).into_iter().map(|p| (p.pid, p.command)).collect()
}

/// Go's `buildRSSSeries`: one series per pid, keyed by the pid.
pub fn build_rss_series(rows: &[ProcessMetricRow]) -> Vec<Series> {
    let mut by_pid: BTreeMap<i64, Vec<Point>> = BTreeMap::new();
    for r in rows {
        by_pid.entry(r.pid).or_default().push(Point { value: r.avg_rss_kib as f64, at: r.minute_at });
    }
    by_pid.into_iter().map(|(pid, points)| Series { key: pid.to_string(), points }).collect()
}

/// Validates `opts`, then runs the analysis over `load` (Go's `runAnomaliesWithIO` without the
/// printing). Go resolves the process names whether or not they are printed.
pub fn collect_with(opts: &Options, load: &MetricsLoader<'_>, names: &NameResolver<'_>) -> Result<Report, Error> {
    if opts.z <= 0.0 || opts.z.is_nan() {
        return Err(fail(2, "-z must be a positive number"));
    }
    if opts.min_samples < 2 {
        return Err(fail(2, "--min-samples must be >= 2 (a baseline needs at least two points for variance)"));
    }
    let rows = load().map_err(|e| fail(1, format!("load metrics: {e}")))?;
    if rows.is_empty() {
        return Err(fail(1, "no process metrics stored \u{2014} process anomaly analysis is unavailable in the local-only core"));
    }
    let findings = anomaly::detect(&build_rss_series(&rows), opts.min_samples, opts.z);
    Ok(Report { findings, names: names() })
}

/// Runs `opts` against the local store and the running processes.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Report, Error> {
    collect_with(opts, &|| load_metrics(ctx), &|| resolve_names(ctx))
}

/// The `anomalies` command.
pub const COMMAND: Command = Command::new("anomalies", 340, "Flag processes deviating from their rolling RSS baseline", run);

/// Go's `runAnomalies`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let ctx = cli.ctx;
    run_with(cli, args, &|| load_metrics(ctx), &|| resolve_names(ctx))
}

/// Go's `runAnomaliesWithIO`.
pub fn run_with(cli: &mut Cli<'_>, args: &[String], load: &MetricsLoader<'_>, names: &NameResolver<'_>) -> i32 {
    let mut fs = FlagSet::new("anomalies");
    let as_json = fs.bool("json", false, "output JSON");
    let z = fs.float64("z", 3.0, "z-score threshold");
    let min_samples = fs.int("min-samples", 5, "baseline points required before flagging");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let opts = Options { z: z.get(), min_samples: min_samples.get() };
    let report = match collect_with(&opts, load, names) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{}", e.message);
            return e.code;
        }
    };
    if as_json.get() {
        // Go's nil slice when nothing is flagged.
        let findings = (!report.findings.is_empty()).then_some(&report.findings);
        if let Err(e) = (Encoder { indent: true, escape_html: true }).encode(&mut *cli.stdout, &findings) {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
        return 0;
    }
    let _ = write_text(cli.stdout, &report.findings, &report.names);
    0
}

/// Go's `renderAnomalies`.
pub fn write_text(w: &mut dyn Write, findings: &[Finding], names: &BTreeMap<i64, String>) -> io::Result<()> {
    if findings.is_empty() {
        return writeln!(w, "No process RSS anomalies vs their rolling baselines.");
    }
    writeln!(w, "Process RSS anomalies vs rolling baseline ({}):", findings.len())?;
    for f in findings {
        writeln!(
            w,
            "  {} RSS {} is {:+.1}\u{3c3} vs baseline (~{}, {} samples)",
            label(&f.key, names),
            mib_from_kib(f.latest),
            f.z,
            mib_from_kib(f.mean),
            f.samples
        )?;
    }
    Ok(())
}

/// Go's `anomalyLabel`.
fn label(key: &str, names: &BTreeMap<i64, String>) -> String {
    let Ok(pid) = key.parse::<i64>() else { return key.to_string() };
    match names.get(&pid) {
        Some(name) if !name.is_empty() => format!("pid {pid} ({name})"),
        _ => format!("pid {pid} (exited)"),
    }
}

/// Go's `mibFromKiB`: whole megabytes, or gigabytes with a decimal from 1024 MB up.
fn mib_from_kib(kib: f64) -> String {
    let mb = kib / 1024.0;
    if mb >= 1024.0 { format!("{:.1} GiB", mb / 1024.0) } else { format!("{mb:.0} MiB") }
}

#[cfg(test)]
mod tests;

//! `spectra crash state` (`cmd/spectra/crash_state.go`): what the machine was doing around a
//! crash, from the stored snapshot nearest the report's timestamp.

use std::io::{self, Write};
use std::path::Path;

use serde::Serialize;
use spectra_base::gojson::GoDuration;
use spectra_host::process::Info as ProcessInfo;
use spectra_macos::crashquery::ipstime::{self, IpsTime};
use spectra_macos::crashreport::{self, Report};
use spectra_store::snapshot::Snapshot;
use spectra_store::store::{Db, SnapshotRow};

use crate::api::{Cli, Ctx};
use crate::flags::{FlagSet, goconv};
use crate::process::truncate;

/// What `crash state` reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// The `.ips` report.
    pub path: String,
    /// `--host`: "" means the only stored host.
    pub host: String,
    /// `--window`: the furthest a usable snapshot may be from the crash.
    pub window: GoDuration,
}

/// The nearest snapshot and the crash it is matched to.
#[derive(Clone, Debug, PartialEq)]
pub struct State {
    pub report: Report,
    pub crash_at: IpsTime,
    pub hostname: String,
    pub row: SnapshotRow,
    /// Snapshot time minus crash time.
    pub delta: GoDuration,
    pub snapshot: Snapshot,
}

/// `crash state --json` (Go's `crashStateOutput`).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Output {
    pub process: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub exception: String,
    pub crash_time: String,
    pub snapshot_id: String,
    pub delta_seconds: f64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub thermal_pressure: String,
    pub thermal_throttled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_by_rss: Option<Vec<String>>,
}

/// Nanoseconds from `crash` to `t` (Go's `t.Sub(crash)`).
fn sub(t: &spectra_base::gojson::GoTime, crash: &IpsTime) -> i64 {
    let t_ns = i128::from(t.instant.as_second()) * 1_000_000_000 + i128::from(t.instant.subsec_nanosecond());
    let c_ns = i128::from(crash.secs) * 1_000_000_000 + i128::from(crash.nsec);
    i64::try_from(t_ns - c_ns).unwrap_or(if t_ns > c_ns { i64::MAX } else { i64::MIN })
}

/// Go's `nearestSnapshot`: the row closest to the crash within `window`, and the signed delta.
pub fn nearest_snapshot(crash_at: &IpsTime, rows: &[SnapshotRow], window: GoDuration) -> Option<(SnapshotRow, GoDuration)> {
    let mut best: Option<(&SnapshotRow, i64)> = None;
    for r in rows {
        let delta = sub(&r.taken_at, crash_at);
        let abs = delta.saturating_abs();
        if abs > window.0 {
            continue;
        }
        if best.is_none_or(|(_, b)| abs < b.saturating_abs()) {
            best = Some((r, delta));
        }
    }
    best.map(|(r, d)| (r.clone(), GoDuration(d)))
}

/// Go's `openStoreDB`.
fn open_store(ctx: &Ctx) -> Result<Db, String> {
    crate::storeutil::open_store(ctx)
}

/// Go's `storeSnapshotRows`: the host's name and its snapshots.
fn snapshot_rows(ctx: &Ctx, host: &str) -> Result<(String, Vec<SnapshotRow>), String> {
    let db = open_store(ctx)?;
    let hosts = db.list_hosts().map_err(|e| format!("list hosts: {e}"))?;
    let hr = crate::storeutil::resolve_host(&hosts, host)?;
    let rows = db.list_snapshots(&hr.machine_uuid).map_err(|e| format!("list snapshots: {e}"))?;
    Ok((hr.hostname, rows))
}

/// Go's `storeFullSnapshot`.
fn full_snapshot(ctx: &Ctx, id: &str) -> Result<Snapshot, String> {
    let db = open_store(ctx)?;
    let data = db.get_snapshot_json(id).map_err(|e| e.to_string())?.unwrap_or_default();
    crate::storeutil::decode_snapshot(&data)
}

/// Runs `opts` (Go's `runCrashStateWithDeps` without the printing). Errors are Go's stderr line.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<State, String> {
    let path = &opts.path;
    let data = ctx.fs.read(Path::new(path)).map_err(|e| format!("read {path}: {}", crate::web::read_file_error(path, &e)))?;
    let report = crashreport::parse(&data).map_err(|e| format!("parse {path}: {e}"))?;
    let Some(crash_at) = ipstime::parse(&report.time) else {
        return Err(format!("{path} has no parseable timestamp ({})", goconv::quote(&report.time)));
    };
    let (hostname, rows) = snapshot_rows(ctx, &opts.host)?;
    let Some((row, delta)) = nearest_snapshot(&crash_at, &rows, opts.window) else {
        return Err(format!(
            "no snapshot within {} of the crash on {hostname} ({} snapshot(s) stored)",
            goconv::format_duration(opts.window),
            rows.len()
        ));
    };
    let snapshot = full_snapshot(ctx, &row.id).map_err(|e| format!("load snapshot {}: {e}", row.id))?;
    Ok(State { report, crash_at, hostname, row, delta, snapshot })
}

/// Go's `topNByRSS`, through Go's unstable `sort.Slice` so equal RSS rows land where Go's do.
fn top_n_by_rss(procs: &[ProcessInfo], n: usize) -> Vec<&ProcessInfo> {
    let mut sorted: Vec<&ProcessInfo> = procs.iter().collect();
    spectra_host::gosort::slice(&mut sorted, |a, b| a.rss_kib > b.rss_kib);
    sorted.truncate(n);
    sorted
}

/// Go's `buildCrashStateOutput`.
pub fn output(s: &State) -> Output {
    let top: Vec<String> =
        top_n_by_rss(&s.snapshot.processes, 5).iter().map(|p| format!("{} {}MiB", p.command, p.rss_kib / 1024)).collect();
    Output {
        process: s.report.process.clone(),
        exception: s.report.exception.clone(),
        crash_time: s.report.time.clone(),
        snapshot_id: s.row.id.clone(),
        delta_seconds: spectra_host::nettop::seconds(s.delta.0),
        thermal_pressure: s.snapshot.power.thermal_pressure.clone(),
        thermal_throttled: s.snapshot.power.thermal_throttled,
        top_by_rss: (!top.is_empty()).then_some(top),
    }
}

/// Go's `Duration.Round(time.Second)`.
fn round_second(d: i64) -> i64 {
    const S: i64 = 1_000_000_000;
    let r = d % S;
    if d < 0 {
        let r = -r;
        if r + r < S { d + r } else { d - S + r }
    } else if r + r < S {
        d - r
    } else {
        d + S - r
    }
}

/// Go's `relativeDelta`.
fn relative_delta(delta: GoDuration) -> String {
    if delta.0 == 0 {
        return "at crash time".into();
    }
    let (mag, rel) = if delta.0 < 0 { (delta.0.saturating_neg(), "before the crash") } else { (delta.0, "after the crash") };
    format!("{} {rel}", goconv::format_duration(GoDuration(round_second(mag))))
}

/// Go's `renderCrashState`.
pub fn write_text(w: &mut dyn Write, s: &State) -> io::Result<()> {
    write!(w, "{} crashed at {}", s.report.process, s.crash_at.format_second())?;
    if !s.report.exception.is_empty() {
        write!(w, " ({})", s.report.exception)?;
    }
    writeln!(w)?;
    let taken = s.row.taken_at.offset.to_datetime(s.row.taken_at.instant);
    writeln!(
        w,
        "Nearest snapshot on {}: {} at {:04}-{:02}-{:02} {:02}:{:02}:{:02} ({})",
        s.hostname,
        s.row.id,
        taken.year(),
        taken.month(),
        taken.day(),
        taken.hour(),
        taken.minute(),
        taken.second(),
        relative_delta(s.delta)
    )?;
    writeln!(w, "Machine context at that snapshot (correlational, bounded by capture cadence):")?;
    let power = &s.snapshot.power;
    if !power.thermal_pressure.is_empty() || power.thermal_throttled {
        let pressure = if power.thermal_pressure.is_empty() { "n/a" } else { &power.thermal_pressure };
        writeln!(w, "  thermal: {pressure}{}", if power.thermal_throttled { " (throttled)" } else { "" })?;
    }
    let top = top_n_by_rss(&s.snapshot.processes, 5);
    if !top.is_empty() {
        writeln!(w, "  top processes by RSS:")?;
        for p in top {
            writeln!(w, "    {:<28} {}MiB", truncate(&p.command, 28), p.rss_kib / 1024)?;
        }
    }
    Ok(())
}

/// Go's `runCrashState`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("crash state");
    let as_json = fs.bool("json", false, "output JSON");
    let host = fs.string("host", "", "host whose snapshots to search (defaults to the only stored host)");
    let window = fs.duration("window", GoDuration(3_600_000_000_000), "max time between the crash and a usable snapshot");
    fs.set_usage(Box::new(|_: &crate::flags::FlagSet, w: &mut dyn Write| {
        let _ = writeln!(w, "usage: spectra crash state [--json] [--host <h>] [--window 1h] <report.ips>");
        let _ = writeln!(w, "Show what the machine was doing around a crash, from the nearest stored snapshot.");
    }));
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        fs.usage(cli.stderr);
        return 2;
    }
    let opts = Options { path: fs.arg(0).to_string(), host: host.get(), window: window.get() };
    let state = match collect(cli.ctx, &opts) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        return crate::web::encode_json(cli, &output(&state));
    }
    let _ = write_text(cli.stdout, &state);
    0
}

#[cfg(test)]
mod tests {
    use spectra_base::gojson::GoTime;

    use super::*;

    fn row(id: &str, at: &str) -> SnapshotRow {
        SnapshotRow { id: id.into(), taken_at: GoTime::parse_rfc3339(at).expect("time"), ..SnapshotRow::default() }
    }

    // Go: TestNearestSnapshot, TestNearestSnapshotOutOfWindow.
    #[test]
    fn nearest_snapshot_picks_the_closest_inside_the_window() {
        let crash = ipstime::parse("2026-08-05 15:04:00.00 +0000").expect("crash");
        let rows = [row("s1", "2026-08-05T14:00:00Z"), row("s2", "2026-08-05T14:58:00Z"), row("s3", "2026-08-05T16:30:00Z")];
        let hour = GoDuration(3_600_000_000_000);
        let (r, d) = nearest_snapshot(&crash, &rows, hour).expect("nearest");
        assert_eq!((r.id.as_str(), d), ("s2", GoDuration(-6 * 60 * 1_000_000_000)));
        assert!(nearest_snapshot(&crash, &[row("s1", "2026-08-05T10:00:00Z")], hour).is_none());
    }

    #[test]
    fn relative_delta_rounds_to_seconds() {
        assert_eq!(relative_delta(GoDuration(0)), "at crash time");
        assert_eq!(relative_delta(GoDuration(-360_400_000_000)), "6m0s before the crash");
        assert_eq!(relative_delta(GoDuration(1_500_000_000)), "2s after the crash");
    }
}

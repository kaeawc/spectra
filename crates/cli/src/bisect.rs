//! `spectra bisect` (`cmd/spectra/bisect.go`, with Go's `fleet.BisectSymptom`): the snapshot
//! where a rule first fired on one host, and what changed alongside it.

use std::io::{self, Write};

use spectra_base::gojson::{Encoder, GoTime};
use spectra_rules::fleet::{BisectResult, CoChange, bisect_symptom};
use spectra_rules::rules::{Rule, Seams, builtins};
use spectra_store::snapshot::Snapshot;
use spectra_store::snapshotquery;
use spectra_store::store::{Db, HostRow};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;

/// What [`crate::bisect::collect`] reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// The host to bisect; empty means the only stored host.
    pub host: String,
    pub rule_id: String,
}

/// What [`crate::bisect::collect`] reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub result: BisectResult,
    /// The host the series belongs to.
    pub hostname: String,
}

/// Why a bisection did not run, and the exit code Go gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub message: String,
    pub code: i32,
}

/// A host's snapshot series, oldest first, and its resolved hostname (Go's `seriesLoader`).
pub type SeriesLoader<'a> = dyn Fn(&str) -> Result<(Vec<Snapshot>, String), String> + 'a;

/// Go's `rules.V1Catalog` as the command builds it: project files through `ctx.fs`, the user's
/// home from `$HOME` (empty when unset), the clock from `ctx`.
fn catalog(ctx: &Ctx) -> Vec<Rule> {
    let home = ctx.env.var("HOME").unwrap_or_default();
    builtins(&Seams { fs: ctx.fs.clone(), home, clock: ctx.clock.clone() })
}

fn quote(s: &str) -> String {
    spectra_host::goerr::quote(s)
}

/// Go's `resolveBisectHost`.
pub fn resolve_host(rows: &[HostRow], hostname: &str) -> Result<HostRow, String> {
    if rows.is_empty() {
        return Err("no hosts in the store \u{2014} run `spectra snapshot` first".into());
    }
    if !hostname.is_empty() {
        return rows.iter().find(|r| r.hostname == hostname).cloned().ok_or_else(|| format!("no stored host named {}", quote(hostname)));
    }
    match rows {
        [only] => Ok(only.clone()),
        _ => Err("multiple hosts stored \u{2014} specify --host <hostname>".into()),
    }
}

/// Go's `defaultSeriesLoader`: the host's stored snapshots oldest first. A snapshot without a
/// readable JSON blob is skipped.
pub fn load_series(ctx: &Ctx, hostname: &str) -> Result<(Vec<Snapshot>, String), String> {
    let path = spectra_store::store::default_path(ctx.env.as_ref()).map_err(|e| format!("resolve store path: {e}"))?;
    let disk_path = ctx.local.path(&path);
    let db = Db::open(&disk_path).map_err(|e| format!("open store {}: {e}", path.display()))?;
    let hosts = db.list_hosts().map_err(|e| format!("list hosts: {e}"))?;
    let host = resolve_host(&hosts, hostname)?;
    let rows = db.list_snapshots(&host.machine_uuid).map_err(|e| format!("list snapshots: {e}"))?;
    // `list_snapshots` is newest first; reverse into an oldest-first series.
    let series = rows
        .iter()
        .rev()
        .filter_map(|row| db.get_snapshot_json(&row.id).ok().flatten())
        .filter_map(|raw| snapshotquery::decode_snapshot(&raw).ok())
        .collect();
    Ok((series, host.hostname))
}

/// Runs `opts` over the series `load` returns (Go's `runBisectWithIO` without the printing).
pub fn collect_with(ctx: &Ctx, opts: &Options, load: &SeriesLoader<'_>) -> Result<Report, Error> {
    let catalog = catalog(ctx);
    if !catalog.iter().any(|r| r.id == opts.rule_id) {
        return Err(Error {
            message: format!("unknown rule id {} \u{2014} run `spectra rules` to see available rules", quote(&opts.rule_id)),
            code: 2,
        });
    }
    let (series, hostname) = load(&opts.host).map_err(|message| Error { message, code: 1 })?;
    if series.is_empty() {
        return Err(Error { message: format!("no snapshots stored for host {}", quote(&hostname)), code: 1 });
    }
    Ok(Report { result: bisect_symptom(&series, &opts.rule_id, &catalog), hostname })
}

/// The `bisect` command.
pub const COMMAND: Command =
    Command::new("bisect", 320, "Find the snapshot where a rule started firing, and what changed alongside it", run);

/// Go's `runBisect`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let ctx = cli.ctx;
    run_with(cli, args, &|host| load_series(ctx, host))
}

/// Go's `runBisectWithIO`, with `load` supplying the series.
pub fn run_with(cli: &mut Cli<'_>, args: &[String], load: &SeriesLoader<'_>) -> i32 {
    let mut fs = FlagSet::new("bisect");
    let as_json = fs.bool("json", false, "output JSON");
    let host = fs.string("host", "", "host to bisect (defaults to the only stored host)");
    fs.set_usage(Box::new(|_, out| write_usage(out)));
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        write_usage(cli.stderr);
        return 2;
    }
    let opts = Options { host: host.get(), rule_id: fs.arg(0).to_string() };
    let report = match collect_with(cli.ctx, &opts, load) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{}", e.message);
            return e.code;
        }
    };
    if as_json.get() {
        if let Err(e) = (Encoder { indent: true, escape_html: true }).encode(&mut *cli.stdout, &report.result) {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
        return 0;
    }
    let _ = write_text(cli.stdout, &report.result, &report.hostname);
    0
}

fn write_usage(w: &mut dyn Write) {
    let _ = writeln!(w, "usage: spectra bisect [--json] [--host <hostname>] <rule-id>");
    let _ = writeln!(w, "Find the snapshot where a rule started firing, and what changed alongside it.");
}

/// Go's `time.Time.Format("2006-01-02 15:04")` in the time's own offset.
fn minute(t: &GoTime) -> String {
    let dt = t.offset.to_datetime(t.instant);
    format!("{:04}-{:02}-{:02} {:02}:{:02}", dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute())
}

/// Go's `renderBisect`.
pub fn write_text(w: &mut dyn Write, r: &BisectResult, hostname: &str) -> io::Result<()> {
    match r.status.as_str() {
        "clean" => return writeln!(w, "{} never fires across the {} snapshot(s) stored for {hostname}.", r.rule_id, r.snapshots),
        "already-firing" => {
            writeln!(
                w,
                "{} is already firing in the oldest of {} snapshot(s) for {hostname} ({}, {}).",
                r.rule_id,
                r.snapshots,
                r.first_bad_id,
                minute(&r.first_bad_time)
            )?;
            return writeln!(w, "No earlier snapshot to bisect against \u{2014} capture started after the symptom.");
        }
        _ => {}
    }
    writeln!(w, "{} first tripped in {} ({}) on {hostname}.", r.rule_id, r.first_bad_id, minute(&r.first_bad_time))?;
    writeln!(
        w,
        "Changes that co-occurred in that snapshot vs the prior one ({}) \u{2014} correlated, not necessarily the cause:",
        r.prev_id
    )?;
    if r.changes.is_empty() {
        writeln!(w, "  (no other tracked changes in that snapshot)")?;
    }
    for c in &r.changes {
        writeln!(w, "  [{}/{}] {}{}", c.section, c.kind, c.key, before_after(c))?;
    }
    writeln!(w, "Note: snapshots are periodic, so timing is bounded by capture cadence.")
}

fn before_after(c: &CoChange) -> String {
    match (c.before.is_empty(), c.after.is_empty()) {
        (false, false) => format!(" {} -> {}", c.before, c.after),
        (true, false) => format!(" +{}", c.after),
        (false, true) => format!(" -{}", c.before),
        (true, true) => String::new(),
    }
}

/// What `spectra bisect` reports: the snapshot where `opts.rule_id` first fired on one stored host,
/// and what changed alongside it (Go's `fleet.BisectSymptom`). `Err` carries Go's exit code.
pub fn collect(ctx: &Ctx, opts: Options) -> Result<Report, Error> {
    let load = |host: &str| load_series(ctx, host);
    collect_with(ctx, &opts, &load)
}

#[cfg(test)]
mod tests;

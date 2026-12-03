//! `spectra snapshot list|show|diff|prune|baseline` (Go's `runSnapshotList`, `runSnapshotShow`,
//! `runSnapshotDiff`, `runSnapshotPrune` and `runSnapshotBaseline`).

use std::io::{self, Write};

use serde::Serialize;
use spectra_base::gojson::GoDuration;
use spectra_store::snapshotquery;
use spectra_store::store::{AppRow, SnapshotRow};

use super::print::{self, literal_z};
use super::{Error, Options, Report, Shown, encoder};
use crate::api::Cli;
use crate::flags::FlagSet;
use crate::process::truncate;

/// Runs `opts`, printing an error on stderr: `Some(report)` or the exit code.
fn call(cli: &mut Cli<'_>, opts: Options) -> Result<Report, i32> {
    crate::snapshot::collect(cli.ctx, &opts).map_err(|e| {
        let _ = writeln!(cli.stderr, "{e}");
        let Error::Message(_) = e;
        1
    })
}

fn exit(r: io::Result<()>) -> i32 {
    let _ = r;
    0
}

/// Go's `runSnapshotList`.
pub fn run_list(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra snapshot list");
    let as_json = fs.bool("json", false, "Emit JSON");
    let kind = fs.string("kind", "", "Filter by kind: live or baseline");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let rows = match call(cli, Options::List { kind: kind.get() }) {
        Ok(Report::List(rows)) => rows,
        Ok(_) => return 1,
        Err(code) => return code,
    };
    if rows.is_empty() {
        let _ = writeln!(cli.stderr, "no snapshots stored \u{2014} run `spectra snapshot` first");
        if !as_json.get() {
            return 0;
        }
    }
    if as_json.get() {
        return exit(encoder().encode(&mut *cli.stdout, &rows).map_err(io::Error::other));
    }
    exit(write_list(cli.stdout, &rows))
}

fn write_list(w: &mut dyn Write, rows: &[SnapshotRow]) -> io::Result<()> {
    writeln!(w, "{:<32}  {:<8}  {:<8}  {:<20}  {:<20}  APPS", "ID", "KIND", "TAG", "TAKEN AT", "NAME")?;
    writeln!(w, "{}", "-".repeat(100))?;
    for r in rows {
        let tag = if r.tag.is_empty() { "-" } else { &r.tag };
        writeln!(
            w,
            "{:<32}  {:<8}  {:<8}  {:<20}  {:<20}  {}",
            r.id,
            r.kind,
            tag,
            literal_z(r.taken_at, ' '),
            truncate(&r.name, 20),
            r.app_count
        )?;
    }
    Ok(())
}

/// Go's `runSnapshotShow`.
pub fn run_show(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra snapshot show");
    let as_json = fs.bool("json", false, "Emit JSON");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() == 0 {
        let _ = writeln!(cli.stderr, "usage: spectra snapshot show <id>");
        return 2;
    }
    let shown = match call(cli, Options::Show { id: fs.arg(0).to_string() }) {
        Ok(Report::Show(s)) => s,
        Ok(_) => return 1,
        Err(code) => return code,
    };
    match shown {
        Shown::Full(raw) if as_json.get() => exit(print::write_snapshot_json(cli.stdout, &raw)),
        Shown::Full(raw) => exit(print::view(&raw).map_err(io::Error::other).and_then(|v| print::write_snapshot(cli.stdout, &v))),
        Shown::Fallback { row, apps } if as_json.get() => {
            #[derive(Serialize)]
            struct Fallback<'a> {
                apps: Option<&'a Vec<AppRow>>,
                snapshot: &'a SnapshotRow,
            }
            let apps = (!apps.is_empty()).then_some(&apps);
            exit(encoder().encode(&mut *cli.stdout, &Fallback { apps, snapshot: &row }).map_err(io::Error::other))
        }
        Shown::Fallback { row, apps } => exit(write_fallback(cli.stdout, &row, &apps)),
    }
}

/// Go's `runSnapshotShowFallback` text.
fn write_fallback(w: &mut dyn Write, row: &SnapshotRow, apps: &[AppRow]) -> io::Result<()> {
    writeln!(w, "id:         {}", row.id)?;
    writeln!(w, "kind:       {}", row.kind)?;
    if !row.tag.is_empty() {
        writeln!(w, "tag:        {}", row.tag)?;
    }
    if !row.name.is_empty() {
        writeln!(w, "name:       {}", row.name)?;
    }
    writeln!(w, "taken-at:   {}", literal_z(row.taken_at, 'T'))?;
    writeln!(w, "spectra:    {}", row.spectra_ver)?;
    writeln!(w, "apps:       {}\n", row.app_count)?;
    if apps.is_empty() {
        return Ok(());
    }
    writeln!(w, "{:<30}  {:<16}  {:<14}  {:<10}  CONFIDENCE", "APP", "UI", "RUNTIME", "PACKAGING")?;
    writeln!(w, "{}", "-".repeat(88))?;
    for a in apps {
        writeln!(
            w,
            "{:<30}  {:<16}  {:<14}  {:<10}  {}",
            truncate(&a.app_name, 30),
            truncate(&a.ui, 16),
            truncate(&a.runtime, 14),
            truncate(&a.packaging, 10),
            a.confidence
        )?;
    }
    Ok(())
}

/// Go's `runSnapshotDiff`.
pub fn run_diff(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra snapshot diff");
    let as_json = fs.bool("json", false, "Emit JSON");
    let since = fs.duration("since", GoDuration(0), "Diff the most recent stored snapshot older than this duration against live");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let since = since.get();
    if since.0 < 0 {
        let _ = writeln!(cli.stderr, "spectra snapshot diff: --since must be positive");
        return 2;
    }
    let opts = match snapshotquery::diff_options_from_args(fs.args(), since) {
        Ok(o) => o,
        Err(_) if since.0 > 0 => {
            let _ = writeln!(cli.stderr, "spectra snapshot diff: --since cannot be combined with explicit snapshot IDs");
            return 2;
        }
        Err(_) => {
            let _ = writeln!(cli.stderr, "usage: spectra snapshot diff <id-a> <id-b|live>");
            let _ = writeln!(cli.stderr, "   or: spectra snapshot diff --since <duration>");
            let _ = writeln!(cli.stderr, "   or: spectra diff baseline [name|id] [live|id]");
            return 2;
        }
    };
    match call(cli, Options::Diff(opts)) {
        Ok(Report::Diff(result)) if as_json.get() => exit(encoder().encode(&mut *cli.stdout, &result).map_err(io::Error::other)),
        Ok(Report::Diff(result)) => exit(crate::diff::write_text(cli.stdout, &result)),
        Ok(_) => 1,
        Err(code) => code,
    }
}

/// Go's `runSnapshotPrune`.
pub fn run_prune(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra snapshot prune");
    let keep = fs.int("keep", 100, "Number of live snapshots to retain per machine");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    match call(cli, Options::Prune { keep: keep.get() }) {
        Ok(Report::Pruned { deleted: 0, keep }) => {
            let _ = writeln!(cli.stdout, "nothing to prune (\u{2264}{keep} live snapshots)");
            0
        }
        Ok(Report::Pruned { deleted, keep }) => {
            let _ = writeln!(cli.stdout, "pruned {deleted} live snapshot(s) (keeping last {keep} per machine)");
            0
        }
        Ok(_) => 1,
        Err(code) => code,
    }
}

/// Go's `runSnapshotBaseline`.
pub fn run_baseline(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("list") => return run_baseline_list(cli, &args[1..]),
        Some("drop") => return run_baseline_drop(cli, &args[1..]),
        _ => {}
    }
    let _ = writeln!(cli.stderr, "usage: spectra snapshot baseline <list|drop>");
    2
}

fn run_baseline_list(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra snapshot baseline list");
    let as_json = fs.bool("json", false, "Emit JSON");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let rows = match call(cli, Options::BaselineList) {
        Ok(Report::Baselines(rows)) => rows,
        Ok(_) => return 1,
        Err(code) => return code,
    };
    if as_json.get() {
        // Go's nil slice when there are none.
        let rows = (!rows.is_empty()).then_some(&rows);
        return exit(encoder().encode(&mut *cli.stdout, &rows).map_err(io::Error::other));
    }
    if rows.is_empty() {
        let _ = writeln!(cli.stdout, "no baselines stored");
        return 0;
    }
    exit(write_baselines(cli.stdout, &rows))
}

fn write_baselines(w: &mut dyn Write, rows: &[SnapshotRow]) -> io::Result<()> {
    writeln!(w, "{:<40}  {:<20}  {:<4}  NAME", "ID", "TAKEN AT", "APPS")?;
    writeln!(w, "{}", "-".repeat(90))?;
    for r in rows {
        let name = if r.name.is_empty() { "(unnamed)" } else { &r.name };
        writeln!(w, "{:<40}  {:<20}  {:<4}  {name}", r.id, literal_z(r.taken_at, 'T'), r.app_count)?;
    }
    Ok(())
}

fn run_baseline_drop(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra snapshot baseline drop");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() == 0 {
        let _ = writeln!(cli.stderr, "usage: spectra snapshot baseline drop <id>");
        return 2;
    }
    match call(cli, Options::BaselineDrop { id: fs.arg(0).to_string() }) {
        Ok(Report::Dropped { id }) => {
            let _ = writeln!(cli.stdout, "dropped baseline {id}");
            0
        }
        Ok(_) => 1,
        Err(code) => code,
    }
}

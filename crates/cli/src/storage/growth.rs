//! `spectra storage growth` (`cmd/spectra/storage_growth.go`): what grew between two snapshot
//! files, and how fast.

use std::io::{self, Write};
use std::path::Path;

use jiff::tz::TimeZone;
use spectra_base::gojson::GoTime;
use spectra_host::goerr;
use spectra_host::storagegrowth::{self, Report, SnapshotStorage};

use super::encode;
use crate::api::{Cli, Ctx};
use crate::flags::FlagSet;
use crate::network::top::human_size;
use crate::process::truncate;

/// What [`crate::api::storage_growth`] reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// The earlier snapshot file.
    pub before: String,
    /// The later snapshot file.
    pub after: String,
    /// Keep the top N growing areas; 0 keeps all.
    pub top: i64,
}

/// Reads both snapshots through `ctx.fs` and diffs their storage sections. `Err` is the text Go
/// prints after `storage growth: `.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Report, String> {
    let before = read_snapshot_storage(ctx, &opts.before)?;
    let after = read_snapshot_storage(ctx, &opts.after)?;
    Ok(storagegrowth::compute(&before.storage, &after.storage, before.taken_at, after.taken_at, opts.top))
}

/// Go's `readSnapshotStorage`.
fn read_snapshot_storage(ctx: &Ctx, path: &str) -> Result<SnapshotStorage, String> {
    let data = ctx.fs.read(Path::new(path)).map_err(|e| format!("read {path}: {}", read_error(path, &e)))?;
    // The whole input against Go's types first: Go also rejects a wrong type in a section the
    // report never reads.
    let s = spectra_store::snapshot::gotypes::check_fields(&data, "main.snapshotStorage", "snapshotStorage", &["taken_at", "storage"])
        .and_then(|()| storagegrowth::decode_snapshot(&data))
        .map_err(|e| format!("parse {path}: {e}"))?;
    if s.taken_at.is_zero() {
        return Err(format!("{path}: no taken_at timestamp (not a snapshot?)"));
    }
    Ok(s)
}

/// `os.ReadFile`'s error: `open` when the file cannot be opened, `read` when it opens but cannot
/// be read (a directory).
fn read_error(path: &str, e: &io::Error) -> String {
    let op = if e.kind() == io::ErrorKind::IsADirectory { "read" } else { "open" };
    goerr::path_error(op, path, e)
}

/// Go's `runStorageGrowth`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra storage growth");
    let top = fs.int("top", 10, "Show the top N growing areas (0 for all)");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if top.get() < 0 {
        let _ = writeln!(cli.stderr, "storage growth: --top must be >= 0");
        return 2;
    }
    if fs.narg() != 2 {
        let _ = writeln!(cli.stderr, "usage: spectra storage growth [--top N] [--json] <before-snapshot.json> <after-snapshot.json>");
        return 2;
    }
    let opts = Options { before: fs.arg(0).to_string(), after: fs.arg(1).to_string(), top: top.get() };
    let rep = match crate::api::storage_growth(cli.ctx, &opts) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "storage growth: {e}");
            return 1;
        }
    };
    if as_json.get() {
        encode(cli.stdout, &rep);
        return 0;
    }
    let _ = write_growth(cli.stdout, &rep, &cli.ctx.tz);
    0
}

/// Go's `printStorageGrowth`.
pub fn write_growth(w: &mut dyn Write, rep: &Report, tz: &TimeZone) -> io::Result<()> {
    writeln!(
        w,
        "=== storage growth ({} \u{2192} {}, {:.1} days) ===",
        minute_local(&rep.before_at, tz),
        minute_local(&rep.after_at, tz),
        rep.days
    )?;
    writeln!(w, "total growth: {}", human_size(rep.total_growth_bytes))?;
    if !rep.note.is_empty() {
        writeln!(w, "note: {}", rep.note)?;
    }
    if rep.deltas.is_empty() {
        return writeln!(w, "  (nothing grew)");
    }
    writeln!(w, "  {:>12}  {:>12}  {:<10}  AREA", "GROWTH", "PER DAY", "CATEGORY")?;
    for d in &rep.deltas {
        writeln!(
            w,
            "  {:>12}  {:>12}  {:<10}  {}",
            human_size(d.growth_bytes),
            format!("{}/d", human_size(d.bytes_per_day as i64)),
            truncate(&d.category, 10),
            truncate(&d.label, 42)
        )?;
    }
    Ok(())
}

/// Go's `t.Local().Format("2006-01-02 15:04")`.
fn minute_local(t: &GoTime, tz: &TimeZone) -> String {
    let dt = tz.to_offset(t.instant).to_datetime(t.instant);
    format!("{:04}-{:02}-{:02} {:02}:{:02}", dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute())
}

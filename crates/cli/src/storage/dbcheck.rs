//! `spectra storage db-check` (Go's `runStorageDBCheck` in `cmd/spectra/storage.go`): the
//! health of SQLite databases, file arguments kept and directories scanned for them. Sizes and
//! headers are read through `ctx.fs`; databases open read-only at `ctx.db`'s host path.

use std::io::{self, Write};
use std::path::Path;

use spectra_base::fs::FileType;
use spectra_store::dbcheck::{self, Deps, Report};

use super::encode;
use crate::api::{Cli, Ctx};
use crate::flags::FlagSet;
use crate::network::state_or_dash;
use crate::network::top::human_size;
use crate::process::truncate;

/// Go's `resolveDBPaths` then `dbcheck.Check`; `None` when no path is left.
pub fn collect(ctx: &Ctx, args: &[String]) -> Option<Report> {
    let paths = resolve_paths(ctx, args);
    if paths.is_empty() {
        return None;
    }
    Some(dbcheck::check(&paths, &Deps { fs: ctx.fs.as_ref(), paths: ctx.db.as_ref() }))
}

/// Go's `resolveDBPaths`: directories expanded into the SQLite files under them, anything else
/// (a file, or a path that cannot be stat'd) kept so the check reports its error.
fn resolve_paths(ctx: &Ctx, args: &[String]) -> Vec<String> {
    let mut paths = Vec::new();
    for a in args {
        match ctx.fs.metadata(Path::new(a)) {
            Ok(m) if m.file_type == FileType::Dir => paths.extend(dbcheck::discover(a, ctx.fs.as_ref())),
            _ => paths.push(a.clone()),
        }
    }
    paths
}

/// Go's `runStorageDBCheck`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra storage db-check");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() == 0 {
        let _ = writeln!(cli.stderr, "usage: spectra storage db-check [--json] <path>...  (a SQLite file, or a directory to scan)");
        return 2;
    }
    let Some(report) = crate::api::storage_db_check(cli.ctx, fs.args()) else {
        let _ = writeln!(cli.stderr, "no SQLite databases found in the given paths");
        return 1;
    };
    if as_json.get() {
        encode(cli.stdout, &report);
        return 0;
    }
    let _ = write_report(cli.stdout, &report);
    0
}

/// Go's `printDBCheckReport`.
pub fn write_report(out: &mut dyn Write, r: &Report) -> io::Result<()> {
    writeln!(out, "=== SQLite db-check ({} scanned, {} with problems) ===", r.scanned, r.problems)?;
    for db in r.databases.as_deref().unwrap_or_default() {
        if !db.error.is_empty() {
            writeln!(out, "  {}\n    error: {}", db.path, db.error)?;
            continue;
        }
        let status = if db.integrity_ok { "ok".to_string() } else { format!("INTEGRITY ({})", db.integrity_errors.len()) };
        writeln!(out, "  {}", db.path)?;
        writeln!(
            out,
            "    size={} journal={} integrity={status} frag={:.1}% free={}/{} pages wal={}",
            human_size(db.size_bytes),
            state_or_dash(&db.journal_mode),
            db.fragmentation_pct,
            db.freelist_count,
            db.page_count,
            human_size(db.wal_bytes)
        )?;
        for e in &db.integrity_errors {
            writeln!(out, "      - {}", truncate(e, 100))?;
        }
    }
    Ok(())
}

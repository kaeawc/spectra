//! The health of embedded SQLite databases (Go's `internal/dbcheck`): physical integrity,
//! un-checkpointed WAL bloat and free-page fragmentation. Databases are opened read-only and
//! the file under inspection is never written.

#[cfg(test)]
mod tests;

use std::path::Path;

use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use spectra_base::fs::{FileType, Fs};
use spectra_base::gojson;

use crate::dbinspect::SqlitePaths;

/// The 16-byte header prefix of every SQLite 3 database file.
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// How many `quick_check` rows are kept per database.
const MAX_INTEGRITY_ERRORS: usize = 10;

/// A WAL sidecar large enough to warrant a checkpoint (32 MiB).
const WAL_BLOAT_THRESHOLD: i64 = 32 << 20;

/// A freelist this large a share of the pages is a problem.
const FRAGMENTATION_PROBLEM_PCT: f64 = 25.0;

/// The result of checking a set of databases (Go's `Report`). `None` databases is Go's nil
/// slice (`null`).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Report {
    pub databases: Option<Vec<Db>>,
    pub scanned: i64,
    pub problems: i64,
}

/// The health of one database (Go's `DB`).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Db {
    pub path: String,
    pub size_bytes: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub page_size: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub page_count: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub freelist_count: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub fragmentation_pct: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub journal_mode: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub wal_bytes: i64,
    pub integrity_ok: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub integrity_errors: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub error: String,
}

/// Go's `IsSQLite`.
pub fn is_sqlite(b: &[u8]) -> bool {
    b.len() >= SQLITE_MAGIC.len() && &b[..SQLITE_MAGIC.len()] == SQLITE_MAGIC
}

/// What [`check`] reads through (Go's `Deps`): file sizes from `fs`, databases opened
/// read-only at `paths`' host path.
pub struct Deps<'a> {
    pub fs: &'a dyn Fs,
    pub paths: &'a dyn SqlitePaths,
}

/// Go's `Check`: each path inspected; one that cannot be opened is recorded with its error.
pub fn check(paths: &[String], deps: &Deps<'_>) -> Report {
    let mut rep = Report::default();
    let mut dbs = Vec::new();
    for p in paths {
        let db = inspect(p, deps);
        if !db.error.is_empty() || !db.integrity_ok || is_bloated(&db) {
            rep.problems += 1;
        }
        dbs.push(db);
    }
    rep.scanned = dbs.len() as i64;
    rep.databases = (!dbs.is_empty()).then_some(dbs);
    rep
}

/// WAL over the threshold, or a freelist above the fragmentation threshold (strictly).
fn is_bloated(db: &Db) -> bool {
    db.wal_bytes > WAL_BLOAT_THRESHOLD || db.fragmentation_pct > FRAGMENTATION_PROBLEM_PCT
}

fn size(fs: &dyn Fs, path: &str) -> Option<i64> {
    fs.metadata(Path::new(path)).ok().map(|m| i64::try_from(m.len).unwrap_or(i64::MAX))
}

fn inspect(path: &str, deps: &Deps<'_>) -> Db {
    let mut out = Db { path: path.into(), ..Db::default() };
    if let Some(n) = size(deps.fs, path) {
        out.size_bytes = n;
    }
    if let Some(n) = size(deps.fs, &format!("{path}-wal")) {
        out.wal_bytes = n;
    }
    // Go's driver opens lazily, so an open failure surfaces at the first read.
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = match Connection::open_with_flags(deps.paths.host_path(path), flags) {
        Ok(c) => c,
        Err(e) => {
            out.error = format!("read {path}: {e}");
            return out;
        }
    };
    let _ = conn.busy_timeout(std::time::Duration::from_secs(2));
    match conn.query_row("PRAGMA page_count", [], |r| r.get::<_, i64>(0)) {
        Ok(n) => out.page_count = n,
        Err(e) => {
            out.error = format!("read {path}: {e}");
            return out;
        }
    }
    out.page_size = int_pragma(&conn, "page_size");
    out.freelist_count = int_pragma(&conn, "freelist_count");
    if out.page_count > 0 {
        out.fragmentation_pct = fragmentation_pct(out.freelist_count, out.page_count);
    }
    out.journal_mode = conn.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0)).unwrap_or_default();
    (out.integrity_ok, out.integrity_errors) = quick_check(&conn);
    out
}

/// Go's `fragmentationPct`: the freelist share of the pages, to one decimal place.
pub(crate) fn fragmentation_pct(freelist: i64, page_count: i64) -> f64 {
    if page_count <= 0 {
        return 0.0;
    }
    let pct = freelist as f64 / page_count as f64 * 100.0;
    ((pct * 10.0 + 0.5) as i64) as f64 / 10.0
}

fn int_pragma(conn: &Connection, name: &str) -> i64 {
    conn.query_row(&format!("PRAGMA {name}"), [], |r| r.get::<_, i64>(0)).unwrap_or(0)
}

/// Go's `quickCheck`: up to ten non-`ok` rows, sorted.
fn quick_check(conn: &Connection) -> (bool, Vec<String>) {
    let mut stmt = match conn.prepare("PRAGMA quick_check") {
        Ok(s) => s,
        Err(e) => return (false, vec![format!("quick_check: {e}")]),
    };
    let rows = match stmt.query_map([], |r| r.get::<_, String>(0)) {
        Ok(r) => r,
        Err(e) => return (false, vec![format!("quick_check: {e}")]),
    };
    let mut msgs = Vec::new();
    for row in rows {
        match row {
            Ok(s) if s == "ok" => {}
            Ok(s) => {
                if msgs.len() < MAX_INTEGRITY_ERRORS {
                    msgs.push(s);
                }
            }
            Err(e) => return (false, vec![format!("quick_check: {e}")]),
        }
    }
    msgs.sort();
    (msgs.is_empty(), msgs)
}

/// Go's `Discover`: the regular files under `root` (lexical walk, symlinks not followed,
/// unreadable entries skipped) whose header identifies them as SQLite, sorted.
pub fn discover(root: &str, fs: &dyn Fs) -> Vec<String> {
    let mut found = Vec::new();
    let Ok(info) = fs.symlink_metadata(Path::new(root)) else { return found };
    walk(fs, root, info.file_type, &mut found);
    found.sort();
    found
}

fn walk(fs: &dyn Fs, path: &str, file_type: FileType, found: &mut Vec<String>) {
    match file_type {
        FileType::File => {
            let mut hdr = [0u8; 16];
            if let Ok(n) = fs.read_at(Path::new(path), 0, &mut hdr)
                && is_sqlite(&hdr[..n])
            {
                found.push(path.to_string());
            }
        }
        FileType::Dir => {
            let Ok(entries) = fs.read_dir(Path::new(path)) else { return };
            for e in entries {
                walk(fs, &join(path, &e.name), e.file_type, found);
            }
        }
        _ => {}
    }
}

/// Go's `filepath.Join(dir, name)` for a walk: one separator between them, the dir cleaned.
fn join(dir: &str, name: &str) -> String {
    let dir = dir.trim_end_matches('/');
    if dir.is_empty() { format!("/{name}") } else { format!("{dir}/{name}") }
}

//! The structural health of the LevelDB stores Chromium and Electron keep IndexedDB, Local
//! Storage and Session Storage in (Go's `internal/leveldbcheck`).
//!
//! Only the on-disk file layout is read, never tables, so it is safe against a store a browser
//! has open.

use std::path::Path;

use serde::Serialize;
use spectra_base::fs::{FileType, Fs};
use spectra_base::gojson;

use crate::detect::gopath;

/// More sorted table files than this points at a compaction backlog.
pub const COMPACTION_BACKLOG_TABLES: i64 = 500;

/// A write-ahead log larger than this (100 MiB) points at an unclean shutdown or a large volume
/// of un-compacted writes.
pub const LOG_BLOAT_THRESHOLD: i64 = 100 << 20;

/// One directory entry with what the check reads (Go's `Entry`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub size: i64,
    pub is_dir: bool,
}

impl Entry {
    pub fn file(name: &str, size: i64) -> Entry {
        Entry { name: name.to_string(), size, is_dir: false }
    }
}

/// The filesystem access the check makes (Go's `Deps`); errors are Go's text.
pub trait Deps {
    fn read_dir(&self, dir: &str) -> Result<Vec<Entry>, String>;
    fn read_file(&self, path: &str) -> Result<Vec<u8>, String>;
}

/// [`Deps`] over an [`Fs`] (Go's `DepsFor`): entries sorted by name, sizes from `lstat`.
pub struct FsDeps<'a>(pub &'a dyn Fs);

impl Deps for FsDeps<'_> {
    fn read_dir(&self, dir: &str) -> Result<Vec<Entry>, String> {
        let mut des = self.0.read_dir(Path::new(dir)).map_err(|e| read_dir_error(dir, &e))?;
        des.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(des
            .into_iter()
            .map(|de| {
                let size = self.0.symlink_metadata(Path::new(&gopath::join(&[dir, &de.name]))).map_or(0, |m| m.len as i64);
                Entry { is_dir: de.file_type == FileType::Dir, size, name: de.name }
            })
            .collect())
    }

    fn read_file(&self, path: &str) -> Result<Vec<u8>, String> {
        self.0.read(Path::new(path)).map_err(|e| crate::detect::path_error("open", path, &e))
    }
}

/// Go's `os.ReadDir` error: the open fails, or reading a non-directory does.
pub fn read_dir_error(dir: &str, e: &std::io::Error) -> String {
    const ENOTDIR: i32 = 20;
    let op = if e.raw_os_error() == Some(ENOTDIR) { "readdirent" } else { "open" };
    crate::detect::path_error(op, dir, e)
}

/// The structural health of one store.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Store {
    pub path: String,
    pub table_files: i64,
    pub table_bytes: i64,
    pub log_files: i64,
    pub log_bytes: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub manifest_file: String,
    pub manifest_ok: bool,
    pub total_bytes: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub problems: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub error: String,
}

/// The stores checked and how many have problems. No stores is Go's nil slice, `null`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub stores: Option<Vec<Store>>,
    pub scanned: i64,
    pub problems: i64,
}

/// Go's `Check`: each path inspected, in order.
pub fn check(paths: &[String], deps: &dyn Deps) -> Report {
    let mut rep = Report::default();
    for p in paths {
        let s = inspect(p, deps);
        if !s.error.is_empty() || !s.problems.is_empty() {
            rep.problems += 1;
        }
        rep.stores.get_or_insert_with(Vec::new).push(s);
    }
    rep.scanned = rep.stores.as_ref().map_or(0, |s| s.len() as i64);
    rep
}

/// Go's `Inspect`: the health of the store directory `dir`.
pub fn inspect(dir: &str, deps: &dyn Deps) -> Store {
    let mut s = Store { path: dir.to_string(), ..Store::default() };
    let entries = match deps.read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            s.error = format!("read {dir}: {e}");
            return s;
        }
    };
    let mut names = std::collections::BTreeSet::new();
    let mut has_current = false;
    let mut largest_log = 0i64;
    for e in entries.iter().filter(|e| !e.is_dir) {
        names.insert(e.name.as_str());
        s.total_bytes += e.size;
        if e.name == "CURRENT" {
            has_current = true;
        } else if e.name.ends_with(".ldb") || e.name.ends_with(".sst") {
            s.table_files += 1;
            s.table_bytes += e.size;
        } else if e.name.ends_with(".log") {
            s.log_files += 1;
            s.log_bytes += e.size;
            largest_log = largest_log.max(e.size);
        }
    }
    resolve_manifest(&mut s, dir, has_current, &names, deps);
    if s.table_files > COMPACTION_BACKLOG_TABLES {
        s.problems.push(format!("compaction backlog: {} table files", s.table_files));
    }
    // The largest single log, not the aggregate: several normal logs can sum past the threshold
    // without any one being oversized.
    if largest_log > LOG_BLOAT_THRESHOLD {
        s.problems.push(format!(
            "write-ahead log bloat: a log file is {largest_log} bytes ({} total across {} log(s))",
            s.log_bytes, s.log_files
        ));
    }
    s
}

/// Go's `resolveManifest`: whether CURRENT names a manifest file that exists.
fn resolve_manifest(s: &mut Store, dir: &str, has_current: bool, names: &std::collections::BTreeSet<&str>, deps: &dyn Deps) {
    if !has_current {
        s.problems.push("no CURRENT file (not an initialized LevelDB store)".into());
        return;
    }
    let Ok(raw) = deps.read_file(&gopath::join(&[dir, "CURRENT"])) else {
        s.problems.push("unreadable CURRENT file".into());
        return;
    };
    let name = go_trim_space(&String::from_utf8_lossy(&raw)).to_string();
    s.manifest_file.clone_from(&name);
    if name.is_empty() {
        s.problems.push("empty CURRENT file".into());
    } else if !name.starts_with("MANIFEST-") {
        s.problems.push(format!("CURRENT does not name a manifest: {name}"));
    } else if names.contains(name.as_str()) {
        s.manifest_ok = true;
    } else {
        s.problems.push(format!("CURRENT points to missing manifest {name}"));
    }
}

/// Go's `strings.TrimSpace`: ASCII and Unicode white space at both ends.
pub fn go_trim_space(s: &str) -> &str {
    s.trim_matches(char::is_whitespace)
}

/// Go's `Discover`: the directories under `root` (itself included) that hold a CURRENT file,
/// sorted. Symlinked directories are not followed.
pub fn discover(root: &str, deps: &dyn Deps) -> Vec<String> {
    let mut stores = Vec::new();
    walk(root, deps, &mut stores);
    stores.sort();
    stores
}

fn walk(dir: &str, deps: &dyn Deps, stores: &mut Vec<String>) {
    let Ok(entries) = deps.read_dir(dir) else { return };
    if entries.iter().any(|e| !e.is_dir && e.name == "CURRENT") {
        stores.push(dir.to_string());
    }
    for e in entries.iter().filter(|e| e.is_dir) {
        walk(&gopath::join(&[dir, &e.name]), deps, stores);
    }
}

#[cfg(test)]
mod tests;

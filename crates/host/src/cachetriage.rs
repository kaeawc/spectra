//! Classifies the subdirectories of a cache root (typically `~/Library/Caches`) as safe,
//! regenerable or risky to delete, and reports how much space could be reclaimed (Go's
//! `internal/cachetriage`). It only reads the filesystem; it never deletes anything.

use std::io;
use std::path::Path;

use serde::Serialize;
use spectra_base::fs::{FileType, Fs};
use spectra_base::gojson;

use crate::goerr;
use crate::pressure::gopath;

/// Bounds the per-subdirectory walk so a pathological tree cannot stall triage; sizing stops
/// contributing markers past it but keeps summing.
const SCAN_FILE_LIMIT: i64 = 50_000;

/// Name fragments of build and tooling caches that are always safe to clear, matched
/// case-insensitively against the subdirectory name.
const SAFE_MARKERS: [&str; 19] = [
    "go-build",
    "gomod",
    "npm",
    "_cacache",
    "yarn",
    "pnpm",
    "pip",
    "cocoapods",
    "homebrew",
    "node-gyp",
    "ms-playwright",
    "puppeteer",
    "electron",
    "esbuild",
    "typescript",
    "carthage",
    "deno",
    "gradle",
    "cargo",
];

/// Name fragments that suggest real data rather than a cache, matched case-insensitively.
const RISKY_NAME_FRAGMENTS: [&str; 12] =
    ["cookie", "credential", "token", "account", "session", "keychain", ".sqlite", ".db", ".ldb", ".realm", "leveldb", "indexeddb"];

/// The reclamation classification of a cache subdirectory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// A pure build or tooling cache that fully reconstructs from source or network.
    Safe,
    /// An ordinary app runtime cache the app rebuilds; the default when nothing else matches.
    Regenerable,
    /// Holds markers of real, non-regenerable data mislabeled as cache; review before deleting.
    Risky,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Safe => "safe",
            Class::Regenerable => "regenerable",
            Class::Risky => "risky",
        }
    }
}

impl Serialize for Class {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

/// One cache subdirectory's triage result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Entry {
    pub path: String,
    pub name: String,
    pub size_bytes: i64,
    pub class: Class,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub reason: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub incomplete: bool,
}

/// Whether a subdirectory scan saw everything. An incomplete or truncated scan cannot prove a
/// directory holds no real data, so triage must not classify it as reclaimable.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScanResult {
    /// The per-directory file limit was reached.
    pub truncated: bool,
    /// One or more entries could not be read.
    pub incomplete: bool,
}

impl ScanResult {
    fn partial(self) -> bool {
        self.truncated || self.incomplete
    }
}

/// The triage of every subdirectory of a cache root (Go's `Report`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    pub root: String,
    /// Null when the root has no subdirectories, as Go's nil slice.
    pub entries: Option<Vec<Entry>>,
    pub total_bytes: i64,
    pub reclaimable_bytes: i64,
    pub risky_bytes: i64,
}

type SubdirsFn<'a> = dyn Fn(&str) -> Result<Vec<String>, String> + 'a;
type ScanFn<'a> = dyn Fn(&str, &mut dyn FnMut(&str, i64)) -> (ScanResult, Option<String>) + 'a;

/// Injects filesystem access so triage can be tested without real caches (Go's `Deps`).
pub struct Deps<'a> {
    /// The immediate child directory names of a root; the error carries Go's text.
    pub subdirs: Box<SubdirsFn<'a>>,
    /// Calls the visitor for each file under a directory (bounded) with its base name and size, and
    /// returns whether the scan was complete; the second value is set when the subtree could not be
    /// walked at all.
    pub scan: Box<ScanFn<'a>>,
}

impl<'a> Deps<'a> {
    /// Go's `DefaultDeps`, reading `fs`.
    pub fn for_fs(fs: &'a dyn Fs) -> Deps<'a> {
        Deps {
            subdirs: Box::new(move |root| {
                let entries = fs.read_dir(Path::new(root)).map_err(|e| read_dir_error(root, &e))?;
                Ok(entries.into_iter().filter(|e| e.file_type == FileType::Dir).map(|e| e.name).collect())
            }),
            scan: Box::new(move |dir, visit| (scan_dir(fs, dir, visit), None)),
        }
    }
}

/// `os.ReadDir`'s error: `open` when the directory cannot be opened, `readdirent` when it opens
/// but is not a directory.
fn read_dir_error(root: &str, e: &io::Error) -> String {
    let op = if e.kind() == io::ErrorKind::NotADirectory { "readdirent" } else { "open" };
    goerr::path_error(op, root, e)
}

/// `filepath.WalkDir` over `dir` with Go's callback: a failure to read anything marks the scan
/// incomplete and the walk goes on; more than [`SCAN_FILE_LIMIT`] files truncates it.
fn scan_dir(fs: &dyn Fs, dir: &str, visit: &mut dyn FnMut(&str, i64)) -> ScanResult {
    let mut s = Scanner { fs, visit, res: ScanResult::default(), count: 0 };
    match fs.symlink_metadata(Path::new(dir)) {
        Err(_) => s.res.incomplete = true,
        Ok(info) if info.file_type == FileType::Dir => {
            s.dir(dir);
        }
        Ok(info) => {
            s.file(&gopath::base(dir), i64::try_from(info.len).unwrap_or(i64::MAX));
        }
    }
    s.res
}

struct Scanner<'a, 'v> {
    fs: &'a dyn Fs,
    visit: &'v mut dyn FnMut(&str, i64),
    res: ScanResult,
    count: i64,
}

impl Scanner<'_, '_> {
    /// Walks one directory; `false` stops the whole walk (Go's `SkipAll`).
    fn dir(&mut self, path: &str) -> bool {
        let Ok(entries) = self.fs.read_dir(Path::new(path)) else {
            self.res.incomplete = true;
            return true;
        };
        for e in entries {
            let child = gopath::join(&[path, &e.name]);
            let go_on = if e.file_type == FileType::Dir { self.dir(&child) } else { self.entry(&child, &e.name) };
            if !go_on {
                return false;
            }
        }
        true
    }

    fn entry(&mut self, path: &str, name: &str) -> bool {
        self.count += 1;
        if self.count > SCAN_FILE_LIMIT {
            self.res.truncated = true;
            return false;
        }
        match self.fs.symlink_metadata(Path::new(path)) {
            Ok(info) => (self.visit)(name, i64::try_from(info.len).unwrap_or(i64::MAX)),
            Err(_) => self.res.incomplete = true,
        }
        true
    }

    fn file(&mut self, name: &str, size: i64) {
        self.count += 1;
        (self.visit)(name, size);
    }
}

/// Go's `Triage`: classifies every subdirectory of `root` and totals the reclaimable and risky
/// bytes. The error is the text of failing to list `root`.
pub fn triage(root: &str, deps: &Deps<'_>) -> Result<Report, String> {
    let subs = (deps.subdirs)(root)?;
    let mut rep = Report { root: root.to_string(), entries: None, total_bytes: 0, reclaimable_bytes: 0, risky_bytes: 0 };
    let mut entries = Vec::new();
    for name in subs {
        let dir = gopath::join(&[root, &name]);
        let mut size = 0i64;
        let mut markers: Vec<&'static str> = Vec::new();
        let (res, scan_err) = (deps.scan)(&dir, &mut |file_name, sz| {
            size += sz;
            if let Some(m) = risky_marker(file_name).filter(|_| markers.len() < 5) {
                markers.push(m);
            }
        });
        let incomplete = res.partial() || scan_err.is_some();
        let (class, reason) = classify(&name, &markers, incomplete);
        entries.push(Entry { path: dir, name, size_bytes: size, class, reason, incomplete });
        rep.total_bytes += size;
        // Only a fully scanned, non-risky directory counts as reclaimable; an incomplete scan
        // (unreadable entries, truncation, or an error) is held back so the user never deletes a
        // directory that was not fully inspected.
        if class == Class::Risky {
            rep.risky_bytes += size;
        } else {
            rep.reclaimable_bytes += size;
        }
    }
    entries.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    if !entries.is_empty() {
        rep.entries = Some(entries);
    }
    Ok(rep)
}

/// Decides a subdirectory's class from its name, any risky markers found in its subtree, and
/// whether the scan was complete. Risky data, and an incomplete scan that cannot rule it out, win
/// over a safe-looking name.
pub fn classify(name: &str, markers: &[&str], incomplete: bool) -> (Class, String) {
    if !markers.is_empty() {
        return (Class::Risky, format!("contains possible non-cache data: {}", markers.join(", ")));
    }
    if incomplete {
        return (Class::Risky, "scan incomplete (unreadable or truncated) \u{2014} held back from reclaimable".to_string());
    }
    let lname = name.to_lowercase();
    if let Some(m) = SAFE_MARKERS.iter().find(|m| lname.contains(*m)) {
        return (Class::Safe, format!("build/tooling cache ({m})"));
    }
    (Class::Regenerable, "app runtime cache".to_string())
}

/// The risky fragment a file name matches, in Go's order, if any.
pub fn risky_marker(name: &str) -> Option<&'static str> {
    let lname = name.to_lowercase();
    RISKY_NAME_FRAGMENTS.iter().find(|f| lname.contains(*f)).copied()
}

#[cfg(test)]
mod tests;

//! The `.hprof` files a JVM's `-XX:+HeapDumpOnOutOfMemoryError` would have written (Go's
//! `internal/heapdump`): inside `-XX:HeapDumpPath` (a file or a directory) or, without that
//! flag, the JVM's working directory under the default `java_pid<PID>.hprof` name. A dump on
//! disk is strong evidence an OOM already happened, and `spectra jvm heap-hprof` reads it.

use std::path::Path;

use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};
use spectra_base::fs::{FileInfo, FileType, Fs};
use spectra_base::gojson::{self, GoTime};
use spectra_host::pressure::gopath;

/// A HeapDumpPath like `/tmp` can hold many entries: read a bounded prefix of each directory and
/// keep only the newest dumps.
pub const MAX_DIR_ENTRIES: usize = 1000;
pub const MAX_DUMPS: usize = 10;

pub const SOURCE_HEAP_DUMP_PATH: &str = "heap_dump_path";
pub const SOURCE_WORKING_DIR: &str = "working_dir";

const HPROF_EXT: &str = ".hprof";

/// One `.hprof` file on disk (Go's `Dump`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Dump {
    pub path: String,
    pub size_bytes: i64,
    pub mod_time: GoTime,
    pub source: String,
    /// The pid in a `java_pid<PID>.hprof` name; 0 otherwise.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub dump_pid: i64,
}

/// One JVM whose dumps to look for (Go's `Request`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Request {
    pub pid: i64,
    /// The raw `-XX:HeapDumpPath` value; may hold `%p`.
    pub heap_dump_path: String,
    pub working_dir: String,
}

/// Go's `HeapDumpPathFromArgs`: the last `-XX:HeapDumpPath` in VM args (the JVM honours the
/// last), quotes trimmed; empty when absent.
pub fn heap_dump_path_from_args(vm_args: &str) -> String {
    const PREFIX: &str = "-XX:HeapDumpPath=";
    let mut path = String::new();
    for tok in vm_args.split_whitespace() {
        if let Some(v) = tok.strip_prefix(PREFIX) {
            path = v.trim_matches(['"', '\'']).to_string();
        }
    }
    path
}

/// Go's `PIDFromName`: the pid in the JVM's default dump name, `java_pid<PID>.hprof`.
pub fn pid_from_name(name: &str) -> Option<i64> {
    let digits = name.strip_prefix("java_pid")?.strip_suffix(HPROF_EXT)?;
    spectra_host::goerr::parse_int(digits).ok().filter(|&p| p > 0)
}

/// Go's `Find`: the dumps attributable to `req`, newest first, at most [`MAX_DUMPS`]. A
/// configured HeapDumpPath wins: a directory yields every `.hprof` in it, a file that file.
/// Without one, the working directory is searched for `java_pid<PID>.hprof` names only. I/O
/// errors yield no dumps. Modification times are shown in `tz` (Go's `time.Local`).
pub fn find(fs: &dyn Fs, req: &Request, tz: &TimeZone) -> Vec<Dump> {
    if req.heap_dump_path.is_empty() {
        if req.working_dir.is_empty() {
            return Vec::new();
        }
        return newest(scan_dir(fs, &req.working_dir, SOURCE_WORKING_DIR, req.pid, false, tz));
    }
    let Some(path) = resolve_path(req) else { return Vec::new() };
    let Ok(info) = fs.metadata(Path::new(&path)) else { return Vec::new() };
    match info.file_type {
        FileType::Dir => newest(scan_dir(fs, &path, SOURCE_HEAP_DUMP_PATH, req.pid, true, tz)),
        FileType::File => vec![new_dump(&path, &info, SOURCE_HEAP_DUMP_PATH, tz)],
        _ => Vec::new(),
    }
}

/// Go's `resolvePath`: `%p` expanded, a relative path anchored at the working directory (none
/// without one), as the JVM does.
fn resolve_path(req: &Request) -> Option<String> {
    let path = req.heap_dump_path.replace("%p", &req.pid.to_string());
    if path.starts_with('/') {
        return Some(gopath::clean(&path));
    }
    if req.working_dir.is_empty() {
        return None;
    }
    Some(gopath::join(&[&req.working_dir, &path]))
}

/// Go's `scanDir`: the `.hprof` files in `dir`. The JVM's own `java_pid<pid>.hprof` is looked
/// up by name first, so a directory larger than [`MAX_DIR_ENTRIES`] cannot hide it.
fn scan_dir(fs: &dyn Fs, dir: &str, src: &str, pid: i64, any_name: bool, tz: &TimeZone) -> Vec<Dump> {
    let mut dumps = Vec::new();
    let mut expected = String::new();
    if pid > 0 {
        let name = format!("java_pid{pid}{HPROF_EXT}");
        let path = gopath::join(&[dir, &name]);
        if let Ok(info) = fs.metadata(Path::new(&path))
            && info.file_type == FileType::File
        {
            dumps.push(new_dump(&path, &info, src, tz));
            expected = name;
        }
    }
    let Ok(mut entries) = fs.read_dir(Path::new(dir)) else { return dumps };
    entries.truncate(MAX_DIR_ENTRIES);
    for e in entries {
        if e.name == expected || e.file_type == FileType::Dir || !e.name.ends_with(HPROF_EXT) {
            continue;
        }
        if pid_from_name(&e.name).is_none() && !any_name {
            continue;
        }
        let path = gopath::join(&[dir, &e.name]);
        match fs.symlink_metadata(Path::new(&path)) {
            Ok(info) if info.file_type == FileType::File => dumps.push(new_dump(&path, &info, src, tz)),
            _ => {}
        }
    }
    dumps
}

fn new_dump(path: &str, info: &FileInfo, src: &str, tz: &TimeZone) -> Dump {
    let (secs, nanos) = info.modified.unwrap_or((0, 0));
    let instant = jiff::Timestamp::new(secs, nanos as i32).unwrap_or(jiff::Timestamp::UNIX_EPOCH);
    Dump {
        path: path.to_string(),
        size_bytes: i64::try_from(info.len).unwrap_or(i64::MAX),
        mod_time: GoTime { instant, offset: tz.to_offset(instant) },
        source: src.to_string(),
        dump_pid: pid_from_name(&gopath::base(path)).unwrap_or(0),
    }
}

/// Go's `newest`: by modification time, newest first, then path; at most [`MAX_DUMPS`].
fn newest(mut dumps: Vec<Dump>) -> Vec<Dump> {
    dumps.sort_by(|a, b| b.mod_time.instant.cmp(&a.mod_time.instant).then_with(|| a.path.cmp(&b.path)));
    dumps.truncate(MAX_DUMPS);
    dumps
}

#[cfg(test)]
mod tests;

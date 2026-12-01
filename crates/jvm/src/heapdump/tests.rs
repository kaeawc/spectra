//! Go's `heapdump_test.go`, over an in-memory tree with modification times.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use spectra_base::fs::DirEntry;

use super::*;

/// Files (size, mtime seconds) and directories.
#[derive(Default)]
struct Tree {
    files: BTreeMap<PathBuf, (u64, i64)>,
    dirs: Vec<PathBuf>,
}

impl Tree {
    fn file(mut self, path: &str, size: u64, mtime: i64) -> Tree {
        self.files.insert(PathBuf::from(path), (size, mtime));
        self
    }

    fn dir(mut self, path: &str) -> Tree {
        self.dirs.push(PathBuf::from(path));
        self
    }

    fn is_dir(&self, p: &Path) -> bool {
        self.dirs.iter().any(|d| d == p) || self.files.keys().chain(&self.dirs).any(|k| k.starts_with(p) && k != p)
    }
}

fn info(file_type: FileType, len: u64, mtime: i64) -> FileInfo {
    FileInfo { file_type, len, mode: 0o644, modified: Some((mtime, 0)), dev: 0, ino: 0, ctime: None, uid: 0, nlink: 1, blocks: 0 }
}

impl Fs for Tree {
    fn read(&self, _: &Path) -> io::Result<Vec<u8>> {
        Err(io::Error::from_raw_os_error(2))
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        if !self.is_dir(path) {
            return Err(io::Error::from_raw_os_error(2));
        }
        let mut names = BTreeMap::new();
        for k in self.files.keys().chain(&self.dirs) {
            let Ok(rest) = k.strip_prefix(path) else { continue };
            let mut parts = rest.iter();
            let Some(first) = parts.next().and_then(|p| p.to_str()) else { continue };
            let child = path.join(first);
            let t = if self.is_dir(&child) { FileType::Dir } else { FileType::File };
            names.insert(first.to_string(), t);
        }
        Ok(names.into_iter().map(|(name, file_type)| DirEntry { name, file_type }).collect())
    }

    fn metadata(&self, path: &Path) -> io::Result<FileInfo> {
        if let Some(&(size, mtime)) = self.files.get(path) {
            return Ok(info(FileType::File, size, mtime));
        }
        if self.is_dir(path) {
            return Ok(info(FileType::Dir, 0, 0));
        }
        Err(io::Error::from_raw_os_error(2))
    }

    fn symlink_metadata(&self, path: &Path) -> io::Result<FileInfo> {
        self.metadata(path)
    }

    fn read_link(&self, _: &Path) -> io::Result<PathBuf> {
        Err(io::Error::from_raw_os_error(22))
    }
}

const OLD: i64 = 1_767_225_600; // 2026-01-01T00:00:00Z

fn req(pid: i64, path: &str, wd: &str) -> Request {
    Request { pid, heap_dump_path: path.into(), working_dir: wd.into() }
}

fn find_utc(fs: &dyn Fs, r: &Request) -> Vec<Dump> {
    find(fs, r, &TimeZone::UTC)
}

#[test]
fn heap_dump_path_from_args_takes_the_last() {
    for (input, want) in [
        ("", ""),
        ("-Xmx1g", ""),
        ("-XX:HeapDumpPath=/var/dumps", "/var/dumps"),
        ("-XX:HeapDumpPath=/a -XX:HeapDumpPath=/b", "/b"),
        ("-XX:HeapDumpPath=\"/q/x.hprof\" -Xmx1g", "/q/x.hprof"),
    ] {
        assert_eq!(heap_dump_path_from_args(input), want, "{input}");
    }
}

#[test]
fn pid_from_default_names() {
    for (name, want) in [
        ("java_pid123.hprof", Some(123)),
        ("java_pid.hprof", None),
        ("java_pidx.hprof", None),
        ("java_pid0.hprof", None),
        ("heap.hprof", None),
        ("java_pid12.txt", None),
    ] {
        assert_eq!(pid_from_name(name), want, "{name}");
    }
}

#[test]
fn find_in_heap_dump_path_directory() {
    let fs = Tree::default()
        .file("/d/java_pid42.hprof", 10, OLD + 3600)
        .file("/d/custom.hprof", 5, OLD)
        .file("/d/notes.txt", 1, OLD)
        .dir("/d/sub.hprof");
    let dumps = find_utc(&fs, &req(42, "/d", ""));
    assert_eq!(dumps.len(), 2, "{dumps:?}");
    assert_eq!(
        (dumps[0].path.as_str(), dumps[0].dump_pid, dumps[0].size_bytes, dumps[0].source.as_str()),
        ("/d/java_pid42.hprof", 42, 10, SOURCE_HEAP_DUMP_PATH)
    );
    assert_eq!(dumps[0].mod_time.instant.as_second(), OLD + 3600);
    assert_eq!((dumps[1].path.as_str(), dumps[1].dump_pid), ("/d/custom.hprof", 0));
    let json = String::from_utf8(spectra_base::gojson::to_vec(&dumps[1]).expect("json")).expect("utf8");
    assert_eq!(json, r#"{"path":"/d/custom.hprof","size_bytes":5,"mod_time":"2026-01-01T00:00:00Z","source":"heap_dump_path"}"#);
}

#[test]
fn find_file_with_pid_placeholder_and_relative_paths() {
    let fs = Tree::default().file("/d/svc-7.hprof", 3, OLD).file("/wd/dumps/x.hprof", 1, OLD);
    let dumps = find_utc(&fs, &req(7, "/d/svc-%p.hprof", ""));
    assert_eq!(dumps.iter().map(|d| d.path.as_str()).collect::<Vec<_>>(), ["/d/svc-7.hprof"]);
    let dumps = find_utc(&fs, &req(1, "dumps", "/wd"));
    assert_eq!(dumps.iter().map(|d| d.path.as_str()).collect::<Vec<_>>(), ["/wd/dumps/x.hprof"]);
    assert!(find_utc(&fs, &req(1, "dumps", "")).is_empty(), "no anchor for a relative path");
}

#[test]
fn find_working_dir_default_names_only() {
    let fs = Tree::default().file("/wd/java_pid99.hprof", 1, OLD).file("/wd/fixture.hprof", 1, OLD);
    let dumps = find_utc(&fs, &req(5, "", "/wd"));
    assert_eq!(dumps.len(), 1);
    assert_eq!((dumps[0].dump_pid, dumps[0].source.as_str()), (99, SOURCE_WORKING_DIR));
}

#[test]
fn heap_dump_path_skips_working_dir_and_nothing_configured() {
    let fs = Tree::default().file("/wd/java_pid5.hprof", 1, OLD);
    assert!(find_utc(&fs, &req(5, "/wd/missing", "/wd")).is_empty());
    assert!(find_utc(&fs, &req(5, "", "")).is_empty());
}

#[test]
fn find_caps_at_max_dumps_newest_first() {
    let mut fs = Tree::default();
    for i in 0..MAX_DUMPS + 5 {
        fs = fs.file(&format!("/d/d{i:02}.hprof"), 1, OLD + 60 * i as i64);
    }
    let dumps = find_utc(&fs, &req(1, "/d", ""));
    assert_eq!(dumps.len(), MAX_DUMPS);
    assert_eq!(dumps[0].path, format!("/d/d{:02}.hprof", MAX_DUMPS + 4));
}

#[test]
fn own_dump_survives_a_large_directory() {
    let mut fs = Tree::default();
    for i in 0..MAX_DIR_ENTRIES + 100 {
        fs = fs.file(&format!("/d/a{i:04}.hprof"), 1, OLD);
    }
    fs = fs.file("/d/java_pid5.hprof", 1, OLD + 3600);
    let dumps = find_utc(&fs, &req(5, "/d", ""));
    assert_eq!(dumps[0].dump_pid, 5);
    assert_eq!(dumps.iter().filter(|d| d.dump_pid == 5).count(), 1);
}

#[test]
fn mod_time_is_shown_in_the_local_zone() {
    let fs = Tree::default().file("/d/x.hprof", 1, OLD);
    let tz = TimeZone::fixed(jiff::tz::Offset::from_seconds(-6 * 3600).expect("offset"));
    let dumps = find(&fs, &req(1, "/d", ""), &tz);
    let json = String::from_utf8(spectra_base::gojson::to_vec(&dumps[0].mod_time).expect("json")).expect("utf8");
    assert_eq!(json, r#""2025-12-31T18:00:00-06:00""#);
}

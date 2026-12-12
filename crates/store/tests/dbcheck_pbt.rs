//! dbcheck: SQLite discovery over an in-memory tree and the report arithmetic for unreadable files.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use spectra_base::fs::{DirEntry, FileInfo, FileType, Fs};
use spectra_base::gojson;
use spectra_store::dbcheck::{self, Deps, is_sqlite};
use spectra_store::dbinspect::SqlitePaths;
use tear_pbt::prelude::*;

#[derive(Clone, Debug)]
struct MemFs(BTreeMap<String, Vec<u8>>);

fn info(file_type: FileType, len: usize) -> FileInfo {
    FileInfo { file_type, len: len as u64, mode: 0o644, modified: None, dev: 0, ino: 0, ctime: None, nlink: 1, uid: 0, blocks: 0 }
}

impl MemFs {
    fn is_dir(&self, p: &str) -> bool {
        let prefix = format!("{}/", p.trim_end_matches('/'));
        p == "/" || self.0.keys().any(|k| k.starts_with(&prefix))
    }
}

impl Fs for MemFs {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.0.get(path.to_str().unwrap_or_default()).cloned().ok_or_else(|| io::ErrorKind::NotFound.into())
    }
    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        let dir = path.to_str().unwrap_or_default();
        if !self.is_dir(dir) {
            return Err(io::ErrorKind::NotFound.into());
        }
        let prefix = format!("{}/", dir.trim_end_matches('/'));
        let mut seen: BTreeMap<String, FileType> = BTreeMap::new();
        for k in self.0.keys().filter_map(|k| k.strip_prefix(&prefix)) {
            match k.split_once('/') {
                Some((d, _)) => seen.insert(d.to_string(), FileType::Dir),
                None => seen.insert(k.to_string(), FileType::File),
            };
        }
        Ok(seen.into_iter().map(|(name, file_type)| DirEntry { name, file_type }).collect())
    }
    fn metadata(&self, path: &Path) -> io::Result<FileInfo> {
        self.symlink_metadata(path)
    }
    fn symlink_metadata(&self, path: &Path) -> io::Result<FileInfo> {
        let p = path.to_str().unwrap_or_default();
        match self.0.get(p) {
            Some(b) => Ok(info(FileType::File, b.len())),
            None if self.is_dir(p) => Ok(info(FileType::Dir, 0)),
            None => Err(io::ErrorKind::NotFound.into()),
        }
    }
    fn read_link(&self, _: &Path) -> io::Result<PathBuf> {
        Err(io::ErrorKind::InvalidInput.into())
    }
}

struct Host;

impl SqlitePaths for Host {
    fn host_path(&self, path: &str) -> PathBuf {
        PathBuf::from(path)
    }
}

fn contents() -> Gen<Vec<u8>> {
    gens::frequency([
        (2, gens::vec(gens::u8_range(0..=255), 0..=20)),
        (2, gens::vec(gens::u8_range(0..=255), 0..=6).map(|tail| [b"SQLite format 3\0".to_vec(), tail].concat())),
        (1, gens::constant_from([b"SQLite format 3".to_vec(), b"SQLite format 3\0"[..15].to_vec(), b"sqlite format 3\0".to_vec()])),
    ])
}

fn tree() -> Gen<MemFs> {
    let seg = gens::constant_from(["a", "b", "c.db", "Z", "m"]);
    let path = gens::vec(seg, 1..=3).map(|s| format!("/root/{}", s.join("/")));
    gens::vec(gens::tuple((path, contents())), 0..=8).map(|files| {
        let mut m = BTreeMap::new();
        for (p, c) in files {
            // A file cannot also be a directory: drop paths that would clash.
            let clash = m.keys().any(|k: &String| k.starts_with(&format!("{p}/")) || p.starts_with(&format!("{k}/")));
            if !clash {
                m.insert(p, c);
            }
        }
        MemFs(m)
    })
}

#[tear_pbt::test]
fn discover_returns_exactly_the_sqlite_files_sorted() {
    property(tree(), |cx, fs| {
        let want: Vec<String> = fs.0.iter().filter(|(_, c)| is_sqlite(c)).map(|(p, _)| p.clone()).collect();
        let got = dbcheck::discover("/root", &fs);
        cx.collect(if want.is_empty() { "none" } else { "some" });
        prop_assert_eq!(got.clone(), want);
        prop_assert!(got.windows(2).all(|w| w[0] < w[1]));
        // A file root is its own result when it is a database.
        for (p, c) in &fs.0 {
            prop_assert_eq!(dbcheck::discover(p, &fs), if is_sqlite(c) { vec![p.clone()] } else { Vec::new() });
        }
        prop_assert_eq!(dbcheck::discover("/missing", &fs), Vec::<String>::new());
    })
    .check();
}

#[tear_pbt::test]
fn is_sqlite_needs_the_whole_sixteen_byte_header() {
    property(gens::bytes().max_len(24), |_cx, b| {
        prop_assert_eq!(is_sqlite(&b), b.starts_with(b"SQLite format 3\0"));
    })
    .check();
}

#[tear_pbt::test]
fn unreadable_databases_are_counted_as_problems() {
    let name = gens::constant_from(["a.db", "b.db", "c.db"]);
    property(gens::vec(name, 0..=3), |cx, names| {
        let paths: Vec<String> = names.iter().map(|n| format!("/nonexistent-spectra-pbt/{n}")).collect();
        let fs = MemFs(BTreeMap::new());
        let rep = dbcheck::check(&paths, &Deps { fs: &fs, paths: &Host });
        cx.collect(format!("{} paths", paths.len()));
        prop_assert_eq!(rep.scanned, paths.len() as i64);
        prop_assert_eq!(rep.problems, paths.len() as i64);
        prop_assert_eq!(rep.databases.is_none(), paths.is_empty());
        for (db, p) in rep.databases.iter().flatten().zip(&paths) {
            prop_assert_eq!(&db.path, p);
            prop_assert!(!db.error.is_empty() && !db.integrity_ok);
        }
        // `null` for no databases, an array otherwise.
        let json = String::from_utf8(gojson::to_vec(&rep).expect("json")).expect("utf8");
        prop_assert!(json.starts_with(if paths.is_empty() { "{\"databases\":null," } else { "{\"databases\":[" }), "{json}");
    })
    .check();
}

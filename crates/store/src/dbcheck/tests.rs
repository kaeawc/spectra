//! The ported `internal/dbcheck` tests (`dbcheck_test.go`), on real temp files.
#![allow(clippy::disallowed_methods)]

use std::io;
use std::path::{Path, PathBuf};

use spectra_base::fs::{FileInfo, OsFs};

use super::*;
use crate::dbinspect::tests::TempDir;

struct Host;

impl SqlitePaths for Host {
    fn host_path(&self, path: &str) -> PathBuf {
        PathBuf::from(path)
    }
}

fn make_db(path: &Path, setup: &str) {
    let db = Connection::open(path).expect("open");
    db.execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB)").expect("create");
    db.execute_batch(setup).expect("setup");
}

fn deps() -> Deps<'static> {
    Deps { fs: &OsFs, paths: &Host }
}

#[test]
fn is_sqlite_matches_the_header() {
    assert!(is_sqlite(b"SQLite format 3\0rest"));
    assert!(!is_sqlite(b"not a database at all"));
    assert!(!is_sqlite(b"short"));
}

#[test]
fn fragmentation_pct_rounds_to_one_decimal() {
    for (free, pages, want) in [(0, 100, 0.0), (25, 100, 25.0), (1, 3, 33.3), (5, 0, 0.0)] {
        assert_eq!(fragmentation_pct(free, pages), want, "{free}/{pages}");
    }
}

#[test]
fn healthy_db() {
    let dir = TempDir::new();
    let path = dir.path().join("good.db");
    make_db(&path, "INSERT INTO t(v) VALUES (zeroblob(64))");
    let rep = check(&[path.to_string_lossy().into_owned()], &deps());
    assert_eq!((rep.scanned, rep.problems), (1, 0));
    let db = &rep.databases.expect("dbs")[0];
    assert!(db.integrity_ok, "{:?}", db.integrity_errors);
    assert!(db.page_size > 0 && db.page_count > 0);
    assert!(db.size_bytes > 0);
}

#[test]
fn reports_free_pages() {
    let dir = TempDir::new();
    let path = dir.path().join("frag.db");
    let mut setup = String::new();
    for _ in 0..2000 {
        setup.push_str("INSERT INTO t(v) VALUES (zeroblob(256));");
    }
    setup.push_str("DELETE FROM t;");
    make_db(&path, &setup);
    let db = check(&[path.to_string_lossy().into_owned()], &deps()).databases.expect("dbs").remove(0);
    assert!(db.freelist_count > 0 && db.fragmentation_pct > 0.0, "{db:?}");
    assert!(db.integrity_ok);
}

struct NoFs;

impl Fs for NoFs {
    fn read(&self, _: &Path) -> io::Result<Vec<u8>> {
        Err(io::ErrorKind::NotFound.into())
    }
    fn read_dir(&self, _: &Path) -> io::Result<Vec<spectra_base::fs::DirEntry>> {
        Err(io::ErrorKind::NotFound.into())
    }
    fn metadata(&self, _: &Path) -> io::Result<FileInfo> {
        Err(io::ErrorKind::NotFound.into())
    }
    fn symlink_metadata(&self, _: &Path) -> io::Result<FileInfo> {
        Err(io::ErrorKind::NotFound.into())
    }
    fn read_link(&self, _: &Path) -> io::Result<PathBuf> {
        Err(io::ErrorKind::NotFound.into())
    }
}

#[test]
fn open_error_is_recorded() {
    let dir = TempDir::new();
    let missing = dir.path().join("whatever.db").to_string_lossy().into_owned();
    let rep = check(std::slice::from_ref(&missing), &Deps { fs: &NoFs, paths: &Host });
    let db = &rep.databases.expect("dbs")[0];
    assert_eq!(rep.problems, 1);
    assert!(db.error.starts_with(&format!("read {missing}: ")), "{}", db.error);
}

/// A filesystem that reports one WAL size and passes everything else through.
struct WalFs(String, u64);

impl Fs for WalFs {
    fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
        OsFs.read(p)
    }
    fn read_dir(&self, p: &Path) -> io::Result<Vec<spectra_base::fs::DirEntry>> {
        OsFs.read_dir(p)
    }
    fn metadata(&self, p: &Path) -> io::Result<FileInfo> {
        let mut m = OsFs.metadata(if p.to_string_lossy() == self.0 { p.with_extension("db") } else { p.to_path_buf() }.as_path())?;
        if p.to_string_lossy() == self.0 {
            m.len = self.1;
        }
        Ok(m)
    }
    fn symlink_metadata(&self, p: &Path) -> io::Result<FileInfo> {
        OsFs.symlink_metadata(p)
    }
    fn read_link(&self, p: &Path) -> io::Result<PathBuf> {
        OsFs.read_link(p)
    }
}

#[test]
fn wal_bloat_is_a_problem_only_over_the_threshold() {
    let dir = TempDir::new();
    let path = dir.path().join("wal.db");
    make_db(&path, "");
    let p = path.to_string_lossy().into_owned();
    let over = WalFs(format!("{p}-wal"), (WAL_BLOAT_THRESHOLD + 1) as u64);
    let rep = check(std::slice::from_ref(&p), &Deps { fs: &over, paths: &Host });
    assert_eq!(rep.problems, 1);
    assert!(rep.databases.expect("dbs")[0].wal_bytes > WAL_BLOAT_THRESHOLD);
    let at = WalFs(format!("{p}-wal"), WAL_BLOAT_THRESHOLD as u64);
    assert_eq!(check(std::slice::from_ref(&p), &Deps { fs: &at, paths: &Host }).problems, 0);
    assert!(!is_bloated(&Db { fragmentation_pct: FRAGMENTATION_PROBLEM_PCT, ..Db::default() }));
}

#[test]
fn non_database_file_is_an_error() {
    let dir = TempDir::new();
    let path = dir.path().join("notes.txt");
    std::fs::write(&path, "this is not a database, just some text bytes").expect("write");
    let rep = check(&[path.to_string_lossy().into_owned()], &deps());
    let db = &rep.databases.expect("dbs")[0];
    assert!(!db.error.is_empty(), "{db:?}");
    assert!(db.integrity_errors.is_empty());
    assert_eq!(rep.problems, 1);
}

#[test]
fn discover_finds_databases_by_header() {
    let dir = TempDir::new();
    let db = dir.path().join("app.db");
    make_db(&db, "");
    std::fs::write(dir.path().join("notes.txt"), "hello").expect("write txt");
    std::fs::create_dir(dir.path().join("sub")).expect("sub");
    make_db(&dir.path().join("sub/inner.bin"), "");
    let root = dir.path().to_string_lossy().into_owned();
    let found = discover(&root, &OsFs);
    assert_eq!(found, vec![db.to_string_lossy().into_owned(), format!("{root}/sub/inner.bin")]);
    assert!(discover(&format!("{root}/missing"), &OsFs).is_empty());
}

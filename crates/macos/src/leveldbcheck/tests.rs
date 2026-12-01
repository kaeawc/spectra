use std::collections::BTreeMap;

use super::*;

/// Go's `fakeFS`: dir -> entries, file -> body.
#[derive(Default)]
struct FakeFs {
    dirs: BTreeMap<String, Vec<Entry>>,
    files: BTreeMap<String, String>,
}

impl Deps for FakeFs {
    fn read_dir(&self, dir: &str) -> Result<Vec<Entry>, String> {
        self.dirs.get(dir).cloned().ok_or_else(|| "no such directory".into())
    }
    fn read_file(&self, path: &str) -> Result<Vec<u8>, String> {
        self.files.get(path).map(|s| s.clone().into_bytes()).ok_or_else(|| "no such file".into())
    }
}

fn fake(dirs: &[(&str, Vec<Entry>)], files: &[(&str, &str)]) -> FakeFs {
    FakeFs {
        dirs: dirs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
        files: files.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
    }
}

fn dir(name: &str) -> Entry {
    Entry { name: name.into(), size: 0, is_dir: true }
}

fn has_problem(s: &Store, sub: &str) -> bool {
    s.problems.iter().any(|p| p.contains(sub))
}

// Go: TestInspectHealthyStore.
#[test]
fn inspect_healthy_store() {
    let fs = fake(
        &[(
            "/store",
            vec![
                Entry::file("CURRENT", 16),
                Entry::file("MANIFEST-000001", 200),
                Entry::file("000003.ldb", 4096),
                Entry::file("000004.ldb", 8192),
                Entry::file("000005.log", 1024),
                Entry::file("LOCK", 0),
            ],
        )],
        &[("/store/CURRENT", "MANIFEST-000001\n")],
    );
    let s = inspect("/store", &fs);
    assert!(s.problems.is_empty(), "{:?}", s.problems);
    assert!(s.manifest_ok && s.manifest_file == "MANIFEST-000001");
    assert_eq!((s.table_files, s.table_bytes, s.log_files, s.log_bytes), (2, 12288, 1, 1024));
    assert_eq!(s.total_bytes, 16 + 200 + 4096 + 8192 + 1024);
}

// Go: TestInspectMissingManifest.
#[test]
fn inspect_missing_manifest() {
    let fs =
        fake(&[("/store", vec![Entry::file("CURRENT", 16), Entry::file("000003.ldb", 10)])], &[("/store/CURRENT", "MANIFEST-999999\n")]);
    let s = inspect("/store", &fs);
    assert!(!s.manifest_ok);
    assert!(has_problem(&s, "missing manifest MANIFEST-999999"), "{:?}", s.problems);
}

// Go: TestInspectNoCurrent.
#[test]
fn inspect_no_current() {
    let s = inspect("/store", &fake(&[("/store", vec![Entry::file("random.txt", 5)])], &[]));
    assert!(has_problem(&s, "no CURRENT file"));
}

// Go: TestInspectCompactionBacklog.
#[test]
fn inspect_compaction_backlog() {
    let mut entries = vec![Entry::file("CURRENT", 16), Entry::file("MANIFEST-1", 10)];
    entries.extend((0..=COMPACTION_BACKLOG_TABLES).map(|i| Entry::file(&format!("t{i}.ldb"), 100)));
    let s = inspect("/store", &fake(&[("/store", entries)], &[("/store/CURRENT", "MANIFEST-1")]));
    assert!(has_problem(&s, "compaction backlog"));
}

// Go: TestInspectLogBloat.
#[test]
fn inspect_log_bloat() {
    let entries = vec![Entry::file("CURRENT", 16), Entry::file("MANIFEST-1", 10), Entry::file("000009.log", LOG_BLOAT_THRESHOLD + 1)];
    let s = inspect("/store", &fake(&[("/store", entries)], &[("/store/CURRENT", "MANIFEST-1")]));
    assert!(has_problem(&s, "write-ahead log bloat"));
}

// Go: TestInspectAggregateLogsNotBloat.
#[test]
fn inspect_aggregate_logs_not_bloat() {
    let half = LOG_BLOAT_THRESHOLD / 2 + 1;
    let entries =
        vec![Entry::file("CURRENT", 16), Entry::file("MANIFEST-1", 10), Entry::file("000009.log", half), Entry::file("000010.log", half)];
    let s = inspect("/store", &fake(&[("/store", entries)], &[("/store/CURRENT", "MANIFEST-1")]));
    assert!(!has_problem(&s, "write-ahead log bloat"), "{:?}", s.problems);
    assert_eq!(s.log_bytes, 2 * half);
}

// Go: TestInspectCurrentNotAManifest.
#[test]
fn inspect_current_not_a_manifest() {
    let fs = fake(&[("/store", vec![Entry::file("CURRENT", 16), Entry::file("000003.ldb", 10)])], &[("/store/CURRENT", "000003.ldb")]);
    let s = inspect("/store", &fs);
    assert!(!s.manifest_ok);
    assert!(has_problem(&s, "does not name a manifest"));
}

// Go: TestInspectUnreadableDir.
#[test]
fn inspect_unreadable_dir() {
    assert_eq!(inspect("/missing", &FakeFs::default()).error, "read /missing: no such directory");
}

// Go: TestCheckCountsProblems.
#[test]
fn check_counts_problems() {
    let fs = fake(
        &[("/good", vec![Entry::file("CURRENT", 16), Entry::file("MANIFEST-1", 10)]), ("/bad", vec![Entry::file("CURRENT", 16)])],
        &[("/good/CURRENT", "MANIFEST-1"), ("/bad/CURRENT", "MANIFEST-missing")],
    );
    let rep = check(&["/good".into(), "/bad".into()], &fs);
    assert_eq!((rep.scanned, rep.problems), (2, 1));
}

// Go: TestDiscover.
#[test]
fn discover_finds_nested_stores() {
    let fs = fake(
        &[
            ("/root", vec![dir("IndexedDB"), Entry::file("notes.txt", 0)]),
            ("/root/IndexedDB", vec![dir("a.indexeddb.leveldb")]),
            ("/root/IndexedDB/a.indexeddb.leveldb", vec![Entry::file("CURRENT", 16), Entry::file("MANIFEST-1", 10)]),
        ],
        &[],
    );
    assert_eq!(discover("/root", &fs), ["/root/IndexedDB/a.indexeddb.leveldb"]);
}

#[test]
fn fs_deps_reads_sizes_and_go_errors() {
    let fs = spectra_base::fs::RootedFs::new("/nonexistent-leveldb-root");
    assert_eq!(FsDeps(&fs).read_dir("/x").expect_err("missing"), "open /x: no such file or directory");
    assert_eq!(go_trim_space(" \t MANIFEST-1\u{a0}\n"), "MANIFEST-1");
}

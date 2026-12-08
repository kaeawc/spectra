//! Go's `jvm_heap_histogram_test.go`, `jvm_heap_hprof_test.go`, `jvm_dominators_test.go` and
//! `jvm_heap_leaks_test.go` (without the issue-filing ones: the store is wave 7), over an
//! in-memory tree.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use spectra_base::fs::{DirEntry, FileInfo, FileType, Fs};
use spectra_base::hostos::Kind;
use spectra_jvm::heap::leaks::LEAK_SUSPECT_CLASS;
use spectra_jvm::heap::{ClassRetained, LeakSuspect, RetainedSuspect};

use super::*;

/// Files at absolute paths; directories implied by them.
pub(crate) struct Files(pub BTreeMap<PathBuf, Vec<u8>>);

impl Files {
    pub(crate) fn new(files: &[(&str, &[u8])]) -> Files {
        Files(files.iter().map(|(p, c)| (PathBuf::from(p), c.to_vec())).collect())
    }
}

impl Fs for Files {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        if self.0.keys().any(|k| k.starts_with(path) && k != path) {
            return Err(io::Error::from_raw_os_error(21));
        }
        self.0.get(path).cloned().ok_or_else(|| io::Error::from_raw_os_error(2))
    }

    fn read_dir(&self, _: &Path) -> io::Result<Vec<DirEntry>> {
        Err(io::Error::from_raw_os_error(2))
    }

    fn metadata(&self, path: &Path) -> io::Result<FileInfo> {
        let info = |file_type, len| FileInfo {
            file_type,
            len,
            mode: 0o644,
            modified: None,
            dev: 0,
            ino: 0,
            ctime: None,
            uid: 0,
            nlink: 1,
            blocks: 0,
        };
        if let Some(c) = self.0.get(path) {
            return Ok(info(FileType::File, c.len() as u64));
        }
        if self.0.keys().any(|k| k.starts_with(path)) {
            return Ok(info(FileType::Dir, 0));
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

pub(crate) fn ctx_with(files: Files) -> Ctx {
    Ctx { os: Kind::Darwin, fs: Arc::new(files), ..Ctx::system("test") }
}

pub(crate) fn run_jvm(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let args: Vec<String> = std::iter::once("jvm").chain(args.iter().copied()).map(String::from).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run(&args, ctx, &mut out, &mut err);
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

const HIST_BEFORE: &str = " num     #instances         #bytes  class name (module)
-------------------------------------------------------
   1:            10            1000  [B (java.base@21)
   2:             5             200  java.lang.String (java.base@21)
Total           15            1200
";

const HIST_AFTER: &str = " num     #instances         #bytes  class name (module)
-------------------------------------------------------
   1:           100           50000  [B (java.base@21)
   2:             5             200  java.lang.String (java.base@21)
Total          105           50200
";

fn record(buf: &mut Vec<u8>, tag: u8, body: &[u8]) {
    buf.push(tag);
    buf.extend(0u32.to_be_bytes());
    buf.extend((body.len() as u32).to_be_bytes());
    buf.extend(body);
}

fn header() -> Vec<u8> {
    let mut buf = b"JAVA PROFILE 1.0.2\0".to_vec();
    buf.extend(8u32.to_be_bytes());
    buf.extend(0u64.to_be_bytes());
    buf
}

fn load_class(buf: &mut Vec<u8>, serial: u32, class_id: u64, name_id: u64, name: &str) {
    let mut s = name_id.to_be_bytes().to_vec();
    s.extend(name.as_bytes());
    record(buf, 0x01, &s);
    let mut lc = serial.to_be_bytes().to_vec();
    lc.extend(class_id.to_be_bytes());
    lc.extend(0u32.to_be_bytes());
    lc.extend(name_id.to_be_bytes());
    record(buf, 0x02, &lc);
}

/// A CLASS_DUMP with no super, an optional object static and `fields` object fields.
fn class_dump(seg: &mut Vec<u8>, id: u64, inst: u32, stat: Option<u64>, fields: u16) {
    seg.push(0x20);
    seg.extend(id.to_be_bytes());
    seg.extend(0u32.to_be_bytes());
    seg.extend([0u8; 48]);
    seg.extend(inst.to_be_bytes());
    seg.extend(0u16.to_be_bytes());
    match stat {
        Some(s) => {
            seg.extend(1u16.to_be_bytes());
            seg.extend(0u64.to_be_bytes());
            seg.push(2);
            seg.extend(s.to_be_bytes());
        }
        None => seg.extend(0u16.to_be_bytes()),
    }
    seg.extend(fields.to_be_bytes());
    for _ in 0..fields {
        seg.extend(0u64.to_be_bytes());
        seg.push(2);
    }
}

/// Go's `writeHPROF`: `count` instances of com.acme.Widget (24 bytes each), 8-byte ids.
fn widgets(count: u64) -> Vec<u8> {
    let mut buf = header();
    load_class(&mut buf, 1, 7, 1, "com/acme/Widget");
    let mut seg = Vec::new();
    class_dump(&mut seg, 7, 24, None, 0);
    for i in 0..count {
        seg.push(0x21);
        seg.extend((1000 + i).to_be_bytes());
        seg.extend(0u32.to_be_bytes());
        seg.extend(7u64.to_be_bytes());
        seg.extend(0u32.to_be_bytes());
    }
    record(&mut buf, 0x1C, &seg);
    record(&mut buf, 0x2C, &[]);
    buf
}

/// Go's `writeLeakHPROF`: class Cache holds, through a static, a Holder (0x64) whose field
/// references a 1000-byte array (0x65); both classes are sticky roots.
fn leak() -> Vec<u8> {
    let mut buf = header();
    load_class(&mut buf, 1, 1, 10, "com/acme/Cache");
    load_class(&mut buf, 2, 2, 11, "com/acme/Holder");
    let mut seg = Vec::new();
    class_dump(&mut seg, 1, 0, Some(0x64), 0);
    class_dump(&mut seg, 2, 16, None, 1);
    seg.push(0x21);
    seg.extend(0x64u64.to_be_bytes());
    seg.extend(0u32.to_be_bytes());
    seg.extend(2u64.to_be_bytes());
    seg.extend(8u32.to_be_bytes());
    seg.extend(0x65u64.to_be_bytes());
    seg.push(0x23);
    seg.extend(0x65u64.to_be_bytes());
    seg.extend(0u32.to_be_bytes());
    seg.extend(1000u32.to_be_bytes());
    seg.push(8);
    seg.extend([0u8; 1000]);
    for id in [1u64, 2] {
        seg.push(0x05);
        seg.extend(id.to_be_bytes());
    }
    record(&mut buf, 0x1C, &seg);
    record(&mut buf, 0x2C, &[]);
    buf
}

fn files() -> Files {
    let (w5, w105, lk) = (widgets(5), widgets(105), leak());
    Files::new(&[
        ("/h/before.txt", HIST_BEFORE.as_bytes()),
        ("/h/after.txt", HIST_AFTER.as_bytes()),
        ("/d/w5.hprof", &w5),
        ("/d/w105.hprof", &w105),
        ("/d/leak.hprof", &lk),
        ("/d/bad.hprof", b"not an hprof file"),
    ])
}

// Go: TestHeapHistogramCompareRanksGrowth.
#[test]
fn histogram_compare_ranks_growth() {
    let ctx = ctx_with(files());
    let before = read_histogram_file(&ctx, "/h/before.txt").expect("before");
    let after = read_histogram_file(&ctx, "/h/after.txt").expect("after");
    let growth = heap::rank_growth_suspects(&before, &after, 10);
    assert!(growth[0].class_name.contains("[B"));
    assert_eq!(growth[0].delta_bytes, 49000);
    let mut out = Vec::new();
    write_growth(&mut out, &growth).expect("write");
    assert!(String::from_utf8(out).expect("utf8").contains("growth suspects"));
    let mut none = Vec::new();
    write_growth(&mut none, &[]).expect("write");
    assert_eq!(String::from_utf8(none).expect("utf8"), "No positive class growth between the two histograms.\n");
}

// Go: TestHeapSuspectsRender.
#[test]
fn heap_suspects_render() {
    let hist = heap::parse_histogram(HIST_AFTER).expect("parse");
    let ranked = heap::rank_histogram_suspects(&hist, 5);
    let mut out = Vec::new();
    write_suspects(&mut out, "PID 4012", &ranked, &hist.total).expect("write");
    let out = String::from_utf8(out).expect("utf8");
    assert!(out.starts_with("Heap histogram for PID 4012 — 105 instances, 50200 bytes total live\nTop 2 largest classes:\n"), "{out}");
    assert!(out.contains(&format!("   1. {:<50} {:12} bytes  {:10} instances\n", "[B", 50000, 100)), "{out}");
}

// Go: TestReadHistogramFileAutoDetectsHPROF and TestHeapHPROFCompareRanksGrowth.
#[test]
fn read_histogram_file_detects_hprof_and_compare_ranks_growth() {
    let ctx = ctx_with(files());
    let hist = read_histogram_file(&ctx, "/d/w5.hprof").expect("hprof");
    let w = hist.entries.iter().find(|e| e.class_name == "com.acme.Widget").expect("widget");
    assert_eq!((w.instances, w.bytes), (5, 120));
    let report =
        hprof_compare(&ctx, &CompareOptions { before: "/d/w5.hprof".into(), after: "/d/w105.hprof".into(), limit: 10 }).expect("compare");
    assert_eq!((report.growth[0].class_name.as_str(), report.growth[0].delta_count), ("com.acme.Widget", 100));
    let after = hprof(&ctx, &HprofOptions { path: "/d/w105.hprof".into(), suspects: 5 }).expect("hprof");
    let mut out = Vec::new();
    write_suspects(&mut out, "after.hprof", &after.suspects, &after.histogram.total).expect("write");
    let out = String::from_utf8(out).expect("utf8");
    assert!(out.contains("after.hprof") && out.contains("largest classes"), "{out}");
    assert_eq!(read_histogram_file(&ctx, "/d").expect_err("dir"), "read /d: is a directory");
}

// Go: TestRunJVMDominatorsArgValidation, ...BadFile and ...InvalidHPROF.
#[test]
fn dominators_arg_validation_and_bad_files() {
    let ctx = ctx_with(files());
    for args in [&["dominators"][..], &["dominators", "a.hprof", "b.hprof"], &["dominators", "--top", "-1", "a.hprof"]] {
        assert_eq!(run_jvm(&ctx, args).0, 2, "{args:?}");
    }
    let (code, _, err) = run_jvm(&ctx, &["dominators", "/d/missing.hprof"]);
    assert_eq!(
        (code, err.as_str()),
        (1, "parsing \"/d/missing.hprof\": open heap dump: open /d/missing.hprof: no such file or directory\n")
    );
    let (code, _, err) = run_jvm(&ctx, &["dominators", "/d/bad.hprof"]);
    assert_eq!((code, err.as_str()), (1, "parsing \"/d/bad.hprof\": hprof: read header name: EOF\n"));
}

// Go: TestRunJVMHeapHPROFRetained.
#[test]
fn heap_hprof_retained() {
    let ctx = ctx_with(files());
    assert_eq!(run_jvm(&ctx, &["heap-hprof", "--retained", "--suspects", "5", "/d/w5.hprof"]).0, 0);
    let (code, out, _) = run_jvm(&ctx, &["heap-hprof", "--retained", "--json", "/d/w5.hprof"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["total_shallow_bytes"], 120, "{out}");
    assert_eq!(run_jvm(&ctx, &["heap-hprof", "--retained", "/d/missing.hprof"]).0, 1);
}

// Go: TestPrintDominatorsIncludesClasses.
#[test]
fn print_dominators_includes_classes() {
    let res = DominatorResult {
        reachable_objects: 1,
        reachable_bytes: 24,
        suspects: vec![RetainedSuspect {
            id: 0x10,
            class_name: "com.acme.Widget".into(),
            retained_bytes: 24,
            percent_of_heap: 100.0,
            ..RetainedSuspect::default()
        }],
        classes: vec![ClassRetained {
            class_name: "com.acme.Widget".into(),
            instances: 1,
            shallow_bytes: 24,
            retained_bytes: 24,
            percent_of_heap: 100.0,
        }],
        ..DominatorResult::default()
    };
    let mut out = Vec::new();
    write_dominators(&mut out, "x.hprof", &res).expect("write");
    let out = String::from_utf8(out).expect("utf8");
    for want in ["Top classes by retained size", "Top objects by retained size", "com.acme.Widget (0x10)", "  %HEAP", "  100.0%"] {
        assert!(out.contains(want), "missing {want:?}:\n{out}");
    }
}

// Go: TestRunJVMHeapHPROFLeakSuspectsAndPaths.
#[test]
fn heap_hprof_leak_suspects_and_paths() {
    let ctx = ctx_with(files());
    for args in [
        &["heap-hprof", "--leak-suspects", "/d/leak.hprof"][..],
        &["heap-hprof", "--leak-suspects", "--json", "--threshold", "50", "/d/leak.hprof"],
        &["heap-hprof", "--paths", "0x65", "/d/leak.hprof"],
        &["heap-hprof", "--paths", "com.acme.Holder", "--json", "/d/leak.hprof"],
        &["heap-hprof", "--paths", "0x65", "--max-paths", "2", "/d/leak.hprof"],
    ] {
        assert_eq!(run_jvm(&ctx, args).0, 0, "{args:?}");
    }
    let (code, _, err) = run_jvm(&ctx, &["heap-hprof", "--paths", "com.acme.Missing", "/d/leak.hprof"]);
    assert_eq!((code, err.as_str()), (1, "no object or class matches \"com.acme.Missing\"\n"));
    // Filing on a host the database has never seen fails on the host row and says what to do.
    let scratch = std::env::temp_dir().join(format!("spectra-heap-file-issues-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    let ctx = Ctx {
        env: std::sync::Arc::new(spectra_base::env::MapEnv::new([("HOME", "/Users/user")])),
        local: std::sync::Arc::new(spectra_store::RootedDisk(scratch.clone())),
        ..ctx
    };
    let (code, out, err) = run_jvm(&ctx, &["heap-hprof", "--leak-suspects", "--file-issues", "/d/leak.hprof"]);
    assert_eq!((code, out.as_str()), (1, ""));
    #[cfg(feature = "rules")]
    assert!(err.starts_with("file leak-suspect issues: this host is not registered"), "{err}");
    #[cfg(not(feature = "rules"))]
    assert!(err.contains("spectra was built without rules"), "{err}");
    let _ = std::fs::remove_dir_all(&scratch);
}

// Go: TestRunJVMHeapHPROFGraphFlagValidation.
#[test]
fn heap_hprof_graph_flag_validation() {
    let ctx = ctx_with(files());
    for (args, want) in [
        (&["--retained", "--leak-suspects", "a.hprof"][..], "--retained, --leak-suspects, and --paths are mutually exclusive"),
        (&["--leak-suspects", "--paths", "0x1", "a.hprof"], "--retained, --leak-suspects, and --paths are mutually exclusive"),
        (&["--file-issues", "a.hprof"], "--file-issues requires --leak-suspects"),
        (&["--leak-suspects", "--threshold", "0", "a.hprof"], "--threshold must be in (0, 100]"),
        (&["--paths", "0x1", "--max-paths", "0", "a.hprof"], "--max-paths must be >= 1"),
        (&["--retained", "--threshold", "20", "a.hprof"], "--threshold only applies to --leak-suspects"),
        (&["--paths", "0x1", "--threshold", "20", "a.hprof"], "--threshold only applies to --leak-suspects"),
        (&["--max-paths", "5", "a.hprof"], "--max-paths requires --paths"),
        (&["--leak-suspects", "--max-paths", "5", "a.hprof"], "--max-paths requires --paths"),
    ] {
        let args: Vec<&str> = std::iter::once("heap-hprof").chain(args.iter().copied()).collect();
        let (code, _, err) = run_jvm(&ctx, &args);
        assert_eq!((code, err), (2, format!("heap-hprof: {want}\n")), "{args:?}");
    }
}

fn leak_report(ctx: &Ctx, path: &str) -> LeakReport {
    leaks(ctx, &LeaksOptions { path: path.into(), threshold_percent: 0.0, limit: 0 }).expect("leaks").result.report
}

// Go: TestPrintLeakSuspects.
#[test]
fn print_leak_suspects() {
    let ctx = ctx_with(files());
    let mut out = Vec::new();
    write_leaks(&mut out, "leak.hprof", &leak_report(&ctx, "/d/leak.hprof")).expect("write");
    let out = String::from_utf8(out).expect("utf8");
    for want in [
        "Suspect 1: class com.acme.Cache",
        "accumulation point: [B (0x65)",
        "path from GC root [sticky_class]:",
        "→ com.acme.Holder (0x64)",
    ] {
        assert!(out.contains(want), "missing {want:?}:\n{out}");
    }
}

// Go: TestLeakSuspectFindings.
#[test]
fn leak_suspect_findings_match_go() {
    let ctx = ctx_with(files());
    let findings = leak_suspect_findings("/d/leak.hprof", &leak_report(&ctx, "/d/leak.hprof"));
    assert_eq!(findings.len(), 1);
    let f = &findings[0];
    assert_eq!(
        (f.rule_id.as_str(), f.severity.as_str(), f.subject.as_str()),
        (LEAK_SUSPECT_RULE_ID, "high", "heap leak suspect: class com.acme.Cache")
    );
    assert!(f.message.contains("/d/leak.hprof") && f.fix.contains("--paths 0x65"), "{f:?}");
    let class = LeakReport {
        suspects: vec![LeakSuspect {
            kind: LEAK_SUSPECT_CLASS.into(),
            class_name: "com.acme.Session".into(),
            percent_of_heap: 12.0,
            ..LeakSuspect::default()
        }],
        ..LeakReport::default()
    };
    let cf = leak_suspect_findings("x.hprof", &class);
    assert_eq!(cf[0].severity, "medium");
    assert!(cf[0].fix.contains("--paths \"com.acme.Session\""), "{}", cf[0].fix);
}

#[test]
fn parse_uint_base0_matches_go() {
    for (s, want) in [
        ("101", Some(101)),
        ("0x65", Some(0x65)),
        ("0X65", Some(0x65)),
        ("027", Some(0o27)),
        ("0o17", Some(0o17)),
        ("0b101", Some(5)),
        ("0", Some(0)),
        ("1_000", Some(1000)),
        ("0x_1", Some(1)),
        ("_1", None),
        ("1__0", None),
        ("1_", None),
        ("08", None),
        ("0x", None),
        ("+5", None),
        ("", None),
        ("18446744073709551616", None),
        ("com.acme.A", None),
    ] {
        assert_eq!(parse_uint_base0(s), want, "{s:?}");
    }
}

#[test]
fn human_size_matches_go() {
    for (n, want) in [(0, "0 B"), (1023, "1023 B"), (1536, "2 KiB"), (5 << 20, "5 MiB"), (3 << 29, "1.5 GiB"), (-5, "-5 B")] {
        assert_eq!(human_size(n), want, "{n}");
    }
}

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use spectra_base::env::MapEnv;
use spectra_base::fs::{DirEntry, FileInfo, FileType, Fs};
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, match_exact};
use spectra_host::process::{FixedProcesses, Info, PS_COLUMNS};

use super::processes::{build_topology, classify_chromium_role};
use super::symbolicate::{SymResult, format_sym, parse_position};
use super::*;

/// An in-memory filesystem: files with their contents, directories implied by them or listed.
#[derive(Default)]
pub(crate) struct MemFs {
    pub files: BTreeMap<String, Vec<u8>>,
    pub dirs: Vec<String>,
}

impl MemFs {
    pub(crate) fn new(files: &[(&str, &[u8])]) -> MemFs {
        MemFs { files: files.iter().map(|(p, c)| (p.to_string(), c.to_vec())).collect(), dirs: Vec::new() }
    }

    fn is_dir(&self, p: &str) -> bool {
        let prefix = format!("{}/", p.trim_end_matches('/'));
        self.dirs.iter().any(|d| d == p) || self.files.keys().chain(&self.dirs).any(|k| k.starts_with(&prefix))
    }

    fn info(file_type: FileType, len: u64) -> FileInfo {
        FileInfo { file_type, len, mode: 0o644, modified: None, dev: 0, ino: 0, ctime: None, uid: 0, nlink: 1, blocks: 0 }
    }
}

fn enoent() -> io::Error {
    io::Error::from_raw_os_error(2)
}

impl Fs for MemFs {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.files.get(path.to_str().unwrap_or_default()).cloned().ok_or_else(enoent)
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        let p = path.to_str().unwrap_or_default();
        if !self.is_dir(p) {
            return Err(enoent());
        }
        let prefix = format!("{}/", p.trim_end_matches('/'));
        let mut names: BTreeMap<String, FileType> = BTreeMap::new();
        for k in self.files.keys().chain(&self.dirs) {
            let Some(rest) = k.strip_prefix(&prefix) else { continue };
            let (first, more) = rest.split_once('/').map_or((rest, false), |(f, _)| (f, true));
            let kind = if more || self.dirs.contains(k) { FileType::Dir } else { FileType::File };
            names.entry(first.to_string()).or_insert(kind);
        }
        Ok(names.into_iter().map(|(name, file_type)| DirEntry { name, file_type }).collect())
    }

    fn metadata(&self, path: &Path) -> io::Result<FileInfo> {
        self.symlink_metadata(path)
    }

    fn symlink_metadata(&self, path: &Path) -> io::Result<FileInfo> {
        let p = path.to_str().unwrap_or_default();
        if let Some(c) = self.files.get(p) {
            return Ok(MemFs::info(FileType::File, c.len() as u64));
        }
        if self.is_dir(p) {
            return Ok(MemFs::info(FileType::Dir, 0));
        }
        Err(enoent())
    }

    fn read_link(&self, _: &Path) -> io::Result<PathBuf> {
        Err(enoent())
    }
}

pub(crate) fn ctx_with(fs: MemFs, runner: FakeRunner) -> Ctx {
    Ctx { os: Kind::Darwin, env: Arc::new(MapEnv::default()), fs: Arc::new(fs), runner: Arc::new(runner), ..Ctx::system("test") }
}

pub(crate) fn run_on(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run(&args, ctx, &mut out, &mut err);
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

fn strs(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

// Go: TestSetSubtract.
#[test]
fn set_subtract_sorts_and_dedupes() {
    assert_eq!(set_subtract(&strs(&["b", "a", "c", "a"]), &strs(&["c"])), ["a", "b"]);
}

fn entry(path: &str, sha: &str) -> asar::FileEntry {
    asar::FileEntry { path: path.into(), sha256: sha.into(), ..asar::FileEntry::default() }
}

// Go: TestComputeWebAsarDiff.
#[test]
fn compute_asar_diff_reports_new_capabilities() {
    let a = AsarPayload {
        app: "Slack-old".into(),
        archive: Archive { files: vec![entry("main.js", "aaa")] },
        npm: strs(&["react", "lodash"]),
        native: strs(&["node_modules/a/a.node"]),
        endpoints: strs(&["api.slack.com"]),
    };
    let b = AsarPayload {
        app: "Slack-new".into(),
        archive: Archive { files: vec![entry("main.js", "bbb"), entry("boot.js", "ccc")] },
        npm: strs(&["react", "lodash", "node-pty"]),
        native: strs(&["node_modules/a/a.node", "node_modules/keytar/keytar.node"]),
        endpoints: strs(&["api.slack.com", "telemetry.vendor.io"]),
    };
    let d = compute_asar_diff(&a, &b);
    assert_eq!(d.files.added, [entry("boot.js", "ccc")]);
    assert_eq!(d.files.changed, [entry("main.js", "bbb")]);
    assert_eq!(d.npm_added, ["node-pty"]);
    assert_eq!(d.native_added, ["node_modules/keytar/keytar.node"]);
    assert_eq!(d.endpoints_added, ["telemetry.vendor.io"]);
}

// Go: TestRenderWebAsarDiff.
#[test]
fn write_asar_diff_lists_drift() {
    let d = AsarDiff {
        app_a: "old".into(),
        app_b: "new".into(),
        npm_added: strs(&["node-pty"]),
        native_added: strs(&["keytar.node"]),
        endpoints_added: strs(&["telemetry.vendor.io"]),
        ..AsarDiff::default()
    };
    let mut out = Vec::new();
    write_asar_diff(&mut out, &d).expect("write");
    let s = String::from_utf8(out).expect("utf8");
    for want in ["asar-diff old -> new", "+ npm node-pty", "+ native keytar.node", "+ endpoint telemetry.vendor.io"] {
        assert!(s.contains(want), "missing {want:?} in {s}");
    }
    assert!(!s.contains("no changes"));
}

// Go: TestRunWebUnknownSub, TestRunAsarDiffWrongArgc.
#[test]
fn unknown_subcommand_and_wrong_argc_exit_2() {
    let ctx = ctx_with(MemFs::default(), FakeRunner::new());
    assert_eq!(run_on(&ctx, &["web", "bogus"]).0, 2);
    assert_eq!(run_on(&ctx, &["web", "asar-diff", "only-one.app"]).0, 2);
    let (_, _, err) = run_on(&ctx, &["web"]);
    assert_eq!(err, "unknown web subcommand \"\" (want: asar-diff, fuses, processes, symbolicate, leveldb-health)\n");
}

const FUSE_BIN: &str = "/Applications/Foo.app/Contents/Frameworks/Electron Framework.framework/Electron Framework";

/// Go's `buildFuseWire`.
fn fuse_wire(statuses: &str) -> Vec<u8> {
    let mut w = b"preceding".to_vec();
    w.extend_from_slice(electronfuse::SENTINEL);
    w.extend_from_slice(&[1, statuses.len() as u8]);
    w.extend_from_slice(statuses.as_bytes());
    w
}

fn fuses_on(wire: Option<Vec<u8>>, args: &[&str]) -> (i32, String, String) {
    let fs = match wire {
        Some(w) => MemFs::new(&[(FUSE_BIN, &w)]),
        None => MemFs::default(),
    };
    run_on(&ctx_with(fs, FakeRunner::new()), args)
}

// Go: TestWebFusesInsecure, TestWebFusesHardened, TestWebFusesJSON.
#[test]
fn fuses_text_and_json() {
    let (code, out, _) = fuses_on(Some(fuse_wire("100000000")), &["web", "fuses", "/Applications/Foo.app"]);
    assert_eq!(code, 0);
    assert!(out.contains("RunAsNode") && out.contains("critical"), "{out}");
    let (code, out, _) = fuses_on(Some(fuse_wire("000011011")), &["web", "fuses", "/Applications/Foo.app"]);
    assert_eq!(code, 0);
    assert!(out.contains("no dangerous fuse configuration"), "{out}");
    let (code, out, _) = fuses_on(Some(fuse_wire("100000000")), &["web", "fuses", "--json", "/Applications/Foo.app"]);
    assert_eq!(code, 0);
    assert!(out.contains(r#""severity": "critical""#), "{out}");
    assert!(out.starts_with("{\n  \"app\": \"Foo\",\n  \"config\": {\n    \"version\": 1,"), "{out}");
}

// Go: TestWebFusesReadError, TestWebFusesNoSentinel, TestWebFusesWrongArgc.
#[test]
fn fuses_errors() {
    let (code, _, err) = fuses_on(None, &["web", "fuses", "/Applications/Foo.app"]);
    assert_eq!(code, 1);
    assert_eq!(
        err,
        format!("/Applications/Foo.app: not an Electron app or no Electron Framework binary: open {FUSE_BIN}: no such file or directory\n")
    );
    let (code, _, err) = fuses_on(Some(b"not an electron binary".to_vec()), &["web", "fuses", "/Applications/Foo.app"]);
    assert_eq!(code, 1);
    assert!(err.contains("no Electron fuse wire"), "{err}");
    assert_eq!(fuses_on(None, &["web", "fuses"]).0, 2);
}

// Go: TestWebLevelDBHealthExplicitMissingCurrent.
#[test]
fn leveldb_health_reports_a_store_missing_current() {
    let fs = MemFs::new(&[("/store/000003.ldb", &[0; 10])]);
    let (code, out, _) = run_on(&ctx_with(fs, FakeRunner::new()), &["web", "leveldb-health", "/store"]);
    assert_eq!(code, 0);
    assert!(out.contains("no CURRENT file"), "{out}");
}

// Go: TestWebLevelDBHealthDiscoversParent.
#[test]
fn leveldb_health_discovers_nested_stores() {
    let fs = MemFs::new(&[("/root/leveldb/CURRENT", b"MANIFEST-1"), ("/root/leveldb/MANIFEST-1", &[0; 10])]);
    let (code, out, _) = run_on(&ctx_with(fs, FakeRunner::new()), &["web", "leveldb-health", "/root"]);
    assert_eq!(code, 0);
    assert!(out.contains("  /root/leveldb\n    tables=0 (0 B) logs=0 (0 B) manifest=MANIFEST-1 (ok) total=20 B\n"), "{out}");
}

// Go: TestWebLevelDBHealthRequiresArg.
#[test]
fn leveldb_health_requires_an_argument() {
    assert_eq!(run_on(&ctx_with(MemFs::default(), FakeRunner::new()), &["web", "leveldb-health"]).0, 2);
}

// Go: TestClassifyChromiumRole.
#[test]
fn classify_chromium_roles() {
    let cases = [
        ("/Applications/Slack.app/.../Slack", "browser", "", ""),
        ("Slack Helper --type=renderer --renderer-client-id=7", "renderer", "", "7"),
        ("Slack Helper (GPU) --type=gpu-process", "gpu", "", ""),
        ("Slack Helper --type=utility --utility-sub-type=network.mojom.NetworkService", "utility", "network.mojom.NetworkService", ""),
        ("proc --type=zygote", "zygote", "", ""),
        ("proc --type=crashpad-handler", "crashpad-handler", "", ""),
    ];
    for (cmdline, role, sub, client) in cases {
        let got = classify_chromium_role(cmdline);
        assert_eq!((got.role.as_str(), got.sub_type.as_str(), got.client_id.as_str()), (role, sub, client), "{cmdline}");
    }
}

fn renderer(pid: i64, client: &str, rss_mib: i64) -> Info {
    Info {
        pid,
        app_path: "/Applications/Slack.app".into(),
        rss_kib: rss_mib * 1024,
        full_command_line: format!("Slack Helper --type=renderer --renderer-client-id={client}"),
        ..Info::default()
    }
}

fn proc_with(pid: i64, rss_mib: i64, cmdline: &str) -> Info {
    Info { pid, app_path: "/Applications/Slack.app".into(), rss_kib: rss_mib * 1024, full_command_line: cmdline.into(), ..Info::default() }
}

// Go: TestBuildTopologyRolesAndTotals.
#[test]
fn build_topology_roles_and_totals() {
    let procs = [
        proc_with(1, 120, "/Applications/Slack.app/Contents/MacOS/Slack"),
        proc_with(2, 380, "Slack Helper (GPU) --type=gpu-process"),
        renderer(3, "1", 200),
        renderer(4, "2", 210),
        renderer(5, "3", 190),
    ];
    let topo = build_topology("Slack", &procs);
    assert_eq!(topo.processes, 5);
    assert_eq!(topo.total_rss_kib, (120 + 380 + 200 + 210 + 190) * 1024);
    assert_eq!((topo.roles[0].role.as_str(), topo.roles[0].count), ("renderer", 3));
    assert_eq!(topo.outlier_renderer, None);
}

// Go: TestBuildTopologyOutlier.
#[test]
fn build_topology_outlier() {
    let procs = [renderer(3, "1", 200), renderer(4, "2", 210), renderer(5, "7", 1200), renderer(6, "3", 190), renderer(7, "4", 205)];
    let o = build_topology("Slack", &procs).outlier_renderer.expect("an outlier renderer");
    assert_eq!((o.pid, o.client_id.as_str()), (5, "7"));
    assert!(o.median_multiple >= 2.5);
}

fn slack_ctx(rows: &str) -> Ctx {
    let runner = FakeRunner::new();
    runner.on_stdout(match_exact("ps", &["-axwwo", PS_COLUMNS]), rows.to_string());
    runner.on_stdout(match_exact("ps", &["-axwwo", "pid=,comm="]), "");
    Ctx { processes: Arc::new(FixedProcesses::default()), ..ctx_with(MemFs::default(), runner) }
}

const SLACK_PS: &str = "1 0 0.0 122880 100 501 me Sat May 2 22:37:01 2026 /Applications/Slack.app/Contents/MacOS/Slack\n\
3 1 0.0 204800 100 501 me Sat May 2 22:37:01 2026 /Applications/Slack.app/Contents/Frameworks/Slack Helper --type=renderer --renderer-client-id=1\n\
9 1 0.0 1000 100 501 me Sat May 2 22:37:01 2026 /usr/bin/other\n";

// Go: TestRunWebProcessesRenders, TestRunWebProcessesNone, TestRunWebProcessesWrongArgc.
#[test]
fn processes_render_and_errors() {
    let (code, out, err) = run_on(&slack_ctx(SLACK_PS), &["web", "processes", "/Applications/Slack.app"]);
    assert_eq!(code, 0, "{err}");
    for want in ["Slack", "browser", "renderer", "topology"] {
        assert!(out.contains(want), "missing {want:?} in {out}");
    }
    let (code, _, err) = run_on(&slack_ctx(""), &["web", "processes", "/Applications/Slack.app"]);
    assert_eq!((code, err.as_str()), (1, "/Applications/Slack.app: no running processes found for this app\n"));
    assert_eq!(run_on(&slack_ctx(""), &["web", "processes"]).0, 2);
}

const SAMPLE_MAP: &[u8] = br#"{"version":3,"sources":["orig.js"],"names":["boom"],"mappings":"AAAAA"}"#;

// Go: TestParsePosition.
#[test]
fn parse_positions() {
    assert_eq!(parse_position("12:340"), Ok((12, 340)));
    assert_eq!(parse_position("nope"), Err("bad position \"nope\", want line:col".into()));
    assert_eq!(parse_position("x:1"), Err("bad line in \"x:1\": strconv.Atoi: parsing \"x\": invalid syntax".into()));
    assert_eq!(parse_position("1:y"), Err("bad column in \"1:y\": strconv.Atoi: parsing \"y\": invalid syntax".into()));
}

// Go: TestFormatSym.
#[test]
fn format_sym_mapped_and_not() {
    let r = SymResult { input: "1:0".into(), mapped: true, source: "orig.js".into(), line: 1, column: 0, name: "boom".into() };
    assert_eq!(format_sym(&r), "1:0 -> orig.js:1:0 (boom)");
    assert_eq!(format_sym(&SymResult { input: "9:9".into(), ..SymResult::default() }), "9:9 -> no mapping");
}

// Go: TestRunWebSymbolicate, TestRunWebSymbolicateJSON, TestRunWebSymbolicateReadError,
// TestRunWebSymbolicateWrongArgc.
#[test]
fn symbolicate_text_json_and_errors() {
    let ctx = ctx_with(MemFs::new(&[("/m/map.js.map", SAMPLE_MAP)]), FakeRunner::new());
    let (code, out, _) = run_on(&ctx, &["web", "symbolicate", "/m/map.js.map", "1:0"]);
    assert_eq!((code, out.as_str()), (0, "1:0 -> orig.js:1:0 (boom)\n"));
    let (code, out, _) = run_on(&ctx, &["web", "symbolicate", "--json", "/m/map.js.map", "1:0"]);
    assert_eq!(code, 0);
    assert!(out.contains(r#""name": "boom""#), "{out}");
    let (code, _, err) = run_on(&ctx, &["web", "symbolicate", "/m/missing.map", "1:0"]);
    assert_eq!((code, err.as_str()), (1, "read /m/missing.map: open /m/missing.map: no such file or directory\n"));
    assert_eq!(run_on(&ctx, &["web", "symbolicate", "/m/map.js.map"]).0, 2);
    assert_eq!(run_on(&ctx, &["web", "symbolicate", "/m/map.js.map", "1:0", "bad"]).0, 2);
}

#[test]
fn read_file_error_names_go_op() {
    assert_eq!(read_file_error("/d", &io::Error::from_raw_os_error(21)), "read /d: is a directory");
    assert_eq!(read_file_error("/f", &io::Error::from_raw_os_error(13)), "open /f: permission denied");
}

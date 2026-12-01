//! What the recorded cases (`tests/tools_apps.rs`) do not reach: the answers that are the Rust
//! build's own (`not_ported`), cancellation, the scan of `/Applications`, which Go reads from the
//! real filesystem, and the artifact link's id check.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::value::RawValue;
use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_base::fs::RootedFs;
use spectra_base::fsutil::write_file_atomic;
use spectra_base::hostos::Kind;
use spectra_base::proc::FakeRunner;
use spectra_cli::api::Ctx;
use spectra_host::memstate::FixedMemory;
use spectra_host::process::{FixedProcesses, Info};
use spectra_host::storagestate::FixedMounts;
use spectra_host::syslimits::FixedSystem;
use spectra_store::snapshot::host::FixedHost;

use super::*;
use crate::ctx::CallCtx;
use crate::registry::Registry;
use crate::result::Content;
use crate::tools::register_all;

/// A scratch directory for one test, removed when it drops.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("spectra-mcp-apps-unit-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        Scratch(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Every seam fixed: `os`, `$HOME`, a clock, no tools, and `root` as the filesystem and the local
/// disk.
fn registry(os: Kind, root: &Path) -> Registry {
    registry_over(ctx(os, root))
}

fn registry_over(ctx: Ctx) -> Registry {
    let mut reg = Registry::new();
    register_all(&mut reg, &Deps::new(ctx));
    reg
}

fn ctx(os: Kind, root: &Path) -> Ctx {
    Ctx {
        os,
        env: Arc::new(MapEnv::new([("HOME", "/home/u")])),
        clock: Arc::new(FakeClock::new("2026-11-23T10:00:00Z".parse().expect("time"))),
        runner: Arc::new(FakeRunner::new()),
        fs: Arc::new(RootedFs::new(root)),
        tz: jiff::tz::TimeZone::UTC,
        local: Arc::new(spectra_store::RootedDisk(root.to_path_buf())),
        daemon: Arc::new(spectra_cli::daemon::FixedDaemon::default()),
        processes: Arc::new(FixedProcesses::default()),
        memory: Arc::new(FixedMemory { darwin: None, page_size: 0 }),
        mounts: Arc::new(FixedMounts::default()),
        system: Arc::new(FixedSystem { uid: 501 }),
        snapshot_host: Arc::new(FixedHost {
            hostname: Err("hostname: unavailable".into()),
            boot_time: Err("boot time: unavailable".into()),
            load_averages: Err("load: unavailable".into()),
        }),
        focus: Arc::new(spectra_host::focus::FixedFocus::default()),
        ..Ctx::system("dev")
    }
}

fn call_with(reg: &Registry, ctx: &CallCtx, tool: &str, args: &str) -> ToolResult {
    let raw = RawValue::from_string(args.to_string()).expect("json");
    (reg.handler(tool))(ctx, Some(&raw))
}

fn call(reg: &Registry, tool: &str, args: &str) -> ToolResult {
    call_with(reg, &CallCtx::default(), tool, args)
}

fn error_text(res: &ToolResult) -> String {
    assert!(res.is_error, "want an error, got {}", res.text());
    res.text()
}

#[test]
fn history_checks_its_pid_and_then_needs_a_daemon() {
    let dir = Scratch::new("history");
    let reg = registry(Kind::Linux, dir.path());
    assert_eq!(error_text(&call(&reg, "process", r#"{"operation":"history"}"#)), "process history requires pid");
    assert_eq!(error_text(&call(&reg, "process", r#"{"operation":"history","pid":-1}"#)), "process history requires pid");
    assert_eq!(
        error_text(&call(&reg, "process", r#"{"operation":"history","pid":7,"limit":3}"#)),
        "process history is unavailable in the local-only MCP server; start it with `spectra daemon start` or install it with `spectra daemon install`"
    );
}

/// Go's `watchclient.Disabled`: `SPECTRA_NO_DAEMON` is `1` or `true` in any case, and then no
/// daemon is asked even if one is up.
#[test]
fn history_does_not_ask_a_daemon_the_environment_disables() {
    let reply =
        RawValue::from_string(r#"{"result":[{"taken_at":"2026-11-20T11:58:00Z","pid":7,"rss_kib":1,"cpu_pct":0.5,"vsize_kib":2}]}"#.into())
            .expect("json");
    for (value, asked) in [("", true), ("0", true), ("1", false), ("true", false), ("TRUE", false), ("yes", true)] {
        let mut daemon = spectra_cli::daemon::FixedDaemon::default();
        daemon.discover = vec![true];
        daemon.replies.insert("process.history".to_string(), reply.clone());
        let ctx = Ctx {
            env: Arc::new(MapEnv::new([("HOME", "/home/u"), ("SPECTRA_NO_DAEMON", value)])),
            daemon: Arc::new(daemon),
            clock: Arc::new(FakeClock::new("2026-11-23T10:00:00Z".parse().expect("time"))),
            os: Kind::Linux,
            ..Ctx::system("dev")
        };
        let res = history::tool(&Deps::new(ctx), 7, 0);
        assert_eq!(!res.is_error, asked, "SPECTRA_NO_DAEMON={value:?}: {}", res.text());
        if asked {
            assert!(res.text().contains("\"summary\": \"process history for pid 7\""), "{}", res.text());
        }
    }
}

#[test]
fn snapshot_diff_checks_its_ids_and_then_loads_both() {
    let dir = Scratch::new("diff");
    let reg = registry(Kind::Linux, dir.path());
    assert_eq!(error_text(&call(&reg, "snapshot", r#"{"operation":"diff","id_a":"a"}"#)), "snapshot diff requires id_a and id_b");
    let missing = error_text(&call(&reg, "snapshot", r#"{"operation":"diff","id_a":"a","id_b":"b"}"#));
    assert!(!missing.contains("not yet ported"), "{missing}");
}

#[test]
fn inspect_app_needs_macos_but_reads_its_arguments_first() {
    let dir = Scratch::new("inspect-linux");
    let reg = registry(Kind::Linux, dir.path());
    let text = error_text(&call(&reg, "inspect_app", r#"{}"#));
    assert!(text.contains(r#""error":"unsupported_platform""#) && text.contains("app-bundle inspection"), "{text}");
    let text = error_text(&call(&reg, "inspect_app", r#"{"paths":"x"}"#));
    assert!(text.starts_with("invalid params: "), "{text}");
}

/// Go's `TestInspectAppRequiresPaths`.
#[test]
fn inspect_app_requires_paths() {
    let dir = Scratch::new("inspect-paths");
    let reg = registry(Kind::Darwin, dir.path());
    assert_eq!(error_text(&call(&reg, "inspect_app", r#"{}"#)), "paths is required");
    assert_eq!(error_text(&call(&reg, "inspect_app", r#"{"scan_all":true}"#)), "scan_all found no .app bundles under /Applications");
}

/// `scan_all` lists the `.app` entries of `/Applications`, then `/Applications/Utilities`, by name,
/// files included (Go checks only the suffix); each is then inspected and reported on its own.
#[test]
fn inspect_app_scan_all_walks_both_application_directories() {
    let dir = Scratch::new("inspect-scan");
    for d in ["Applications/Zed.app", "Applications/Alpha.app", "Applications/Utilities/Term.app", "Applications/NotABundle"] {
        std::fs::create_dir_all(dir.path().join(d)).expect("mkdir");
    }
    write_file_atomic(&dir.path().join("Applications/File.app"), b"x", 0o644).expect("file");
    write_file_atomic(&dir.path().join("Applications/Utilities/Readme.txt"), b"x", 0o644).expect("file");
    let reg = registry(Kind::Darwin, dir.path());
    let res = call(&reg, "inspect_app", r#"{"scan_all":true,"paths":["/Applications/Mine.app"]}"#);
    assert!(!res.is_error, "{}", res.text());
    let reply: serde_json::Value = serde_json::from_str(&res.text()).expect("json");
    assert_eq!(reply["summary"], "inspected 5 app path(s)");
    let evidence: Vec<String> =
        reply["evidence"].as_array().expect("evidence").iter().map(|e| e.as_str().expect("text").to_string()).collect();
    // The paths come out in the order they were asked: the caller's, then the scans' (each
    // directory by name).
    let at: Vec<usize> = ["Mine", "Alpha", "File", "Zed", "Utilities/Term"]
        .iter()
        .map(|n| {
            let prefix = format!("/Applications/{n}.app: ");
            evidence.iter().position(|e| e.starts_with(&prefix)).unwrap_or_else(|| panic!("no evidence for {n}: {evidence:?}"))
        })
        .collect();
    assert!(at.windows(2).all(|w| w[0] < w[1]), "{at:?} in {evidence:?}");
}

#[test]
fn inspect_app_stops_when_the_call_is_cancelled() {
    let dir = Scratch::new("inspect-cancel");
    let reg = registry(Kind::Darwin, dir.path());
    let ctx = CallCtx::default();
    ctx.cancel.cancel();
    let text = error_text(&call_with(&reg, &ctx, "inspect_app", r#"{"paths":["/Applications/A.app","/Applications/B.app"]}"#));
    assert_eq!(text, "inspect_app canceled after 0 of 2 app(s): context canceled");
}

#[test]
fn a_cancelled_snapshot_is_not_stored() {
    let dir = Scratch::new("snapshot-cancel");
    let reg = registry(Kind::Linux, dir.path());
    let ctx = CallCtx::default();
    ctx.cancel.cancel();
    let text = error_text(&call_with(&reg, &ctx, "snapshot", r#"{"skip_apps":true,"store":true}"#));
    assert_eq!(text, "snapshot cancelled before it was stored");
    assert!(!dir.path().join("home/u/.spectra/spectra.db").exists(), "nothing was stored");
}

type Asked = Arc<std::sync::Mutex<Vec<(spectra_cli::snapshot::collect::Options, spectra_cli::snapshot::collect::Extras)>>>;

/// A live capture that records what it was asked for.
struct Capture(Asked);

impl spectra_cli::snapshot::LiveSnapshot for Capture {
    fn capture(&self, _: &Ctx) -> spectra_store::snapshot::Snapshot {
        spectra_store::snapshot::Snapshot::default()
    }

    fn capture_served(
        &self,
        _: &Ctx,
        opts: &spectra_cli::snapshot::collect::Options,
        extras: &spectra_cli::snapshot::collect::Extras,
    ) -> spectra_store::snapshot::Snapshot {
        self.0.lock().expect("asked").push((opts.clone(), extras.clone()));
        spectra_store::snapshot::Snapshot { id: "snap-live".into(), kind: "live".into(), ..Default::default() }
    }
}

/// Go's `toolSnapshotCreate` builds without a detect cache and reads the footprint fresh-only,
/// because the snapshot may be stored.
#[test]
fn a_snapshot_create_skips_the_detect_cache_and_reads_the_footprint_fresh_only() {
    use spectra_cli::snapshot::collect::{Extras, Options};
    use spectra_store::snapshot::FootprintPolicy;
    for operation in ["create", "baseline"] {
        let dir = Scratch::new(&format!("snapshot-policy-{operation}"));
        let asked = Asked::default();
        let reg = registry_over(Ctx { live_snapshot: Arc::new(Capture(Arc::clone(&asked))), ..ctx(Kind::Linux, dir.path()) });
        let res = call(&reg, "snapshot", &format!(r#"{{"operation":"{operation}","skip_apps":true,"network":true}}"#));
        assert!(!res.is_error, "{operation}: {}", res.text());
        let asked = asked.lock().expect("asked").clone();
        let opts = Options { scan_network: true, skip_apps: true, ..Options::default() };
        assert_eq!(asked, [(opts, Extras::served(FootprintPolicy::FreshOnly))], "{operation}");
        assert!(asked[0].1.no_detect_cache);
    }
}

/// Go links a stored snapshot only when its id is a valid artifact id.
#[test]
fn snapshot_get_links_only_valid_artifact_ids() {
    use spectra_store::store::{Db, SnapshotInput};
    let dir = Scratch::new("snapshot-links");
    let db = Db::open(&dir.path().join("home/u/.spectra/spectra.db")).expect("db");
    for id in ["good-id.1", "bad id", "a..b"] {
        let input = SnapshotInput { id: id.into(), snapshot_json: br#"{"id":"x"}"#.to_vec(), ..SnapshotInput::default() };
        db.save_snapshot(&input).expect("save");
    }
    drop(db);
    let reg = registry(Kind::Linux, dir.path());
    let items = |id: &str| {
        let res = call(&reg, "snapshot", &format!(r#"{{"operation":"get","id":"{id}"}}"#));
        assert!(!res.is_error, "{}", res.text());
        res.content.iter().filter(|c| matches!(c, Content::Raw(_))).count()
    };
    assert_eq!(items("good-id.1"), 1);
    assert_eq!(items("bad id"), 0);
    assert_eq!(items("a..b"), 0);
}

#[test]
fn processes_sort_by_rss_then_pid_and_summaries_honour_their_limit() {
    let p = |pid: i64, rss: i64| Info { pid, rss_kib: rss, command: format!("c{pid}"), ..Info::default() };
    let mut procs = vec![p(30, 5), p(10, 5), p(20, 9), p(5, 1)];
    sort_processes(&mut procs);
    assert_eq!(procs.iter().map(|p| p.pid).collect::<Vec<_>>(), [20, 10, 30, 5]);
    assert_eq!(summarize_processes(&procs, 0).len(), 4);
    assert_eq!(summarize_processes(&procs, 99).len(), 4);
    assert_eq!(summarize_processes(&procs, 2).len(), 2);
    assert_eq!(summarize_processes(&procs, 1)[0], "pid=20 ppid=0 cpu=0.0 rss=9KiB threads=0 cmd=c20 app=");
}

#[test]
fn job_validators_return_the_operation() {
    let dir = Scratch::new("validators");
    let reg = registry(Kind::Linux, dir.path());
    let validate = |tool: &str, args: &str| {
        let (_, v) = reg.job(tool).expect("a wrapped tool");
        let raw = RawValue::from_string(args.to_string()).expect("json");
        v(Some(&raw)).map_err(|r| r.text())
    };
    assert_eq!(validate("snapshot", "{}"), Ok("create".to_string()));
    assert_eq!(validate("snapshot", r#"{"operation":"baseline"}"#), Ok("baseline".to_string()));
    assert_eq!(validate("process", r#"{"operation":"sample","pid":3}"#), Ok("sample".to_string()));
    assert_eq!(validate("process", r#"{"operation":"sample","pid":3,"duration_seconds":0}"#), Ok("sample".to_string()));
    assert_eq!(validate("process", r#"{"operation":"sample","pid":3,"duration_seconds":60}"#), Ok("sample".to_string()));
    assert!(validate("process", r#"{"operation":"sample","pid":3,"duration_seconds":61}"#).is_err());
    assert!(reg.job("inspect_app").is_none(), "inspect_app is not wrapped by job_start");
}

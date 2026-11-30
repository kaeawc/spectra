//! `issues` and `diagnose` beyond the recorded cases: what a live capture is asked for (a
//! recording replays one canned snapshot whatever it is asked), and that a cancelled call files
//! nothing.

use std::sync::{Arc, Mutex};

use serde_json::value::RawValue;
use spectra_base::env::MapEnv;
use spectra_base::fs::RootedFs;
use spectra_cli::api::Ctx;
use spectra_cli::snapshot::LiveSnapshot;
use spectra_cli::snapshot::collect::{Extras, Options as CollectOptions};
use spectra_rules::rules::{Finding, Severity};
use spectra_store::RootedDisk;
use spectra_store::snapshot::{FootprintPolicy, Snapshot};
use spectra_store::store::{Db, default_path};

use super::summarize_findings;
use crate::ctx::CallCtx;
use crate::tools::registry;

/// A live capture that records what it was asked for.
#[derive(Default)]
struct Asked(Mutex<Vec<(CollectOptions, Extras)>>);

struct Capture(Arc<Asked>);

impl LiveSnapshot for Capture {
    fn capture(&self, _: &Ctx) -> Snapshot {
        Snapshot::default()
    }

    fn capture_served(&self, _: &Ctx, opts: &CollectOptions, extras: &Extras) -> Snapshot {
        self.0.0.lock().expect("asked").push((opts.clone(), extras.clone()));
        Snapshot { id: "snap-live".into(), ..Snapshot::default() }
    }
}

struct Fixture {
    ctx: Ctx,
    asked: Arc<Asked>,
    home: std::path::PathBuf,
}

fn fixture(name: &str) -> Fixture {
    let home = std::env::temp_dir().join(format!("spectra-mcp-rules-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).expect("scratch");
    let asked = Arc::new(Asked::default());
    let ctx = Ctx {
        env: Arc::new(MapEnv::new([("HOME", "/home/u")])),
        local: Arc::new(RootedDisk(home.clone())),
        fs: Arc::new(RootedFs::new(home.join("no-root"))),
        live_snapshot: Arc::new(Capture(asked.clone())),
        ..Ctx::system("dev")
    };
    Fixture { ctx, asked, home }
}

fn call(ctx: Ctx, call_ctx: &CallCtx, tool: &str, args: &str) -> crate::result::ToolResult {
    let raw = RawValue::from_string(args.to_string()).expect("arguments");
    registry(ctx).handler(tool)(call_ctx, Some(&raw))
}

fn finding(subject: &str) -> Finding {
    Finding { rule_id: "r".into(), severity: Severity::Medium, message: "m".into(), fix: String::new(), subject: subject.into() }
}

#[test]
fn findings_summarize_with_the_host_standing_in_for_no_subject() {
    let all = [finding(""), finding("Slack"), finding("")];
    assert_eq!(summarize_findings(&all, 10), ["medium r [host]: m", "medium r [Slack]: m", "medium r [host]: m"]);
    assert_eq!(summarize_findings(&all, 1), ["medium r [host]: m"]);
    assert!(summarize_findings(&[], 10).is_empty());
}

#[test]
fn a_live_diagnose_asks_for_the_thread_dumps_named_and_the_servers_capture_policy() {
    let f = fixture("live-opts");
    let res = call(f.ctx, &CallCtx::default(), "diagnose", r#"{"thread_dump_pids":[7,9]}"#);
    assert!(!res.is_error, "{}", res.text());
    let asked = f.asked.0.lock().expect("asked").clone();
    // No Gatekeeper assessment, no detect cache, a stale footprint served while one walk refreshes it.
    let extras = Extras { thread_dump_pids: vec![7, 9], sample_nmt: true, ..Extras::served(FootprintPolicy::ServeStale) };
    assert!(extras.no_detect_cache && extras.sample_nmt);
    assert_eq!(asked, [(CollectOptions::default(), extras)]);
    let _ = std::fs::remove_dir_all(&f.home);
}

#[test]
fn an_issues_check_takes_one_live_snapshot_without_thread_dumps() {
    let f = fixture("check-opts");
    let res = call(f.ctx, &CallCtx::default(), "issues", r#"{"operation":"check"}"#);
    assert!(!res.is_error, "{}", res.text());
    let asked = f.asked.0.lock().expect("asked").clone();
    let extras = Extras { sample_nmt: true, ..Extras::served(FootprintPolicy::ServeStale) };
    assert_eq!(asked, [(CollectOptions::default(), extras)]);
    let _ = std::fs::remove_dir_all(&f.home);
}

#[test]
fn a_stored_snapshot_is_never_captured_live() {
    let f = fixture("stored");
    let res = call(f.ctx, &CallCtx::default(), "diagnose", r#"{"snapshot_id":"snap-missing"}"#);
    assert!(res.is_error);
    assert!(f.asked.0.lock().expect("asked").is_empty());
    let _ = std::fs::remove_dir_all(&f.home);
}

/// A call cancelled while it evaluated answers that it filed nothing, and the database has no
/// snapshot or issue from it.
#[test]
fn a_cancelled_call_files_nothing() {
    for (tool, args, message) in [
        ("diagnose", r#"{"persist":true}"#, "diagnose cancelled before findings were persisted"),
        ("issues", r#"{"operation":"check"}"#, "issues check cancelled before findings were persisted"),
    ] {
        let f = fixture(&format!("cancel-{tool}"));
        let cancelled = CallCtx::default();
        cancelled.cancel.cancel();
        let db_path = f.ctx.local.path(&default_path(f.ctx.env.as_ref()).expect("home"));
        let res = call(f.ctx, &cancelled, tool, args);
        assert!(res.is_error, "{tool}: {}", res.text());
        assert_eq!(res.text(), message);
        let db = Db::open(&db_path).expect("database");
        assert!(db.list_snapshots("").expect("snapshots").is_empty(), "{tool}: a snapshot was stored");
        let _ = std::fs::remove_dir_all(&f.home);
    }
}

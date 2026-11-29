//! Ported from `cmd/spectra/issues_test.go` and `jvm_heap_leaks_test.go` (`fileLeakIssues`), plus
//! a lifecycle round trip through a scratch database.

use std::sync::Arc;

use spectra_base::clock::FakeClock;
use spectra_base::idgen::Sequence;

use super::*;

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("spectra-cli-issues-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn ctx(dir: &std::path::Path) -> Ctx {
    Ctx {
        env: Arc::new(spectra_base::env::MapEnv::new([("HOME", "/Users/user")])),
        clock: Arc::new(FakeClock::new("2026-11-29T12:00:00Z".parse().expect("now"))),
        ids: Arc::new(Sequence::new("issue")),
        local: Arc::new(spectra_store::RootedDisk(dir.to_path_buf())),
        ..Ctx::system("test")
    }
}

fn run_issues(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(&mut Cli::new(ctx, false, &mut out, &mut err), &args);
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

#[test]
fn update_rejects_unknown_status_before_opening_the_store() {
    let dir = scratch("bad-status");
    let (code, _, err) = run_issues(&ctx(&dir), &["update", "--status", "resolved", "issue-1"]);
    assert_eq!(code, 2);
    assert!(err.starts_with("spectra issues update: store: invalid issue status \"resolved\""), "{err}");
    assert!(!dir.join("Users/user/.spectra/spectra.db").exists(), "the store was opened for an invalid status");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn file_leak_issues_on_a_fresh_host_names_the_fix() {
    let dir = scratch("fresh-host");
    let finding = store::FindingInput {
        rule_id: "jvm-heap-leak-suspect".into(),
        severity: "high".into(),
        subject: "heap leak suspect: X".into(),
        message: "m".into(),
        fix: "f".into(),
    };
    let err = file_leak_issues(&ctx(&dir), &[finding]).expect_err("no host row yet");
    assert!(err.starts_with("file leak-suspect issues: this host is not registered"), "{err}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn record_fix_and_history_round_trip() {
    let dir = scratch("fixes");
    let ctx = ctx(&dir);
    let (code, out, _) = run_issues(&ctx, &[]);
    assert_eq!((code, out.as_str()), (0, "no issues \u{2014} run `spectra issues check` to evaluate rules\n"));
    {
        let (db, machine) = open_db(&ctx).expect("open");
        assert_eq!(machine, "local");
        let snap = store::SnapshotInput {
            id: "snap-1".into(),
            machine_uuid: "m-1".into(),
            taken_at: spectra_base::gojson::GoTime::parse_rfc3339("2026-11-29T11:00:00Z").expect("time"),
            kind: "live".into(),
            ..store::SnapshotInput::default()
        };
        db.save_snapshot(&snap).expect("snapshot");
        let finding = store::FindingInput { rule_id: "r".into(), severity: "low".into(), message: "m".into(), ..Default::default() };
        assert_eq!(db.upsert_issues("m-1", "snap-1", &[finding]).expect("upsert"), ["issue-1"]);
    }
    let (code, out, _) =
        run_issues(&ctx, &["record-fix", "--applied-by", "ops", "--command", "brew upgrade", "--exit-code", "3", "issue-1"]);
    assert_eq!((code, out.as_str()), (0, "recorded fix issue-2 for issue issue-1\n"));
    let (code, out, _) = run_issues(&ctx, &["fix-history", "issue-1"]);
    assert_eq!(code, 0);
    assert!(out.contains("issue-2               2026-11-29T12:00:00Z  ops           3         brew upgrade"), "{out}");
    let (_, out, _) = run_issues(&ctx, &["fix-history", "--json", "nothing"]);
    assert_eq!(out, "null\n");
    let (code, out, _) = run_issues(&ctx, &["acknowledge", "issue-1"]);
    assert_eq!((code, out.as_str()), (0, "issue issue-1 \u{2192} acknowledged\n"));
    let (_, out, _) = run_issues(&ctx, &["list", "--status", "open"]);
    assert_eq!(out, "no open issues\n");
    let (code, _, err) = run_issues(&ctx, &["acknowledge", "missing"]);
    assert_eq!((code, err.as_str()), (1, "acknowledge \"missing\": store: not found\n"));
    let _ = std::fs::remove_dir_all(dir);
}

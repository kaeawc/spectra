//! Ported from `cmd/spectra/playbook_test.go` (over the built-in catalog), plus the
//! fseventsd-leak run and its `--auto-fix` confirmation.

use std::sync::Arc;

use super::*;

/// A source that must not be reached.
struct Unreachable;

impl Source for Unreachable {
    fn snapshot(&self, _: &Ctx) -> Snapshot {
        panic!("the fseventsd analysis ran")
    }

    fn backupd_logs(&self, _: &Ctx) -> Result<LogResult, String> {
        panic!("the backupd log query ran")
    }
}

fn ctx_with(source: Arc<dyn Source>, stdin: &[u8]) -> Ctx {
    Ctx { playbook: source, stdin: Arc::new(crate::api::FixedStdin(stdin.to_vec())), ..Ctx::system("test") }
}

fn run_playbook(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(&mut Cli::new(ctx, false, &mut out, &mut err), &args);
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

#[test]
fn lists_shows_and_plans() {
    let ctx = ctx_with(Arc::new(Unreachable), b"");
    let (code, out, _) = run_playbook(&ctx, &[]);
    assert_eq!(code, 0);
    assert!(out.starts_with("ID                  TITLE                   SYMPTOM\n"), "{out}");
    assert!(out.contains("jvm-memory"), "{out}");
    let (code, out, _) = run_playbook(&ctx, &["jvm-memory"]);
    assert_eq!(code, 0);
    assert!(out.contains("id:      jvm-memory") && out.contains("$ spectra "), "{out}");
    let (code, out, _) = run_playbook(&ctx, &["--commands", "jvm-memory"]);
    assert_eq!(code, 0);
    assert!(out.lines().all(|l| l.starts_with("spectra ")), "{out}");
    let (code, out, _) = run_playbook(&ctx, &["--json", "jvm-memory"]);
    assert_eq!(code, 0);
    assert!(out.starts_with("{\n  \"ID\": \"jvm-memory\","), "{out}");
}

#[test]
fn unknown_playbook_prints_usage() {
    let ctx = ctx_with(Arc::new(Unreachable), b"");
    let (code, _, err) = run_playbook(&ctx, &["missing"]);
    assert_eq!(code, 2);
    assert!(err.starts_with("unknown playbook \"missing\"\nusage: spectra playbook"), "{err}");
}

#[test]
fn auto_fix_non_interactive_requires_yes() {
    let ctx = ctx_with(Arc::new(Unreachable), b"");
    let (code, _, err) = run_playbook(&ctx, &["fseventsd-leak", "--auto-fix", "--non-interactive"]);
    assert_eq!((code, err.as_str()), (2, "--auto-fix cannot be combined with --non-interactive unless --yes is also passed\n"));
}

#[test]
fn commands_only_fseventsd_does_not_execute() {
    let ctx = ctx_with(Arc::new(Unreachable), b"");
    let (code, out, _) = run_playbook(&ctx, &["--commands", "fseventsd-leak"]);
    assert_eq!(code, 0);
    assert!(out.contains("spectra memory --json"), "{out}");
}

fn matching_source() -> FixedSource {
    let raw =
        br#"{"id":"s","taken_at":"2026-01-01T00:00:00Z","kind":"live","host":{"memory":{"physical_bytes":100,"swap":{"used_bytes":50}}},
        "processes":[{"pid":1,"command":"fseventsd","rss_kib":4194304}],
        "storage":{"volumes":[{"mount_point":"/","snapshots":[{"name":"com.apple.os.update-MSUPrepareUpdate","kind":"msu_prepare"}]}]},
        "services":{"jobs":[{"label":"com.apple.backupd-auto","pid":7}]}}"#;
    let snapshot = spectra_store::snapshotquery::decode_snapshot(raw).expect("snapshot");
    FixedSource { snapshot, logs: Err("log: not supported on linux".into()) }
}

#[test]
fn fseventsd_auto_fix_confirms_from_stdin() {
    let ctx = ctx_with(Arc::new(matching_source()), b"YES\n");
    let (code, out, err) = run_playbook(&ctx, &["fseventsd-leak", "--auto-fix"]);
    assert_eq!(code, 0);
    assert_eq!(err, "warning: backupd log query failed: log: not supported on linux\n");
    assert!(out.starts_with("=> Match: backup.destinationless_scheduler_leak\n   - fseventsd RSS: 4.0 GiB\n"), "{out}");
    assert!(out.ends_with("Apply remediation through spectra-helper? [y/N] confirmed remediation commands:\n   sudo tmutil disable\n   sudo killall backupd\n   sudo killall -HUP fseventsd\n"), "{out}");
    let ctx = ctx_with(Arc::new(matching_source()), b"n\n");
    let (_, out, _) = run_playbook(&ctx, &["fseventsd-leak", "--auto-fix"]);
    assert!(out.ends_with("[y/N] auto-fix cancelled\n"), "{out}");
}

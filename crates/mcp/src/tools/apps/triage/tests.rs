//! `triage` beyond the recorded cases: the snapshot a call asks for (a recording replays one
//! canned snapshot whatever it is asked), and the target matching.

use std::sync::{Arc, Mutex};

use serde_json::value::RawValue;
use spectra_base::env::MapEnv;
use spectra_base::fs::RootedFs;
use spectra_base::proc::{FakeRunner, Output, match_prefix};
use spectra_cli::api::Ctx;
use spectra_cli::snapshot::LiveSnapshot;
use spectra_cli::snapshot::collect::{Extras, Options as CollectOptions};
use spectra_rules::rules::{Finding, Severity};
use spectra_store::RootedDisk;
use spectra_store::snapshot::{FootprintPolicy, Snapshot};

use super::{Target, app_name_from_path, filter_findings, subject_has_pid_token, thread_dump_pids};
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

/// A host with no processes whose `jcmd` answers (a JVM) or fails (anything else), and a live
/// capture that records what rules were asked to evaluate.
fn triage(name: &str, jvm: bool, args: &str) -> Vec<(CollectOptions, Extras)> {
    let home = std::env::temp_dir().join(format!("spectra-mcp-triage-unit-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).expect("scratch");
    let asked = Arc::new(Asked::default());
    let runner = FakeRunner::new();
    let answer = if jvm {
        Output { stdout: b"4012:\nJDK 21.0.6\n".to_vec(), ..Output::default() }
    } else {
        Output { exit_code: 1, ..Output::default() }
    };
    runner.on(match_prefix("jcmd", &[]), answer);
    let ctx = Ctx {
        env: Arc::new(MapEnv::new([("HOME", "/home/u")])),
        local: Arc::new(RootedDisk(home.clone())),
        fs: Arc::new(RootedFs::new(home.join("no-root"))),
        runner: Arc::new(runner),
        live_snapshot: Arc::new(Capture(asked.clone())),
        ..Ctx::system("dev")
    };
    let raw = RawValue::from_string(args.to_string()).expect("arguments");
    let res = registry(ctx).handler("triage")(&CallCtx::default(), Some(&raw));
    assert!(!res.is_error, "{}", res.text());
    let _ = std::fs::remove_dir_all(&home);
    asked.0.lock().expect("asked").clone()
}

#[test]
fn a_jvm_pid_is_thread_dumped_for_the_deadlock_rule() {
    let asked = triage("jvm", true, r#"{"pid":4012}"#);
    assert_eq!(asked, [rules_capture(vec![4012])]);
}

#[test]
fn a_pid_that_is_not_a_jvm_is_never_thread_dumped() {
    let asked = triage("not-jvm", false, r#"{"pid":4012}"#);
    assert_eq!(asked, [rules_capture(Vec::new())]);
}

#[test]
fn a_call_without_a_pid_takes_one_live_snapshot_and_no_dumps() {
    assert_eq!(triage("global", true, r#"{"symptom":"slow"}"#), [rules_capture(Vec::new())]);
    assert_eq!(triage("negative", true, r#"{"pid":-4012}"#), [rules_capture(Vec::new())]);
}

/// The live capture the rules evaluate: the server's, which skips the detect cache and serves a
/// stale footprint while one walk refreshes it, with the JVMs' native-memory samples the history
/// takes.
fn rules_capture(thread_dump_pids: Vec<i64>) -> (CollectOptions, Extras) {
    (CollectOptions::default(), Extras { thread_dump_pids, sample_nmt: true, ..Extras::served(FootprintPolicy::ServeStale) })
}

#[test]
fn a_bundle_id_snapshot_skips_the_detect_cache_and_serves_a_stale_footprint() {
    let asked = triage("bundle", false, r#"{"bundle_id":"com.example.app","network":true}"#);
    let bundle = (CollectOptions { scan_network: true, ..CollectOptions::default() }, Extras::served(FootprintPolicy::ServeStale));
    assert_eq!(asked.first(), Some(&bundle));
    assert!(asked.iter().all(|(_, extras)| extras.no_detect_cache));
}

#[test]
fn only_a_confirmed_jvm_names_a_thread_dump() {
    assert_eq!(thread_dump_pids(7, true), [7]);
    assert!(thread_dump_pids(7, false).is_empty());
    assert!(thread_dump_pids(0, true).is_empty());
}

#[test]
fn an_app_name_is_the_base_of_its_path_without_the_suffix() {
    for (path, want) in [
        ("/Applications/Slack.app", "Slack"),
        ("/Applications/Notes Pro.app/", "Notes Pro"),
        ("Slack.app", "Slack"),
        ("/Applications/Tool", "Tool"),
        ("/", "/"),
        ("a.app.app", "a.app"),
    ] {
        assert_eq!(app_name_from_path(path), want, "{path}");
    }
}

#[test]
fn a_pid_token_matches_on_a_pid_boundary() {
    assert!(subject_has_pid_token("PID 12", "PID 12"));
    assert!(subject_has_pid_token("PID 12 (java)", "PID 12"));
    assert!(!subject_has_pid_token("PID 123 (java)", "PID 12"));
    assert!(!subject_has_pid_token("host PID 12", "PID 12"));
}

fn finding(subject: &str) -> Finding {
    Finding { rule_id: "r".into(), severity: Severity::Medium, message: "m".into(), fix: String::new(), subject: subject.into() }
}

#[test]
fn findings_are_kept_for_the_apps_and_the_pid_of_the_target() {
    let all = vec![finding("Slack"), finding("PID 12 (java)"), finding("PID 123 (java)"), finding("Other"), finding("")];
    let target = Target { app_names: vec!["Slack".into()], pid: 12, bundle_id: String::new() };
    let kept: Vec<String> = filter_findings(all.clone(), &target).into_iter().map(|f| f.subject).collect();
    assert_eq!(kept, ["Slack", "PID 12 (java)"]);
    let by_app = Target { app_names: vec!["Other".into()], pid: 0, bundle_id: String::new() };
    assert_eq!(filter_findings(all.clone(), &by_app).len(), 1);
    assert!(filter_findings(all, &Target { app_names: Vec::new(), pid: 0, bundle_id: "x".into() }).is_empty());
}

#[test]
fn a_target_describes_its_pid_apps_and_bundle_id() {
    let t = Target { app_names: vec!["A".into(), "B".into()], pid: 7, bundle_id: "com.x".into() };
    assert_eq!(t.describe(), "pid 7 / A / B / com.x");
    assert_eq!(Target { app_names: Vec::new(), pid: 0, bundle_id: String::new() }.describe(), "target");
    assert_eq!(Target { app_names: Vec::new(), pid: 0, bundle_id: "com.x".into() }.describe(), "com.x");
}

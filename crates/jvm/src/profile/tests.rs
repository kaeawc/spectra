//! Go's `collapsed_test.go` and `session_test.go`.

use super::*;

fn sample(frames: &[&str], value: i64) -> StackSample {
    StackSample { frames: frames.iter().map(|f| f.to_string()).collect(), value }
}

#[test]
fn parse_collapsed_stacks_and_hot_methods() {
    let samples = parse_collapsed_stacks("\nmain;svc.handle;db.query 7\nmain;svc.handle;json.encode 3\nmain;idle 2\n").expect("parse");
    let got = hot_methods(&samples);
    assert!(got.len() >= 2, "hot methods too short: {got:?}");
    assert_eq!((got[0].name.as_str(), got[0].inclusive, got[0].exclusive), ("main", 12, 0));
    assert_eq!((got[1].name.as_str(), got[1].inclusive), ("svc.handle", 10));
}

#[test]
fn build_call_tree_rolls_up_values() {
    let tree = build_call_tree(&[sample(&["main", "svc", "db"], 7), sample(&["main", "svc", "json"], 3)]);
    assert_eq!((tree.value, tree.children.len()), (10, 1));
    let main = &tree.children[0];
    assert_eq!((main.name.as_str(), main.value, main.children.len()), ("main", 10, 1));
    let svc = &main.children[0];
    assert_eq!((svc.name.as_str(), svc.value, svc.children.len()), ("svc", 10, 2));
}

#[test]
fn parse_collapsed_stacks_rejects_bad_value() {
    let err = parse_collapsed_stacks("main;work nope\n").expect_err("bad value");
    assert_eq!(err, "collapsed stack line 1 value: strconv.ParseInt: parsing \"nope\": invalid syntax");
}

#[test]
fn normalize_session_defaults_cpu() {
    let got = normalize_session(SessionSpec {
        target: Target { pid: 42, architecture: ARCH_JVM.into(), ..Target::default() },
        ..SessionSpec::default()
    })
    .expect("normalize");
    assert_eq!((got.collector.as_str(), got.event.as_str(), got.workflow.as_str()), ("async-profiler", "cpu", WORKFLOW_SAMPLING));
    assert_eq!(got.duration, GoDuration(30_000_000_000));
    assert_eq!(got.views, vec![VIEW_HOT_METHODS, VIEW_CALL_TREE]);
}

#[test]
fn normalize_session_supports_non_jvm_target() {
    let target = Target { pid: 42, architecture: ARCH_NATIVE.into(), bundle_id: "com.example.NativeApp".into(), ..Target::default() };
    let got = normalize_session(SessionSpec { target, ..SessionSpec::default() }).expect("normalize");
    assert_eq!(got.collector, "sample");
    assert_eq!(got.target_pid, 42);
}

#[test]
fn normalize_session_supports_runtime_target_without_pid() {
    let target = Target { architecture: ARCH_BROWSER.into(), runtime_id: "renderer-7".into(), ..Target::default() };
    let got = normalize_session(SessionSpec { target, ..SessionSpec::default() }).expect("normalize");
    assert_eq!(got.collector, "browser-profiler");
}

#[test]
fn normalize_session_migrates_target_pid() {
    let got =
        normalize_session(SessionSpec { target_pid: 42, collector: "async-profiler".into(), ..SessionSpec::default() }).expect("normalize");
    assert_eq!((got.target.pid, got.target.architecture.as_str()), (42, ARCH_UNKNOWN));
}

#[test]
fn normalize_session_default_views_for_lock() {
    let got =
        normalize_session(SessionSpec { target: Target { pid: 42, ..Target::default() }, event: "lock".into(), ..SessionSpec::default() })
            .expect("normalize");
    assert_eq!(got.views, vec![VIEW_LOCK_CONTENTION, VIEW_HOT_METHODS, VIEW_CALL_TREE]);
}

#[test]
fn normalize_session_rejects_missing_pid() {
    assert_eq!(normalize_session(SessionSpec::default()).expect_err("missing"), "profile target is required");
}

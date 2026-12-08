//! What the recorded cases (`tests/tools_jvm.rs`) do not reach, and the Go unit tests'
//! assertions (`TestWithAgentAttached*`, `TestJVMFlamegraphRejectsAsprofPath`, the `job_start`
//! validation table of `jobs_test.go`) at their own seams.

use std::sync::Arc;

use spectra_base::clock::{FakeClock, FakeSleeper};
use spectra_base::env::MapEnv;
use spectra_base::proc::{FakeRunner, Output, match_exact};
use spectra_cli::api::Ctx;
use spectra_jvm::jvm::agent::{FixedAgent, not_attached_error};

use super::agent::{agent_not_attached_result, with_agent_attached};
use super::*;
use crate::artifacts::{Artifacts, Config, MemArtifactFs};

fn raw(s: &str) -> Box<RawValue> {
    RawValue::from_string(s.to_string()).expect("valid JSON")
}

const UID: u32 = 501;

/// The tool over a fake runner, a fake clock and an in-memory artifact store.
fn deps(runner: FakeRunner, sleeper: Arc<FakeSleeper>) -> Deps {
    let clock = Arc::new(FakeClock::new("2026-11-20T12:00:00Z".parse().expect("time")));
    let ctx = Ctx {
        os: spectra_base::hostos::Kind::Linux,
        env: Arc::new(MapEnv::new([("HOME", "/home/u")])),
        clock: clock.clone(),
        sleeper,
        runner: Arc::new(runner),
        jvm_agent: Arc::new(FixedAgent::default()),
        ..Ctx::system("dev")
    };
    let artifacts = Artifacts::new(Config {
        fs: Arc::new(MemArtifactFs::new(UID, clock.clone())),
        env: Arc::new(MapEnv::new([("HOME", "/home/u")])),
        clock,
        ids: Arc::new(spectra_base::idgen::Sequence::new("id")),
        uid: UID,
    });
    Deps::new(ctx).with_artifacts(artifacts)
}

fn call(deps: &Deps, args: &str) -> ToolResult {
    jvm(deps, &CallCtx::default(), Some(&raw(args)))
}

fn plain() -> Deps {
    deps(FakeRunner::new(), Arc::new(FakeSleeper::new()))
}

fn json_text(res: &ToolResult) -> serde_json::Value {
    serde_json::from_str(&res.text()).expect("a JSON text")
}

#[test]
fn params_report_go_type_errors_by_struct_name() {
    assert_eq!(
        params(Some(&raw(r#"{"pid":"x"}"#))).expect_err("pid"),
        "invalid params: json: cannot unmarshal string into Go struct field jvmParams.pid of type int"
    );
    assert_eq!(
        params(Some(&raw(r#"{"auto_attach":"no"}"#))).expect_err("auto_attach"),
        "invalid params: json: cannot unmarshal string into Go struct field jvmParams.auto_attach of type bool"
    );
    assert_eq!(
        params(Some(&raw("[1]"))).expect_err("array"),
        "invalid params: json: cannot unmarshal array into Go value of type mcp.jvmParams"
    );
    let p = params(Some(&raw(r#"{"Operation":"probe","PID":7,"auto_attach":false,"include_raw":true}"#))).expect("params");
    assert_eq!((p.operation.as_str(), p.pid, p.auto_attach, p.include_raw), ("probe", 7, Some(false), true));
    assert_eq!(params(Some(&raw(r#"{"auto_attach":false,"auto_attach":null}"#))).expect("params").auto_attach, None);
    assert_eq!(params(None).expect("none").pid, 0);
}

#[test]
fn an_unknown_operation_is_named_as_written() {
    let res = call(&plain(), r#"{"operation":"Heap"}"#);
    assert!(res.is_error);
    assert_eq!(res.text(), "unknown jvm operation: Heap");
}

#[test]
fn every_operation_needs_its_pid() {
    let d = plain();
    for (op, want) in [
        ("inspect", "jvm inspect requires pid"),
        ("explain", "jvm explain requires pid"),
        ("thread_dump", "jvm thread dump requires pid"),
        ("gc_stats", "jvm gc_stats requires pid"),
        ("vm_memory", "jvm vm_memory requires pid"),
        ("heap_histogram", "jvm heap histogram requires pid"),
        ("attach", "jvm attach requires pid"),
        ("mbeans", "jvm mbeans requires pid"),
        ("probe", "jvm probe requires pid"),
        ("mbean_read", "jvm mbean_read requires pid, mbean_name, and attribute"),
        ("mbean_invoke", "jvm mbean_invoke requires pid, mbean_name, and mbean_operation"),
    ] {
        let res = call(&d, &format!(r#"{{"operation":"{op}"}}"#));
        assert_eq!((res.is_error, res.text().as_str()), (true, want), "{op}");
    }
}

#[test]
fn flamegraph_checks_run_in_go_order() {
    let ok = Params { confirm_sensitive: true, pid: 1, ..Params::default() };
    assert_eq!(check_flamegraph_args(&ok), Ok(()));
    let bad = |p: Params| check_flamegraph_args(&p).expect_err("rejected");
    // asprof_path wins over everything else, even a missing confirmation.
    assert_eq!(bad(Params { asprof_path: "/bin/sh".into(), ..Params::default() }), ASPROF_PATH_REJECTION);
    assert_eq!(bad(Params::default()), "jvm flamegraph requires confirm_sensitive=true");
    assert_eq!(bad(Params { confirm_sensitive: true, ..Params::default() }), "jvm flamegraph requires pid");
    for seconds in [-1, 61] {
        assert_eq!(bad(Params { duration_seconds: seconds, ..ok.clone() }), "duration_seconds must be 1..60");
    }
    assert!(check_flamegraph_args(&Params { duration_seconds: 60, ..ok.clone() }).is_ok());
    assert_eq!(bad(Params { event: "CPU".into(), ..ok.clone() }), "event must be one of alloc, cpu, ctimer, itimer, lock, wall");
    assert_eq!(
        bad(Params { dest: "/tmp/x".into(), ..ok.clone() }),
        "dest must end in .html, .svg, .jfr, .collapsed, .folded, .txt (asprof picks the output format from it)"
    );
    assert!(check_flamegraph_args(&Params { dest: "/tmp/X.Folded".into(), event: "itimer".into(), ..ok }).is_ok());
}

#[test]
fn flamegraph_refuses_a_chosen_profiler() {
    let res = call(&plain(), r#"{"operation":"flamegraph","pid":1,"confirm_sensitive":true,"asprof_path":"/bin/sh"}"#);
    assert!(res.is_error && res.text().contains("asprof_path is not accepted over MCP"), "{}", res.text());
}

#[test]
fn job_start_wraps_only_flamegraph_and_checks_it_now() {
    let check = |args: &str| validate(Some(&raw(args))).map_err(|r| r.text());
    assert_eq!(check(r#"{"operation":"flamegraph","pid":20,"confirm_sensitive":true}"#), Ok("flamegraph".to_string()));
    assert_eq!(check(r#"{"operation":"list"}"#), Err(r#"job_start wraps jvm only for operation flamegraph, not "list""#.to_string()));
    assert_eq!(check("{}"), Err(r#"job_start wraps jvm only for operation flamegraph, not """#.to_string()));
    for (args, want) in [
        (r#"{"operation":"flamegraph","pid":1}"#, "confirm_sensitive"),
        (r#"{"operation":"flamegraph","pid":1,"confirm_sensitive":true,"duration_seconds":600}"#, "duration_seconds must be 1..60"),
        (r#"{"operation":"flamegraph","pid":1,"confirm_sensitive":true,"event":"x;rm"}"#, "event must be one of"),
        (
            r#"{"operation":"flamegraph","pid":"x"}"#,
            "invalid params: json: cannot unmarshal string into Go struct field jvmParams.pid of type int",
        ),
    ] {
        let err = check(args).expect_err(args);
        assert!(err.contains(want), "{args}: {err}");
    }
}

#[test]
fn an_unattached_agent_answers_with_its_remediation() {
    let res = agent_not_attached_result(4321, false);
    assert!(res.is_error);
    assert_eq!(
        res.text(),
        "{\n  \"error\": \"agent_not_attached\",\n  \"message\": \"spectra agent is not attached to PID 4321; auto_attach is disabled\",\n  \"pid\": 4321,\n  \"remediation\": {\n    \"operation\": \"attach\",\n    \"pid\": 4321,\n    \"tool\": \"jvm\"\n  }\n}"
    );
    assert!(agent_not_attached_result(1, true).text().contains("; auto-attach failed"));
}

fn params_for(pid: i64, auto_attach: Option<bool>) -> Params {
    Params { pid, auto_attach, ..Params::default() }
}

#[test]
fn with_agent_attached_returns_the_value_of_a_working_call_untouched() {
    let d = plain();
    let mut calls = 0;
    let got = with_agent_attached(&d, &params_for(1, None), || {
        calls += 1;
        Ok::<_, String>("value")
    });
    assert_eq!((got.ok(), calls), (Some("value"), 1));
}

#[test]
fn with_agent_attached_passes_other_errors_through_without_attaching() {
    let runner = FakeRunner::new();
    let d = deps(runner, Arc::new(FakeSleeper::new()));
    let res =
        with_agent_attached(&d, &params_for(1, None), || Err::<(), _>("agent returned HTTP 500: boom".to_string())).expect_err("error");
    assert_eq!((res.is_error, res.text().as_str()), (true, "agent returned HTTP 500: boom"));
}

#[test]
fn with_agent_attached_does_not_attach_when_it_is_disabled() {
    let d = plain();
    let mut calls = 0;
    let res = with_agent_attached(&d, &params_for(4321, Some(false)), || {
        calls += 1;
        Err::<(), _>(not_attached_error(4321))
    })
    .expect_err("not attached");
    assert_eq!(calls, 1, "no retry");
    let v = json_text(&res);
    assert_eq!(v["error"], "agent_not_attached");
    assert_eq!(v["message"], "spectra agent is not attached to PID 4321; auto_attach is disabled");
    assert_eq!(v["remediation"]["pid"], 4321);
}

#[test]
fn with_agent_attached_reports_a_failed_auto_attach() {
    // No jar anywhere: the attach fails and the call is not retried.
    let d = plain();
    let mut calls = 0;
    let res = with_agent_attached(&d, &params_for(7, None), || {
        calls += 1;
        Err::<(), _>(not_attached_error(7))
    })
    .expect_err("not attached");
    assert_eq!(calls, 1);
    assert_eq!(json_text(&res)["message"], "spectra agent is not attached to PID 7; auto-attach failed");
}

#[test]
fn list_with_raw_and_no_jvms_writes_null() {
    // jps answers with no JVMs: Go's nil slice marshals as null, and the summary says none.
    let runner = FakeRunner::new();
    runner.on_stdout(match_exact("jps", &["-l"]), "");
    let d = deps(runner, Arc::new(FakeSleeper::new()));
    let res = call(&d, r#"{"include_raw":true}"#);
    let v = json_text(&res);
    assert_eq!(v["summary"], "found 0 JVM process(es)");
    assert!(v["raw"].is_null() && v.as_object().is_some_and(|o| o.contains_key("raw")), "{v}");
    assert!(json_text(&call(&d, "{}")).as_object().is_some_and(|o| !o.contains_key("raw")));
}

#[test]
fn explain_of_an_uninspectable_jvm_never_sleeps() {
    let runner = FakeRunner::new();
    runner.on(match_exact("jcmd", &["77", "VM.version"]), Output { exit_code: 1, ..Output::default() });
    let sleeper = Arc::new(FakeSleeper::new());
    let d = deps(runner, sleeper.clone());
    // An uninspectable JVM never reaches the trend.
    let res = call(&d, r#"{"operation":"explain","pid":77,"samples":3,"interval_millis":250}"#);
    assert_eq!((res.is_error, res.text().as_str()), (true, "JVM PID 77 not found or not inspectable"));
    assert!(sleeper.slept().is_empty());
}

#[test]
fn thread_dump_text_keeps_go_string_semantics() {
    let runner = FakeRunner::new();
    runner.on(match_exact("jcmd", &["5", "Thread.print"]), Output { stdout: b"5:\n\"main\" \xff<&>\n".to_vec(), ..Output::default() });
    let d = deps(runner, Arc::new(FakeSleeper::new()));
    let res = call(&d, r#"{"operation":"thread_dump","pid":5}"#);
    // Go writes each invalid byte as U+FFFD and escapes <, > and & in JSON strings (json.Marshal's
    // HTML escaping).
    assert!(res.text().contains(r#""output": "5:\n\"main\" �\u003c\u0026\u003e\n""#), "{}", res.text());
}

#[test]
fn heap_dump_without_the_file_has_no_link_and_names_the_next_step() {
    let runner = FakeRunner::new();
    runner.on(
        match_exact("jcmd", &["20", "GC.heap_dump", "/tmp/spectra-heap-20.hprof"]),
        Output { stdout: b"20:\nHeap dump file created [1 bytes in 0.1 secs]\n".to_vec(), ..Output::default() },
    );
    let d = deps(runner, Arc::new(FakeSleeper::new()));
    let res = call(&d, r#"{"operation":"heap_dump","pid":20,"confirm_sensitive":true}"#);
    assert!(!res.is_error, "{}", res.text());
    let v = json_text(&res);
    assert_eq!(v["raw"]["dest"], "/tmp/spectra-heap-20.hprof");
    assert_eq!(v["next_actions"][0], "jvm heap_leak_suspects with dest=/tmp/spectra-heap-20.hprof and confirm_sensitive=true");
    assert_eq!(res.content.len(), 1, "the dump file is not on this filesystem, so nothing is linked");
}

#[test]
fn heap_dump_needs_the_confirmation_before_the_pid() {
    let res = call(&plain(), r#"{"operation":"heap_dump"}"#);
    assert_eq!(res.text(), "jvm heap_dump requires confirm_sensitive=true");
    let res = call(&plain(), r#"{"operation":"heap_dump","confirm_sensitive":true}"#);
    assert_eq!(res.text(), "jvm heap_dump requires pid");
}

#[test]
fn leak_suspects_refuses_what_is_not_a_heap_dump_file() {
    let d = plain();
    for (args, want) in [
        (r#"{"operation":"heap_leak_suspects","dest":"x.hprof"}"#, "jvm heap_leak_suspects requires confirm_sensitive=true"),
        (
            r#"{"operation":"heap_leak_suspects","confirm_sensitive":true}"#,
            "jvm heap_leak_suspects requires dest (path to an .hprof heap dump)",
        ),
        (r#"{"operation":"heap_leak_suspects","confirm_sensitive":true,"dest":"x.hprof"}"#, "heap dump path must be absolute"),
        (
            r#"{"operation":"heap_leak_suspects","confirm_sensitive":true,"dest":"/etc/passwd"}"#,
            "heap dump path must have a .hprof extension",
        ),
        (
            r#"{"operation":"heap_leak_suspects","confirm_sensitive":true,"dest":"/nonexistent-dir/x.HPROF"}"#,
            "heap dump path does not exist or is not readable",
        ),
    ] {
        let res = call(&d, args);
        assert_eq!((res.is_error, res.text().as_str()), (true, want), "{args}");
    }
}

/// A heap dump's parse stops at its next read once the call is cancelled.
#[test]
fn a_cancelled_heap_parse_stops_reading() {
    use spectra_base::proc::CancelToken;
    use spectra_jvm::heap::{Limits, parse_object_graph};

    use super::artifacts::CancelRead;
    let dump = b"JAVA PROFILE 1.0.2\0\0\0\0\x08\0\0\0\0\0\0\0\0";
    let live = CancelToken::new();
    let parsed = parse_object_graph(CancelRead { inner: &dump[..], token: &live }, Limits::default());
    assert!(parsed.is_ok(), "{:?}", parsed.err());
    let token = CancelToken::new();
    token.cancel();
    let err = parse_object_graph(CancelRead { inner: &dump[..], token: &token }, Limits::default()).expect_err("cancelled");
    assert!(err.contains("context canceled"), "{err}");
}

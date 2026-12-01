#![allow(clippy::disallowed_methods)] // real sockets, threads and waits

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;

use serde_json::Value;
use spectra_base::clock::FakeClock;

use super::*;
use crate::client::{CallError, Client};
use crate::protocol::{CODE_INTERNAL_ERROR, CODE_INVALID_PARAMS};
use crate::testutil::{RunningServer, ShortDir};

const T: Duration = Duration::from_secs(5);

fn raw(text: &str) -> Box<RawValue> {
    RawValue::from_string(text.to_string()).expect("json")
}

fn clock() -> Arc<FakeClock> {
    Arc::new(FakeClock::new(jiff::Timestamp::from_second(1000).expect("timestamp")))
}

fn serve(collectors: Collectors, tweak: impl FnOnce(&mut Options)) -> (RunningServer, Client, Arc<FakeClock>, Arc<Service>) {
    let clock = clock();
    let mut opts = Options {
        collectors,
        clock: clock.clone(),
        ttl: Duration::ZERO,
        list_timeout: Duration::ZERO,
        read_timeout: Duration::ZERO,
        findings_timeout: Duration::ZERO,
    };
    tweak(&mut opts);
    let svc = Service::new(opts);
    let dir = ShortDir::new();
    let server = Server::new(RunningServer::options(&dir));
    svc.register(&server);
    let running = RunningServer::start(dir, &server);
    let client = running.client();
    (running, client, clock, svc)
}

fn rpc_error(e: CallError) -> (i64, String) {
    match e {
        CallError::Rpc(e) => (e.code, e.message),
        other => panic!("not an rpc error: {other}"),
    }
}

fn call(c: &Client, method: &str, params: Option<&str>) -> Result<Value, CallError> {
    let p = params.map(raw);
    c.call_raw(method, p.as_deref(), T).map(|r| r.map_or(Value::Null, |r| serde_json::from_str(r.get()).expect("json")))
}

/// Every read answers `{"ok":true}` and counts its runs.
fn reads(ran: &Arc<AtomicU32>) -> Collectors {
    let pid = |ran: &Arc<AtomicU32>| -> PidFn {
        let ran = Arc::clone(ran);
        Arc::new(move |_, _| {
            ran.fetch_add(1, Ordering::SeqCst);
            Ok(raw("{\"ok\":true}"))
        })
    };
    let (a, b, c) = (Arc::clone(ran), Arc::clone(ran), Arc::clone(ran));
    Collectors {
        list: None,
        explain: Some(Arc::new(move |_, _| {
            a.fetch_add(1, Ordering::SeqCst);
            Ok(raw("{\"ok\":true}"))
        })),
        gc_stats: Some(pid(ran)),
        heap_histogram: Some(Arc::new(move |_, _, _| {
            b.fetch_add(1, Ordering::SeqCst);
            Ok(raw("{\"ok\":true}"))
        })),
        thread_dump: Some(pid(ran)),
        vm_memory: Some(pid(ran)),
        nmt: Some(Arc::new(move |_, _, _| {
            c.fetch_add(1, Ordering::SeqCst);
            Ok(raw("{\"ok\":true}"))
        })),
        findings: None,
    }
}

const READS: [&str; 6] = [METHOD_EXPLAIN, METHOD_GC_STATS, METHOD_HEAP_HISTOGRAM, METHOD_THREAD_DUMP, METHOD_VM_MEMORY, METHOD_NMT];

// Go: TestReadInvalidParamsRejected.
#[test]
fn bad_params_are_rejected_before_any_jdk_tool_runs() {
    let ran = Arc::new(AtomicU32::new(0));
    let (_running, c, _, _) = serve(reads(&ran), |_| {});
    for m in READS {
        for (name, params) in [
            ("absent pid", None),
            ("null", Some("null")),
            ("zero pid", Some(r#"{"pid":0}"#)),
            ("negative pid", Some(r#"{"pid":-4}"#)),
            ("string pid", Some(r#"{"pid":"12"}"#)),
            ("not an object", Some("[12]")),
        ] {
            let (code, _) = rpc_error(call(&c, m, params).expect_err(name));
            assert_eq!(code, CODE_INVALID_PARAMS, "{m} {name}");
        }
    }
    let cases = [
        (METHOD_HEAP_HISTOGRAM, r#"{"pid":12,"suspects":-1}"#, "suspects must not be negative"),
        (METHOD_NMT, r#"{"pid":12,"mode":"baseline"}"#, "mode must be summary, detail, or diff"),
        (METHOD_EXPLAIN, r#"{"pid":12,"samples":-1}"#, "samples must be between 1 and 120"),
        (METHOD_EXPLAIN, r#"{"pid":12,"samples":121}"#, "samples must be between 1 and 120"),
        (METHOD_EXPLAIN, r#"{"pid":12,"interval_ms":-1}"#, "interval_ms must be between 0 and 600000"),
        (METHOD_EXPLAIN, r#"{"pid":12,"samples":3,"interval_ms":600000}"#, "(samples-1) * interval_ms must not exceed 10m0s"),
        (METHOD_EXPLAIN, r#"{"pid":12,"interval_ms":9223372036854775807}"#, "interval_ms must be between 0 and 600000"),
        (
            METHOD_EXPLAIN,
            r#"{"pid":12,"soft_refs":"yes"}"#,
            "invalid params: json: cannot unmarshal string into Go struct field ExplainParams.soft_refs of type bool",
        ),
    ];
    for (m, params, want) in cases {
        let (code, message) = rpc_error(call(&c, m, Some(params)).expect_err(params));
        assert_eq!((code, message.as_str()), (CODE_INVALID_PARAMS, want), "{m} {params}");
    }
    assert_eq!(ran.load(Ordering::SeqCst), 0, "a JDK tool ran for invalid params");
}

// Go: TestReadMethodsRegistered.
#[test]
fn every_read_is_registered_when_it_has_a_collector() {
    let ran = Arc::new(AtomicU32::new(0));
    let (_running, c, _, _) = serve(reads(&ran), |_| {});
    let st = c.status(T).expect("status");
    for m in READS {
        assert!(st.methods.iter().any(|x| x == m), "daemon.status methods {:?} missing {m}", st.methods);
        assert!(call(&c, m, Some(r#"{"pid":12}"#)).is_ok(), "{m}");
    }
    assert!(!st.methods.iter().any(|x| x == METHOD_LIST), "jvm.list registered without a collector");
    assert_eq!(ran.load(Ordering::SeqCst), 6);
}

// Go: TestExplainDefaultsMatchCLI.
#[test]
fn explain_defaults_match_the_cli_flags() {
    let params = |pairs: &[(&'static str, Scalar)]| pairs.iter().cloned().collect::<BTreeMap<_, _>>();
    let d = explain_request(&params(&[("pid", Scalar::Int(12))])).expect("defaults");
    assert_eq!(d, ExplainRequest { pid: 12, samples: 1, interval: Duration::from_secs(1), soft_refs: true });
    let e = explain_request(&params(&[
        ("pid", Scalar::Int(12)),
        ("samples", Scalar::Int(3)),
        ("interval_ms", Scalar::Int(250)),
        ("soft_refs", Scalar::Bool(false)),
    ]))
    .expect("explicit");
    assert_eq!(e, ExplainRequest { pid: 12, samples: 3, interval: Duration::from_millis(250), soft_refs: false });
}

/// A collector that records it started and returns once its token is cancelled.
fn blocking(started: &mpsc::Sender<()>, stopped: &mpsc::Sender<()>) -> Collectors {
    let wait = |started: mpsc::Sender<()>, stopped: mpsc::Sender<()>| {
        move |t: &CancelToken| {
            let _ = started.send(());
            while !t.is_cancelled() {
                std::thread::sleep(Duration::from_millis(2));
            }
            let _ = stopped.send(());
            Err::<Box<RawValue>, String>("context canceled".into())
        }
    };
    let (w1, w2, w3, w4, w5, w6) = (
        wait(started.clone(), stopped.clone()),
        wait(started.clone(), stopped.clone()),
        wait(started.clone(), stopped.clone()),
        wait(started.clone(), stopped.clone()),
        wait(started.clone(), stopped.clone()),
        wait(started.clone(), stopped.clone()),
    );
    Collectors {
        list: None,
        explain: Some(Arc::new(move |_, t| w1(t))),
        gc_stats: Some(Arc::new(move |_, t| w2(t))),
        heap_histogram: Some(Arc::new(move |_, _, t| w3(t))),
        thread_dump: Some(Arc::new(move |_, t| w4(t))),
        vm_memory: Some(Arc::new(move |_, t| w5(t))),
        nmt: Some(Arc::new(move |_, _, t| w6(t))),
        findings: None,
    }
}

// Go: TestReadClientCancellationStopsWork.
#[test]
fn closing_the_connection_stops_the_jdk_tool() {
    for method in READS {
        let ((started_tx, started), (stopped_tx, stopped)) = (mpsc::channel(), mpsc::channel());
        let (_running, client, _, _) = serve(blocking(&started_tx, &stopped_tx), |o| o.read_timeout = Duration::from_secs(60));
        let client = Arc::new(client);
        let p = raw(r#"{"pid":12}"#);
        let caller = {
            let c = Arc::clone(&client);
            std::thread::spawn(move || c.call_raw(method, Some(&p), Duration::from_secs(60)))
        };
        started.recv_timeout(T).unwrap_or_else(|_| panic!("{method}: work never started"));
        client.close();
        assert!(caller.join().expect("caller").is_err(), "{method}: a value came back");
        stopped.recv_timeout(T).unwrap_or_else(|_| panic!("{method}: work did not observe the cancel"));
    }
}

// Go: TestReadServerDeadlineStopsWork.
#[test]
fn the_deadline_stops_the_jdk_tool() {
    for method in READS {
        let ((started_tx, _started), (stopped_tx, stopped)) = (mpsc::channel(), mpsc::channel());
        let (_running, client, _, _) = serve(blocking(&started_tx, &stopped_tx), |o| o.read_timeout = Duration::from_millis(20));
        let (code, message) = rpc_error(call(&client, method, Some(r#"{"pid":12}"#)).expect_err(method));
        assert_eq!(
            (code, message.as_str()),
            (CODE_INTERNAL_ERROR, format!("{method}: timed out after 20ms: context deadline exceeded").as_str())
        );
        stopped.recv_timeout(T).unwrap_or_else(|_| panic!("{method}: work did not observe the deadline"));
    }
}

// Go: TestExplainTimeoutCoversTrendWindow.
#[test]
fn the_explain_deadline_grows_with_its_trend_window() {
    let ((started_tx, _started), (stopped_tx, _stopped)) = (mpsc::channel(), mpsc::channel());
    let (_running, client, _, _) = serve(blocking(&started_tx, &stopped_tx), |o| o.read_timeout = Duration::from_millis(20));
    let (_, message) = rpc_error(call(&client, METHOD_EXPLAIN, Some(r#"{"pid":12,"samples":3,"interval_ms":10}"#)).expect_err("times out"));
    assert_eq!(message, "jvm.explain: timed out after 40ms: context deadline exceeded");
}

// Go: TestReadPanicBecomesError.
#[test]
fn a_panic_becomes_an_error() {
    let collectors = Collectors { gc_stats: Some(Arc::new(|_, _| panic!("boom"))), ..Collectors::default() };
    let (_running, client, _, _) = serve(collectors, |_| {});
    let (code, message) = rpc_error(call(&client, METHOD_GC_STATS, Some(r#"{"pid":12}"#)).expect_err("panic"));
    assert_eq!((code, message.as_str()), (CODE_INTERNAL_ERROR, "jvm.gc_stats: panicked: boom"));
}

#[test]
fn a_read_that_fails_answers_with_the_clis_message() {
    let collectors =
        Collectors { nmt: Some(Arc::new(|pid, mode, _| Err(format!("nmt {mode} failed for PID {pid}")))), ..Collectors::default() };
    let (_running, client, _, _) = serve(collectors, |_| {});
    let (code, message) = rpc_error(call(&client, METHOD_NMT, Some(r#"{"pid":12,"mode":"diff"}"#)).expect_err("fails"));
    assert_eq!((code, message.as_str()), (CODE_INTERNAL_ERROR, "nmt diff failed for PID 12"));
}

#[test]
fn the_reads_get_their_params() {
    let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let (a, b) = (Arc::clone(&seen), Arc::clone(&seen));
    let collectors = Collectors {
        heap_histogram: Some(Arc::new(move |pid, suspects, _| {
            a.lock().expect("lock").push(format!("histogram {pid} {suspects}"));
            Ok(raw("{}"))
        })),
        explain: Some(Arc::new(move |r, _| {
            b.lock().expect("lock").push(format!("{r:?}"));
            Ok(raw("{}"))
        })),
        ..Collectors::default()
    };
    let (_running, client, _, _) = serve(collectors, |_| {});
    call(&client, METHOD_HEAP_HISTOGRAM, Some(r#"{"pid":7,"suspects":3}"#)).expect("histogram");
    call(&client, METHOD_EXPLAIN, Some(r#"{"pid":7,"samples":2,"interval_ms":5,"soft_refs":false}"#)).expect("explain");
    assert_eq!(*seen.lock().expect("lock"), ["histogram 7 3", "ExplainRequest { pid: 7, samples: 2, interval: 5ms, soft_refs: false }"]);
}

// ---- jvm.list ----

fn counting_list(calls: &Arc<AtomicU32>) -> CollectFn {
    let calls = Arc::clone(calls);
    Arc::new(move |_| Ok(raw(&format!("[{{\"pid\":{}}}]", calls.fetch_add(1, Ordering::SeqCst) + 1))))
}

fn list_only(list: CollectFn) -> Collectors {
    Collectors { list: Some(list), ..Collectors::default() }
}

// Go: TestListCachesWithinTTL, TestListRecollectsAfterTTL and TestListRefreshBypassesCache.
#[test]
fn the_list_is_cached_for_five_seconds_and_refresh_bypasses_it() {
    let calls = Arc::new(AtomicU32::new(0));
    let (_running, c, clock, _) = serve(list_only(counting_list(&calls)), |_| {});
    for _ in 0..3 {
        assert_eq!(call(&c, METHOD_LIST, None).expect("list"), serde_json::json!([{"pid": 1}]));
        clock.advance(Duration::from_secs(1));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    clock.advance(Duration::from_secs(2));
    assert_eq!(call(&c, METHOD_LIST, None).expect("recollect"), serde_json::json!([{"pid": 2}]));
    assert_eq!(call(&c, METHOD_LIST, Some(r#"{"refresh":true}"#)).expect("refresh"), serde_json::json!([{"pid": 3}]));
    assert_eq!(call(&c, METHOD_LIST, None).expect("after refresh"), serde_json::json!([{"pid": 3}]));
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

// Go: TestListJPSUnavailableIsErrorAndNotCached.
#[test]
fn a_missing_jps_is_an_error_that_is_not_cached() {
    let available = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let a = Arc::clone(&available);
    let (_running, c, _, _) = serve(
        list_only(Arc::new(move |_| if a.load(Ordering::SeqCst) { Ok(raw("[]")) } else { Err(JPS_UNAVAILABLE.to_string()) })),
        |_| {},
    );
    let (code, message) = rpc_error(call(&c, METHOD_LIST, None).expect_err("no jps"));
    assert_eq!((code, message.as_str()), (CODE_INTERNAL_ERROR, "jvm list: jps not found in PATH; JVM discovery unavailable"));
    available.store(true, Ordering::SeqCst);
    assert_eq!(call(&c, METHOD_LIST, None).expect("list"), serde_json::json!([]));
}

// Go: TestListHungCollectorTimesOutAndClearsInflight and the panic test.
#[test]
fn a_hung_or_panicking_list_collection_is_an_error_and_the_next_call_collects_again() {
    let calls = Arc::new(AtomicU32::new(0));
    let n = Arc::clone(&calls);
    let (_running, c, _, _) = serve(
        list_only(Arc::new(move |t| {
            match n.fetch_add(1, Ordering::SeqCst) {
                0 => {
                    while !t.is_cancelled() {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Ok(raw("[{\"pid\":1}]")) // partial on the deadline
                }
                1 => panic!("boom"),
                _ => Ok(raw("[{\"pid\":2}]")),
            }
        })),
        |o| o.list_timeout = Duration::from_millis(30),
    );
    assert_eq!(
        rpc_error(call(&c, METHOD_LIST, None).expect_err("deadline")).1,
        "jvm list: collection timed out after 30ms: context deadline exceeded"
    );
    assert_eq!(rpc_error(call(&c, METHOD_LIST, None).expect_err("panic")).1, "jvm list: collector panicked: boom");
    assert_eq!(call(&c, METHOD_LIST, None).expect("recollects"), serde_json::json!([{"pid": 2}]));
}

// ---- jvm.findings ----

fn findings_only(f: FindingsFn) -> Collectors {
    Collectors { findings: Some(f), ..Collectors::default() }
}

// Go: TestFindingsFiltersToPID (the subject rules).
#[test]
fn a_finding_is_about_a_pid_by_its_subject() {
    let about_12 = [
        ("test-rule", "PID 12"),
        ("test-rule", "PID 12 (com.example.Main)"),
        ("test-rule", "PID 12 NMT Internal"),
        ("test-rule", "PID 12 (com.example.Main) deadlock: a, b"),
        (PROCESS_MEMORY_HOG_RULE, "java pid 12"),
        (PROCESS_MEMORY_HOG_RULE, "PID 99 helper pid 12"),
    ];
    for (rule, subject) in about_12 {
        assert!(finding_is_pid(rule, subject, 12), "{rule} {subject}");
    }
    let not_12 = [
        ("test-rule", "PID 123 (com.example.Other)"),
        ("test-rule", "PID 123"),
        ("test-rule", "PID 12x"),
        // The suffix form belongs to process-memory-hog only.
        ("test-rule", "java pid 12"),
        ("test-rule", "host memory"),
        ("test-rule", ""),
        (PROCESS_MEMORY_HOG_RULE, "java pid 123"),
        // A command named "PID 12 helper" running as pid 123.
        (PROCESS_MEMORY_HOG_RULE, "PID 12 helper pid 123"),
    ];
    for (rule, subject) in not_12 {
        assert!(!finding_is_pid(rule, subject, 12), "{rule} {subject}");
    }
}

// Go: TestFindingsInvalidAndUnknownPID and the socket test's findings calls.
#[test]
fn findings_checks_the_pid_and_passes_the_collectors_answer_or_error() {
    let calls = Arc::new(AtomicU32::new(0));
    let n = Arc::clone(&calls);
    let (_running, c, _, _) = serve(
        findings_only(Arc::new(move |pid, _| {
            n.fetch_add(1, Ordering::SeqCst);
            if pid == 99 { Err("pid 99 is not a running JVM".into()) } else { Ok(raw(&format!("{{\"pid\":{pid},\"findings\":[]}}"))) }
        })),
        |_| {},
    );
    for pid in ["0", "-1"] {
        let (code, message) = rpc_error(call(&c, METHOD_FINDINGS, Some(&format!("{{\"pid\":{pid}}}"))).expect_err(pid));
        assert_eq!((code, message.as_str()), (CODE_INVALID_PARAMS, "positive pid required"));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0, "an invalid pid built a snapshot");
    assert_eq!(call(&c, METHOD_FINDINGS, Some(r#"{"pid":12}"#)).expect("findings"), serde_json::json!({"pid": 12, "findings": []}));
    let (code, message) = rpc_error(call(&c, METHOD_FINDINGS, Some(r#"{"pid":99}"#)).expect_err("unknown"));
    assert_eq!((code, message.as_str()), (CODE_INTERNAL_ERROR, "pid 99 is not a running JVM"));
    let (code, _) = rpc_error(call(&c, METHOD_FINDINGS, Some(r#""bad""#)).expect_err("bad params"));
    assert_eq!(code, CODE_INVALID_PARAMS);
}

// Go: TestFindingsSnapshotTimeoutAndPanic.
#[test]
fn findings_timeout_cancel_and_panic_read_like_a_snapshot_failure() {
    let (_running, c, _, _) = serve(
        findings_only(Arc::new(|_, t| {
            while !t.is_cancelled() {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err("context canceled".into())
        })),
        |o| o.findings_timeout = Duration::from_millis(20),
    );
    assert_eq!(
        rpc_error(call(&c, METHOD_FINDINGS, Some(r#"{"pid":12}"#)).expect_err("timeout")),
        (CODE_INTERNAL_ERROR, "jvm findings: snapshot: context deadline exceeded".to_string())
    );
    let (_running, c, _, _) = serve(findings_only(Arc::new(|_, _| panic!("boom"))), |_| {});
    assert_eq!(
        rpc_error(call(&c, METHOD_FINDINGS, Some(r#"{"pid":12}"#)).expect_err("panic")),
        (CODE_INTERNAL_ERROR, "jvm findings: snapshot panicked: boom".to_string())
    );
    // Closing the connection releases a findings waiter too.
    let (stopped_tx, stopped) = mpsc::channel();
    let (_running, c, _, _) = serve(
        findings_only(Arc::new(move |_, t| {
            while !t.is_cancelled() {
                std::thread::sleep(Duration::from_millis(2));
            }
            let _ = stopped_tx.send(());
            Err("context canceled".into())
        })),
        |_| {},
    );
    let c = Arc::new(c);
    let p = raw(r#"{"pid":12}"#);
    let caller = {
        let c = Arc::clone(&c);
        std::thread::spawn(move || c.call_raw(METHOD_FINDINGS, Some(&p), Duration::from_secs(60)))
    };
    std::thread::sleep(Duration::from_millis(50));
    c.close();
    assert!(caller.join().expect("caller").is_err());
    stopped.recv_timeout(T).expect("the work saw the cancel");
}

// Go's `call` checks the context after the result, so a JDK tool that gives up at the same moment
// as the daemon's deadline never gets its own error answered.
#[test]
fn a_tool_that_times_out_with_the_deadline_is_answered_with_the_deadline() {
    let collectors = Collectors {
        gc_stats: Some(Arc::new(|_, _| {
            std::thread::sleep(Duration::from_millis(20));
            Err("jstat: timed out after 20ms".to_string())
        })),
        ..Collectors::default()
    };
    let (_running, client, _, _) = serve(collectors, |o| o.read_timeout = Duration::from_millis(20));
    for _ in 0..10 {
        let (code, message) = rpc_error(call(&client, METHOD_GC_STATS, Some(r#"{"pid":12}"#)).expect_err("timed out"));
        assert_eq!((code, message.as_str()), (CODE_INTERNAL_ERROR, "jvm.gc_stats: timed out after 20ms: context deadline exceeded"));
    }
}

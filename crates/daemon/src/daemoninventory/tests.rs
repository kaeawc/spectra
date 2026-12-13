#![allow(clippy::disallowed_methods)] // real sockets, threads and waits

use std::sync::mpsc;
use std::sync::{Mutex, PoisonError};

use serde_json::Value;
use spectra_store::snapshotquery::Reader;

use super::*;
use crate::client::{CallError, Client};
use crate::protocol::{CODE_INTERNAL_ERROR, CODE_INVALID_PARAMS};
use crate::testutil::{RunningServer, ShortDir};

const T: Duration = Duration::from_secs(5);

fn raw(text: &str) -> Box<RawValue> {
    RawValue::from_string(text.to_string()).expect("json")
}

fn serve(opts: Options) -> (RunningServer, Client) {
    let svc = Service::new(opts);
    let dir = ShortDir::new();
    let server = Server::new(RunningServer::options(&dir));
    svc.register(&server);
    let running = RunningServer::start(dir, &server);
    let client = running.client();
    (running, client)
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

/// A store that holds nothing a diff could read.
struct Unread;

impl Reader for Unread {
    fn list_snapshots(&self, _: &str) -> Result<Vec<spectra_store::store::SnapshotRow>, spectra_store::store::Error> {
        Ok(Vec::new())
    }
    fn get_snapshot(&self, _: &str) -> Result<spectra_store::store::SnapshotRow, spectra_store::store::Error> {
        Err(spectra_store::store::Error::NotFound)
    }
    fn get_snapshot_json(&self, _: &str) -> Result<Option<Vec<u8>>, spectra_store::store::Error> {
        Err(spectra_store::store::Error::NotFound)
    }
    fn most_recent_snapshot_older_than(&self, _: spectra_base::gojson::GoTime) -> Result<Vec<u8>, spectra_store::store::Error> {
        Err(spectra_store::store::Error::NotFound)
    }
}

/// Lists scripted rows, filtered by kind as the store's list is.
struct Rows(Vec<(&'static str, &'static str)>);

impl SnapshotLister for Rows {
    fn list(&self, kind: &str) -> Result<Box<RawValue>, String> {
        let rows: Vec<String> = self
            .0
            .iter()
            .filter(|(_, k)| kind.is_empty() || *k == kind)
            .map(|(id, k)| format!("{{\"id\":\"{id}\",\"kind\":\"{k}\"}}"))
            .collect();
        Ok(raw(&format!("[{}]", rows.join(","))))
    }

    fn reader(&self) -> &dyn Reader {
        &Unread
    }
}

fn lister(rows: Vec<(&'static str, &'static str)>) -> Option<Arc<dyn SnapshotLister>> {
    Some(Arc::new(Rows(rows)))
}

fn options(toolchain: Option<ToolchainFn>, snapshots: Option<Arc<dyn SnapshotLister>>) -> Options {
    Options { toolchain, snapshots, ..Options::default() }
}

// Go: TestInvalidParamsRejected.
#[test]
fn bad_params_are_invalid_params() {
    let (_running, c) = serve(options(Some(Arc::new(|_| Ok(raw("{}")))), lister(vec![])));
    for (name, method, params) in [
        ("toolchain not an object", METHOD_TOOLCHAIN, "[1]"),
        ("toolchain a string", METHOD_TOOLCHAIN, r#""x""#),
        ("list unknown kind", METHOD_SNAPSHOT_LIST, r#"{"kind":"weird"}"#),
        ("list wrong type", METHOD_SNAPSHOT_LIST, r#"{"kind":5}"#),
    ] {
        let (code, _) = rpc_error(call(&c, method, Some(params)).expect_err(name));
        assert_eq!(code, CODE_INVALID_PARAMS, "{name}");
    }
    let (_, message) = rpc_error(call(&c, METHOD_SNAPSHOT_LIST, Some(r#"{"kind":"weird"}"#)).expect_err("kind"));
    assert_eq!(message, "kind must be live or baseline");
    assert!(
        call(&c, METHOD_TOOLCHAIN, Some("{}")).is_ok() && call(&c, METHOD_TOOLCHAIN, None).is_ok(),
        "an empty object and none are fine"
    );
}

#[test]
fn the_list_filters_by_kind_and_is_an_array_when_empty() {
    let (_running, c) = serve(options(None, lister(vec![("a", "live"), ("b", "baseline"), ("c", "live")])));
    assert_eq!(call(&c, METHOD_SNAPSHOT_LIST, None).expect("all").as_array().map(Vec::len), Some(3));
    assert_eq!(
        call(&c, METHOD_SNAPSHOT_LIST, Some(r#"{"kind":"baseline"}"#)).expect("baseline"),
        serde_json::json!([{"id": "b", "kind": "baseline"}])
    );
    let (_running, empty) = serve(options(None, lister(vec![])));
    assert_eq!(call(&empty, METHOD_SNAPSHOT_LIST, None).expect("empty"), serde_json::json!([]));
}

#[test]
fn methods_register_only_with_what_they_read() {
    let (_running, c) = serve(options(None, None));
    let st = c.status(T).expect("status");
    let ours = [METHOD_TOOLCHAIN, METHOD_TIMELINE, METHOD_SNAPSHOT_LIST, METHOD_SNAPSHOT_DIFF];
    assert!(!st.methods.iter().any(|m| ours.contains(&m.as_str())), "{:?}", st.methods);
    // A store alone serves the list; the diff and the timeline each need their own collector.
    let (_running, c) = serve(options(None, lister(vec![])));
    let st = c.status(T).expect("status");
    assert!(st.methods.iter().any(|m| m == METHOD_SNAPSHOT_LIST), "{:?}", st.methods);
    assert!(!st.methods.iter().any(|m| m == METHOD_SNAPSHOT_DIFF || m == METHOD_TIMELINE), "{:?}", st.methods);
}

#[test]
fn the_stores_own_list_answers_an_array() {
    let dir = ShortDir::new();
    let db = Db::open(&dir.join("s.db")).expect("database");
    assert_eq!(db.list("").expect("list").get(), "[]");
    assert_eq!(db.list("live").expect("live").get(), "[]");
}

/// Work that records it started and returns once its token is cancelled.
fn blocking(started: &mpsc::Sender<()>, stopped: &mpsc::Sender<()>) -> ToolchainFn {
    let (started, stopped) = (started.clone(), stopped.clone());
    Arc::new(move |t| {
        let _ = started.send(());
        while !t.is_cancelled() {
            std::thread::sleep(Duration::from_millis(2));
        }
        let _ = stopped.send(());
        Err("context canceled".into())
    })
}

// Go: TestClientCancellationStopsWork.
#[test]
fn closing_the_connection_stops_the_work() {
    let ((started_tx, started), (stopped_tx, stopped)) = (mpsc::channel(), mpsc::channel());
    let mut opts = options(Some(blocking(&started_tx, &stopped_tx)), None);
    opts.toolchain_timeout = Duration::from_secs(60);
    let (_running, client) = serve(opts);
    let client = Arc::new(client);
    let caller = {
        let c = Arc::clone(&client);
        std::thread::spawn(move || c.call_raw(METHOD_TOOLCHAIN, None, Duration::from_secs(60)))
    };
    started.recv_timeout(T).expect("work started");
    client.close();
    assert!(caller.join().expect("caller").is_err());
    stopped.recv_timeout(T).expect("the work saw the cancel");
}

// Go: TestServerDeadlineStopsWork and TestPanicBecomesError.
#[test]
fn the_deadline_stops_the_work_and_a_panic_is_an_error() {
    let ((started_tx, _started), (stopped_tx, stopped)) = (mpsc::channel(), mpsc::channel());
    let mut opts = options(Some(blocking(&started_tx, &stopped_tx)), None);
    opts.toolchain_timeout = Duration::from_millis(20);
    let (_running, c) = serve(opts);
    let (code, message) = rpc_error(call(&c, METHOD_TOOLCHAIN, None).expect_err("deadline"));
    assert_eq!((code, message.as_str()), (CODE_INTERNAL_ERROR, "toolchain.current: timed out after 20ms: context deadline exceeded"));
    stopped.recv_timeout(T).expect("the work saw the deadline");
    let (_running, c) = serve(options(Some(Arc::new(|_| panic!("boom"))), None));
    let (code, message) = rpc_error(call(&c, METHOD_TOOLCHAIN, None).expect_err("panic"));
    assert_eq!((code, message.as_str()), (CODE_INTERNAL_ERROR, "toolchain.current: panicked: boom"));
}

#[test]
fn a_failing_store_is_the_calls_error() {
    struct Failing(Mutex<u32>);
    impl SnapshotLister for Failing {
        fn list(&self, _: &str) -> Result<Box<RawValue>, String> {
            *self.0.lock().unwrap_or_else(PoisonError::into_inner) += 1;
            Err("database is locked".into())
        }

        fn reader(&self) -> &dyn Reader {
            &Unread
        }
    }
    let (_running, c) = serve(options(None, Some(Arc::new(Failing(Mutex::new(0))))));
    let (code, message) = rpc_error(call(&c, METHOD_SNAPSHOT_LIST, None).expect_err("fails"));
    assert_eq!((code, message.as_str()), (CODE_INTERNAL_ERROR, "database is locked"));
}

/// A timeline collection that answers with the window it was asked for and a failed source.
fn timeline_of_window() -> TimelineFn {
    Arc::new(|since, _| {
        Ok(TimelineAnswer { timeline: raw(&format!("{{\"since_ms\":{}}}", since.0 / 1_000_000)), errors: vec!["log: boom".into()] })
    })
}

#[test]
fn the_timeline_defaults_to_an_hour_and_rejects_a_negative_window() {
    let (_running, c) = serve(Options { timeline: Some(timeline_of_window()), ..Options::default() });
    assert_eq!(call(&c, METHOD_TIMELINE, None).expect("default"), serde_json::json!({"since_ms": 3_600_000}));
    assert_eq!(call(&c, METHOD_TIMELINE, Some("{}")).expect("zero"), serde_json::json!({"since_ms": 3_600_000}));
    assert_eq!(call(&c, METHOD_TIMELINE, Some(r#"{"since_ms":1500}"#)).expect("1.5s"), serde_json::json!({"since_ms": 1500}));
    for (params, message) in [
        (r#"{"since_ms":-1}"#, "since_ms must be positive"),
        (r#"{"since_ms":"1"}"#, "invalid params: json: cannot unmarshal string into Go struct field TimelineParams.since_ms of type int64"),
    ] {
        let (code, got) = rpc_error(call(&c, METHOD_TIMELINE, Some(params)).expect_err(params));
        assert_eq!((code, got.as_str()), (CODE_INVALID_PARAMS, message), "{params}");
    }
}

/// A range read that answers with the range it was given, and refuses the source `nope`.
fn range_of_call() -> TimelineRangeFn {
    Arc::new(|r, _| {
        if r.sources.iter().any(|s| s == "nope") {
            return Err(HandlerError::invalid_params("unknown source \"nope\""));
        }
        let time = |t: Option<GoTime>| t.map_or(String::new(), |t| t.instant.to_string());
        let text = serde_json::json!({
            "from": time(r.from), "until": time(r.until), "since_ms": r.since.0 / 1_000_000,
            "bucket_ms": r.bucket.0 / 1_000_000, "sources": r.sources,
        });
        Ok(TimelineAnswer { timeline: raw(&text.to_string()), errors: Vec::new() })
    })
}

#[test]
fn a_timeline_call_that_names_a_range_is_a_range_read() {
    let opts = Options { timeline: Some(timeline_of_window()), timeline_range: Some(range_of_call()), ..Options::default() };
    let (_running, c) = serve(opts);
    let got = call(
        &c,
        METHOD_TIMELINE,
        Some(r#"{"from":"2026-01-01T10:00:00Z","until":"2026-01-01T11:00:00Z","sources":"alert, metric","bucket_ms":60000}"#),
    )
    .expect("range");
    let want = serde_json::json!({"from": "2026-01-01T10:00:00Z", "until": "2026-01-01T11:00:00Z", "since_ms": 3_600_000, "bucket_ms": 60_000, "sources": ["alert", "metric"]});
    assert_eq!(got, want);
    assert_eq!(
        call(&c, METHOD_TIMELINE, Some(r#"{"since_ms":1500}"#)).expect("legacy"),
        serde_json::json!({"since_ms": 1500}),
        "no range, no range read"
    );
    let got = call(&c, METHOD_TIMELINE, Some(r#"{"bucket_ms":0}"#)).expect("zero bucket");
    assert_eq!(got["bucket_ms"], 0, "a named range key with its zero value is still a range read");
    let got = call(&c, METHOD_TIMELINE, Some(r#"{"since_ms":7200000,"sources":"crash"}"#)).expect("since range");
    assert_eq!(got["since_ms"], 7_200_000);
    for (params, message) in [
        (r#"{"from":"yesterday"}"#, "from must be RFC3339"),
        (r#"{"until":"soon"}"#, "until must be RFC3339"),
        (r#"{"bucket_ms":-1}"#, "bucket_ms must be positive"),
        (r#"{"sources":"nope"}"#, "unknown source \"nope\""),
    ] {
        let (code, got) = rpc_error(call(&c, METHOD_TIMELINE, Some(params)).expect_err(params));
        assert_eq!((code, got.as_str()), (CODE_INVALID_PARAMS, message), "{params}");
    }
}

#[test]
fn a_daemon_without_range_reads_refuses_a_range() {
    let (_running, c) = serve(Options { timeline: Some(timeline_of_window()), ..Options::default() });
    let (code, got) = rpc_error(call(&c, METHOD_TIMELINE, Some(r#"{"sources":"alert"}"#)).expect_err("refused"));
    assert_eq!((code, got.as_str()), (CODE_INVALID_PARAMS, "this daemon does not read timeline ranges"));
}

#[test]
fn a_failed_timeline_source_is_logged_not_returned() {
    let capture = Arc::new(spectra_base::logger::Capture::new(spectra_base::logger::Level::Debug));
    let logger: Arc<dyn Logger> = capture.clone();
    let (_running, c) = serve(Options { timeline: Some(timeline_of_window()), logger: Some(logger), ..Options::default() });
    assert!(call(&c, METHOD_TIMELINE, None).is_ok());
    let seen = capture.filter_level(spectra_base::logger::Level::Warn);
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].msg, "timeline source failed");
    assert_eq!(seen[0].attrs.get("error"), Some(&Value::from("log: boom")), "{seen:?}");
}

/// A diff that answers with the options it was given.
fn diff_of_options() -> SnapshotDiffFn {
    Arc::new(|_, o, _| Ok(raw(&format!("{{\"a\":{:?},\"b\":{:?},\"baseline\":{},\"since\":{}}}", o.a, o.b, o.baseline, o.since.0))))
}

fn diff_service() -> Options {
    Options { snapshots: lister(vec![]), snapshot_diff: Some(diff_of_options()), ..Options::default() }
}

#[test]
fn the_diff_takes_the_cli_operands() {
    let (_running, c) = serve(diff_service());
    for (params, want) in [
        (r#"{"a":"x","b":"live"}"#, serde_json::json!({"a": "x", "b": "live", "baseline": false, "since": 0})),
        (r#"{"baseline":true}"#, serde_json::json!({"a": "", "b": "", "baseline": true, "since": 0})),
        (r#"{"baseline":true,"a":"gold","b":"x"}"#, serde_json::json!({"a": "gold", "b": "x", "baseline": true, "since": 0})),
        (r#"{"since_ms":90000}"#, serde_json::json!({"a": "", "b": "", "baseline": false, "since": 90_000_000_000_i64})),
    ] {
        assert_eq!(call(&c, METHOD_SNAPSHOT_DIFF, Some(params)).expect(params), want, "{params}");
    }
}

#[test]
fn a_malformed_diff_is_invalid_params_with_the_clis_text() {
    let (_running, c) = serve(diff_service());
    for (params, message) in [
        (None, "two snapshot IDs (or live) are required"),
        (Some(r#"{"a":"x"}"#), "two snapshot IDs (or live) are required"),
        (Some(r#"{"since_ms":-5}"#), "since must be positive"),
        (Some(r#"{"since_ms":1000,"a":"x"}"#), "since cannot be combined with explicit snapshot IDs"),
        (Some(r#"{"since_ms":1000,"baseline":true}"#), "since cannot be combined with explicit snapshot IDs"),
    ] {
        let (code, got) = rpc_error(call(&c, METHOD_SNAPSHOT_DIFF, params).expect_err("rejected"));
        assert_eq!((code, got.as_str()), (CODE_INVALID_PARAMS, message), "{params:?}");
    }
}

#[test]
fn a_failed_diff_is_the_calls_error() {
    let failing: SnapshotDiffFn = Arc::new(|_, o, _| Err(format!("snapshot {:?}: not found", o.a)));
    let (_running, c) = serve(Options { snapshot_diff: Some(failing), ..diff_service() });
    let (code, message) = rpc_error(call(&c, METHOD_SNAPSHOT_DIFF, Some(r#"{"a":"x","b":"y"}"#)).expect_err("fails"));
    assert_eq!((code, message.as_str()), (CODE_INTERNAL_ERROR, "snapshot \"x\": not found"));
}

#[test]
fn the_deadline_and_a_closed_connection_stop_a_diff_and_a_timeline() {
    let ((started_tx, started), (stopped_tx, stopped)) = (mpsc::channel(), mpsc::channel());
    let diff: SnapshotDiffFn = Arc::new(move |_, _, t| {
        let _ = started_tx.send(());
        while !t.is_cancelled() {
            std::thread::sleep(Duration::from_millis(2));
        }
        let _ = stopped_tx.send(());
        Err("context canceled".into())
    });
    let mut opts = Options { snapshot_diff: Some(diff), ..diff_service() };
    opts.snapshot_diff_timeout = Duration::from_secs(60);
    let (_running, client) = serve(opts);
    let client = Arc::new(client);
    let caller = {
        let c = Arc::clone(&client);
        std::thread::spawn(move || {
            let p = raw(r#"{"a":"x","b":"live"}"#);
            c.call_raw(METHOD_SNAPSHOT_DIFF, Some(&p), Duration::from_secs(60))
        })
    };
    started.recv_timeout(T).expect("the diff started");
    client.close();
    assert!(caller.join().expect("caller").is_err());
    stopped.recv_timeout(T).expect("the diff saw the cancel");

    let slow: TimelineFn = Arc::new(|_, t| {
        while !t.is_cancelled() {
            std::thread::sleep(Duration::from_millis(2));
        }
        Err("context canceled".into())
    });
    let (_running, c) = serve(Options { timeline: Some(slow), timeline_timeout: Duration::from_millis(20), ..Options::default() });
    let (code, message) = rpc_error(call(&c, METHOD_TIMELINE, None).expect_err("deadline"));
    assert_eq!((code, message.as_str()), (CODE_INTERNAL_ERROR, "timeline.report: timed out after 20ms: context deadline exceeded"));
}

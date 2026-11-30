#![allow(clippy::disallowed_methods)] // real sockets, threads and waits

use std::sync::mpsc;
use std::sync::{Mutex, PoisonError};

use serde_json::Value;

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
}

fn lister(rows: Vec<(&'static str, &'static str)>) -> Option<Arc<dyn SnapshotLister>> {
    Some(Arc::new(Rows(rows)))
}

fn options(toolchain: Option<ToolchainFn>, snapshots: Option<Arc<dyn SnapshotLister>>) -> Options {
    Options { toolchain, snapshots, toolchain_timeout: Duration::ZERO, snapshot_list_timeout: Duration::ZERO }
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
    assert!(!st.methods.iter().any(|m| m == METHOD_TOOLCHAIN || m == METHOD_SNAPSHOT_LIST), "{:?}", st.methods);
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
    }
    let (_running, c) = serve(options(None, Some(Arc::new(Failing(Mutex::new(0))))));
    let (code, message) = rpc_error(call(&c, METHOD_SNAPSHOT_LIST, None).expect_err("fails"));
    assert_eq!((code, message.as_str()), (CODE_INTERNAL_ERROR, "database is locked"));
}

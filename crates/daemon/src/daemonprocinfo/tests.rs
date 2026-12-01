#![allow(clippy::disallowed_methods)] // real sockets, threads and waits

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::Value;

use super::*;
use crate::client::{CallError, Client};
use crate::protocol::{CODE_INTERNAL_ERROR, CODE_INVALID_PARAMS};
use crate::testutil::{RunningServer, ShortDir};

const T: Duration = Duration::from_secs(5);

fn raw(text: &str) -> Box<RawValue> {
    RawValue::from_string(text.to_string()).expect("json")
}

fn lock<V>(m: &Mutex<V>) -> std::sync::MutexGuard<'_, V> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Work that records it started and returns once its token is cancelled.
#[derive(Clone)]
struct Blocker {
    started: mpsc::Sender<()>,
    stopped: mpsc::Sender<()>,
}

impl Blocker {
    fn wait(&self, token: &CancelToken) {
        let _ = self.started.send(());
        while !token.is_cancelled() {
            std::thread::sleep(Duration::from_millis(2));
        }
        let _ = self.stopped.send(());
    }
}

fn blocking(b: &Blocker) -> Collectors {
    let (l, o, s, g) = (b.clone(), b.clone(), b.clone(), b.clone());
    Collectors {
        lineage: Some(Arc::new(move |_, t| {
            l.wait(t);
            Ok(raw("{\"partial\":true}"))
        })),
        owner: Some(Arc::new(move |_, _, t| {
            o.wait(t);
            Ok(raw("{\"partial\":true}"))
        })),
        services: Some(Arc::new(move |_, t| {
            s.wait(t);
            Ok(raw("{\"partial\":true}"))
        })),
        logs: Some(Arc::new(move |_, t| {
            g.wait(t);
            Ok(raw("{\"partial\":true}"))
        })),
    }
}

fn serve(collectors: Collectors, timeout: Duration) -> (RunningServer, Client) {
    let svc = Service::new(Options { collectors, lineage_timeout: timeout, services_timeout: timeout, logs_timeout: timeout });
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

fn call(c: &Client, method: &str, params: &str) -> Result<Value, CallError> {
    let p = raw(params);
    c.call_raw(method, Some(&p), T).map(|r| r.map_or(Value::Null, |r| serde_json::from_str(r.get()).expect("json")))
}

fn ok(text: &'static str) -> Collectors {
    Collectors {
        lineage: Some(Arc::new(move |_, _| Ok(raw(text)))),
        owner: Some(Arc::new(move |_, _, _| Ok(raw(text)))),
        services: Some(Arc::new(move |_, _| Ok(raw(text)))),
        logs: Some(Arc::new(move |_, _| Ok(raw(text)))),
    }
}

// Go: TestInvalidParamsRejected.
#[test]
fn bad_params_are_invalid_params() {
    let (_running, c) = serve(ok("{}"), DEFAULT_LINEAGE_TIMEOUT);
    let cases: [(&str, &str, &str, &str); 14] = [
        ("lineage missing pid", METHOD_LINEAGE, "null", "positive pid required"),
        ("lineage zero pid", METHOD_LINEAGE, r#"{"pid":0}"#, "positive pid required"),
        (
            "lineage wrong type",
            METHOD_LINEAGE,
            r#"{"pid":"1"}"#,
            "invalid params: json: cannot unmarshal string into Go struct field LineageParams.pid of type int",
        ),
        ("owner no target", METHOD_OWNER, "{}", "empty target"),
        ("owner relative path", METHOD_OWNER, r#"{"target":"./notes.txt"}"#, "path target \"./notes.txt\" must be absolute"),
        ("owner relative path no dot", METHOD_OWNER, r#"{"target":"docs/notes.txt"}"#, "path target \"docs/notes.txt\" must be absolute"),
        ("owner negative timeout", METHOD_OWNER, r#"{"target":":80","timeout_ms":-1}"#, "timeout_ms must be positive"),
        ("owner huge timeout", METHOD_OWNER, r#"{"target":":80","timeout_ms":3600000}"#, "timeout_ms must be at most 300000"),
        ("owner dirs without under", METHOD_OWNER, r#"{"target":":80","dirs":["/tmp"]}"#, "dirs and exclude_pid need under"),
        ("owner under no dirs", METHOD_OWNER, r#"{"under":true}"#, "under needs at least one dir"),
        ("owner under relative dir", METHOD_OWNER, r#"{"under":true,"dirs":["src"]}"#, "dir \"src\" must be absolute"),
        (
            "owner under with target",
            METHOD_OWNER,
            r#"{"under":true,"dirs":["/tmp"],"target":":80"}"#,
            "target cannot be combined with under",
        ),
        (
            "owner under negative exclude",
            METHOD_OWNER,
            r#"{"under":true,"dirs":["/tmp"],"exclude_pid":-2}"#,
            "exclude_pid must be positive",
        ),
        ("logs negative last", METHOD_LOGS, r#"{"last_ms":-1}"#, "last_ms and top must be positive"),
    ];
    for (name, method, params, want) in cases {
        let (code, message) = rpc_error(call(&c, method, params).expect_err(name));
        assert_eq!((code, message.as_str()), (CODE_INVALID_PARAMS, want), "{name}");
    }
    for (name, method, params) in
        [("owner bad target", METHOD_OWNER, r#"{"target":"garbage"}"#), ("owner bad port", METHOD_OWNER, r#"{"target":":70000"}"#)]
    {
        let (code, _) = rpc_error(call(&c, method, params).expect_err(name));
        assert_eq!(code, CODE_INVALID_PARAMS, "{name}");
    }
    let (code, message) = rpc_error(call(&c, METHOD_LOGS, r#"{"top":-1}"#).expect_err("negative top"));
    assert_eq!((code, message.as_str()), (CODE_INVALID_PARAMS, "last_ms and top must be positive"));
    let (code, _) = rpc_error(call(&c, METHOD_LOGS, r#"{"process":1}"#).expect_err("wrong type"));
    assert_eq!(code, CODE_INVALID_PARAMS);
}

#[test]
fn a_valid_call_reaches_its_collector_with_the_parsed_request() {
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let (a, b, c) = (Arc::clone(&seen), Arc::clone(&seen), Arc::clone(&seen));
    let collectors = Collectors {
        lineage: Some(Arc::new(move |pid, _| {
            lock(&a).push(format!("lineage {pid}"));
            Ok(raw("{\"pid\":7}"))
        })),
        owner: Some(Arc::new(move |q, timeout, _| {
            lock(&b).push(format!("owner {q:?} {timeout:?}"));
            Ok(raw("{\"holders\":[]}"))
        })),
        services: Some(Arc::new(move |p, _| {
            lock(&c).push(format!("services {p:?}"));
            Ok(raw("{\"jobs\":[]}"))
        })),
        logs: None,
    };
    let (_running, client) = serve(collectors, DEFAULT_LINEAGE_TIMEOUT);
    assert_eq!(call(&client, METHOD_LINEAGE, r#"{"pid":7}"#).expect("lineage"), serde_json::json!({"pid": 7}));
    call(&client, METHOD_OWNER, r#"{"target":":8080","timeout_ms":1500}"#).expect("owner");
    call(&client, METHOD_OWNER, r#"{"under":true,"dirs":["/work/../tmp","/a"],"exclude_pid":42}"#).expect("under");
    call(&client, METHOD_SERVICES, r#"{"domain":"user","label":"x","running":true}"#).expect("services");
    let seen = lock(&seen).clone();
    assert_eq!(seen[0], "lineage 7");
    assert!(seen[1].starts_with("owner Target(Target { kind: Port,") && seen[1].ends_with("1.5s"), "{}", seen[1]);
    assert_eq!(seen[2], "owner Under { dirs: [\"/tmp\", \"/a\"], exclude_pid: 42 } 30s");
    assert_eq!(seen[3], "services ServicesParams { domain: \"user\", label: \"x\", running: true, on_demand: false }");
    let st = client.status(T).expect("status");
    assert!(!st.methods.iter().any(|m| m == METHOD_LOGS), "logs registered without a collector");
}

#[test]
fn errors_take_their_prefix_and_their_kind() {
    let collectors = Collectors {
        lineage: Some(Arc::new(|_, _| Err("pid 9 not found".into()))),
        owner: Some(Arc::new(|_, _, _| Err("lsof: exit 1".into()))),
        services: Some(Arc::new(|_, _| Err(HandlerError::invalid_params("domain must be system, user, or all")))),
        logs: Some(Arc::new(|_, _| {
            Err(HandlerError::internal("unsupported").with_data(&serde_json::json!({"error": "unsupported_platform"})))
        })),
    };
    let (_running, c) = serve(collectors, DEFAULT_LINEAGE_TIMEOUT);
    assert_eq!(
        rpc_error(call(&c, METHOD_LINEAGE, r#"{"pid":9}"#).expect_err("lineage")),
        (CODE_INTERNAL_ERROR, "lineage: pid 9 not found".to_string())
    );
    assert_eq!(
        rpc_error(call(&c, METHOD_OWNER, r#"{"target":":80"}"#).expect_err("owner")),
        (CODE_INTERNAL_ERROR, "owner: lsof: exit 1".to_string())
    );
    assert_eq!(rpc_error(call(&c, METHOD_SERVICES, "{}").expect_err("services")).0, CODE_INVALID_PARAMS);
    match call(&c, METHOD_LOGS, "{}").expect_err("logs") {
        CallError::Rpc(e) => {
            assert_eq!(e.code, CODE_INTERNAL_ERROR);
            assert_eq!(e.data.as_deref().map(RawValue::get), Some("{\"error\":\"unsupported_platform\"}"));
        }
        other => panic!("{other}"),
    }
}

// Go: TestClientCancellationStopsWork.
#[test]
fn closing_the_connection_stops_the_work() {
    let calls = [
        (METHOD_LINEAGE, r#"{"pid":1}"#),
        (METHOD_OWNER, r#"{"target":":8080","timeout_ms":60000}"#),
        (METHOD_OWNER, r#"{"under":true,"dirs":["/tmp"],"timeout_ms":60000}"#),
        (METHOD_SERVICES, "{}"),
        (METHOD_LOGS, r#"{"process":"x"}"#),
    ];
    for (method, params) in calls {
        let ((started_tx, started), (stopped_tx, stopped)) = (mpsc::channel(), mpsc::channel());
        let (_running, client) = serve(blocking(&Blocker { started: started_tx, stopped: stopped_tx }), Duration::from_secs(60));
        let client = Arc::new(client);
        let p = raw(params);
        let caller = {
            let c = Arc::clone(&client);
            let method = method.to_string();
            std::thread::spawn(move || c.call_raw(&method, Some(&p), Duration::from_secs(60)))
        };
        started.recv_timeout(T).unwrap_or_else(|_| panic!("{method}: work never started"));
        client.close();
        assert!(caller.join().expect("caller").is_err(), "{method}: the call returned a value");
        stopped.recv_timeout(T).unwrap_or_else(|_| panic!("{method}: work did not observe the cancel"));
    }
}

// Go: TestServerDeadlineStopsWork.
#[test]
fn the_deadline_stops_the_work() {
    let calls = [
        (METHOD_LINEAGE, r#"{"pid":1}"#, "lineage.report"),
        (METHOD_OWNER, r#"{"target":":8080","timeout_ms":20}"#, "owner.report"),
        (METHOD_OWNER, r#"{"under":true,"dirs":["/tmp"],"timeout_ms":20}"#, "owner.report"),
        (METHOD_SERVICES, "{}", "services.list"),
        (METHOD_LOGS, r#"{"process":"x"}"#, "logs.query"),
    ];
    for (method, params, name) in calls {
        let ((started_tx, _started), (stopped_tx, stopped)) = (mpsc::channel(), mpsc::channel());
        let (_running, client) = serve(blocking(&Blocker { started: started_tx, stopped: stopped_tx }), Duration::from_millis(20));
        let (code, message) = rpc_error(call(&client, method, params).expect_err(method));
        assert_eq!(
            (code, message.as_str()),
            (CODE_INTERNAL_ERROR, format!("{name}: timed out after 20ms: context deadline exceeded").as_str()),
            "{method}"
        );
        stopped.recv_timeout(T).unwrap_or_else(|_| panic!("{method}: work did not observe the deadline"));
    }
}

// Go: TestPanicBecomesError.
#[test]
fn a_panic_becomes_an_error() {
    let calls = Arc::new(AtomicU32::new(0));
    let n = Arc::clone(&calls);
    let (_running, c) = serve(
        Collectors {
            lineage: Some(Arc::new(move |_, _| {
                n.fetch_add(1, Ordering::SeqCst);
                panic!("boom")
            })),
            ..Collectors::default()
        },
        DEFAULT_LINEAGE_TIMEOUT,
    );
    let (code, message) = rpc_error(call(&c, METHOD_LINEAGE, r#"{"pid":1}"#).expect_err("panic"));
    assert_eq!((code, message.as_str()), (CODE_INTERNAL_ERROR, "lineage.report: panicked: boom"));
    // The daemon is still serving.
    assert!(c.status(T).is_ok());
}

// Go's `call` checks the context after the result, so a finder that gives up at the same moment as
// the daemon's deadline never gets its own error answered.
#[test]
fn a_finder_that_times_out_with_the_deadline_is_answered_with_the_deadline() {
    let collectors = Collectors {
        owner: Some(Arc::new(|_, timeout, _| {
            std::thread::sleep(timeout);
            Err("owner: lsof: lsof timed out after 20ms".to_string())
        })),
        ..Collectors::default()
    };
    let (_running, c) = serve(collectors, Duration::from_secs(60));
    for params in [r#"{"target":":8080","timeout_ms":20}"#, r#"{"under":true,"dirs":["/tmp"],"timeout_ms":20}"#] {
        for _ in 0..10 {
            let (code, message) = rpc_error(call(&c, METHOD_OWNER, params).expect_err("timed out"));
            assert_eq!(
                (code, message.as_str()),
                (CODE_INTERNAL_ERROR, "owner.report: timed out after 20ms: context deadline exceeded"),
                "{params}"
            );
        }
    }
}

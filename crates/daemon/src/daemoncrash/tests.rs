#![allow(clippy::disallowed_methods)] // real sockets, threads and waits

use std::sync::mpsc;
use std::sync::{Mutex, PoisonError};

use serde_json::Value;
use serde_json::value::RawValue;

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

fn serve(collectors: Collectors, timeout: Duration) -> (RunningServer, Client) {
    let svc = Service::new(Options { collectors, sweep_timeout: timeout, inspect_timeout: timeout, symbolicate_timeout: timeout });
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

fn ok_collectors() -> Collectors {
    let sweep: SweepFn = Arc::new(|_, _| Ok(raw("[]")));
    Collectors {
        list: Some(sweep.clone()),
        signatures: Some(sweep.clone()),
        oom: Some(sweep),
        inspect: Some(Arc::new(|_, _, _| Ok(raw("{}")))),
        symbolicate: Some(Arc::new(|_, _| Ok(raw("{}")))),
    }
}

// Go: TestInvalidParamsRejected.
#[test]
fn bad_params_are_invalid_params() {
    let (_running, c) = serve(ok_collectors(), DEFAULT_SWEEP_TIMEOUT);
    let ok_sym = r#""binary":"/App","load_address":"0x1000","addresses":["0x1010"]"#;
    let cases: Vec<(&str, &str, String)> = vec![
        ("list relative dir", METHOD_LIST, r#"{"dir":"Reports"}"#.into()),
        ("list negative limit", METHOD_LIST, r#"{"dir":"/r","limit":-1}"#.into()),
        ("list wrong type", METHOD_LIST, r#"{"limit":"5"}"#.into()),
        ("signatures relative dir", METHOD_SIGNATURES, r#"{"dir":"./r"}"#.into()),
        ("oom negative limit", METHOD_OOM, r#"{"limit":-3}"#.into()),
        ("oom not an object", METHOD_OOM, "[1]".into()),
        ("inspect no path", METHOD_INSPECT, "{}".into()),
        ("inspect null", METHOD_INSPECT, "null".into()),
        ("inspect relative path", METHOD_INSPECT, r#"{"path":"MyApp.ips"}"#.into()),
        ("inspect wrong type", METHOD_INSPECT, r#"{"path":"/r/a.ips","source_lines":"yes"}"#.into()),
        ("symbolicate no binary", METHOD_SYMBOLICATE, r#"{"load_address":"0x1000","addresses":["0x1010"]}"#.into()),
        ("symbolicate relative binary", METHOD_SYMBOLICATE, r#"{"binary":"App","load_address":"0x1000","addresses":["0x1010"]}"#.into()),
        ("symbolicate flag binary", METHOD_SYMBOLICATE, r#"{"binary":"-o","load_address":"0x1000","addresses":["0x1010"]}"#.into()),
        ("symbolicate no load address", METHOD_SYMBOLICATE, r#"{"binary":"/App","addresses":["0x1010"]}"#.into()),
        ("symbolicate bad load address", METHOD_SYMBOLICATE, r#"{"binary":"/App","load_address":"zz","addresses":["0x1010"]}"#.into()),
        (
            "symbolicate bad arch",
            METHOD_SYMBOLICATE,
            r#"{"binary":"/App","load_address":"0x1000","arch":"-printHeader","addresses":["0x1010"]}"#.into(),
        ),
        ("symbolicate no addresses", METHOD_SYMBOLICATE, r#"{"binary":"/App","load_address":"0x1000"}"#.into()),
        ("symbolicate flag address", METHOD_SYMBOLICATE, r#"{"binary":"/App","load_address":"0x1000","addresses":["-fullPath"]}"#.into()),
        ("symbolicate wrong type", METHOD_SYMBOLICATE, r#"{"binary":"/App","load_address":"0x1000","addresses":"0x1010"}"#.into()),
        (
            "symbolicate too many",
            METHOD_SYMBOLICATE,
            format!(r#"{{"binary":"/App","load_address":"0x1000","addresses":[{}]}}"#, vec!["\"0x1010\""; MAX_ADDRESSES + 1].join(",")),
        ),
    ];
    for (name, method, params) in &cases {
        let (code, _) = rpc_error(call(&c, method, Some(params)).expect_err(name));
        assert_eq!(code, CODE_INVALID_PARAMS, "{name}");
    }
    assert!(call(&c, METHOD_SYMBOLICATE, Some(&format!("{{{ok_sym}}}"))).is_ok(), "a valid request is served");
}

#[test]
fn hex_addresses_are_whole_64_bit_numbers_with_or_without_the_prefix() {
    for ok in ["0x10a4f1234", "0X10A4F1234", "10a4f1234", " 0x1 ", "0xffffffffffffffff", "0"] {
        assert!(is_hex_address(ok), "{ok:?}");
    }
    for bad in ["", "0x", "zz", "0x1g", "-fullPath", "+1", "0x1ffffffffffffffff", "0x 1", "1_0"] {
        assert!(!is_hex_address(bad), "{bad:?}");
    }
}

// Go: TestDefaultsMatchCLIFlags (the limit and the directory the collector gets).
#[test]
fn a_sweep_gets_the_clis_default_limit_and_the_directory_as_given() {
    let seen: Arc<Mutex<Vec<SweepRequest>>> = Arc::default();
    let s = Arc::clone(&seen);
    let sweep: SweepFn = Arc::new(move |req, _| {
        lock(&s).push(req.clone());
        Ok(raw("[]"))
    });
    let (_running, c) = serve(Collectors { list: Some(sweep), ..Collectors::default() }, DEFAULT_SWEEP_TIMEOUT);
    call(&c, METHOD_LIST, None).expect("no params");
    call(&c, METHOD_LIST, Some(r#"{"limit":0}"#)).expect("limit 0");
    call(&c, METHOD_LIST, Some(r#"{"dir":"/r","limit":7}"#)).expect("dir and limit");
    call(&c, METHOD_LIST, Some(r#"{"dir":null,"limit":null}"#)).expect("nulls");
    assert_eq!(
        *lock(&seen),
        [
            SweepRequest { dir: String::new(), limit: DEFAULT_LIMIT },
            SweepRequest { dir: String::new(), limit: 0 },
            SweepRequest { dir: "/r".into(), limit: 7 },
            SweepRequest { dir: String::new(), limit: DEFAULT_LIMIT },
        ]
    );
    assert_eq!(DEFAULT_LIMIT, 25);
}

#[test]
fn inspect_and_symbolicate_get_their_arguments() {
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let (a, b) = (Arc::clone(&seen), Arc::clone(&seen));
    let collectors = Collectors {
        inspect: Some(Arc::new(move |path, lines, _| {
            lock(&a).push(format!("inspect {path} {lines}"));
            Ok(raw("{}"))
        })),
        symbolicate: Some(Arc::new(move |req, _| {
            lock(&b).push(format!("{req:?}"));
            Ok(raw("{}"))
        })),
        ..Collectors::default()
    };
    let (_running, c) = serve(collectors, DEFAULT_SWEEP_TIMEOUT);
    call(&c, METHOD_INSPECT, Some(r#"{"path":"/r/a.ips","source_lines":true,"all":true}"#)).expect("inspect");
    call(&c, METHOD_SYMBOLICATE, Some(r#"{"binary":"/App","load_address":"0x1000","arch":"arm64e","addresses":["0x1010","20"]}"#))
        .expect("symbolicate");
    assert_eq!(
        *lock(&seen),
        [
            "inspect /r/a.ips true",
            "SymbolicateRequest { binary: \"/App\", load_address: \"0x1000\", arch: \"arm64e\", addresses: [\"0x1010\", \"20\"] }"
        ]
    );
}

fn blocking(started: &mpsc::Sender<()>, stopped: &mpsc::Sender<()>) -> Collectors {
    let wait = |started: mpsc::Sender<()>, stopped: mpsc::Sender<()>| {
        move |t: &CancelToken| {
            let _ = started.send(());
            while !t.is_cancelled() {
                std::thread::sleep(Duration::from_millis(2));
            }
            let _ = stopped.send(());
        }
    };
    let (w1, w2, w3, w4, w5) = (
        wait(started.clone(), stopped.clone()),
        wait(started.clone(), stopped.clone()),
        wait(started.clone(), stopped.clone()),
        wait(started.clone(), stopped.clone()),
        wait(started.clone(), stopped.clone()),
    );
    let sweep = |w: Box<dyn Fn(&CancelToken) + Send + Sync>| -> SweepFn {
        Arc::new(move |_, t| {
            w(t);
            Err(HandlerError::internal("context canceled"))
        })
    };
    Collectors {
        list: Some(sweep(Box::new(w1))),
        signatures: Some(sweep(Box::new(w2))),
        oom: Some(sweep(Box::new(w3))),
        inspect: Some(Arc::new(move |_, _, t| {
            w4(t);
            Err("context canceled".into())
        })),
        symbolicate: Some(Arc::new(move |_, t| {
            w5(t);
            Err(HandlerError::internal("context canceled"))
        })),
    }
}

const BLOCKING_CALLS: [(&str, &str); 5] = [
    (METHOD_LIST, r#"{"dir":"/r"}"#),
    (METHOD_SIGNATURES, r#"{"dir":"/r"}"#),
    (METHOD_OOM, r#"{"dir":"/r"}"#),
    (METHOD_INSPECT, r#"{"path":"/r/a.ips","source_lines":true}"#),
    (METHOD_SYMBOLICATE, r#"{"binary":"/App","load_address":"0x1000","addresses":["0x1010"]}"#),
];

// Go: TestClientCancellationStopsWork.
#[test]
fn closing_the_connection_stops_the_work() {
    for (method, params) in BLOCKING_CALLS {
        let ((started_tx, started), (stopped_tx, stopped)) = (mpsc::channel(), mpsc::channel());
        let (_running, client) = serve(blocking(&started_tx, &stopped_tx), Duration::from_secs(60));
        let client = Arc::new(client);
        let p = raw(params);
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

// Go: TestServerDeadlineStopsWork.
#[test]
fn the_deadline_stops_the_work() {
    for (method, params) in BLOCKING_CALLS {
        let ((started_tx, _started), (stopped_tx, stopped)) = (mpsc::channel(), mpsc::channel());
        let (_running, client) = serve(blocking(&started_tx, &stopped_tx), Duration::from_millis(20));
        let (code, message) = rpc_error(call(&client, method, Some(params)).expect_err(method));
        assert_eq!(
            (code, message.as_str()),
            (CODE_INTERNAL_ERROR, format!("{method}: timed out after 20ms: context deadline exceeded").as_str())
        );
        stopped.recv_timeout(T).unwrap_or_else(|_| panic!("{method}: work did not observe the deadline"));
    }
}

// Go: TestPanicBecomesError.
#[test]
fn a_panic_becomes_an_error() {
    let list: SweepFn = Arc::new(|_, _| panic!("boom"));
    let (_running, c) = serve(Collectors { list: Some(list), ..Collectors::default() }, DEFAULT_SWEEP_TIMEOUT);
    let (code, message) = rpc_error(call(&c, METHOD_LIST, Some(r#"{"dir":"/r"}"#)).expect_err("panic"));
    assert_eq!((code, message.as_str()), (CODE_INTERNAL_ERROR, "crash.list: panicked: boom"));
}

#[test]
fn a_method_without_a_collector_is_not_registered() {
    let (_running, c) = serve(Collectors { oom: ok_collectors().oom, ..Collectors::default() }, DEFAULT_SWEEP_TIMEOUT);
    let st = c.status(T).expect("status");
    assert!(st.methods.iter().any(|m| m == METHOD_OOM));
    for m in [METHOD_LIST, METHOD_SIGNATURES, METHOD_INSPECT, METHOD_SYMBOLICATE] {
        assert!(!st.methods.iter().any(|x| x == m), "{m}");
    }
}

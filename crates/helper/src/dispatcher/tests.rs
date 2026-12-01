#![allow(clippy::disallowed_methods)] // real sockets in scratch directories

use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Mutex;

use spectra_base::clock::Clock;
use spectra_host::helperclient::{read_message, write_message};

use super::*;
use crate::testworld::{Scratch, SharedBuf};

/// A clock that moves 1ms on every read (Go's ticking `SetClock` in the audit test).
struct Ticking(Mutex<i64>);

impl Clock for Ticking {
    fn now(&self) -> Timestamp {
        let mut n = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *n += 1;
        Timestamp::from_millisecond(1_777_982_400_000 + *n).expect("time")
    }
}

/// A listener in a short scratch directory serving `d` until the test ends.
fn listen(d: Dispatcher) -> (Scratch, String) {
    let dir = Scratch::new("d");
    let path = format!("{}/h.sock", dir.path());
    let ln = UnixListener::bind(&path).expect("listen");
    let d = Arc::new(d);
    std::thread::spawn(move || {
        let stop = AtomicBool::new(false);
        let _ = d.serve_listener(&ln, &stop);
    });
    (dir, path)
}

fn call(path: &str, req: &str) -> serde_json::Value {
    let mut conn = UnixStream::connect(path).expect("dial");
    conn.set_read_timeout(Some(Duration::from_secs(3))).expect("deadline");
    write_message(&mut conn, req.as_bytes()).expect("write");
    serde_json::from_slice(&read_message(&mut conn).expect("read")).expect("json")
}

// Go: TestDispatcherRejectsUnknownPeerCredentials (a pipe there; a non-socket here).
#[test]
fn a_connection_without_peer_credentials_is_closed_unanswered() {
    let d = Dispatcher::new();
    let called = Arc::new(AtomicBool::new(false));
    let c = Arc::clone(&called);
    d.register("test.call", move |_, _| {
        c.store(true, Ordering::SeqCst);
        encode(&true)
    });
    // A descriptor the kernel names no peer for: /dev/null, readable and writable.
    let f = std::fs::OpenOptions::new().read(true).write(true).open("/dev/null").expect("dev null");
    d.serve(f);
    assert!(!called.load(Ordering::SeqCst), "handler called without a verified peer uid");
}

// Go: TestDispatcherHealth.
#[test]
fn health_over_a_real_socket() {
    let d = Dispatcher::new();
    crate::methods::register_all_with(
        &d,
        crate::methods::Options {
            run: Some(Arc::new(|name: &str, _: &[String]| Err(format!("unexpected command: {name}")))),
            ..Default::default()
        },
    );
    let (_dir, path) = listen(d);
    let resp = call(&path, r#"{"jsonrpc":"2.0","id":1,"method":"helper.health"}"#);
    assert!(resp.get("error").is_none(), "{resp}");
    assert_eq!(resp["result"]["ok"], true);
}

// Go: TestDispatcherMethodNotFound.
#[test]
fn method_not_found_over_a_real_socket() {
    let (_dir, path) = listen(Dispatcher::new());
    let resp = call(&path, r#"{"jsonrpc":"2.0","id":2,"method":"helper.unknown"}"#);
    assert_eq!(resp["error"]["code"], -32601);
    assert_eq!(resp["error"]["message"], "method not found: helper.unknown");
}

#[test]
fn several_requests_share_one_connection() {
    let d = Dispatcher::new();
    d.register("helper.ok", |uid, _| encode(&uid));
    let (_dir, path) = listen(d);
    let mut conn = UnixStream::connect(&path).expect("dial");
    for id in 1..=3 {
        write_message(&mut conn, format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"helper.ok"}}"#).as_bytes()).expect("write");
        let resp: serde_json::Value = serde_json::from_slice(&read_message(&mut conn).expect("read")).expect("json");
        assert_eq!(resp["id"], id);
        assert_eq!(resp["result"], u32::try_from(spectra_sys::uid()).expect("uid"));
    }
}

// Go: TestDispatcherAuditLogSuccessAndFailure.
#[test]
fn audit_log_records_success_and_failure() {
    let d = Dispatcher::new();
    let log = SharedBuf::default();
    d.set_audit_writer(Box::new(log.clone()));
    d.set_clock(Arc::new(Ticking(Mutex::new(0))));
    d.register("helper.ok", |uid, _| {
        assert_eq!(uid, 501);
        encode(&serde_json::json!({"ok": true}))
    });
    let ok = d.handle(501, br#"{"jsonrpc":"2.0","id":1,"method":"helper.ok"}"#);
    assert!(!String::from_utf8_lossy(&ok).contains("error"));
    let bad = d.handle(501, br#"{"jsonrpc":"2.0","id":2,"method":"helper.missing"}"#);
    assert!(String::from_utf8_lossy(&bad).contains("\"code\":-32601"));
    assert_eq!(
        String::from_utf8(log.bytes()).expect("utf8"),
        "{\"time\":\"2026-05-05T12:00:00.001Z\",\"uid\":501,\"method\":\"helper.ok\",\"ok\":true,\"duration_ms\":1}\n\
         {\"time\":\"2026-05-05T12:00:00.003Z\",\"uid\":501,\"method\":\"helper.missing\",\"ok\":false,\"duration_ms\":1,\"error\":\"method not found\"}\n"
    );
}

// Go: TestDispatcherRateLimitsPerUID.
#[test]
fn rate_limits_per_uid() {
    let d = Dispatcher::new();
    let clock = Arc::new(spectra_base::clock::FakeClock::new(Timestamp::from_second(1_777_982_400).expect("time")));
    d.set_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    d.set_rate_limit(2, Duration::from_secs(60));
    d.register("helper.ok", |_, _| encode(&serde_json::json!({"ok": true})));
    let req = br#"{"jsonrpc":"2.0","id":1,"method":"helper.ok"}"#;
    let code = |resp: Vec<u8>| serde_json::from_slice::<serde_json::Value>(&resp).expect("json")["error"]["code"].as_i64();
    assert_eq!(code(d.handle(501, req)), None);
    assert_eq!(code(d.handle(501, req)), None);
    assert_eq!(code(d.handle(502, req)), None, "a different uid is not limited");
    assert_eq!(code(d.handle(501, req)), Some(-32001));
    clock.advance(Duration::from_millis(60_001));
    assert_eq!(code(d.handle(501, req)), None, "the window slid");
    d.set_rate_limit(0, Duration::from_secs(60));
    for _ in 0..5 {
        assert_eq!(code(d.handle(501, req)), None, "limit off");
    }
}

#[test]
#[should_panic(expected = "helper: duplicate method: helper.ok")]
fn registering_a_method_twice_panics() {
    let d = Dispatcher::new();
    d.register("helper.ok", |_, _| encode(&true));
    d.register("helper.ok", |_, _| encode(&true));
}

#[test]
fn handler_errors_carry_their_code() {
    let d = Dispatcher::new();
    d.register("a", |_, _| Err(HandlerError::rpc(CODE_INVALID_PARAMS, "bad <params>")));
    d.register("b", |_, _| Err(HandlerError::internal("boom")));
    assert_eq!(
        String::from_utf8(d.handle(0, br#"{"jsonrpc":"2.0","id":"x","method":"a"}"#)).expect("utf8"),
        r#"{"jsonrpc":"2.0","id":"x","error":{"code":-32602,"message":"bad "#.to_owned() + "\\u003cparams\\u003e" + r#""}}"#
    );
    assert_eq!(
        String::from_utf8(d.handle(0, br#"{"jsonrpc":"2.0","method":"b"}"#)).expect("utf8"),
        r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"boom"}}"#
    );
}

/// A cancellable method that waits for its cancel (or 30 s) and says whether it was cancelled.
fn waiting_dispatcher() -> (Arc<Dispatcher>, std::sync::mpsc::Receiver<bool>) {
    let d = Arc::new(Dispatcher::new());
    let (tx, rx) = std::sync::mpsc::channel();
    let tx = Mutex::new(tx);
    d.register_cancellable("test.wait", move |_, _, cancel| {
        let cancelled = cancel.wait_timeout(Duration::from_secs(30));
        let _ = tx.lock().expect("lock").send(cancelled);
        encode(&cancelled)
    });
    (d, rx)
}

#[test]
fn a_caller_hanging_up_cancels_a_running_method() {
    let (d, rx) = waiting_dispatcher();
    let (mut client, server) = UnixStream::pair().expect("pair");
    let dd = Arc::clone(&d);
    std::thread::spawn(move || dd.serve(server));
    write_message(&mut client, br#"{"jsonrpc":"2.0","id":1,"method":"test.wait"}"#).expect("write");
    // Wait until the method runs, then hang up.
    while d.running() == 0 {
        SessionCtxProbe::pause();
    }
    drop(client);
    assert_eq!(rx.recv_timeout(Duration::from_secs(10)), Ok(true), "the method was not cancelled on hang-up");
}

#[test]
fn a_pipelined_request_is_not_a_hang_up_and_is_still_served() {
    let (d, _rx) = waiting_dispatcher();
    d.register("test.ok", |_, _| encode(&true));
    let (mut client, server) = UnixStream::pair().expect("pair");
    let dd = Arc::clone(&d);
    std::thread::spawn(move || dd.serve(server));
    write_message(&mut client, br#"{"jsonrpc":"2.0","id":1,"method":"test.wait"}"#).expect("write");
    while d.running() == 0 {
        SessionCtxProbe::pause();
    }
    write_message(&mut client, br#"{"jsonrpc":"2.0","id":2,"method":"test.ok"}"#).expect("write");
    // The watcher sees pending data, not a hang-up; shutdown is what ends the wait here.
    SessionCtxProbe::pause_for(Duration::from_millis(300));
    assert_eq!(d.running(), 1, "pending data was taken for a hang-up");
    d.cancel_running(Duration::from_secs(5));
    let first: serde_json::Value = serde_json::from_slice(&read_message(&mut client).expect("first")).expect("json");
    let second: serde_json::Value = serde_json::from_slice(&read_message(&mut client).expect("second")).expect("json");
    assert_eq!(first["result"], true, "cancelled by shutdown");
    assert_eq!(second["result"], true, "the pipelined request was served");
}

#[test]
fn shutdown_cancels_running_methods_and_waits_for_them() {
    let (d, rx) = waiting_dispatcher();
    let dd = Arc::clone(&d);
    std::thread::spawn(move || dd.handle(501, br#"{"jsonrpc":"2.0","id":1,"method":"test.wait"}"#));
    while d.running() == 0 {
        SessionCtxProbe::pause();
    }
    d.cancel_running(Duration::from_secs(5));
    assert_eq!(d.running(), 0);
    assert_eq!(rx.recv_timeout(Duration::from_secs(1)), Ok(true));
}

/// Short waits without `thread::sleep`.
struct SessionCtxProbe;

impl SessionCtxProbe {
    fn pause() {
        Self::pause_for(Duration::from_millis(5));
    }

    fn pause_for(d: Duration) {
        crate::session::SessionCtx::background().wait_timeout(d);
    }
}

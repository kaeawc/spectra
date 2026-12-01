#![allow(clippy::disallowed_methods)] // real sockets and waits

use std::io::{BufRead, Write};
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::thread;

use super::*;
use crate::server::{HandlerError, Options, Server, reply};
use crate::testutil::ShortDir;

const T: Duration = Duration::from_secs(5);

/// A server on its own thread; dropping the guard cancels it and waits.
struct Running {
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
    done: Option<thread::JoinHandle<()>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(c) = self.cancel.take() {
            let _ = c.send(());
        }
        if let Some(d) = self.done.take() {
            let _ = d.join();
        }
    }
}

fn start(server: &Server) -> Running {
    let (cancel, rx) = tokio::sync::oneshot::channel::<()>();
    let s = server.clone();
    let done = thread::spawn(move || {
        let _ = s.run_blocking(async {
            let _ = rx.await;
        });
    });
    Running { cancel: Some(cancel), done: Some(done) }
}

fn dial(paths: &Paths) -> Client {
    for _ in 0..500 {
        if let Some(c) = Client::discover(paths) {
            return c;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("daemon did not start");
}

// Go: TestClientConcurrentCallsAndNotification.
#[test]
fn concurrent_calls_and_notification() {
    let dir = ShortDir::new();
    let p = Paths::in_dir(&dir.str());
    let s = Server::new(Options { paths: p.clone(), ..Options::default() });
    s.register_blocking("test.echo", |req| {
        let n: i64 = req
            .params
            .as_deref()
            .and_then(|r| serde_json::from_str(r.get()).ok())
            .ok_or_else(|| HandlerError::invalid_params("number required"))?;
        if n == 0 {
            req.notifier.notify("test.event", &serde_json::json!({"n": n})).map_err(|e| HandlerError::internal(e.to_string()))?;
        }
        reply(&n)
    });
    let _run = start(&s);
    let c = Arc::new(dial(&p));
    let (tx, notified) = mpsc::channel();
    let tx = Mutex::new(tx);
    c.on_notification(move |method, _| {
        let _ = lock(&tx).send(method.to_string());
    });
    let workers: Vec<_> = (0..20i64)
        .map(|n| {
            let c = Arc::clone(&c);
            thread::spawn(move || {
                let got: i64 = c.call("test.echo", Some(&n), T).expect("call");
                assert_eq!(got, n);
            })
        })
        .collect();
    for w in workers {
        w.join().expect("worker");
    }
    assert_eq!(notified.recv_timeout(Duration::from_secs(1)).expect("notification"), "test.event");
    let err = c.call::<(), serde_json::Value>("missing", None, T).expect_err("missing");
    let CallError::Rpc(rpc) = &err else { panic!("{err:?}") };
    assert_eq!(rpc.code, -32601);
    assert_eq!(err.to_string(), "daemon RPC -32601: method not found");
    assert!(!is_unavailable(&err));
    let st = c.status(T).expect("status");
    assert_eq!(st.protocol, protocol::PROTOCOL_VERSION);
}

// Go: TestCheckVersion.
#[test]
fn check_version_table() {
    let st = |protocol: &str, version: &str| StatusResult { protocol: protocol.into(), version: version.into(), ..StatusResult::default() };
    let p = protocol::PROTOCOL_VERSION;
    for (st, client, mismatch) in [
        (st(p, "1"), "1", false),
        (st(p, "dev"), "2", false),
        (st(p, "1"), "2", true),
        (st(p, "dev+abc"), "dev+def", false),
        (st(p, "dev+abc.dirty"), "v0.1.0", false),
        (st(p, "v0.1.0"), "dev+abc", false),
        (st(p, "v0.1.0"), "v0.1.0", false),
        (st(p, "v0.1.0"), "v0.2.0", true),
        (st("wrong", "1"), "1", true),
    ] {
        assert_eq!(check_version(&st, client).is_err(), mismatch, "{st:?} {client}");
    }
    assert_eq!(check_version(&st("wrong", "1"), "1"), Err("daemon client: version mismatch: protocol \"wrong\"".into()));
    assert_eq!(check_version(&st(p, "v1"), "v2"), Err("daemon client: version mismatch: daemon v1, client v2".into()));
}

// Go: TestClientNotificationFIFO.
#[test]
fn notifications_are_delivered_in_order() {
    let dir = ShortDir::new();
    let p = Paths::in_dir(&dir.str());
    let s = Server::new(Options { paths: p.clone(), ..Options::default() });
    s.register_blocking("test.burst", |req| {
        for i in 0..2000 {
            req.notifier.notify("test.number", &i).map_err(|e| HandlerError::internal(e.to_string()))?;
        }
        reply(&true)
    });
    let _run = start(&s);
    let c = dial(&p);
    let got = Arc::new(Mutex::new(Vec::with_capacity(2000)));
    let (all_tx, all) = mpsc::channel();
    let all_tx = Mutex::new(all_tx);
    let sink = Arc::clone(&got);
    c.on_notification(move |_, params| {
        let n: i64 = params.and_then(|p| serde_json::from_str(p.get()).ok()).expect("number");
        let mut got = lock(&sink);
        got.push(n);
        if got.len() == 2000 {
            let _ = lock(&all_tx).send(());
        }
    });
    assert!(c.call::<(), bool>("test.burst", None, T).expect("burst"));
    all.recv_timeout(Duration::from_secs(5)).expect("notification queue did not drain");
    let got = lock(&got);
    assert!(got.iter().enumerate().all(|(i, &n)| n == i as i64), "out of order");
}

// Go: TestCallPrefersReplyOverConcurrentClose.
#[test]
fn a_reply_wins_over_a_concurrent_close() {
    let dir = ShortDir::new();
    let socket = dir.join("s.sock");
    let ln = UnixListener::bind(&socket).expect("listen");
    thread::spawn(move || {
        for conn in ln.incoming() {
            let Ok(mut conn) = conn else { return };
            thread::spawn(move || {
                let mut line = String::new();
                if std::io::BufReader::new(&conn).read_line(&mut line).is_ok() {
                    let _ = conn.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\n");
                }
            });
        }
    });
    let socket = socket.to_string_lossy().into_owned();
    for i in 0..2000 {
        let c = Client::dial(&socket).expect("dial");
        let res: serde_json::Value =
            c.call::<(), _>("daemon.shutdown", None, Duration::from_secs(2)).unwrap_or_else(|e| panic!("iteration {i}: {e}"));
        assert_eq!(res, serde_json::json!({"ok": true}), "iteration {i}");
    }
}

#[test]
fn closed_clients_fail_calls_as_unavailable() {
    let (a, b) = UnixStream::pair().expect("pair");
    let c = Client::from_stream(a).expect("client");
    drop(b);
    let deadline = std::time::Instant::now() + T;
    loop {
        match c.call::<(), serde_json::Value>("x", None, T) {
            Err(e @ CallError::Closed) => {
                assert!(is_unavailable(&e));
                assert_eq!(e.to_string(), "use of closed network connection");
                break;
            }
            Err(CallError::Send(_)) => break,
            other => assert!(std::time::Instant::now() < deadline, "{other:?}"),
        }
    }
}

#[test]
fn a_silent_server_times_out_and_bad_results_fail_to_decode() {
    let (a, b) = UnixStream::pair().expect("pair");
    let c = Client::from_stream(a).expect("client");
    let err = c.call::<(), serde_json::Value>("x", None, Duration::from_millis(50)).expect_err("timeout");
    assert_eq!(err.to_string(), "context deadline exceeded");
    let mut server = b;
    let mut r = std::io::BufReader::new(server.try_clone().expect("clone"));
    let answer = thread::spawn(move || {
        let mut line = String::new();
        r.read_line(&mut line).expect("the timed-out request");
        line.clear();
        r.read_line(&mut line).expect("request");
        assert_eq!(line, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"daemon.status\"}\n");
        server.write_all(b"\n{\"id\":2,\"result\":{\"pid\":\"x\"}}\n").expect("reply");
        line.clear();
        r.read_line(&mut line).expect("request");
        assert_eq!(line, "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"m\",\"params\":{\"html\":\"\\u003c\\u003e\"}}\n");
        server.write_all(b"{\"id\":3,\"result\":null}\n").expect("reply");
    });
    let err = c.status(T).expect_err("decode");
    assert!(err.to_string().starts_with("daemon client decode: "), "{err}");
    let got: StatusResult = c.call("m", Some(&serde_json::json!({"html": "<>"})), T).expect("null result");
    assert_eq!(got, StatusResult::default());
    answer.join().expect("server");
}

#![allow(clippy::disallowed_methods)] // real sockets, files and waits

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream as StdStream;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::Instant;

use super::*;
use crate::testutil::ShortDir;

/// A server running on its own thread until the returned sender is dropped or fired.
struct Running {
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
    done: std::sync::mpsc::Receiver<Result<(), Error>>,
}

impl Running {
    /// Starts the server without waiting for it to come up.
    fn spawn(server: &Server) -> Running {
        let (cancel, rx) = tokio::sync::oneshot::channel::<()>();
        let (done_tx, done) = std::sync::mpsc::channel();
        let s = server.clone();
        thread::spawn(move || {
            let _ = done_tx.send(s.run_blocking(async {
                let _ = rx.await;
            }));
        });
        Running { cancel: Some(cancel), done }
    }

    fn start(server: &Server, wait_for: &str) -> Running {
        let run = Running::spawn(server);
        let deadline = Instant::now() + Duration::from_secs(5);
        while std::fs::symlink_metadata(wait_for).is_err() {
            assert!(Instant::now() < deadline, "server did not start");
            thread::sleep(Duration::from_millis(10));
        }
        run
    }

    fn cancel(&mut self) {
        if let Some(c) = self.cancel.take() {
            let _ = c.send(());
        }
    }

    fn wait(&self, within: Duration) -> Result<(), Error> {
        self.done.recv_timeout(within).expect("server did not stop in time")
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.cancel();
    }
}

fn opts(dir: &ShortDir) -> Options {
    Options {
        paths: Paths::in_dir(&dir.str()),
        version: "v1".into(),
        socket_check_interval: Duration::from_millis(20),
        ..Options::default()
    }
}

/// One request line and its answer, on a raw connection.
fn request(c: &mut StdStream, r: &mut BufReader<StdStream>, payload: &str) -> serde_json::Value {
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    c.write_all(format!("{payload}\n").as_bytes()).expect("write");
    let mut line = String::new();
    r.read_line(&mut line).expect("read");
    serde_json::from_str(&line).unwrap_or_else(|e| panic!("{line:?}: {e}"))
}

struct Unencodable;

impl Serialize for Unencodable {
    fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
        Err(serde::ser::Error::custom("chan int"))
    }
}

// Go: TestServerProtocolLifecycle.
#[test]
fn protocol_lifecycle() {
    let dir = ShortDir::new();
    let s = Server::new(opts(&dir));
    s.register_blocking("test.invalid", |_| Err(HandlerError::invalid_params("bad value")));
    s.register_blocking("test.panic", |_| panic!("test panic"));
    s.register("test.asyncpanic", Arc::new(|_| Box::pin(async { panic!("async panic") })));
    s.register_blocking("test.data", |_| {
        Err(HandlerError::internal("wrapped: unsupported here").with_data(&serde_json::json!({"error": "unsupported_platform"})))
    });
    s.register_blocking("test.baddata", |_| Err(HandlerError::internal("unencodable detail").with_data(&Unencodable)));
    s.register_blocking("test.echo", |req| reply(&req.params.map(|p| p.get().to_string())));
    let p = Paths::in_dir(&dir.str());
    let mut run = Running::start(&s, &p.pid);
    let mut c = StdStream::connect(&p.socket).expect("dial");
    let mut r = BufReader::new(c.try_clone().expect("clone"));

    let status = request(&mut c, &mut r, r#"{"jsonrpc":"2.0","id":1,"method":"daemon.status"}"#);
    assert_eq!(status["id"], 1);
    let st: StatusResult = serde_json::from_value(status["result"].clone()).expect("status");
    assert_eq!((st.protocol.as_str(), st.version.as_str(), st.pid), (protocol::PROTOCOL_VERSION, "v1", i64::from(std::process::id())));
    assert_eq!(st.socket, p.socket);
    assert_eq!(
        st.methods,
        [
            "daemon.profile",
            "daemon.shutdown",
            "daemon.status",
            "test.asyncpanic",
            "test.baddata",
            "test.data",
            "test.echo",
            "test.invalid",
            "test.panic"
        ]
    );

    for (payload, code) in [
        (r#"{"jsonrpc":"2.0","id":2,"method":"missing"}"#, -32601),
        (r#"{"jsonrpc":"2.0","id":3,"method":"test.invalid"}"#, -32602),
        ("{", -32700),
        (r#"{"jsonrpc":"2.0","id":4,"method":"test.panic"}"#, -32603),
        (r#"{"jsonrpc":"2.0","id":5,"method":"test.asyncpanic"}"#, -32603),
        (r#"{"jsonrpc":"1.0","id":6,"method":"x"}"#, -32600),
        (r#"{"jsonrpc":"2.0","id":7,"method":"daemon.profile","params":{"kind":"bogus"}}"#, -32602),
        (r#"{"jsonrpc":"2.0","id":8,"method":"daemon.profile","params":{"kind":"heap"}}"#, -32603),
    ] {
        let resp = request(&mut c, &mut r, payload);
        assert_eq!(resp["error"]["code"], code, "{payload}: {resp}");
    }
    let raw_line = |c: &mut StdStream, r: &mut BufReader<StdStream>, payload: &str| {
        c.write_all(format!("{payload}\n").as_bytes()).expect("write");
        let mut line = String::new();
        r.read_line(&mut line).expect("read");
        line
    };
    assert_eq!(
        raw_line(&mut c, &mut r, r#"{"jsonrpc":"2.0","id":9,"method":"test.data"}"#),
        "{\"jsonrpc\":\"2.0\",\"id\":9,\"error\":{\"code\":-32603,\"message\":\"wrapped: unsupported here\",\"data\":{\"error\":\"unsupported_platform\"}}}\n"
    );
    assert_eq!(
        raw_line(&mut c, &mut r, r#"{"jsonrpc":"2.0","id":10,"method":"test.baddata"}"#),
        "{\"jsonrpc\":\"2.0\",\"id\":10,\"error\":{\"code\":-32603,\"message\":\"unencodable detail\"}}\n"
    );
    assert_eq!(
        raw_line(&mut c, &mut r, "{\"jsonrpc\":\"2.0\",\"id\":\"a\",\"method\":\"test.echo\",\"params\":null}"),
        "{\"jsonrpc\":\"2.0\",\"id\":\"a\",\"result\":\"null\"}\n",
        "a present null id and params are kept, as Go's RawMessage keeps them"
    );
    // A notification (no id) gets no answer: the next answer is for the next request.
    c.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"daemon.status\"}\n").expect("write");
    assert_eq!(request(&mut c, &mut r, r#"{"jsonrpc":"2.0","id":11,"method":"daemon.status"}"#)["id"], 11);
    let bye = request(&mut c, &mut r, r#"{"jsonrpc":"2.0","id":12,"method":"daemon.shutdown"}"#);
    assert_eq!(bye["result"], serde_json::json!({"ok": true}));
    run.wait(Duration::from_secs(5)).expect("clean shutdown");
    run.cancel();
    assert!(std::fs::symlink_metadata(&p.socket).is_err(), "socket remains");
    assert!(std::fs::symlink_metadata(&p.pid).is_err(), "pid remains");
}

// Go: TestSecondRunAndStaleSocket.
#[test]
fn second_run_and_stale_socket() {
    let dir = ShortDir::new();
    let p = Paths::in_dir(&dir.str());
    std::fs::write(&p.socket, b"stale").expect("stale socket file");
    let s = Server::new(opts(&dir));
    let mut run = Running::start(&s, &p.pid);
    let second = Server::new(Options { paths: p.clone(), ..Options::default() }).run_blocking(async {});
    let err = second.expect_err("second run");
    assert!(err.is_already_running(), "{err}");
    assert!(err.to_string().starts_with(&format!("daemon: already running (pid {}): ", std::process::id())), "{err}");
    run.cancel();
    run.wait(Duration::from_secs(5)).expect("stop");
}

// Go: TestPeerRejectedAndWatchdog.
#[test]
fn peer_rejected_and_watchdog() {
    let dir = ShortDir::new();
    let p = Paths::in_dir(&dir.str());
    let s = Server::new(Options { allow_uid: Some(Arc::new(|_| false)), ..opts(&dir) });
    let run = Running::start(&s, &p.pid);
    let c = StdStream::connect(&p.socket).expect("dial");
    c.set_read_timeout(Some(Duration::from_secs(1))).expect("timeout");
    let mut line = String::new();
    assert_eq!(BufReader::new(c).read_line(&mut line).expect("rejected peer sees EOF"), 0);
    std::fs::remove_file(&p.socket).expect("remove socket");
    run.wait(Duration::from_secs(2)).expect("watchdog stop");
}

// Go: TestIdleTimeout.
#[test]
fn idle_timeout() {
    let dir = ShortDir::new();
    let s = Server::new(Options { idle_timeout: Duration::from_millis(40), ..opts(&dir) });
    // An idle server can write and remove its pid file between two polls on a slow runner, so
    // its own clean return is the proof it started and stopped.
    let run = Running::spawn(&s);
    run.wait(Duration::from_secs(10)).expect("idle stop");
}

/// Fails its first two accepts with EMFILE (Go's `flakyListener`).
struct Flaky {
    inner: tokio::net::UnixListener,
    attempts: Arc<AtomicUsize>,
    accepted: Arc<AtomicBool>,
}

impl Listener for Flaky {
    async fn accept(&mut self) -> io::Result<UnixStream> {
        if self.attempts.fetch_add(1, Ordering::SeqCst) < 2 {
            return Err(io::Error::from_raw_os_error(24));
        }
        let s = self.inner.accept().await.map(|(s, _)| s)?;
        self.accepted.store(true, Ordering::SeqCst);
        Ok(s)
    }
}

// Go: TestAcceptRetriesTemporaryErrors.
#[test]
fn accept_retries_temporary_errors() {
    let dir = ShortDir::new();
    let path = dir.join("retry.sock");
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
    rt.block_on(async {
        let inner = tokio::net::UnixListener::bind(&path).expect("listen");
        let attempts = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::new(AtomicBool::new(false));
        let ln = Flaky { inner, attempts: Arc::clone(&attempts), accepted: Arc::clone(&accepted) };
        let s = Server::new(Options::default());
        let (closing_trigger, closing) = signal();
        let (tx, mut errors) = mpsc::channel(1);
        let task = tokio::spawn(s.clone().accept(ln, closing, WaitGroup::default(), WaitGroup::default(), tx));
        let _conn = UnixStream::connect(&path).await.expect("dial");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while !accepted.load(Ordering::SeqCst) {
            assert!(tokio::time::Instant::now() < deadline, "accept did not retry and accept the connection");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(attempts.load(Ordering::SeqCst) >= 3);
        assert!(errors.try_recv().is_err(), "temporary accept error escaped");
        closing_trigger.fire();
        tokio::time::timeout(Duration::from_secs(1), task).await.expect("accept stops").expect("join");
    });
}

#[test]
fn a_fatal_accept_error_stops_the_loop_with_go_text() {
    struct Broken;
    impl Listener for Broken {
        async fn accept(&mut self) -> io::Result<UnixStream> {
            Err(io::Error::from_raw_os_error(22))
        }
    }
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
    rt.block_on(async {
        let (_trigger, closing) = signal();
        let (tx, mut errors) = mpsc::channel(1);
        Server::new(Options::default()).accept(Broken, closing, WaitGroup::default(), WaitGroup::default(), tx).await;
        assert_eq!(errors.recv().await.expect("error").to_string(), "daemon: accept: invalid argument");
    });
}

#[test]
fn on_start_runs_once_the_lock_is_held_and_never_in_a_refused_instance() {
    let dir = ShortDir::new();
    let p = Paths::in_dir(&dir.str());
    let first = Server::new(opts(&dir));
    let started = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let started = Arc::clone(&started);
        let pid = p.pid.clone();
        // The pid file is written once the lock is held and the socket bound.
        first.on_start(move || {
            let written = std::fs::read_to_string(&pid).is_ok_and(|s| !s.is_empty());
            started.lock().expect("started").push(("first", written));
        });
    }
    let mut run = Running::start(&first, &p.pid);
    assert!(crate::testutil::wait_until(Duration::from_secs(5), || !started.lock().expect("started").is_empty()));
    let second = Server::new(opts(&dir));
    {
        let started = Arc::clone(&started);
        second.on_start(move || started.lock().expect("started").push(("second", false)));
    }
    let err = second.run_blocking(std::future::pending::<()>()).expect_err("second instance");
    assert!(err.is_already_running(), "{err}");
    run.cancel();
    run.wait(Duration::from_secs(10)).expect("first stops");
    assert_eq!(*started.lock().expect("started"), [("first", true)]);
}

// Go: TestOnShutdownRunsBeforeDrain. On a current-thread runtime with paused time, the drain
// timeout passes only if the server waits it out, never because the runner is slow: the handler
// blocks until the hook releases it, so a hook run after the drain costs the whole timeout.
#[test]
fn on_shutdown_runs_before_drain() {
    let dir = ShortDir::new();
    let p = Paths::in_dir(&dir.str());
    let s = Server::new(opts(&dir));
    let hook_ran = Arc::new(Notify::new());
    let ran = Arc::new(AtomicBool::new(false));
    {
        let (hook_ran, ran) = (Arc::clone(&hook_ran), Arc::clone(&ran));
        s.on_shutdown(move || {
            ran.store(true, Ordering::SeqCst);
            hook_ran.notify_one();
        });
    }
    let (entered_tx, mut entered) = mpsc::unbounded_channel::<()>();
    let waiter = Arc::clone(&hook_ran);
    s.register(
        "test.block",
        Arc::new(move |_req| {
            let _ = entered_tx.send(());
            let waiter = Arc::clone(&waiter);
            // Ignores its own shutdown signal, like a job waiting on its service.
            Box::pin(async move {
                waiter.notified().await;
                reply(&())
            })
        }),
    );
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().start_paused(true).build().expect("runtime");
    let (result, elapsed, _conn) = rt.block_on(async {
        let (cancel, cancelled) = tokio::sync::oneshot::channel::<()>();
        let server = s.run(async {
            let _ = cancelled.await;
        });
        let client = async {
            let mut c = loop {
                match UnixStream::connect(&p.socket).await {
                    Ok(c) => break c,
                    Err(_) => tokio::task::yield_now().await,
                }
            };
            c.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"test.block\"}\n").await.expect("write");
            entered.recv().await.expect("handler started");
            let start = tokio::time::Instant::now();
            let _ = cancel.send(());
            (start, c)
        };
        tokio::pin!(server);
        // A server that stops before the handler starts (a failed bind, say) fails the test
        // instead of leaving the client retrying the connect forever.
        let (start, c) = tokio::select! {
            r = &mut server => panic!("the server stopped before the handler started: {:?}", r.err()),
            v = client => v,
        };
        let result = server.await;
        // On the paused clock: read inside the runtime.
        (result, start.elapsed(), c)
    });
    result.expect("stop");
    assert!(elapsed < DRAIN_TIMEOUT, "the hook ran only after the drain timed out ({elapsed:?})");
    assert!(ran.load(Ordering::SeqCst), "shutdown hook never ran");
}

#[tokio::test]
async fn a_stream_waits_for_the_client_once_its_queue_is_full() {
    let (tx, mut rx) = mpsc::unbounded_channel::<Outgoing>();
    let (_trigger, done) = signal();
    let n = Notifier { tx, done, budget: Arc::new(Semaphore::new(NOTIFY_QUEUE)) };
    for i in 0..NOTIFY_QUEUE {
        n.notify_wait("test.event", &i).await.expect("room");
    }
    let blocked = tokio::time::timeout(Duration::from_millis(100), n.notify_wait("test.event", &"late")).await;
    assert!(blocked.is_err(), "a full queue must hold the sender");
    drop(rx.recv().await.expect("queued line"));
    tokio::time::timeout(Duration::from_secs(1), n.notify_wait("test.event", &"late")).await.expect("room again").expect("sent");
}

#[tokio::test]
async fn a_waiting_stream_gives_up_when_the_connection_closes() {
    let (tx, _rx) = mpsc::unbounded_channel::<Outgoing>();
    let (trigger, done) = signal();
    let n = Notifier { tx, done, budget: Arc::new(Semaphore::new(0)) };
    trigger.fire();
    assert_eq!(n.notify_wait("test.event", &1).await, Err(NotifyError::Closed));
}

#[test]
fn notifications_reach_the_caller_before_the_reply() {
    let dir = ShortDir::new();
    let p = Paths::in_dir(&dir.str());
    let s = Server::new(opts(&dir));
    s.register_blocking("test.events", |req| {
        for i in 0..3 {
            req.notifier.notify("test.event", &i).map_err(|e| HandlerError::internal(e.to_string()))?;
        }
        reply(&"done")
    });
    let _run = Running::start(&s, &p.pid);
    let mut c = StdStream::connect(&p.socket).expect("dial");
    c.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"test.events\"}\n").expect("write");
    let r = BufReader::new(c.try_clone().expect("clone"));
    let lines: Vec<String> = r.lines().take(4).map(|l| l.expect("line")).collect();
    assert_eq!(
        lines,
        [
            "{\"jsonrpc\":\"2.0\",\"method\":\"test.event\",\"params\":0}",
            "{\"jsonrpc\":\"2.0\",\"method\":\"test.event\",\"params\":1}",
            "{\"jsonrpc\":\"2.0\",\"method\":\"test.event\",\"params\":2}",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"done\"}",
        ]
    );
}

#[test]
fn status_reports_started_at_in_the_zone_and_uptime_from_the_clock() {
    let clock = Arc::new(spectra_base::clock::FakeClock::new("2026-11-28T16:00:00.5Z".parse().expect("time")));
    let tz = jiff::tz::TimeZone::fixed(jiff::tz::Offset::from_seconds(-21600).expect("offset"));
    let s = Server::new(Options { clock: Arc::clone(&clock) as Arc<dyn Clock>, tz, pid: 4242, ..Options::default() });
    clock.advance(Duration::from_millis(1250));
    let st = s.status();
    assert_eq!(st.started_at.to_string(), "2026-11-28T10:00:00.5-06:00");
    assert_eq!((st.uptime_seconds, st.pid), (1.25, 4242));
}

#[test]
#[should_panic(expected = "daemon: reserved or empty method")]
fn reserved_methods_cannot_be_registered() {
    Server::new(Options::default()).register_blocking("daemon.status", |_| reply(&()));
}

#[test]
#[should_panic(expected = "daemon: duplicate method: x")]
fn duplicate_methods_cannot_be_registered() {
    let s = Server::new(Options::default());
    s.register_blocking("x", |_| reply(&()));
    s.register_blocking("x", |_| reply(&()));
}

#[test]
fn invalid_paths_are_refused() {
    let err = Server::new(Options::default()).run_blocking(async {}).expect_err("no paths");
    assert_eq!(err.to_string(), "daemon: invalid paths");
    let long = Paths::in_dir(&format!("/tmp/{}", "x".repeat(100)));
    assert_eq!(
        Server::new(Options { paths: long, ..Options::default() }).run_blocking(async {}).expect_err("long").to_string(),
        "daemon: invalid paths"
    );
}

// Go: TestLocalTransportBoundary. The daemon is reachable only over its Unix socket: no source
// file of this crate may open a TCP or UDP socket.
#[test]
fn local_transport_boundary() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut checked = 0;
    let mut stack = vec![src];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read src") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|e| e != "rs") || path.ends_with("tests.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("read");
            for forbidden in ["TcpListener", "TcpStream", "UdpSocket", "TcpSocket", "std::net::SocketAddr", "ToSocketAddrs"] {
                assert!(!text.contains(forbidden), "{}: uses {forbidden}", path.display());
            }
            checked += 1;
        }
    }
    assert!(checked >= 7, "checked {checked} files");
}

//! The MCP server against a real Rust daemon in this process: a socket in a temp directory, a
//! scripted host sampler and a temp `HOME`, never the user's daemon. It covers what the recorded
//! cases cannot replay: the tools over a live connection, a call that times out, the live
//! resources' notifications from the daemon's push stream, a daemon that restarts, and
//! `SPECTRA_NO_DAEMON`.

#![allow(clippy::disallowed_methods)] // real sockets, threads and waits

use std::io::{BufReader, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde_json::Value;
use spectra_base::env::MapEnv;
use spectra_base::proc::CancelToken;
use spectra_cli::api::Ctx;
use spectra_daemon::Paths;
use spectra_daemon::hostwatch::{Sample, SampleStore, Sampler, Service, ServiceOptions, register_methods};
use spectra_daemon::server::{HandlerError, Options, Server, reply};
use spectra_mcp::daemon::{DaemonWatch, Failure, Link};
use spectra_mcp::live::Timing;
use spectra_mcp::protocol::Protocol;
use spectra_mcp::tools::{self, Deps};
use spectra_mcp::{Config, Registry};
use spectra_store::store::Db;

/// A host whose readings the test sets.
#[derive(Default)]
struct Script(Mutex<Sample>);

impl Script {
    fn set(&self, load1: f64, pressure: &str) {
        let mut s = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        s.ncpu = 4;
        s.load1 = load1;
        s.memory_pressure = pressure.to_string();
        s.data_free_gb = 100.0;
    }
}

impl Sampler for Script {
    fn collect(&self, _: &CancelToken) -> Result<Sample, String> {
        let mut s = self.0.lock().unwrap_or_else(PoisonError::into_inner).clone();
        s.at = spectra_base::gojson::GoTime::utc(jiff::Timestamp::now());
        Ok(s)
    }
}

/// A short temp directory: a socket path must stay under `sun_path`.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        static N: AtomicU64 = AtomicU64::new(0);
        let p = PathBuf::from(format!("/tmp/spm-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir_all(&p).expect("temp dir");
        Dir(p)
    }

    fn str(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A daemon serving the host-watch methods over `dir`.
struct Daemon {
    server: Server,
    svc: Arc<Service>,
    done: mpsc::Receiver<()>,
}

impl Daemon {
    fn start(dir: &Dir, script: &Arc<Script>) -> Daemon {
        let db: Arc<dyn SampleStore> = Arc::new(Db::open(&dir.0.join(format!("w{}.db", rand_suffix()))).expect("database"));
        let svc = Service::new(ServiceOptions {
            collector: Some(Arc::clone(script) as Arc<dyn Sampler>),
            store: Some(db),
            interval: Duration::from_secs(3600),
            ..ServiceOptions::default()
        });
        let server = Server::new(Options { paths: Paths::in_dir(&dir.str()), version: "dev".into(), ..Options::default() });
        register_methods(&server, &svc);
        Daemon::run(server, svc, dir)
    }

    fn run(server: Server, svc: Arc<Service>, dir: &Dir) -> Daemon {
        let running = server.clone();
        let (tx, done) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = running.run_blocking(std::future::pending());
            let _ = tx.send(());
        });
        let socket = Paths::in_dir(&dir.str()).socket;
        assert!(until(Duration::from_secs(5), || std::os::unix::net::UnixStream::connect(&socket).is_ok()), "daemon did not start");
        Daemon { server, svc, done }
    }

    fn tick(&self) {
        self.svc.tick(&CancelToken::new()).expect("tick");
    }

    fn stop(self) {
        self.server.stop();
        self.done.recv_timeout(Duration::from_secs(10)).expect("daemon stopped");
        self.svc.stop_spawn_persister();
    }
}

fn rand_suffix() -> u64 {
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::SeqCst)
}

fn until(within: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + within;
    while Instant::now() < end {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    cond()
}

/// The command layer over `dir`'s daemon, with a temp `HOME` and the real daemon connection.
fn ctx(dir: &Dir, no_daemon: bool) -> Ctx {
    let mut env = MapEnv::new([("HOME", dir.str().as_str()), ("SPECTRA_DAEMON_DIR", dir.str().as_str())]);
    if no_daemon {
        env.0.insert("SPECTRA_NO_DAEMON".into(), "1".into());
    }
    Ctx { env: Arc::new(env), ..Ctx::system("dev") }
}

fn call(reg: &Registry, name: &str, args: &str) -> (bool, Value) {
    let raw = serde_json::value::RawValue::from_string(args.to_string()).expect("args");
    let res = (reg.handler(name))(&spectra_mcp::CallCtx::default(), Some(&raw));
    let text = res.text();
    (res.is_error, serde_json::from_str(&text).unwrap_or(Value::String(text)))
}

#[test]
fn the_tools_read_the_running_daemon() {
    let (dir, script) = (Dir::new(), Arc::new(Script::default()));
    script.set(1.5, "critical");
    let daemon = Daemon::start(&dir, &script);
    daemon.tick();
    let reg = tools::registry(ctx(&dir, false));

    let (err, health) = call(&reg, "host_health", r#"{"samples":1}"#);
    assert!(!err, "{health}");
    assert!(
        health["summary"]
            .as_str()
            .unwrap_or_default()
            .starts_with("host load 1.50 across 4 cores; memory pressure critical; 1 active alerts"),
        "{health}"
    );
    assert_eq!(health["raw"]["recent_samples"].as_array().map(Vec::len), Some(1));

    let (_, listed) = call(&reg, "alerts", "{}");
    let alert = &listed["raw"][0];
    assert_eq!(alert["key"], "memory.pressure");
    assert_eq!(listed["raw"].as_array().map(Vec::len), Some(1));
    let id = alert["id"].as_str().expect("alert id");
    let (err, acked) = call(&reg, "alerts", &format!(r#"{{"action":"ack","id":"{id}"}}"#));
    assert!(!err && acked["raw"]["acked_at"].is_string(), "{acked}");
    let (err, missing) = call(&reg, "alerts", r#"{"action":"ack","id":"nope"}"#);
    assert!(err && missing["error"] == "daemon_error", "{missing}");
    daemon.stop();
}

#[test]
fn a_daemon_that_stops_answering_is_not_running_and_no_daemon_env_hides_a_running_one() {
    let (dir, script) = (Dir::new(), Arc::new(Script::default()));
    script.set(0.5, "normal");
    let daemon = Daemon::start(&dir, &script);
    daemon.tick();
    let (err, v) = call(&tools::registry(ctx(&dir, true)), "host_health", "{}");
    assert!(err && v["error"] == "daemon_unavailable", "SPECTRA_NO_DAEMON: {v}");
    let reg = tools::registry(ctx(&dir, false));
    assert!(!call(&reg, "host_health", "{}").0);
    daemon.stop();
    // The connection the registry cached is gone and nothing answers a new one.
    let (err, v) = call(&reg, "host_health", "{}");
    assert!(err && v["error"] == "daemon_unavailable", "stopped daemon: {v}");
    assert!(v["message"].as_str().unwrap_or_default().contains("spectra daemon start"), "{v}");
    // A daemon on the same socket is found again by the next call.
    let again = Daemon::start(&dir, &script);
    again.tick();
    assert!(!call(&reg, "host_health", "{}").0, "reconnect");
    again.stop();
}

#[test]
fn a_call_past_its_deadline_is_a_timeout_and_the_next_call_reconnects() {
    let dir = Dir::new();
    let server = Server::new(Options { paths: Paths::in_dir(&dir.str()), version: "dev".into(), ..Options::default() });
    // The first request the daemon runs holds until the test releases it, so its call times
    // out however loaded the runner is. The daemon may run it only after the client has given
    // up (the accept loop can start well after the socket accepts connections), so the second
    // call waits for it to start: otherwise the second connection's request can be the first
    // one run and be the one held.
    let (started_tx, started) = mpsc::channel::<()>();
    let (release, gate) = mpsc::channel::<()>();
    let (started_tx, gate) = (Mutex::new(Some(started_tx)), Mutex::new(gate));
    server.register_blocking("watch.current", move |_| {
        let first = started_tx.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(tx) = first {
            let _ = tx.send(());
            let _ = gate.lock().unwrap_or_else(PoisonError::into_inner).recv_timeout(Duration::from_secs(10));
        }
        reply(&serde_json::json!({"sample": {"ncpu": 2, "load1": 3.0}, "active_alerts": []})).map_err(|e: HandlerError| e)
    });
    let daemon = Daemon::run(server.clone(), Service::new(ServiceOptions::default()), &dir);
    let link = Link::new(Arc::new(ctx(&dir, false))).with_timeout(Duration::from_secs(1));
    let first = link.with(|c| c.current());
    assert!(matches!(first, Err(Failure::Timeout)), "{first:?}");
    started.recv_timeout(Duration::from_secs(10)).expect("the first request ran");
    let second = link.with(|c| c.current()).expect("a new connection answers");
    assert_eq!(second.0.ncpu, 2);
    let _ = release.send(());
    daemon.stop();
}

#[test]
fn one_tool_call_has_one_deadline_however_many_daemon_calls_it_makes() {
    let dir = Dir::new();
    let server = Server::new(Options { paths: Paths::in_dir(&dir.str()), version: "dev".into(), ..Options::default() });
    for (method, answer) in
        [("watch.current", serde_json::json!({"sample": {"ncpu": 2}, "active_alerts": []})), ("watch.samples", serde_json::json!([]))]
    {
        server.register_blocking(method, move |_| {
            std::thread::sleep(Duration::from_millis(200));
            reply(&answer).map_err(|e: HandlerError| e)
        });
    }
    let daemon = Daemon::run(server.clone(), Service::new(ServiceOptions::default()), &dir);
    let link = Link::new(Arc::new(ctx(&dir, false))).with_timeout(Duration::from_millis(1500));
    // Wide margins for loaded runners: a call (200ms) has 7x headroom under the
    // 1500ms deadline, while ten calls (2000ms minimum) exceed it; overhead only
    // makes the timeout more certain.
    assert!(link.with(|c| c.current()).is_ok());
    assert!(link.with(|c| c.samples(1)).is_ok());
    let both = link.with(|c| {
        for _ in 0..5 {
            c.current()?;
            c.samples(1)?;
        }
        Ok(())
    });
    assert!(matches!(both, Err(Failure::Timeout)), "{both:?}");
    daemon.stop();
}

/// A transcript against a server: lines in, lines out.
struct Session {
    input: Option<std::io::PipeWriter>,
    lines: mpsc::Receiver<Vec<u8>>,
    run: Option<std::thread::JoinHandle<()>>,
}

struct Lines(mpsc::Sender<Vec<u8>>, Vec<u8>);

impl Write for Lines {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.1.extend_from_slice(b);
        while let Some(i) = self.1.iter().position(|&c| c == b'\n') {
            let _ = self.0.send(self.1.drain(..=i).collect());
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Session {
    fn start(reg: Registry) -> Session {
        let (r, w) = std::io::pipe().expect("pipe");
        let (tx, lines) = mpsc::channel();
        let server = spectra_mcp::Server::new(reg, Config::new("dev"));
        let run = std::thread::spawn(move || {
            let _ = server.run(BufReader::new(r), Lines(tx, Vec::new()));
        });
        let mut s = Session { input: Some(w), lines, run: Some(run) };
        s.send(r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#);
        s.reply();
        s.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        s
    }

    fn send(&mut self, line: &str) {
        let w = self.input.as_mut().expect("open");
        w.write_all(format!("{line}\n").as_bytes()).expect("write");
    }

    fn reply(&self) -> Value {
        let line = self.lines.recv_timeout(Duration::from_secs(10)).expect("a line");
        serde_json::from_slice(&line).expect("json")
    }

    /// The next `resources/updated` uri, skipping nothing else.
    fn updated(&self, within: Duration) -> Option<String> {
        match self.lines.recv_timeout(within) {
            Ok(line) => {
                let v: Value = serde_json::from_slice(&line).expect("json");
                assert_eq!(v["method"], "notifications/resources/updated", "{v}");
                Some(v["params"]["uri"].as_str().unwrap_or_default().to_string())
            }
            Err(RecvTimeoutError::Timeout) => None,
            Err(e) => panic!("session ended: {e}"),
        }
    }

    fn end(&mut self) {
        self.input = None;
        if let Some(run) = self.run.take() {
            run.join().expect("server ends at EOF");
        }
    }
}

/// A registry whose live resources watch `dir`'s daemon at a fast pace.
fn live_registry(dir: &Dir) -> (Registry, Arc<Protocol>) {
    let deps = Deps::new(ctx(dir, false));
    let mut reg = Registry::new();
    tools::register_all(&mut reg, &deps);
    let timing = Timing {
        poll_interval: Duration::from_millis(100),
        health_min_interval: Duration::from_millis(1),
        alert_debounce: Duration::from_millis(1),
    };
    let watch = Arc::new(DaemonWatch::new(Arc::clone(&deps.cli), Arc::clone(&deps.link)));
    let proto = Arc::new(Protocol::new(&deps).with_warm(false).with_watch(watch, timing));
    reg.set_protocol(Arc::clone(&proto));
    (reg, proto)
}

const ALERTS: &str = "spectra://alerts/firing";
const HEALTH: &str = "spectra://host/health";

fn subscribe(s: &mut Session, id: u32, uri: &str) {
    s.send(&format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"resources/subscribe","params":{{"uri":"{uri}"}}}}"#));
    assert!(s.reply()["result"].is_object());
}

#[test]
fn a_subscriber_hears_the_daemons_alert_events_and_level_changes() {
    let (dir, script) = (Dir::new(), Arc::new(Script::default()));
    script.set(0.5, "normal");
    let daemon = Daemon::start(&dir, &script);
    daemon.tick();
    let (reg, proto) = live_registry(&dir);
    let mut s = Session::start(reg);
    subscribe(&mut s, 1, ALERTS);
    subscribe(&mut s, 2, HEALTH);

    // The stream connects asynchronously: keep making the host swing until its pushes arrive.
    let mut heard = std::collections::BTreeSet::new();
    let end = Instant::now() + Duration::from_secs(20);
    let mut critical = false;
    while heard.len() < 2 && Instant::now() < end {
        critical = !critical;
        script.set(if critical { 9.0 } else { 0.5 }, if critical { "critical" } else { "normal" });
        daemon.tick();
        while let Some(uri) = s.updated(Duration::from_millis(300)) {
            heard.insert(uri);
        }
    }
    assert_eq!(heard, [ALERTS.to_string(), HEALTH.to_string()].into(), "both resources were announced");

    // The session ending stops the watcher and its stream.
    s.end();
    assert!(!proto.hub().running(), "the watcher outlived the session");
    daemon.stop();
}

#[test]
fn subscribers_are_told_when_the_daemon_goes_away_and_comes_back() {
    let (dir, script) = (Dir::new(), Arc::new(Script::default()));
    script.set(0.5, "normal");
    let daemon = Daemon::start(&dir, &script);
    daemon.tick();
    let (reg, _) = live_registry(&dir);
    let mut s = Session::start(reg);
    subscribe(&mut s, 1, ALERTS);
    // Once the watcher has found the daemon, its going away is announced.
    std::thread::sleep(Duration::from_millis(500));
    daemon.stop();
    assert_eq!(s.updated(Duration::from_secs(10)).as_deref(), Some(ALERTS), "daemon went away");
    // Let the announcements of it going away settle before it returns.
    while s.updated(Duration::from_secs(1)).is_some() {}
    let again = Daemon::start(&dir, &script);
    assert_eq!(s.updated(Duration::from_secs(10)).as_deref(), Some(ALERTS), "daemon came back");
    s.end();
    again.stop();
}

#[test]
fn a_slow_consumer_sees_the_newest_sample_not_a_backlog() {
    let (dir, script) = (Dir::new(), Arc::new(Script::default()));
    script.set(0.5, "normal");
    let daemon = Daemon::start(&dir, &script);
    let ctx = Arc::new(ctx(&dir, false));
    let watch = DaemonWatch::new(Arc::clone(&ctx), Arc::new(Link::new(ctx)));
    let mut stream = spectra_mcp::live::HostWatch::connect(&watch).expect("a stream");
    let mut fast = spectra_mcp::live::HostWatch::connect(&watch).expect("a second stream");
    let cancel = spectra_mcp::Cancel::new();
    let (got_tx, got_rx) = mpsc::channel();
    let (release, held) = mpsc::channel::<()>();
    // A subscriber that keeps up tells the test when the daemon has flushed the burst.
    let (fast_tx, fast_rx) = mpsc::channel();
    let c = cancel.clone();
    let observer = std::thread::spawn(move || {
        let _ = fast.subscribe(&c, &mut || {}, &mut |s| {
            let _ = fast_tx.send(s.load1);
        });
    });
    let c = cancel.clone();
    let consumer = std::thread::spawn(move || {
        let mut seen = Vec::new();
        let _ = stream.subscribe(&c, &mut || {}, &mut |s| {
            seen.push(s.load1);
            let _ = got_tx.send(s.load1);
            if seen.len() == 1 {
                // The consumer stalls on its first sample until the daemon has flushed the burst.
                let _ = held.recv_timeout(Duration::from_secs(60));
            }
        });
        seen
    });
    // The streams connect asynchronously: tick until each has its first sample.
    let (mut stalled, mut observed) = (false, false);
    while !(stalled && observed) {
        daemon.tick();
        stalled |= got_rx.recv_timeout(Duration::from_millis(100)).is_ok();
        observed |= fast_rx.try_iter().count() > 0;
    }
    // Far more pushes than the daemon's per-subscriber queue holds: when it fills, the newest
    // sample must be the one kept.
    for i in 0..60 {
        script.set(100.0 + f64::from(i), "normal");
        daemon.tick();
    }
    let flushed = until_newest(&fast_rx);
    let _ = release.send(());
    let last = until_newest(&got_rx);
    cancel.cancel();
    let seen = consumer.join().expect("consumer");
    observer.join().expect("observer");
    assert!(flushed >= 159.0, "the newest sample never reached a subscriber that keeps up: {flushed}");
    assert!(last >= 159.0, "the newest sample never arrived: {seen:?}");
    // A stream that queued for the stalled consumer would hand it every sample of the burst;
    // one that coalesces skips those that arrived while it stalled. How many still trickle in
    // after the release depends on how far the daemon's writes to this stream trail the other
    // stream's (its connection buffers up to 256 notifications), so no tighter count is stable
    // here. `daemon::mailbox_tests` pins the coalescing itself.
    assert!(seen.len() <= 60, "the stalled consumer was handed a backlog: {seen:?}");
    daemon.stop();
}

/// The last sample received until the newest (159) arrives or none comes for five seconds.
fn until_newest(rx: &mpsc::Receiver<f64>) -> f64 {
    let mut last = 0.0;
    while let Ok(load) = rx.recv_timeout(Duration::from_secs(5)) {
        last = load;
        if load >= 159.0 {
            break;
        }
    }
    last
}

#[test]
fn a_session_ends_even_when_the_daemon_accepts_but_never_answers() {
    let dir = Dir::new();
    // A stuck daemon: the socket accepts connections and nothing reads them.
    let listener = std::os::unix::net::UnixListener::bind(Paths::in_dir(&dir.str()).socket).expect("listen");
    let accepted = Arc::new(AtomicU64::new(0));
    let held = Arc::new(Mutex::new(Vec::new()));
    let (n, h) = (Arc::clone(&accepted), Arc::clone(&held));
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            h.lock().unwrap_or_else(PoisonError::into_inner).push(conn);
            n.fetch_add(1, Ordering::SeqCst);
        }
    });
    let (reg, proto) = live_registry(&dir);
    let mut s = Session::start(reg);
    subscribe(&mut s, 1, ALERTS);
    // The watcher's stream is connected and waiting for an answer that never comes.
    assert!(until(Duration::from_secs(5), || accepted.load(Ordering::SeqCst) >= 1), "the watcher never connected");
    std::thread::sleep(Duration::from_millis(200));
    let (tx, ended) = mpsc::channel();
    std::thread::spawn(move || {
        s.end();
        let _ = tx.send(());
    });
    assert!(ended.recv_timeout(Duration::from_secs(5)).is_ok(), "the session hung on the stuck daemon");
    assert!(!proto.hub().running(), "the watcher outlived the session");
}

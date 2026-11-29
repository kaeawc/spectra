//! Resource updates over a running session: a subscriber to a live resource is told when the
//! daemon's stream reports a change (Go's `live_test.go` through the SDK client).

mod common;

use std::io::{BufReader, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::config;
use serde_json::value::RawValue;
use spectra_cli::api::Ctx;
use spectra_mcp::live::{Alert, HostWatch, Sample, Stream, Timing, WatchError};
use spectra_mcp::protocol::Protocol;
use spectra_mcp::tools::Deps;
use spectra_mcp::{Cancel, Registry, Server};

enum Msg {
    Event,
    Sample(Sample),
}

/// A daemon whose stream the test drives.
struct Daemon {
    msgs: Mutex<Receiver<Msg>>,
    streams: AtomicUsize,
}

struct Source(Arc<Daemon>);

struct Conn(Arc<Daemon>);

impl Drop for Conn {
    fn drop(&mut self) {
        self.0.streams.fetch_sub(1, Ordering::SeqCst);
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Stream for Conn {
    fn subscribe(&mut self, cancel: &Cancel, on_event: &mut dyn FnMut(), on_sample: &mut dyn FnMut(Sample)) -> Result<(), String> {
        while !cancel.is_cancelled() {
            match lock(&self.0.msgs).recv_timeout(Duration::from_millis(2)) {
                Ok(Msg::Event) => on_event(),
                Ok(Msg::Sample(s)) => on_sample(s),
                Err(_) => {}
            }
        }
        Ok(())
    }
}

fn alert() -> Alert {
    RawValue::from_string(r#"{"id":"a1"}"#.to_string()).expect("json")
}

impl HostWatch for Source {
    fn current(&self, _: &Cancel) -> Result<(Sample, Vec<Alert>), WatchError> {
        Ok((Sample { ncpu: 4, load1: 1.0, memory_pressure: "normal".into(), ..Sample::default() }, vec![alert()]))
    }

    fn alerts(&self, _: &Cancel, _: &str, _: i64) -> Result<Option<Vec<Alert>>, WatchError> {
        Ok(Some(vec![alert()]))
    }

    fn connect(&self) -> Option<Box<dyn Stream>> {
        self.0.streams.fetch_add(1, Ordering::SeqCst);
        Some(Box::new(Conn(Arc::clone(&self.0))))
    }

    fn local_sample(&self, _: &Cancel) -> Result<Sample, String> {
        Err("no local sampler".to_string())
    }
}

struct Lines(Sender<String>, Vec<u8>);

impl Write for Lines {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.1.extend_from_slice(b);
        while let Some(i) = self.1.iter().position(|&c| c == b'\n') {
            let line: Vec<u8> = self.1.drain(..=i).collect();
            let _ = self.0.send(String::from_utf8_lossy(&line[..line.len() - 1]).into_owned());
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A server over a fake daemon, and a client end to talk to it.
struct Session {
    input: Option<std::io::PipeWriter>,
    out: Receiver<String>,
    done: Option<std::thread::JoinHandle<Result<(), String>>>,
    daemon: Arc<Daemon>,
    tx: Sender<Msg>,
}

impl Session {
    fn start(version: &str) -> Session {
        Session::start_with(version, |_| {})
    }

    fn start_with(version: &str, setup: impl FnOnce(&mut Registry)) -> Session {
        let (tx, rx) = mpsc::channel();
        let daemon = Arc::new(Daemon { msgs: Mutex::new(rx), streams: AtomicUsize::new(0) });
        let deps = Deps::new(Ctx::system("dev"));
        let timing = Timing {
            poll_interval: Duration::from_secs(3600),
            health_min_interval: Duration::from_millis(1),
            alert_debounce: Duration::from_millis(10),
        };
        let proto = Protocol::new(&deps).with_warm(false).with_watch(Arc::new(Source(Arc::clone(&daemon))), timing);
        let mut reg = Registry::new();
        reg.set_protocol(Arc::new(proto));
        setup(&mut reg);
        let srv = Server::new(reg, config());
        let (r, w) = std::io::pipe().expect("pipe");
        let (otx, out) = mpsc::channel();
        let done = std::thread::spawn(move || srv.run(BufReader::new(r), Lines(otx, Vec::new())));
        let mut s = Session { input: Some(w), out, done: Some(done), daemon, tx };
        s.send(&format!(
            r#"{{"jsonrpc":"2.0","id":0,"method":"initialize","params":{{"protocolVersion":"{version}","capabilities":{{}},"clientInfo":{{"name":"t","version":"0"}}}}}}"#
        ));
        s.line();
        s.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        s
    }

    fn send(&mut self, line: &str) {
        let w = self.input.as_mut().expect("open");
        w.write_all(format!("{line}\n").as_bytes()).expect("write");
    }

    fn line(&self) -> String {
        self.out.recv_timeout(Duration::from_secs(5)).expect("a line")
    }

    fn silent(&self, ms: u64) -> bool {
        self.out.recv_timeout(Duration::from_millis(ms)).is_err()
    }

    fn call(&mut self, id: u32, method: &str, params: &str) -> String {
        self.send(&format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{params}}}"#));
        self.line()
    }

    fn close(&mut self) -> Result<(), String> {
        self.input = None;
        self.done.take().expect("running").join().expect("server thread")
    }
}

fn wait_for(what: &str, cond: impl Fn() -> bool) {
    let cancel = Cancel::new();
    for _ in 0..1000 {
        if cond() {
            return;
        }
        cancel.wait_timeout(Duration::from_millis(5));
    }
    panic!("timed out waiting for {what}");
}

const UPDATED: &str = r#"{"jsonrpc":"2.0","method":"notifications/resources/updated","params":{"uri":"spectra://alerts/firing"}}"#;

#[test]
fn a_subscriber_is_told_when_alerts_change() {
    let mut s = Session::start("2025-11-25");
    assert_eq!(s.call(1, "resources/subscribe", r#"{"uri":"spectra://alerts/firing"}"#), r#"{"jsonrpc":"2.0","id":1,"result":{}}"#);
    wait_for("the daemon stream", || s.daemon.streams.load(Ordering::SeqCst) == 1);
    s.tx.send(Msg::Event).expect("event");
    assert_eq!(s.line(), UPDATED);
    assert!(s.silent(60), "one update per burst");
    assert_eq!(s.call(2, "resources/unsubscribe", r#"{"uri":"spectra://alerts/firing"}"#), r#"{"jsonrpc":"2.0","id":2,"result":{}}"#);
    wait_for("the watcher to stop", || s.daemon.streams.load(Ordering::SeqCst) == 0);
    s.tx.send(Msg::Event).expect("event");
    assert!(s.silent(60));
    assert_eq!(s.close(), Ok(()));
}

#[test]
fn a_client_at_2026_07_28_gets_the_subscription_id() {
    let mut s = Session::start("2026-07-28");
    s.call(7, "resources/subscribe", r#"{"uri":"spectra://alerts/firing"}"#);
    wait_for("the daemon stream", || s.daemon.streams.load(Ordering::SeqCst) == 1);
    s.tx.send(Msg::Event).expect("event");
    assert_eq!(
        s.line(),
        r#"{"jsonrpc":"2.0","method":"notifications/resources/updated","params":{"_meta":{"io.modelcontextprotocol/subscriptionId":7},"uri":"spectra://alerts/firing"}}"#
    );
    assert_eq!(s.close(), Ok(()));
}

#[test]
fn host_health_updates_follow_the_level() {
    let mut s = Session::start("2025-11-25");
    s.call(1, "resources/subscribe", r#"{"uri":"spectra://host/health"}"#);
    wait_for("the daemon stream", || s.daemon.streams.load(Ordering::SeqCst) == 1);
    let load = |load1| Sample { ncpu: 4, load1, memory_pressure: "normal".into(), ..Sample::default() };
    s.tx.send(Msg::Sample(load(1.0))).expect("sample");
    s.tx.send(Msg::Sample(load(2.0))).expect("sample");
    assert!(s.silent(60), "the level has not moved");
    s.tx.send(Msg::Sample(load(7.0))).expect("sample");
    assert_eq!(s.line(), r#"{"jsonrpc":"2.0","method":"notifications/resources/updated","params":{"uri":"spectra://host/health"}}"#);
    // The resource shows the hub's level as notified, with the daemon's alert count.
    let read = s.call(2, "resources/read", r#"{"uri":"spectra://host/health"}"#);
    assert!(
        read.contains(r#"\"daemon\":\"running\""#)
            && read.contains(r#"\"load_verdict\":\"hold\""#)
            && read.contains(r#"\"active_alerts\":1"#),
        "{read}"
    );
    assert_eq!(s.close(), Ok(()));
}

#[test]
fn a_listen_stream_carries_the_updates_until_it_is_cancelled() {
    let mut s = Session::start("2026-07-28");
    s.send(r#"{"jsonrpc":"2.0","id":5,"method":"subscriptions/listen","params":{"notifications":{"resourceSubscriptions":["spectra://alerts/firing"]}}}"#);
    assert_eq!(
        s.line(),
        r#"{"jsonrpc":"2.0","method":"notifications/subscriptions/acknowledged","params":{"_meta":{"io.modelcontextprotocol/subscriptionId":5},"notifications":{"resourceSubscriptions":["spectra://alerts/firing"]}}}"#
    );
    wait_for("the daemon stream", || s.daemon.streams.load(Ordering::SeqCst) == 1);
    s.tx.send(Msg::Event).expect("event");
    assert_eq!(
        s.line(),
        r#"{"jsonrpc":"2.0","method":"notifications/resources/updated","params":{"_meta":{"io.modelcontextprotocol/subscriptionId":5},"uri":"spectra://alerts/firing"}}"#
    );
    s.send(r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":5}}"#);
    wait_for("the watcher to stop", || s.daemon.streams.load(Ordering::SeqCst) == 0);
    assert!(s.silent(60), "a cancelled listen is not answered");
    assert_eq!(s.close(), Ok(()));
}

#[test]
fn ending_the_session_stops_the_watcher() {
    let mut s = Session::start("2025-11-25");
    for (id, uri) in [(1, "spectra://alerts/firing"), (2, "spectra://host/health"), (3, "spectra://capabilities")] {
        s.call(id, "resources/subscribe", &format!(r#"{{"uri":"{uri}"}}"#));
    }
    wait_for("the daemon stream", || s.daemon.streams.load(Ordering::SeqCst) == 1);
    let daemon = Arc::clone(&s.daemon);
    assert_eq!(s.close(), Ok(()));
    wait_for("the stream to close", || daemon.streams.load(Ordering::SeqCst) == 0);
}

/// A `load` tool that runs until `release` is raised, and records that it started.
fn slow_load(
    started: Arc<AtomicUsize>,
    release: Arc<AtomicUsize>,
) -> impl Fn(&spectra_mcp::CallCtx, Option<&RawValue>) -> spectra_mcp::ToolResult + Send + Sync {
    move |ctx, _| {
        started.fetch_add(1, Ordering::SeqCst);
        while release.load(Ordering::SeqCst) == 0 && !ctx.cancel.wait_timeout(Duration::from_millis(2)) {}
        spectra_mcp::tool_text(&"done")
    }
}

#[test]
fn live_and_artifact_reads_take_turns_with_tool_calls() {
    let (started, release) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (st, rel) = (Arc::clone(&started), Arc::clone(&release));
    let mut s = Session::start_with("2025-11-25", move |reg| {
        reg.register("load", slow_load(st, rel)).expect("register load");
    });
    s.send(r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"load","arguments":{}}}"#);
    wait_for("the tool to start", || started.load(Ordering::SeqCst) == 1);
    s.send(r#"{"jsonrpc":"2.0","id":11,"method":"resources/read","params":{"uri":"spectra://alerts/firing"}}"#);
    s.send(r#"{"jsonrpc":"2.0","id":12,"method":"resources/read","params":{"uri":"spectra://artifact/sample/x.txt"}}"#);
    // A markdown resource and a listing do not wait for the slot.
    assert!(s.call(13, "resources/read", r#"{"uri":"spectra://capabilities"}"#).contains(r#""id":13,"result""#));
    assert!(s.call(14, "prompts/list", "{}").contains(r#""id":14,"result""#));
    assert!(s.silent(60), "the reads wait for the running tool");
    release.store(1, Ordering::SeqCst);
    // The slot is free once the tool returns, so the queued reads may answer before its own reply
    // is written: match the replies by id, not by order.
    let replies: Vec<String> = (0..3).map(|_| s.line()).collect();
    let reply =
        |id: u32| replies.iter().find(|r| r.contains(&format!(r#""id":{id},"#))).unwrap_or_else(|| panic!("no reply to {id}: {replies:?}"));
    assert!(reply(10).starts_with(r#"{"jsonrpc":"2.0","id":10,"result""#), "{}", reply(10));
    assert!(reply(11).contains(r#""id":11,"result""#), "{}", reply(11));
    assert!(reply(12).contains(r#""id":12,"error":{"code":-32602,"message":"Resource not found""#), "{}", reply(12));
    assert_eq!(s.close(), Ok(()));
}

#[test]
fn a_queued_read_cancelled_never_runs() {
    let (started, release) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (st, rel) = (Arc::clone(&started), Arc::clone(&release));
    let mut s = Session::start_with("2025-11-25", move |reg| {
        reg.register("load", slow_load(st, rel)).expect("register load");
    });
    s.send(r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"load","arguments":{}}}"#);
    wait_for("the tool to start", || started.load(Ordering::SeqCst) == 1);
    s.send(r#"{"jsonrpc":"2.0","id":11,"method":"resources/read","params":{"uri":"spectra://alerts/firing"}}"#);
    s.send(r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":11}}"#);
    release.store(1, Ordering::SeqCst);
    assert!(s.line().contains(r#""id":10,"result""#));
    assert!(s.silent(60), "a cancelled read is not answered");
    // The slot is free again.
    assert!(s.call(12, "resources/read", r#"{"uri":"spectra://alerts/firing"}"#).contains(r#""id":12,"result""#));
    assert_eq!(s.close(), Ok(()));
}

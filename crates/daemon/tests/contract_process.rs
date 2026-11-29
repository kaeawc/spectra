//! The process RPC methods against the Go build's recorded cases (`contract/cases/daemon-process/`,
//! `internal/daemonprocess/contract_test.go`): scripted collection and classification, a clock
//! moved by hand, requests and a subscription over a real daemon socket, and every response and
//! notification line must equal Go's byte for byte.

#![allow(clippy::disallowed_methods)] // a real socket and waits

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Deserialize;
use serde_json::value::RawValue;
use spectra_base::clock::FakeClock;
use spectra_contract::Case;
use spectra_daemon::Paths;
use spectra_daemon::daemonprocess::{ClassifyFn, CollectFn, Collectors, Options, Service};
use spectra_daemon::server::{Options as ServerOptions, Server};
use spectra_host::classify::{App, Role, Runtime};
use spectra_host::process::Info;

#[derive(Default, Deserialize)]
#[serde(default)]
struct Apply {
    role: String,
    runtime: String,
    app: Option<App>,
    evidence: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Outcome {
    procs: Vec<Info>,
    apply: Option<Apply>,
    only: usize,
    error: String,
    panic: String,
    block: String,
    on_cancel: bool,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Step {
    op: String,
    outcomes: Vec<Outcome>,
    ms: u64,
    method: String,
    params: Option<Box<RawValue>>,
    gate: String,
    classify: bool,
}

#[derive(Deserialize)]
struct Input {
    start: String,
    #[serde(default)]
    timeout_ms: u64,
    #[serde(default)]
    answer_within_ms: u64,
    #[serde(default)]
    grace_ms: u64,
    #[serde(default)]
    interval_ms: u64,
    steps: Vec<Step>,
}

#[derive(Default)]
struct Script {
    collect: Vec<Outcome>,
    classify: Vec<Outcome>,
    released: std::collections::BTreeSet<String>,
}

type Shared = Arc<Mutex<Script>>;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn take(script: &Shared, classify: bool) -> Outcome {
    let mut s = lock(script);
    let q = if classify { &mut s.classify } else { &mut s.collect };
    if q.is_empty() { Outcome { error: "unscripted run".into(), ..Outcome::default() } } else { q.remove(0) }
}

fn wait_gate(script: &Shared, block: &str, token: &spectra_base::proc::CancelToken) -> bool {
    if block.is_empty() {
        return true;
    }
    loop {
        if lock(script).released.contains(block) {
            return true;
        }
        if token.is_cancelled() {
            return false;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn collector(script: &Shared) -> CollectFn {
    let script = Arc::clone(script);
    Arc::new(move |token| {
        let o = take(&script, false);
        if !wait_gate(&script, &o.block, token) {
            return Err("context canceled".into());
        }
        if !o.panic.is_empty() {
            panic!("{}", o.panic);
        }
        if !o.error.is_empty() {
            return Err(o.error);
        }
        Ok(o.procs)
    })
}

fn classifier(script: &Shared) -> ClassifyFn {
    let script = Arc::clone(script);
    Arc::new(move |token, rows| {
        let o = take(&script, true);
        if !wait_gate(&script, &o.block, token) {
            return Err("context canceled".into());
        }
        if !o.panic.is_empty() {
            panic!("{}", o.panic);
        }
        if let Some(a) = &o.apply {
            for (i, r) in rows.iter_mut().enumerate() {
                if o.only > 0 && i >= o.only {
                    break;
                }
                r.role = Role::from_name(&a.role);
                r.runtime = Runtime::from_name(&a.runtime);
                r.app = a.app.clone();
                r.evidence = a.evidence.clone();
            }
        }
        if o.on_cancel {
            while !token.is_cancelled() {
                std::thread::sleep(Duration::from_millis(2));
            }
            return Err("context canceled".into());
        }
        if !o.error.is_empty() {
            return Err(o.error);
        }
        Ok(())
    })
}

/// `s` without the whitespace between tokens: a case file is indented, a request is one line.
fn compact(s: &str) -> String {
    let (mut out, mut in_string, mut escaped) = (String::with_capacity(s.len()), false, false);
    for c in s.chars() {
        if in_string {
            out.push(c);
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => in_string = false,
                _ => {}
            }
        } else if !c.is_whitespace() {
            in_string = c == '"';
            out.push(c);
        }
    }
    out
}

struct Conn {
    stream: UnixStream,
    r: BufReader<UnixStream>,
}

impl Conn {
    fn dial(socket: &str) -> Conn {
        let stream = UnixStream::connect(socket).expect("dial");
        let r = BufReader::new(stream.try_clone().expect("clone"));
        Conn { stream, r }
    }

    fn call(&mut self, id: i64, method: &str, params: Option<&str>) -> Vec<u8> {
        let mut line = format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":{method:?}");
        if let Some(p) = params {
            line.push_str(&format!(",\"params\":{p}"));
        }
        line.push_str("}\n");
        self.stream.write_all(line.as_bytes()).expect("write");
        self.stream.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
        loop {
            let mut buf = Vec::new();
            let n = self.r.read_until(b'\n', &mut buf).unwrap_or_else(|e| panic!("no answer to {method} {params:?}: {e}"));
            assert!(n > 0, "the daemon closed the connection");
            let v: serde_json::Value = serde_json::from_slice(&buf).expect("a JSON line");
            if v.get("method").is_none() && v["id"] == id {
                return buf;
            }
        }
    }

    /// Reads every line until the connection has been idle for a while.
    fn drain(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        self.stream.set_read_timeout(Some(Duration::from_millis(500))).expect("timeout");
        loop {
            let mut buf = Vec::new();
            match self.r.read_until(b'\n', &mut buf) {
                Ok(0) => break,
                Ok(_) => out.extend(buf),
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => break,
                Err(e) => panic!("read: {e}"),
            }
        }
        self.stream.set_read_timeout(None).expect("timeout");
        out
    }
}

struct Cleanup(String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dial_when_up(paths: &Paths) -> Conn {
    let started = (0..200).any(|_| {
        let up = UnixStream::connect(&paths.socket).is_ok();
        if !up {
            std::thread::sleep(Duration::from_millis(10));
        }
        up
    });
    assert!(started, "server did not start");
    Conn::dial(&paths.socket)
}

fn replay(case: &Case) {
    static N: AtomicUsize = AtomicUsize::new(0);
    let input: Input = case.input();
    let clock = Arc::new(FakeClock::new(input.start.parse().expect("start")));
    let script: Shared = Arc::new(Mutex::new(Script::default()));
    let dir = format!("/tmp/spdp-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let _cleanup = Cleanup(dir.clone());
    let ms = Duration::from_millis;
    let svc = Service::new(Options {
        collectors: Collectors { collect: Some(collector(&script)), classify: Some(classifier(&script)) },
        clock: clock.clone(),
        ttl: Duration::ZERO,
        timeout: ms(input.timeout_ms),
        interval: ms(input.interval_ms),
        answer_within: ms(input.answer_within_ms),
        grace: ms(input.grace_ms),
    })
    .expect("a service");
    let paths = Paths::in_dir(&dir);
    let server = Server::new(ServerOptions { paths: paths.clone(), version: "dev".into(), ..ServerOptions::default() });
    svc.register(&server);
    let running = server.clone();
    let (done_tx, done) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done_tx.send(running.run_blocking(std::future::pending()));
    });
    let mut conn = dial_when_up(&paths);
    let mut sub: Option<Conn> = None;
    let mut out = Vec::new();
    let mut next_id = 0;
    for (i, step) in input.steps.iter().enumerate() {
        match step.op.as_str() {
            "collector" => lock(&script).collect = step.outcomes.iter().map(clone_outcome).collect(),
            "classifier" => lock(&script).classify = step.outcomes.iter().map(clone_outcome).collect(),
            "advance" => clock.advance(ms(step.ms)),
            "release" => {
                lock(&script).released.insert(step.gate.clone());
            }
            "settle" => {
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                while svc.is_collecting() {
                    assert!(std::time::Instant::now() < deadline, "step {i}: still collecting");
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            "request" => {
                next_id += 1;
                out.extend(conn.call(next_id, &step.method, step.params.as_deref().map(|p| compact(p.get())).as_deref()));
            }
            "subscribe" => {
                let mut c = dial_when_up(&paths);
                out.extend(c.call(1, "process.subscribe", Some(&format!("{{\"classify\":{}}}", step.classify))));
                sub = Some(c);
            }
            "drain" => out.extend(sub.as_mut().expect("a subscription").drain()),
            other => panic!("step {i}: unknown op {other:?}"),
        }
    }
    // Let a run still blocked on a gate finish before the server goes.
    let gates = input.steps.iter().flat_map(|s| s.outcomes.iter()).filter(|o| !o.block.is_empty()).map(|o| o.block.clone());
    lock(&script).released.extend(gates);
    server.stop();
    let _ = done.recv_timeout(Duration::from_secs(5));
    case.assert_stdout(&out);
}

fn clone_outcome(o: &Outcome) -> Outcome {
    Outcome {
        procs: o.procs.clone(),
        apply: o.apply.as_ref().map(|a| Apply {
            role: a.role.clone(),
            runtime: a.runtime.clone(),
            app: a.app.clone(),
            evidence: a.evidence.clone(),
        }),
        only: o.only,
        error: o.error.clone(),
        panic: o.panic.clone(),
        block: o.block.clone(),
        on_cancel: o.on_cancel,
    }
}

#[test]
fn the_process_methods_answer_like_go() {
    let cases = spectra_contract::cases("daemon-process");
    assert!(cases.len() >= 18, "{} cases", cases.len());
    let mut failures = Vec::new();
    for case in &cases {
        if std::env::var("SPECTRA_CONTRACT_CASE").is_ok_and(|c| c != case.name) {
            continue;
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| replay(case)));
        if let Err(e) = result {
            let msg =
                e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_string())).unwrap_or_default();
            failures.push(format!("{}: {msg}", case.name));
        }
    }
    assert!(failures.is_empty(), "{} case(s) differ from the Go build:\n{}", failures.len(), failures.join("\n\n"));
}

//! The host-facts RPC methods against the Go build's recorded cases (`contract/cases/daemon-host/`,
//! `internal/daemonhost/contract_test.go`): scripted collectors answer, fail, block or panic as a
//! case says, the clock moves by hand, requests go to a real daemon socket, and every response
//! line must equal Go's byte for byte.

#![allow(clippy::disallowed_methods)] // a real socket and waits

use std::collections::{BTreeMap, BTreeSet};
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
use spectra_daemon::cache::CollectFn;
use spectra_daemon::daemonhost::{
    Collectors, IdleFn, LoadFn, METHOD_MEMORY, METHOD_NETWORK, METHOD_POWER, METHOD_THERMAL, METHOD_WHATSWRONG, Options, Service,
};
use spectra_daemon::server::{Options as ServerOptions, Server};

#[derive(Default, Deserialize)]
#[serde(default)]
struct Outcome {
    json: String,
    error: String,
    panic: String,
    block: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Step {
    op: String,
    method: String,
    outcomes: Vec<Outcome>,
    ms: u64,
    params: Option<Box<RawValue>>,
    gate: String,
}

#[derive(Deserialize)]
struct Input {
    start: String,
    #[serde(default)]
    timeout_ms: u64,
    #[serde(default)]
    answer_within_ms: u64,
    steps: Vec<Step>,
}

#[derive(Default)]
struct Script {
    queue: BTreeMap<String, Vec<Outcome>>,
    released: BTreeSet<String>,
}

type Shared = Arc<Mutex<Script>>;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn collector(script: &Shared, method: &'static str) -> CollectFn {
    let script = Arc::clone(script);
    Arc::new(move |token| {
        let o = {
            let mut s = lock(&script);
            let q = s.queue.entry(method.to_string()).or_default();
            if q.is_empty() { Outcome { error: "unscripted collection".into(), ..Outcome::default() } } else { q.remove(0) }
        };
        if !o.block.is_empty() {
            loop {
                if lock(&script).released.contains(&o.block) {
                    break;
                }
                if token.is_cancelled() {
                    return Err("context canceled".into());
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        if !o.panic.is_empty() {
            panic!("{}", o.panic);
        }
        if !o.error.is_empty() {
            return Err(o.error);
        }
        RawValue::from_string(o.json).map_err(|e| format!("scripted JSON: {e}"))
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
        let mut buf = Vec::new();
        let n = self.r.read_until(b'\n', &mut buf).unwrap_or_else(|e| panic!("no answer to {method} {params:?}: {e}"));
        assert!(n > 0, "the daemon closed the connection");
        buf
    }
}

struct Cleanup(String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn replay(case: &Case) {
    static N: AtomicUsize = AtomicUsize::new(0);
    let input: Input = case.input();
    let clock = Arc::new(FakeClock::new(input.start.parse().expect("start")));
    let script: Shared = Arc::new(Mutex::new(Script::default()));
    let dir = format!("/tmp/spdh-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let _cleanup = Cleanup(dir.clone());
    // A rejected report call never reaches the host.
    let load: LoadFn = Arc::new(|_, _| panic!("a builder ran for a call the daemon should reject"));
    let idle: IdleFn = Arc::new(|_, _| panic!("a builder ran for a call the daemon should reject"));
    let svc = Arc::new(Service::new(Options {
        collectors: Collectors {
            memory: Some(collector(&script, METHOD_MEMORY)),
            thermal: Some(collector(&script, METHOD_THERMAL)),
            power: Some(collector(&script, METHOD_POWER)),
            network: Some(collector(&script, METHOD_NETWORK)),
            whatswrong: Some(collector(&script, METHOD_WHATSWRONG)),
            load: Some(load),
            idle: Some(idle),
        },
        clock: clock.clone(),
        timeout: Duration::from_millis(input.timeout_ms),
        answer_within: Duration::from_millis(input.answer_within_ms),
    }));
    let paths = Paths::in_dir(&dir);
    let server = Server::new(ServerOptions { paths: paths.clone(), version: "dev".into(), ..ServerOptions::default() });
    svc.register(&server);
    let running = server.clone();
    let (done_tx, done) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done_tx.send(running.run_blocking(std::future::pending()));
    });
    let started = (0..200).any(|_| {
        let up = UnixStream::connect(&paths.socket).is_ok();
        if !up {
            std::thread::sleep(Duration::from_millis(10));
        }
        up
    });
    assert!(started, "server did not start");
    let mut conn = Conn::dial(&paths.socket);
    let mut out = Vec::new();
    let mut next_id = 0;
    for (i, step) in input.steps.iter().enumerate() {
        match step.op.as_str() {
            "collector" => {
                let outcomes = step
                    .outcomes
                    .iter()
                    .map(|o| Outcome { json: o.json.clone(), error: o.error.clone(), panic: o.panic.clone(), block: o.block.clone() })
                    .collect();
                lock(&script).queue.insert(step.method.clone(), outcomes);
            }
            "advance" => clock.advance(Duration::from_millis(step.ms)),
            "release" => {
                lock(&script).released.insert(step.gate.clone());
            }
            "settle" => {
                let cache = svc.method(&step.method).unwrap_or_else(|| panic!("step {i}: no method {}", step.method));
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                while cache.is_collecting() {
                    assert!(std::time::Instant::now() < deadline, "step {i}: {} still collecting", step.method);
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            "request" => {
                next_id += 1;
                out.extend(conn.call(next_id, &step.method, step.params.as_deref().map(|p| compact(p.get())).as_deref()));
            }
            other => panic!("step {i}: unknown op {other:?}"),
        }
    }
    // Let a collection still blocked on a gate finish before the server goes.
    let gates = input.steps.iter().flat_map(|s| s.outcomes.iter()).filter(|o| !o.block.is_empty()).map(|o| o.block.clone());
    lock(&script).released.extend(gates);
    server.stop();
    let _ = done.recv_timeout(Duration::from_secs(5));
    case.assert_stdout(&out);
}

#[test]
fn the_host_facts_methods_answer_like_go() {
    let cases = spectra_contract::cases("daemon-host");
    assert!(cases.len() >= 14, "{} cases", cases.len());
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

//! The JVM methods against the Go build's recorded cases (`contract/cases/daemon-jvm/`,
//! `internal/daemonjvm/contract_test.go`): `jvm.list`'s cache and failures and the per-pid reads'
//! parameter checks, deadlines and panics, over a real daemon socket with a scripted JVM list and
//! JDK tool. Every response line must equal Go's byte for byte.

#![allow(clippy::disallowed_methods)] // a real socket and waits

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Deserialize;
use serde_json::value::RawValue;
use spectra_base::clock::FakeClock;
use spectra_base::proc::CancelToken;
use spectra_contract::Case;
use spectra_daemon::Paths;
use spectra_daemon::daemonjvm::{Collectors, JPS_UNAVAILABLE, Options, Service};
use spectra_daemon::server::{Options as ServerOptions, Server};

#[derive(Clone, Default, Deserialize)]
#[serde(default)]
struct ListOutcome {
    reply_json: String,
    unavailable: bool,
    panic: String,
    block: bool,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Step {
    op: String,
    list: Vec<ListOutcome>,
    ms: u64,
    method: String,
    params: Option<Box<RawValue>>,
}

#[derive(Deserialize)]
struct Input {
    start: String,
    #[serde(default)]
    list_timeout_ms: u64,
    #[serde(default)]
    read_timeout_ms: u64,
    #[serde(default)]
    findings_timeout_ms: u64,
    #[serde(default)]
    snapshot: String,
    #[serde(default)]
    tool: String,
    steps: Vec<Step>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn raw(text: &str) -> Box<RawValue> {
    RawValue::from_string(text.to_string()).expect("json")
}

/// What the scripted JDK tool does: wait for the cancel, panic, or fail at once.
fn tool(kind: &str, token: &CancelToken) -> Result<Box<RawValue>, String> {
    match kind {
        "block" => {
            while !token.is_cancelled() {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err("context canceled".into())
        }
        "panic" => panic!("boom"),
        _ => Err("no such process".into()),
    }
}

/// What the snapshot behind `jvm.findings` is: two JVMs (12 and 123) and no rules, no JVMs and two
/// warnings, one that never ends, or one that panics.
fn findings(mode: &str, pid: i64, token: &CancelToken) -> Result<Box<RawValue>, String> {
    match mode {
        "block" => {
            while !token.is_cancelled() {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err("context canceled".into())
        }
        "panic" => panic!("boom"),
        "warn" => Err(format!("pid {pid} is not a running JVM (jvm: jps not found in PATH; toolchain: no JDKs)")),
        _ if pid == 12 || pid == 123 => Ok(raw(&format!("{{\"pid\":{pid},\"findings\":[]}}"))),
        _ => Err(format!("pid {pid} is not a running JVM")),
    }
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
    let dir = format!("/tmp/spdj-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let _cleanup = Cleanup(dir.clone());
    let queue: Arc<Mutex<Vec<ListOutcome>>> = Arc::default();
    let q = Arc::clone(&queue);
    let kind = input.tool.clone();
    let snapshot = input.snapshot.clone();
    let (k1, k2, k3, k4, k5, k6) = (kind.clone(), kind.clone(), kind.clone(), kind.clone(), kind.clone(), kind);
    let collectors = Collectors {
        list: Some(Arc::new(move |token| {
            let o = {
                let mut q = lock(&q);
                if q.is_empty() { ListOutcome { reply_json: "[]".into(), ..ListOutcome::default() } } else { q.remove(0) }
            };
            if !o.panic.is_empty() {
                panic!("{}", o.panic);
            }
            if o.block {
                while !token.is_cancelled() {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            if o.unavailable {
                return Err(JPS_UNAVAILABLE.to_string());
            }
            Ok(raw(if o.reply_json.is_empty() { "[]" } else { &o.reply_json }))
        })),
        explain: Some(Arc::new(move |_, t| tool(&k1, t))),
        gc_stats: Some(Arc::new(move |_, t| tool(&k2, t))),
        heap_histogram: Some(Arc::new(move |_, _, t| tool(&k3, t))),
        thread_dump: Some(Arc::new(move |_, t| tool(&k4, t))),
        vm_memory: Some(Arc::new(move |_, t| tool(&k5, t))),
        nmt: Some(Arc::new(move |_, _, t| tool(&k6, t))),
        findings: Some(Arc::new(move |pid, t| findings(&snapshot, pid, t))),
    };
    let ms = Duration::from_millis;
    let svc = Service::new(Options {
        collectors,
        clock: clock.clone(),
        ttl: Duration::ZERO,
        list_timeout: ms(input.list_timeout_ms),
        read_timeout: ms(input.read_timeout_ms),
        findings_timeout: ms(input.findings_timeout_ms),
    });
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
    let mut stream = UnixStream::connect(&paths.socket).expect("dial");
    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
    stream.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
    let mut out = Vec::new();
    let mut next_id = 0;
    for (i, step) in input.steps.iter().enumerate() {
        match step.op.as_str() {
            "list" => *lock(&queue) = step.list.clone(),
            "advance" => clock.advance(ms(step.ms)),
            "request" => {
                next_id += 1;
                let mut line = format!("{{\"jsonrpc\":\"2.0\",\"id\":{next_id},\"method\":{:?}", step.method);
                if let Some(p) = &step.params {
                    line.push_str(&format!(",\"params\":{}", compact(p.get())));
                }
                line.push_str("}\n");
                stream.write_all(line.as_bytes()).expect("write");
                let mut buf = Vec::new();
                let n = reader.read_until(b'\n', &mut buf).expect("an answer");
                assert!(n > 0, "the daemon closed the connection");
                out.extend(buf);
            }
            other => panic!("step {i}: unknown op {other:?}"),
        }
    }
    server.stop();
    let _ = done.recv_timeout(Duration::from_secs(5));
    case.assert_stdout(&out);
}

#[test]
fn the_jvm_methods_answer_like_go() {
    let cases = spectra_contract::cases("daemon-jvm");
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

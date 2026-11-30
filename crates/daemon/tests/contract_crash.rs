//! The crash and symbolicate methods against the Go build's recorded cases
//! (`contract/cases/daemon-crash/`, `internal/daemoncrash/contract_test.go`): the parameter checks,
//! the deadline and a panic, over a real daemon socket. The work behind each method is scripted;
//! every response line must equal Go's byte for byte.

#![allow(clippy::disallowed_methods)] // a real socket and waits

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde::Deserialize;
use serde_json::value::RawValue;
use spectra_base::proc::CancelToken;
use spectra_contract::Case;
use spectra_daemon::Paths;
use spectra_daemon::daemoncrash::{Collectors, Options, Service};
use spectra_daemon::server::{HandlerError, HandlerResult, Options as ServerOptions, Server};

#[derive(Deserialize)]
struct Request {
    method: String,
    #[serde(default)]
    params: Option<Box<RawValue>>,
}

#[derive(Deserialize)]
struct Input {
    #[serde(default)]
    timeout_ms: u64,
    #[serde(default)]
    work: String,
    requests: Vec<Request>,
}

fn raw(text: &str) -> Box<RawValue> {
    RawValue::from_string(text.to_string()).expect("json")
}

/// What the scripted work does: wait for the cancel, panic, fail, or answer `null`.
fn work(mode: &str, token: &CancelToken) -> Result<(), String> {
    match mode {
        "block" => {
            while !token.is_cancelled() {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err("context canceled".into())
        }
        "panic" => panic!("boom"),
        "error" => Err("scripted failure".into()),
        _ => Ok(()),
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
    let dir = format!("/tmp/spdc-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let _cleanup = Cleanup(dir.clone());
    let (m1, m2, m3, m4) = (input.work.clone(), input.work.clone(), input.work.clone(), input.work.clone());
    let sweep = |mode: String| -> spectra_daemon::daemoncrash::SweepFn {
        Arc::new(move |_, t| -> HandlerResult { work(&mode, t).map(|()| raw("null")).map_err(HandlerError::internal) })
    };
    let collectors = Collectors {
        list: Some(sweep(m1)),
        signatures: Some(sweep(m2)),
        oom: Some(sweep(m3)),
        // The CLI's message for a report that cannot be read.
        inspect: Some(Arc::new(|path, _, _| Err(format!("read {path}: no such file")))),
        symbolicate: Some(Arc::new(move |_, t| work(&m4, t).map(|()| raw("null")).map_err(HandlerError::internal))),
    };
    let timeout = Duration::from_millis(input.timeout_ms);
    let svc = Service::new(Options { collectors, sweep_timeout: timeout, inspect_timeout: timeout, symbolicate_timeout: timeout });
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
    for (i, req) in input.requests.iter().enumerate() {
        let mut line = format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":{:?}", i + 1, req.method);
        if let Some(p) = &req.params {
            line.push_str(&format!(",\"params\":{}", compact(p.get())));
        }
        line.push_str("}\n");
        stream.write_all(line.as_bytes()).expect("write");
        let mut buf = Vec::new();
        let n = reader.read_until(b'\n', &mut buf).expect("an answer");
        assert!(n > 0, "the daemon closed the connection");
        out.extend(buf);
    }
    server.stop();
    let _ = done.recv_timeout(Duration::from_secs(5));
    case.assert_stdout(&out);
}

#[test]
fn the_crash_methods_answer_like_go() {
    let cases = spectra_contract::cases("daemon-crash");
    assert!(cases.len() >= 6, "{} cases", cases.len());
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

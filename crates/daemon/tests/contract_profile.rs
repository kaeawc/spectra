//! The profile methods against the Go build's recorded cases
//! (`contract/cases/daemon-profile/`, `internal/daemonprofile/contract_test.go`): the parameter
//! checks, the unsupported answer off macOS and the errors of unknown jobs, over a real daemon
//! socket. Every response line must equal Go's byte for byte.

#![allow(clippy::disallowed_methods)] // a real socket and waits

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde::Deserialize;
use serde_json::value::RawValue;
use spectra_base::clock::SystemClock;
use spectra_base::fs::OsFs;
use spectra_base::hostos::Kind;
use spectra_base::idgen::default_generator;
use spectra_contract::Case;
use spectra_daemon::Paths;
use spectra_daemon::daemonprofile::{Collectors, FlamegraphOutput, Options, Service};
use spectra_daemon::server::{Options as ServerOptions, Server};

#[derive(Deserialize)]
struct Request {
    method: String,
    #[serde(default)]
    params: Option<Box<RawValue>>,
}

#[derive(Deserialize)]
struct Input {
    os: String,
    requests: Vec<Request>,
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
    let dir = format!("/tmp/spdv-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let _cleanup = Cleanup(dir.clone());
    let never = || -> Result<Box<RawValue>, String> { Err("a capture ran".into()) };
    let collectors = Collectors {
        sample: Some(Arc::new(move |_, _| never())),
        spindump: Some(Arc::new(move |_, _| never())),
        flamegraph: Some(Arc::new(move |_, _| never().map(|report| FlamegraphOutput { report, min_json_len: 0, svg: None }))),
    };
    let svc = Service::new(Options {
        collectors,
        clock: Arc::new(SystemClock),
        fs: Arc::new(OsFs),
        ids: Arc::new(default_generator()),
        os: if input.os == "linux" { Kind::Linux } else { Kind::Darwin },
        max_running: 0,
        max_finished: 0,
        max_result_bytes: 0,
        max_input_bytes: 0,
        create_perm: 0o644,
        result_ttl: Duration::ZERO,
        slack: Duration::ZERO,
        poll_interval: Duration::ZERO,
        sweep_interval: Duration::ZERO,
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
    svc.close(Duration::from_secs(5));
    case.assert_stdout(&out);
}

#[test]
fn the_profile_methods_answer_like_go() {
    let cases = spectra_contract::cases("daemon-profile");
    assert!(cases.len() >= 4, "{} cases", cases.len());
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

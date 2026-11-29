//! The lineage, owner, services and logs methods against the Go build's recorded cases
//! (`contract/cases/daemon-procinfo/`, `internal/daemonprocinfo/contract_test.go`): the parameter
//! checks, the error prefixes and kinds, the deadline and a panic, over a real daemon socket. The
//! work behind each method is scripted; every response line must equal Go's byte for byte.

#![allow(clippy::disallowed_methods)] // a real socket and waits

use std::collections::BTreeMap;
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
use spectra_daemon::daemonprocinfo::{Collectors, Options, OwnerQuery, Service};
use spectra_daemon::server::{Options as ServerOptions, Server};

#[derive(Clone, Default, Deserialize)]
#[serde(default)]
struct Outcome {
    missing: bool,
    error: String,
    panic: String,
    block: bool,
}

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
    work: BTreeMap<String, Outcome>,
    requests: Vec<Request>,
}

/// What the scripted work of `key` does under `token`: `Ok` when it finishes, `Err` with the text
/// the real work would fail with.
fn work(outcome: &Outcome, token: &CancelToken, missing: &str) -> Result<(), String> {
    if !outcome.panic.is_empty() {
        panic!("{}", outcome.panic);
    }
    if outcome.block {
        while !token.is_cancelled() {
            std::thread::sleep(Duration::from_millis(2));
        }
        return Err("context canceled".into());
    }
    if outcome.missing {
        return Err(missing.to_string());
    }
    if !outcome.error.is_empty() {
        return Err(outcome.error.clone());
    }
    Ok(())
}

fn raw(text: &str) -> Box<RawValue> {
    RawValue::from_string(text.to_string()).expect("json")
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
    let dir = format!("/tmp/spdi-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let _cleanup = Cleanup(dir.clone());
    let w = |key: &str| input.work.get(key).cloned().unwrap_or_default();
    let (lineage, owner_find, owner_under) = (w("lineage.report"), w("owner.report"), w("owner.report under"));
    let collectors = Collectors {
        lineage: Some(Arc::new(move |pid, t| work(&lineage, t, &format!("pid {pid}: no such process")).map(|()| raw("{}")))),
        owner: Some(Arc::new(move |q, _, t| {
            // What Go's zero `owner.Result` and `owner.UnderResult` encode as.
            let (o, zero) = match q {
                OwnerQuery::Under { .. } => (&owner_under, "{\"dirs\":null,\"holders\":null}"),
                OwnerQuery::Target(_) => (&owner_find, "{\"target\":{\"kind\":\"\",\"raw\":\"\"},\"holders\":[]}"),
            };
            work(o, t, "no such process").map(|()| raw(zero))
        })),
        services: Some(Arc::new(|_, _| Ok(raw("{}")))),
        logs: Some(Arc::new(|_, _| Ok(raw("{}")))),
    };
    let timeout = Duration::from_millis(input.timeout_ms);
    let svc = Service::new(Options { collectors, lineage_timeout: timeout, services_timeout: timeout, logs_timeout: timeout });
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
    let stream = UnixStream::connect(&paths.socket).expect("dial");
    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
    let mut stream = stream;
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
fn the_procinfo_methods_answer_like_go() {
    let cases = spectra_contract::cases("daemon-procinfo");
    assert!(cases.len() >= 10, "{} cases", cases.len());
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

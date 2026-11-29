//! The inventory methods against the Go build's recorded cases
//! (`contract/cases/daemon-inventory/`, `internal/daemoninventory/contract_test.go`):
//! `toolchain.current`'s params and deadline and `snapshot.list` over scripted stored rows, over a
//! real daemon socket. Every response line must equal Go's byte for byte.

#![allow(clippy::disallowed_methods)] // a real socket and waits

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde::Deserialize;
use serde_json::value::RawValue;
use spectra_base::gojson::GoTime;
use spectra_contract::Case;
use spectra_daemon::Paths;
use spectra_daemon::daemoninventory::{Options, Service, SnapshotLister};
use spectra_daemon::jsonrpc::to_raw;
use spectra_daemon::server::{Options as ServerOptions, Server};
use spectra_store::snapshotquery::{self, Reader};
use spectra_store::store::{Error, SnapshotRow};

#[derive(Clone, Deserialize)]
struct Row {
    id: String,
    #[serde(default)]
    machine_uuid: String,
    taken_at: String,
    kind: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    spectra_ver: String,
    #[serde(default)]
    app_count: i64,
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
    rows: Vec<Row>,
    #[serde(default)]
    store_error: String,
    #[serde(default)]
    toolchain: String,
    requests: Vec<Request>,
}

/// The stored rows (or a failure) as the store's [`Reader`] answers them.
struct Store {
    rows: Vec<SnapshotRow>,
    error: String,
}

impl Reader for Store {
    fn list_snapshots(&self, _: &str) -> Result<Vec<SnapshotRow>, Error> {
        if self.error.is_empty() { Ok(self.rows.clone()) } else { Err(Error::Other(self.error.clone())) }
    }
    fn get_snapshot(&self, _: &str) -> Result<SnapshotRow, Error> {
        Err(Error::NotFound)
    }
    fn get_snapshot_json(&self, _: &str) -> Result<Option<Vec<u8>>, Error> {
        Err(Error::NotFound)
    }
    fn most_recent_snapshot_older_than(&self, _: GoTime) -> Result<Vec<u8>, Error> {
        Err(Error::NotFound)
    }
}

impl SnapshotLister for Store {
    fn list(&self, kind: &str) -> Result<Box<RawValue>, String> {
        let rows = snapshotquery::list(self, kind)?;
        to_raw(&rows).map_err(|e| format!("json: {e}"))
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
    let dir = format!("/tmp/spdv-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let _cleanup = Cleanup(dir.clone());
    let rows = input
        .rows
        .iter()
        .map(|r| SnapshotRow {
            id: r.id.clone(),
            machine_uuid: r.machine_uuid.clone(),
            taken_at: GoTime::parse_rfc3339(&r.taken_at).expect("taken_at"),
            kind: r.kind.clone(),
            tag: r.tag.clone(),
            name: r.name.clone(),
            spectra_ver: r.spectra_ver.clone(),
            app_count: r.app_count,
        })
        .collect();
    let mode = input.toolchain.clone();
    let svc = Service::new(Options {
        toolchain: Some(Arc::new(move |token| {
            if mode == "block" {
                while !token.is_cancelled() {
                    std::thread::sleep(Duration::from_millis(2));
                }
                return Err("context canceled".into());
            }
            Ok(RawValue::from_string("{}".to_string()).expect("json"))
        })),
        snapshots: Some(Arc::new(Store { rows, error: input.store_error.clone() })),
        toolchain_timeout: Duration::from_millis(input.timeout_ms),
        snapshot_list_timeout: Duration::from_millis(input.timeout_ms),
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
    case.assert_stdout(&out);
}

#[test]
fn the_inventory_methods_answer_like_go() {
    let cases = spectra_contract::cases("daemon-inventory");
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

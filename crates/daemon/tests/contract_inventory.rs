//! The inventory methods against the Go build's recorded cases
//! (`contract/cases/daemon-inventory/`, `internal/daemoninventory/contract_test.go`):
//! `toolchain.current`'s params and deadline, `snapshot.list` over scripted stored rows,
//! `timeline.report` over scripted sources at a fixed clock and `snapshot.diff` over stored
//! snapshots and a scripted live capture, over a real daemon socket. Every response line must equal Go's byte for byte.

#![allow(clippy::disallowed_methods)] // a real socket and waits

use std::collections::BTreeMap;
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
use spectra_daemon::daemoninventory::{Options, Service, SnapshotDiffFn, SnapshotLister, TimelineAnswer, TimelineFn};
use spectra_daemon::jsonrpc::to_raw;
use spectra_daemon::server::{Options as ServerOptions, Server};
use spectra_store::snapshotquery::{self, Operand, Reader};
use spectra_store::store::{Error, SnapshotRow};
use spectra_store::timeline::{self, Event, Severity, Source};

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
struct Ev {
    time: String,
    severity: String,
    summary: String,
}

#[derive(Deserialize)]
struct Src {
    name: String,
    #[serde(default)]
    events: Vec<Ev>,
    #[serde(default)]
    error: String,
    #[serde(default)]
    block: bool,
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
    #[serde(default)]
    now: String,
    #[serde(default)]
    sources: Vec<Src>,
    #[serde(default)]
    snapshots: BTreeMap<String, Box<RawValue>>,
    #[serde(default)]
    live: Option<Box<RawValue>>,
    requests: Vec<Request>,
}

/// A timeline source that answers with scripted events or fails.
struct Scripted {
    name: String,
    events: Vec<Event>,
    error: String,
}

impl Source for Scripted {
    fn name(&self) -> &str {
        &self.name
    }
    fn events(&self, _: jiff::Timestamp) -> Result<Vec<Event>, String> {
        if self.error.is_empty() { Ok(self.events.clone()) } else { Err(self.error.clone()) }
    }
}

/// The stored rows (or a failure) as the store's [`Reader`] answers them.
struct Store {
    rows: Vec<SnapshotRow>,
    error: String,
    snapshots: BTreeMap<String, String>,
}

impl Reader for Store {
    fn list_snapshots(&self, _: &str) -> Result<Vec<SnapshotRow>, Error> {
        if self.error.is_empty() { Ok(self.rows.clone()) } else { Err(Error::Other(self.error.clone())) }
    }
    fn get_snapshot(&self, id: &str) -> Result<SnapshotRow, Error> {
        self.rows.iter().find(|r| r.id == id).cloned().ok_or(Error::NotFound)
    }
    /// Not found for an id with no row, none for a row saved without a blob.
    fn get_snapshot_json(&self, id: &str) -> Result<Option<Vec<u8>>, Error> {
        self.get_snapshot(id)?;
        Ok(self.snapshots.get(id).map(|j| j.clone().into_bytes()))
    }
    /// The newest row at or before `cutoff` that has a JSON blob.
    fn most_recent_snapshot_older_than(&self, cutoff: GoTime) -> Result<Vec<u8>, Error> {
        self.rows
            .iter()
            .filter(|r| self.snapshots.contains_key(&r.id) && r.taken_at.instant <= cutoff.instant)
            .max_by_key(|r| r.taken_at.instant)
            .map(|r| self.snapshots[&r.id].clone().into_bytes())
            .ok_or(Error::NotFound)
    }
}

impl SnapshotLister for Store {
    fn list(&self, kind: &str) -> Result<Box<RawValue>, String> {
        let rows = snapshotquery::list(self, kind)?;
        to_raw(&rows).map_err(|e| format!("json: {e}"))
    }

    fn reader(&self) -> &dyn Reader {
        self
    }
}

/// Waits for `token`, as a capture or a source that never ends does.
fn block_until(token: &spectra_base::proc::CancelToken) -> String {
    while !token.is_cancelled() {
        std::thread::sleep(Duration::from_millis(2));
    }
    "context canceled".to_string()
}

/// `timeline.report` over the scripted sources at a fixed clock.
fn timeline_fn(input: &Input, now: GoTime) -> TimelineFn {
    let blocks = input.sources.iter().any(|s| s.block);
    let sources: Vec<Scripted> = input
        .sources
        .iter()
        .map(|s| Scripted {
            name: s.name.clone(),
            error: s.error.clone(),
            events: s
                .events
                .iter()
                .map(|e| Event {
                    time: GoTime::parse_rfc3339(&e.time).expect("event time"),
                    source: s.name.clone(),
                    severity: match e.severity.as_str() {
                        "error" => Severity::Error,
                        "warn" => Severity::Warn,
                        _ => Severity::Info,
                    },
                    summary: e.summary.clone(),
                    ref_: None,
                })
                .collect(),
        })
        .collect();
    Arc::new(move |since, token| {
        if blocks {
            return Err(block_until(token));
        }
        let refs: Vec<&dyn Source> = sources.iter().map(|s| s as &dyn Source).collect();
        let (tl, errors) = timeline::report(since, now.instant, &refs);
        Ok(TimelineAnswer { timeline: to_raw(&tl).map_err(|e| format!("json: {e}"))?, errors })
    })
}

/// `snapshot.diff` over the store's operands and the scripted live capture.
fn diff_fn(live: Option<String>, now: GoTime) -> SnapshotDiffFn {
    Arc::new(move |reader, opts, token| {
        let (a, b) = snapshotquery::resolve_diff(reader, opts, now)?;
        let operand = |o: Operand| -> Result<_, String> {
            let raw = match o {
                Operand::Stored(raw) => raw,
                Operand::Live if live.as_deref() == Some("\"block\"") => return Err(block_until(token)),
                Operand::Live => live.clone().unwrap_or_else(|| "{}".into()).into_bytes(),
            };
            snapshotquery::decode_snapshot(&raw)
        };
        let result = spectra_store::diff::compare(&operand(a)?, &operand(b)?);
        to_raw(&result).map_err(|e| format!("json: {e}"))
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
    let now = GoTime::parse_rfc3339(if input.now.is_empty() { "2026-11-28T12:00:00Z" } else { &input.now }).expect("now");
    let (timeline, snapshot_diff) = (timeline_fn(&input, now), diff_fn(input.live.as_ref().map(|l| l.get().to_string()), now));
    let snapshots: BTreeMap<String, String> = input.snapshots.iter().map(|(k, v)| (k.clone(), v.get().to_string())).collect();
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
        timeline: Some(timeline),
        timeline_range: None,
        snapshots: Some(Arc::new(Store { rows, error: input.store_error.clone(), snapshots })),
        snapshot_diff: Some(snapshot_diff),
        logger: None,
        toolchain_timeout: Duration::from_millis(input.timeout_ms),
        timeline_timeout: Duration::from_millis(input.timeout_ms),
        snapshot_list_timeout: Duration::from_millis(input.timeout_ms),
        snapshot_diff_timeout: Duration::from_millis(input.timeout_ms),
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
    assert!(cases.len() >= 19, "{} cases", cases.len());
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

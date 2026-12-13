//! Shared by the replay tests: the transcript runner (the recorder's counterpart in
//! `internal/mcp/mcp_contract_test.go`) and the seams a tool case runs against.
//!
//! A case under `contract/cases/mcp/` named `tool-<group>-...` is a tool case, replayed by
//! `tests/tools_<group>.rs` through [`tool_cases`] and [`fixture_ctx`]; every other case is a
//! protocol case, replayed by `tests/contract.rs`.

#![allow(dead_code)] // each test binary uses a part

use std::io::{BufReader, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use serde::Deserialize;
use spectra_base::clock::FakeClock;
use spectra_base::hostos::Kind;
use spectra_base::idgen::IdGen;
use spectra_cli::api::Ctx;
use spectra_contract::Case;
use spectra_mcp::{Config, Registry, Server};

pub mod apps_host;
pub mod dbfake;

/// `case.json`: the transcript and whatever the group's recorder put under `host`.
#[derive(Deserialize)]
pub struct Input {
    pub requests: Vec<String>,
    #[serde(default)]
    pub host: Option<serde_json::Value>,
}

/// The collection time of every recording (`reportNow` in the Go recorder).
pub const NOW: &str = "2026-11-20T12:00:00Z";

/// The recording's job ids: 1, 2, ... as 32 hex digits.
#[derive(Default)]
pub struct Counter(AtomicU64);

impl IdGen for Counter {
    fn next(&self) -> String {
        format!("{:032x}", self.0.fetch_add(1, Ordering::SeqCst) + 1)
    }
}

/// The session settings of a recording: a fixed job clock and the counting id source, listing
/// tools as on macOS, where Go recorded them.
pub fn config() -> Config {
    let mut cfg = Config::new("dev");
    cfg.os = Kind::Darwin;
    cfg.jobs.clock = Arc::new(FakeClock::new(NOW.parse().expect("timestamp")));
    cfg.jobs.ids = Arc::new(Counter::default());
    cfg
}

/// Tool cases of `group`: `tool-<group>-*`.
pub fn tool_cases(group: &str) -> Vec<Case> {
    let prefix = format!("tool-{group}-");
    let cases: Vec<Case> = spectra_contract::cases("mcp").into_iter().filter(|c| c.name.starts_with(&prefix)).collect();
    assert!(!cases.is_empty(), "no MCP cases named {prefix}*");
    cases
}

/// The seams a tool case replays on `os`: its env, runner (`calls.json`) and filesystem
/// (`root/`), the recording's clock and UTC; everything else as [`Ctx::system`], so a group
/// replaces the seams its tools read.
pub fn fixture_ctx(case: &Case, os: Kind) -> Ctx {
    Ctx {
        os,
        env: Arc::new(case.env()),
        clock: Arc::new(FakeClock::new(NOW.parse().expect("timestamp"))),
        runner: Arc::new(case.runner()),
        fs: Arc::new(case.fs()),
        tz: jiff::tz::TimeZone::UTC,
        focus: Arc::new(spectra_host::focus::FixedFocus::default()),
        // The recordings hold `ss` and `df` calls: replay them, not this host's sockets.
        kernel: Arc::new(spectra_sys::kernel::NoKernel),
        ..Ctx::system("dev")
    }
}

/// Replays one case's transcript against `registry` and asserts stdout and the exit.
pub fn assert_case(case: &Case, registry: Registry) {
    assert_case_with(case, registry, config());
}

/// [`assert_case`] with the session settings `cfg`.
pub fn assert_case_with(case: &Case, registry: Registry, cfg: Config) {
    let input: Input = case.input();
    let (stdout, exit) = replay(Server::new(registry, cfg), &input.requests);
    case.assert_stdout(&stdout);
    case.assert_exit(exit);
}

/// Whether the server answers `line`: a call, or a batch of calls and responses. A batch holding
/// a notification is never written (the SDK waits on every request of a batch, and a
/// notification never answers).
pub fn expects_reply(line: &str) -> bool {
    let (msgs, batch): (Vec<serde_json::Value>, bool) = match serde_json::from_str::<serde_json::Value>(line) {
        Ok(serde_json::Value::Array(items)) => (items, true),
        Ok(v) => (vec![v], false),
        Err(_) => return false,
    };
    let mut calls = false;
    for m in msgs.iter().filter(|m| m.get("method").is_some()) {
        if m.get("id").is_none_or(serde_json::Value::is_null) {
            if batch {
                return false;
            }
        } else {
            calls = true;
        }
    }
    calls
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

pub fn replay(srv: Server, requests: &[String]) -> (Vec<u8>, i32) {
    replay_silent(srv, requests, &[])
}

/// [`replay`] where the lines in `silent` get no reply although they are calls.
pub fn replay_silent(srv: Server, requests: &[String], silent: &[String]) -> (Vec<u8>, i32) {
    let (r, mut w) = std::io::pipe().expect("pipe");
    let (tx, rx) = mpsc::channel();
    let done = std::thread::spawn(move || srv.run(BufReader::new(r), Lines(tx, Vec::new())));
    let mut out = Vec::new();
    for line in requests {
        if w.write_all(format!("{line}\n").as_bytes()).is_err() {
            break; // an earlier line ended the session
        }
        if !expects_reply(line) || silent.contains(line) {
            continue;
        }
        match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(reply) => out.extend_from_slice(&reply),
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => panic!("no reply to {line}"),
        }
    }
    drop(w);
    let end = done.join().expect("server thread");
    if let Ok(extra) = rx.try_recv() {
        panic!("unexpected output after the transcript: {}", String::from_utf8_lossy(&extra));
    }
    (out, if end.is_err() { 1 } else { 0 })
}

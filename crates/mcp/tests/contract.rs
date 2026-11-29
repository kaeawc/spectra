//! Replays `contract/cases/mcp/`: stdio transcripts recorded from the Go server
//! (`internal/mcp/mcp_contract_test.go`). Each request line goes to a running server and, when
//! it is a call, its reply is read before the next line goes out; every byte the server wrote
//! must match Go's, newline framing included, and so must the exit (1 when the session ended on
//! a transport error).

use std::io::{BufReader, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::value::RawValue;
use spectra_base::clock::FakeClock;
use spectra_base::idgen::IdGen;
use spectra_mcp::{CallCtx, Config, Registry, Server, ToolResult, tool_text};

#[derive(Deserialize)]
struct Input {
    requests: Vec<String>,
}

/// The recording's job ids: 1, 2, ... as 32 hex digits.
#[derive(Default)]
struct Counter(AtomicU64);

impl IdGen for Counter {
    fn next(&self) -> String {
        format!("{:032x}", self.0.fetch_add(1, Ordering::SeqCst) + 1)
    }
}

/// The recording's spawns tool: its process collection blocks until the call is cancelled.
fn blocking_spawns(ctx: &CallCtx, _: Option<&RawValue>) -> ToolResult {
    while !ctx.cancel.wait_timeout(Duration::from_millis(5)) {}
    tool_text(&"cancelled")
}

fn server() -> Server {
    let mut reg = Registry::new();
    reg.register_job("spawns", blocking_spawns, |_| Ok(String::new())).expect("register spawns");
    let mut cfg = Config::new("dev");
    cfg.jobs.clock = Arc::new(FakeClock::new("2026-11-20T12:00:00Z".parse().expect("timestamp")));
    cfg.jobs.ids = Arc::new(Counter::default());
    Server::new(reg, cfg)
}

/// Whether the server answers `line`: a call, or a batch holding one.
fn expects_reply(line: &str) -> bool {
    let msgs: Vec<serde_json::Value> = match serde_json::from_str::<serde_json::Value>(line) {
        Ok(serde_json::Value::Array(items)) => items,
        Ok(v) => vec![v],
        Err(_) => return false,
    };
    msgs.iter().any(|m| m.get("method").is_some() && m.get("id").is_some_and(|id| !id.is_null()))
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

fn replay(requests: &[String]) -> (Vec<u8>, i32) {
    let (r, mut w) = std::io::pipe().expect("pipe");
    let (tx, rx) = mpsc::channel();
    let srv = server();
    let done = std::thread::spawn(move || srv.run(BufReader::new(r), Lines(tx, Vec::new())));
    let mut out = Vec::new();
    for line in requests {
        if w.write_all(format!("{line}\n").as_bytes()).is_err() {
            break; // an earlier line ended the session
        }
        if !expects_reply(line) {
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

#[test]
fn mcp_cases_match_go() {
    let cases = spectra_contract::cases("mcp");
    assert!(cases.len() >= 20, "expected the recorded MCP transcripts, found {}", cases.len());
    for case in cases {
        let input: Input = case.input();
        let (stdout, exit) = replay(&input.requests);
        case.assert_stdout(&stdout);
        assert_eq!(exit, case.expected_exit(), "{}: exit", case.name);
    }
}

#[test]
fn tools_list_is_gos_bytes() {
    let case = spectra_contract::cases("mcp").into_iter().find(|c| c.name == "tools-list").expect("tools-list case");
    let want = case.expected_stdout();
    let input: Input = case.input();
    let (got, _) = replay(&input.requests);
    let last = |b: &[u8]| b.split(|&c| c == b'\n').rfind(|l| !l.is_empty()).map(<[u8]>::to_vec).unwrap_or_default();
    let line = last(&got);
    assert_eq!(line, last(&want), "tools/list differs from Go's");
    let tools: serde_json::Value = serde_json::from_slice(&line).expect("json");
    assert_eq!(tools["result"]["tools"].as_array().map(Vec::len), Some(36), "Go's tools/list has 36 tools");
}

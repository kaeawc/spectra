//! Replays the `session-*` cases of `contract/cases/mcp/` (`internal/mcp/contract_session_test.go`):
//! how the server frames and routes requests rather than what a tool answers. Batches that hold a
//! notification are never answered and the ids they wait on are remembered, and a call whose
//! params carry the 2026-07-28 protocol version in `_meta` runs without `initialize`.

mod common;

use std::time::Duration;

use common::{Input, config};
use spectra_mcp::{Registry, Server};

#[test]
fn session_cases_match_go() {
    let cases: Vec<_> = spectra_contract::cases("mcp").into_iter().filter(|c| c.name.starts_with("session-")).collect();
    assert!(cases.len() >= 10, "expected the recorded session transcripts, found {}", cases.len());
    for case in cases {
        let input: Input = case.input();
        let host = input.host.clone().unwrap_or_default();
        let mut cfg = config();
        if let Some(ms) = host.get("eof_wait_ms").and_then(serde_json::Value::as_u64) {
            cfg.eof_wait = Duration::from_millis(ms);
        }
        let silent: Vec<String> = host
            .get("silent")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().filter_map(|l| l.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        let (stdout, exit) = common::replay_silent(Server::new(Registry::new(), cfg), &input.requests, &silent);
        case.assert_stdout(&stdout);
        assert_eq!(exit, case.expected_exit(), "{}: exit", case.name);
    }
}

//! Replays the protocol cases of `contract/cases/mcp/`: stdio transcripts recorded from the Go
//! server (`internal/mcp/mcp_contract_test.go`). Each request line goes to a running server and,
//! when it is a call, its reply is read before the next line goes out; every byte the server
//! wrote must match Go's, newline framing included, and so must the exit (1 when the session
//! ended on a transport error). Cases named `tool-*` belong to `tests/tools_*.rs` and `session-*` to `tests/session.rs`; the resource, prompt, completion and
//! subscription cases to `tests/proto.rs`.

mod common;

use std::time::Duration;

use common::{Input, config, replay};
use serde_json::value::RawValue;
use spectra_mcp::{CallCtx, Registry, Server, ToolResult, tool_text};

/// The recording's spawns tool: its process collection blocks until the call is cancelled.
fn blocking_spawns(ctx: &CallCtx, _: Option<&RawValue>) -> ToolResult {
    while !ctx.cancel.wait_timeout(Duration::from_millis(5)) {}
    tool_text(&"cancelled")
}

fn server() -> Server {
    let mut reg = Registry::new();
    reg.register_job("spawns", blocking_spawns, |_| Ok(String::new())).expect("register spawns");
    Server::new(reg, config())
}

/// The cases of resources, prompts, completions and subscriptions replay in `tests/proto.rs`.
fn is_proto(name: &str) -> bool {
    ["resources-", "prompts-", "completion-", "subscribe-", "listen-"].iter().any(|p| name.starts_with(p))
}

#[test]
fn mcp_cases_match_go() {
    let cases = spectra_contract::cases("mcp");
    assert!(cases.len() >= 20, "expected the recorded MCP transcripts, found {}", cases.len());
    for case in cases.into_iter().filter(|c| !c.name.starts_with("tool-") && !c.name.starts_with("session-") && !is_proto(&c.name)) {
        let input: Input = case.input();
        let (stdout, exit) = replay(server(), &input.requests);
        case.assert_stdout(&stdout);
        case.assert_exit(exit);
    }
}

#[test]
fn tools_list_is_gos_bytes() {
    let case = spectra_contract::cases("mcp").into_iter().find(|c| c.name == "tools-list").expect("tools-list case");
    let input: Input = case.input();
    let (got, _) = replay(server(), &input.requests);
    case.assert_stdout(&got);
    let line = got.split(|&c| c == b'\n').rfind(|l| !l.is_empty()).map(<[u8]>::to_vec).unwrap_or_default();
    let tools: serde_json::Value = serde_json::from_slice(&line).expect("json");
    let names: Vec<&str> =
        tools["result"]["tools"].as_array().expect("tools").iter().map(|t| t["name"].as_str().unwrap_or_default()).collect();
    assert_eq!(names, spectra_mcp::surface::tool_names(), "the golden lists every schemas/*.json tool, in order");
}

/// The tools of the last line of `stdout` that lists tools.
fn listed_tools(stdout: &[u8]) -> Vec<serde_json::Value> {
    let line = stdout.split(|&c| c == b'\n').rfind(|l| !l.is_empty()).map(<[u8]>::to_vec).unwrap_or_default();
    let reply: serde_json::Value = serde_json::from_slice(&line).expect("json");
    reply["result"]["tools"].as_array().expect("tools").clone()
}

// #1028: off macOS, `tools/list` leaves out the tools that can only refuse there, and lists every
// other one exactly as the golden does.
#[test]
fn tools_list_on_linux_leaves_out_macos_only_tools() {
    let case = spectra_contract::cases("mcp").into_iter().find(|c| c.name == "tools-list").expect("tools-list case");
    let input: Input = case.input();
    let mut cfg = config();
    cfg.os = spectra_base::hostos::Kind::Linux;
    let (got, exit) = replay(Server::new(Registry::new(), cfg), &input.requests);
    assert_eq!(exit, 0);
    let golden = listed_tools(&case.expected_stdout());
    let want: Vec<&serde_json::Value> =
        golden.iter().filter(|t| !["inspect_app", "timemachine", "updates"].contains(&t["name"].as_str().unwrap_or_default())).collect();
    assert_eq!(want.len(), golden.len() - 3, "the golden lists the three macOS-only tools");
    let got = listed_tools(&got);
    assert_eq!(got.iter().collect::<Vec<_>>(), want);
}

//! What the server advertises: the tools, the capabilities and the protocol revisions.
//!
//! The tool definitions are Go's `tools/list` bytes, checked in as `tools.json` (the `tools`
//! array, indented; the Go contract recorder in `internal/mcp` rewrites it with
//! `-contract-update` and fails when it drifts). Generating them here instead (schemars, or
//! structs mirroring `jsonschema-go`) would have to reproduce go-sdk's field order, its sorted
//! schema maps and Go's string escaping byte for byte; serving Go's own bytes keeps
//! `tools/list` identical by construction, and the contract cases prove it.

use std::sync::OnceLock;

use serde::Deserialize;
use serde_json::value::RawValue;

const TOOLS_JSON: &str = include_str!("tools.json");

/// The tools that run in the background under `job_start`, sorted (Go's `jobToolNames`).
pub const JOB_WRAPPED_TOOLS: [&str; 9] = ["diagnose", "idle", "jvm", "load", "orphans", "process", "snapshot", "spawns", "triage"];

/// The job tools themselves, which answer from the job store.
pub const JOB_TOOLS: [&str; 5] = ["job_cancel", "job_list", "job_result", "job_start", "job_status"];

/// The revisions `initialize` accepts as asked, newest first. Anything else, 2026-07-28 (which
/// has no `initialize`) included, gets the newest.
pub const PROTOCOL_VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// The capabilities Go advertises: tools, resources with subscriptions, prompts and
/// completions, without logging.
pub const CAPABILITIES: &str = r#"{"completions":{},"prompts":{},"resources":{"subscribe":true},"tools":{}}"#;

struct Surface {
    tools: Box<RawValue>,
    names: Vec<String>,
}

#[derive(Deserialize)]
struct NamedTool {
    name: String,
}

fn surface() -> &'static Surface {
    static SURFACE: OnceLock<Surface> = OnceLock::new();
    SURFACE.get_or_init(|| {
        let tools: Box<RawValue> = serde_json::from_str(TOOLS_JSON).expect("tools.json is valid JSON");
        let named: Vec<NamedTool> = serde_json::from_str(TOOLS_JSON).expect("tools.json lists named tools");
        Surface { tools, names: named.into_iter().map(|t| t.name).collect() }
    })
}

/// The `tools` array exactly as Go lists it (compacted when written).
pub fn tools() -> &'static RawValue {
    &surface().tools
}

/// Every tool name, in `tools/list` order.
pub fn tool_names() -> &'static [String] {
    &surface().names
}

pub fn is_tool(name: &str) -> bool {
    tool_names().iter().any(|n| n == name)
}

pub fn is_job_tool(name: &str) -> bool {
    JOB_TOOLS.contains(&name)
}

/// The revision `initialize` answers with (go-sdk's `negotiatedVersion`).
pub fn negotiate(requested: &str) -> &'static str {
    PROTOCOL_VERSIONS.iter().find(|v| **v == requested).copied().unwrap_or(PROTOCOL_VERSIONS[0])
}

//! What the server advertises: the tools, the capabilities and the protocol revisions.
//!
//! The tool definitions are Go's `tools/list` bytes, checked in one tool per file as
//! `schemas/<name>.json` (indented; `tools/list` compacts them) and joined in [`SCHEMAS`] order
//! into the `tools` array. Generating them here instead (schemars, or structs mirroring
//! `jsonschema-go`) would have to reproduce go-sdk's field order, its sorted schema maps and
//! Go's string escaping byte for byte; serving Go's own bytes keeps `tools/list` identical by
//! construction, and the contract cases prove it (`mcp/tools-list` is the one golden of the
//! whole surface; the other cases that list tools refer to it).
//!
//! A new tool adds its schema file and one line to [`SCHEMAS`], sorted by name.

use std::sync::OnceLock;

use serde::Deserialize;
use serde_json::value::RawValue;

/// Every tool's definition, one file per tool, sorted by name: the `tools/list` order.
const SCHEMAS: [&str; 36] = [
    include_str!("../schemas/alerts.json"),
    include_str!("../schemas/cache.json"),
    include_str!("../schemas/core.json"),
    include_str!("../schemas/db.json"),
    include_str!("../schemas/devices.json"),
    include_str!("../schemas/diagnose.json"),
    include_str!("../schemas/host_health.json"),
    include_str!("../schemas/idle.json"),
    include_str!("../schemas/inspect_app.json"),
    include_str!("../schemas/issues.json"),
    include_str!("../schemas/job_cancel.json"),
    include_str!("../schemas/job_list.json"),
    include_str!("../schemas/job_result.json"),
    include_str!("../schemas/job_start.json"),
    include_str!("../schemas/job_status.json"),
    include_str!("../schemas/jvm.json"),
    include_str!("../schemas/lineage.json"),
    include_str!("../schemas/load.json"),
    include_str!("../schemas/logs.json"),
    include_str!("../schemas/memory.json"),
    include_str!("../schemas/metrics.json"),
    include_str!("../schemas/network.json"),
    include_str!("../schemas/orphans.json"),
    include_str!("../schemas/owner.json"),
    include_str!("../schemas/playbook.json"),
    include_str!("../schemas/power.json"),
    include_str!("../schemas/process.json"),
    include_str!("../schemas/services.json"),
    include_str!("../schemas/snapshot.json"),
    include_str!("../schemas/spawns.json"),
    include_str!("../schemas/storage.json"),
    include_str!("../schemas/system.json"),
    include_str!("../schemas/timemachine.json"),
    include_str!("../schemas/toolchain.json"),
    include_str!("../schemas/triage.json"),
    include_str!("../schemas/updates.json"),
];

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
        let array = format!("[{}]", SCHEMAS.map(str::trim_end).join(","));
        let tools: Box<RawValue> = serde_json::from_str(&array).expect("schemas/*.json are valid JSON");
        let named: Vec<NamedTool> = serde_json::from_str(&array).expect("schemas/*.json are named tools");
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

#[cfg(test)]
mod tests {
    use spectra_base::fs::{Fs, OsFs};

    use super::*;

    #[test]
    fn schemas_are_one_file_per_tool_sorted_by_name() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas");
        let mut files: Vec<String> = OsFs.read_dir(&dir).expect("schemas dir").into_iter().map(|e| e.name).collect();
        files.sort();
        let want: Vec<String> = tool_names().iter().map(|n| format!("{n}.json")).collect();
        assert_eq!(files, want, "each schemas/<name>.json is listed in SCHEMAS, in name order");
        let mut sorted = tool_names().to_vec();
        sorted.dedup();
        assert_eq!(sorted, tool_names(), "tool names are unique");
    }
}

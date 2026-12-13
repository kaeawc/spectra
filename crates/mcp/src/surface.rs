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
//! A new tool adds its schema file and nothing else here: `build.rs` lists `schemas/*.json` into
//! [`SCHEMAS`], sorted by file name.
//!
//! Off macOS, `tools/list` leaves out the tools that only answer there ([`DARWIN_ONLY_TOOLS`]):
//! a client is never offered a tool that can only refuse (#1028). Calling one still answers the
//! structured unsupported report.

use std::sync::OnceLock;

use serde::Deserialize;
use serde_json::value::RawValue;
use spectra_base::hostos::Kind;
use spectra_cli::command::Command;

include!(concat!(env!("OUT_DIR"), "/schemas.rs"));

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

/// The tools that stand for a CLI command, sorted by tool, one per line: each is listed off macOS
/// only while its command runs there, so it follows the command's descriptor (a Linux backend that
/// drops the command's macOS-only gate lists the tool too).
pub const DARWIN_ONLY_TOOLS: &[(&str, &Command)] = &[
    ("inspect_app", &spectra_cli::inspect::COMMAND),
    ("timemachine", &spectra_cli::timemachine::COMMAND),
    ("updates", &spectra_cli::updates::COMMAND),
];

struct Surface {
    tools: Box<RawValue>,
    names: Vec<String>,
    /// The `tools` array and names off macOS.
    portable: Box<RawValue>,
    portable_names: Vec<String>,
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
        let names: Vec<String> = named.into_iter().map(|t| t.name).collect();
        let (portable_schemas, portable_names): (Vec<&str>, Vec<String>) =
            SCHEMAS.iter().zip(&names).filter(|(_, n)| !darwin_only(n)).map(|(s, n)| (s.trim_end(), n.clone())).unzip();
        let portable = serde_json::from_str(&format!("[{}]", portable_schemas.join(","))).expect("schemas/*.json are valid JSON");
        Surface { tools, names, portable, portable_names }
    })
}

/// Whether `tool` answers only on macOS: its command has a macOS-only gate.
pub fn darwin_only(tool: &str) -> bool {
    DARWIN_ONLY_TOOLS.iter().any(|(t, cmd)| *t == tool && cmd.darwin_gate().is_some())
}

/// The `tools` array exactly as Go lists it (compacted when written): every tool, as on macOS.
pub fn tools() -> &'static RawValue {
    &surface().tools
}

/// The `tools` array a server on `os` lists: off macOS, without the [`darwin_only`] tools.
pub fn tools_for(os: Kind) -> &'static RawValue {
    if os.resolve() == Kind::Darwin { &surface().tools } else { &surface().portable }
}

/// Every tool name, in `tools/list` order.
pub fn tool_names() -> &'static [String] {
    &surface().names
}

/// The tool names [`tools_for`] lists on `os`, in order.
pub fn tool_names_for(os: Kind) -> &'static [String] {
    if os.resolve() == Kind::Darwin { &surface().names } else { &surface().portable_names }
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
        assert_eq!(files, want, "each schemas/<name>.json defines the tool <name>");
        let mut sorted = tool_names().to_vec();
        sorted.dedup();
        assert_eq!(sorted, tool_names(), "tool names are unique");
    }

    #[test]
    fn darwin_only_tools_are_sorted_listed_and_gated() {
        let tools: Vec<&str> = DARWIN_ONLY_TOOLS.iter().map(|(t, _)| *t).collect();
        let mut sorted = tools.clone();
        sorted.sort_unstable();
        assert_eq!(tools, sorted, "DARWIN_ONLY_TOOLS is sorted by tool");
        for (tool, cmd) in DARWIN_ONLY_TOOLS {
            assert!(is_tool(tool), "{tool} is not in schemas/*.json");
            assert!(cmd.darwin_gate().is_some(), "{tool}: `spectra {}` runs off macOS; drop it from DARWIN_ONLY_TOOLS", cmd.name);
        }
    }

    #[test]
    fn linux_lists_every_tool_but_the_macos_only_ones() {
        assert_eq!(tool_names_for(Kind::Darwin), tool_names());
        let linux = tool_names_for(Kind::Linux);
        let want: Vec<&String> = tool_names().iter().filter(|n| !["inspect_app", "timemachine", "updates"].contains(&n.as_str())).collect();
        assert_eq!(linux.iter().collect::<Vec<_>>(), want);
        let listed: Vec<serde_json::Value> = serde_json::from_str(tools_for(Kind::Linux).get()).expect("json");
        let names: Vec<&str> = listed.iter().map(|t| t["name"].as_str().expect("name")).collect();
        assert_eq!(names, linux.iter().map(String::as_str).collect::<Vec<_>>());
        // The schemas are Go's bytes: filtering keeps each one as it is.
        for (schema, name) in SCHEMAS.iter().zip(tool_names()) {
            if !darwin_only(name) {
                assert!(tools_for(Kind::Linux).get().contains(schema.trim_end()), "{name} changed when filtered");
            }
        }
    }
}

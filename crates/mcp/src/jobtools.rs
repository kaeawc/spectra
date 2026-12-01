//! The job tools (Go's `jobTool`): `job_start`, `job_status`, `job_result`, `job_cancel` and
//! `job_list`. They answer from the store without the call slot, so they work while a direct
//! call or a job runs.

use std::sync::Arc;

use serde_json::value::RawValue;

use crate::ctx::Cancel;
use crate::godecode::{Field, FieldType, decode_args};
use crate::jobs::{JobRecord, JobStore, Owner};
use crate::registry::{Registry, not_ported};
use crate::result::{ToolResult, tool_error, tool_text};
use crate::surface::JOB_WRAPPED_TOOLS;
use crate::wire::quote;

const START_FIELDS: [Field; 2] = [Field { name: "tool", ty: FieldType::String }, Field { name: "arguments", ty: FieldType::Raw }];
const START_TYPE: &str = r#"struct { Tool string "json:\"tool\""; Arguments json.RawMessage "json:\"arguments\"" }"#;
const ID_FIELDS: [Field; 1] = [Field { name: "job_id", ty: FieldType::String }];
const ID_TYPE: &str = r#"struct { JobID string "json:\"job_id\"" }"#;

/// Whether a job tool is read-only: only reads give way to a request cancelled meanwhile; a
/// started or cancelled job is a state change the caller must learn about.
pub fn read_only(name: &str) -> bool {
    matches!(name, "job_status" | "job_result" | "job_list")
}

/// Runs job tool `name` for `owner`.
pub fn call(store: &Arc<JobStore>, registry: &Registry, request: &Cancel, owner: Owner, name: &str, raw: Option<&RawValue>) -> ToolResult {
    match name {
        "job_start" => start(store, registry, request, owner, raw),
        "job_list" => tool_text(&store.list(owner)),
        _ => {
            let p = match decode_args(raw, &ID_FIELDS, ID_TYPE) {
                Ok(p) => p,
                Err(e) => return tool_error(e),
            };
            let id = p.string("job_id");
            if id.is_empty() {
                return tool_error("job_id is required");
            }
            match name {
                "job_status" => record_result(store.status(owner, &id)),
                "job_cancel" => record_result(store.cancel(owner, &id)),
                "job_result" => store.result(owner, &id).unwrap_or_else(tool_error),
                _ => tool_error(format!("unknown job tool: {name}")),
            }
        }
    }
}

fn record_result(r: Result<JobRecord, String>) -> ToolResult {
    match r {
        Ok(rec) => tool_text(&rec),
        Err(e) => tool_error(e),
    }
}

fn start(store: &Arc<JobStore>, registry: &Registry, request: &Cancel, owner: Owner, raw: Option<&RawValue>) -> ToolResult {
    let p = match decode_args(raw, &START_FIELDS, START_TYPE) {
        Ok(p) => p,
        Err(e) => return tool_error(e),
    };
    let tool = p.string("tool");
    if !JOB_WRAPPED_TOOLS.contains(&tool.as_str()) {
        return tool_error(format!("job_start: tool must be one of {}, got {}", JOB_WRAPPED_TOOLS.join(", "), quote(&tool)));
    }
    let args = p.raw("arguments");
    if let Some(a) = args {
        let text = a.get();
        if text != "null" && !text.trim_start().starts_with('{') {
            return tool_error("job_start: arguments must be an object");
        }
    }
    let Some((handler, validate)) = registry.job(&tool) else {
        return not_ported(&tool);
    };
    let op = match validate(args) {
        Ok(op) => op,
        Err(res) => return res,
    };
    match store.start(request, owner, &tool, &op, args.map(ToOwned::to_owned), handler) {
        Ok(rec) => tool_text(&rec),
        Err(e) => tool_error(format!("job_start: {e}")),
    }
}

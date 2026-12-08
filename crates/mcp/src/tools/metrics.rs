//! The `metrics` tool (Go's `toolMetrics`): the 1-minute process and app-churn aggregates the
//! daemon stored in the local database.

use serde::Serialize;
use serde_json::value::RawValue;

use crate::args::{Arg, Ty, decode_args};
use crate::ctx::CallCtx;
use crate::registry::Registry;
use crate::result::{ToolResult, tool_error};
use crate::tools::Deps;

const ARGS: &[Arg] = &[
    Arg::new("operation", "Operation", Ty::Str),
    Arg::new("pid", "PID", Ty::Int),
    Arg::new("app_path", "AppPath", Ty::Str),
    Arg::new("limit", "Limit", Ty::Int),
];

/// Go's default row cap.
const DEFAULT_LIMIT: i64 = 60;

/// Registers this module's tool.
pub fn register(reg: &mut Registry, deps: &Deps) {
    let d = deps.clone();
    let _ = reg.register("metrics", move |ctx, raw| tool(&d.bind(ctx), ctx, raw));
}

/// A Go slice that is nil when empty: `null` where `[]` would be.
fn nil_if_empty<T>(rows: Vec<T>) -> Option<Vec<T>> {
    (!rows.is_empty()).then_some(rows)
}

fn found<T: Serialize>(deps: &Deps, what: &str, rows: Vec<T>) -> ToolResult {
    deps.envelope(format!("found {} stored {what} row(s)", rows.len()), Some(nil_if_empty(rows)))
}

fn tool(deps: &Deps, _: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode_args(raw, ARGS) {
        Ok(a) => a,
        Err(e) => return tool_error(e),
    };
    let limit = if a.int("limit") > 0 { a.int("limit") } else { DEFAULT_LIMIT };
    let db = match spectra_cli::snapshot::open_db(&deps.cli) {
        Ok(db) => db,
        Err(e) => return tool_error(e.to_string()),
    };
    match a.string("operation").as_str() {
        "process" | "" => {
            let rows = if a.int("pid") > 0 { db.get_process_metrics(a.int("pid"), limit) } else { db.get_all_process_metrics(limit) };
            match rows {
                Ok(rows) => found(deps, "process-metric", rows),
                Err(e) => tool_error(e.to_string()),
            }
        }
        "churn" => {
            let path = a.string("app_path");
            let rows = if path.is_empty() { db.get_all_app_churn(limit) } else { db.get_app_churn(&path, limit) };
            match rows {
                Ok(rows) => found(deps, "app-churn", rows),
                Err(e) => tool_error(e.to_string()),
            }
        }
        other => tool_error(format!("unknown metrics operation: {other}")),
    }
}

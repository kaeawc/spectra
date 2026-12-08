//! The `issues` tool (Go's `toolIssues`): the issues the rules engine filed in the local
//! database, and the engine itself (`check`).

use serde::Serialize;
use serde_json::value::RawValue;
use spectra_rules::issues::Service;
use spectra_store::store::{AppliedFixInput, IssueStatus};

use super::rules::{self, envelope, evaluate, persist, summarize_findings};
use super::store::open_store;
use crate::args::{Arg, Args, Ty, decode_named_args};
use crate::ctx::CallCtx;
use crate::registry::Registry;
use crate::result::{ToolResult, tool_error};
use crate::tools::{Deps, failed};

/// Go's `issuesParams`, a named struct, which shows in its decode errors.
const PARAMS: &str = "issuesParams";

const ARGS: &[Arg] = &[
    Arg::new("operation", "Operation", Ty::Str),
    Arg::new("snapshot_id", "SnapshotID", Ty::Str),
    Arg::new("machine_uuid", "MachineUUID", Ty::Str),
    Arg::new("status", "Status", Ty::Str),
    Arg::new("id", "ID", Ty::Str),
    Arg::new("issue_id", "IssueID", Ty::Str),
    Arg::new("applied_by", "AppliedBy", Ty::Str),
    Arg::new("command", "Command", Ty::Str),
    Arg::new("output", "Output", Ty::Str),
    Arg::new("exit_code", "ExitCode", Ty::Int),
];

/// Registers this module's tool.
pub fn register(reg: &mut Registry, deps: &Deps) {
    let d = deps.clone();
    let _ = reg.register("issues", move |ctx, raw| tool(&d.bind(ctx), ctx, raw));
}

/// A Go slice that is nil when empty: `null` where `[]` would be.
fn nil_if_empty<T>(rows: Vec<T>) -> Option<Vec<T>> {
    (!rows.is_empty()).then_some(rows)
}

fn tool(deps: &Deps, ctx: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode_named_args(raw, PARAMS, ARGS) {
        Ok(a) => a,
        Err(e) => return tool_error(e),
    };
    // Go opens the database before it reads the operation, so a host with no home answers that
    // for every operation.
    let db = match open_store(deps) {
        Ok(db) => db,
        Err(e) => return tool_error(e),
    };
    let op = a.string("operation");
    match op.as_str() {
        "check" | "" => check(deps, ctx, &db, &a),
        "list" => list(deps, &db, &a),
        "acknowledge" | "dismiss" => update_status(deps, &db, &a, &op),
        "record_fix" => record_fix(deps, &db, &a),
        "fix_history" => fix_history(deps, &db, &a),
        other => tool_error(format!("unknown issues operation: {other}")),
    }
}

/// What `check` filed: the snapshot it evaluated and the issues it touched.
#[derive(Serialize)]
struct Checked {
    ids: Option<Vec<String>>,
    snapshot_id: String,
}

fn check(deps: &Deps, ctx: &CallCtx, db: &spectra_store::store::Db, a: &Args) -> ToolResult {
    let rules::Evaluated { snap, findings } = match evaluate(deps, ctx, &a.string("snapshot_id"), "", &[]) {
        Ok(e) => e,
        Err(e) => return failed(e),
    };
    if ctx.is_cancelled() {
        return tool_error("issues check cancelled before findings were persisted");
    }
    let ids = match persist(db, &snap, &findings) {
        Ok(ids) => ids,
        Err(e) => return tool_error(e),
    };
    let summary = format!("persisted {} issue(s)", ids.len());
    let raw = Checked { ids: nil_if_empty(ids), snapshot_id: snap.id };
    envelope(deps, summary, summarize_findings(&findings, 10), Vec::new(), Some(raw))
}

fn list(deps: &Deps, db: &spectra_store::store::Db, a: &Args) -> ToolResult {
    let machine = a.string("machine_uuid");
    if machine.is_empty() {
        return tool_error("issues list requires machine_uuid");
    }
    match db.list_issues(&machine, &a.string("status")) {
        Ok(rows) => envelope(deps, format!("found {} issue(s)", rows.len()), Vec::new(), Vec::new(), Some(nil_if_empty(rows))),
        Err(e) => tool_error(e.to_string()),
    }
}

fn update_status(deps: &Deps, db: &spectra_store::store::Db, a: &Args, op: &str) -> ToolResult {
    let id = a.string("id");
    if id.is_empty() {
        return tool_error(format!("issues {op} requires id"));
    }
    let status = if op == "dismiss" { IssueStatus::Dismissed } else { IssueStatus::Acknowledged };
    match Service::new(db).update(&id, status) {
        Ok(()) => envelope(deps, format!("set issue {id} to {}", status.as_str()), Vec::new(), Vec::new(), None::<()>),
        Err(e) => tool_error(e.to_string()),
    }
}

/// What `record_fix` filed: the new fix record's id.
#[derive(Serialize)]
struct Recorded {
    id: String,
}

fn record_fix(deps: &Deps, db: &spectra_store::store::Db, a: &Args) -> ToolResult {
    let issue_id = a.string("issue_id");
    if issue_id.is_empty() {
        return tool_error("issues record_fix requires issue_id");
    }
    let fix = AppliedFixInput {
        issue_id,
        applied_by: a.string("applied_by"),
        command: a.string("command"),
        output: a.string("output"),
        exit_code: a.int("exit_code"),
    };
    match Service::new(db).record_fix(&fix) {
        Ok(id) => envelope(deps, "recorded applied fix".to_string(), Vec::new(), Vec::new(), Some(Recorded { id })),
        Err(e) => tool_error(e.to_string()),
    }
}

fn fix_history(deps: &Deps, db: &spectra_store::store::Db, a: &Args) -> ToolResult {
    let issue_id = a.string("issue_id");
    if issue_id.is_empty() {
        return tool_error("issues fix_history requires issue_id");
    }
    match Service::new(db).fix_history(&issue_id) {
        Ok(rows) => envelope(deps, format!("found {} fix attempt(s)", rows.len()), Vec::new(), Vec::new(), Some(nil_if_empty(rows))),
        Err(e) => tool_error(e.to_string()),
    }
}

//! The `diagnose` tool (Go's `toolDiagnose` and `validateDiagnoseArgs`): the rules catalog
//! against a stored or live snapshot, optionally filed as issues.

use serde_json::value::RawValue;

use super::rules::{envelope, evaluate, persist, summarize_findings};
use super::store::open_store;
use crate::args::{Arg, Args, Ty, decode_args};
use crate::ctx::CallCtx;
use crate::registry::Registry;
use crate::result::{ToolResult, tool_error};
use crate::tools::{Deps, failed};

/// Go's anonymous argument struct, field for field.
const ARGS: &[Arg] = &[
    Arg::new("snapshot_id", "SnapshotID", Ty::Str),
    Arg::new("rules_config", "RulesConfig", Ty::Str),
    Arg::new("persist", "Persist", Ty::Bool),
    Arg::new("include_raw", "IncludeRaw", Ty::Bool),
    Arg::new("thread_dump_pids", "ThreadDumpPIDs", Ty::Ints),
];

/// Registers this module's tool, which `job_start` wraps.
pub fn register(reg: &mut Registry, deps: &Deps) {
    let d = deps.clone();
    let _ = reg.register_job("diagnose", move |ctx, raw| tool(&d.bind(ctx), ctx, raw), validate);
}

/// Go's `validateDiagnoseArgs`: thread dumps describe the live process, so they cannot go with a
/// stored snapshot. A single-purpose tool runs no operation.
fn validate(raw: Option<&RawValue>) -> Result<String, ToolResult> {
    let a = decode_args(raw, ARGS).map_err(tool_error)?;
    live_only(&a).map_err(tool_error)?;
    Ok(String::new())
}

fn live_only(a: &Args) -> Result<(), &'static str> {
    if !a.string("snapshot_id").is_empty() && !a.ints("thread_dump_pids").is_empty() {
        return Err("thread_dump_pids requires a live snapshot; omit snapshot_id");
    }
    Ok(())
}

fn tool(deps: &Deps, ctx: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode_args(raw, ARGS) {
        Ok(a) => a,
        Err(e) => return tool_error(e),
    };
    if let Err(e) = live_only(&a) {
        return tool_error(e);
    }
    let found = match evaluate(deps, ctx, &a.string("snapshot_id"), &a.string("rules_config"), &a.ints("thread_dump_pids")) {
        Ok(f) => f,
        Err(e) => return failed(e),
    };
    let mut evidence = summarize_findings(&found.findings, 10);
    let mut next = vec!["Use issues operation=check to persist these findings if they should be tracked.".to_string()];
    if a.bool("persist") {
        if ctx.is_cancelled() {
            return tool_error("diagnose cancelled before findings were persisted");
        }
        ctx.step("persisting findings");
        let ids = match open_store(deps).and_then(|db| persist(&db, &found.snap, &found.findings)) {
            Ok(ids) => ids,
            Err(e) => return tool_error(e),
        };
        evidence.push(format!("persisted {} issue(s)", ids.len()));
        next = vec!["Use issues operation=list with this machine_uuid to inspect persisted issue lifecycle.".to_string()];
    }
    let summary = format!("{} finding(s)", found.findings.len());
    // A nil slice of findings is `null`, not `[]`.
    let raw = a.bool("include_raw").then(|| (!found.findings.is_empty()).then_some(found.findings));
    envelope(deps, summary, evidence, next, raw)
}

//! `system`: kernel resource limits, saturation and top holders (Go's `toolSystem`).

use serde_json::value::RawValue;
use spectra_host::process::{self, CollectOptions};
use spectra_host::syslimits::{self, Options};

use crate::args::{Arg, Ty};
use crate::result::{ToolResult, tool_error, tool_text};
use crate::tools::host::decode;
use crate::tools::{Deps, Envelope};

const ARGS: &[Arg] = &[Arg::new("operation", "Operation", Ty::Str), Arg::new("limit", "Limit", Ty::Int)];

pub(super) fn system(deps: &Deps, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode(raw, ARGS) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let operation = a.string("operation");
    match operation.as_str() {
        "limits" | "" => limits(deps),
        "top" => top(deps, a.int("limit")),
        _ => tool_error(format!("unknown system operation: {operation}")),
    }
}

fn limits(deps: &Deps) -> ToolResult {
    let cli = &deps.cli;
    let limits = syslimits::collect(&Options {
        runner: cli.runner.as_ref(),
        clock: cli.clock.as_ref(),
        uid: cli.system.uid(),
        os: cli.os,
        fs: cli.fs.as_ref(),
        nproc_limit: cli.system.nproc_limit(),
    });
    tool_text(&Envelope {
        summary: "collected system resource limits and saturation".to_string(),
        evidence: Vec::new(),
        next_actions: vec!["Use system operation=top to see which processes hold saturated resources.".to_string()],
        raw: Some(&limits),
        timestamp: deps.now(),
    })
}

/// Go's `CollectTopHolders`: a deep process table ranked by what each holds.
fn top(deps: &Deps, limit: i64) -> ToolResult {
    let limit = if limit <= 0 { 10 } else { limit };
    let cli = &deps.cli;
    let seams = cli.process_seams(deps.os());
    let procs = process::collect_all(&seams, &CollectOptions { deep: true, ..CollectOptions::default() });
    let holders = syslimits::top_holders_of(&procs, usize::try_from(limit).unwrap_or(usize::MAX), cli.system.uid());
    deps.envelope(format!("collected top resource holders (limit {limit})"), Some(&holders))
}

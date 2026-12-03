//! `cache`: the local blob cache's stats, or clearing a kind (Go's `toolCache`).

use serde::Serialize;
use serde_json::value::RawValue;
use spectra_cli::cache::{Options, Report};

use crate::args::{Arg, Ty};
use crate::result::{ToolResult, tool_error};
use crate::tools::Deps;
use crate::tools::host::decode;

const ARGS: &[Arg] = &[Arg::new("operation", "Operation", Ty::Str), Arg::new("kind", "Kind", Ty::Str)];

/// `map[string]interface{}{"kinds": names, "stats": stats}`: keys sorted, as Go's map is.
#[derive(Serialize)]
struct Stats<'a, S: Serialize> {
    kinds: Vec<&'a str>,
    stats: &'a [S],
}

pub(super) fn cache(deps: &Deps, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode(raw, ARGS) {
        Ok(a) => a,
        Err(e) => return e,
    };
    // Go resolves the cache root before it looks at the operation.
    if let Err(e) = spectra_cli::cache::open(&deps.cli) {
        return tool_error(e);
    }
    let operation = a.string("operation");
    match operation.as_str() {
        "stats" | "" => stats(deps),
        "clear" => clear(deps, a.string("kind")),
        _ => tool_error(format!("unknown cache operation: {operation}")),
    }
}

fn stats(deps: &Deps) -> ToolResult {
    let stats = match spectra_cli::cache::collect(&deps.cli, &Options::Stats) {
        Ok(Report::Stats(s)) => s,
        Ok(_) => Vec::new(),
        Err(e) => return tool_error(e.to_string()),
    };
    let kinds = stats.iter().map(|s| s.kind.as_str()).collect();
    deps.envelope(format!("collected stats for {} cache kind(s)", stats.len()), Some(&Stats { kinds, stats: &stats }))
}

fn clear(deps: &Deps, kind: String) -> ToolResult {
    if let Err(e) = spectra_cli::cache::collect(&deps.cli, &Options::Clear { kind: kind.clone() }) {
        return tool_error(e.to_string());
    }
    let target = if kind.is_empty() { "all kinds" } else { kind.as_str() };
    deps.envelope::<()>(format!("cleared cache: {target}"), None)
}

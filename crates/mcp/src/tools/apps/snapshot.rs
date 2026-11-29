//! The `snapshot` tool (Go's `toolSnapshot`, `summarizeSnapshot`, `loadStoredSnapshot`,
//! `saveSnapshot` and `validateSnapshotArgs`).

use serde_json::value::RawValue;
use spectra_cli::snapshot::collect::{self, Options as CollectOptions};
use spectra_store::snapshot::{KIND_BASELINE, Snapshot};
use spectra_store::snapshotquery;
use spectra_store::store::{self, SnapshotRows};

use super::{envelope, nil_if_empty};
use crate::args::{Arg, Args, Ty, decode_named_args};
use crate::artifacts::{self, KIND_SNAPSHOT, Link};
use crate::ctx::CallCtx;
use crate::result::{ToolResult, tool_error};
use crate::tools::Deps;
use crate::wire::quote;

/// Go's `snapshotParams`, a named struct, which shows in its decode errors.
const PARAMS: &str = "snapshotParams";

const ARGS: &[Arg] = &[
    Arg::new("operation", "Operation", Ty::Str),
    Arg::new("id", "ID", Ty::Str),
    Arg::new("id_a", "IDA", Ty::Str),
    Arg::new("id_b", "IDB", Ty::Str),
    Arg::new("name", "Name", Ty::Str),
    Arg::new("network", "Network", Ty::Bool),
    Arg::new("skip_apps", "SkipApps", Ty::Bool),
    Arg::new("store", "Store", Ty::Bool),
    Arg::new("kind", "Kind", Ty::Str),
    Arg::new("include_raw", "IncludeRaw", Ty::Bool),
    Arg::new("limit_summary", "LimitSummary", Ty::Int),
];

pub(super) fn tool(deps: &Deps, ctx: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode_named_args(raw, PARAMS, ARGS) {
        Ok(a) => a,
        Err(e) => return tool_error(e),
    };
    match operation(&a).as_str() {
        op @ ("create" | "baseline") => create(deps, ctx, &a, op == "baseline"),
        "list" => list(deps, &a),
        "get" => get(deps, &a),
        "diff" => diff(deps, &a),
        other => tool_error(format!("unknown snapshot operation: {other}")),
    }
}

/// The operation, which defaults to `create`.
fn operation(a: &Args) -> String {
    let op = a.string("operation");
    if op.is_empty() { "create".to_string() } else { op }
}

fn create(deps: &Deps, ctx: &CallCtx, a: &Args, baseline: bool) -> ToolResult {
    ctx.step("building snapshot");
    let opts = CollectOptions { scan_network: a.bool("network"), assess_gatekeeper: false, skip_apps: a.bool("skip_apps"), fresh: false };
    let mut snap = collect::build(&deps.cli, &opts);
    if baseline {
        snap.kind = KIND_BASELINE.to_string();
    }
    let stored = a.bool("store");
    if stored {
        // A cancelled build is a partial snapshot, which a cancelled call never persists.
        if ctx.is_cancelled() {
            return tool_error("snapshot cancelled before it was stored");
        }
        ctx.step("saving snapshot");
        if let Err(e) = save(deps, &snap) {
            return tool_error(e);
        }
    }
    let mut evidence = summarize_snapshot(&snap, a.int("limit_summary"));
    if stored {
        evidence.push("snapshot persisted".to_string());
    }
    let summary = format!("created {} snapshot {}", snap.kind, snap.id);
    let next = vec!["Use snapshot operation=diff against a baseline to inspect changes.".to_string()];
    let id = snap.id.clone();
    let res = envelope(deps, summary, evidence, next, a.bool("include_raw").then_some(snap));
    if stored { with_link(res, &id) } else { res }
}

/// Go's `saveSnapshot`: the snapshot and its indexed rows in one transaction.
fn save(deps: &Deps, snap: &Snapshot) -> Result<(), String> {
    let db = spectra_cli::snapshot::open_db(&deps.cli).map_err(|e| e.to_string())?;
    let rows = SnapshotRows {
        processes: store::processes_from_snapshot(snap),
        login_items: store::login_items_from_snapshot(snap),
        granted_perms: store::granted_perms_from_snapshot(snap),
    };
    db.save_snapshot_with_rows(&store::from_snapshot(snap), &rows).map_err(|e| e.to_string())
}

fn list(deps: &Deps, a: &Args) -> ToolResult {
    let db = match spectra_cli::snapshot::open_db(&deps.cli) {
        Ok(db) => db,
        Err(e) => return tool_error(e.to_string()),
    };
    // Go hands the kind filter to `ListSnapshots`, which reads it as a machine uuid.
    let rows = match db.list_snapshots(&a.string("kind")) {
        Ok(r) => r,
        Err(e) => return tool_error(e.to_string()),
    };
    let summary = format!("found {} stored snapshot(s)", rows.len());
    envelope(deps, summary, Vec::new(), Vec::new(), Some(nil_if_empty(rows)))
}

fn get(deps: &Deps, a: &Args) -> ToolResult {
    let id = a.string("id");
    if id.is_empty() {
        return tool_error("snapshot get requires id");
    }
    let snap = match load_stored(deps, &id) {
        Ok(s) => s,
        Err(e) => return tool_error(e),
    };
    let evidence = summarize_snapshot(&snap, a.int("limit_summary"));
    let res = envelope(deps, format!("loaded snapshot {id}"), evidence, Vec::new(), a.bool("include_raw").then_some(snap));
    with_link(res, &id)
}

/// Go's `toolSnapshotDiff`: both stored snapshots, compared.
fn diff(deps: &Deps, a: &Args) -> ToolResult {
    let (id_a, id_b) = (a.string("id_a"), a.string("id_b"));
    if id_a.is_empty() || id_b.is_empty() {
        return tool_error("snapshot diff requires id_a and id_b");
    }
    let left = match load_stored(deps, &id_a) {
        Ok(s) => s,
        Err(e) => return tool_error(e),
    };
    let right = match load_stored(deps, &id_b) {
        Ok(s) => s,
        Err(e) => return tool_error(e),
    };
    let result = spectra_store::diff::compare(&left, &right);
    envelope(deps, format!("diffed {id_a} against {id_b}"), Vec::new(), Vec::new(), Some(result))
}

/// Go's `loadStoredSnapshot`.
fn load_stored(deps: &Deps, id: &str) -> Result<Snapshot, String> {
    let db = spectra_cli::snapshot::open_db(&deps.cli).map_err(|e| e.to_string())?;
    let raw = db.get_snapshot_json(id).map_err(|e| e.to_string())?.unwrap_or_default();
    if raw.is_empty() {
        return Err(format!("snapshot {} has no JSON payload", quote(id)));
    }
    let bad = |e: String| format!("unmarshal snapshot {}: {e}", quote(id));
    snapshotquery::decodes_as_snapshot(&raw).map_err(bad)?;
    serde_json::from_slice::<Option<Snapshot>>(&raw).map_err(|e| bad(e.to_string())).map(Option::unwrap_or_default)
}

/// Go's `withLinks` for the stored snapshot `id`, when it is a valid artifact id.
fn with_link(res: ToolResult, id: &str) -> ToolResult {
    if !artifacts::valid_id(id) {
        return res;
    }
    let link = Link {
        uri: artifacts::uri(KIND_SNAPSHOT, id),
        name: id.to_string(),
        description: format!("Stored snapshot {id}"),
        mime_type: "application/json".to_string(),
        size: 0,
    };
    artifacts::with_links(res, [link])
}

/// Go's `summarizeSnapshot`.
fn summarize_snapshot(s: &Snapshot, limit: i64) -> Vec<String> {
    let limit = usize::try_from(limit).ok().filter(|&n| n > 0).unwrap_or(5);
    let apps = s.apps.as_deref().unwrap_or_default();
    let mut out = vec![
        format!(
            "host={} os={} {} apps={} processes={} jvms={}",
            s.host.hostname,
            s.host.os_name,
            s.host.os_version,
            apps.len(),
            s.processes.len(),
            s.jvms.len()
        ),
        format!(
            "network: vpn={} dns={} listening_ports={}",
            s.network.vpn_active,
            s.network.dns_servers.len(),
            s.network.listening_ports.len()
        ),
        format!(
            "toolchains: jdks={} brew_formulae={} build_tools={}",
            s.toolchains.jdks.len(),
            s.toolchains.brew.formulae.len(),
            s.toolchains.build_tools.len()
        ),
    ];
    out.extend(apps.iter().take(limit).enumerate().map(|(i, app)| format!("app[{i}]: {} {}/{}", app.path, app.ui, app.runtime)));
    out
}

/// Go's `validateSnapshotArgs`: `job_start` wraps `snapshot` only for create and baseline.
pub(super) fn validate(raw: Option<&RawValue>) -> Result<String, ToolResult> {
    let a = decode_named_args(raw, PARAMS, ARGS).map_err(tool_error)?;
    let op = operation(&a);
    if op != "create" && op != "baseline" {
        return Err(tool_error(format!("job_start wraps snapshot only for operation create or baseline, not {}", quote(&op))));
    }
    Ok(op)
}

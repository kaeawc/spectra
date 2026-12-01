//! The `inspect_app` tool (Go's `toolInspectApp`, `deepInspectApp` and `summarizeApp`).

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;
use serde_json::value::RawValue;
use spectra_base::gojson;
use spectra_cli::api;
use spectra_cli::inspect::Options;
use spectra_cli::network::ConnectionsOptions;
use spectra_host::netstate::{AttributedConnection, ListeningPort, group_connections_by_app};
use spectra_host::process::{self, CollectOptions, Info};
use spectra_macos::detect::Result as Inspection;

use super::{envelope, sort_processes};
use crate::args::{Arg, Ty, decode_args};
use crate::ctx::CallCtx;
use crate::result::{ToolResult, tool_error};
use crate::tools::Deps;

const ARGS: &[Arg] = &[
    Arg::new("paths", "Paths", Ty::Strs),
    Arg::new("scan_all", "ScanAll", Ty::Bool),
    Arg::new("network", "Network", Ty::Bool),
    Arg::new("deep", "Deep", Ty::Bool),
    Arg::new("include_raw", "IncludeRaw", Ty::Bool),
    Arg::new("assess_gatekeeper", "AssessGK", Ty::Bool),
];

/// Go's `inspectResult`: `result` is a struct, which `omitempty` never drops.
#[derive(Serialize)]
struct InspectResult {
    path: String,
    success: bool,
    result: Inspection,
    #[serde(skip_serializing_if = "Option::is_none")]
    deep: Option<Deep>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    error: String,
}

/// Go's `deepInspectResult`.
#[derive(Serialize)]
struct Deep {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    processes: Vec<Info>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    connections: Vec<AttributedConnection>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    listening_ports: Vec<ListeningPort>,
    process_totals: Totals,
    security: Security,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    missing_signals: Vec<String>,
    /// Keyed by the decimal pid: Go sorts integer map keys as strings.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    connections_by_pid: BTreeMap<String, Vec<AttributedConnection>>,
}

#[derive(Serialize)]
struct Totals {
    count: i64,
    rss_kib: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    open_fds: i64,
    #[serde(rename = "cpu_pct", skip_serializing_if = "gojson::is_empty")]
    cpu_percent: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    thread_count: i64,
}

#[derive(Serialize)]
struct Security {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    team_id: String,
    hardened_runtime: bool,
    sandboxed: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    entitlements: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    granted_permissions: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    gatekeeper_status: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    gatekeeper_source: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    gatekeeper_likely: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    gatekeeper_likely_source: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    gatekeeper_likely_reason: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    gatekeeper_method: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    gatekeeper_error: String,
}

pub(super) fn tool(deps: &Deps, ctx: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode_args(raw, ARGS) {
        Ok(a) => a,
        Err(e) => return tool_error(e),
    };
    if let Some(res) = deps.darwin_only(
        "app-bundle inspection",
        "app inspection reads macOS .app bundles, Mach-O binaries, code signatures, and the TCC database; it has no equivalent on this OS",
    ) {
        return res;
    }
    let (scan_all, deep) = (a.bool("scan_all"), a.bool("deep"));
    let mut paths = a.strings("paths");
    if scan_all {
        paths.extend(scan_app_dir(deps, "/Applications"));
        paths.extend(scan_app_dir(deps, "/Applications/Utilities"));
    }
    if paths.is_empty() {
        return tool_error(if scan_all { "scan_all found no .app bundles under /Applications" } else { "paths is required" });
    }
    let opts = Options { paths: Vec::new(), all: false, scan_network: a.bool("network"), assess_gatekeeper: a.bool("assess_gatekeeper") };
    let mut results = Vec::with_capacity(paths.len());
    let mut evidence = Vec::new();
    for path in &paths {
        if ctx.is_cancelled() {
            return tool_error(format!("inspect_app canceled after {} of {} app(s): context canceled", results.len(), paths.len()));
        }
        let mut item =
            InspectResult { path: path.clone(), success: false, result: Inspection::default(), deep: None, error: String::new() };
        match inspect_one(deps, path, &opts) {
            Err(e) => {
                evidence.push(format!("{path}: {e}"));
                item.error = e;
            }
            Ok(r) => {
                evidence.extend(summarize_app(&r));
                item.success = true;
                if deep {
                    let d = deep_inspect(deps, path, &r);
                    evidence.extend(summarize_deep_inspect(path, &d));
                    item.deep = Some(d);
                }
                item.result = r;
            }
        }
        results.push(item);
    }
    let raw = (a.bool("include_raw") || deep).then_some(results);
    envelope(
        deps,
        format!("inspected {} app path(s)", paths.len()),
        evidence,
        vec!["Use triage with app_path for prioritized process/network/rules context.".into()],
        raw,
    )
}

/// One bundle through the command layer: its result, or the text of the error.
pub(super) fn inspect_one(deps: &Deps, path: &str, opts: &Options) -> Result<Inspection, String> {
    let report = api::inspect(&deps.cli, Options { paths: vec![path.to_string()], ..opts.clone() }).map_err(|e| e.to_string())?;
    match report.results.into_iter().next() {
        Some(r) => Ok(r),
        None => Err(report.failures.into_iter().next().map(|f| f.error).unwrap_or_default()),
    }
}

/// Go's `scanAppDir`: the `.app` entries directly under `dir`; an unreadable directory has none.
fn scan_app_dir(deps: &Deps, dir: &str) -> Vec<String> {
    let Ok(entries) = deps.cli.fs.read_dir(Path::new(dir)) else { return Vec::new() };
    entries.into_iter().filter(|e| e.name.ends_with(".app")).map(|e| format!("{dir}/{}", e.name)).collect()
}

/// Go's `deepInspectApp`: the app's live processes, sockets and listening ports.
fn deep_inspect(deps: &Deps, app_path: &str, app: &Inspection) -> Deep {
    let seams = deps.cli.process_seams(deps.os());
    let procs = process::collect_all(&seams, &CollectOptions { bundle_paths: vec![app_path.to_string()], deep: true });
    let mut app_procs: Vec<Info> = procs.into_iter().filter(|p| p.app_path == app_path).collect();
    sort_processes(&mut app_procs);

    let conns = api::network_connections(&deps.cli, ConnectionsOptions::default());
    let mut grouped = group_connections_by_app(&conns, &app_procs);
    let mut attributed = grouped.remove(app_path).unwrap_or_default();
    attributed
        .sort_by(|a, b| a.connection.pid.cmp(&b.connection.pid).then_with(|| a.connection.remote_addr.cmp(&b.connection.remote_addr)));

    let state = api::network(&deps.cli);
    let listening = listening_ports_for_processes(state.listening_ports, app_path, &app_procs);

    let mut missing_signals = Vec::new();
    if app_procs.is_empty() {
        missing_signals.push("no running processes matched this app bundle".to_string());
    }
    if attributed.is_empty() {
        missing_signals.push("no active app-attributed connections found".to_string());
    }
    Deep {
        process_totals: total_processes(&app_procs),
        connections_by_pid: group_connections_by_pid(&attributed),
        processes: app_procs,
        connections: attributed,
        listening_ports: listening,
        security: Security {
            team_id: app.team_id.clone(),
            hardened_runtime: app.hardened_runtime,
            sandboxed: app.sandboxed,
            entitlements: app.entitlements.clone(),
            granted_permissions: app.granted_permissions.clone(),
            gatekeeper_status: app.gatekeeper_status.clone(),
            gatekeeper_source: app.gatekeeper_source.clone(),
            gatekeeper_likely: app.gatekeeper_likely.clone(),
            gatekeeper_likely_source: app.gatekeeper_likely_source.clone(),
            gatekeeper_likely_reason: app.gatekeeper_likely_reason.clone(),
            gatekeeper_method: app.gatekeeper_method.clone(),
            gatekeeper_error: app.gatekeeper_error.clone(),
        },
        missing_signals,
    }
}

fn total_processes(procs: &[Info]) -> Totals {
    Totals {
        count: i64::try_from(procs.len()).unwrap_or(i64::MAX),
        rss_kib: procs.iter().map(|p| p.rss_kib).sum(),
        open_fds: procs.iter().map(|p| p.open_fds).sum(),
        cpu_percent: procs.iter().fold(0.0, |acc, p| acc + p.cpu_pct),
        thread_count: procs.iter().map(|p| p.thread_count).sum(),
    }
}

/// Go's `listeningPortsForProcesses`: the app's ports (by bundle or by pid), by port then protocol.
fn listening_ports_for_processes(ports: Vec<ListeningPort>, app_path: &str, procs: &[Info]) -> Vec<ListeningPort> {
    let mut out: Vec<ListeningPort> =
        ports.into_iter().filter(|p| p.app_path == app_path || (p.pid > 0 && procs.iter().any(|q| q.pid == p.pid))).collect();
    out.sort_by(|a, b| a.port.cmp(&b.port).then_with(|| a.proto.cmp(&b.proto)));
    out
}

/// Go's `groupConnectionsByPID`: sockets with a pid, by pid.
fn group_connections_by_pid(conns: &[AttributedConnection]) -> BTreeMap<String, Vec<AttributedConnection>> {
    let mut out: BTreeMap<String, Vec<AttributedConnection>> = BTreeMap::new();
    for c in conns.iter().filter(|c| c.connection.pid > 0) {
        out.entry(c.connection.pid.to_string()).or_default().push(c.clone());
    }
    out
}

/// Go's `summarizeApp`.
pub(super) fn summarize_app(r: &Inspection) -> Vec<String> {
    let mut out = vec![format!("{}: UI={} runtime={} language={} confidence={}", r.path, r.ui, r.runtime, r.language, r.confidence)];
    if !r.bundle_id.is_empty() || !r.app_version.is_empty() {
        out.push(format!("bundle={} version={} build={}", r.bundle_id, r.app_version, r.build_number));
    }
    if !r.native_modules.is_empty() {
        out.push(format!("native modules: {}", r.native_modules.len()));
    }
    if r.sandboxed || r.hardened_runtime || !r.entitlements.is_empty() {
        out.push(format!(
            "security: sandboxed={} hardened_runtime={} entitlements={}",
            r.sandboxed,
            r.hardened_runtime,
            r.entitlements.len()
        ));
    }
    if let Some(h) = &r.helpers
        && (!r.login_items.is_empty() || !h.xpc_services.is_empty() || !h.helper_apps.is_empty())
    {
        out.push(format!("helpers: login_items={} xpc={} helper_apps={}", r.login_items.len(), h.xpc_services.len(), h.helper_apps.len()));
    }
    let endpoints = r.network_endpoints.as_ref().map_or(0, Vec::len);
    if endpoints > 0 {
        out.push(format!("embedded network endpoints: {endpoints}"));
    }
    out
}

/// Go's `summarizeDeepInspect`.
fn summarize_deep_inspect(app_path: &str, deep: &Deep) -> Vec<String> {
    let t = &deep.process_totals;
    let mut out = vec![format!(
        "{app_path} live: processes={} rss={}KiB cpu={:.1} open_fds={} listening={} connections={}",
        t.count,
        t.rss_kib,
        t.cpu_percent,
        t.open_fds,
        deep.listening_ports.len(),
        deep.connections.len()
    )];
    if !deep.missing_signals.is_empty() {
        out.push(format!("missing: {}", deep.missing_signals.join("; ")));
    }
    out
}

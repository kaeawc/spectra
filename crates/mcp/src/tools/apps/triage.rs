//! The `triage` tool (Go's `toolTriage`, `collectTriage`, `triageTarget` and
//! `validateTriageArgs`): the best first tool. Given an app path, a pid, a bundle id or a symptom
//! it gathers what the other tools would (the app's inspection and processes, the process and its
//! JVM, the matching app of a snapshot) and the rule findings that concern the target.
//!
//! It is not the command layer's `whatswrong`: Go's handler never calls the what's-wrong engine,
//! it composes the same collectors `inspect_app`, `process`, `jvm` and `diagnose` use, so this
//! does too.
//!
//! Known gap against the Go server: a `bundle_id` builds its snapshot through the CLI's capture,
//! which keeps the detect cache Go's MCP does not (#921).

use serde::Serialize;
use serde_json::value::RawValue;
use spectra_cli::api;
use spectra_cli::inspect::Options as InspectOptions;
use spectra_cli::jvm::Options as JvmOptions;
use spectra_cli::snapshot::collect::{self, Extras};
use spectra_host::process::{self, CollectOptions, Info};
use spectra_jvm::jvm::Info as JvmInfo;
use spectra_macos::detect::Result as Inspection;
use spectra_rules::rules::Finding;

use super::inspect::{inspect_one, summarize_app};
use super::{envelope, sort_processes, summarize_processes};
use crate::args::{Arg, Args, Ty, decode_named_args};
use crate::ctx::CallCtx;
use crate::result::{ToolResult, tool_error};
use crate::tools::Deps;
use crate::tools::jvm::summarize_jvm;
use crate::tools::rules::{evaluate, summarize_findings};

/// Go's `triageParams`, a named struct, which shows in its decode errors.
const PARAMS: &str = "triageParams";

const ARGS: &[Arg] = &[
    Arg::new("app_path", "AppPath", Ty::Str),
    Arg::new("pid", "PID", Ty::Int),
    Arg::new("bundle_id", "BundleID", Ty::Str),
    Arg::new("symptom", "Symptom", Ty::Str),
    Arg::new("scope", "Scope", Ty::Str),
    Arg::new("network", "Network", Ty::Bool),
    Arg::new("include_raw", "IncludeRaw", Ty::Bool),
];

/// Go's `validateTriageArgs`: `job_start` wraps `triage` for any arguments that decode.
pub(super) fn validate(raw: Option<&RawValue>) -> Result<String, ToolResult> {
    decode_named_args(raw, PARAMS, ARGS).map_err(tool_error)?;
    Ok(String::new())
}

/// Go's `rawOut` map, whose keys it writes sorted: these fields are in that order.
#[derive(Default, Serialize)]
struct Raw {
    #[serde(skip_serializing_if = "Option::is_none")]
    app: Option<Inspection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    findings: Option<Vec<Finding>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    jvm: Option<JvmInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    matched_app: Option<Inspection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    process: Option<Info>,
    #[serde(skip_serializing_if = "Option::is_none")]
    processes: Option<Vec<Info>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<Target>,
}

/// Go's `triageTargetInfo`: the identifiers a scoped triage matches findings against.
#[derive(Serialize)]
struct Target {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    app_names: Vec<String>,
    #[serde(skip_serializing_if = "is_zero")]
    pid: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    bundle_id: String,
}

fn is_zero(n: &i64) -> bool {
    *n == 0
}

impl Target {
    /// Go's `describe`.
    fn describe(&self) -> String {
        let mut parts = Vec::new();
        if self.pid > 0 {
            parts.push(format!("pid {}", self.pid));
        }
        parts.extend(self.app_names.iter().cloned());
        if !self.bundle_id.is_empty() {
            parts.push(self.bundle_id.clone());
        }
        if parts.is_empty() { "target".to_string() } else { parts.join(" / ") }
    }
}

/// What the call has gathered so far.
#[derive(Default)]
struct Gathered {
    evidence: Vec<String>,
    next: Vec<String>,
    raw: Raw,
}

pub(super) fn tool(deps: &Deps, ctx: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode_named_args(raw, PARAMS, ARGS) {
        Ok(a) => a,
        Err(e) => return tool_error(e),
    };
    let g = collect_triage(deps, ctx, &a);
    let summary = if g.evidence.is_empty() {
        "no target-specific evidence collected".to_string()
    } else {
        format!("collected {} diagnostic signal(s)", g.evidence.len())
    };
    envelope(deps, summary, g.evidence, g.next, a.bool("include_raw").then_some(g.raw))
}

/// Go's `collectTriage`.
fn collect_triage(deps: &Deps, ctx: &CallCtx, a: &Args) -> Gathered {
    let mut g = Gathered::default();
    let (app_path, pid, bundle_id) = (a.string("app_path"), a.int("pid"), a.string("bundle_id"));
    let symptom = a.string("symptom");
    if !symptom.is_empty() {
        g.evidence.push(format!("symptom: {symptom}"));
    }
    let has_target = !app_path.is_empty() || pid > 0 || !bundle_id.is_empty();
    if !app_path.is_empty() {
        triage_app(deps, ctx, &app_path, a.bool("network"), &mut g);
    }
    let mut pid_proc = None;
    if pid > 0 {
        pid_proc = triage_pid(deps, ctx, pid, &mut g);
    }
    if !bundle_id.is_empty() {
        triage_bundle(deps, ctx, &bundle_id, a.bool("network"), &mut g);
    }
    append_findings(deps, ctx, a, has_target, pid_proc.as_ref(), &mut g);
    if g.next.is_empty() {
        g.next.push("Use snapshot operation=create store=true to preserve current state for later diffing.".to_string());
    }
    g
}

/// Go's `collectTriageApp`.
fn triage_app(deps: &Deps, ctx: &CallCtx, app_path: &str, network: bool, g: &mut Gathered) {
    ctx.step(&format!("inspecting {app_path}"));
    let opts = InspectOptions { paths: Vec::new(), all: false, scan_network: network, assess_gatekeeper: false };
    match inspect_one(deps, app_path, &opts) {
        Err(e) => g.evidence.push(format!("app inspection failed: {e}")),
        Ok(app) => {
            g.evidence.extend(summarize_app(&app));
            if app.runtime == "JVM" || app.language == "Java" || app.language == "Kotlin" {
                g.next.push("Use jvm operation=list or inspect to inspect running JVMs for this app.".to_string());
            }
            if app.network_endpoints.as_ref().is_some_and(|e| !e.is_empty()) {
                g.next.push("Use network operation=diagnose with host/port when a specific endpoint is failing.".to_string());
            }
            g.raw.app = Some(app);
        }
    }
    let seams = deps.cli.process_seams(deps.os());
    let procs = process::collect_all(&seams, &CollectOptions { bundle_paths: vec![app_path.to_string()], deep: true });
    let mut app_procs: Vec<Info> = procs.into_iter().filter(|p| p.app_path == app_path).collect();
    sort_processes(&mut app_procs);
    if !app_procs.is_empty() {
        g.evidence.extend(summarize_processes(&app_procs, 5));
        g.raw.processes = Some(app_procs);
    }
}

/// Go's `collectTriagePID`: the process, when the table has it, and its JVM. The process is what
/// scopes the findings to its app.
fn triage_pid(deps: &Deps, ctx: &CallCtx, pid: i64, g: &mut Gathered) -> Option<Info> {
    ctx.step(&format!("inspecting pid {pid}"));
    let seams = deps.cli.process_seams(deps.os());
    let procs = process::collect_all(&seams, &CollectOptions { bundle_paths: Vec::new(), deep: true });
    let found = procs.into_iter().find(|p| p.pid == pid);
    match &found {
        Some(p) => {
            g.evidence.extend(summarize_processes(std::slice::from_ref(p), 1));
            g.raw.process = Some(p.clone());
        }
        None => g.evidence.push(format!("pid {pid} not found in process list")),
    }
    if let Some(info) = api::jvm(&deps.cli, JvmOptions { pid: Some(pid) }).ok().and_then(|infos| infos.into_iter().next()) {
        g.evidence.push(summarize_jvm(&info));
        g.raw.jvm = Some(info);
        g.next.push("Use jvm operation=explain for GC/thread/memory interpretation.".to_string());
    }
    found
}

/// Go's `collectTriageBundle`: the app of a fresh snapshot with this bundle id.
fn triage_bundle(deps: &Deps, ctx: &CallCtx, bundle_id: &str, network: bool, g: &mut Gathered) {
    ctx.step(&format!("building snapshot for {bundle_id}"));
    let opts = collect::Options { scan_network: network, ..collect::Options::default() };
    let snap = collect::build_with(&deps.cli, &opts, &Extras { footprint_accept_stale: true, ..Extras::default() });
    if let Some(app) = snap.apps.into_iter().flatten().find(|a| a.bundle_id == bundle_id) {
        g.evidence.extend(summarize_app(&app));
        g.raw.matched_app = Some(app);
    }
}

/// Go's `appendTriageFindings`: the live rule findings, host-wide or scoped to the target.
fn append_findings(deps: &Deps, ctx: &CallCtx, a: &Args, has_target: bool, pid_proc: Option<&Info>, g: &mut Gathered) {
    let scope = a.string("scope").trim().to_lowercase();
    let global = !has_target || scope == "global";
    let dump_pids = thread_dump_pids(a.int("pid"), g.raw.jvm.is_some());
    let Ok(found) = evaluate(deps, ctx, "", "", &dump_pids) else { return };
    let findings = found.findings;
    if global {
        if !findings.is_empty() {
            g.evidence.extend(summarize_findings(&findings, 5));
            g.raw.findings = Some(findings);
            g.next.push("Use diagnose include_raw=true for the full rules output.".to_string());
        }
        return;
    }
    let target = triage_target(a, pid_proc, g.raw.matched_app.as_ref());
    let matched = filter_findings(findings, &target);
    if matched.is_empty() {
        g.evidence.push(format!("no rules matched for {}", target.describe()));
    } else {
        g.evidence.extend(summarize_findings(&matched, 5));
        g.raw.findings = Some(matched);
    }
    g.raw.target = Some(target);
    g.next.push("Use diagnose for host-wide rule findings; this triage was scoped to your target.".to_string());
}

/// Go's `triageThreadDumpPIDs`: a thread dump (for jvm-deadlock) of the triaged pid only when it
/// was confirmed to be a JVM; other pids are never dumped.
fn thread_dump_pids(pid: i64, is_jvm: bool) -> Vec<i64> {
    if pid > 0 && is_jvm { vec![pid] } else { Vec::new() }
}

/// Go's `triageTarget`: the pid and bundle id asked for and the app names they resolved to.
fn triage_target(a: &Args, pid_proc: Option<&Info>, matched: Option<&Inspection>) -> Target {
    let mut names: Vec<String> = Vec::new();
    let mut add = |path: &str| {
        let name = app_name_from_path(path);
        if !name.is_empty() && !names.contains(&name) {
            names.push(name);
        }
    };
    let app_path = a.string("app_path");
    if !app_path.is_empty() {
        add(&app_path);
    }
    if let Some(p) = pid_proc.filter(|p| !p.app_path.is_empty()) {
        add(&p.app_path);
    }
    if let Some(app) = matched.filter(|m| !m.path.is_empty()) {
        add(&app.path);
    }
    Target { app_names: names, pid: a.int("pid"), bundle_id: a.string("bundle_id") }
}

/// Go's `triageAppNameFromPath`: `filepath.Base` without `.app`.
fn app_name_from_path(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    let base = if trimmed.is_empty() && !path.is_empty() { "/" } else { trimmed.rsplit('/').next().unwrap_or("") };
    let base = if base.is_empty() { "." } else { base };
    base.strip_suffix(".app").unwrap_or(base).to_string()
}

/// Go's `filterFindingsForTarget`: findings about one of the apps, or about the pid.
fn filter_findings(findings: Vec<Finding>, t: &Target) -> Vec<Finding> {
    let token = (t.pid > 0).then(|| format!("PID {}", t.pid));
    findings
        .into_iter()
        .filter(|f| t.app_names.contains(&f.subject) || token.as_deref().is_some_and(|tok| subject_has_pid_token(&f.subject, tok)))
        .collect()
}

/// Go's `subjectHasPIDToken`: `subject` starts with `token` ("PID 12") on a pid boundary, so
/// "PID 12 (java)" matches and "PID 123" does not.
fn subject_has_pid_token(subject: &str, token: &str) -> bool {
    subject.strip_prefix(token).is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests;

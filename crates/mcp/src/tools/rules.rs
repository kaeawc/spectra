//! What `issues` and `diagnose` share: the rules catalog evaluated against a stored snapshot or a
//! live one (Go's `evaluateRules`), the findings written to the issues tables
//! (`persistFindingsWithDB`) and their one-line summaries (`summarizeFindings`).

use serde::Serialize;
use spectra_cli::rules::{CatalogOptions, load_catalog};
use spectra_cli::snapshot::RulesLiveOptions;
use spectra_rules::issues::{finding_inputs, machine_uuid};
use spectra_rules::rules::{self, Finding};
use spectra_store::snapshot::Snapshot;
use spectra_store::store::{self, Db};

use super::store::{load_stored, open_store};
use crate::ctx::CallCtx;
use crate::result::ToolResult;
use crate::tools::{Deps, Envelope};

#[cfg(test)]
mod tests;

/// A snapshot and what the catalog found in it.
pub(super) struct Evaluated {
    pub snap: Snapshot,
    pub findings: Vec<Finding>,
}

/// Go's `evaluateRules`: `snapshot_id` names a stored snapshot, "" captures a live one (taking
/// thread dumps of `thread_dump_pids`). `config` is the overrides file, "" for `./spectra.yml`
/// when it exists. `Err` is the tool error.
pub(super) fn evaluate(deps: &Deps, ctx: &CallCtx, snapshot_id: &str, config: &str, thread_dump_pids: &[i64]) -> Result<Evaluated, String> {
    let mut snap = if snapshot_id.is_empty() {
        ctx.step("building snapshot");
        // The CLI's capture: Go's MCP serves a stale footprint while one background walk
        // refreshes it, takes JVM native-memory samples and keeps no detect cache; the knobs for
        // that live in the command layer (#921, #911).
        let live = RulesLiveOptions { thread_dump_pids: thread_dump_pids.to_vec(), assess_gatekeeper: false };
        deps.cli.live_snapshot.capture_for_rules(&deps.cli, &live)
    } else {
        load_stored(deps, snapshot_id)?
    };
    // Go's `resolveRulesCatalog`: the built-in rules and the overrides, no rule files.
    let catalog = load_catalog(&deps.cli, &CatalogOptions { config_path: config.to_string(), rule_paths: Vec::new() })?;
    ctx.step("evaluating rules");
    attach_history(deps, ctx, &mut snap);
    let findings = rules::evaluate(&snap, &catalog.rules);
    Ok(Evaluated { snap, findings })
}

/// Go's `attachJVMHistory`: saves the snapshot's JVM and open-fd samples and reads their recent
/// history back so the trend rules see a window. Best effort: failing only drops the trends.
fn attach_history(deps: &Deps, ctx: &CallCtx, snap: &mut Snapshot) {
    if ctx.is_cancelled() || (snap.jvms.is_empty() && !snap.processes.iter().any(|p| p.open_fds > 0)) {
        return;
    }
    let Ok(db) = open_store(deps) else { return };
    let _ = db.attach_jvm_history(snap);
    let _ = db.attach_fd_history(snap);
}

/// Go's `persistFindingsWithDB`: the snapshot and its issue updates in one transaction, so a
/// failure leaves neither. The ids of the issues touched.
pub(super) fn persist(db: &Db, snap: &Snapshot, findings: &[Finding]) -> Result<Vec<String>, String> {
    db.save_snapshot_and_upsert_issues(&store::from_snapshot(snap), &machine_uuid(snap), &finding_inputs(findings))
        .map_err(|e| e.to_string())
}

/// Go's `summarizeFindings`: `severity rule [subject]: message`, at most `limit` of them.
pub(super) fn summarize_findings(findings: &[Finding], limit: usize) -> Vec<String> {
    findings
        .iter()
        .take(limit)
        .map(|f| {
            let subject = if f.subject.is_empty() { "host" } else { &f.subject };
            format!("{} {} [{}]: {}", f.severity.as_str(), f.rule_id, subject, f.message)
        })
        .collect()
}

/// A tool's envelope with its evidence and next actions: Go's `toolText(toolEnvelope{...})`.
pub(super) fn envelope<R: Serialize>(
    deps: &Deps,
    summary: String,
    evidence: Vec<String>,
    next_actions: Vec<String>,
    raw: Option<R>,
) -> ToolResult {
    crate::result::tool_text(&Envelope { summary, evidence, next_actions, raw, timestamp: deps.now() })
}

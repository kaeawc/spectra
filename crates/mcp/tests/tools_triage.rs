//! Replays the `tool-triage-*` cases of `contract/cases/mcp/` (`internal/mcp/contract_triage_test.go`).
//!
//! `triage` composes collectors the `process`, `inspect_app`, `jvm` and `diagnose` groups already
//! record, so the cases run on their fixtures. The macOS case is the `inspect_app` world (synthetic
//! bundles in `tree.json`, a `ps` table and `lsof` in `calls.json`) with a JVM answered by recorded
//! `jcmd`, and a canned live snapshot the rules run on (`host.live`, a [`FixedLive`]). The Linux
//! case is the snapshot cases' host: its live snapshot is the real builder over the fixture tree,
//! the same one a `bundle_id` reads.

mod common;

use std::sync::Arc;

use common::apps_host::{case_ctx, host_of};
use common::{assert_case, tool_cases};
use spectra_base::hostos::Kind;
use spectra_base::idgen::Sequence;
use spectra_cli::snapshot::FixedLive;
use spectra_contract::Case;

/// Runs one case; `Err` is what differed.
fn run_case(case: &Case) -> Result<(), String> {
    let os = if case.name.contains("-darwin") { Kind::Darwin } else { Kind::Linux };
    let scratch = std::env::temp_dir().join(format!("spectra-mcp-triage-{}-{}", std::process::id(), case.name));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("scratch");
    let mut ctx = case_ctx(case, os, &scratch);
    // The recorder's issues database is stamped by the clock and this id source.
    ctx.ids = Arc::new(Sequence::new("issue"));
    let live = host_of(case).live;
    if !live.is_empty() {
        let snap = spectra_store::snapshotquery::decode_snapshot(live.as_bytes()).expect("live snapshot");
        ctx.live_snapshot = Arc::new(FixedLive(snap));
    }
    let registry = spectra_mcp::tools::registry(ctx);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| assert_case(case, registry)))
        .map_err(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()));
    let _ = std::fs::remove_dir_all(&scratch);
    res
}

#[test]
fn triage_tool_matches_go() {
    let cases = tool_cases("triage");
    let names: Vec<&str> = cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["tool-triage-darwin", "tool-triage-linux"]);
    // Every case runs, so one report names every difference.
    let failed: Vec<String> = cases.iter().filter_map(|c| run_case(c).err()).collect();
    assert!(failed.is_empty(), "{} of {} triage cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

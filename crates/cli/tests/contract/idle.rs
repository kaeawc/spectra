//! - `idle/`: long-idle holders over a CPU window; `load` and `idle` also ask the daemon first.

use std::sync::Arc;

use serde::Deserialize;
use spectra_cli::Ctx;
use spectra_contract::Case;

use super::{LoadInput, assert_case, idle_ctx, load_ctx, replay_cases, run};

/// What a `load-daemon` or `idle-daemon` case scripted: the daemon's answer and the one request
/// it expects (`cmd/spectra/contract_report_daemon_test.go`).
#[derive(Deserialize)]
struct ReportDaemonInput {
    daemon: ScriptedReports,
}

#[derive(Deserialize)]
struct ScriptedReports {
    answer: spectra_cli::reports::Answer,
    #[serde(default)]
    expect: Option<spectra_cli::reports::Expect>,
}

/// The pid the recordings gave the command (Go's `ctReportPID`).
const REPORT_PID: i64 = 4242;

fn scripted_reports(case: &Case) -> Arc<spectra_cli::reports::FixedReports> {
    let d: ReportDaemonInput = case.input();
    Arc::new(spectra_cli::reports::FixedReports::new(d.daemon.answer, d.daemon.expect))
}

/// `spectra load` asking a daemon first: the request it sends (roots made absolute, the flags in
/// milliseconds, the caller's pid), a report it takes as it is, text and JSON, and the ways it
/// falls back to measuring: no daemon, a failed call (with its note on stderr), `--no-daemon`.
#[test]
fn load_asks_the_daemon_first_like_go() {
    let cases = spectra_contract::cases("load-daemon");
    assert_eq!(cases.len(), 11, "load-daemon: a case was added or removed");
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let input: LoadInput = case.input();
            let daemon = scripted_reports(case);
            let ctx = Ctx {
                reports: daemon.clone(),
                system: Arc::new(spectra_host::syslimits::FixedIdentity { uid: 0, euid: 0, pid: REPORT_PID }),
                ..load_ctx(case, &input)
            };
            let (code, out, err) = run(&ctx, &input.args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} load-daemon cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// `spectra idle` asking a daemon first, on the same footing.
#[test]
fn idle_asks_the_daemon_first_like_go() {
    let cases = spectra_contract::cases("idle-daemon");
    assert_eq!(cases.len(), 9, "idle-daemon: a case was added or removed");
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            assert!(case.expected_stderr().is_some(), "{}: no expected.stderr", case.name);
            let (base, args) = idle_ctx(case);
            let ctx = Ctx { reports: scripted_reports(case), ..base };
            let (code, out, err) = run(&ctx, &args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} idle-daemon cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// `spectra idle`, JSON and text, on macOS `ps` CPU times sampled twice and Linux `/proc` trees
/// sampled twice: scope by root and pid, busy and young and unmeasured processes, wait evidence,
/// the root checks, and its flag errors.
#[test]
fn idle_matches_go_through_dispatch() {
    replay_cases("idle", 27, &idle_ctx);
}

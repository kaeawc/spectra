//! - `daemon/`: `spectra daemon` lifecycle commands against recorded probes.

use std::sync::Arc;

use serde::Deserialize;
use spectra_cli::Ctx;
use spectra_contract::Case;

use super::{DaemonProbe, assert_case, ctx, expected_mutations, kind_of, run};

#[derive(Deserialize)]
struct DaemonInput {
    args: Vec<String>,
    goos: String,
    uid: i64,
    #[serde(default)]
    env: std::collections::BTreeMap<String, String>,
    version: String,
    exe: String,
    exe_error: String,
    #[serde(default)]
    mkdir_errors: Option<std::collections::BTreeMap<String, String>>,
    write_error: String,
    remove_error: String,
    remove_missing: bool,
    #[serde(default)]
    files: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    read_errors: Option<std::collections::BTreeMap<String, String>>,
    pid_gone: bool,
    #[serde(default)]
    probes: Option<Vec<DaemonProbe>>,
    #[serde(default)]
    discover: Option<Vec<bool>>,
    #[serde(default)]
    replies: Option<std::collections::BTreeMap<String, Box<serde_json::value::RawValue>>>,
    #[serde(default)]
    signal_errors: Option<std::collections::BTreeMap<String, String>>,
    spawn_error: String,
}

/// Runs one daemon case: the recorded host through `ctx.daemon` (canned daemon replies over a
/// socket pair, scripted probe, signals and spawn), recorded `launchctl`/`systemctl` answers,
/// and every change logged.
fn run_daemon_case(case: &Case) -> Result<(), String> {
    use spectra_cli::daemon::{FixedDaemon, LoggingRunner, ProbeAnswer};
    let input: DaemonInput = case.input();
    let remove_error = if input.remove_missing {
        Some((String::new(), true))
    } else {
        (!input.remove_error.is_empty()).then(|| (input.remove_error.clone(), false))
    };
    let mut source = FixedDaemon::default();
    source.executable = Some(if input.exe_error.is_empty() { Ok(input.exe.clone()) } else { Err(input.exe_error.clone()) });
    source.mkdir_errors = input.mkdir_errors.unwrap_or_default();
    source.write_error = (!input.write_error.is_empty()).then(|| input.write_error.clone());
    source.remove_error = remove_error;
    source.files = input.files.unwrap_or_default().into_iter().map(|(k, v)| (k, v.into_bytes())).collect();
    source.read_errors = input.read_errors.unwrap_or_default();
    source.pid_gone = input.pid_gone;
    source.probes =
        input.probes.unwrap_or_default().into_iter().map(|p| ProbeAnswer { running: p.running, pid: p.pid, error: p.error }).collect();
    source.discover = input.discover.unwrap_or_default();
    source.replies = input.replies.unwrap_or_default();
    source.signal_errors = input.signal_errors.unwrap_or_default();
    source.spawn_error = (!input.spawn_error.is_empty()).then(|| input.spawn_error.clone());
    let log = source.log.clone();
    let ctx = Ctx {
        env: Arc::new(spectra_base::env::MapEnv(input.env)),
        runner: Arc::new(LoggingRunner { inner: case.runner(), log: log.clone() }),
        system: Arc::new(spectra_host::syslimits::FixedSystem { uid: input.uid }),
        daemon: Arc::new(source),
        ..ctx(case, kind_of(&input.goos), &input.version)
    };
    let (code, out, err) = run(&ctx, &input.args);
    std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
        .map_err(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))?;
    let (want, got) = (expected_mutations(case), log.entries());
    if want != got {
        return Err(format!("{}: mutations differ from the Go build\n  go:   {want:?}\n  rust: {got:?}", case.name));
    }
    Ok(())
}

/// `spectra daemon` on darwin and linux: usage and flag errors (run's too; run itself never
/// starts), paths errors, status text and JSON (running, starting, socketless, version and
/// protocol mismatches, RPC errors), stop by RPC and by signal (every liveness answer, timeouts,
/// unknown pids), start (running, spawned, failures), install and uninstall on launchd and
/// systemd with every tool and file failure, print-plist escaping, log tails and profile
/// replies: stdout, stderr, exit code and the same writes, tool calls, signals and spawns in the
/// same order as Go.
#[test]
fn daemon_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("daemon");
    assert_eq!(cases.len(), 102, "daemon: a case was added or removed");
    let failed: Vec<String> = cases.iter().filter_map(|case| run_daemon_case(case).err()).collect();
    assert!(failed.is_empty(), "{} of {} daemon cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

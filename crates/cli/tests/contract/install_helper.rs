//! - `install-helper/`: `spectra install-helper` with recorded status and runs.

use std::sync::Arc;

use serde::Deserialize;
use spectra_cli::Ctx;
use spectra_contract::Case;

use super::{InstallHelperStatus, assert_case, ctx, expected_mutations, kind_of, run};

#[derive(Deserialize)]
struct InstallHelperInput {
    args: Option<Vec<String>>,
    goos: String,
    exe: String,
    exe_error: String,
    #[serde(default)]
    env: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    stat_errors: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    root_errors: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    check_out: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    check_errors: Option<std::collections::BTreeMap<String, String>>,
    temp_error: String,
    status: InstallHelperStatus,
}

/// Runs one install-helper case: the recorded host through `ctx.helper_install` (every check,
/// sudo command, temp write and cleanup logged), the case's environment and OS.
fn run_install_helper_case(case: &Case) -> Result<(), String> {
    use spectra_cli::install_helper::FixedInstallHelper;
    let input: InstallHelperInput = case.input();
    let src = FixedInstallHelper {
        executable: if input.exe_error.is_empty() { Ok(input.exe.clone()) } else { Err(input.exe_error.clone()) },
        stat_errors: input.stat_errors.unwrap_or_default(),
        root_errors: input.root_errors.unwrap_or_default(),
        check_out: input.check_out.unwrap_or_default(),
        check_errors: input.check_errors.unwrap_or_default(),
        temp_error: (!input.temp_error.is_empty()).then(|| input.temp_error.clone()),
        available: input.status.available,
        health: if input.status.health_error.is_empty() { Ok(input.status.health.clone()) } else { Err(input.status.health_error.clone()) },
        ..FixedInstallHelper::default()
    };
    let log = src.log.clone();
    let ctx = Ctx {
        env: Arc::new(spectra_base::env::MapEnv(input.env.unwrap_or_default())),
        helper_install: Arc::new(src),
        ..ctx(case, kind_of(&input.goos), "dev")
    };
    let args: Vec<String> = std::iter::once("install-helper".to_string()).chain(input.args.unwrap_or_default()).collect();
    let (code, out, err) = run(&ctx, &args);
    std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
        .map_err(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))?;
    let (want, got) = (expected_mutations(case), log.entries());
    if want != got {
        return Err(format!("{}: mutations differ from the Go build\n  go:   {want:?}\n  rust: {got:?}", case.name));
    }
    Ok(())
}

/// `spectra install-helper` on darwin and linux: install (the LaunchDaemon plist, newsyslog and
/// denylist text, or the systemd unit), every group, user and signing branch, step failures,
/// uninstall, `--status` against a scripted helper, and flag errors: stdout, stderr, the exit
/// code, and the same checks, sudo commands, temp writes and cleanups in the same order as Go.
#[test]
fn install_helper_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("install-helper");
    assert_eq!(cases.len(), 40, "install-helper: a case was added or removed");
    let failed: Vec<String> = cases.iter().filter_map(|case| run_install_helper_case(case).err()).collect();
    assert!(failed.is_empty(), "{} of {} install-helper cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

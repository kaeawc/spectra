//! - `startup/` and `startup-system/`: `spectra startup`, and its privileged-helper path answered from
//!   `helper.json`.

use std::sync::Arc;

use serde::Deserialize;
use spectra_cli::Ctx;
use spectra_contract::Case;

use super::{StartupInput, assert_case, check_helper_requests, inspect_ctx, recorded_helper, replay_cases, run};

/// `inspect`'s inputs plus the recorded identity; launchctl answers replay in order, so a
/// change's re-read sees the state its commands left.
fn startup_ctx(case: &Case) -> (Ctx, Vec<String>) {
    let (base, args) = inspect_ctx(case);
    let a: StartupInput = case.input();
    let a = a.accounts;
    let accounts = spectra_macos::startup::FixedAccounts {
        euid: a.euid,
        homes: a.homes,
        users: a.users,
        file_uid: a.file_uid,
        uuids: a.uuids,
        uuid_error: a.uuid_error,
    };
    let ctx = Ctx { runner: Arc::new(case.sequenced_runner()), accounts: Arc::new(accounts), ..base };
    (ctx, args)
}

/// `spectra startup` list, disable and enable over launchd plists, apps and a BTM store
/// (`tree.json` over `root/`) with launchctl, sfltool and codesign answers recorded from a
/// stateful launchd model: every source and its failures, owners, scopes, every refusal, the
/// launchctl outcomes of a change, usage errors and the Linux refusal.
#[test]
fn startup_matches_go_through_dispatch() {
    replay_cases("startup", 56, &startup_ctx);
}

/// A `startup-system` case's terminal and its input.
#[derive(Deserialize)]
struct StartupSystemInput {
    tty: bool,
    stdin: String,
}

/// `spectra startup disable|enable --scope system` through the helper client, over the startup
/// cases' launchd world: the plan, the prompt (yes, no, end of input), `--yes`, no terminal, JSON
/// with the plan on stderr, helper refusals and outcomes, rate limits and errors at either step,
/// and the `sudo launchctl` fallback without a helper or with one too old.
#[test]
fn startup_system_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("startup-system");
    assert_eq!(cases.len(), 31, "startup-system: a case was added or removed");
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let (base, args) = startup_ctx(case);
            let input: StartupSystemInput = case.input();
            let stdin: Arc<dyn spectra_cli::api::Stdin> = if input.tty {
                Arc::new(spectra_cli::api::TerminalStdin(input.stdin.into_bytes()))
            } else {
                Arc::new(spectra_cli::api::FixedStdin(input.stdin.into_bytes()))
            };
            let helper = recorded_helper(case);
            let ctx = Ctx { helper: Arc::clone(&helper) as Arc<dyn spectra_host::helperclient::HelperSource>, stdin, ..base };
            let (code, out, err) = run(&ctx, &args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .map_err(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
                .and_then(|()| check_helper_requests(case, &helper))
                .err()
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} startup-system cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// `spectra updates`, JSON and text, over install logs (`tree.json` over `root/`: plain, rotated
/// `.gz`, corrupt and denied) and a recorded `system_profiler` for `--history`: the window,
/// filters, truncation, Go's tie order, failures, flag errors and the Linux refusal.
#[test]
fn updates_matches_go_through_dispatch() {
    replay_cases("updates", 31, &inspect_ctx);
}

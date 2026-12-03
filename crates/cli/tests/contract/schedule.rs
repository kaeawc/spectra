//! - `schedule/`: `spectra schedule` with recorded writes, checked against `mutations.json`.

use std::sync::Arc;

use serde::Deserialize;
use spectra_cli::Ctx;
use spectra_contract::Case;

use super::{assert_case, ctx, expected_mutations, kind_of, run};

#[derive(Deserialize)]
struct ScheduleInput {
    args: Vec<String>,
    os: String,
    uid: i64,
    #[serde(default)]
    env: std::collections::BTreeMap<String, String>,
    exe: String,
    exe_error: String,
    #[serde(default)]
    mkdir_errors: Option<std::collections::BTreeMap<String, String>>,
    write_error: String,
    remove_error: String,
    remove_missing: bool,
}

/// Runs one schedule case: the plist writes through a logging `ctx.schedule`, recorded
/// `launchctl` answers with every call logged.
fn run_schedule_case(case: &Case) -> Result<(), String> {
    use spectra_macos::schedule::FixedSchedule;
    let input: ScheduleInput = case.input();
    let mut source = FixedSchedule::new(&input.exe);
    if !input.exe_error.is_empty() {
        source.executable = Err(input.exe_error.clone());
    }
    source.mkdir_errors = input.mkdir_errors.unwrap_or_default().into_iter().collect();
    source.write_error = (!input.write_error.is_empty()).then(|| input.write_error.clone());
    if input.remove_missing {
        source.remove_error = Some((
            format!(
                "remove {}/Library/LaunchAgents/dev.spectra.snapshot.plist: no such file or directory",
                input.env.get("HOME").cloned().unwrap_or_default()
            ),
            true,
        ));
    } else if !input.remove_error.is_empty() {
        source.remove_error = Some((input.remove_error.clone(), false));
    }
    let log = source.log.clone();
    let ctx = Ctx {
        env: Arc::new(spectra_base::env::MapEnv(input.env)),
        runner: Arc::new(spectra_macos::mutlog::LoggingRunner { inner: case.runner(), log: log.clone() }),
        system: Arc::new(spectra_host::syslimits::FixedSystem { uid: input.uid }),
        schedule: Arc::new(source),
        ..ctx(case, kind_of(&input.os), "test")
    };
    let (code, out, err) = run(&ctx, &input.args);
    std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
        .map_err(|e| e.downcast_ref::<String>().cloned().unwrap_or_default())?;
    let (want, got) = (expected_mutations(case), log.entries());
    if want != got {
        return Err(format!("{}: mutations differ from the Go build\n  go:   {want:?}\n  rust: {got:?}", case.name));
    }
    Ok(())
}

/// `spectra schedule` install (loaded, `--no-load`, every failure), uninstall, status,
/// print-plist, interval and flag errors, a missing `$HOME` and the Linux refusal: stdout,
/// stderr, exit code and the same writes and launchctl calls in the same order as Go.
#[test]
fn schedule_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("schedule");
    assert_eq!(cases.len(), 33, "schedule: a case was added or removed");
    let failed: Vec<String> = cases.iter().filter_map(|case| run_schedule_case(case).err()).collect();
    assert!(failed.is_empty(), "{} of {} schedule cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

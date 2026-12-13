//! - `unsupported/`: `spectra <macOS-only command> --json` on Linux;
//! - `unsupported-text/`: the same commands without `--json`, which report on stderr.

use serde::Deserialize;
use spectra_base::hostos::Kind;

use super::{assert_case, ctx, run};

#[derive(Deserialize)]
struct JsonInput {
    command: String,
    os: String,
}

#[test]
fn unsupported_json_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("unsupported");
    assert_eq!(cases.len(), 19);
    for case in &cases {
        let input: JsonInput = case.input();
        assert_eq!(input.os, "linux");
        if let Some(cmd) = ungated(&input.command) {
            assert!(spectra_cli::unsupported::command_report(cmd, Kind::Linux).is_none(), "{}: {cmd} is gated on Linux again", case.name);
            continue;
        }
        let ctx = ctx(case, Kind::Linux, "test");
        for args in [vec![input.command.clone(), "--json".to_string()], vec![input.command.clone(), "-json".into(), "1234".into()]] {
            let (code, out, err) = run(&ctx, &args);
            assert_case(case, code, &out, &err);
            assert!(err.is_empty(), "{}: JSON mode writes nothing on stderr", case.name);
        }
    }
}

/// Commands Go gated off macOS that now run on Linux: `logs` reads the systemd journal,
/// `services` systemd's units, `schedule` drives a systemd user timer, `startup` lists and
/// changes systemd units and `updates` reads the package manager's log (#1028). Their recorded
/// unsupported answers stay as the record of the Go build; the replay checks that the gate lets
/// them through instead (`logs/linux-*`, `services/linux-*`, `schedule/linux-*`,
/// `startup/linux-*` and `updates/linux-*` cover what they print now).
fn ungated(command: &str) -> Option<&str> {
    matches!(command, "logs" | "schedule" | "services" | "startup" | "updates").then_some(command)
}

#[derive(Deserialize)]
struct TextInput {
    args: Vec<String>,
    os: String,
}

#[test]
fn unsupported_text_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("unsupported-text");
    assert_eq!(cases.len(), 19);
    for case in &cases {
        let input: TextInput = case.input();
        assert_eq!(input.os, "linux");
        assert!(case.expected_stderr().is_some_and(|e| !e.is_empty()), "{}: no expected.stderr", case.name);
        if let Some(cmd) = input.args.first().and_then(|c| ungated(c)) {
            assert!(spectra_cli::unsupported::command_report(cmd, Kind::Linux).is_none(), "{}: {cmd} is gated on Linux again", case.name);
            continue;
        }
        let (code, out, err) = run(&ctx(case, Kind::Linux, "test"), &input.args);
        assert_case(case, code, &out, &err);
    }
}

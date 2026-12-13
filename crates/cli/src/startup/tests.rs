use std::sync::Arc;

use spectra_base::hostos::Kind;
use spectra_host::helperclient::{Exchange, ExchangeError, RecordedHelper};

use crate::api::{Ctx, FixedStdin, TerminalStdin};

fn run_with(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run(&args, ctx, &mut out, &mut err);
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

fn prepare(result: &str) -> Exchange {
    Exchange { method: "helper.launchd.system.prepare".into(), result: Some(result.into()), ..Exchange::default() }
}

const PLAN: &str = r#"{"label":"com.example.d","action":"disable","refused":false,"token":"tok","target":{"plist_path":"/Library/LaunchDaemons/com.example.d.plist","plist_sha256":"ab","program":"/Applications/D.app/Contents/MacOS/d","bundle_path":"/Applications/D.app","bundle_id":"com.example.D","team_id":"TEAM"},"before":{"loaded":true,"running":true,"disabled":false,"pid":42},"planned":[["launchctl","disable","system/com.example.d"]]}"#;

fn make(helper: RecordedHelper, stdin: Arc<dyn crate::api::Stdin>) -> (Ctx, Arc<RecordedHelper>) {
    let helper = Arc::new(helper);
    let ctx = Ctx { os: Kind::Darwin, helper: Arc::clone(&helper) as _, stdin, ..Ctx::system("test") };
    (ctx, helper)
}

// Go: TestStartupSystemNoTTYWithoutYesRefuses. The token is never used without confirmation.
#[test]
fn without_a_terminal_a_change_needs_yes() {
    let (ctx, helper) = make(RecordedHelper::new(vec![prepare(PLAN)]), Arc::new(FixedStdin(Vec::new())));
    let (code, out, err) = run_with(&ctx, &["startup", "disable", "com.example.d", "--scope", "system"]);
    assert_eq!(code, 3);
    assert!(
        out.starts_with("System launch daemon com.example.d\n  plist:   /Library/LaunchDaemons/com.example.d.plist (sha256 ab)\n"),
        "{out}"
    );
    assert!(out.contains("  now:     enabled,loaded,running (pid 42)\nWill run:\n  launchctl disable system/com.example.d\n"), "{out}");
    assert_eq!(err, "startup disable: not changed: confirmation needs a terminal; pass --yes to confirm without one\n");
    assert_eq!(helper.sent().len(), 1);
}

// Go: TestStartupSystemTTYNo and TestStartupSystemTTYYes.
#[test]
fn a_declined_prompt_changes_nothing_and_an_accepted_one_runs_the_change() {
    let (ctx, helper) = make(RecordedHelper::new(vec![prepare(PLAN)]), Arc::new(TerminalStdin(b"n\n".to_vec())));
    let (code, out, _) = run_with(&ctx, &["startup", "disable", "com.example.d", "--scope", "system"]);
    assert_eq!(code, 3);
    assert!(out.ends_with("Disable com.example.d for all users? [y/N] Not changed.\n"), "{out}");
    assert_eq!(helper.sent().len(), 1);

    let change = Exchange {
        method: "helper.launchd.system.disable".into(),
        result: Some(r#"{"action":"disable","label":"com.example.d","domain":"system","via":"helper","refused":false,"commands":[{"argv":["launchctl","disable","system/com.example.d"],"exit_code":0}],"pending":false,"after":{"loaded":true,"running":false,"disabled":true,"pid":0},"mismatch":"","outcome":"ok"}"#.into()),
        ..Exchange::default()
    };
    let (ctx, helper) = make(RecordedHelper::new(vec![prepare(PLAN), change]), Arc::new(TerminalStdin(b"YES".to_vec())));
    let (code, out, err) = run_with(&ctx, &["startup", "disable", "com.example.d", "--scope", "system"]);
    assert_eq!((code, err.as_str()), (0, ""));
    assert!(
        out.ends_with(
            "[y/N] ran: launchctl disable system/com.example.d (exit 0) via helper\ncom.example.d is now disabled,loaded,not running\n"
        ),
        "{out}"
    );
    let sent = helper.sent();
    assert_eq!(sent[1], ("helper.launchd.system.disable".to_string(), serde_json::json!({"token": "tok"})));
}

// Go: TestStartupSystemRateLimitedExitOne.
#[test]
fn a_rate_limited_helper_is_an_error() {
    let ex = Exchange {
        method: "helper.launchd.system.prepare".into(),
        error: Some(ExchangeError { kind: "rpc".into(), code: -32001, message: "rate limited".into() }),
        ..Exchange::default()
    };
    let (ctx, _) = make(RecordedHelper::new(vec![ex]), Arc::new(FixedStdin(Vec::new())));
    let (code, out, err) = run_with(&ctx, &["startup", "enable", "com.example.d", "--scope", "system", "--yes"]);
    assert_eq!((code, out.as_str()), (1, ""));
    assert_eq!(err, "startup enable: too many changes; try again later (helper error -32001: rate limited)\n");
}

#[test]
fn usage_errors_come_before_the_helper() {
    let (ctx, helper) = make(RecordedHelper::new(Vec::new()), Arc::new(FixedStdin(Vec::new())));
    assert_eq!(run_with(&ctx, &["startup", "disable", "--scope", "system"]).0, 2);
    assert!(helper.sent().is_empty());
}

fn linux_ctx(helper: RecordedHelper, stdin: Arc<dyn crate::api::Stdin>) -> (Ctx, Arc<RecordedHelper>) {
    use spectra_base::proc::{FakeRunner, match_prefix};
    let runner = FakeRunner::new();
    runner.on_stdout(match_prefix("systemctl", &["list-unit-files"]), r#"[{"unit_file":"docker.service","state":"enabled"}]"#);
    runner.on_stdout(
        match_prefix("systemctl", &["show"]),
        "Id=docker.service\nLoadState=loaded\nFragmentPath=/lib/systemd/system/docker.service\nUnitFileState=enabled\n",
    );
    runner.on_stdout(match_prefix("systemctl", &["--user", "list-unit-files"]), "[]");
    let helper = Arc::new(helper);
    let ctx = Ctx { os: Kind::Linux, helper: Arc::clone(&helper) as _, runner: Arc::new(runner), stdin, ..Ctx::system("test") };
    (ctx, helper)
}

const UNIT_PLAN: &str = r#"{"label":"docker.service","action":"disable","refused":false,"token":"tok","target":{"plist_path":"/lib/systemd/system/docker.service","plist_sha256":"ab","program":"/usr/bin/dockerd","bundle_path":"","bundle_id":"","team_id":""},"before":{"loaded":true,"running":true,"disabled":false,"pid":42},"planned":[["systemctl","disable","--now","--","docker.service"]]}"#;

// On Linux, --scope system asks the helper's systemd methods, never the launchd ones.
#[test]
fn linux_system_scope_changes_a_unit_through_the_helper() {
    let change = Exchange {
        method: "helper.systemd.system.disable".into(),
        result: Some(r#"{"action":"disable","label":"docker.service","domain":"system","via":"spectra-helper","refused":false,"commands":[{"argv":["systemctl","disable","--now","--","docker.service"],"exit_code":0}],"pending":false,"after":{"loaded":false,"running":false,"disabled":true,"pid":0},"mismatch":"","outcome":"ok"}"#.into()),
        ..Exchange::default()
    };
    let prep = Exchange { method: "helper.systemd.system.prepare".into(), result: Some(UNIT_PLAN.into()), ..Exchange::default() };
    let (ctx, helper) = linux_ctx(RecordedHelper::new(vec![prep, change]), Arc::new(TerminalStdin(b"y\n".to_vec())));
    let (code, out, err) = run_with(&ctx, &["startup", "disable", "docker.service", "--scope", "system"]);
    assert_eq!((code, err.as_str()), (0, ""), "{out}");
    assert_eq!(
        out,
        "System unit docker.service\n  unit file: /lib/systemd/system/docker.service (sha256 ab)\n  program:   /usr/bin/dockerd\n  \
         now:       enabled,active (pid 42)\nWill run:\n  systemctl disable --now -- docker.service\n\
         Disable docker.service for all users? [y/N] ran: systemctl disable --now -- docker.service (exit 0) via spectra-helper\n\
         docker.service is now disabled,inactive\n"
    );
    let sent = helper.sent();
    assert_eq!(sent[0], ("helper.systemd.system.prepare".to_string(), serde_json::json!({"unit": "docker.service", "action": "disable"})));
    assert_eq!(sent[1], ("helper.systemd.system.disable".to_string(), serde_json::json!({"token": "tok"})));
}

// Without the helper, --scope system on Linux prints the sudo command and the install hint.
#[test]
fn linux_system_scope_without_the_helper_prints_the_sudo_command() {
    let unavailable = Exchange {
        method: "helper.systemd.system.prepare".into(),
        error: Some(ExchangeError { kind: "unavailable".into(), ..ExchangeError::default() }),
        ..Exchange::default()
    };
    let (ctx, helper) = linux_ctx(RecordedHelper::new(vec![unavailable]), Arc::new(FixedStdin(Vec::new())));
    let (code, out, err) = run_with(&ctx, &["startup", "disable", "docker.service", "--scope", "system", "--yes"]);
    assert_eq!((code, err.as_str()), (3, ""));
    assert!(
        out.ends_with(
            "Run:\n  sudo systemctl disable --now -- docker.service\nThe privileged helper can make this change after verifying the unit: sudo spectra install-helper\n"
        ),
        "{out}"
    );
    assert_eq!(helper.sent().len(), 1);

    // Without --scope system the helper is never asked.
    let (ctx, helper) = linux_ctx(RecordedHelper::new(Vec::new()), Arc::new(FixedStdin(Vec::new())));
    let (code, out, _) = run_with(&ctx, &["startup", "disable", "docker.service"]);
    assert_eq!(code, 3);
    assert!(out.ends_with("Run:\n  sudo systemctl disable --now -- docker.service\n"), "{out}");
    assert!(helper.sent().is_empty());
}

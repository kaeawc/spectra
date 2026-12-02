use std::sync::Arc;

use spectra_base::env::MapEnv;
use spectra_base::hostos::Kind;

use super::*;
use crate::Ctx;

fn ctx(os: Kind, env: &[(&str, &str)], src: FixedInstallHelper) -> Ctx {
    Ctx { os, env: Arc::new(MapEnv::new(env.iter().copied())), helper_install: Arc::new(src), ..Ctx::system("test") }
}

fn fixed() -> FixedInstallHelper {
    FixedInstallHelper { executable: Ok("/opt/spectra/bin/spectra".into()), ..FixedInstallHelper::default() }
}

fn run_on(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let args: Vec<String> = std::iter::once("install-helper").chain(args.iter().copied()).map(String::from).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run(&args, ctx, &mut out, &mut err);
    (code, String::from_utf8_lossy(&out).into_owned(), String::from_utf8_lossy(&err).into_owned())
}

// Go: TestHelperInstallUserPrefersSudoUser and TestHelperInstallUserFallsBackToUser.
#[test]
fn the_group_member_is_the_sudo_caller_else_user() {
    let log = |env: &[(&str, &str)]| {
        let src = fixed();
        let l = src.log.clone();
        let c = ctx(Kind::Darwin, env, src);
        run_on(&c, &[]);
        l.entries()
            .into_iter()
            .find(|m| m.args.first().map(String::as_str) == Some("-o") && m.args.get(1).map(String::as_str) == Some("edit"))
    };
    assert_eq!(log(&[("SUDO_USER", "alice"), ("USER", "root")]).map(|m| m.args[3].clone()), Some("alice".into()));
    assert_eq!(log(&[("USER", "bob")]).map(|m| m.args[3].clone()), Some("bob".into()));
    assert!(log(&[("SUDO_USER", "root")]).is_none(), "root is never added to the group");
    assert!(log(&[]).is_none());
}

// Go: TestHelperNewsyslogContent.
#[test]
fn newsyslog_rotates_the_helper_log() {
    assert_eq!(NEWSYSLOG_CONTENT, "/var/log/spectra-helper.log\troot:wheel\t640\t7\t1024\t*\tJ\n");
}

// Go: TestInstallRootTextFileCopiesTemporaryContent.
#[test]
fn root_text_files_are_copied_from_a_temp_file() {
    let src = fixed();
    install_text(&src, "/etc/newsyslog.d/spectra-helper.conf", NEWSYSLOG_CONTENT).expect("install");
    let log = src.log.entries();
    assert_eq!(log.len(), 3);
    assert_eq!((log[0].op.as_str(), log[0].path.as_str(), log[0].data.as_str()), ("write", "/tmp/spectra-helper-1", NEWSYSLOG_CONTENT));
    assert_eq!(
        (log[1].name.as_str(), log[1].args.clone()),
        ("cp", vec!["/tmp/spectra-helper-1".to_string(), "/etc/newsyslog.d/spectra-helper.conf".to_string()])
    );
    assert_eq!((log[2].op.as_str(), log[2].path.as_str()), ("remove", "/tmp/spectra-helper-1"));
}

// Go: TestInstallHelperDenylistWritesDefaultOnlyWhenAbsent.
#[test]
fn the_default_denylist_is_written_only_when_absent() {
    let mut src = fixed();
    src.stat_errors.insert(DENYLIST_PATH.into(), "stat: no such file or directory".into());
    install_denylist(&src).expect("denylist");
    let runs: Vec<String> =
        src.log.entries().iter().filter(|m| m.op == "run").map(|m| format!("{} {}", m.name, m.args.join(" "))).collect();
    assert_eq!(
        runs,
        [
            format!("mkdir -p {DENYLIST_DIR}"),
            format!("chown root:wheel {DENYLIST_DIR}"),
            format!("chmod 755 {DENYLIST_DIR}"),
            format!("cp /tmp/spectra-helper-1 {DENYLIST_PATH}"),
            format!("chown root:wheel {DENYLIST_PATH}"),
            format!("chmod 644 {DENYLIST_PATH}"),
        ]
    );
    assert_eq!(src.log.entries()[3].data, spectra_helper::launchd::DEFAULT_DENYLIST_PLIST);
    let existing = fixed();
    install_denylist(&existing).expect("denylist");
    assert_eq!(existing.log.entries().len(), 3, "an existing denylist is never overwritten");
}

// Go: TestInstallHelperRunsExpectedRootOperations.
#[test]
fn install_runs_the_expected_root_operations() {
    let src = fixed();
    let log = src.log.clone();
    let c = ctx(Kind::Darwin, &[("SUDO_USER", "alice")], src);
    let (code, out, err) = run_on(&c, &[]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("spectra-helper installed successfully.") && err.starts_with("This requires administrator privilege."));
    let runs: Vec<String> = log.entries().iter().filter(|m| m.op == "run").map(|m| format!("{} {}", m.name, m.args.join(" "))).collect();
    assert_eq!(
        runs,
        [
            "dseditgroup -o read _spectra",
            "dseditgroup -o edit -a alice -t user _spectra",
            "mkdir -p /Library/PrivilegedHelperTools",
            "cp /opt/spectra/bin/spectra-helper /Library/PrivilegedHelperTools/spectra-helper",
            "chown root:wheel /Library/PrivilegedHelperTools/spectra-helper",
            "chmod 755 /Library/PrivilegedHelperTools/spectra-helper",
            "cp /tmp/spectra-helper-1 /Library/LaunchDaemons/dev.spectra.helper.plist",
            "cp /tmp/spectra-helper-2 /etc/newsyslog.d/spectra-helper.conf",
            "mkdir -p /Library/Application Support/Spectra",
            "chown root:wheel /Library/Application Support/Spectra",
            "chmod 755 /Library/Application Support/Spectra",
            "launchctl load -w /Library/LaunchDaemons/dev.spectra.helper.plist",
        ]
    );
    let temps: Vec<String> = log.entries().iter().filter(|m| m.op == "write").map(|m| m.data.clone()).collect();
    assert_eq!(temps, [PLIST_CONTENT, NEWSYSLOG_CONTENT]);
    assert_eq!(log.entries().iter().filter(|m| m.op == "remove").count(), 2, "every temp file is cleaned up");
}

// Go: TestInstallHelperCreatesMissingGroup.
#[test]
fn install_creates_a_missing_group() {
    let mut src = fixed();
    src.root_errors.insert("dseditgroup -o read _spectra".into(), "no group".into());
    let log = src.log.clone();
    assert_eq!(run_on(&ctx(Kind::Darwin, &[], src), &[]).0, 0);
    let first: Vec<String> = log.entries().iter().take(2).map(|m| format!("{} {}", m.name, m.args.join(" "))).collect();
    assert_eq!(first, ["dseditgroup -o read _spectra", "dseditgroup -o create _spectra"]);
}

// Go: TestInstallHelperReportsMissingHelperBinary.
#[test]
fn install_needs_the_helper_beside_spectra() {
    let mut src = fixed();
    src.stat_errors.insert("/opt/spectra/bin/spectra-helper".into(), "stat: no such file".into());
    let log = src.log.clone();
    let (code, _, err) = run_on(&ctx(Kind::Darwin, &[], src), &[]);
    assert_eq!(code, 1);
    assert_eq!(
        err,
        "install-helper: spectra-helper binary not found at /opt/spectra/bin/spectra-helper\nBuild it with: cargo build --release -p kae-spectra-helper\n"
    );
    assert!(log.entries().is_empty());
}

// Go: TestUninstallHelperRunsExpectedRootOperations.
#[test]
fn uninstall_runs_the_expected_root_operations() {
    let src = fixed();
    let log = src.log.clone();
    let (code, out, _) = run_on(&ctx(Kind::Darwin, &[], src), &["uninstall"]);
    assert_eq!(code, 0);
    assert!(out.ends_with("\nspectra-helper uninstalled.\n"));
    let runs: Vec<String> = log.entries().iter().map(|m| format!("{} {}", m.name, m.args.join(" "))).collect();
    assert_eq!(
        runs,
        [
            "launchctl unload -w /Library/LaunchDaemons/dev.spectra.helper.plist",
            "rm -f /Library/LaunchDaemons/dev.spectra.helper.plist",
            "rm -f /etc/newsyslog.d/spectra-helper.conf",
            "rm -f /Library/PrivilegedHelperTools/spectra-helper",
        ]
    );
}

// Go: TestInstallHelperCanRequireDeveloperIDSignature, ...RejectsNonDeveloperIDSignature and
// ...RequireSignedEnv.
#[test]
fn a_developer_id_signature_can_be_required() {
    let signed = || {
        let mut src = fixed();
        src.check_out.insert(
            "codesign -dv --verbose=4 /opt/spectra/bin/spectra-helper".into(),
            "Authority=Developer ID Application: Example, Inc. (ABCDE12345)\n".into(),
        );
        src
    };
    let src = signed();
    let log = src.log.clone();
    assert_eq!(run_on(&ctx(Kind::Darwin, &[], src), &["--require-signed"]).0, 0);
    let checks: Vec<String> =
        log.entries().iter().filter(|m| m.op == "check").map(|m| format!("{} {}", m.name, m.args.join(" "))).collect();
    assert_eq!(
        checks,
        [
            "codesign -dv --verbose=4 /opt/spectra/bin/spectra-helper",
            "codesign --verify --strict --verbose=2 /opt/spectra/bin/spectra-helper"
        ]
    );

    let src = signed();
    let log = src.log.clone();
    assert_eq!(run_on(&ctx(Kind::Darwin, &[("SPECTRA_REQUIRE_SIGNED_HELPER", "true")], src), &[]).0, 0);
    assert_eq!(log.entries().iter().filter(|m| m.op == "check").count(), 2);

    let mut dev = fixed();
    dev.check_out
        .insert("codesign -dv --verbose=4 /opt/spectra/bin/spectra-helper".into(), "Authority=Apple Development: Example\n".into());
    let log = dev.log.clone();
    let (code, _, err) = run_on(&ctx(Kind::Darwin, &[], dev), &["--require-signed"]);
    assert_eq!(code, 1);
    assert!(err.contains("not with a Developer ID Application certificate"), "{err}");
    assert!(log.entries().iter().all(|m| m.op == "check"), "nothing ran as root");
}

// Go: TestHelperStatusUsesInjectedClient and TestHelperStatusUnavailable.
#[test]
fn status_asks_the_helper() {
    let src =
        FixedInstallHelper { available: true, health: Ok(serde_json::from_str(r#"{"ok":true,"helper":true}"#).expect("map")), ..fixed() };
    assert_eq!(
        run_on(&ctx(Kind::Darwin, &[], src), &["--status"]),
        (0, "spectra-helper: running — map[helper:true ok:true]\n".into(), String::new())
    );
    assert_eq!(
        run_on(&ctx(Kind::Darwin, &[], fixed()), &["status"]),
        (1, "spectra-helper: not running (socket unreachable)\n".into(), String::new())
    );
    let failing = FixedInstallHelper { available: true, health: Err("helper error -32001: rate limit exceeded".into()), ..fixed() };
    assert_eq!(
        run_on(&ctx(Kind::Linux, &[], failing), &["--status"]),
        (1, String::new(), "spectra-helper health check failed: helper error -32001: rate limit exceeded\n".into())
    );
}

// Go: TestSudoCommandAllowedCoversHelperManagementCommands and TestSudoCommandAllowedLinux.
#[test]
fn sudo_runs_only_allowlisted_commands() {
    for name in ["chmod", "chown", "cp", "dseditgroup", "launchctl", "mkdir", "rm"] {
        assert!(sudo_allowed(Kind::Darwin, name), "{name}");
    }
    for name in ["groupadd", "usermod", "systemctl", "cp", "chown", "chmod", "mkdir", "rm"] {
        assert!(sudo_allowed(Kind::Linux, name), "{name}");
    }
    for name in ["dseditgroup", "launchctl", "bash", "sh", "rm -rf"] {
        assert!(!sudo_allowed(Kind::Linux, name), "{name}");
    }
    assert!(!sudo_allowed(Kind::Darwin, "systemctl") && !sudo_allowed(Kind::Darwin, "sh"));
}

// Go: TestSudoRunRejectsNonAllowlistedCommand: refused before sudo is started.
#[test]
fn the_real_sudo_refuses_a_command_off_the_list() {
    assert_eq!(HostInstallHelper.run_root("sh", &["-c", "echo should-not-run"]), Err("sudo command \"sh\" is not allowlisted".into()));
}

// Go: TestTruthyEnv.
#[test]
fn truthy_env_values() {
    for v in ["1", "true", "TRUE", "yes", "on", " y ", "t"] {
        assert!(truthy(v), "{v}");
    }
    for v in ["", "0", "false", "no", "off", "2"] {
        assert!(!truthy(v), "{v}");
    }
}

// Go: TestInstallHelperLinuxRunsExpectedRootOperations, ...LinuxSkipsRootUser and
// TestUninstallHelperLinux.
#[test]
fn linux_installs_a_systemd_unit() {
    let src = fixed();
    let log = src.log.clone();
    assert_eq!(run_on(&ctx(Kind::Linux, &[("SUDO_USER", "alice")], src), &[]).0, 0);
    let runs: Vec<String> = log.entries().iter().filter(|m| m.op == "run").map(|m| format!("{} {}", m.name, m.args.join(" "))).collect();
    assert_eq!(
        runs,
        [
            "groupadd -f spectra",
            "usermod -aG spectra alice",
            "mkdir -p /usr/local/lib/spectra",
            "cp /opt/spectra/bin/spectra-helper /usr/local/lib/spectra/spectra-helper",
            "chown root:root /usr/local/lib/spectra/spectra-helper",
            "chmod 755 /usr/local/lib/spectra/spectra-helper",
            "cp /tmp/spectra-helper-1 /etc/systemd/system/spectra-helper.service",
            "systemctl daemon-reload",
            "systemctl enable --now spectra-helper.service",
        ]
    );
    assert_eq!(log.entries().iter().filter(|m| m.op == "write").map(|m| m.data.clone()).collect::<Vec<_>>(), [UNIT_CONTENT]);

    let src = fixed();
    let log = src.log.clone();
    run_on(&ctx(Kind::Linux, &[("SUDO_USER", "root")], src), &[]);
    assert!(log.entries().iter().all(|m| m.name != "usermod"));

    let src = fixed();
    let log = src.log.clone();
    assert_eq!(run_on(&ctx(Kind::Linux, &[], src), &["uninstall"]).0, 0);
    let runs: Vec<String> = log.entries().iter().map(|m| format!("{} {}", m.name, m.args.join(" "))).collect();
    assert_eq!(
        runs,
        [
            "systemctl disable --now spectra-helper.service",
            "rm -f /etc/systemd/system/spectra-helper.service",
            "systemctl daemon-reload",
            "rm -f /usr/local/lib/spectra/spectra-helper",
        ]
    );
}

#[test]
fn floats_print_as_go_v() {
    for (f, want) in [
        (1_000_000.0, "1e+06"),
        (123_456.0, "123456"),
        (1e21, "1e+21"),
        (0.0001, "0.0001"),
        (0.00001, "1e-05"),
        (2.5, "2.5"),
        (412.0, "412"),
        (-3.25, "-3.25"),
        (1_234_567.0, "1.234567e+06"),
        (0.0, "0"),
    ] {
        assert_eq!(go_float(f), want, "{f}");
    }
    let v: Value = serde_json::from_str(r#"{"b":[1,"x",null,true],"a":{"z":2.5}}"#).expect("json");
    assert_eq!(go_v(&v), "map[a:map[z:2.5] b:[1 x <nil> true]]");
    assert_eq!(go_map_v(None), "map[]");
}

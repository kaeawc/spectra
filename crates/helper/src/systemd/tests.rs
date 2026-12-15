use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use spectra_base::clock::FakeClock;
use spectra_base::proc::{Cmd, FakeRunner, Output, RunError, Runner, match_exact};

use super::*;
use crate::launchd::fs::{MODE_DIR, MODE_SYMLINK};
use crate::random::CountingRandom;
use crate::testworld::{FakeFs, Node, SharedBuf};

const UNIT: &str = "foo.service";
const UNIT_FILE: &str = "/lib/systemd/system/foo.service";
const UNIT_TEXT: &str = "[Unit]\nDescription=Foo\n[Service]\nExecStart=/usr/bin/foo\n[Install]\nWantedBy=multi-user.target\n";

fn dir(path: &str) -> Node {
    Node { path: path.into(), mode: MODE_DIR | 0o755, ino: path.len() as u64, ..Node::default() }
}

fn file(path: &str, data: &str, mode: u32) -> Node {
    Node { path: path.into(), mode, ino: 1000 + path.len() as u64, size: data.len() as i64, data: data.into(), ..Node::default() }
}

/// Ubuntu's merged /usr: /lib is a link to usr/lib, and systemd reports the unit under /lib.
fn world() -> Vec<Node> {
    vec![
        dir("/"),
        Node { path: "/lib".into(), mode: MODE_SYMLINK | 0o777, link: "/usr/lib".into(), ..Node::default() },
        dir("/usr"),
        dir("/usr/bin"),
        dir("/usr/lib"),
        dir("/usr/lib/systemd"),
        dir("/usr/lib/systemd/system"),
        file("/usr/lib/systemd/system/foo.service", UNIT_TEXT, 0o644),
        file("/usr/bin/foo", "elf", 0o755),
    ]
}

/// systemd: one unit whose state the changes flip, plus anything a test adds by name.
struct Systemd {
    state: Mutex<(String, String)>,
    extra: Mutex<Vec<(String, String)>>,
    calls: Mutex<Vec<Vec<String>>>,
    fail_change: bool,
}

impl Systemd {
    fn new(file_state: &str, active: &str) -> Arc<Systemd> {
        Arc::new(Systemd {
            state: Mutex::new((file_state.into(), active.into())),
            extra: Mutex::new(Vec::new()),
            calls: Mutex::new(Vec::new()),
            fail_change: false,
        })
    }

    fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn set(&self, file_state: &str, active: &str) {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = (file_state.into(), active.into());
    }
}

impl Runner for Systemd {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        let mut argv = vec![cmd.name.clone()];
        argv.extend(cmd.args.iter().cloned());
        self.calls.lock().unwrap_or_else(PoisonError::into_inner).push(argv);
        assert_eq!(cmd.name, "systemctl");
        let out = |s: String| Ok(Output { stdout: s.into_bytes(), ..Output::default() });
        match cmd.args.first().map(String::as_str) {
            Some("show") => {
                let unit = cmd.args.last().cloned().unwrap_or_default();
                if let Some((_, text)) = self.extra.lock().unwrap_or_else(PoisonError::into_inner).iter().find(|(u, _)| *u == unit) {
                    return out(text.clone());
                }
                if unit != UNIT {
                    return out(format!("Id={unit}\nLoadState=not-found\nUnitFileState=\nActiveState=inactive\nMainPID=0\n"));
                }
                let (fs, active) = self.state.lock().unwrap_or_else(PoisonError::into_inner).clone();
                let pid = if active == "active" { 42 } else { 0 };
                out(format!(
                    "Id={UNIT}\nLoadState=loaded\nUnitFileState={fs}\nActiveState={active}\nMainPID={pid}\nFragmentPath={UNIT_FILE}\nDropInPaths=\n\
                     ExecStart={{ path=/usr/bin/foo ; argv[]=/usr/bin/foo ; ignore_errors=no }}\nTriggers=\n"
                ))
            }
            Some(verb @ ("disable" | "enable")) => {
                if self.fail_change {
                    return Ok(Output { exit_code: 1, stderr: b"Failed to disable unit".to_vec(), ..Output::default() });
                }
                if verb == "disable" {
                    self.set("disabled", "inactive");
                } else {
                    self.set("enabled", "active");
                }
                Ok(Output { stderr: b"Removed /etc/systemd/system/multi-user.target.wants/foo.service.".to_vec(), ..Output::default() })
            }
            other => panic!("unexpected systemctl {other:?}"),
        }
    }
}

struct Rig {
    svc: Service,
    systemd: Arc<Systemd>,
    fs: Arc<FakeFs>,
    clock: Arc<FakeClock>,
    audit: SharedBuf,
}

fn rig_with(systemd: Arc<Systemd>, admins: &[u32]) -> Rig {
    let fs = Arc::new(FakeFs::new(&world()));
    let clock = Arc::new(FakeClock::new("2026-12-13T12:00:00Z".parse().expect("time")));
    let d = Dispatcher::new();
    let audit = SharedBuf::default();
    d.set_audit_writer(Box::new(audit.clone()));
    let admins = admins.to_vec();
    let svc = Service::new(
        Options {
            os: Kind::Linux,
            host: Kind::Linux,
            runner: Some(Arc::clone(&systemd) as Arc<dyn Runner>),
            fs: Some(Arc::clone(&fs) as Arc<dyn LaunchdFs>),
            clock: Some(Arc::clone(&clock) as Arc<dyn Clock>),
            random: Some(Arc::new(CountingRandom::default())),
            is_admin: Some(Arc::new(move |uid| Ok(admins.contains(&uid)))),
        },
        d.audit_log(),
    );
    Rig { svc, systemd, fs, clock, audit }
}

fn rig() -> Rig {
    rig_with(Systemd::new("enabled", "active"), &[1000])
}

fn audit_lines(r: &Rig) -> Vec<serde_json::Value> {
    String::from_utf8(r.audit.bytes()).expect("utf8").lines().map(|l| serde_json::from_str(l).expect("json")).collect()
}

#[test]
fn unit_names_are_plain_services_and_timers() {
    for ok in ["foo.service", "foo.timer", "docker.service", "a:b_c-d.e.service", "foo@bar.service"] {
        assert!(valid_unit(ok), "{ok}");
    }
    let long = format!("{}.service", "a".repeat(250));
    for bad in [
        "",
        "foo",
        "foo.target",
        ".service",
        "foo@.service",
        "-x.service",
        ".x.service",
        "../x.service",
        "a/b.service",
        "a b.service",
        "é.service",
        "a\\x2d.service",
        &long,
    ] {
        assert!(!valid_unit(bad), "{bad}");
    }
}

#[test]
fn the_denylist_covers_logins_the_bus_and_the_helper() {
    for unit in [
        HELPER_UNIT,
        "ssh.service",
        "sshd.service",
        "dbus.service",
        "systemd-journald.service",
        "getty@tty1.service",
        "user@1000.service",
        "NetworkManager.service",
        "ufw.service",
    ] {
        assert!(denylisted(unit), "{unit}");
    }
    for unit in ["docker.service", "cron.service", "apt-daily.timer", "nginx.service"] {
        assert!(!denylisted(unit), "{unit}");
    }
}

#[test]
fn params_are_strict() {
    assert_eq!(
        decode_prepare_params(br#"{"unit":"foo.service","action":"disable"}"#).expect("ok"),
        ("foo.service".into(), "disable".into())
    );
    for bad in [
        r#"{"unit":"foo.service","action":"restart"}"#,
        r#"{"unit":"foo","action":"disable"}"#,
        r#"{"label":"foo.service","action":"disable"}"#,
        r#"{"unit":"foo.service","action":"disable","x":1}"#,
        r#"[]"#,
    ] {
        let e = decode_prepare_params(bad.as_bytes()).expect_err(bad);
        assert_eq!(e.code, Some(CODE_INVALID_PARAMS), "{bad}");
    }
    assert_eq!(decode_execute_params(METHOD_SYSTEMD_DISABLE, br#"{"token":"abc"}"#).expect("ok"), "abc");
    assert!(decode_execute_params(METHOD_SYSTEMD_DISABLE, br#"{"token":""}"#).is_err());
}

#[test]
fn prepare_then_disable_runs_the_plan_and_verifies_it() {
    let r = rig();
    let p = r.svc.prepare(1000, UNIT, "disable").expect("prepare");
    assert!(!p.refused, "{p:?}");
    assert_eq!(p.planned, [["systemctl", "disable", "--now", "--", "foo.service"]]);
    let t = p.target.clone().expect("target");
    assert_eq!(t.plist_path, UNIT_FILE);
    assert_eq!(t.plist_sha256, crate::sha256::hex(UNIT_TEXT.as_bytes()));
    assert_eq!(t.program, "/usr/bin/foo");
    assert_eq!(
        p.before,
        Some(LaunchdState {
            loaded: true,
            running: true,
            disabled: false,
            pid: 42,
            path: UNIT_FILE.into(),
            program: "/usr/bin/foo".into()
        })
    );
    assert_eq!(p.expires_at, "2026-12-13T12:01:00Z");
    assert_eq!(r.svc.live_tokens(), 1);

    let res = r.svc.execute(1000, "disable", &p.token).expect("execute");
    assert_eq!((res.outcome.as_str(), res.mismatch.as_str(), res.refused), ("ok", "", false), "{res:?}");
    assert_eq!((res.label.as_str(), res.domain.as_str(), res.via.as_str()), (UNIT, "system", "spectra-helper"));
    let cmds = res.commands.clone().expect("commands");
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].argv, ["systemctl", "disable", "--now", "--", "foo.service"]);
    assert_eq!(res.after.as_ref().map(|a| (a.disabled, a.loaded)), Some((true, false)));
    assert_eq!(r.svc.live_tokens(), 0);
}

#[test]
fn tokens_are_single_use_and_the_audit_log_never_holds_one() {
    let r = rig();
    let p = r.svc.prepare(1000, UNIT, "disable").expect("prepare");
    assert_eq!(r.svc.execute(1000, "disable", &p.token).expect("execute").outcome, "ok");
    let again = r.svc.execute(1000, "disable", &p.token).expect("execute");
    assert_eq!((again.refused, again.reason.as_str()), (true, reason::TOKEN_INVALID));

    let lines = audit_lines(&r);
    let events: Vec<&str> = lines.iter().map(|l| l["event"].as_str().unwrap_or_default()).collect();
    assert_eq!(events, ["systemd.system.prepare", "systemd.system.disable", "systemd.system.disable"]);
    assert_eq!(lines[1]["outcome"], "ok");
    assert_eq!(lines[1]["unit_file"], UNIT_FILE);
    let text = String::from_utf8(r.audit.bytes()).expect("utf8");
    assert!(!text.contains(&p.token), "the audit log never carries the token");
}

#[test]
fn enable_checks_the_program_and_verifies_the_unit_enabled() {
    let r = rig_with(Systemd::new("disabled", "inactive"), &[1000]);
    let p = r.svc.prepare(1000, UNIT, "enable").expect("prepare");
    assert!(!p.refused, "{p:?}");
    let res = r.svc.execute(1000, "enable", &p.token).expect("execute");
    assert_eq!(res.outcome, "ok", "{res:?}");
    assert_eq!(res.after.as_ref().map(|a| a.disabled), Some(false));

    // A program a non-root user can replace is refused for enable, not for disable.
    r.fs.chown("/usr/bin/foo", 1000, 1000);
    let p = r.svc.prepare(1000, UNIT, "enable").expect("prepare");
    assert_eq!((p.refused, p.reason.as_str()), (true, reason::PROGRAM_WRITABLE), "{p:?}");
    assert_eq!(p.suggested, ["sudo systemctl enable --now -- foo.service"]);
    assert!(!r.svc.prepare(1000, UNIT, "disable").expect("prepare").refused);
}

#[test]
fn refusals_name_the_reason() {
    // Not an administrator.
    let r = rig();
    let p = r.svc.prepare(1001, UNIT, "disable").expect("prepare");
    assert_eq!((p.refused, p.reason.as_str()), (true, reason::NOT_ADMIN));
    assert!(p.token.is_empty());
    assert_eq!(r.svc.live_tokens(), 0);
    // Root needs no group.
    assert!(!r.svc.prepare(0, UNIT, "disable").expect("prepare").refused);

    // Denylisted, before systemd is asked.
    let r = rig();
    let p = r.svc.prepare(1000, "ssh.service", "disable").expect("prepare");
    assert_eq!(p.reason, reason::DENYLISTED);
    assert!(r.systemd.calls().is_empty());

    // Unknown.
    assert_eq!(rig().svc.prepare(1000, "nope.service", "disable").expect("prepare").reason, reason::UNKNOWN_LABEL);

    // Static units have nothing to enable or disable; masked ones are left alone.
    for (state, want) in [("static", reason::NO_INSTALL), ("enabled-runtime", reason::NO_INSTALL)] {
        let r = rig_with(Systemd::new(state, "active"), &[1000]);
        assert_eq!(r.svc.prepare(1000, UNIT, "disable").expect("prepare").reason, want, "{state}");
    }
    let r = rig();
    r.systemd.extra.lock().expect("lock").push(("m.service".into(), "Id=m.service\nLoadState=masked\nUnitFileState=masked\n".into()));
    assert_eq!(r.svc.prepare(1000, "m.service", "enable").expect("prepare").reason, reason::MASKED);

    // An alias names another unit.
    let r = rig();
    r.systemd
        .extra
        .lock()
        .expect("lock")
        .push(("bar.service".into(), format!("Id=foo.service\nLoadState=loaded\nUnitFileState=enabled\nFragmentPath={UNIT_FILE}\n")));
    assert_eq!(r.svc.prepare(1000, "bar.service", "disable").expect("prepare").reason, reason::ALIAS);

    // A unit file outside the system unit directories.
    let r = rig();
    r.systemd.extra.lock().expect("lock").push((
        "home.service".into(),
        "Id=home.service\nLoadState=loaded\nUnitFileState=enabled\nFragmentPath=/home/u/home.service\n".into(),
    ));
    let p = r.svc.prepare(1000, "home.service", "disable").expect("prepare");
    assert_eq!(p.reason, reason::SYSTEM_PATH, "{p:?}");
}

#[test]
fn unit_files_only_root_can_write() {
    let r = rig();
    r.fs.chown("/usr/lib/systemd/system/foo.service", 1000, 1000);
    let p = r.svc.prepare(1000, UNIT, "disable").expect("prepare");
    assert_eq!(p.reason, reason::UNIT_PERMISSIONS, "{p:?}");
    assert!(p.message.contains("is owned by uid 1000, not root"), "{}", p.message);

    let r = rig();
    r.fs.chown("/usr/lib/systemd", 1000, 1000);
    assert_eq!(r.svc.prepare(1000, UNIT, "disable").expect("prepare").reason, reason::UNIT_PERMISSIONS);

    let mut nodes = world();
    nodes.retain(|n| n.path != "/usr/lib/systemd/system/foo.service");
    nodes.push(file("/usr/lib/systemd/system/foo.service", UNIT_TEXT, 0o666));
    let r = rig();
    r.fs.replace(&nodes);
    let p = r.svc.prepare(1000, UNIT, "disable").expect("prepare");
    assert!(p.message.contains("writable by group or others (mode -rw-rw-rw-)"), "{}", p.message);
}

#[test]
fn a_target_that_changed_after_prepare_is_refused() {
    let r = rig();
    let p = r.svc.prepare(1000, UNIT, "disable").expect("prepare");
    let mut nodes = world();
    nodes.retain(|n| n.path != "/usr/lib/systemd/system/foo.service");
    nodes.push(file("/usr/lib/systemd/system/foo.service", "[Service]\nExecStart=/usr/bin/evil\n", 0o644));
    r.fs.replace(&nodes);
    let res = r.svc.execute(1000, "disable", &p.token).expect("execute");
    assert_eq!((res.refused, res.reason.as_str()), (true, reason::TARGET_CHANGED));
    assert_eq!(res.suggested, ["sudo systemctl disable --now -- foo.service"]);
    assert!(!r.systemd.calls().iter().any(|c| c[1] == "disable"), "nothing ran");

    // The unit's run state alone is not a change: a service may restart by itself.
    let r = rig();
    let p = r.svc.prepare(1000, UNIT, "disable").expect("prepare");
    r.systemd.set("enabled", "activating");
    assert_eq!(r.svc.execute(1000, "disable", &p.token).expect("execute").outcome, "ok");
}

#[test]
fn tokens_are_bound_to_the_caller_the_action_and_a_minute() {
    let r = rig_with(Systemd::new("enabled", "active"), &[1000, 1002]);
    let p = r.svc.prepare(1000, UNIT, "disable").expect("prepare");
    let res = r.svc.execute(1002, "disable", &p.token).expect("execute");
    assert_eq!(res.reason, reason::TOKEN_INVALID);

    let p = r.svc.prepare(1000, UNIT, "disable").expect("prepare");
    assert_eq!(r.svc.execute(1000, "enable", &p.token).expect("execute").reason, reason::TOKEN_INVALID);

    let p = r.svc.prepare(1000, UNIT, "disable").expect("prepare");
    r.clock.advance(Duration::from_secs(60));
    assert_eq!(r.svc.execute(1000, "disable", &p.token).expect("execute").reason, reason::TOKEN_EXPIRED);
}

#[test]
fn a_failed_command_is_an_error_outcome() {
    let systemd = Arc::new(Systemd {
        state: Mutex::new(("enabled".into(), "active".into())),
        extra: Mutex::new(Vec::new()),
        calls: Mutex::new(Vec::new()),
        fail_change: true,
    });
    let r = rig_with(systemd, &[1000]);
    let p = r.svc.prepare(1000, UNIT, "disable").expect("prepare");
    let res = r.svc.execute(1000, "disable", &p.token).expect("execute");
    assert_eq!(res.outcome, "error");
    assert_eq!(res.message, "systemctl disable --now -- foo.service exited 1: Failed to disable unit");
    assert_eq!(res.commands.expect("commands")[0].exit_code, 1);
}

#[test]
fn changes_are_rate_limited() {
    let r = rig();
    for _ in 0..10 {
        let _ = r.svc.execute(1000, "disable", "nope");
    }
    let e = r.svc.execute(1000, "disable", "nope").expect_err("limited");
    assert_eq!(e.code, Some(CODE_RATE_LIMITED));
}

#[test]
fn the_methods_are_unsupported_off_linux() {
    let d = Dispatcher::new();
    register(&d, Options { os: Kind::Darwin, host: Kind::Darwin, ..Options::default() });
    let out = d.handle(
        501,
        br#"{"jsonrpc":"2.0","id":1,"method":"helper.systemd.system.prepare","params":{"unit":"foo.service","action":"disable"}}"#,
    );
    let v: serde_json::Value = serde_json::from_slice(&out).expect("json");
    assert!(v["error"]["message"].as_str().unwrap_or_default().contains("helper.systemd.system"), "{v}");
}

#[test]
fn group_admin_reads_getent_then_id() {
    let fake = FakeRunner::new();
    let out = |s: &str| Output { stdout: s.as_bytes().to_vec(), ..Output::default() };
    fake.on(match_exact("getent", &["passwd", "1000"]), out("alice:x:1000:1000::/home/alice:/bin/bash\n"));
    fake.on(match_exact("id", &["-Gn", "--", "alice"]), out("alice adm sudo\n"));
    fake.on(match_exact("getent", &["passwd", "1001"]), out("bob:x:1001:1001::/home/bob:/bin/bash\n"));
    fake.on(match_exact("id", &["-Gn", "--", "bob"]), out("bob users\n"));
    fake.on(match_exact("getent", &["passwd", "1002"]), Output { exit_code: 2, ..Output::default() });
    fake.on(match_exact("getent", &["passwd", "1003"]), out("weird\n"));
    let is = group_admin(Arc::new(fake));
    assert_eq!(is(1000), Ok(true));
    assert_eq!(is(1001), Ok(false));
    assert_eq!(is(1002), Err("getent exited 2: ".into()));
    assert_eq!(is(1003), Err("getent: unexpected output \"weird\"".into()));
}

#[test]
fn enabling_a_timer_checks_the_program_of_the_service_it_triggers() {
    let r = rig_with(Systemd::new("enabled", "active"), &[1000]);
    let mut nodes = world();
    nodes.push(file("/usr/lib/systemd/system/foo.timer", "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n", 0o644));
    r.fs.replace(&nodes);
    r.systemd.extra.lock().expect("lock").push((
        "foo.timer".into(),
        "Id=foo.timer\nLoadState=loaded\nUnitFileState=disabled\nActiveState=inactive\nMainPID=0\nFragmentPath=/usr/lib/systemd/system/foo.timer\nTriggers=foo.service\n".into(),
    ));
    let p = r.svc.prepare(1000, "foo.timer", "enable").expect("prepare");
    assert!(!p.refused, "{p:?}");
    assert_eq!(p.planned, [["systemctl", "enable", "--now", "--", "foo.timer"]]);

    r.fs.chown("/usr/bin/foo", 1000, 1000);
    let p = r.svc.prepare(1000, "foo.timer", "enable").expect("prepare");
    assert_eq!(p.reason, reason::PROGRAM_WRITABLE, "{p:?}");
    assert!(p.message.starts_with("foo.service: program /usr/bin/foo "), "{}", p.message);
}

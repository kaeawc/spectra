use std::sync::{Arc, Mutex};

use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_base::fs::Fs;
use spectra_base::hostos::Kind;
use spectra_base::proc::{Output, RunError, Runner};

use super::*;
use crate::startup::{FixedAccounts, disable, enable};
use crate::testfs::MemFs;

const USER_FILES: &str = r#"[{"unit_file":"syncthing.service","state":"enabled","vendor_preset":"enabled"},
{"unit_file":"backup.timer","state":"enabled","vendor_preset":"enabled"},
{"unit_file":"backup.service","state":"static","vendor_preset":null},
{"unit_file":"pipewire@.service","state":"enabled","vendor_preset":"enabled"},
{"unit_file":"gpg-agent.socket","state":"enabled","vendor_preset":"enabled"},
{"unit_file":"tracker.service","state":"masked","vendor_preset":"enabled"}]"#;

const SYSTEM_FILES: &str = r#"[{"unit_file":"ssh.service","state":"enabled","vendor_preset":"enabled"},
{"unit_file":"cups.service","state":"disabled","vendor_preset":"enabled"},
{"unit_file":"systemd-journald.service","state":"static","vendor_preset":null}]"#;

fn user_show(syncthing_state: &str, active: &str, pid: i64) -> String {
    format!(
        "Id=backup.timer
LoadState=loaded
ActiveState=active
FragmentPath=/home/user/.config/systemd/user/backup.timer
UnitFileState=enabled
TimersCalendar={{ OnCalendar=*-*-* 03:15:00 ; next_elapse=Tue 2026-11-24 03:15:00 UTC }}

Id=syncthing.service
LoadState=loaded
ActiveState={active}
MainPID={pid}
ExecMainStatus=0
FragmentPath=/usr/lib/systemd/user/syncthing.service
UnitFileState={syncthing_state}
Restart=on-failure
ExecStart={{ path=/usr/bin/syncthing ; argv[]=/usr/bin/syncthing serve --no-browser ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }}

Id=tracker.service
LoadState=masked
ActiveState=inactive
MainPID=0
ExecMainStatus=0
FragmentPath=
UnitFileState=masked
Restart=no
"
    )
}

const SYSTEM_SHOW: &str = "Id=cups.service
LoadState=loaded
ActiveState=inactive
MainPID=0
ExecMainStatus=1
FragmentPath=/lib/systemd/system/cups.service
UnitFileState=disabled
Restart=no
ExecStart={ path=/usr/sbin/cupsd ; argv[]=/usr/sbin/cupsd -l ; ignore_errors=no }

Id=ssh.service
LoadState=loaded
ActiveState=active
MainPID=812
ExecMainStatus=0
FragmentPath=/lib/systemd/system/ssh.service
UnitFileState=enabled
Restart=on-failure
ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; ignore_errors=no }
";

/// A systemd that answers listings from its current state and flips it on enable or disable.
struct FakeSystemd {
    calls: Mutex<Vec<Vec<String>>>,
    /// syncthing's unit file state, active state and pid.
    syncthing: Mutex<(String, String, i64)>,
    /// What `systemctl --user <verb> --now` exits with.
    change_exit: i32,
    /// The user manager cannot be reached.
    no_user_bus: bool,
}

impl FakeSystemd {
    fn new() -> FakeSystemd {
        FakeSystemd {
            calls: Mutex::new(Vec::new()),
            syncthing: Mutex::new(("enabled".into(), "active".into(), 4242)),
            change_exit: 0,
            no_user_bus: false,
        }
    }

    fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().expect("lock").clone()
    }
}

fn ok(stdout: impl Into<Vec<u8>>) -> Result<Output, RunError> {
    Ok(Output { stdout: stdout.into(), ..Output::default() })
}

impl Runner for FakeSystemd {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        assert_eq!(cmd.name, SYSTEMCTL);
        self.calls.lock().expect("lock").push(cmd.args.clone());
        let a: Vec<&str> = cmd.args.iter().map(String::as_str).collect();
        let user = a.first() == Some(&"--user");
        let rest = if user { &a[1..] } else { &a[..] };
        if user && self.no_user_bus {
            return Ok(Output { stderr: b"Failed to connect to bus: No medium found".to_vec(), exit_code: 1, ..Output::default() });
        }
        match (user, rest.first().copied()) {
            (true, Some("list-unit-files")) => ok(USER_FILES),
            (false, Some("list-unit-files")) => ok(SYSTEM_FILES),
            (true, Some("show")) => {
                let s = self.syncthing.lock().expect("lock");
                ok(user_show(&s.0, &s.1, s.2))
            }
            (false, Some("show")) => ok(SYSTEM_SHOW),
            (true, Some(verb @ ("enable" | "disable"))) => {
                if self.change_exit == 0 {
                    *self.syncthing.lock().expect("lock") = if verb == "enable" {
                        ("enabled".into(), "active".into(), 5000)
                    } else {
                        ("disabled".into(), "inactive".into(), 0)
                    };
                }
                let stderr = if self.change_exit == 0 { Vec::new() } else { b"Failed".to_vec() };
                Ok(Output { exit_code: self.change_exit, stderr, ..Output::default() })
            }
            _ => panic!("unexpected systemctl {a:?}"),
        }
    }
}

struct World {
    fs: Arc<MemFs>,
    sd: Arc<FakeSystemd>,
    env: MapEnv,
    clock: FakeClock,
    accounts: FixedAccounts,
}

impl World {
    fn new(sd: FakeSystemd) -> World {
        World {
            fs: Arc::new(MemFs::new()),
            sd: Arc::new(sd),
            env: MapEnv::default(),
            clock: FakeClock::new(jiff::Timestamp::from_second(1_700_000_000).expect("time")),
            accounts: FixedAccounts { euid: 1000, ..FixedAccounts::default() },
        }
    }

    fn deps(&self) -> Deps<'_> {
        Deps {
            os: Kind::Linux,
            fs: Arc::clone(&self.fs) as Arc<dyn Fs>,
            runner: Arc::clone(&self.sd) as Arc<dyn Runner>,
            env: &self.env,
            clock: &self.clock,
            accounts: &self.accounts,
        }
    }

    fn list(&self, scope: &str) -> Report {
        crate::startup::list(&self.deps(), &Options { scope: scope.into(), ..Options::default() }).expect("linux lists")
    }
}

fn labels(rep: &Report) -> Vec<(&str, &str)> {
    rep.items.iter().map(|it| (it.label.as_str(), it.scope.as_str())).collect()
}

#[test]
fn units_with_an_install_section_are_listed_from_both_managers() {
    let w = World::new(FakeSystemd::new());
    let rep = w.list("all");
    assert_eq!(
        labels(&rep),
        [
            ("backup.timer", "user"),
            ("cups.service", "system"),
            ("ssh.service", "system"),
            ("syncthing.service", "user"),
            ("tracker.service", "user")
        ],
        "static units, templates and sockets are not startup items"
    );
    assert_eq!(rep.uid, 1000);
    assert!(rep.sources.iter().all(|s| s.status == STATUS_OK), "{:?}", rep.sources);
    assert!(w.sd.calls().iter().all(|c| !c.iter().any(|a| a == "enable" || a == "disable")), "a listing only reads");
}

#[test]
fn units_map_to_items() {
    let w = World::new(FakeSystemd::new());
    let rep = w.list("all");
    let get = |l: &str| rep.items.iter().find(|it| it.label == l).expect(l);

    let sync = get("syncthing.service");
    assert_eq!((sync.kind.as_str(), sync.domain.as_str(), sync.pid), (KIND_SERVICE, "user", 4242));
    assert_eq!(sync.triggers, [TRIGGER_KEEP_ALIVE, TRIGGER_LOGIN]);
    assert_eq!(sync.program, "/usr/bin/syncthing");
    assert_eq!(sync.program_arguments, ["/usr/bin/syncthing", "serve", "--no-browser"]);
    assert_eq!(sync.plist_path, "/usr/lib/systemd/user/syncthing.service");
    assert!(sync.run_at_load && !sync.disabled && sync.loaded && sync.running, "{sync:?}");

    let ssh = get("ssh.service");
    assert_eq!(ssh.triggers, [TRIGGER_KEEP_ALIVE, TRIGGER_BOOT], "a system unit starts at boot");

    let cups = get("cups.service");
    assert_eq!(
        (cups.trigger.as_str(), cups.last_exit.as_str(), cups.disabled_by.as_str()),
        (TRIGGER_ON_DEMAND, "1", "unit file state disabled")
    );
    assert!(cups.disabled && !cups.loaded && !cups.running, "{cups:?}");

    let timer = get("backup.timer");
    assert_eq!((timer.kind.as_str(), timer.trigger.as_str()), (KIND_TIMER, TRIGGER_CALENDAR));
    assert!(timer.loaded && !timer.running, "a waiting timer is active with no process");

    assert!(get("tracker.service").disabled, "masked");
}

#[test]
fn a_scope_asks_only_its_manager() {
    let w = World::new(FakeSystemd::new());
    assert_eq!(labels(&w.list("system")), [("cups.service", "system"), ("ssh.service", "system")]);
    assert!(w.sd.calls().iter().all(|c| c[0] != "--user"), "{:?}", w.sd.calls());
    let w = World::new(FakeSystemd::new());
    assert!(w.list("user").items.iter().all(|it| it.scope == Scope::User));
    assert!(w.sd.calls().iter().all(|c| c[0] == "--user"), "{:?}", w.sd.calls());
}

#[test]
fn one_show_call_names_the_startup_units_after_its_verb() {
    let w = World::new(FakeSystemd::new());
    let _ = w.list("user");
    let calls = w.sd.calls();
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert_eq!(calls[1][..3], ["--user", "show", SHOW_PROPERTIES]);
    assert_eq!(&calls[1][calls[1].len() - 4..], ["--", "backup.timer", "syncthing.service", "tracker.service"]);
}

#[test]
fn an_unreachable_user_manager_is_a_source_error_not_a_failure() {
    let w = World::new(FakeSystemd { no_user_bus: true, ..FakeSystemd::new() });
    let rep = w.list("all");
    assert_eq!(labels(&rep), [("cups.service", "system"), ("ssh.service", "system")]);
    let bad: Vec<&str> = rep.sources.iter().filter(|s| s.status == STATUS_ERROR).map(|s| s.name.as_str()).collect();
    assert_eq!(bad, ["systemctl --user"]);
}

#[test]
fn startup_units_read_json_and_the_old_table() {
    assert_eq!(startup_units(USER_FILES.as_bytes()), ["backup.timer", "syncthing.service", "tracker.service"]);
    let table = "UNIT FILE                 STATE    VENDOR PRESET\nssh.service               enabled  enabled\nfoo.service               static   -\nbar.timer                 disabled enabled\n\n3 unit files listed.\n";
    assert_eq!(startup_units(table.as_bytes()), ["bar.timer", "ssh.service"]);
    assert!(startup_units(b"").is_empty());
}

#[test]
fn an_interval_timer_triggers_on_its_period() {
    let mut p = Properties::new();
    p.insert("Id".into(), vec!["sync.timer".into()]);
    p.insert("UnitFileState".into(), vec!["enabled".into()]);
    p.insert(
        "TimersMonotonic".into(),
        vec!["{ OnBootUSec=5min ; next_elapse=0 }".into(), "{ OnUnitActiveUSec=1h ; next_elapse=0 }".into()],
    );
    assert_eq!(item_from_properties(&p, Scope::User).triggers, [TRIGGER_INTERVAL]);
    p.insert("TimersMonotonic".into(), vec!["{ OnBootUSec=5min ; next_elapse=0 }".into()]);
    assert_eq!(item_from_properties(&p, Scope::User).triggers, [TRIGGER_ON_DEMAND], "a boot delay alone does not repeat");
}

#[test]
fn disable_stops_and_disables_a_user_unit_and_verifies_it() {
    let w = World::new(FakeSystemd::new());
    let (res, err) = disable(&w.deps(), &Options::default(), "syncthing.service", "");
    assert_eq!(err, None);
    assert!(!res.refused && res.mismatch.is_empty(), "{res:?}");
    assert_eq!(res.domain, "user");
    assert_eq!(res.commands.len(), 1);
    assert_eq!(res.commands[0].argv, ["systemctl", "--user", "disable", "--now", "--", "syncthing.service"]);
    assert!(res.before.as_ref().is_some_and(|b| b.running && !b.disabled));
    assert!(res.after.as_ref().is_some_and(|a| a.disabled && !a.loaded && !a.running), "{:?}", res.after);
}

#[test]
fn enable_runs_enable_now() {
    let w = World::new(FakeSystemd::new());
    *w.sd.syncthing.lock().expect("lock") = ("disabled".into(), "inactive".into(), 0);
    let (res, err) = enable(&w.deps(), &Options::default(), "syncthing.service", "user");
    assert_eq!(err, None);
    assert_eq!(res.commands[0].argv, ["systemctl", "--user", "enable", "--now", "--", "syncthing.service"]);
    assert!(res.mismatch.is_empty() && res.after.as_ref().is_some_and(|a| a.running), "{res:?}");
}

#[test]
fn a_failed_change_is_an_error_with_the_state_still_reported() {
    let w = World::new(FakeSystemd { change_exit: 1, ..FakeSystemd::new() });
    let (res, err) = disable(&w.deps(), &Options::default(), "syncthing.service", "");
    assert_eq!(err.as_deref(), Some("systemctl --user disable --now -- syncthing.service exited 1: Failed"));
    assert_eq!(res.commands[0].exit_code, 1);
    assert_eq!(res.mismatch, "systemctl still reports the unit enabled");
}

#[test]
fn a_system_unit_is_refused_with_the_sudo_command() {
    for scope in ["", "system"] {
        let w = World::new(FakeSystemd::new());
        let (res, err) = disable(&w.deps(), &Options::default(), "ssh.service", scope);
        assert_eq!(err, None);
        assert!(res.refused, "{res:?}");
        assert_eq!((res.reason.as_str(), res.domain.as_str()), (REFUSE_SYSTEM, "system"));
        assert_eq!(res.suggested, ["sudo systemctl disable --now -- ssh.service"]);
        assert!(res.message.contains("/lib/systemd/system/ssh.service"), "{}", res.message);
        assert!(res.commands.is_empty());
    }
    let w = World::new(FakeSystemd::new());
    let (res, _) = enable(&w.deps(), &Options::default(), "syncthing.service", "system");
    assert_eq!(res.reason, REFUSE_UNKNOWN, "--scope system looks only at system units");
}

#[test]
fn unknown_labels_and_other_scopes_are_refused_without_running_anything() {
    let w = World::new(FakeSystemd::new());
    let (res, err) = disable(&w.deps(), &Options::default(), "nope.service", "");
    assert_eq!((err, res.reason.as_str()), (None, REFUSE_UNKNOWN));
    assert_eq!(res.message, "no startup unit named \"nope.service\"; run `spectra startup list` to see labels");
    let (res, _) = disable(&w.deps(), &Options::default(), "syncthing.service", "all");
    assert_eq!(res.reason, REFUSE_SCOPE);
    assert!(w.sd.calls().iter().all(|c| !c.iter().any(|a| a == "enable" || a == "disable")));
}

#[test]
fn a_change_needs_the_user_manager() {
    let w = World::new(FakeSystemd { no_user_bus: true, ..FakeSystemd::new() });
    let (res, err) = disable(&w.deps(), &Options::default(), "syncthing.service", "");
    assert_eq!(
        err.as_deref(),
        Some(
            "disable syncthing.service: can't read systemd state (systemctl --user: error list-unit-files: exited 1: Failed to connect to bus: No medium found)"
        )
    );
    assert!(res.commands.is_empty());
    let (res, err) = disable(&w.deps(), &Options::default(), "ssh.service", "system");
    assert_eq!((err, res.reason.as_str()), (None, REFUSE_SYSTEM), "a system refusal does not need the user manager");
}

#[test]
fn a_label_is_passed_after_the_option_terminator() {
    assert_eq!(system_manual_commands("enable", "a b.service"), ["sudo systemctl enable --now -- 'a b.service'"]);
}

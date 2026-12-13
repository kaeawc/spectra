use jiff::Timestamp;
use jiff::tz::TimeZone;
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, match_exact, match_prefix};

use super::*;
use crate::services::{Filter, Options, report};
use crate::testfs::MemFs;

const LIST_UNITS: &str = r#"[{"unit":"ssh.service","load":"loaded","active":"active","sub":"running","description":"OpenBSD Secure Shell server"},
{"unit":"backup.timer","load":"loaded","active":"active","sub":"waiting","description":"Nightly backup"},
{"unit":"ghost.service","load":"not-found","active":"inactive","sub":"dead","description":"ghost.service"}]"#;

const LIST_UNIT_FILES: &str = r#"[{"unit_file":"ssh.service","state":"enabled","vendor_preset":"enabled"},
{"unit_file":"backup.service","state":"static","vendor_preset":null},
{"unit_file":"getty@.service","state":"enabled","vendor_preset":"enabled"},
{"unit_file":"cups.socket","state":"enabled","vendor_preset":"enabled"}]"#;

const SHOW: &str = "Id=backup.service
LoadState=loaded
MainPID=0
ExecMainStatus=1
FragmentPath=/lib/systemd/system/backup.service
UnitFileState=static
Restart=no
ExecStart={ path=/usr/local/bin/backup ; argv[]=/usr/local/bin/backup --full /srv ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }

Id=backup.timer
LoadState=loaded
FragmentPath=/lib/systemd/system/backup.timer
UnitFileState=enabled
Unit=backup.service
TimersCalendar={ OnCalendar=*-*-* 03:15:00 ; next_elapse=Tue 2026-11-24 03:15:00 UTC }
TimersCalendar={ OnCalendar=Sat *-*-* 12:00:00 ; next_elapse=Sat 2026-11-28 12:00:00 UTC }
TimersMonotonic={ OnBootUSec=5min ; next_elapse=0 }
TimersMonotonic={ OnUnitActiveUSec=1h 30min ; next_elapse=0 }

Id=ghost.service
LoadState=not-found

Id=ssh.service
LoadState=loaded
MainPID=812
ExecMainStatus=0
FragmentPath=/lib/systemd/system/ssh.service
UnitFileState=enabled
Restart=on-failure
ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
";

fn now() -> Timestamp {
    Timestamp::from_second(1_795_424_400).expect("time")
}

fn system_runner() -> FakeRunner {
    let runner = FakeRunner::new();
    runner.on_stdout(match_prefix(SYSTEMCTL, &["list-units"]), LIST_UNITS);
    runner.on_stdout(match_prefix(SYSTEMCTL, &["list-unit-files"]), LIST_UNIT_FILES);
    runner.on_stdout(match_prefix(SYSTEMCTL, &["show", SHOW_PROPERTIES]), SHOW);
    runner
}

fn linux(domain: &str) -> Options {
    Options { domain: domain.into(), os: Kind::Linux, ..Options::default() }
}

#[test]
fn services_map_to_jobs_with_their_timers() {
    let fs = MemFs::new();
    fs.file("/lib/systemd/system/ssh.service", "[Unit]\n");
    let runner = system_runner();
    let tz = TimeZone::UTC;
    let deps = Deps { fs: &fs, runner: &runner, tz: &tz, now: now() };
    let inv = crate::services::list(&deps, &linux("system"));
    let labels: Vec<&str> = inv.jobs().iter().map(|j| j.label.as_str()).collect();
    assert_eq!(labels, ["backup.service", "ssh.service"], "timers, templates and not-found units are not jobs");

    let backup = &inv.jobs()[0];
    assert_eq!((backup.domain.as_str(), backup.pid, backup.last_exit_status), ("system", 0, 1));
    assert_eq!(backup.program, "/usr/local/bin/backup");
    assert_eq!(backup.program_arguments, ["/usr/local/bin/backup", "--full", "/srv"]);
    assert_eq!(backup.start_calendar, "*-*-* 03:15:00; Sat *-*-* 12:00:00");
    assert_eq!(backup.start_interval, 5400, "OnUnitActiveUSec=1h 30min, not the boot delay");
    assert!(!backup.run_at_load && !backup.keep_alive && !backup.disabled && !backup.on_demand, "{backup:?}");
    assert!(backup.plist_mtime.is_zero(), "the unit file is not on this filesystem");

    let ssh = &inv.jobs()[1];
    assert_eq!((ssh.pid, ssh.plist_path.as_str()), (812, "/lib/systemd/system/ssh.service"));
    assert!(ssh.run_at_load && ssh.keep_alive && !ssh.on_demand, "{ssh:?}");
    assert!(!ssh.plist_mtime.is_zero(), "the unit file's time is read through the filesystem seam");
    assert_eq!(inv.collected_at, GoTime::utc(now()));
}

#[test]
fn one_show_call_names_the_listed_units_after_its_verb() {
    let fs = MemFs::new();
    let runner = system_runner();
    let tz = TimeZone::UTC;
    let deps = Deps { fs: &fs, runner: &runner, tz: &tz, now: now() };
    let _ = crate::services::list(&deps, &linux("system"));
    let calls = runner.calls();
    assert_eq!(calls.len(), 3, "{calls:?}");
    let show = &calls[2].args;
    assert_eq!(show[..2], ["show", SHOW_PROPERTIES], "systemctl's verb comes first: {show:?}");
    assert_eq!(&show[show.len() - 3..], ["backup.timer", "ghost.service", "ssh.service"], "sorted names, templates and sockets left out");
}

#[test]
fn user_and_all_domains_ask_the_user_manager() {
    let fs = MemFs::new();
    let runner = system_runner();
    runner.on_stdout(match_prefix(SYSTEMCTL, &["--user", "list-units"]), r#"[{"unit":"pipewire.service"}]"#);
    runner.on_stdout(match_prefix(SYSTEMCTL, &["--user", "list-unit-files"]), "[]");
    runner.on_stdout(
        match_prefix(SYSTEMCTL, &["--user", "show", SHOW_PROPERTIES]),
        "Id=pipewire.service\nMainPID=1500\nUnitFileState=disabled\n",
    );
    let tz = TimeZone::UTC;
    let deps = Deps { fs: &fs, runner: &runner, tz: &tz, now: now() };

    let user = crate::services::list(&deps, &linux("user"));
    assert_eq!(user.jobs().len(), 1);
    assert_eq!((user.jobs()[0].domain.as_str(), user.jobs()[0].pid), ("user", 1500));
    assert!(user.jobs()[0].disabled && user.jobs()[0].on_demand);

    let all = crate::services::list(&deps, &linux("all"));
    let got: Vec<(&str, &str)> = all.jobs().iter().map(|j| (j.label.as_str(), j.domain.as_str())).collect();
    assert_eq!(got, [("backup.service", "system"), ("pipewire.service", "user"), ("ssh.service", "system")]);
}

#[test]
fn an_unreachable_manager_lists_nothing() {
    let fs = MemFs::new();
    let runner = FakeRunner::new();
    runner.on_error(match_prefix(SYSTEMCTL, &[]), "No such file or directory");
    let tz = TimeZone::UTC;
    let deps = Deps { fs: &fs, runner: &runner, tz: &tz, now: now() };
    let inv = crate::services::list(&deps, &linux("all"));
    assert_eq!(inv.jobs, Some(Vec::new()), "an empty list, not null");
    assert_eq!(runner.calls().len(), 4, "two listings per manager, no show without names");
}

#[test]
fn the_filter_applies_to_systemd_jobs() {
    let fs = MemFs::new();
    let runner = system_runner();
    let tz = TimeZone::UTC;
    let deps = Deps { fs: &fs, runner: &runner, tz: &tz, now: now() };
    let inv = report(&deps, &linux(""), &Filter { running: true, ..Filter::default() });
    assert_eq!(inv.jobs().iter().map(|j| j.label.as_str()).collect::<Vec<_>>(), ["ssh.service"]);
}

#[test]
fn darwin_never_runs_systemctl() {
    let fs = MemFs::new();
    let runner = FakeRunner::new();
    runner.on_stdout(match_exact("/bin/launchctl", &["list"]), "PID\tStatus\tLabel\n");
    let tz = TimeZone::UTC;
    let deps = Deps { fs: &fs, runner: &runner, tz: &tz, now: now() };
    let _ = crate::services::list(&deps, &Options { os: Kind::Darwin, plist_dirs: vec!["/none".into()], ..Options::default() });
    assert!(runner.calls().iter().all(|c| c.name != SYSTEMCTL), "{:?}", runner.calls());
}

#[test]
fn show_blocks_split_on_blank_lines_and_keep_repeats() {
    let units = parse_show(
        b"Id=a.service\nExecStart={ path=/a ; argv[]=/a }\nExecStart={ path=/b ; argv[]=/b }\n\n\nId=b.service\nDescription=x=y\n",
    );
    assert_eq!(units.len(), 2);
    assert_eq!(all(&units[0], "ExecStart").len(), 2);
    assert_eq!(first(&units[1], "Description"), "x=y", "only the first = splits");
}

#[test]
fn listings_that_do_not_decode_name_no_units() {
    assert!(parse_list_units(b"not json").iter().all(|n| !is_listed_unit(n)));
    assert!(parse_list_unit_files(b"").is_empty());
    assert_eq!(parse_list_unit_files(br#"[{"unit_file":"/etc/systemd/system/x.service"}]"#), ["x.service"]);
}

#[test]
fn listings_printed_as_tables_still_name_units() {
    // systemd 247 (Debian 11) prints its table whatever --output says.
    let units = b"  UNIT                 LOAD   ACTIVE SUB     DESCRIPTION\n\xe2\x97\x8f docker.service       loaded failed failed  Docker\n  ssh.service          loaded active running OpenBSD Secure Shell server\n\nLOAD   = Reflects whether the unit definition was properly loaded.\n2 loaded units listed.\n";
    let names: Vec<String> = parse_list_units(units).into_iter().filter(|n| is_listed_unit(n)).collect();
    assert_eq!(names, ["docker.service", "ssh.service"]);
    let files = b"UNIT FILE          STATE    VENDOR PRESET\ncron.service       enabled  enabled\napt-daily.timer    enabled  enabled\n\n2 unit files listed.\n";
    let names: Vec<String> = parse_list_unit_files(files).into_iter().filter(|n| is_listed_unit(n)).collect();
    assert_eq!(names, ["cron.service", "apt-daily.timer"]);
}

#[test]
fn record_fields_and_time_spans() {
    let rec = "{ OnCalendar=Mon..Fri 09:00 ; next_elapse=Mon 2026-11-23 09:00:00 UTC }";
    assert_eq!(record_field(rec, "OnCalendar").as_deref(), Some("Mon..Fri 09:00"));
    assert_eq!(record_field(rec, "On"), None, "a key matches whole");
    assert_eq!(parse_timespan("1h 30min"), Some(5_400_000_000));
    assert_eq!(parse_timespan("1min 30s"), Some(90_000_000));
    assert_eq!(parse_timespan("500ms"), Some(500_000));
    assert_eq!(parse_timespan("2d"), Some(172_800_000_000));
    assert_eq!(parse_timespan("15"), Some(15_000_000), "a bare number is seconds");
    assert_eq!(parse_timespan("1fortnight"), None);
    assert_eq!(parse_timespan("infinity"), None);
    assert_eq!(parse_timespan("0"), None);
    assert_eq!(monotonic_period("{ OnUnitInactiveUSec=500ms ; next_elapse=0 }"), None, "under a second rounds to no period");
}

#[test]
fn unit_file_states_map_to_flags() {
    let props = |state: &str, restart: &str| -> Properties {
        [("Id", "x.service"), ("UnitFileState", state), ("Restart", restart)]
            .iter()
            .map(|(k, v)| (k.to_string(), vec![v.to_string()]))
            .collect()
    };
    let masked = job_from_properties(&props("masked", "always"), "system");
    assert!(masked.disabled && !masked.run_at_load && masked.keep_alive);
    let runtime = job_from_properties(&props("enabled-runtime", "no"), "user");
    assert!(runtime.run_at_load && !runtime.disabled && !runtime.keep_alive);
    assert_eq!(runtime.domain, "user");
    assert!(job_from_properties(&props("static", ""), "system").program_arguments.is_empty());
}

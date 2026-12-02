//! Linux process classification without a Go original (#1025): non-root system daemons and
//! interpreter scripts whose path holds a space.

use std::sync::Arc;

use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_base::proc::FakeRunner;

use super::fixtures::*;
use crate::classify::{Classifier, Input, Role, Runtime};

fn stat(pid: i64, comm: &str, ppid: i64, tty: i64) -> String {
    format!("{pid} ({comm}) S {ppid} {pid} {pid} {tty} -1 4194560 0 0 0 0")
}

fn daemon_fs() -> Arc<FakeFs> {
    let fs = FakeFs::new();
    let elf = build_elf(&[(".rodata", b"x")]);
    for (pid, comm, ppid, tty) in [
        (600, "systemd-resolve", 1, 0),
        (601, "dbus-daemon", 1, 0),
        (602, "dbus-daemon", 1, 34816),
        (603, "dbus-daemon", 1, 0),
        (604, "sleeper", 700, 0),
        (605, "helper", 701, 0),
    ] {
        fs.add(&format!("/proc/{pid}/exe"), elf.clone());
        fs.add(&format!("/proc/{pid}/stat"), stat(pid, comm, ppid, tty));
    }
    fs.add("/proc/700/stat", stat(700, "bash", 1, 34816));
    fs.add("/proc/701/stat", stat(701, "systemd", 1, 0));
    fs
}

fn mk(pid: i64, ppid: i64, uid: i64, exe: &str) -> Input {
    Input { ppid, ..input(pid, uid, &exe[exe.rfind('/').map_or(0, |i| i + 1)..], exe, exe) }
}

// #1025: the daemon rule needed uid 0, so systemd-resolve (uid 998) and dbus-daemon were `cli`.
#[test]
fn non_root_system_daemons_are_system() {
    let c = Classifier::new(opts(Kind::Linux, daemon_fs(), Arc::new(FakeRunner::new())));
    let cases = [
        ("systemd-resolve uid 998", mk(600, 1, 998, "/usr/lib/systemd/systemd-resolved"), Role::System),
        ("dbus-daemon uid 101", mk(601, 1, 101, "/usr/bin/dbus-daemon"), Role::System),
        ("controlling terminal", mk(602, 1, 101, "/usr/bin/dbus-daemon"), Role::Cli),
        ("login uid", mk(603, 1, 1000, "/usr/bin/dbus-daemon"), Role::Cli),
        ("parent is a shell", mk(604, 700, 998, "/usr/bin/sleeper"), Role::Cli),
        ("parent is the service manager", mk(605, 701, 998, "/usr/libexec/helper"), Role::System),
        ("no stat", mk(606, 1, 998, "/usr/bin/gone"), Role::Cli),
        // The listing says pid 1 is the parent; stat says 700: a recycled pid.
        ("recycled pid", mk(604, 1, 998, "/usr/bin/sleeper"), Role::Cli),
    ];
    for (name, input, want) in cases {
        let r = classify_one(&c, input);
        assert_eq!(r.role, want, "{name}: {:?}", r.evidence);
        if want == Role::System {
            assert!(evidence(&r).contains("system account daemon"), "{name}: {:?}", r.evidence);
        }
    }
}

// The daemon rule reads the parent from the stat it read, and a stat that no longer describes
// the listed process (pid reused: another comm or start time) changes nothing.
#[test]
fn daemon_rule_checks_the_stat_is_the_listed_process() {
    let fs = daemon_fs();
    fs.add("/proc/stat", "cpu  1 2 3\nbtime 1600000000\n");
    // Field 22 starttime 500 ticks: btime + 5s.
    let long =
        |pid: i64, comm: &str, ppid: i64| format!("{pid} ({comm}) S {ppid} {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 500 0 0");
    fs.add("/proc/610/stat", long(610, "dbus-daemon", 1));
    fs.add("/proc/610/exe", build_elf(&[(".rodata", b"x")]));
    fs.add("/proc/611/stat", long(611, "dbus-daemon", 700));
    fs.add("/proc/611/exe", build_elf(&[(".rodata", b"x")]));
    let c = Classifier::new(opts(Kind::Linux, fs, Arc::new(FakeRunner::new())));
    let at = |secs: i64| GoTime::utc(jiff::Timestamp::from_second(secs).expect("ts"));
    let cases = [
        ("start time matches", Input { start_time: at(1_600_000_005), ..mk(610, 1, 101, "/usr/bin/dbus-daemon") }, Role::System),
        ("start time differs", Input { start_time: at(1_600_000_900), ..mk(610, 1, 101, "/usr/bin/dbus-daemon") }, Role::Cli),
        ("comm differs", mk(610, 1, 101, "/usr/bin/polkitd"), Role::Cli),
        // The listing said init, but the process now under that pid has a shell parent.
        ("parent from the stat", mk(611, 1, 101, "/usr/bin/dbus-daemon"), Role::Cli),
        // The listing's ppid is stale; the stat says the service manager.
        ("stale listed parent", mk(605, 700, 998, "/usr/libexec/helper"), Role::System),
    ];
    for (name, input, want) in cases {
        let r = classify_one(&c, input);
        assert_eq!(r.role, want, "{name}: {:?}", r.evidence);
    }
}

#[test]
fn login_defs_uid_min_moves_the_system_range() {
    let fs = daemon_fs();
    fs.add("/etc/login.defs", "UID_MIN\t500\n");
    let c = Classifier::new(opts(Kind::Linux, fs, Arc::new(FakeRunner::new())));
    assert_eq!(classify_one(&c, mk(600, 1, 998, "/usr/lib/systemd/systemd-resolved")).role, Role::Cli);
    assert_eq!(classify_one(&c, mk(601, 1, 101, "/usr/bin/dbus-daemon")).role, Role::System);
}

// macOS keeps its rules: a non-root process under launchd outside a system directory is `cli`.
#[test]
fn darwin_non_root_daemon_unchanged() {
    let fs = daemon_fs();
    fs.add("/usr/local/bin/dbus-daemon", build_elf(&[(".rodata", b"x")]));
    let c = Classifier::new(opts(Kind::Darwin, fs, Arc::new(FakeRunner::new())));
    let r = classify_one(&c, mk(601, 1, 101, "/usr/local/bin/dbus-daemon"));
    assert_eq!(r.role, Role::Cli, "{:?}", r.evidence);
}

// #1025: the script came from the command line split on whitespace, so `/home/u/My Scripts/x.py`
// was `/home/u/My`. The NUL-separated cmdline keeps it whole.
#[test]
fn spaced_script_path_from_proc_cmdline() {
    let fs = FakeFs::new();
    fs.add("/proc/42/exe", build_elf(&[(".rodata", b"x")]));
    fs.add("/proc/42/cmdline", "python3\0-u\0/home/u/My Scripts/claude.py\0");
    let c = Classifier::new(opts(Kind::Linux, fs, Arc::new(FakeRunner::new())));
    let r = classify_one(&c, input(42, 1000, "python3", "/usr/bin/python3", "python3 -u /home/u/My Scripts/claude.py"));
    assert_eq!((r.role, r.runtime), (Role::AiAgent, Runtime::Python), "{:?}", r.evidence);
    assert!(evidence(&r).contains("AI agent script claude"), "{:?}", r.evidence);
}

// A cmdline that no longer matches the listing (a recycled pid) is not used.
#[test]
fn stale_proc_cmdline_is_ignored() {
    let fs = FakeFs::new();
    fs.add("/proc/42/exe", build_elf(&[(".rodata", b"x")]));
    fs.add("/proc/42/cmdline", "python3\0/home/u/claude.py\0");
    let c = Classifier::new(opts(Kind::Linux, fs, Arc::new(FakeRunner::new())));
    let r = classify_one(&c, input(42, 1000, "python3", "/usr/bin/python3", "python3 /srv/app.py"));
    assert_eq!(r.role, Role::Cli, "{:?}", r.evidence);
}

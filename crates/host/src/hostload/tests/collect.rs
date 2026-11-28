use std::collections::BTreeMap;

use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, Output, match_exact};

use super::super::collect::*;
use crate::testfs::MapFs;

// Go: TestParsers.
#[test]
fn parsers() {
    assert_eq!(parse_proc_loadavg("0.52 0.58 0.59 1/467 12345\n"), Ok(0.52));
    assert_eq!(parse_sysctl_loadavg("{ 1.23 4.56 7.89 }\n"), Ok(1.23));
    assert!(parse_sysctl_loadavg("  ").is_err(), "empty loadavg should error");
    assert_eq!(
        parse_proc_loadavg("garbage").expect_err("an error"),
        "parse loadavg \"garbage\": strconv.ParseFloat: parsing \"garbage\": invalid syntax"
    );
    assert_eq!(parse_proc_loadavg(" \n").expect_err("an error"), "empty loadavg");
    let mi = "MemTotal:       16000000 kB\nMemFree:          100000 kB\nMemAvailable:    2048000 kB\n";
    assert_eq!(parse_mem_available(mi), Ok(2048000 * 1024));
    assert!(parse_mem_available("MemTotal: 1 kB\n").is_err(), "missing MemAvailable should error");
    assert_eq!(parse_mem_available("MemAvailable:\n").expect_err("an error"), "MemAvailable not found in /proc/meminfo");
    let vm = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free:                               100.\nPages active:                             500.\nPages inactive:                           200.\nPages speculative:                         50.\n";
    assert_eq!(parse_vm_stat_available(vm), Ok(350 * 16384));
    assert!(parse_vm_stat_available("Pages free: 1.\n").is_err(), "missing page size should error");
    assert_eq!(
        parse_vm_stat_available("(page size of 0 bytes)\n").expect_err("an error"),
        "bad vm_stat page size \"0\"",
        "a zero page size is bad"
    );
}

// Go: TestParseLsofCwd.
#[test]
fn parse_lsof_cwd_pairs_pids_with_paths() {
    let got = parse_lsof_cwd("p100\nn/Users/a/repo\np200\nn/\np300\np400\nn/tmp/x y\nnstray\n");
    let want = BTreeMap::from([(100, "/Users/a/repo".to_string()), (200, "/".to_string()), (400, "/tmp/x y".to_string())]);
    assert_eq!(got, want);
}

// Go: TestHostDarwinCollect.
#[test]
fn host_darwin_collect() {
    let r = FakeRunner::new();
    r.on_stdout(match_exact("sysctl", &["-n", "vm.loadavg"]), "{ 2.50 1 1 }\n");
    r.on_stdout(
        match_exact("vm_stat", &[]),
        "Mach Virtual Memory Statistics: (page size of 4096 bytes)\nPages free: 10.\nPages inactive: 5.\nPages speculative: 1.\n",
    );
    // exit status 1 with partial stdout is the normal lsof outcome.
    r.on(
        match_exact("lsof", &["-a", "-d", "cwd", "-Fpn"]),
        Output { stdout: b"p7\nn/work/a\n".to_vec(), stderr: Vec::new(), exit_code: 1 },
    );
    let fs = MapFs::default();
    let h = Host { os: Kind::Darwin, runner: &r, fs: &fs, cpus: 4, cgroup_pid: 0 };
    assert_eq!(h.load1(), Ok(2.5));
    assert_eq!(h.available(), Ok(16 * 4096));
    assert_eq!(h.cwds(&[7, 8]), BTreeMap::from([(7, "/work/a".to_string())]));
    assert_eq!(h.cpus, 4);
}

#[test]
fn host_darwin_errors_carry_the_command() {
    let r = FakeRunner::new();
    r.on(match_exact("sysctl", &["-n", "vm.loadavg"]), Output { stdout: Vec::new(), stderr: b"nope\n".to_vec(), exit_code: 1 });
    let fs = MapFs::default();
    let h = Host { os: Kind::Darwin, runner: &r, fs: &fs, cpus: 1, cgroup_pid: 0 };
    assert_eq!(h.load1().expect_err("an error"), "sysctl: sysctl -n vm.loadavg exited 1: nope");
    // A lookup that fails outright finds no cwds.
    assert!(h.cwds(&[1]).is_empty());
}

// Go: TestHostLinuxCollect.
#[test]
fn host_linux_collect() {
    let r = FakeRunner::new();
    let fs = MapFs::new([("/proc/loadavg", "3.10 2 1 1/1 1\n"), ("/proc/meminfo", "MemAvailable: 1024 kB\n")])
        .with_links([("/proc/5/cwd", "/srv/app")]);
    let h = Host { os: Kind::Linux, runner: &r, fs: &fs, cpus: 1, cgroup_pid: 0 };
    assert_eq!(h.load1(), Ok(3.1));
    assert_eq!(h.available(), Ok(1024 * 1024));
    assert_eq!(h.cwds(&[5, 6]), BTreeMap::from([(5, "/srv/app".to_string())]));

    let deleted = MapFs::default().with_links([("/proc/5/cwd", "/srv/app (deleted)")]);
    let h = Host { fs: &deleted, ..h };
    assert_eq!(h.cwds(&[5]).get(&5).map(String::as_str), Some("/srv/app"));
    assert_eq!(h.cwds_raw(&[5]).get(&5).map(String::as_str), Some("/srv/app (deleted)"));

    let gone = MapFs::default();
    let h = Host { fs: &gone, ..h };
    assert!(h.available().expect_err("an error").starts_with("read /proc/meminfo: open /proc/meminfo: "));
}

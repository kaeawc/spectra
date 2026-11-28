use std::collections::BTreeMap;

use jiff::Timestamp;
use spectra_base::gojson::{GoDuration, GoTime};

use super::super::analyze::Root;
use super::super::devices::*;
use crate::process::Info;

const SIM_A: &str = "AAAAAAAA-1111-2222-3333-444444444444";
const SIM_B: &str = "BBBBBBBB-1111-2222-3333-444444444444";

fn dev_now() -> GoTime {
    GoTime::utc("2026-01-02T03:04:05Z".parse::<Timestamp>().expect("time"))
}

fn ago(secs: i64) -> GoTime {
    GoTime::utc(Timestamp::from_second(dev_now().instant.as_second() - secs).expect("time"))
}

fn secs(n: i64) -> GoDuration {
    GoDuration(n * 1_000_000_000)
}

fn root(path: &str) -> Root {
    Root { path: path.to_string(), resolved: String::new() }
}

/// One booted simulator: `launchd_sim` with its device path plus children that carry no UDID of
/// their own.
fn sim_tree(base: i64, udid: &str, children: i64, age_secs: i64) -> Vec<Info> {
    let start = ago(age_secs);
    let mut out = vec![Info {
        pid: base,
        ppid: 50,
        command: "launchd_sim".into(),
        start_time: start,
        cpu_pct: 1.0,
        full_command_line: format!(
            "launchd_sim /Users/tester/Library/Developer/CoreSimulator/Devices/{udid}/data/var/run/launchd_bootstrap.plist"
        ),
        ..Info::default()
    }];
    for i in 1..=children {
        out.push(Info {
            pid: base + i,
            ppid: base,
            command: "svc".into(),
            start_time: GoTime::utc(Timestamp::from_second(start.instant.as_second() + 1).expect("time")),
            cpu_pct: 2.0,
            executable_path: "/Library/Developer/CoreSimulator/Volumes/iOS/usr/libexec/svc".into(),
            ..Info::default()
        });
    }
    out
}

fn proc(pid: i64, ppid: i64, command: &str, cmdline: &str, start: GoTime, cpu: f64) -> Info {
    Info { pid, ppid, command: command.into(), full_command_line: cmdline.into(), start_time: start, cpu_pct: cpu, ..Info::default() }
}

/// Two simulators (one booted 2 minutes ago, one 2 hours ago), an emulator a lane under /wt
/// started 1 minute ago (launcher + qemu), and a bare emulator launcher with no qemu below it
/// started an hour ago.
fn device_table() -> (Vec<Info>, BTreeMap<i64, String>) {
    let mut procs = vec![proc(50, 1, "CoreSimulatorService", "", GoTime::zero(), 0.0)];
    procs.extend(sim_tree(1000, SIM_A, 20, 120));
    procs.extend(sim_tree(2000, SIM_B, 20, 7200));
    procs.extend([
        proc(300, 1, "zsh", "", ago(3600), 0.0),
        proc(301, 300, "emulator", "emulator -avd Pixel_A -no-window", ago(60), 0.0),
        proc(302, 301, "qemu-system-aarch64", "qemu-system-aarch64 -netdelay none", ago(50), 150.0),
        Info { elapsed: secs(3600), ..proc(400, 1, "emulator", "emulator @Pixel_B", GoTime::zero(), 0.0) },
    ]);
    let cwds = BTreeMap::from([(300, "/wt/lane3".to_string()), (301, "/".to_string()), (302, "/".to_string())]);
    (procs, cwds)
}

// Go: TestCollectDevices.
#[test]
fn collects_simulators_and_emulators() {
    let (procs, cwds) = device_table();
    let d = collect_devices(&procs, &cwds, &[root("/wt")], dev_now(), GoDuration(0));
    assert_eq!((d.simulators, d.emulators, d.booted), (2, 2, 4), "{d:?}");
    assert_eq!((d.booted_recently, d.boot_window_seconds), (2, 300));
    let by_id: BTreeMap<&str, &Device> = d.list.iter().map(|dev| (dev.id.as_str(), dev)).collect();
    let a = by_id[SIM_A];
    assert!(
        a.kind == DEVICE_SIMULATOR && a.udid == SIM_A && a.pid == 1000 && a.members == 21 && a.recent && a.age_seconds == 120,
        "sim A = {a:?}"
    );
    let b = by_id[SIM_B];
    assert!(!b.recent && b.age_seconds == 7200, "sim B = {b:?}");
    let e = by_id["Pixel_A"];
    assert!(
        e.kind == DEVICE_EMULATOR && e.pid == 302 && e.members == 2 && e.cpu_pct == 150.0 && e.recent && e.root == "/wt",
        "emulator A = {e:?}"
    );
    let o = by_id["Pixel_B"];
    assert!(o.pid == 400 && !o.recent && o.root.is_empty() && o.age_seconds == 3600, "emulator B = {o:?}");
    assert_eq!(d.by_root, [RootDevices { root: "/wt".into(), booted: 1, booted_recently: 1 }]);
}

// Go: TestCollectDevicesWindowFlag.
#[test]
fn a_longer_window_counts_more_recent_boots() {
    let (procs, cwds) = device_table();
    let d = collect_devices(&procs, &cwds, &[], dev_now(), secs(3 * 3600));
    assert_eq!(d.booted_recently, 4);
    assert!(d.by_root.is_empty(), "{d:?}");
}

// Go: TestAnalyzeCarriesDevices.
#[test]
fn analysis_carries_devices() {
    let (procs, cwds) = device_table();
    let a = super::super::analyze::analyze(
        &procs,
        &cwds,
        &super::super::analyze::Options { top_n: 0, roots: &[root("/wt")], exists: None, now: dev_now(), boot_window: secs(60) },
    );
    assert_eq!((a.devices.booted, a.devices.booted_recently, a.devices.boot_window_seconds), (4, 1, 60), "{:?}", a.devices);
}

// Go: TestQemuCountedOnlyForAndroid.
#[test]
fn qemu_counts_only_for_android() {
    let mut colima = proc(11, 10, "qemu-system-aarch64", "qemu-system-aarch64 -m 4096 -name colima", GoTime::zero(), 80.0);
    colima.executable_path = "/opt/homebrew/bin/qemu-system-aarch64".into();
    let mut sdk = proc(20, 1, "qemu-system-x86_64", "qemu-system-x86_64 -netdelay none", GoTime::zero(), 0.0);
    sdk.executable_path = "/sdk/emulator/qemu/darwin-x86_64/qemu-system-x86_64".into();
    let procs = [
        proc(10, 1, "limactl", "limactl hostagent colima", GoTime::zero(), 0.0),
        colima,
        sdk,
        proc(30, 1, "qemu-system-x86_64", "qemu-system-x86_64 -avd Pixel_C", GoTime::zero(), 0.0),
    ];
    let d = collect_devices(&procs, &BTreeMap::new(), &[], dev_now(), GoDuration(0));
    assert_eq!(d.emulators, 2, "not colima: {:?}", d.list);
    assert!(d.list.iter().all(|dev| dev.pid != 11), "colima qemu counted: {:?}", d.list);
}

// Go: TestEmptyDevicesListEncodesAsArray.
#[test]
fn an_empty_list_encodes_as_an_array() {
    let d = collect_devices(&[], &BTreeMap::new(), &[], dev_now(), GoDuration(0));
    let json = String::from_utf8(spectra_base::gojson::to_vec(&d).expect("json")).expect("utf8");
    assert!(json.contains("\"list\":[]"), "{json}");
}

// Go: TestAVDName.
#[test]
fn avd_names() {
    for (input, want) in [
        ("emulator -avd Pixel_7 -no-snapshot", "Pixel_7"),
        ("emulator -avd=Tablet", "Tablet"),
        ("emulator @Wear", "Wear"),
        ("qemu-system-x86_64 -m 2048", ""),
        ("@notacommand", ""),
    ] {
        assert_eq!(avd_name(input), want, "{input:?}");
    }
}

#[test]
fn a_started_device_serializes_its_zone() {
    let (procs, cwds) = device_table();
    let d = collect_devices(&procs, &cwds, &[], dev_now(), GoDuration(0));
    let json = String::from_utf8(spectra_base::gojson::to_vec(&d).expect("json")).expect("utf8");
    assert!(json.contains("\"started_at\":\"2026-01-02T03:02:05Z\""), "{json}");
}

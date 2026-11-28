//! Go's `internal/devices` tests.

use std::collections::{BTreeMap, HashMap};

use spectra_base::env::MapEnv;
use spectra_base::gojson::GoTime;
use spectra_base::proc::{FakeRunner, Output, match_exact, match_prefix};

use super::*;
use crate::testfs::MapFs;

const ADB_FIXTURE: &str = "* daemon not running; starting now at tcp:5037
* daemon started successfully
List of devices attached
emulator-5554          device product:sdk_gphone64_x86_64 model:sdk_gphone64_x86_64 device:emu64xa transport_id:1
192.168.1.20:5555      device product:panther model:Pixel_7 device:panther transport_id:3
adb-2A1B._adb-tls-connect._tcp offline transport_id:4
R58M12345              unauthorized usb:1-1 transport_id:2

";

#[allow(clippy::too_many_arguments)]
fn dev(serial: &str, state: &str, emulator: bool, remote: bool, model: &str, product: &str, device: &str, tid: &str) -> AndroidDevice {
    AndroidDevice {
        serial: serial.into(),
        state: state.into(),
        emulator,
        remote,
        model: model.into(),
        product: product.into(),
        device: device.into(),
        transport_id: tid.into(),
        avd: String::new(),
    }
}

// Go: TestParseADBDevices.
#[test]
fn parse_adb_devices_rows() {
    let want = [
        dev("emulator-5554", "device", true, false, "sdk_gphone64_x86_64", "sdk_gphone64_x86_64", "emu64xa", "1"),
        dev("192.168.1.20:5555", "device", false, true, "Pixel_7", "panther", "panther", "3"),
        dev("adb-2A1B._adb-tls-connect._tcp", "offline", false, true, "", "", "", "4"),
        dev("R58M12345", "unauthorized", false, false, "", "", "", "2"),
    ];
    assert_eq!(parse_adb_devices(ADB_FIXTURE), want);
    assert!(parse_adb_devices("List of devices attached\n\n").is_empty());
}

const SIMCTL: &str = r#"{"devices": {
  "com.apple.CoreSimulator.SimRuntime.iOS-17-2": [
    {"udid": "B2", "name": "iPhone 15", "state": "Booted"},
    {"udid": "B9", "name": "iPhone SE", "state": "Shutdown"}
  ],
  "com.apple.CoreSimulator.SimRuntime.watchOS-10-2": [
    {"udid": "A1", "name": "Apple Watch", "state": "Booted"}
  ]
}}"#;

fn sim(udid: &str, name: &str, runtime: &str, state: &str) -> Simulator {
    Simulator { udid: udid.into(), name: name.into(), runtime: runtime.into(), state: state.into() }
}

// Go: TestParseSimctlBooted.
#[test]
fn parse_simctl_booted_sorted() {
    let got = parse_simctl_booted(SIMCTL.as_bytes()).expect("parse");
    assert_eq!(got, [sim("A1", "Apple Watch", "watchOS 10.2", "Booted"), sim("B2", "iPhone 15", "iOS 17.2", "Booted")]);
    assert!(parse_simctl_booted(b"not json").is_err());
    assert_eq!(parse_simctl(b"{\"devices\": {").expect_err("truncated"), "parse simctl JSON: unexpected end of JSON input");
    assert_eq!(parse_simctl(b"x").expect_err("bad"), "parse simctl JSON: invalid character 'x' looking for beginning of value");
    assert_eq!(runtime_name("com.apple.CoreSimulator.SimRuntime.xrOS"), "xrOS");
}

/// Go's `fakeHost`.
#[derive(Default)]
struct FakeHost {
    paths: HashMap<&'static str, &'static str>,
    env: HashMap<&'static str, &'static str>,
    files: Vec<&'static str>,
    procs: Vec<Info>,
    cwds: BTreeMap<i64, String>,
}

fn info(pid: i64, ppid: i64, command: &str, full: &str) -> Info {
    Info { pid, ppid, command: command.into(), full_command_line: full.into(), ..Info::default() }
}

fn adb_server() -> Info {
    info(900, 1, "adb", "adb -L tcp:5037 fork-server server --reply-fd 4")
}

impl FakeHost {
    fn collect(&self, os: Kind, r: &FakeRunner, opts: &Options) -> Report {
        let procs = || self.procs.clone();
        let cwds = |_: &[i64]| self.cwds.clone();
        let look = |n: &str| self.paths.get(n).map(|p| (*p).to_string());
        let getenv = |k: &str| self.env.get(k).map(|v| (*v).to_string()).unwrap_or_default();
        let is_file = |p: &str| self.files.contains(&p);
        let now = GoTime::utc("2026-11-23T10:00:00Z".parse().expect("now"));
        let d = Deps {
            os,
            runner: r,
            procs: &procs,
            cwds: &cwds,
            look_path: &look,
            getenv: &getenv,
            is_file: &is_file,
            now,
            schema_version: 1,
        };
        collect(&d, opts)
    }
}

fn stdout(s: &str) -> Output {
    Output { stdout: s.as_bytes().to_vec(), ..Output::default() }
}

// Go: TestCollectAndroidWithRunningServer.
#[test]
fn android_with_running_server() {
    let r = FakeRunner::new();
    r.on(match_exact("/sdk/platform-tools/adb", &["devices", "-l"]), stdout(ADB_FIXTURE));
    let h = FakeHost {
        env: [("ANDROID_HOME", "/sdk")].into(),
        files: vec!["/sdk/platform-tools/adb"],
        procs: vec![adb_server()],
        ..FakeHost::default()
    };
    let rep = h.collect(Kind::Linux, &r, &Options::default());
    assert_eq!(
        (rep.android.status.as_str(), rep.android.adb.as_str(), rep.android.devices.len()),
        (STATUS_OK, "/sdk/platform-tools/adb", 4)
    );
    assert_eq!((rep.os.as_str(), rep.ios_simulators.status.as_str()), ("linux", STATUS_UNSUPPORTED));
    assert!(rep.ios_simulators.booted.is_empty());
}

// Go: TestCollectAndroidDoesNotStartServer.
#[test]
fn android_does_not_start_server() {
    let r = FakeRunner::new();
    let h = FakeHost { paths: [("adb", "/usr/bin/adb")].into(), ..FakeHost::default() };
    let rep = h.collect(Kind::Linux, &r, &Options::default());
    assert_eq!(rep.android.status, STATUS_SERVER_NOT_RUNNING);
    assert!(rep.android.devices.is_empty());
    assert!(r.calls().is_empty(), "adb must not be asked without a server");
}

// Go: TestCollectAndroidStartADBOrRemoteServer.
#[test]
fn android_start_adb_or_remote_server() {
    for (name, env) in [("remote server env", vec![("ADB_SERVER_SOCKET", "tcp:10.0.0.2:5037")]), ("start requested", vec![])] {
        let r = FakeRunner::new();
        r.on(match_exact("/usr/bin/adb", &["devices", "-l"]), stdout("List of devices attached\n"));
        let h = FakeHost { paths: [("adb", "/usr/bin/adb")].into(), env: env.into_iter().collect(), ..FakeHost::default() };
        let opts = Options { start_adb: name == "start requested", ..Options::default() };
        assert_eq!(h.collect(Kind::Linux, &r, &opts).android.status, STATUS_OK, "{name}");
    }
}

// Go: TestCollectAndroidErrors.
#[test]
fn android_errors() {
    assert_eq!(FakeHost::default().collect(Kind::Linux, &FakeRunner::new(), &Options::default()).android.status, STATUS_NOT_FOUND);
    let r = FakeRunner::new();
    r.on(match_exact("/usr/bin/adb", &["devices", "-l"]), Output { exit_code: 1, stderr: b"protocol fault".to_vec(), ..Output::default() });
    let h = FakeHost { paths: [("adb", "/usr/bin/adb")].into(), procs: vec![adb_server()], ..FakeHost::default() };
    let a = h.collect(Kind::Linux, &r, &Options::default()).android;
    assert_eq!((a.status.as_str(), a.message.as_str()), (STATUS_ERROR, "adb devices -l: exit 1: protocol fault"));
    let r = FakeRunner::new();
    r.on_error(match_exact("/usr/bin/adb", &["devices", "-l"]), "fork/exec /usr/bin/adb: permission denied");
    assert_eq!(
        h.collect(Kind::Linux, &r, &Options::default()).android.message,
        "adb devices -l: fork/exec /usr/bin/adb: permission denied"
    );
}

// Go: TestCollectSimulatorsOnDarwin.
#[test]
fn simulators_on_darwin() {
    let r = FakeRunner::new();
    r.on(match_exact("/usr/bin/xcrun", &["simctl", "list", "devices", "booted", "--json"]), stdout(SIMCTL));
    let h = FakeHost { paths: [("xcrun", "/usr/bin/xcrun")].into(), ..FakeHost::default() };
    let s = h.collect(Kind::Darwin, &r, &Options::default()).ios_simulators;
    assert_eq!((s.status.as_str(), s.booted.len()), (STATUS_OK, 2));
    let r = FakeRunner::new();
    r.on(
        match_prefix("/usr/bin/xcrun", &["simctl"]),
        Output { exit_code: 72, stderr: b"unable to find utility \"simctl\"".to_vec(), ..Output::default() },
    );
    let s = h.collect(Kind::Darwin, &r, &Options::default()).ios_simulators;
    assert_eq!(s.status, STATUS_ERROR);
    assert_eq!(s.message, "xcrun simctl list devices booted: exit 72: unable to find utility \"simctl\"");
    assert!(s.booted.is_empty());
    let s = FakeHost::default().collect(Kind::Darwin, &r, &Options::default()).ios_simulators;
    assert_eq!(s.status, STATUS_NOT_FOUND);
}

const TWO_EMULATORS: &str =
    "List of devices attached\nemulator-5554 device transport_id:1\nemulator-5556 device transport_id:2\nR58M12345 device transport_id:3\n";

// Go: TestCollectAndroidAVDFromEmulatorPort.
#[test]
fn avd_from_emulator_port() {
    let r = FakeRunner::new();
    r.on(match_exact("/usr/bin/adb", &["devices", "-l"]), stdout(TWO_EMULATORS));
    let h = FakeHost {
        paths: [("adb", "/usr/bin/adb")].into(),
        procs: vec![
            adb_server(),
            info(
                20,
                1,
                "qemu-system-x86_64",
                "/sdk/emulator/qemu/linux-x86_64/qemu-system-x86_64 -avd Pixel_7_API_34 -port 5554 -no-window",
            ),
            info(21, 1, "qemu-system-aarch64", "qemu-system-aarch64 @Tablet -ports=5556,5557"),
        ],
        ..FakeHost::default()
    };
    let got: Vec<String> = h.collect(Kind::Linux, &r, &Options::default()).android.devices.into_iter().map(|d| d.avd).collect();
    assert_eq!(got, ["Pixel_7_API_34", "Tablet", ""]);
    assert_eq!(r.calls().len(), 1, "only adb devices -l");
}

// Go: TestCollectAndroidAVDFallsBackToEmuConsole.
#[test]
fn avd_falls_back_to_emu_console() {
    let r = FakeRunner::new();
    r.on(match_exact("/usr/bin/adb", &["devices", "-l"]), stdout(TWO_EMULATORS));
    r.on(match_exact("/usr/bin/adb", &["-s", "emulator-5554", "emu", "avd", "name"]), stdout("Pixel_7\r\nOK\r\n"));
    r.on(
        match_exact("/usr/bin/adb", &["-s", "emulator-5556", "emu", "avd", "name"]),
        Output { exit_code: 1, stderr: b"error: device offline".to_vec(), ..Output::default() },
    );
    let h = FakeHost {
        paths: [("adb", "/usr/bin/adb")].into(),
        // Names an AVD but on another port: must not be attributed to 5554.
        procs: vec![adb_server(), info(20, 1, "qemu-system-x86_64", "qemu-system-x86_64 -avd Other -port 5560")],
        ..FakeHost::default()
    };
    let got: Vec<String> = h.collect(Kind::Linux, &r, &Options::default()).android.devices.into_iter().map(|d| d.avd).collect();
    assert_eq!(got, ["Pixel_7", "", ""]);
}

// Go: TestParseEmuAVDName.
#[test]
fn parse_emu_avd_name_replies() {
    for (input, want) in [
        ("Pixel_7\r\nOK\r\n", "Pixel_7"),
        ("\nPixel 7 Pro\nOK\n", "Pixel 7 Pro"),
        ("OK\r\n", ""),
        ("KO: unknown command\r\n", ""),
        ("error: no emulator detected\n", ""),
        ("", ""),
    ] {
        assert_eq!(parse_emu_avd_name(input), want, "{input:?}");
    }
}

// Go: TestEmulatorConsolePort.
#[test]
fn emulator_console_ports() {
    for (serial, want) in
        [("emulator-5554", Some(5554)), ("emulator-x", None), ("192.168.1.2:5555", None), ("emulator-", None), ("emulator-0", None)]
    {
        assert_eq!(emulator_console_port(serial), want, "{serial}");
    }
}

// Go: TestCollectAllSimulatorsOnDarwin.
#[test]
fn all_simulators_on_darwin() {
    let r = FakeRunner::new();
    r.on(match_exact("/usr/bin/xcrun", &["simctl", "list", "devices", "--json"]), stdout(SIMCTL));
    let h = FakeHost { paths: [("xcrun", "/usr/bin/xcrun")].into(), ..FakeHost::default() };
    let s = h.collect(Kind::Darwin, &r, &Options { all_simulators: true, ..Options::default() }).ios_simulators;
    assert_eq!((s.status.as_str(), s.booted.len()), (STATUS_OK, 2));
    let all = s.all.expect("all");
    assert_eq!(all.len(), 3);
    assert_eq!(all[2], sim("B9", "iPhone SE", "iOS 17.2", "Shutdown"));
}

// Go: TestSimulatorsAllKeyOnlyWhenAsked.
#[test]
fn all_key_only_when_asked() {
    for all in [false, true] {
        let s = FakeHost::default()
            .collect(Kind::Linux, &FakeRunner::new(), &Options { all_simulators: all, ..Options::default() })
            .ios_simulators;
        let data = String::from_utf8(spectra_base::gojson::to_vec(&s).expect("json")).expect("utf8");
        assert_eq!(data.contains(r#""all":[]"#), all, "{data}");
    }
}

// Go: TestReportSchemaHeader.
#[test]
fn report_schema_header() {
    let rep = FakeHost::default().collect(Kind::Linux, &FakeRunner::new(), &Options::default());
    let data = String::from_utf8(spectra_base::gojson::to_vec(&rep).expect("json")).expect("utf8");
    assert!(data.starts_with(r#"{"schema":{"name":"spectra.devices","version":1},"#), "{data}");
}

// Go: TestCollectCountsEmulatorProcessesUnderRoots.
#[test]
fn counts_emulator_processes_under_roots() {
    let start = GoTime::utc("2026-11-23T09:58:00Z".parse().expect("start"));
    let mut qemu = info(11, 10, "qemu-system-x86_64", "qemu-system-x86_64 -avd Pixel_7");
    qemu.start_time = start;
    let h = FakeHost {
        procs: vec![info(10, 1, "emulator", "emulator -avd Pixel_7"), qemu],
        cwds: [(10, "/wt/lane-a".to_string())].into(),
        ..FakeHost::default()
    };
    let opts = Options { roots: vec![Root { path: "/wt".into(), resolved: String::new() }], ..Options::default() };
    let p = h.collect(Kind::Linux, &FakeRunner::new(), &opts).processes;
    assert_eq!((p.emulators, p.booted_recently, p.by_root.len()), (1, 1, 1));
}

#[test]
fn look_path_follows_go() {
    let fs = MapFs::new([("/usr/bin/adb", "x"), ("/opt/adb", "x")]);
    // MapFs files are 0644: not executable, so nothing is found.
    assert_eq!(look_path(&fs, &MapEnv::new([("PATH", "/usr/bin")]), "adb"), None);
    assert_eq!(look_path(&fs, &MapEnv::default(), "adb"), None);
    let dir = crate::process::test_dir("devices-lookpath");
    let bin = dir.join("adb");
    spectra_base::fsutil::write_file_atomic(&bin, b"#!/bin/sh\n", 0o755).expect("write");
    let d = dir.to_string_lossy().into_owned();
    let fs = spectra_base::fs::OsFs;
    let env = MapEnv::new([("PATH", format!("/nonexistent::{d}"))]);
    assert_eq!(look_path(&fs, &env, "adb"), Some(format!("{d}/adb")));
    assert_eq!(look_path(&fs, &env, &format!("{d}/adb")), Some(format!("{d}/adb")));
    assert_eq!(look_path(&fs, &env, "missing"), None);
}

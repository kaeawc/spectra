//! Go's `cmd/spectra/devices_test.go`.

use std::collections::BTreeMap;

use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, Output, match_exact};
use spectra_host::process::Info;

use super::*;

fn info(pid: i64, command: &str, full: &str) -> Info {
    Info { pid, ppid: 1, command: command.into(), full_command_line: full.into(), ..Info::default() }
}

/// Go's `fakeDeviceHost`: Linux, adb at /usr/bin/adb, no cwds, no environment.
fn run_fake(args: &[&str], runner: &FakeRunner, procs: Vec<Info>) -> (i32, String, String) {
    let ctx = Ctx::system("test");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let collect = |opts: Options| {
        let p = || procs.clone();
        let cwds = |_: &[i64]| BTreeMap::new();
        let look = |n: &str| (n == "adb").then(|| "/usr/bin/adb".to_string());
        let getenv = |_: &str| String::new();
        let is_file = |_: &str| false;
        let now = GoTime::utc("2026-11-23T10:00:00Z".parse().expect("now"));
        let d = Deps {
            os: Kind::Linux,
            runner,
            procs: &p,
            cwds: &cwds,
            look_path: &look,
            getenv: &getenv,
            is_file: &is_file,
            now,
            schema_version: 1,
        };
        devices::collect(&d, &opts)
    };
    let args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let code = {
        let mut cli = Cli::new(&ctx, false, &mut out, &mut err);
        run_with(&mut cli, &args, &collect)
    };
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

fn one_emulator() -> FakeRunner {
    let r = FakeRunner::new();
    r.on(
        match_exact("/usr/bin/adb", &["devices", "-l"]),
        Output {
            stdout: b"List of devices attached\nemulator-5554 device product:sdk model:Pixel_7 device:emu transport_id:1\n".to_vec(),
            ..Output::default()
        },
    );
    r
}

fn server() -> Info {
    info(5, "adb", "adb -L tcp:5037 fork-server server")
}

// Go: TestDevicesJSON.
#[test]
fn devices_json() {
    let (code, out, err) = run_fake(&["--json"], &one_emulator(), vec![server()]);
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["android"]["devices"].as_array().map(Vec::len), Some(1));
    assert_eq!(v["android"]["devices"][0]["emulator"], true);
    assert_eq!(v["ios_simulators"]["status"], "unsupported");
}

// Go: TestDevicesAVDAndAllSimulatorsFlag.
#[test]
fn devices_avd_and_all_simulators_flag() {
    let procs = vec![server(), info(6, "qemu-system-x86_64", "qemu-system-x86_64 -avd Pixel_7_API_34 -port 5554")];
    let (code, out, err) = run_fake(&["--json", "--all-simulators"], &one_emulator(), procs.clone());
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["schema"]["name"], "spectra.devices");
    assert_eq!(v["android"]["devices"][0]["avd"], "Pixel_7_API_34");
    assert!(v["ios_simulators"]["all"].is_array());
    let (code, out, _) = run_fake(&[], &one_emulator(), procs);
    assert_eq!(code, 0);
    assert!(out.contains("avd:Pixel_7_API_34"), "{out}");
}

// Go: TestDevicesTextWithoutServer.
#[test]
fn devices_text_without_server() {
    let (code, out, _) = run_fake(&[], &FakeRunner::new(), vec![]);
    assert_eq!(code, 0);
    for want in ["android     server_not_running", "simulators  unsupported", "devices  0 booted"] {
        assert!(out.contains(want), "{want}: {out}");
    }
}

// Go: TestDevicesRejectsArgs.
#[test]
fn devices_rejects_args() {
    let (code, _, err) = run_fake(&["extra"], &FakeRunner::new(), vec![]);
    assert_eq!(code, 2);
    assert!(err.starts_with("usage: spectra devices"), "{err}");
}

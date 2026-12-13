//! Go's `cmd/spectra/schedule_test.go`, through the dispatch with recorded seams.

use std::sync::Arc;

use spectra_base::env::MapEnv;
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, Output};
use spectra_macos::schedule::FixedSchedule;

use crate::api::Ctx;

fn ctx(os: Kind, source: Arc<FixedSchedule>, runner: FakeRunner) -> Ctx {
    Ctx {
        os,
        env: Arc::new(MapEnv::new([("HOME", "/home/tester")])),
        runner: Arc::new(runner),
        system: Arc::new(spectra_host::syslimits::FixedSystem { uid: 501 }),
        schedule: source,
        ..Ctx::system("test")
    }
}

fn not_found() -> FakeRunner {
    let r = FakeRunner::new();
    r.on(
        Box::new(|c| c.args.first().is_some_and(|a| a == "print")),
        Output { stdout: br#"Could not find service "dev.spectra.snapshot""#.to_vec(), exit_code: 113, ..Output::default() },
    );
    r.on(Box::new(|_| true), Output::default());
    r
}

fn run(c: &Ctx, args: &[&str]) -> (i32, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let args: Vec<String> = std::iter::once("schedule").chain(args.iter().copied()).map(str::to_string).collect();
    let code = crate::run(&args, c, &mut out, &mut err);
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

/// systemd as Linux answers: `show` finds no timer, everything else succeeds.
fn systemd_not_found() -> FakeRunner {
    let r = FakeRunner::new();
    r.on(
        Box::new(|c| c.name == "systemctl" && c.args.get(1).is_some_and(|a| a == "show")),
        Output { stdout: b"LoadState=not-found\nActiveState=inactive\n".to_vec(), ..Output::default() },
    );
    r.on(Box::new(|c| c.name == "systemctl"), Output::default());
    r
}

#[test]
fn linux_drives_a_systemd_user_timer() {
    let source = Arc::new(FixedSchedule::new("/usr/local/bin/spectra"));
    let c = ctx(Kind::Linux, Arc::clone(&source), systemd_not_found());
    let timer = "/home/tester/.config/systemd/user/spectra-snapshot.timer";
    let (code, out, err) = run(&c, &["install", "--interval", "30m"]);
    assert_eq!((code, err.as_str()), (0, ""));
    assert_eq!(out, format!("spectra snapshot systemd timer installed at {timer} (every 30m0s)\n"));
    let written: Vec<(String, String)> = source.written().into_iter().map(|(p, d)| (p, String::from_utf8(d).expect("utf8"))).collect();
    assert_eq!(written.len(), 2);
    assert!(written[0].1.contains("ExecStart=\"/usr/local/bin/spectra\" snapshot"), "{:?}", written[0]);
    assert!(written[1].0 == timer && written[1].1.contains("OnUnitActiveSec=1800s"), "{:?}", written[1]);
    assert!(source.log.entries().iter().all(|m| !m.path.contains("Library")), "no launchd paths on Linux");

    assert_eq!(run(&c, &["status"]).1, "spectra snapshot systemd timer is not loaded\n");
    assert_eq!(run(&c, &["uninstall"]).1, format!("spectra snapshot systemd timer removed from {timer}\n"));
    let (code, out, _) = run(&c, &["print-plist", "--interval", "15m"]);
    assert!(code == 0 && out.contains("OnUnitActiveSec=900s") && out.contains("[Service]"), "{out}");
    assert_eq!(run(&c, &["install", "--interval", "10s"]).0, 2, "the interval rules are the same");
}

#[test]
fn linux_honours_xdg_config_home() {
    let source = Arc::new(FixedSchedule::new("/x"));
    let c = Ctx {
        env: Arc::new(MapEnv::new([("HOME", "/home/tester"), ("XDG_CONFIG_HOME", "/home/tester/cfg")])),
        ..ctx(Kind::Linux, Arc::clone(&source), systemd_not_found())
    };
    let (code, out, _) = run(&c, &["install", "--no-load"]);
    assert_eq!(out, "spectra snapshot systemd timer installed at /home/tester/cfg/systemd/user/spectra-snapshot.timer (every 1h0m0s)\n");
    assert_eq!(code, 0);
}

// Go: TestScheduleInstallWritesPlistAndLoads, TestScheduleInstallNoLoad.
#[test]
fn install_writes_and_loads_unless_no_load() {
    let source = Arc::new(FixedSchedule::new("/usr/local/bin/spectra"));
    let (code, out, err) = run(&ctx(Kind::Darwin, Arc::clone(&source), not_found()), &["install", "--interval", "30m"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.ends_with("(every 30m0s)\n"), "{out}");
    let (path, plist) = source.written().pop().expect("written");
    assert_eq!(path, "/home/tester/Library/LaunchAgents/dev.spectra.snapshot.plist");
    assert!(String::from_utf8(plist).expect("utf8").contains("<integer>1800</integer>"));
    assert!(source.log.entries().iter().any(|m| m.op == "run" || m.op == "write"));
    let runner = not_found();
    let source = Arc::new(FixedSchedule::new("/x"));
    let c = ctx(Kind::Darwin, Arc::clone(&source), runner);
    assert_eq!(run(&c, &["install", "--interval", "1h", "--no-load"]).0, 0);
    assert_eq!(source.written().len(), 1);
}

// Go: TestScheduleInstallRejectsShortInterval, TestScheduleInstallRejectsFractionalSeconds,
// TestScheduleUnknownSub.
#[test]
fn rejects_bad_intervals_and_subcommands() {
    let source = Arc::new(FixedSchedule::new("/x"));
    let c = ctx(Kind::Darwin, Arc::clone(&source), not_found());
    assert_eq!(run(&c, &["install", "--interval", "10s"]).0, 2);
    assert_eq!(run(&c, &["install", "--interval", "1m500ms"]).0, 2);
    assert_eq!(run(&c, &["bogus"]).0, 2);
    assert!(source.written().is_empty(), "nothing is written for an invalid interval");
}

// Go: TestScheduleUninstall, TestSchedulePrintPlistWritesNothing, TestScheduleStatusNotLoaded.
#[test]
fn uninstall_print_plist_and_status() {
    let source = Arc::new(FixedSchedule::new("/usr/local/bin/spectra"));
    let c = ctx(Kind::Darwin, Arc::clone(&source), not_found());
    assert_eq!(run(&c, &["uninstall"]).0, 0);
    assert!(source.log.entries().iter().any(|m| m.op == "remove" && m.path.ends_with("dev.spectra.snapshot.plist")));
    let (code, out, _) = run(&c, &["print-plist", "--interval", "15m"]);
    assert!(code == 0 && out.contains("<integer>900</integer>"), "{out}");
    assert!(source.written().is_empty(), "print-plist must not write");
    assert_eq!(run(&c, &["status"]).1, "spectra snapshot LaunchAgent is not loaded\n");
}

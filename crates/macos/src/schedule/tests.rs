use super::*;
use spectra_base::proc::{FakeRunner, Output, match_exact};

fn seams<'a>(source: &'a FixedSchedule, runner: &'a FakeRunner, out: &'a mut Vec<u8>, err: &'a mut Vec<u8>) -> Seams<'a> {
    Seams { source, runner, home: Ok("/home/tester".into()), config_home: None, uid: "501".into(), stdout: out, stderr: err }
}

fn ok_runner() -> FakeRunner {
    let r = FakeRunner::new();
    r.on(Box::new(|_| true), Output::default());
    r
}

// Go: TestScheduleInstallWritesPlistAndLoads.
#[test]
fn install_writes_plist_and_loads() {
    let (source, runner) = (FixedSchedule::new("/usr/local/bin/spectra"), ok_runner());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let path = install(&mut seams(&source, &runner, &mut out, &mut err), 1800, false).expect("install");
    assert_eq!(path, "/home/tester/Library/LaunchAgents/dev.spectra.snapshot.plist");
    let written = source.written();
    let plist = String::from_utf8(written[0].1.clone()).expect("utf8");
    assert!(plist.contains("<integer>1800</integer>") && plist.contains("<string>snapshot</string>"), "{plist}");
    let calls: Vec<String> = runner.calls().iter().map(|c| c.args.join(" ")).collect();
    assert_eq!(calls, vec![format!("bootout gui/501 {path}"), format!("bootstrap gui/501 {path}")]);
}

// Go: TestScheduleInstallNoLoad.
#[test]
fn install_no_load_never_runs_launchctl() {
    let (source, runner) = (FixedSchedule::new("/x"), ok_runner());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    install(&mut seams(&source, &runner, &mut out, &mut err), 3600, true).expect("install");
    assert!(runner.calls().is_empty(), "--no-load must not call launchctl");
    assert_eq!(source.written().len(), 1);
    let ops: Vec<String> = source.log.entries().into_iter().map(|m| m.op).collect();
    assert_eq!(ops, vec!["mkdir_all", "mkdir_all", "write"]);
}

#[test]
fn install_bootstrap_failure_is_go_text() {
    let source = FixedSchedule::new("/x");
    let runner = FakeRunner::new();
    let plist = "/home/tester/Library/LaunchAgents/dev.spectra.snapshot.plist";
    runner.on(
        match_exact("launchctl", &["bootstrap", "gui/501", plist]),
        Output { exit_code: 5, stderr: b"Bootstrap failed\n".to_vec(), ..Output::default() },
    );
    runner.on(Box::new(|_| true), Output::default());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let e = install(&mut seams(&source, &runner, &mut out, &mut err), 3600, false).expect_err("bootstrap");
    assert_eq!(e, "launchctl bootstrap: exit status 5");
    assert_eq!(err, b"Bootstrap failed\n", "an inherited launchctl's stderr passes through");
}

// Go: TestScheduleUninstall.
#[test]
fn uninstall_removes_the_plist_and_tolerates_a_missing_one() {
    let (mut source, runner) = (FixedSchedule::new("/x"), ok_runner());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let path = uninstall(&mut seams(&source, &runner, &mut out, &mut err)).expect("uninstall");
    assert!(path.ends_with("dev.spectra.snapshot.plist"));
    assert_eq!(source.log.entries().last().expect("remove").op, "remove");
    source.remove_error = Some(("remove x: no such file or directory".into(), true));
    assert!(uninstall(&mut seams(&source, &runner, &mut out, &mut err)).is_ok());
    source.remove_error = Some(("remove x: operation not permitted".into(), false));
    let e = uninstall(&mut seams(&source, &runner, &mut out, &mut err)).expect_err("remove");
    assert_eq!(e, "remove LaunchAgent plist: remove x: operation not permitted");
}

// Go: TestScheduleStatusNotLoaded and TestScheduleStatusRealErrorFails.
#[test]
fn status_tells_not_loaded_from_a_real_error() {
    let source = FixedSchedule::new("/x");
    let answer = |out: Output| {
        let r = FakeRunner::new();
        r.on(match_exact("launchctl", &["print", "gui/501/dev.spectra.snapshot"]), out);
        r
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let loaded = answer(Output { stdout: b"dev.spectra.snapshot => loaded".to_vec(), ..Output::default() });
    assert_eq!(status(&seams(&source, &loaded, &mut out, &mut err)).expect("loaded"), Some(b"dev.spectra.snapshot => loaded".to_vec()));
    let missing =
        answer(Output { stdout: br#"Could not find service "dev.spectra.snapshot""#.to_vec(), exit_code: 113, ..Output::default() });
    assert_eq!(status(&seams(&source, &missing, &mut out, &mut err)).expect("not loaded"), None);
    let denied = answer(Output { stdout: b"Operation not permitted".to_vec(), exit_code: 5, ..Output::default() });
    assert_eq!(status(&seams(&source, &denied, &mut out, &mut err)).expect_err("error"), "launchctl print: exit status 5");
}

// Go: TestScheduleInstallRejectsShortInterval and TestScheduleInstallRejectsFractionalSeconds.
#[test]
fn interval_must_be_whole_seconds_of_at_least_a_minute() {
    const S: i64 = 1_000_000_000;
    assert_eq!(validate_interval(GoDuration(10 * S)), Err("--interval must be at least 1m"));
    assert_eq!(validate_interval(GoDuration(60 * S + 500_000_000)), Err("--interval must be a whole number of seconds"));
    assert_eq!(validate_interval(GoDuration(60 * S)), Ok(()));
}

#[test]
fn plist_escapes_text_as_go_xml_does() {
    let p = launch_agent_plist("/a & <b>/\"x'\t\n\r\u{1}", 900, "/o", "/e");
    assert!(p.contains("<string>/a &amp; &lt;b&gt;/&#34;x&#39;&#x9;&#xA;&#xD;\u{FFFD}</string>"), "{p}");
    assert!(p.contains("<integer>900</integer>"));
    assert_eq!(paths("/h").stderr_path, "/h/Library/Logs/Spectra/snapshot.launchd.err.log");
}

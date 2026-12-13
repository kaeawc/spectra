use super::*;
use crate::schedule::FixedSchedule;
use spectra_base::proc::{FakeRunner, Output, Runner, match_exact};

fn seams<'a>(source: &'a FixedSchedule, runner: &'a dyn Runner, out: &'a mut Vec<u8>, err: &'a mut Vec<u8>) -> Seams<'a> {
    Seams { source, runner, home: Ok("/home/tester".into()), config_home: None, uid: "1000".into(), stdout: out, stderr: err }
}

fn ok_runner() -> FakeRunner {
    let r = FakeRunner::new();
    r.on(Box::new(|_| true), Output::default());
    r
}

fn calls(r: &FakeRunner) -> Vec<String> {
    r.calls().iter().map(|c| format!("{} {}", c.name, c.args.join(" "))).collect()
}

const TIMER: &str = "/home/tester/.config/systemd/user/spectra-snapshot.timer";
const SERVICE: &str = "/home/tester/.config/systemd/user/spectra-snapshot.service";

#[test]
fn paths_follow_xdg_config_home_only_when_absolute() {
    assert_eq!(paths("/home/tester", None).timer_path, TIMER);
    assert_eq!(paths("/home/tester", Some("")).service_path, SERVICE);
    assert_eq!(paths("/home/tester", Some("rel/cfg")).timer_path, TIMER, "systemd ignores a relative XDG_CONFIG_HOME");
    let p = paths("/home/tester", Some("/srv/cfg"));
    assert_eq!(p.unit_dir, "/srv/cfg/systemd/user");
    assert_eq!(p.timer_path, "/srv/cfg/systemd/user/spectra-snapshot.timer");
}

#[test]
fn exec_word_escapes_what_systemd_would_expand() {
    assert_eq!(quote_exec_word("/usr/local/bin/spectra"), "\"/usr/local/bin/spectra\"");
    assert_eq!(quote_exec_word("/opt/my apps/spectra"), "\"/opt/my apps/spectra\"");
    assert_eq!(quote_exec_word(r#"/a"b\c"#), r#""/a\"b\\c""#);
    assert_eq!(quote_exec_word("/a%h$HOME"), "\"/a%%h$$HOME\"");
    assert_eq!(quote_exec_word("/a\nb\tc"), "\"/a\\x0ab\\x09c\"");
}

#[test]
fn units_run_snapshot_at_start_and_every_interval() {
    let svc = service_unit("/usr/local/bin/spectra");
    assert_eq!(
        svc,
        "[Unit]\nDescription=Spectra periodic snapshot\n\n[Service]\nType=oneshot\nExecStart=\"/usr/local/bin/spectra\" snapshot\n"
    );
    let timer = timer_unit(1800);
    assert!(timer.contains("\nOnActiveSec=1s\nOnUnitActiveSec=1800s\n"), "{timer}");
    assert!(timer.ends_with("[Install]\nWantedBy=timers.target\n"), "{timer}");
    let both = print_units(&paths("/home/tester", None), "/x", 900);
    assert!(both.starts_with(&format!("# {SERVICE}\n[Unit]")), "{both}");
    assert!(both.contains(&format!("\n# {TIMER}\n[Unit]")) && both.contains("OnUnitActiveSec=900s"), "{both}");
}

#[test]
fn install_writes_both_units_then_reloads_enables_and_restarts() {
    let (source, runner) = (FixedSchedule::new("/usr/local/bin/spectra"), ok_runner());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let path = install(&mut seams(&source, &runner, &mut out, &mut err), 3600, false).expect("install");
    assert_eq!(path, TIMER);
    let written: Vec<String> = source.written().into_iter().map(|(p, _)| p).collect();
    assert_eq!(written, vec![SERVICE, TIMER]);
    let ops: Vec<(String, String, String)> = source.log.entries().into_iter().map(|m| (m.op, m.path, m.mode)).collect();
    assert_eq!(ops[0], ("mkdir_all".into(), "/home/tester/.config/systemd/user".into(), "0700".into()));
    assert_eq!(
        calls(&runner),
        vec![
            "systemctl --user daemon-reload",
            "systemctl --user enable spectra-snapshot.timer",
            "systemctl --user restart spectra-snapshot.timer",
        ]
    );
}

#[test]
fn install_no_load_never_runs_systemctl() {
    let (source, runner) = (FixedSchedule::new("/x"), ok_runner());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    install(&mut seams(&source, &runner, &mut out, &mut err), 3600, true).expect("install");
    assert!(runner.calls().is_empty());
    assert_eq!(source.written().len(), 2);
}

#[test]
fn install_failures_name_the_step() {
    let mut source = FixedSchedule::new("/x");
    source.mkdir_errors = vec![("/home/tester/.config/systemd/user".into(), "mkdir /home/tester/.config: permission denied".into())];
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let e = install(&mut seams(&source, &ok_runner(), &mut out, &mut err), 3600, false).expect_err("mkdir");
    assert_eq!(e, "create systemd user unit directory: mkdir /home/tester/.config: permission denied");

    let mut source = FixedSchedule::new("/x");
    source.write_error = Some("open: read-only file system".into());
    let e = install(&mut seams(&source, &ok_runner(), &mut out, &mut err), 3600, false).expect_err("write");
    assert_eq!(e, "write systemd service unit: open: read-only file system");

    let mut source = FixedSchedule::new("/x");
    source.executable = Err("no exe".into());
    let e = install(&mut seams(&source, &ok_runner(), &mut out, &mut err), 3600, false).expect_err("exe");
    assert_eq!(e, "resolve executable: no exe");

    let source = FixedSchedule::new("/x");
    let runner = FakeRunner::new();
    runner.on(
        match_exact("systemctl", &["--user", "daemon-reload"]),
        Output { exit_code: 1, stderr: b"Failed to connect to bus: No medium found\n".to_vec(), ..Output::default() },
    );
    runner.on(Box::new(|_| true), Output::default());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let e = install(&mut seams(&source, &runner, &mut out, &mut err), 3600, false).expect_err("reload");
    assert_eq!(e, "systemctl daemon-reload: exit status 1");
    assert_eq!(err, b"Failed to connect to bus: No medium found\n", "systemctl's stderr passes through");
    assert_eq!(runner.calls().len(), 1, "nothing is enabled after a failed reload");
}

#[test]
fn install_without_home_fails_before_writing() {
    let (source, runner) = (FixedSchedule::new("/x"), ok_runner());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut s = seams(&source, &runner, &mut out, &mut err);
    s.home = Err("$HOME is not defined".into());
    assert_eq!(install(&mut s, 3600, false).expect_err("home"), "resolve home directory: $HOME is not defined");
    assert!(source.log.entries().is_empty());
}

#[test]
fn uninstall_disables_removes_both_and_tolerates_missing() {
    let (source, runner) = (FixedSchedule::new("/x"), ok_runner());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(uninstall(&mut seams(&source, &runner, &mut out, &mut err)).expect("uninstall"), TIMER);
    let removed: Vec<String> = source.log.entries().into_iter().filter(|m| m.op == "remove").map(|m| m.path).collect();
    assert_eq!(removed, vec![TIMER, SERVICE]);
    assert_eq!(calls(&runner), vec!["systemctl --user disable --now spectra-snapshot.timer", "systemctl --user daemon-reload"]);

    let mut source = FixedSchedule::new("/x");
    source.remove_error = Some(("remove x: no such file or directory".into(), true));
    let runner = FakeRunner::new();
    runner.on(Box::new(|_| true), Output { exit_code: 5, ..Output::default() });
    assert!(uninstall(&mut seams(&source, &runner, &mut out, &mut err)).is_ok(), "an unknown timer and missing units are fine");

    let mut source = FixedSchedule::new("/x");
    source.remove_error = Some((format!("remove {TIMER}: permission denied"), false));
    let e = uninstall(&mut seams(&source, &ok_runner(), &mut out, &mut err)).expect_err("remove");
    assert_eq!(e, format!("remove systemd timer unit: remove {TIMER}: permission denied"));
}

#[test]
fn status_reports_loaded_not_found_and_failures() {
    let source = FixedSchedule::new("/x");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let args = [
        "--user",
        "show",
        "--property=LoadState,ActiveState,UnitFileState,NextElapseUSecRealtime,LastTriggerUSec",
        "--",
        "spectra-snapshot.timer",
    ];

    let loaded = b"LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n".to_vec();
    let runner = FakeRunner::new();
    runner.on(match_exact("systemctl", &args), Output { stdout: loaded.clone(), ..Output::default() });
    assert_eq!(status(&seams(&source, &runner, &mut out, &mut err)), Ok(Some(loaded)));

    let runner = FakeRunner::new();
    runner.on(
        match_exact("systemctl", &args),
        Output { stdout: b"LoadState=not-found\nActiveState=inactive\nUnitFileState=\n".to_vec(), ..Output::default() },
    );
    assert_eq!(status(&seams(&source, &runner, &mut out, &mut err)), Ok(None));

    let runner = FakeRunner::new();
    runner.on(match_exact("systemctl", &args), Output { exit_code: 1, ..Output::default() });
    assert_eq!(status(&seams(&source, &runner, &mut out, &mut err)), Err("systemctl show: exit status 1".into()));
}

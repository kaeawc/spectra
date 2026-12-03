#![allow(clippy::disallowed_methods)] // the live-daemon test uses real sockets, files and waits

use std::sync::Arc;

use spectra_base::env::MapEnv;
use spectra_base::proc::{FakeRunner, Output};
use spectra_daemon::server::{Options, Server};
use spectra_macos::mutlog::Log;

use super::*;

fn strs(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

fn ok_runner() -> FakeRunner {
    let r = FakeRunner::new();
    r.on(Box::new(|_| true), Output::default());
    r
}

/// A context on `os` whose daemon host is `src`, whose tools all exit 0 (logged to `tools`),
/// with `HOME=/home/test`.
fn ctx_logged(os: Kind, src: FixedDaemon, tools: &Log) -> Ctx {
    Ctx {
        os,
        env: Arc::new(MapEnv::new([("HOME", "/home/test")])),
        runner: Arc::new(LoggingRunner { inner: ok_runner(), log: tools.clone() }),
        system: Arc::new(spectra_host::syslimits::FixedSystem { uid: 42 }),
        daemon: Arc::new(src),
        ..Ctx::system("dev")
    }
}

fn ctx_with(os: Kind, src: FixedDaemon) -> Ctx {
    ctx_logged(os, src, &Log::new())
}

fn exe_with_spaces() -> FixedDaemon {
    FixedDaemon { executable: Some(Ok("/opt/Spectra & Tools/spectra".into())), ..FixedDaemon::default() }
}

fn run_on(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run(&strs(args), ctx, &mut out, &mut err);
    (code, String::from_utf8_lossy(&out).into_owned(), String::from_utf8_lossy(&err).into_owned())
}

// Go: TestDaemonServiceRendering.
#[test]
fn service_rendering() {
    let run = strs(&["daemon", "run"]);
    let mac = ctx_with(Kind::Darwin, exe_with_spaces());
    let (_, plist) = service_content(&mac, Kind::Darwin, &run).expect("plist");
    for fragment in [
        "dev.spectra.daemon",
        "<key>SuccessfulExit</key><false/>",
        "<key>LowPriorityIO</key><true/>",
        "<key>ThrottleInterval</key><integer>30</integer>",
        "<string>daemon</string><string>run</string>",
        "Spectra &amp; Tools",
    ] {
        assert!(plist.contains(fragment), "plist missing {fragment:?}");
    }
    let linux = ctx_with(Kind::Linux, exe_with_spaces());
    let (path, unit) = service_content(&linux, Kind::Linux, &run).expect("unit");
    assert_eq!(path, "/home/test/.config/systemd/user/spectra-daemon.service");
    for fragment in
        ["ExecStart=\"/opt/Spectra & Tools/spectra\" daemon run", "Restart=on-failure", "CPUWeight=20", "IOSchedulingClass=idle"]
    {
        assert!(unit.contains(fragment), "unit missing {fragment:?}");
    }
}

// Go: TestDaemonUnitEscaping.
#[test]
fn unit_escaping() {
    let u = unit(r#"/opt/Spectra % "Tools"\spectra"#, &strs(&["daemon", "run"]));
    assert!(u.contains(r#"ExecStart="/opt/Spectra %% \"Tools\"\\spectra" daemon run"#), "{u}");
}

// Go: TestDaemonInstallFakeServiceManagers.
#[test]
fn install_and_uninstall_drive_the_service_manager() {
    for (os, want) in [(Kind::Darwin, "launchctl bootstrap gui/42"), (Kind::Linux, "systemctl --user enable --now spectra-daemon.service")]
    {
        let tools = Log::new();
        let ctx = ctx_logged(os, FixedDaemon::default(), &tools);
        let (code, out, err) = run_on(&ctx, &["daemon", "install"]);
        assert_eq!(code, 0, "{os}: {err}");
        assert!(out.starts_with("daemon service installed at /home/test/"), "{out}");
        let calls: Vec<String> = tools.entries().iter().map(|m| format!("{} {}", m.name, m.args.join(" "))).collect();
        assert!(calls.iter().any(|c| c.starts_with(want)), "{os}: {calls:?}");
        let (code, _, err) = run_on(&ctx, &["daemon", "uninstall"]);
        assert_eq!(code, 0, "{os}: {err}");
    }
}

// #1023: a failed reload puts back the unit file install replaced, and leaves no new one.
#[test]
fn failed_linux_install_restores_the_previous_unit() {
    const UNIT: &str = "/home/test/.config/systemd/user/spectra-daemon.service";
    for previous in [Some(b"old unit\n".to_vec()), None] {
        let runner = FakeRunner::new();
        runner.on(Box::new(|c| c.args.iter().any(|a| a == "daemon-reload")), Output { exit_code: 1, ..Output::default() });
        let mut src = FixedDaemon::default();
        if let Some(p) = &previous {
            src.files.insert(UNIT.into(), p.clone());
        }
        let log = src.log.clone();
        let ctx = Ctx { runner: Arc::new(runner), ..ctx_with(Kind::Linux, src) };
        assert_eq!(run_on(&ctx, &["daemon", "install"]), (1, String::new(), "systemctl reload: exit status 1\n".into()));
        let last = log.entries().last().cloned().expect("a rollback");
        match &previous {
            Some(p) => assert_eq!((last.op.as_str(), last.path.as_str(), last.data.as_bytes()), ("write", UNIT, p.as_slice())),
            None => assert_eq!((last.op.as_str(), last.path.as_str()), ("remove", UNIT)),
        }
    }
}

// An existing unit that cannot be read is never replaced or removed.
#[test]
fn unreadable_existing_unit_aborts_install() {
    const UNIT: &str = "/home/test/.config/systemd/user/spectra-daemon.service";
    let mut src = FixedDaemon::default();
    src.files.insert(UNIT.into(), b"old unit\n".to_vec());
    src.read_errors.insert(UNIT.into(), format!("open {UNIT}: permission denied"));
    let log = src.log.clone();
    let tools = Log::new();
    let ctx = ctx_logged(Kind::Linux, src, &tools);
    let (code, out, err) = run_on(&ctx, &["daemon", "install"]);
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(err.contains(UNIT) && err.contains("permission denied"), "{err}");
    assert!(log.entries().iter().all(|m| m.op != "write" && m.op != "remove"), "{:?}", log.entries());
    assert!(tools.entries().is_empty());
}

// A failed rollback reload is reported with the enable error; a successful one is not.
#[test]
fn failed_enable_reports_a_failed_rollback_reload() {
    for (reload_fails, want) in
        [(true, "systemctl enable: exit status 1; rollback daemon-reload: exit status 3\n"), (false, "systemctl enable: exit status 1\n")]
    {
        let runner = FakeRunner::new();
        runner.on(Box::new(|c| c.args.iter().any(|a| a == "enable")), Output { exit_code: 1, ..Output::default() });
        if reload_fails {
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            runner.on(
                Box::new(move |c| {
                    c.args.iter().any(|a| a == "daemon-reload") && calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1
                }),
                Output { exit_code: 3, ..Output::default() },
            );
        }
        runner.on(Box::new(|_| true), Output::default());
        let ctx = Ctx { runner: Arc::new(runner), ..ctx_with(Kind::Linux, FixedDaemon::default()) };
        assert_eq!(run_on(&ctx, &["daemon", "install"]), (1, String::new(), want.into()));
    }
}

// Go: TestDaemonLogsTail.
#[test]
fn logs_tail() {
    let mut src = FixedDaemon::default();
    src.files.insert("/home/test/Library/Logs/Spectra/daemon.jsonl".into(), b"a\nb\nc\n".to_vec());
    let ctx = ctx_with(Kind::Darwin, src);
    assert_eq!(run_on(&ctx, &["daemon", "logs", "-n", "2"]), (0, "b\nc\n".into(), String::new()));
}

// Go: TestRunDaemonWithIOExitCodes.
#[test]
fn exit_codes() {
    let ctx = ctx_with(Kind::Darwin, FixedDaemon::default());
    for (args, want) in [
        (&["daemon"][..], 2),
        (&["daemon", "start", "extra"], 2),
        (&["daemon", "install", "--bogus"], 2),
        (&["daemon", "stop", "--assess-gatekeeper"], 2),
        (&["daemon", "unknown"], 2),
        (&["daemon", "status"], 1),
    ] {
        assert_eq!(run_on(&ctx, args).0, want, "{args:?}");
    }
}

// Go: TestDaemonAssessGatekeeperForwarded.
#[test]
fn assess_gatekeeper_is_forwarded() {
    for (flag, want) in [(None, false), (Some("--assess-gatekeeper"), true)] {
        let with = |cmd: &'static str| {
            let mut a = vec!["daemon", cmd];
            a.extend(flag);
            a
        };
        let src = FixedDaemon { spawn_error: Some("stop here".into()), ..FixedDaemon::default() };
        let log = src.log.clone();
        let ctx = ctx_with(Kind::Darwin, src);
        assert_eq!(run_on(&ctx, &with("start")).0, 1);
        let spawn = log.entries().into_iter().find(|m| m.op == "spawn").expect("spawned");
        assert_eq!(spawn.args.contains(&"--assess-gatekeeper".to_string()), want);
        assert_eq!(&spawn.args[..2], ["daemon", "run"]);
        let (code, out, _) = run_on(&ctx, &with("print-plist"));
        assert_eq!(code, 0);
        assert_eq!(out.contains("<string>run</string><string>--assess-gatekeeper</string>"), want);
        for os in [Kind::Darwin, Kind::Linux] {
            let src = FixedDaemon::default();
            let log = src.log.clone();
            let ctx = ctx_with(os, src);
            assert_eq!(run_on(&ctx, &with("install")).0, 0);
            let written = log.entries().into_iter().find(|m| m.op == "write").expect("written").data;
            assert_eq!(written.contains("--assess-gatekeeper"), want, "{os}");
            if os == Kind::Linux && want {
                assert!(written.contains("spectra\" daemon run --assess-gatekeeper\n"), "{written}");
            }
        }
    }
}

// Go: TestDaemonStopUnknownPIDNeverSignalsZero.
#[test]
fn stop_with_an_unknown_pid_never_signals() {
    let src = FixedDaemon {
        probes: vec![ProbeAnswer { running: true, ..ProbeAnswer::default() }, ProbeAnswer::default()],
        ..FixedDaemon::default()
    };
    let log = src.log.clone();
    let ctx = ctx_with(Kind::Darwin, src);
    assert_eq!(run_on(&ctx, &["daemon", "stop"]), (0, "daemon stopped\n".into(), String::new()));
    assert!(log.entries().is_empty(), "{:?}", log.entries());
}

// Go: TestDaemonStatusUnknownPID.
#[test]
fn status_with_an_unknown_pid_is_starting() {
    let src = FixedDaemon { probes: vec![ProbeAnswer { running: true, ..ProbeAnswer::default() }], ..FixedDaemon::default() };
    let ctx = ctx_with(Kind::Darwin, src);
    assert_eq!(run_on(&ctx, &["daemon", "status"]), (1, String::new(), "daemon starting (PID unavailable)\n".into()));
}

// #1022: with `--json`, a stopped daemon is a JSON error on stdout; stderr keeps its line.
#[test]
fn status_json_when_not_running_is_a_json_error() {
    let ctx = ctx_with(Kind::Linux, FixedDaemon::default());
    let (code, out, err) = run_on(&ctx, &["daemon", "status", "--json"]);
    assert_eq!((code, err.as_str()), (1, "daemon not running\n"));
    assert_eq!(
        out,
        "{\n  \"command\": \"daemon\",\n  \"error\": \"command_failed\",\n  \"message\": \"daemon not running\",\n  \"exit_code\": 1\n}\n"
    );
}

/// A real Rust daemon in a short temp directory, found through `SPECTRA_DAEMON_DIR` with a temp
/// `HOME`: never the owner's daemon or paths.
struct LiveDaemon {
    dir: std::path::PathBuf,
    server: Server,
    done: Option<std::thread::JoinHandle<()>>,
}

impl LiveDaemon {
    fn start(version: &str) -> LiveDaemon {
        let dir = std::path::PathBuf::from(format!("/tmp/sd-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).expect("temp dir");
        let paths = Paths::in_dir(&dir.join("d").to_string_lossy());
        let server = Server::new(Options { paths: paths.clone(), version: version.into(), ..Options::default() });
        let running = server.clone();
        let done = std::thread::spawn(move || {
            let _ = running.run_blocking(std::future::pending());
        });
        for _ in 0..500 {
            if std::fs::symlink_metadata(&paths.pid).is_ok() {
                return LiveDaemon { dir, server, done: Some(done) };
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("daemon did not start");
    }

    /// Waits for a stopped server's thread. The pid file goes before the thread drops the daemon
    /// lock, and until then a probe still sees a running daemon.
    fn wait_stopped(&mut self) {
        if let Some(d) = self.done.take() {
            d.join().expect("daemon thread");
        }
    }

    fn ctx(&self, version: &str) -> Ctx {
        let home = self.dir.join("home").to_string_lossy().into_owned();
        let daemon_dir = self.dir.join("d").to_string_lossy().into_owned();
        Ctx {
            os: Kind::current(),
            env: Arc::new(MapEnv::new([("HOME", home.as_str()), ("SPECTRA_DAEMON_DIR", daemon_dir.as_str())])),
            ..Ctx::system(version)
        }
    }
}

impl Drop for LiveDaemon {
    fn drop(&mut self) {
        self.server.stop();
        if let Some(d) = self.done.take() {
            let _ = d.join();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// Go: TestDaemonStatusFormatsAndMismatch and TestDaemonStopRPCAndStaleFiles, against a live
// Rust daemon through the real host seams.
#[test]
fn status_and_stop_against_a_live_daemon() {
    let mut live = LiveDaemon::start("2");
    let ctx = live.ctx("2");
    let (code, out, err) = run_on(&ctx, &["daemon", "status"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with(&format!("daemon running (pid {}, socket /tmp/sd-cli-", std::process::id())), "{out}");
    assert!(out.ends_with("/d/daemon.sock, version 2)\n"), "{out}");
    let (code, out, _) = run_on(&ctx, &["daemon", "status", "--json"]);
    assert_eq!(code, 0);
    assert!(out.contains(r#""version":"2""#), "{out}");
    let st = crate::api::daemon_status(&ctx).expect("api status");
    assert_eq!(st.methods, ["daemon.profile", "daemon.shutdown", "daemon.status"]);
    let (code, _, err) = run_on(&live.ctx("3"), &["daemon", "status"]);
    assert_eq!((code, err.as_str()), (1, "daemon client: version mismatch: daemon 2, client 3\n"));
    let (code, _, err) = run_on(&ctx, &["daemon", "profile"]);
    assert_eq!((code, err.as_str()), (1, "daemon RPC -32603: daemon.profile: runtime profiles are not available in the Rust build\n"));
    assert_eq!(run_on(&ctx, &["daemon", "stop"]), (0, "daemon stopping\n".into(), String::new()));
    let pid = live.dir.join("d/daemon.pid");
    for _ in 0..500 {
        if std::fs::symlink_metadata(&pid).is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(std::fs::symlink_metadata(&pid).is_err(), "pid file remains after stop");
    live.wait_stopped();
    // The stale files of a daemon that is gone are cleaned by stop.
    // A pid nothing runs as: a child that has exited and been reaped. Never pid 1, which a
    // non-root runner may see as "operation not permitted" instead of gone.
    let gone = {
        let mut c = std::process::Command::new("true").spawn().expect("spawn true");
        let id = c.id();
        c.wait().expect("wait true");
        id
    };
    std::fs::write(&pid, format!("{gone}\n")).expect("stale pid");
    assert_eq!(run_on(&ctx, &["daemon", "stop"]), (0, "daemon not running (cleaned stale files)\n".into(), String::new()));
    assert!(std::fs::symlink_metadata(&pid).is_err(), "stale pid remains");
}

/// `spectra-mcp` sets `local: false`: it never reads the front app itself, and with no daemon it
/// reports no focus.
#[test]
fn daemon_focus_without_local_reading_asks_only_the_daemon() {
    use spectra_host::focus::FocusSource;
    let env: Arc<dyn spectra_base::env::Env> = Arc::new(MapEnv::new([("HOME", "/home/u"), ("SPECTRA_NO_DAEMON", "1")]));
    let runner = Arc::new(spectra_base::proc::FakeRunner::new());
    let src = DaemonFocus { env, os: Kind::Darwin, runner: runner.clone(), local: false };
    assert_eq!(src.frontmost(), None);
    assert_eq!(src.recorded(), None);
    assert!(runner.calls().is_empty());
}

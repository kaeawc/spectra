use std::sync::Mutex;
use std::time::Duration;

use jiff::Timestamp;

use spectra_base::env::MapEnv;
use spectra_base::proc::{Output, RunError};

use super::*;

const SAMPLE_MULTI: &[u8] = include_bytes!("testdata/sample_multi_client.txt");
const SAMPLE_NO_PID: &[u8] = include_bytes!("testdata/sample_no_pid.txt");
const SAMPLE_TRUNCATED: &[u8] = include_bytes!("testdata/sample_truncated_label.txt");
const GARBAGE: &[u8] = include_bytes!("testdata/garbage.txt");
const LSMP: &str = include_str!("testdata/lsmp_holders.txt");
const LSMP_TASK_FOR_PID: &str = include_str!("testdata/lsmp_task_for_pid_failed.stderr");
const SAMPLE_DENIED: &[u8] = include_bytes!("testdata/sample_permission_denied.stderr");
const SUDO_PASSWORD: &[u8] = include_bytes!("testdata/sudo_password_required.stderr");

fn info(pid: i64, ppid: i64, command: &str, exe: &str, cmdline: &str) -> Info {
    Info { pid, ppid, command: command.into(), executable_path: exe.into(), full_command_line: cmdline.into(), ..Info::default() }
}

/// Go's `testProcs`.
fn test_procs() -> Vec<Info> {
    vec![
        info(1, 0, "launchd", "", ""),
        info(17491, 1, "xcodebuil", "/usr/bin/xcodebuild", "xcodebuild test"),
        info(17500, 17491, "xctest-helper", "", ""),
        info(93404, 17500, "CtrlProxyUITests-Ru", "/x/CtrlProxyUITests-Runner", "/x/CtrlProxyUITests-Runner"),
        info(93403, 1, "Terminal", "", ""),
    ]
}

// Go: TestParseQueueClientsMulti.
#[test]
fn parse_queue_clients_multi() {
    assert_eq!(parse_queue_clients(SAMPLE_MULTI), BTreeMap::from([(93403, 269), (93404, 270), (93405, 269)]));
}

// Go: TestParseQueueClientsLabelForms.
#[test]
fn parse_queue_clients_label_forms() {
    let cases = [
        ("    7 Thread_1   DispatchQueue_3: com.apple.NSXPCConnection.user.anonymous.42  (serial)", 42),
        ("    7 Thread_<multiple>   DispatchQueue_3: com.apple.NSXPCConnection.user.com.example.svc.42  (serial)", 42),
        ("    7 Thread_1: Main Thread   DispatchQueue_3: com.apple.NSXPCConnection.user.anonymous.42", 42),
        ("    + 7 Thread_1   DispatchQueue_3: com.apple.NSXPCConnection.user.anonymous.42  (serial)", 42),
        ("    7 Thread_1   DispatchQueue_3: com.apple.NSXPCConnection.m-user.com.apple.logd  (serial)", 0),
        ("    7 Thread_1   DispatchQueue_3: com.apple.NSXPCConnection.user.com.example.svc  (serial)", 0),
        ("    7 Thread_1   DispatchQueue_3: com.apple.NSXPCConnection.user.anonymous.-3  (serial)", 0),
        ("7\tcom.apple.NSXPCConnection.user. com.apple.NSXPCConnection.user.x.9", 9),
        ("7com.apple.NSXPCConnection.user.x.9", 0),
    ];
    for (line, want) in cases {
        let got = parse_queue_clients(line.as_bytes());
        let ok = if want == 0 { got.is_empty() } else { got == BTreeMap::from([(want, 7)]) };
        assert!(ok, "{line:?}: {got:?}");
    }
}

// Go: TestParseQueueClientsDropsTruncatedLabel.
#[test]
fn parse_queue_clients_drops_truncated_label() {
    assert!(parse_queue_clients(SAMPLE_TRUNCATED).is_empty());
    let prefix = "com.apple.NSXPCConnection.user.anonymous.";
    let label = format!("{prefix}{}", "9".repeat(MAX_QUEUE_LABEL - prefix.len()));
    assert!(parse_queue_clients(format!("  5 Thread_1   DispatchQueue_2: {label}  (serial)").as_bytes()).is_empty());
}

// Go: TestParseQueueClientsNoPIDAndGarbage.
#[test]
fn parse_queue_clients_no_pid_and_garbage() {
    assert!(parse_queue_clients(SAMPLE_NO_PID).is_empty());
    assert!(parse_queue_clients(GARBAGE).is_empty());
    assert!(parse_queue_clients(b"").is_empty());
}

// Go: TestResolveChainAndLauncher.
#[test]
fn resolve_chain_and_launcher() {
    let cs = resolve(&BTreeMap::from([(93404, 800), (93403, 200)]), &test_procs());
    let top = &cs[0];
    assert_eq!((top.pid, top.share, top.name.as_str()), (93404, 0.8, "CtrlProxyUITests-Runner"));
    assert_eq!(top.chain.len(), 2);
    assert_eq!(top.launcher, Some(ProcRef { pid: 17491, name: "xcodebuild".into() }));
    assert_eq!((cs[1].pid, cs[1].launcher.as_ref()), (93403, None));
    let cs = resolve(&BTreeMap::from([(999, 1)]), &[]);
    assert_eq!((cs[0].pid, cs[0].name.as_str()), (999, ""));
}

// Go: TestResolveCycle.
#[test]
fn resolve_cycle() {
    let procs = [info(10, 11, "a", "", ""), info(11, 10, "b", "", "")];
    assert_eq!(resolve(&BTreeMap::from([(10, 1)]), &procs)[0].chain.len(), 1);
}

// Go: TestFromSampleSummary.
#[test]
fn from_sample_summary() {
    let a = from_sample(93407, "xpcattr-test-service", SAMPLE_MULTI, "", &test_procs());
    assert_eq!(a.source, SOURCE_SAMPLE);
    assert_eq!(a.summary(), "xpcattr-test-service (93407) busy, driven by CtrlProxyUITests-Runner (93404), launched by xcodebuild (17491)");
}

// Go: TestParseLsmpHoldersRealCapture.
#[test]
fn parse_lsmp_holders_real_capture() {
    assert_eq!(parse_lsmp_holders(LSMP, 4701), BTreeMap::from([(336, 1), (377, 1), (401, 1), (4694, 5), (4695, 3)]));
}

// Go: TestParseLsmpHoldersRowShapes.
#[test]
fn parse_lsmp_holders_row_shapes() {
    let cases = [
        (
            "                  +     send        --------        ---            1         <-                                       0x00001b03  (4695) client-b",
            4695,
        ),
        (
            "                  +     send-once   --------        ---            1         <-                                       0x00001b03  (4695) client-b",
            4695,
        ),
        (
            "0x00003f3f  0x30ba4bae  send-once   --------        ---                     ->        5         0  0x0000000000000000 0x00000a03  (4695) client-b",
            4695,
        ),
        (
            "0x00000903  0x1def4714  send        --------        ---            1         ->                                       0x00000000  (4695) client-b",
            0,
        ),
        (
            "0x00000203  0xbbc574fb  send        --------        ---            3                                                  0x00000000  TASK-CONTROL SELF (4701) svc",
            0,
        ),
        (
            " -          0x05e46f83  recv,send   ---GS---     0  ---      1     1         Y        5         0  0x0000000000000000 0x00001003  (4701) svc",
            0,
        ),
        (
            "                  +     send        --------        ---            2         <-                                       0x000e2fbf  (1) launchd",
            0,
        ),
        (
            "0x00002493  0xba85593c  send        --------        ---            1                                                  0x00000000  (-) Unknown Process",
            0,
        ),
        ("task_threads() failed: pid:0 error: (ipc/send) invalid destination port", 0),
        ("  + send x <- (ab) (12) name", 12),
    ];
    for (line, want) in cases {
        let got = parse_lsmp_holders(line, 4701);
        let ok = if want == 0 { got.is_empty() } else { got == BTreeMap::from([(want, 1)]) };
        assert!(ok, "{line:?}: {got:?}");
    }
}

// Go: TestFromSampleLsmpFallback.
#[test]
fn from_sample_lsmp_fallback() {
    let procs = [
        info(1, 0, "launchd", "", ""),
        info(4694, 1, "xpcattr-test-cli", "/x/xpcattr-test-client-with-a-long-name", ""),
        info(4695, 1, "client-b", "", ""),
    ];
    let a = from_sample(4701, "xpcattr-test-service", SAMPLE_NO_PID, LSMP, &procs);
    assert_eq!((a.source.as_str(), a.clients.len()), (SOURCE_LSMP, 5));
    assert_eq!((a.clients[0].pid, a.clients[0].weight, a.clients[1].pid), (4694, 5, 4695));
    assert_eq!(a.summary(), "xpcattr-test-service (4701) busy, driven by xpcattr-test-client-with-a-long-name (4694)");
}

// Go: TestSummaryEmpty.
#[test]
fn summary_empty() {
    assert_eq!(from_sample(1, "x", b"nothing", "", &[]).summary(), "");
}

/// A runner answering from a closure, recording what ran (Go's `runnerFunc`).
struct FnRunner<F>(F, Mutex<Vec<Cmd>>);

impl<F: Fn(&Cmd) -> Result<Output, RunError> + Send + Sync> Runner for FnRunner<F> {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        self.1.lock().expect("lock").push(cmd.clone());
        (self.0)(cmd)
    }
}

fn runner<F: Fn(&Cmd) -> Result<Output, RunError> + Send + Sync>(f: F) -> FnRunner<F> {
    FnRunner(f, Mutex::new(Vec::new()))
}

fn out(stdout: &[u8]) -> Result<Output, RunError> {
    Ok(Output { stdout: stdout.to_vec(), stderr: Vec::new(), exit_code: 0 })
}

fn exit(code: i32, stderr: &[u8]) -> Result<Output, RunError> {
    Ok(Output { stdout: Vec::new(), stderr: stderr.to_vec(), exit_code: code })
}

fn darwin(pid: i64) -> Options {
    Options { pid, os: Kind::Darwin, ..Options::default() }
}

// Go: TestCaptureUnsupportedOffDarwin.
#[test]
fn capture_unsupported_off_darwin() {
    let r = runner(|_| out(b""));
    let err = capture(&Options { pid: 1, os: Kind::Linux, ..Options::default() }, &r, &Vec::new).expect_err("linux");
    assert_eq!(err, "XPC client attribution (sample/lsmp): unsupported on host OS (linux)");
    assert_eq!(capture(&darwin(0), &r, &Vec::new).expect_err("pid"), "xpc attribution requires positive pid");
}

// Go: TestCaptureDarwinFallsBackToLsmp.
#[test]
fn capture_darwin_falls_back_to_lsmp() {
    let r = runner(|c| if c.name == "/usr/bin/sample" { out(SAMPLE_NO_PID) } else { out(LSMP.as_bytes()) });
    let a = capture(&darwin(17874), &r, &test_procs).expect("capture");
    assert_eq!((a.source.as_str(), a.name.as_str()), (SOURCE_LSMP, "cfprefsd"));
    let names: Vec<String> = r.1.lock().expect("lock").iter().map(|c| c.name.clone()).collect();
    assert_eq!(names, ["/usr/bin/sample", "/usr/bin/lsmp"]);
}

// Go: TestCaptureToolOverrides. Sudo never takes the overrides, so the environment cannot choose
// what runs as root.
#[test]
fn capture_tool_overrides() {
    let env = MapEnv::new([(ENV_SAMPLE_BIN, "/tmp/stub/sample"), (ENV_LSMP_BIN, "/tmp/stub/lsmp")]);
    let tool = |c: &Cmd| if c.name == "/usr/bin/sudo" { c.args[1].clone() } else { c.name.clone() };
    for (sudo, want) in [
        (false, vec!["/tmp/stub/sample", "/tmp/stub/lsmp"]),
        (true, vec!["/usr/bin/sudo -n /usr/bin/sample", "/usr/bin/sudo -n /usr/bin/lsmp"]),
    ] {
        let r = runner(|c| if tool(c).ends_with("/sample") { out(SAMPLE_NO_PID) } else { out(LSMP.as_bytes()) });
        let o = Options { sudo, ..darwin(17874) }.with_tool_overrides(&env);
        capture(&o, &r, &test_procs).expect("capture");
        let ran: Vec<String> =
            r.1.lock()
                .expect("lock")
                .iter()
                .map(|c| if sudo { format!("{} {} {}", c.name, c.args[0], c.args[1]) } else { c.name.clone() })
                .collect();
        assert_eq!(ran, want, "sudo={sudo}");
    }
}

// Go: TestCaptureSampleFailureIncludesStderr.
#[test]
fn capture_sample_failure_includes_stderr() {
    let r = runner(|_| exit(1, b"no such process"));
    assert_eq!(capture(&darwin(17874), &r, &test_procs).expect_err("fail"), "sample pid 17874: exit 1: no such process");
}

// Go: TestCaptureSudoRunsBothToolsNonInteractively.
#[test]
fn capture_sudo_runs_both_tools_non_interactively() {
    let r = runner(|c| {
        if c.args[1] == "/usr/bin/sample" {
            out(SAMPLE_NO_PID)
        } else {
            Err(RunError::Spawn { cmd: c.display(), source: std::io::Error::other("lsmp crashed") })
        }
    });
    let err = capture(&Options { sudo: true, ..darwin(17874) }, &r, &test_procs).expect_err("lsmp");
    assert_eq!(err, "lsmp pid 17874: lsmp crashed");
    let cmds: Vec<String> = r.1.lock().expect("lock").iter().map(|c| format!("{} {} {}", c.name, c.args[0], c.args[1])).collect();
    assert_eq!(cmds, ["/usr/bin/sudo -n /usr/bin/sample", "/usr/bin/sudo -n /usr/bin/lsmp"]);
}

// Go: TestCaptureSampleWritesToStdoutOnly.
#[test]
fn capture_sample_writes_to_stdout_only() {
    let r = runner(|_| out(SAMPLE_MULTI));
    capture(&darwin(17874), &r, &test_procs).expect("capture");
    assert_eq!(r.1.lock().expect("lock")[0].args, ["17874", "3", "10", "-file", "/dev/stdout"]);
    for (ns, secs) in [(1_500_000_000, "2"), (400_000_000, "1"), (2_499_999_999, "2"), (-5, "3")] {
        let r = runner(|_| out(SAMPLE_MULTI));
        capture(&Options { duration: GoDuration(ns), ..darwin(1) }, &r, &test_procs).expect("capture");
        assert_eq!(r.1.lock().expect("lock")[0].args[1], secs, "{ns}ns");
    }
}

// Go: TestCapturePermissionHints.
#[test]
fn capture_permission_hints() {
    let r = runner(|_| exit(255, SAMPLE_DENIED));
    assert!(capture(&darwin(17874), &r, &test_procs).expect_err("denied").contains("retry with --sudo"));
    let r = runner(|_| exit(1, SUDO_PASSWORD));
    assert!(capture(&Options { sudo: true, ..darwin(17874) }, &r, &test_procs).expect_err("password").contains("run `sudo -v` first"));
    assert!(hint(LSMP_TASK_FOR_PID, false).contains("--sudo"));
    assert_eq!(hint("no such process", false), "");
    assert_eq!(hint("appropriate privileges", true), "");
}

// Go: TestCaptureLsmpErrorSwallowedWithoutSudo.
#[test]
fn capture_lsmp_error_swallowed_without_sudo() {
    let r = runner(|c| if c.name == "/usr/bin/sample" { out(SAMPLE_NO_PID) } else { exit(1, b"") });
    let a = capture(&darwin(17874), &r, &test_procs).expect("capture");
    assert!(a.clients.is_empty());
    assert_eq!(spectra_base::gojson::to_vec(&a.clients).expect("json"), b"[]");
}

// Go: TestLooksLikeService.
#[test]
fn looks_like_services() {
    for p in [
        info(0, 0, "", "/usr/libexec/foo", ""),
        info(0, 0, "", "/System/Library/Frameworks/X.framework/XPCServices/Y.xpc/Contents/MacOS/Y", ""),
        info(0, 0, "", "/Applications/A.app/Contents/XPCServices/B.xpc/Contents/MacOS/B", ""),
        info(0, 0, "OSLogService", "", ""),
        info(0, 0, "", "/weird/path/diagnosticd", ""),
    ] {
        assert!(looks_like_service(&p), "{p:?}");
    }
    assert!(!looks_like_service(&info(0, 0, "Slack", "/Applications/Slack.app/Contents/MacOS/Slack", "")));
}

// Go: TestLauncherNilWithoutKnownTool.
#[test]
fn launcher_nil_without_known_tool() {
    let procs = [info(5, 6, "child", "", ""), info(6, 1, "zsh", "", "")];
    let c = &resolve(&BTreeMap::from([(5, 1)]), &procs)[0];
    assert_eq!((c.chain.len(), c.launcher.as_ref()), (1, None));
}

#[test]
fn name_from_sample_backtracks_like_go() {
    assert_eq!(name_from_sample(b"Process:         OSLogService [17874]\n"), "OSLogService");
    assert_eq!(name_from_sample(b"x\nProcess:  a b [1] [2]\n"), "a b");
    assert_eq!(name_from_sample(b"Process:\n  next [3]"), "next");
    assert_eq!(name_from_sample(b"Process: none\nProcess: x[1]"), "");
    assert_eq!(name_from_sample(b" Process: indented [1]"), "");
}

#[test]
fn go_run_error_texts() {
    let spawn = |kind| RunError::Spawn { cmd: "x".into(), source: std::io::Error::from(kind) };
    assert_eq!(go_run_error("xattr", &spawn(std::io::ErrorKind::NotFound)), "exec: \"xattr\": executable file not found in $PATH");
    let enoent = RunError::Spawn { cmd: "x".into(), source: std::io::Error::from_raw_os_error(2) };
    assert_eq!(go_run_error("/usr/bin/sample", &enoent), "fork/exec /usr/bin/sample: no such file or directory");
    let timed = RunError::TimedOut { cmd: "x".into(), after: Duration::from_secs(1) };
    assert_eq!(go_run_error("/usr/bin/lsmp", &timed), "/usr/bin/lsmp: context deadline exceeded");
}

// Go shares one context deadline across sample and lsmp: the second tool gets what the first left.
#[test]
fn capture_shares_one_deadline_across_tools() {
    use spectra_base::clock::FakeClock;
    let clock = FakeClock::new(Timestamp::UNIX_EPOCH);
    let r = runner(|c| {
        if c.name == "/usr/bin/sample" {
            clock.advance(Duration::from_secs(8));
            out(SAMPLE_NO_PID)
        } else {
            out(LSMP.as_bytes())
        }
    });
    let o = Options { timeout: Some(Duration::from_secs(10)), ..darwin(17874) };
    capture_with_clock(&o, &r, &test_procs, &clock).expect("capture");
    let timeouts: Vec<Option<Duration>> = r.1.lock().expect("lock").iter().map(|c| c.timeout).collect();
    assert_eq!(timeouts, [Some(Duration::from_secs(10)), Some(Duration::from_secs(2))]);
}

// A tool started after the deadline never runs and fails with Go's context text.
#[test]
fn capture_tool_past_deadline_fails_like_go() {
    use spectra_base::clock::FakeClock;
    let clock = FakeClock::new(Timestamp::UNIX_EPOCH);
    let r = runner(|c| {
        if c.args.iter().any(|a| a == "/usr/bin/sample") {
            clock.advance(Duration::from_secs(11));
            out(SAMPLE_NO_PID)
        } else {
            out(LSMP.as_bytes())
        }
    });
    let o = Options { timeout: Some(Duration::from_secs(10)), sudo: true, ..darwin(17874) };
    let err = capture_with_clock(&o, &r, &test_procs, &clock).expect_err("past deadline");
    assert_eq!(err, "lsmp pid 17874: /usr/bin/sudo: context deadline exceeded");
    assert_eq!(r.1.lock().expect("lock").len(), 1);
    // Without sudo the lsmp failure is swallowed, as for any lsmp error.
    let r = runner(|c| {
        clock.advance(Duration::from_secs(11));
        if c.name == "/usr/bin/sample" { out(SAMPLE_NO_PID) } else { out(LSMP.as_bytes()) }
    });
    clock.set(Timestamp::UNIX_EPOCH);
    let o = Options { timeout: Some(Duration::from_secs(10)), ..darwin(17874) };
    capture_with_clock(&o, &r, &test_procs, &clock).expect("lsmp error swallowed");
    assert_eq!(r.1.lock().expect("lock").len(), 1);
}

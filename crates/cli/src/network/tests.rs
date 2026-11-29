//! Ported from `cmd/spectra/network_captive_test.go`, `network_top_test.go`,
//! `network_top_review_test.go` and the summarize tests of `network_capture_test.go`. The macOS
//! and Linux outputs are held byte for byte by the recorded cases in `crates/cli/tests`.

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use spectra_base::clock::{FakeClock, Sleeper};
use spectra_base::env::MapEnv;
use spectra_base::fs::RootedFs;
use spectra_base::hostos::Kind;
use spectra_base::proc::{Cmd, Output, RunError, Runner};
use spectra_host::captiveportal::{FixedFetcher, Response};
use spectra_host::process::{FixedProcesses, PS_COLUMNS};

use crate::api::{Ctx, Interrupt, NoInterrupt};

fn strs(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_string()).collect()
}

fn run_ctx(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run(&strs(args), ctx, &mut out, &mut err);
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

// --- captive --------------------------------------------------------------------

const SUCCESS: &str = "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>";

fn captive(resp: Response) -> Ctx {
    Ctx { captive: Arc::new(FixedFetcher(Ok(resp))), env: Arc::new(MapEnv::default()), ..Ctx::system("test") }
}

// Go: TestRunNetworkCaptiveClearExit0, ...PortalExit1, ...RejectsArgs, ...JSON.
#[test]
fn captive_exit_codes_and_modes() {
    let clear = captive(Response { status_code: 200, body: SUCCESS.into(), ..Response::default() });
    let (code, out, _) = run_ctx(&clear, &["network", "captive"]);
    assert_eq!(code, 0);
    assert!(out.contains("CLEAR"), "{out}");
    let portal = captive(Response { status_code: 302, location: "https://login".into(), ..Response::default() });
    let (code, out, _) = run_ctx(&portal, &["network", "captive"]);
    assert_eq!(code, 1);
    assert!(out.contains("CAPTIVE PORTAL"), "{out}");
    assert_eq!(run_ctx(&clear, &["network", "captive", "extra"]).0, 2);
    let (code, out, _) = run_ctx(&clear, &["network", "captive", "--json"]);
    assert_eq!(code, 0);
    assert!(out.contains("\"portal\""), "{out}");
    let failed = Ctx { captive: Arc::new(FixedFetcher(Err("dial tcp: no route to host".into()))), ..clear };
    let (code, out, _) = run_ctx(&failed, &["network", "captive", "--json"]);
    assert_eq!(code, 1);
    assert!(out.contains("\"error\": \"dial tcp: no route to host\""), "{out}");
}

// --- top ------------------------------------------------------------------------

/// Go's `topFake`: one `ss` sample on Linux (40ms), one `nettop` run lasting its `-s` delay on
/// macOS, the process table, cwds and connections.
struct TopFake {
    clock: Arc<FakeClock>,
    outputs: Vec<String>,
    calls: AtomicUsize,
    secs: Mutex<Vec<String>>,
    err: Option<String>,
    fail_after: Option<usize>,
    /// Ctrl-C arrives during this tool run (0-based).
    interrupt_on: Option<usize>,
    interrupted: Arc<AtomicBool>,
    ps: String,
}

const PS: &str = "    1     0   0.0  1000  2000     0 root Mon Nov 23 07:00:00 2026 launchd\n  100     1   0.0  1000  2000   501 alice Mon Nov 23 07:00:00 2026 chrome-helper\n  101   100   0.0  1000  2000   501 alice Mon Nov 23 07:00:00 2026 curl\n  200     1   0.0  1000  2000   501 alice Mon Nov 23 07:00:00 2026 Slack\n";

const LSOF_CONNS: &str = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nchrome 100 alice 3u IPv4 0x1 0t0 UDP 10.0.0.2:5353->8.8.8.8:53\nchrome 100 alice 4u IPv4 0x2 0t0 TCP 10.0.0.2:50000->142.250.1.1:443 (ESTABLISHED)\nSlack 200 alice 5u IPv4 0x3 0t0 TCP 10.0.0.2:50001->52.1.2.3:443 (ESTABLISHED)\n";

impl Runner for TopFake {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        let ok = |s: &str| Ok(Output { stdout: s.as_bytes().to_vec(), ..Output::default() });
        match (cmd.name.as_str(), cmd.args.join(" ").as_str()) {
            ("ps", a) if a == format!("-axwwo {PS_COLUMNS}") => return ok(&self.ps),
            ("ps", _) => return ok(""),
            ("lsof", "-a -d cwd -Fpn") => return ok("p100\nfcwd\nn/work/app\n"),
            ("lsof", "-i -P -n") => return ok(LSOF_CONNS),
            ("nettop" | "ss", _) => {}
            _ => return Err(RunError::Unmatched { cmd: cmd.display() }),
        }
        if let Some(e) = &self.err {
            return Err(RunError::Spawn { cmd: cmd.display(), source: io::Error::other(e.clone()) });
        }
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        if self.interrupt_on == Some(call) {
            self.clock.advance(Duration::from_millis(500));
            self.interrupted.store(true, Ordering::SeqCst);
            return Err(RunError::Cancelled { cmd: cmd.display() });
        }
        if self.fail_after.is_some_and(|n| call >= n) {
            return Ok(Output { exit_code: 1, stderr: b"netlink busy".to_vec(), ..Output::default() });
        }
        if cmd.name == "ss" {
            self.clock.advance(Duration::from_millis(40));
        } else {
            let secs = cmd.args.iter().position(|a| a == "-s").and_then(|i| cmd.args.get(i + 1)).cloned().unwrap_or_else(|| "1".into());
            self.clock.advance(Duration::from_secs(secs.parse().expect("secs")));
            self.secs.lock().expect("secs").push(secs);
        }
        ok(&self.outputs[call.min(self.outputs.len() - 1)])
    }
}

struct Advance(Arc<FakeClock>, Option<Box<dyn Fn(Duration) -> Duration + Send + Sync>>);

impl Sleeper for Advance {
    fn sleep(&self, d: Duration) {
        let d = self.1.as_ref().map_or(d, |f| f(d));
        self.0.advance(d);
    }
}

struct Flag(Arc<AtomicBool>);

impl Interrupt for Flag {
    fn catch(&self) {}
    fn raised(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

fn fake(outputs: &[String]) -> TopFake {
    TopFake {
        clock: Arc::new(FakeClock::new(jiff::Timestamp::from_second(1_700_000_000).expect("ts"))),
        outputs: outputs.to_vec(),
        calls: AtomicUsize::new(0),
        secs: Mutex::new(Vec::new()),
        err: None,
        fail_after: None,
        interrupt_on: None,
        interrupted: Arc::new(AtomicBool::new(false)),
        ps: PS.to_string(),
    }
}

fn top_ctx(os: Kind, f: Arc<TopFake>) -> Ctx {
    let flag = Arc::clone(&f.interrupted);
    Ctx {
        os,
        env: Arc::new(MapEnv::default()),
        clock: Arc::clone(&f.clock) as Arc<dyn spectra_base::clock::Clock>,
        sleeper: Arc::new(Advance(Arc::clone(&f.clock), None)),
        runner: f,
        fs: Arc::new(RootedFs::new("/nonexistent-spectra-fixture")),
        processes: Arc::new(FixedProcesses { page_size: 4096, ..Default::default() }),
        interrupt: Arc::new(Flag(flag)),
        tz: jiff::tz::TimeZone::UTC,
        ..Ctx::system("test")
    }
}

/// Go's `nettopRun`: an open-flow block (bogus) and the interval's deltas.
fn nettop_run(rows: &[&str]) -> String {
    let first: Vec<String> = rows.iter().map(|r| format!("{},999999,999999,", r.split(',').next().unwrap_or_default())).collect();
    format!(",bytes_in,bytes_out,\n{}\n,bytes_in,bytes_out,\n{}\n", first.join("\n"), rows.join("\n"))
}

fn top_runs() -> Vec<String> {
    vec![
        nettop_run(&["chrome-helper.100,1000,100,", "curl.101,10,0,", "Slack.200,50,50,"]),
        nettop_run(&["chrome-helper.100,2000,100,", "curl.101,10,0,", "Slack.200,50,50,"]),
    ]
}

fn top(os: Kind, f: TopFake, args: &[&str]) -> (i32, String, String, Arc<TopFake>) {
    let f = Arc::new(f);
    let ctx = top_ctx(os, Arc::clone(&f));
    let mut all = vec!["network", "top"];
    all.extend_from_slice(args);
    let (code, out, err) = run_ctx(&ctx, &all);
    (code, out, err, f)
}

// Go: TestRunNetworkTopText.
#[test]
fn top_text() {
    let (code, s, err, _) = top(Kind::Darwin, fake(&top_runs()), &["--duration", "2s", "--interval", "1s"]);
    assert_eq!(code, 0, "{err}");
    for want in [
        "Sampling nettop every 1s for 2s",
        "Network top over 2.0s (3 samples, basis nettop)",
        "chrome-helper",
        "alice",
        "142.250.1.1:443 8.8.8.8:53",
        "cwd /work/app",
        "Limitations:",
        "loopback",
        "PEAK OUT",
    ] {
        assert!(s.contains(want), "missing {want:?} in:\n{s}");
    }
    assert_eq!(s.matches(" active\n").count(), 2, "{s}");
    assert!(s.find("chrome-helper") < s.find("Slack "), "{s}");
}

// Go: TestRunNetworkTopJSON.
#[test]
fn top_json() {
    let (code, out, err, _) = top(Kind::Darwin, fake(&top_runs()), &["--json", "--duration", "2s", "--interval", "1s", "--top", "2"]);
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(
        (v["basis"].as_str(), v["samples"].as_i64(), v["interval_ms"].as_i64(), v["duration_ms"].as_i64()),
        (Some("nettop"), Some(3), Some(1000), Some(2000))
    );
    assert_eq!((v["totals"]["bytes_in"].as_i64(), v["totals"]["active_processes"].as_i64()), (Some(3120), Some(3)));
    let p = &v["processes"][0];
    assert_eq!((p["pid"].as_i64(), p["bytes_in"].as_i64(), p["remotes"].as_array().map(Vec::len)), (Some(100), Some(3000), Some(2)));
    assert!(p["peak_in_bytes_per_sec"].as_f64().expect("peak") >= 1900.0);
    assert_eq!(v["processes"].as_array().map(Vec::len), Some(2));
    assert!(!out.contains("Sampling"), "progress lines leaked into JSON");
}

fn ss(pid: i64, out: i64, r#in: i64) -> String {
    format!(
        "ESTAB 0 0 10.0.0.5:51000 140.82.112.3:443 users:((\"git\",pid={pid},fd=5))\n\t cubic bytes_acked:{out} bytes_received:{in}\n",
        r#in = r#in
    )
}

// Go: TestRunNetworkTopLinux and TestRunNetworkTopRemotesBasis.
#[test]
fn top_linux() {
    let (code, s, err, _) =
        top(Kind::Linux, fake(&[ss(200, 100, 1000), ss(200, 500, 5000), ss(200, 900, 9000)]), &["--json", "--duration", "2s"]);
    assert_eq!(code, 0, "{err}");
    for want in [
        "\"basis\": \"ss-tcp\"",
        "\"bytes_in\": 8000",
        "\"140.82.112.3:443\"",
        "TCP only",
        "without root",
        "\"remotes_basis\": \"window-bytes\"",
    ] {
        assert!(s.contains(want), "missing {want:?} in:\n{s}");
    }
    assert!(!s.contains("52.1.2.3"), "the connection listing overrode ss remotes:\n{s}");
    let (_, s, _, _) = top(Kind::Darwin, fake(&top_runs()), &["--duration", "2s"]);
    assert!(s.contains("REMOTES (open at end of window)") && s.contains("connections open at the end of the window"), "{s}");
}

// Go: TestRunNetworkTopPIDSubtree and the --pid scope note.
#[test]
fn top_pid_subtree() {
    let (code, s, err, _) = top(Kind::Darwin, fake(&top_runs()), &["--json", "--duration", "2s", "--pid", "100"]);
    assert_eq!(code, 0, "{err}");
    assert!(s.contains("\"pid\": 101") && !s.contains("\"pid\": 200") && s.contains("\"bytes_in\": 3020"), "{s}");
    assert!(s.contains(super::top::PID_SCOPE_NOTE), "{s}");
    let (code, s, _, _) = top(Kind::Darwin, fake(&top_runs()), &["--duration", "2s", "--pid", "100"]);
    assert_eq!(code, 0);
    assert_eq!(s.matches(super::top::PID_SCOPE_NOTE).count(), 2, "{s}");
    let (code, _, err, _) = top(Kind::Darwin, fake(&top_runs()), &["--pid", "999"]);
    assert_eq!((code, err.as_str()), (1, "network top: pid 999 not found in the process table\n"));
}

// Go: TestRunNetworkTopToolMissing and TestRunNetworkTopAllSamplesFailedExits1.
#[test]
fn top_tool_missing_and_failing() {
    for (os, tool) in [(Kind::Darwin, "nettop"), (Kind::Linux, "ss")] {
        let f = TopFake { err: Some(format!("exec: \"{tool}\": executable file not found in $PATH")), ..fake(&[String::new()]) };
        let (code, _, err, f) = top(os, f, &["--duration", "5s"]);
        assert_eq!(code, 1, "{tool}");
        assert!(err.contains(tool) && err.contains("not found"), "{err}");
        assert_eq!(f.calls.load(Ordering::SeqCst), 0);
    }
    let f = TopFake { err: Some("boom".into()), ..fake(&top_runs()) };
    assert_eq!(top(Kind::Darwin, f, &["--duration", "2s"]).0, 1);
    let f = TopFake { fail_after: Some(0), ..fake(&[String::new()]) };
    let (code, _, err, _) = top(Kind::Linux, f, &["--duration", "2s"]);
    assert_eq!(code, 1);
    assert!(err.contains("no usable sample from ss in 3 attempts"), "{err}");
}

// Go: TestRunNetworkTopBaselineOnlyExits1.
#[test]
fn top_baseline_only() {
    let f = TopFake { fail_after: Some(1), ..fake(&[String::new()]) };
    let (code, out, err, _) = top(Kind::Linux, f, &["--duration", "2s"]);
    assert_eq!(code, 1, "{out}");
    assert!(err.contains("from ss") && err.contains("no interval was measured") && !out.contains("no process moved"), "{err} {out}");
}

// Go: TestRunNetworkTopIdleHostExitsZero.
#[test]
fn top_idle_host() {
    for (os, idle) in [(Kind::Linux, ""), (Kind::Darwin, ",bytes_in,bytes_out,\n,bytes_in,bytes_out,\n")] {
        let (code, out, err, f) = top(os, fake(&[idle.to_string()]), &["--duration", "3s"]);
        assert_eq!(code, 0, "{err}");
        assert!(out.contains("no process moved any bytes in the window") && !out.contains("failed"), "{out}");
        assert!(f.calls.load(Ordering::SeqCst) >= 3);
    }
}

// Go: TestRunNetworkTopCtrlCMac.
#[test]
fn top_ctrl_c_mac_drops_the_interrupted_interval() {
    let f = TopFake { interrupt_on: Some(1), ..fake(&top_runs()) };
    let (code, s, err, _) = top(Kind::Darwin, f, &["--duration", "10s"]);
    assert_eq!(code, 0, "{err}");
    assert!(s.contains("Network top over 1.0s (2 samples") && s.contains("chrome-helper"), "{s}");
}

// Go: TestRunNetworkTopCtrlC.
#[test]
fn top_ctrl_c_linux() {
    let f = Arc::new(fake(&[ss(200, 0, 0), ss(200, 0, 100), ss(200, 0, 200)]));
    let sleeps = Arc::new(AtomicUsize::new(0));
    let (flag, s2) = (Arc::clone(&f.interrupted), Arc::clone(&sleeps));
    let hook = move |d: Duration| {
        if s2.fetch_add(1, Ordering::SeqCst) + 1 == 2 {
            flag.store(true, Ordering::SeqCst);
            return d / 2;
        }
        d
    };
    let ctx = Ctx { sleeper: Arc::new(Advance(Arc::clone(&f.clock), Some(Box::new(hook)))), ..top_ctx(Kind::Linux, Arc::clone(&f)) };
    let (code, out, err) = run_ctx(&ctx, &["network", "top", "--duration", "10s"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Network top over 1.0s (2 samples"), "{out}");
}

// Go: TestRunNetworkTopInterruptedBeforeFirstInterval.
#[test]
fn top_interrupted_before_the_first_interval() {
    for json in [false, true] {
        let f = fake(&top_runs());
        f.interrupted.store(true, Ordering::SeqCst);
        let mut args = vec!["--duration", "2s"];
        if json {
            args.push("--json");
        }
        let (code, s, err, _) = top(Kind::Darwin, f, &args);
        assert_eq!(code, 0, "{err}");
        assert!(s.contains("interrupted before the first interval completed"), "{s}");
        if json {
            assert!(s.contains("\"duration_ms\": 0") && s.contains("\"remotes_basis\": \"end-snapshot\""), "{s}");
        }
    }
}

// Go: TestRunNetworkTopRoundsIntervalOnMac.
#[test]
fn top_rounds_the_interval_on_mac() {
    let (code, s, err, f) = top(Kind::Darwin, fake(&top_runs()), &["--interval", "500ms", "--duration", "1500ms"]);
    assert_eq!(code, 0, "{err}");
    assert!(s.contains("Sampling nettop every 1s for 2s") && s.contains("rounded up from 500ms"), "{s}");
    assert_eq!(*f.secs.lock().expect("secs"), ["1", "1"]);
}

// Go: TestRunNetworkTopLinuxMinInterval.
#[test]
fn top_linux_min_interval() {
    let (code, _, err, f) = top(Kind::Linux, fake(&[String::new()]), &["--interval", "1ns", "--duration", "10s"]);
    assert_eq!(code, 2);
    assert!(err.contains("at least 100ms"), "{err}");
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
    assert_eq!(top(Kind::Linux, fake(&[String::new()]), &["--interval", "100ms", "--duration", "300ms"]).0, 0);
}

// Go: TestRunNetworkTopStartedStopped.
#[test]
fn top_started_stopped() {
    let runs =
        vec![nettop_run(&["chrome-helper.100,1000,0,", "Slack.200,50,0,"]), nettop_run(&["chrome-helper.100,1000,0,", "curl.101,10,0,"])];
    let (code, s, err, _) = top(Kind::Darwin, fake(&runs), &["--duration", "2s"]);
    assert_eq!(code, 0, "{err}");
    assert!(s.contains("started using the network after the first interval: curl (101)"), "{s}");
    assert!(s.contains("stopped using the network before the last interval: Slack (200)"), "{s}");
    let (_, s, _, _) = top(Kind::Darwin, fake(&runs), &["--json", "--duration", "2s"]);
    for want in ["\"started\": [", "\"stopped\": [", "\"started\": true", "\"stopped\": true"] {
        assert!(s.contains(want), "missing {want} in:\n{s}");
    }
}

struct FailWriter;

impl Write for FailWriter {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("disk full"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// Go: TestRunNetworkTopWriteError.
#[test]
fn top_write_error() {
    let f = Arc::new(fake(&top_runs()));
    let ctx = top_ctx(Kind::Darwin, f);
    let mut err = Vec::new();
    let code = crate::run(&strs(&["network", "top", "--duration", "2s"]), &ctx, &mut FailWriter, &mut err);
    assert_eq!(code, 1);
    assert_eq!(String::from_utf8(err).expect("utf8"), "network top: write output: disk full\n");
    let rep = spectra_host::nettop::Report {
        samples: 2,
        processes: vec![spectra_host::nettop::Process { pid: 1, command: "x".into(), bytes_in: 1, ..Default::default() }],
        ..Default::default()
    };
    assert!(super::top::write_report(&mut FailWriter, &rep).is_err());
}

// Go: TestRunNetworkTopUsage.
#[test]
fn top_usage_errors() {
    for args in [&["--bogus"][..], &["extra"], &["--interval", "0"], &["--duration", "-1s"], &["--top", "0"], &["--pid", "-3"]] {
        assert_eq!(top(Kind::Darwin, fake(&top_runs()), args).0, 2, "{args:?}");
    }
    let (_, _, help, _) = top(Kind::Darwin, fake(&top_runs()), &["-h"]);
    assert!(help.contains("descendants alive at the start"), "{help}");
}

// Go: TestHumanRate.
#[test]
fn human_rate() {
    for (r, want) in [
        (0.0, "0 B/s"),
        (999.0, "999 B/s"),
        (2048.0, "2.0 KB/s"),
        (f64::from(3 << 20), "3.0 MB/s"),
        (5.0 * 1024.0 * 1024.0 * 1024.0, "5.0 GB/s"),
    ] {
        assert_eq!(super::top::human_rate(r), want);
    }
    assert_eq!(super::top::human_rate(0.5), "0 B/s", "Go rounds half to even");
    assert_eq!(super::top::human_rate(2.5), "2 B/s");
    assert_eq!(super::top::human_size(1536 * 1024), "2 MB");
}

// Go: TestTruncateByRune.
#[test]
fn truncate_by_rune() {
    for (s, n, want) in [
        ("abcdef", 4, "abc…"),
        ("abcd", 4, "abcd"),
        ("héllo wörld", 5, "héll…"),
        ("日本語のテキスト", 4, "日本語…"),
        ("日本語", 3, "日本語"),
    ] {
        assert_eq!(crate::process::truncate(s, n), want);
    }
}

// --- capture --------------------------------------------------------------------

#[test]
fn capture_usage_and_unported_subcommands() {
    // No helper answers: these paths never reach the helper, and a call would fail with the
    // recorded helper's "no answer left", never touch a real socket.
    let ctx = Ctx {
        env: Arc::new(MapEnv::default()),
        helper: Arc::new(spectra_host::helperclient::RecordedHelper::new(Vec::new())),
        ..Ctx::system("test")
    };
    assert_eq!(
        run_ctx(&ctx, &["network", "capture"]),
        (2, String::new(), "usage: spectra network capture [start|stop|summarize] ...\n".into())
    );
    assert_eq!(run_ctx(&ctx, &["network", "capture", "x"]).2, "unknown network capture command \"x\"\n");
    // Go: TestRunNetworkCaptureRequiresInterface.
    assert_eq!(
        run_ctx(&ctx, &["network", "capture", "start", "--json"]),
        (2, String::new(), "network capture start requires --interface\n".into())
    );
    assert_eq!(
        run_ctx(&ctx, &["network", "capture", "stop"]).2,
        "usage: spectra network capture stop [--json] [--summarize] [--limit N] <handle>\n"
    );
    assert_eq!(run_ctx(&ctx, &["network", "diagnose"]).0, crate::dispatch::EXIT_NOT_PORTED);
}

fn helper_ctx(exchanges: Vec<spectra_host::helperclient::Exchange>) -> (Ctx, Arc<spectra_host::helperclient::RecordedHelper>) {
    let helper = Arc::new(spectra_host::helperclient::RecordedHelper::new(exchanges));
    let writer = Arc::new(spectra_host::artifact::MemWriter::default());
    let ctx = Ctx { env: Arc::new(MapEnv::default()), helper: Arc::clone(&helper) as _, artifacts: writer, ..Ctx::system("test") };
    (ctx, helper)
}

fn answer(method: &str, result: &str) -> spectra_host::helperclient::Exchange {
    spectra_host::helperclient::Exchange { method: method.into(), result: Some(result.into()), ..Default::default() }
}

// Go: TestRunNetworkCaptureStartCallsHelper.
#[test]
fn capture_start_sends_the_flags_and_prints_the_result() {
    let (ctx, helper) = helper_ctx(vec![answer(
        "helper.net_capture.start",
        r#"{"handle":"h1","interface":"en0","duration_ms":5000,"output_path":"/x.pcap"}"#,
    )]);
    let (code, out, err) =
        run_ctx(&ctx, &["network", "capture", "start", "--interface", "en0", "--duration", "5s", "--proto", "udp", "--port", "53"]);
    assert_eq!((code, err.as_str()), (0, ""));
    assert_eq!(out, "capture started\n  handle: h1\n  interface: en0\n  duration_ms: 5000\n  output_path: /x.pcap\n");
    let params = serde_json::json!({"interface": "en0", "duration_ms": 5000, "snap_len": 0, "proto": "udp", "host": "", "port": 53});
    assert_eq!(helper.sent(), vec![("helper.net_capture.start".to_string(), params)]);
}

// Go: TestRunNetworkCaptureUnavailableHelper.
#[test]
fn an_unavailable_helper_says_how_to_install_it() {
    let unavailable = spectra_host::helperclient::Exchange {
        error: Some(spectra_host::helperclient::ExchangeError { kind: "unavailable".into(), ..Default::default() }),
        ..Default::default()
    };
    for args in [&["network", "capture", "stop", "h1"][..], &["network", "firewall"]] {
        let (ctx, _) = helper_ctx(vec![unavailable.clone()]);
        assert_eq!(
            run_ctx(&ctx, args),
            (1, String::new(), "privileged helper not running; install with: sudo spectra install-helper\n".into())
        );
    }
}

#[test]
fn firewall_prints_the_raw_rules_with_a_final_newline() {
    let (ctx, _) = helper_ctx(vec![answer("helper.firewall.rules", r#"{"raw_rules":"pass all"}"#)]);
    assert_eq!(run_ctx(&ctx, &["network", "firewall"]), (0, "pass all\n".into(), String::new()));
    let (ctx, _) = helper_ctx(vec![answer("helper.firewall.rules", "null")]);
    assert_eq!(run_ctx(&ctx, &["network", "firewall"]).1, "no firewall rules\n");
}

// Go: TestRunNetworkCaptureSummarize and ...JSON, on a pcap built in place.
#[test]
fn capture_summarize_text_and_json() {
    let dir = std::env::temp_dir().join(format!("spectra-net-capture-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("data")).expect("mkdir");
    // One UDP DNS query for example.com over raw IPv4.
    let mut dns = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7];
    dns.extend(b"example");
    dns.extend([3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
    let mut udp = vec![0xcf, 0x83, 0, 53, 0, u8::try_from(8 + dns.len()).expect("len"), 0, 0];
    udp.extend(&dns);
    let mut ip = vec![0x45, 0, 0, u8::try_from(20 + udp.len()).expect("len"), 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 10, 198, 51, 100, 20];
    ip.extend(&udp);
    let mut pcap = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 101, 0, 0, 0];
    let n = u8::try_from(ip.len()).expect("len");
    pcap.extend([1, 0, 0, 0, 0, 0, 0, 0, n, 0, 0, 0, n, 0, 0, 0]);
    pcap.extend(&ip);
    spectra_base::fsutil::write_file_atomic(&dir.join("data/capture.pcap"), &pcap, 0o644).expect("write");
    let ctx = Ctx {
        fs: Arc::new(RootedFs::new(&dir)),
        env: Arc::new(MapEnv::default()),
        interrupt: Arc::new(NoInterrupt),
        ..Ctx::system("test")
    };
    let (code, out, err) = run_ctx(&ctx, &["network", "capture", "summarize", "--limit", "2", "/data/capture.pcap"]);
    assert_eq!(code, 0, "{err}");
    for want in ["capture summary", "packets: 1", "dns_query: example.com A 192.0.2.10:53123 -> 198.51.100.20:53"] {
        assert!(out.contains(want), "missing {want:?} in:\n{out}");
    }
    let (code, out, _) = run_ctx(&ctx, &["network", "capture", "summary", "--json", "/data/capture.pcap"]);
    assert_eq!(code, 0);
    assert!(out.contains("\"packets\": 1"), "{out}");
    let (code, _, err) = run_ctx(&ctx, &["network", "capture", "summarize", "/data/missing.pcap"]);
    assert_eq!((code, err.as_str()), (1, "network capture summarize: open pcap: open /data/missing.pcap: no such file or directory\n"));
    std::fs::remove_dir_all(dir).expect("cleanup");
}

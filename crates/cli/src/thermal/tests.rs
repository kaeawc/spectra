use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::Timestamp;
use spectra_base::clock::{FakeClock, Sleeper};
use spectra_base::env::MapEnv;
use spectra_base::fs::RootedFs;
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, match_exact};

use super::*;
use crate::api::NoInterrupt;

/// Moves the shared fake clock by what is slept, and remembers it.
struct ClockSleeper {
    clock: Arc<FakeClock>,
    slept: Mutex<Vec<Duration>>,
}

impl Sleeper for ClockSleeper {
    fn sleep(&self, d: Duration) {
        self.slept.lock().expect("lock").push(d);
        self.clock.advance(d);
    }
}

fn pmset(out: &str) -> FakeRunner {
    let r = FakeRunner::new();
    r.on_stdout(match_exact("pmset", &["-g", "therm"]), out);
    r
}

fn ctx_with(runner: FakeRunner) -> (Ctx, Arc<ClockSleeper>) {
    let clock = Arc::new(FakeClock::new(Timestamp::UNIX_EPOCH));
    let sleeper = Arc::new(ClockSleeper { clock: Arc::clone(&clock), slept: Mutex::new(Vec::new()) });
    let ctx = Ctx {
        os: Kind::Darwin,
        env: Arc::new(MapEnv::default()),
        runner: Arc::new(runner),
        clock,
        sleeper: sleeper.clone(),
        interrupt: Arc::new(NoInterrupt),
        // An empty tree: every /sys path is missing.
        fs: Arc::new(RootedFs::new("/nonexistent/spectra-thermal-fixture")),
        ..Ctx::system("test")
    };
    (ctx, sleeper)
}

fn run_thermal(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let args: Vec<String> = std::iter::once("thermal").chain(args.iter().copied()).map(String::from).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run(&args, ctx, &mut out, &mut err);
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

// Go: TestThermalExitCodes (macOS rows; the Linux rows are in the contract cases).
#[test]
fn exit_code_is_the_verdict() {
    let cases = [
        ("CPU_Speed_Limit = 100\n", 0, "thermal: nominal"),
        ("Thermal warning level: 1\n", 3, "thermal: warm"),
        ("CPU_Speed_Limit = 62\n", 4, "CPU_Speed_Limit 62"),
    ];
    for (out, want, text) in cases {
        let (ctx, _) = ctx_with(pmset(out));
        let (code, stdout, stderr) = run_thermal(&ctx, &[]);
        assert_eq!(code, want, "{out:?}: stderr={stderr}");
        assert!(stdout.contains(text), "output missing {text:?}:\n{stdout}");
    }
}

// Go: TestThermalCLIPerOS.
#[test]
fn json_names_the_os_and_one_sample() {
    for (os, name) in [(Kind::Linux, "linux"), (Kind::Darwin, "darwin")] {
        let (ctx, _) = ctx_with(pmset("CPU_Speed_Limit = 100\n"));
        let ctx = Ctx { os, ..ctx };
        let (code, out, err) = run_thermal(&ctx, &["--json"]);
        assert_eq!(code, 0, "{name}: {err}");
        let v: serde_json::Value = serde_json::from_str(&out).expect("json");
        assert_eq!((v["os"].as_str(), v["verdict"].as_str(), v["samples"].as_i64()), (Some(name), Some("nominal"), Some(1)));
        assert!(!v["evidence"].as_str().unwrap_or("").is_empty());
    }
}

// Go: TestThermalWatchFlags.
#[test]
fn watch_samples_every_interval_and_reports_the_worst() {
    let (ctx, sleeper) = ctx_with(pmset("CPU_Speed_Limit = 62\n"));
    let (code, out, err) = run_thermal(&ctx, &["--watch", "4s", "--interval", "2s"]);
    assert_eq!((code, err.as_str()), (4, ""));
    assert_eq!(*sleeper.slept.lock().expect("lock"), [Duration::from_secs(2), Duration::from_secs(2)]);
    assert!(out.contains("  worst of 3 samples\n"), "{out}");
}

// Go: TestThermalUsageAndErrorExits.
#[test]
fn usage_errors_exit_two_and_a_failing_reading_exits_one() {
    for args in [&["--bogus"][..], &["extra"], &["--interval", "0s"], &["--watch", "-1s"]] {
        let (ctx, _) = ctx_with(pmset("CPU_Speed_Limit = 100\n"));
        assert_eq!(run_thermal(&ctx, args).0, 2, "{args:?}");
    }
    let (ctx, _) = ctx_with(FakeRunner::new());
    let (code, out, err) = run_thermal(&ctx, &[]);
    assert_eq!((code, out.as_str()), (1, ""));
    assert!(err.starts_with("spectra thermal: pmset -g therm: "), "{err}");
}

struct FailWriter;

impl io::Write for FailWriter {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("closed"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// Go: TestThermalTextWriteErrorExitsOne.
#[test]
fn a_failed_text_write_exits_one() {
    let (ctx, _) = ctx_with(pmset("CPU_Speed_Limit = 100\n"));
    let mut err = Vec::new();
    let mut out = FailWriter;
    let mut cli = Cli::new(&ctx, false, &mut out, &mut err);
    assert_eq!(run(&mut cli, &[]), 1);
    assert!(String::from_utf8(err).expect("utf8").contains("thermal: write output: closed"));
}

#[test]
fn verdict_maps_to_its_exit_code() {
    assert_eq!([Verdict::Nominal, Verdict::Warm, Verdict::Throttled].map(thermal_exit), [0, 3, 4]);
}

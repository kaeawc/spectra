//! Go's `cmd/spectra/memtrace_test.go`.

use std::cell::Cell;
use std::sync::Arc;

use spectra_base::clock::{FakeClock, Sleeper};
use spectra_base::gojson::GoTime;
use spectra_host::memtrace::{Summary, VERDICT_GROWING};

use super::*;

/// A sleep that moves the fake clock.
struct Advance(Arc<FakeClock>);

impl Sleeper for Advance {
    fn sleep(&self, d: std::time::Duration) {
        self.0.advance(d);
    }
}

/// Go's `memtraceFakeDeps`: pid 100 with child 101, the RSS series served in order.
fn run_fake(args: &[&str], rss: &[i64], stdout: &mut dyn Write) -> (i32, String) {
    let t0 = jiff::Timestamp::from_second(1_700_000_000).expect("t0");
    let clock = Arc::new(FakeClock::new(t0));
    let ctx = Ctx { clock: Arc::clone(&clock) as _, sleeper: Arc::new(Advance(clock)), ..Ctx::system("test") };
    let calls = Cell::new(0usize);
    let collect = || {
        let i = calls.get().min(rss.len() - 1);
        calls.set(calls.get() + 1);
        let start = GoTime::utc(t0);
        let p = |pid, ppid, command: &str, rss_kib| Info {
            pid,
            ppid,
            command: command.into(),
            rss_kib,
            vsize_kib: 1,
            start_time: start,
            ..Info::default()
        };
        vec![p(100, 1, "app", rss[i]), p(101, 100, "kid", 10 + rss[i] / 10)]
    };
    let mut err = Vec::new();
    let args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let code = {
        let mut cli = Cli::new(&ctx, false, stdout, &mut err);
        run_with(&mut cli, &args, &Hooks { collect: &collect, ctx: &ctx })
    };
    (code, String::from_utf8(err).expect("utf8"))
}

fn run_out(args: &[&str], rss: &[i64]) -> (i32, String, String) {
    let mut out = Vec::new();
    let (code, err) = run_fake(args, rss, &mut out);
    (code, String::from_utf8(out).expect("utf8"), err)
}

// Go: TestRunMemtraceText.
#[test]
fn text() {
    let (code, out, err) = run_out(
        &["100", "--tree", "--duration", "5s", "--interval", "1s"],
        &[100 << 10, 200 << 10, 300 << 10, 400 << 10, 500 << 10, 600 << 10],
    );
    assert_eq!(code, 0, "{err}");
    assert!(!err.contains("hint") && !out.contains("polls:"), "{err}{out}");
    for want in ["subtree", "2 processes", "samples: 6", "verdict: growing", "KiB/min, growing)", "kid"] {
        assert!(out.contains(want), "{want}: {out}");
    }
}

// Go: TestRunMemtraceJSON.
#[test]
fn json() {
    let (code, out, err) = run_out(&["--json", "--duration", "4s", "--interval", "1s", "100"], &[100; 5]);
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!((v["pid"].as_i64(), v["duration_ms"].as_i64(), v["interval_ms"].as_i64()), (Some(100), Some(4000), Some(1000)));
    assert_eq!(v["samples"].as_array().map(Vec::len), Some(5));
    assert_eq!((v["polls_failed"].as_i64(), v["polls_skipped"].as_i64()), (Some(0), Some(0)));
    assert_eq!(v["summary"]["verdict"], "steady");
    assert_eq!(v["summary"]["growth_kib_per_min"].as_f64(), Some(0.0));
    assert!(!out.contains("-0"), "{out}");
}

// Go: TestRunMemtraceUnknownPID.
#[test]
fn unknown_pid() {
    let (code, _, err) = run_out(&["999"], &[1]);
    assert_eq!(code, 1);
    assert!(err.contains("not found"), "{err}");
}

struct FailWriter;

impl Write for FailWriter {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("boom"))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// Go: TestRunMemtraceWriteError.
#[test]
fn write_error() {
    let (code, err) = run_fake(&["100", "--duration", "1s"], &[1, 2], &mut FailWriter);
    assert_eq!(code, 1);
    assert_eq!(
        err,
        "memtrace: hint: --duration 1s at --interval 2s gives at most 2 samples; a verdict needs 5 (duration >= 4 intervals)\nmemtrace: write output: boom\n"
    );
}

// Go: TestRunMemtraceUsageErrors.
#[test]
fn usage_errors() {
    for args in
        [&[][..], &["abc"], &["-5"], &["0"], &["1", "2"], &["100", "--interval", "0s"], &["100", "--duration", "-1s"], &["--bogus", "100"]]
    {
        assert_eq!(run_out(args, &[1]).0, 2, "{args:?}");
    }
}

// Go: TestRunMemtraceHintForTooFewSamples.
#[test]
fn hint_for_too_few_samples() {
    let (code, out, err) = run_out(&["100", "--duration", "3s", "--interval", "1s"], &[100; 4]);
    assert_eq!(code, 0);
    assert!(err.contains("at most 4 samples; a verdict needs 5") && out.contains("verdict: insufficient"), "{err}{out}");
}

// Go: TestRunMemtraceTextFlatAndUnreadable.
#[test]
fn text_flat_and_unreadable() {
    let args = ["100", "--duration", "4s", "--interval", "1s"];
    let (_, out, _) = run_out(&args, &[500]);
    assert!(out.contains("growth rate: +0.0 KiB/min") && !out.contains("-0.0"), "{out}");
    let (_, out, _) = run_out(&args, &[0]);
    assert!(out.contains("verdict: unreadable (no memory readings)"), "{out}");
}

// Go: TestMemtraceSummaryZombieExit, TestMemtraceSummaryLines.
#[test]
fn summary_lines() {
    let r = TraceResult {
        pid: 1,
        command: "app".into(),
        summary: Summary { exited: true, exit_reason: EXIT_ZOMBIE.into(), verdict: VERDICT_INSUFFICIENT.into(), ..Summary::default() },
        ..TraceResult::default()
    };
    assert!(format_summary(&r).contains("process exited (zombie, not yet reaped)"));
    let r = TraceResult {
        pid: 1,
        command: "app".into(),
        polls_failed: 2,
        polls_skipped: 3,
        summary: Summary { samples: 9, verdict: VERDICT_GROWING.into(), pattern: PATTERN_SAWTOOTH.into(), ..Summary::default() },
        ..TraceResult::default()
    };
    let out = format_summary(&r);
    for want in ["verdict: growing under a sawtooth", "polls: 2 failed, 3 skipped"] {
        assert!(out.contains(want), "{want}: {out}");
    }
}

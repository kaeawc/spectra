use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use jiff::Timestamp;
use spectra_base::clock::{FakeClock, FakeSleeper};
use spectra_base::env::MapEnv;
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, match_exact};
use spectra_host::sysinfo::ioreport::{FixedSoc, SocError, SocPower};

use super::*;
use crate::api::{Interrupt, NoInterrupt};

const BATT: &str = "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=1)\t85%; discharging; 3:00 remaining present: true\n";
const THERM: &str = "CPU_Speed_Limit = 90\nCPU_Speed_Limit = 92\nCPU_Speed_Limit = 100\nSystem thermal state: serious\n";
const ASSERTIONS: &str = "   pid 412(Slack): [0x1] 00:00:04 PreventUserIdleSleep named: \"playing audio\"\n";
const TOP: &str = "PID POWER COMMAND\n501 4.2 Google Chrome Helper\n";

fn runner() -> FakeRunner {
    let r = FakeRunner::new();
    r.on_stdout(match_exact("pmset", &["-g", "batt"]), BATT);
    r.on_stdout(match_exact("pmset", &["-g", "therm"]), THERM);
    r.on_stdout(match_exact("pmset", &["-g", "assertions"]), ASSERTIONS);
    r.on_stdout(match_exact("top", &["-l", "2", "-s", "1", "-n", "10", "-o", "power", "-stats", "pid,power,command"]), TOP);
    r
}

fn ctx() -> Ctx {
    Ctx {
        os: Kind::Darwin,
        env: Arc::new(MapEnv::default()),
        runner: Arc::new(runner()),
        clock: Arc::new(FakeClock::new(Timestamp::new(1_700_000_000, 0).expect("ts"))),
        sleeper: Arc::new(FakeSleeper::new()),
        interrupt: Arc::new(NoInterrupt),
        tz: jiff::tz::TimeZone::UTC,
        // Never reach the live IOReport sampler from a unit test: it traps on CI VMs.
        soc: Arc::new(FixedSoc(Err(SocError::UnsupportedHardware))),
        ..Ctx::system("test")
    }
}

fn run_args(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run(&args, ctx, &mut out, &mut err);
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

fn run_power(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let all: Vec<&str> = std::iter::once("power").chain(args.iter().copied()).collect();
    run_args(ctx, &all)
}

// Go: TestRunPowerHumanOutput.
#[test]
fn human_output_shows_battery_thermal_assertions_and_top_users() {
    let (code, out, err) = run_power(&ctx(), &[]);
    assert_eq!((code, err.as_str()), (0, ""));
    for want in [
        "=== Power state ===",
        "source:    battery (85%)",
        "thermal:   serious",
        "cpu limit: 100%",
        "throttled: yes (lowest 90%, average 94%, 66% of samples)",
        "PreventUserIdleSleep",
        "Google Chrome Helper",
    ] {
        assert!(out.contains(want), "output missing {want:?}:\n{out}");
    }
}

// Go: TestRunPowerJSONEnvelope.
#[test]
fn json_is_the_unified_envelope() {
    let (code, out, _) = run_power(&ctx(), &["--json"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!((v["mode"].as_str(), v["interval_ms"].as_i64()), (Some("baseline"), Some(1000)));
    assert_eq!(v["sampled_at"], "2023-11-14T22:13:20Z");
    assert_eq!((v["battery"]["on_battery"].as_bool(), v["battery"]["pct"].as_i64()), (Some(true), Some(85)));
    assert_eq!((v["thermal"]["pressure"].as_str(), v["thermal"]["throttled"].as_bool()), (Some("serious"), Some(true)));
    assert_eq!(v["processes"][0]["source"], "top");
    assert_eq!(v["processes"][0]["impact"]["total"], 4.2);
}

// Go: TestRunPowerJoulesHumanOutput / UnsupportedHardware.
#[test]
fn joules_prints_the_soc_table_or_says_why_not() {
    let soc = SocPower {
        interval: GoDuration(1_000_000_000),
        cpu_p_joules: 5.2,
        cpu_e_joules: 0.6,
        gpu_joules: 2.1,
        dram_joules: 1.3,
        package_joules: 9.2,
        ..SocPower::default()
    };
    let with = Ctx { soc: Arc::new(FixedSoc(Ok(soc))), ..ctx() };
    let (code, out, _) = run_power(&with, &["--joules", "--interval=1s"]);
    assert_eq!(code, 0);
    for want in ["=== SoC power (IOReport) ===", "Package:   9.20 J over 1s  (9.20 W)", "GPU:     2.10 J", "DRAM:    1.30 J"] {
        assert!(out.contains(want), "output missing {want:?}:\n{out}");
    }
    let (code, out, _) = run_power(&with, &["--joules", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!((code, v["mode"].as_str(), v["package"]["cpu_joules"].as_f64()), (0, Some("joules"), Some(5.2 + 0.6)));

    let without = Ctx { soc: Arc::new(FixedSoc(Err(SocError::UnsupportedHardware))), ..ctx() };
    let (code, out, err) = run_power(&without, &["--joules"]);
    assert_eq!((code, out.as_str()), (3, ""));
    assert!(err.contains("unavailable on this hardware"), "{err}");
}

// Go: TestRunPowerTopUnsupported.
#[test]
fn top_without_a_process_table_has_nothing_to_sample() {
    let (code, out, err) = run_power(&ctx(), &["--top", "3"]);
    assert_eq!((code, out.as_str(), err.as_str()), (1, "", "no processes to sample\n"));
}

// Go: TestRunPowerHelpDocumentsPrivilege.
#[test]
fn help_documents_what_needs_the_helper() {
    let (code, out, err) = run_power(&ctx(), &["--help"]);
    assert_eq!((code, out.as_str()), (2, ""));
    for want in ["--top", "(no privilege)", "--joules", "--deep", "(requires helper)", "--watch", "(inherits)", "--json", "--interval"] {
        assert!(err.contains(want), "usage missing {want:?}:\n{err}");
    }
}

// Go: TestRunPowerFlagError / RejectsNonPositiveInterval.
#[test]
fn flag_errors_and_a_non_positive_interval_exit_two() {
    let (code, out, _) = run_power(&ctx(), &["--nope"]);
    assert_eq!((code, out.as_str()), (2, ""));
    let (code, _, err) = run_power(&ctx(), &["--interval", "0s"]);
    assert_eq!((code, err.as_str()), (2, "spectra power: --interval must be positive\n"));
}

#[test]
fn deep_implies_joules_which_beats_top() {
    assert_eq!(Mode::select(5, true, true), Mode::Deep);
    assert_eq!(Mode::select(5, true, false), Mode::Joules);
    assert_eq!(Mode::select(5, false, false), Mode::Rusage);
    assert_eq!(Mode::select(0, false, false), Mode::Baseline);
    assert_eq!(Mode::select(-3, false, false), Mode::Baseline);
}

/// Raises after a set number of checks: Ctrl-C arriving while the watch runs.
struct AfterChecks {
    left: AtomicUsize,
}

impl Interrupt for AfterChecks {
    fn catch(&self) {}

    fn raised(&self) -> bool {
        self.left.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| Some(n.saturating_sub(1))).is_ok_and(|n| n <= 1)
    }
}

fn interrupted_after(checks: usize) -> Ctx {
    Ctx { interrupt: Arc::new(AfterChecks { left: AtomicUsize::new(checks) }), ..ctx() }
}

// Go: TestRunPowerWatchJSONEmitsNDJSON.
#[test]
fn watch_json_is_ndjson_ending_with_watch_stopped() {
    let ctx = interrupted_after(4);
    let (code, out, err) = run_power(&ctx, &["--watch", "--json", "--interval", "10ms"]);
    assert_eq!((code, err.as_str()), (0, ""));
    let lines: Vec<&str> = out.lines().collect();
    assert!(lines.len() >= 3, "expected at least 2 reports and a terminator:\n{out}");
    for line in &lines {
        serde_json::from_str::<serde_json::Value>(line).unwrap_or_else(|e| panic!("line not valid JSON: {line:?}: {e}"));
    }
    assert!(lines[0].starts_with(r#"{"interval_ms":10,"mode":"baseline""#), "{}", lines[0]);
    assert_eq!(lines[lines.len() - 1], r#"{"watch_stopped":true}"#);
}

#[test]
fn watch_text_clears_the_screen_each_tick_and_says_when_it_stops() {
    let ctx = interrupted_after(4);
    let (code, out, _) = run_power(&ctx, &["--watch", "--interval", "2s"]);
    assert_eq!(code, 0);
    assert!(out.matches("\x1b[H\x1b[2J=== Power state (baseline, watch 2s) ===\n").count() >= 2, "{out:?}");
    assert!(out.ends_with("--- watch stopped ---\n"), "{out:?}");
}

#[test]
fn watch_ends_at_once_when_a_sample_fails() {
    let ctx = Ctx { soc: Arc::new(FixedSoc(Err(SocError::Other("boom".to_string())))), ..interrupted_after(100) };
    let (code, out, err) = run_power(&ctx, &["--watch", "--joules", "--json"]);
    assert_eq!(err, "sample failed: boom\n");
    assert_eq!((code, out), (1, crate::jsonerror::expected("power", 1, &err)));
}

#[test]
fn watch_waits_out_the_rest_of_the_interval_between_ticks() {
    let sleeper = Arc::new(FakeSleeper::new());
    let ctx = Ctx { sleeper: sleeper.clone(), ..interrupted_after(3) };
    let (code, _, _) = run_power(&ctx, &["--watch", "--json", "--interval", "1s"]);
    assert_eq!(code, 0);
    // The fake clock never moves, so each wait is the whole interval.
    assert_eq!(sleeper.slept(), [Duration::from_secs(1)]);
}

// Go: TestPrintPowerStateNoBattery.
#[test]
fn no_battery_prints_ac_power_without_a_percentage() {
    let state = PowerState { has_battery: Some(false), battery_pct: 0, ..PowerState::default() };
    let mut out = Vec::new();
    write_power_state(&mut out, &state);
    assert_eq!(String::from_utf8(out).expect("utf8"), "=== Power state ===\nsource:    AC power (no battery)\n");
}

#[test]
fn deep_without_the_helper_degrades_and_says_so() {
    use spectra_host::helperclient::{FixedHelper, HelperError};
    let ctx = Ctx { helper: Arc::new(FixedHelper(Err(HelperError::Unavailable))), ..ctx() };
    let (code, out, err) = run_power(&ctx, &["--deep", "--json"]);
    assert_eq!(code, 0);
    assert!(err.contains("privileged helper not installed.") && err.contains("Install with: sudo spectra install-helper"), "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["notes"][0], "helper unavailable; degraded to L1+L2");
}

#[test]
fn deep_ranks_the_tasks_by_impact() {
    use spectra_host::helperclient::FixedHelper;
    let plist = "<plist version=\"1.0\"><dict><key>tasks</key><array>\
        <dict><key>pid</key><integer>1</integer><key>name</key><string>low</string><key>energy_impact</key><real>1.5</real></dict>\
        <dict><key>pid</key><integer>2</integer><key>name</key><string>high</string><key>energy_impact</key><real>9.9</real><key>gputime_ns</key><integer>2500000</integer></dict>\
        </array></dict></plist>";
    let ctx = Ctx {
        helper: Arc::new(FixedHelper(Ok(plist.as_bytes().to_vec()))),
        soc: Arc::new(FixedSoc(Err(SocError::UnsupportedHardware))),
        ..ctx()
    };
    let (code, out, _) = run_power(&ctx, &["--deep", "--json"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!((v["processes"][0]["command"].as_str(), v["processes"][0]["gpu_time_ns"].as_u64()), (Some("high"), Some(2_500_000)));
    assert_eq!(v["processes"][1]["source"], "powermetrics");
}

const LOG: &str = "2026-08-06 00:15:03 -0500 Sleep               \tEntering Sleep state\n2026-08-06 02:00:00 -0500 Wake                \tWake from Deep Idle due to EC.LidOpen\n";
const BLOCKER: &str = "   pid 335(powerd): [0x00043c8200019fc7] 05:14:01 PreventUserIdleSystemSleep named: \"keep display on\"";

fn log_ctx(log: &str, assertions: &str) -> Ctx {
    let r = FakeRunner::new();
    r.on_stdout(match_exact("pmset", &["-g", "log"]), log);
    r.on_stdout(match_exact("pmset", &["-g", "assertions"]), assertions);
    Ctx { runner: Arc::new(r), ..ctx() }
}

// Go: TestRunPowerLogRenders / NoBlockers / JSON.
#[test]
fn power_log_renders_events_and_blockers() {
    let (code, out, _) = run_args(&log_ctx(LOG, BLOCKER), &["power", "log"]);
    assert_eq!(code, 0);
    for want in ["Sleep/Wake events (showing 2 of 2):", "Wake", "Currently blocking sleep:", "powerd (pid 335)"] {
        assert!(out.contains(want), "output missing {want:?}:\n{out}");
    }
    let (_, out, _) = run_args(&log_ctx(LOG, ""), &["power", "log"]);
    assert!(out.contains("Nothing is currently blocking sleep"), "{out}");
    let (code, out, _) = run_args(&log_ctx(LOG, BLOCKER), &["power", "log", "--json"]);
    assert_eq!(code, 0);
    assert!(out.contains(r#""type": "PreventUserIdleSystemSleep""#), "{out}");
}

// Go: TestRunPowerLogError.
#[test]
fn power_log_fails_with_one_when_pmset_does() {
    let ctx = Ctx { runner: Arc::new(FakeRunner::new()), ..ctx() };
    let (code, out, err) = run_args(&ctx, &["power", "log"]);
    assert_eq!((code, out.as_str()), (1, ""));
    assert!(err.starts_with("pmset -g log: "), "{err}");
}

#[test]
fn rusage_unsupported_names_the_os_it_needs() {
    assert_eq!(Error::RusageUnsupported.to_string(), "per-pid energy unavailable: requires macOS");
}

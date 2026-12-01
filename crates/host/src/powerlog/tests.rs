use spectra_base::proc::{FakeRunner, Output, match_exact};

use super::*;

const LOG_FIXTURE: &str =
    "2026-08-06 00:15:03 -0500 Sleep               \tEntering Sleep state due to 'Software Sleep pid=123':TCPKeepAlive=1
2026-08-06 01:00:00 -0500 DarkWake            \tDarkWake to FullWake from Deep Idle [CDNVA] due to HID Activity
2026-08-06 01:15:00 -0500 Wake Requests       \t[*process=dasd request=SleepService]
2026-08-06 01:30:03 -0500 Assertions          \tPID 335(powerd) Summary PreventUserIdleSystemSleep \"x\" 04:46:14 id:0x1
2026-08-06 02:00:00 -0500 Wake                \tWake from Deep Idle [CDNVA] due to EC.LidOpen/HID Activity
some junk line that should be skipped
Total Sleep/Wakes since boot at 2026-07-31 04:04:49 -0500 :172";

const ASSERT_FIXTURE: &str = "Assertion status system-wide:
   PreventUserIdleSystemSleep     1
   pid 335(powerd): [0x00043c8200019fc7] 05:14:01 PreventUserIdleSystemSleep named: \"Powerd - Prevent sleep while display is on\"
   pid 400(WindowServer): [0x00040ef900099a91] 01:18:24 UserIsActive named: \"keyboard tickle\"  ";

// Go: TestParseLog.
#[test]
fn parse_log_keeps_sleep_wake_and_darkwake() {
    let events = parse_log(LOG_FIXTURE);
    let types: Vec<&str> = events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(types, ["Sleep", "DarkWake", "Wake"], "{events:?}");
    assert!(events[2].detail.contains("due to"), "wake detail = {:?}", events[2].detail);
    assert!(!events[0].time.is_zero(), "timestamp should parse to a non-zero time");
    assert_eq!(events[0].raw_time, "2026-08-06 00:15:03 -0500");
    assert_eq!(events[0].time.to_string(), "2026-08-06T00:15:03-05:00");
    assert_eq!(events[0].time.instant.to_string(), "2026-08-06T05:15:03Z");
}

#[test]
fn unparseable_times_are_the_zero_time() {
    let log = "2026-13-06 00:15:03 -0500 Sleep\tx\n2026-02-30 00:15:03 -0500 Sleep\ty\n2026-08-06 24:00:00 -0500 Sleep\tz\n2026-08-06 00:00:00 +2500 Sleep\tw\n";
    let events = parse_log(log);
    assert_eq!(events.len(), 4);
    assert!(events.iter().all(|e| e.time.is_zero()), "{events:?}");
}

#[test]
fn log_lines_need_the_exact_time_shape() {
    for line in [
        "2026-08-06 00:15:03 -0500",
        "2026-08-06 00:15:03 -0500Sleep x",
        "2026-8-06 00:15:03 -0500 Sleep x",
        "2026-08-06 00:15:03 0500 Sleep x",
        " 2026-08-06 00:15:03 -0500 Sleep x",
    ] {
        assert!(parse_log(line).is_empty(), "{line:?}");
    }
    let e = &parse_log("2026-08-06 00:15:03 +0000 Wake\t \u{a0}reason \n")[0];
    assert_eq!((e.kind.as_str(), e.detail.as_str()), ("Wake", "reason"));
    assert_eq!(e.time.to_string(), "2026-08-06T00:15:03Z");
    assert!(parse_log("2026-08-06 00:15:03 -0500 Wake").iter().all(|e| e.detail.is_empty()));
}

// Go: TestParseAssertions.
#[test]
fn parse_assertions_keeps_only_sleep_blockers() {
    let blockers = parse_assertions(ASSERT_FIXTURE);
    assert_eq!(blockers.len(), 1, "{blockers:?}");
    let b = &blockers[0];
    assert_eq!((b.pid, b.process.as_str(), b.kind.as_str()), (335, "powerd", "PreventUserIdleSystemSleep"));
    assert_eq!(b.held, "05:14:01");
    assert!(b.reason.contains("Powerd"), "{}", b.reason);
}

#[test]
fn assertions_are_found_anywhere_in_a_line() {
    let line = "x pid 1(a b): not it pid 22(c): [0x1] 00:00:01 PreventSystemSleep named: \"\"";
    let b = parse_assertions(line);
    assert_eq!(b.len(), 1);
    assert_eq!((b[0].pid, b[0].process.as_str(), b[0].reason.as_str(), b[0].held.as_str()), (22, "c", "", "00:00:01"));
    for bad in [
        "pid x(a): [0x1] 1 PreventSystemSleep named: \"\"",
        "pid 1(): [0x1] 1 PreventSystemSleep named: \"\"",
        "pid 1(a): [] 1 PreventSystemSleep named: \"\"",
    ] {
        assert!(parse_assertions(bad).is_empty(), "{bad}");
    }
}

fn fake(log: &str, assertions: &str) -> FakeRunner {
    let r = FakeRunner::new();
    r.on_stdout(match_exact("pmset", &["-g", "log"]), log);
    r.on_stdout(match_exact("pmset", &["-g", "assertions"]), assertions);
    r
}

// Go: TestCollect.
#[test]
fn collect_parses_both_commands() {
    let r = collect(&fake(LOG_FIXTURE, ASSERT_FIXTURE)).expect("collect");
    assert_eq!((r.events.len(), r.sleep_blockers.len()), (3, 1));
}

// Go: TestCollectError.
#[test]
fn collect_fails_when_pmset_fails() {
    let e = collect(&FakeRunner::new()).expect_err("no answer");
    assert!(e.starts_with("pmset -g log: "), "{e}");
    let r = FakeRunner::new();
    r.on_stdout(match_exact("pmset", &["-g", "log"]), LOG_FIXTURE);
    r.on(match_exact("pmset", &["-g", "assertions"]), Output { stdout: Vec::new(), stderr: Vec::new(), exit_code: 1 });
    assert_eq!(collect(&r).expect_err("exit 1"), "pmset -g assertions: exit status 1");
}

#[test]
fn empty_lists_are_null_in_json() {
    let json = String::from_utf8(gojson::to_vec(&Report::default()).expect("json")).expect("utf8");
    assert_eq!(json, r#"{"events":null,"sleep_blockers":null}"#);
}

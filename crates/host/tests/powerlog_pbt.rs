//! powerlog: `pmset -g log` events and `pmset -g assertions` holders.
use spectra_host::powerlog::{parse_assertions, parse_log};
use tear_pbt::prelude::*;

fn kind_gen() -> Gen<&'static str> {
    gens::constant_from(vec!["Sleep", "Wake", "DarkWake", "Assertions", "Clamshell", "Wake Requests"])
}

fn detail_gen() -> Gen<String> {
    gens::string_of(gens::constant_from(['a', 'b', ' ', '[', ':', '1', '\t']), 0..=8)
}

fn log_time_gen() -> Gen<String> {
    gens::tuple((
        gens::u32_range(1990..=2040),
        gens::u32_range(1..=12),
        gens::u32_range(1..=28),
        gens::u32_range(0..=23),
        gens::u32_range(0..=59),
        gens::u32_range(0..=59),
        gens::bool(),
        gens::u32_range(0..=14),
    ))
    .map(|(y, mo, d, h, mi, s, neg, oh)| format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02} {}{oh:02}00", if neg { '-' } else { '+' }))
}

/// Every Sleep/Wake/DarkWake line is kept, in order, with its raw time, kind and trimmed detail;
/// other entry types and "Wake Requests" lines are dropped.
#[tear_pbt::test]
fn log_keeps_sleep_wake_events_in_order() {
    property(gens::vec(gens::tuple((log_time_gen(), kind_gen(), detail_gen())), 0..=8), |cx, lines| {
        let text: String = lines.iter().map(|(t, k, d)| format!("{t} {k} {d}\n")).collect();
        let want: Vec<(String, String, String)> = lines
            .iter()
            .filter(|(_, k, d)| matches!(*k, "Sleep" | "Wake" | "DarkWake") && !(*k == "Wake" && d.trim().starts_with("Requests")))
            .map(|(t, k, d)| (t.clone(), (*k).to_string(), d.trim().to_string()))
            .collect();
        cx.collect(if want.len() == lines.len() { "all kept" } else { "some dropped" });
        let got: Vec<(String, String, String)> = parse_log(&text).into_iter().map(|e| (e.raw_time, e.kind, e.detail)).collect();
        prop_assert_eq!(got, want);
    })
    .check();
}

/// A parsed event time is the raw time's wall clock at its own offset.
#[tear_pbt::test]
fn log_time_matches_raw_text() {
    property(log_time_gen(), |_cx, t| {
        let e = parse_log(&format!("{t} Wake why")).pop().expect("one event");
        let want: jiff::Timestamp = {
            let fixed = format!("{}T{}{}:{}", &t[..10], &t[11..19], &t[20..23], &t[23..25]);
            fixed.parse().expect("RFC 3339")
        };
        prop_assert_eq!(e.time.instant, want);
        let hours: i32 = t[21..23].parse().expect("digits");
        let sign = if t.as_bytes()[20] == b'-' { -1 } else { 1 };
        prop_assert_eq!(e.time.offset.seconds(), sign * hours * 3600);
    })
    .check();
}

fn assertion_line(pid: u32, proc: &str, held: &str, kind: &str, reason: &str) -> String {
    format!("   pid {pid}({proc}): [0x0000000100010002] {held} {kind} named: \"{reason}\"")
}

#[tear_pbt::test]
fn assertions_round_trip() {
    let word = gens::string_of(gens::constant_from(['a', 'b', '.', '1']), 1..=5);
    let kind = gens::constant_from(vec![
        "PreventUserIdleSystemSleep",
        "PreventSystemSleep",
        "NoIdleSleepAssertion",
        "PreventUserIdleDisplaySleep",
    ]);
    let reason = gens::string_of(gens::constant_from(['x', ' ', ':', '(', ')']), 0..=6);
    property(gens::vec(gens::tuple((gens::u32_range(0..=u32::MAX), word.clone(), word, kind, reason)), 0..=6), |_cx, rows| {
        let text: String = rows.iter().map(|(p, n, h, k, r)| assertion_line(*p, n, h, k, r) + "\n").collect();
        let want: Vec<(i64, String, String, String, String)> = rows
            .iter()
            .filter(|(_, _, _, k, _)| matches!(*k, "PreventUserIdleSystemSleep" | "PreventSystemSleep"))
            .map(|(p, n, h, k, r)| (i64::from(*p), n.clone(), (*k).to_string(), h.clone(), r.clone()))
            .collect();
        let got: Vec<_> = parse_assertions(&text).into_iter().map(|b| (b.pid, b.process, b.kind, b.held, b.reason)).collect();
        prop_assert_eq!(got, want);
    })
    .check();
}

#[tear_pbt::test]
fn powerlog_parsers_never_panic() {
    const V: &[&str] = &[
        "2024-05-01 10:00:00 -0700",
        "2024-13-45 25:61:61 +9999",
        "2024-02-30 00:00:00 +0000",
        " ",
        "\t",
        "\n",
        "Sleep",
        "Wake",
        "DarkWake",
        "Requests",
        "pid 12(x): [0x1] 00:00:01 PreventSystemSleep named: \"r\"",
        "pid ",
        "pid 1(",
        "named:",
        "\"",
        "[",
        "]",
        "é",
    ];
    let g = gens::vec(gens::constant_from(V.to_vec()), 0..=20).map(|v| v.concat());
    property(g, |_cx, s| {
        let _ = parse_log(&s);
        let _ = parse_assertions(&s);
    })
    .check();
}

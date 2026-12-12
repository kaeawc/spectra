//! logquery: predicates quote their operands, `log show` arguments follow the query's window,
//! timestamps parse to the instant their text names, and NDJSON entries decode without panics.

use jiff::civil::DateTime;
use jiff::tz::Offset;
use spectra_base::gojson::GoDuration;
use spectra_macos::logquery::{self, LogEntry, Query};
use tear_pbt::prelude::*;

fn operand() -> Gen<String> {
    gens::string_of(gens::constant_from(['a', ' ', '"', '\\', '\'', '\n', '\u{e9}', '=', '&', ')', '(']), 0..=8)
}

/// Reads the first `key == "..."` operand of `predicate` back, honouring `\\` and `\"`.
fn read_operand(predicate: &str, key: &str) -> Option<(String, String)> {
    let start = predicate.find(&format!("{key} == \""))? + key.len() + 5;
    let mut out = String::new();
    let mut chars = predicate[start..].char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' => out.push(chars.next()?.1),
            '"' => return Some((out, predicate[start + i + 1..].to_string())),
            c => out.push(c),
        }
    }
    None
}

#[tear_pbt::test]
fn operands_cannot_break_out_of_their_string_literal() {
    property((operand(), operand()), |_cx, (process, subsystem)| {
        let q = Query { process: process.clone(), subsystem: subsystem.clone(), min_level: "error".into(), ..Query::default() };
        let p = logquery::build_predicate(&q);
        if process.is_empty() {
            prop_assert!(!p.contains("process =="), "{p}");
            return;
        }
        let (got, rest) = read_operand(&p, "process").expect("closed literal");
        prop_assert_eq!(got, process);
        if subsystem.is_empty() {
            prop_assert!(rest.starts_with(" AND (messageType"), "{rest}");
        } else {
            let (got, _) = read_operand(&rest, "subsystem").expect("closed literal");
            prop_assert_eq!(got, subsystem);
            prop_assert!(rest.starts_with(" AND subsystem"), "{rest}");
        }
    })
    .check();
}

#[tear_pbt::test]
fn raw_predicates_are_parenthesised_and_levels_are_case_insensitive() {
    property(
        (gens::constant_from(["", "x == 1", "a OR b"]), gens::constant_from(["", "Fault", "ERROR", "info", "Default", "bogus"])),
        |_cx, (raw, level)| {
            let q = Query { predicate: raw.into(), min_level: level.into(), ..Query::default() };
            let p = logquery::build_predicate(&q);
            prop_assert_eq!(p.contains(&format!("({raw})")), !raw.is_empty());
            let has_level = p.contains("messageType");
            prop_assert_eq!(has_level, matches!(level.to_lowercase().as_str(), "fault" | "error" | "info"));
            prop_assert_eq!(p.is_empty(), raw.is_empty() && !has_level);
            prop_assert_eq!(p.matches(" AND ").count(), usize::from(!raw.is_empty() && has_level));
        },
    )
    .check();
}

fn secs() -> Gen<i64> {
    gens::frequency([(3, gens::i64_range(1..=200_000)), (1, gens::constant_from([3600, 7200, 60, 90, 1]))])
}

#[tear_pbt::test]
fn show_arguments_follow_the_window() {
    property((secs(), gens::bool(), gens::bool()), |_cx, (s, use_last, has_predicate)| {
        let t0: jiff::Timestamp = "2026-03-04T05:06:07Z".parse().expect("timestamp");
        let q = Query {
            last: if use_last { GoDuration(s * 1_000_000_000) } else { GoDuration(0) },
            start: Some(t0),
            end: Some(t0 + jiff::SignedDuration::from_secs(s)),
            process: if has_predicate { "x".into() } else { String::new() },
            ..Query::default()
        };
        let args = logquery::build_args(&q);
        prop_assert_eq!(&args[..4], ["show", "--style", "ndjson", "--info"]);
        prop_assert_eq!(args.iter().any(|a| a == "--predicate"), has_predicate);
        if use_last {
            let i = args.iter().position(|a| a == "--last").expect("--last");
            let want = if s % 3600 == 0 {
                format!("{}h", s / 3600)
            } else if s % 60 == 0 {
                format!("{}m", s / 60)
            } else {
                format!("{s}s")
            };
            prop_assert_eq!(args[i + 1].clone(), want);
            prop_assert!(!args.iter().any(|a| a == "--start"));
        } else {
            let i = args.iter().position(|a| a == "--start").expect("--start");
            prop_assert_eq!(args[i + 1].as_str(), "2026-03-04 05:06:07");
            prop_assert_eq!(args[i + 2].as_str(), "--end");
        }
        let stream = logquery::build_stream_args(&q);
        prop_assert!(stream[0] == "stream" && !stream.iter().any(|a| a == "--last" || a == "--start"));
    })
    .check();
}

#[tear_pbt::test]
fn layout_timestamps_parse_to_the_instant_they_name() {
    property(
        (
            gens::i64_range(0..=4_000_000_000),
            gens::u32_range(0..=999_999_999),
            gens::usize_range(0..=9),
            gens::i32_range(-24..=24),
            gens::u8_range(0..=59),
            gens::constant_from(['.', ',']),
        ),
        |cx, (unix, nanos, digits, hh, mm, sep)| {
            let ts = jiff::Timestamp::from_second(unix).expect("in range");
            let dt: DateTime = Offset::UTC.to_datetime(ts);
            let frac = if digits == 0 { String::new() } else { format!("{sep}{}", &format!("{nanos:09}")[..digits]) };
            let sign = if hh < 0 { '-' } else { '+' };
            let text = format!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}{frac}{sign}{:02}{mm:02}",
                dt.year(),
                dt.month(),
                dt.day(),
                dt.hour(),
                dt.minute(),
                dt.second(),
                hh.abs()
            );
            let off_secs = if hh == 0 { i32::from(mm) * 60 } else { hh.signum() * (hh.abs() * 3600 + i32::from(mm) * 60) };
            let got = logquery::parse_log_timestamp(&text);
            cx.collect(if digits == 0 { "no fraction" } else { "fraction" });
            let Some(got) = got else {
                prop_assert!(false, "{text} did not parse");
                return;
            };
            let offset = Offset::from_seconds(off_secs).expect("offset");
            let kept: u32 = if digits == 0 { 0 } else { format!("{:0<9}", &format!("{nanos:09}")[..digits]).parse().expect("digits") };
            let want = offset.to_timestamp(dt).expect("timestamp") + jiff::SignedDuration::from_nanos(i64::from(kept));
            prop_assert_eq!(got.instant, want, "{text}");
            prop_assert_eq!(got.offset, offset);
        },
    )
    .check();
}

#[tear_pbt::test]
fn timestamp_parsing_never_panics() {
    property(
        gens::string_of(gens::constant_from(['2', '0', '1', '-', ' ', ':', '.', ',', 'T', 'Z', '+', '\u{e9}', '9']), 0..=34),
        |_cx, s| {
            let _ = logquery::parse_log_timestamp(&s);
        },
    )
    .check();
}

fn json_soup() -> Gen<String> {
    let toks = [
        "{",
        "}",
        "\"processID\":",
        "\"processImagePath\":\"/usr/bin/x\"",
        "\"threadID\":",
        "\"eventMessage\":\"m\"",
        "\"timestamp\":\"2026-01-01 10:00:00.5-0700\"",
        "-1",
        "3000000000",
        "1.5",
        "null",
        "\"s\"",
        ",",
        "[",
        "]",
        "true",
        "\"PROCESSID\":",
        "\"messageType\":\"Error\"",
        "\"traceID\":",
        "18446744073709551615",
        "\u{e9}",
    ];
    gens::vec(gens::constant_from(toks), 0..=9).map(|t| t.concat())
}

#[tear_pbt::test]
fn entries_decode_or_fail_without_panicking() {
    property(json_soup(), |cx, line| {
        let r = logquery::parse_log_entry(line.as_bytes());
        cx.collect(if r.is_ok() { "decoded" } else { "rejected" });
        if let Ok(e) = r {
            prop_assert_eq!(e.log_type.clone(), e.message_type.clone());
            prop_assert!(!e.process.contains('/') && !e.sender.contains('/'));
        }
    })
    .check();
}

#[tear_pbt::test]
fn field_names_match_case_insensitively() {
    property(
        (gens::constant_from(["subsystem", "SUBSYSTEM", "SubSystem"]), gens::constant_from(["", "com.x", "a b"])),
        |_cx, (key, value)| {
            let line = format!("{{\"{key}\":{}}}", serde_json::to_string(value).expect("json"));
            let e = logquery::parse_log_entry(line.as_bytes()).expect("decodes");
            prop_assert_eq!(e.subsystem.as_str(), value);
        },
    )
    .check();
}

#[tear_pbt::test]
fn filter_keeps_matching_entries_in_order() {
    property(
        gens::vec(gens::tuple((gens::constant_from(["alpha", "beta", ""]), gens::constant_from(["", "fmt-a", "zeta"]))), 0..=8),
        |_cx, rows| {
            let entries: Vec<LogEntry> = rows
                .iter()
                .map(|(m, f)| LogEntry { event_message: (*m).into(), format_string: (*f).into(), ..LogEntry::default() })
                .collect();
            let re = regex::Regex::new("a").expect("regex");
            let got = logquery::filter(entries.clone(), &re);
            let want: Vec<LogEntry> =
                entries.into_iter().filter(|e| e.event_message.contains('a') || e.format_string.contains('a')).collect();
            prop_assert_eq!(got, want);
        },
    )
    .check();
}

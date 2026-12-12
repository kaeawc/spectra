//! process: `ps` row, lstart and comm parsers.
use jiff::tz::TimeZone;
use spectra_host::process::{exec_name, parse_lstart, parse_ps, parse_ps_comm, parse_row, short_name};
use tear_pbt::prelude::*;

const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

type Date = (usize, usize, u32, u32, u32, u32, i32);

fn date_gen() -> Gen<Date> {
    gens::tuple((
        gens::usize_range(0..=6),
        gens::usize_range(0..=11),
        gens::u32_range(1..=28),
        gens::u32_range(0..=23),
        gens::u32_range(0..=59),
        gens::u32_range(0..=59),
        gens::i32_range(1000..=9999),
    ))
}

fn lstart((wd, mo, d, h, mi, s, y): Date) -> String {
    format!("{} {} {:2} {h:02}:{mi:02}:{s:02} {y}", DAYS[wd], MONTHS[mo], d)
}

/// The instant lstart names is the UTC wall clock it spells.
#[tear_pbt::test]
fn lstart_reads_the_wall_clock() {
    property(date_gen(), |_cx, date| {
        let (_, mo, d, h, mi, s, y) = date;
        let got = parse_lstart(&lstart(date)).expect("well-formed lstart parses");
        let want = jiff::civil::date(y as i16, mo as i8 + 1, d as i8).at(h as i8, mi as i8, s as i8, 0);
        prop_assert_eq!(got, jiff::tz::Offset::UTC.to_timestamp(want).expect("in range"));
    })
    .check();
}

/// One out-of-range field or a trailing character makes the whole string unparsable.
#[tear_pbt::test]
fn lstart_rejects_corruption() {
    property(gens::tuple((date_gen(), gens::usize_range(0..=3))), |_cx, (date, kind)| {
        let text = lstart(date);
        let bad = match kind {
            0 => format!("{text} "),
            1 => text.replacen(':', ";", 1),
            2 => format!("{text}0"),
            _ => text[1..].to_string(),
        };
        prop_assert_eq!(parse_lstart(&bad), None, "{bad:?}");
    })
    .check();
}

#[tear_pbt::test]
fn lstart_never_panics() {
    const V: &[&str] = &["Mon", "Jan", " ", "  ", "31", "2", "15", ":", "04", "99", "2006", "0000", "Feb", "29", "9999", "Xyz", "-1"];
    let g = gens::vec(gens::constant_from(V.to_vec()), 0..=12).map(|v| v.concat());
    property(g, |_cx, s| {
        let _ = parse_lstart(&s);
    })
    .check();
}

fn word() -> Gen<String> {
    gens::string_of(gens::constant_from(['a', 'b', '/', '.', '-', '1']), 1..=6)
}

#[derive(Clone, Debug)]
struct Row {
    pid: u32,
    ppid: u32,
    rss: u32,
    vsz: u32,
    uid: u32,
    date: Date,
    args: Vec<String>,
}

fn row_gen() -> Gen<Row> {
    gens::tuple((
        gens::u32_range(1..=99999),
        gens::u32_range(0..=99999),
        gens::u32_range(0..=u32::MAX),
        gens::u32_range(0..=u32::MAX),
        gens::u32_range(0..=70000),
        date_gen(),
        gens::vec(word(), 1..=4),
    ))
    .map(|(pid, ppid, rss, vsz, uid, date, args)| Row { pid, ppid, rss, vsz, uid, date, args })
}

fn render(r: &Row) -> String {
    format!("{} {} 1.5 {} {} {} bob {} {}", r.pid, r.ppid, r.rss, r.vsz, r.uid, lstart(r.date), r.args.join(" "))
}

#[tear_pbt::test]
fn ps_row_round_trips() {
    property(row_gen(), |_cx, r| {
        let tz = TimeZone::UTC;
        let p = parse_row(&render(&r), &tz);
        prop_assert_eq!(p.pid, i64::from(r.pid));
        prop_assert_eq!(p.ppid, i64::from(r.ppid));
        prop_assert_eq!(p.rss_kib, i64::from(r.rss));
        prop_assert_eq!(p.vsize_kib, i64::from(r.vsz));
        prop_assert_eq!(p.vsz_bytes, u64::from(r.vsz) * 1024);
        prop_assert_eq!(p.uid, i64::from(r.uid));
        prop_assert_eq!(p.user.as_str(), "bob");
        prop_assert_eq!(p.full_command_line, r.args.join(" "));
        prop_assert_eq!(p.command, short_name(&r.args.join(" ")));
        prop_assert_eq!(Some(p.start_time.instant), parse_lstart(&lstart(r.date)));
    })
    .check();
}

/// `parse_ps` keeps exactly the rows with a positive pid, in order, whatever surrounds them.
#[tear_pbt::test]
fn ps_table_keeps_positive_pids_in_order() {
    let junk =
        gens::constant_from(vec!["", "   ", "garbage line", "0 1 2", "PID PPID %CPU RSS VSZ UID USER STARTED COMMAND"]).map(String::from);
    property(gens::vec(gens::tuple((row_gen(), junk, gens::bool())), 0..=5), |cx, rows| {
        let mut text = String::new();
        for (r, j, zero) in &rows {
            text.push_str(&format!("{j}\n"));
            if *zero {
                text.push_str(&render(r).replacen(&r.pid.to_string(), "0", 1));
            } else {
                text.push_str(&format!("  {}", render(r)));
            }
            text.push('\n');
        }
        let got: Vec<i64> = parse_ps(&text, &TimeZone::UTC).iter().map(|p| p.pid).collect();
        let want: Vec<i64> = rows.iter().filter(|(_, _, z)| !z).map(|(r, _, _)| i64::from(r.pid)).collect();
        cx.collect(if want.len() == rows.len() { "no dropped" } else { "some dropped" });
        prop_assert_eq!(got, want);
    })
    .check();
}

#[tear_pbt::test]
fn short_name_is_a_slash_free_prefix_word() {
    let g = gens::vec(gens::constant_from(vec!["/usr/bin/x", "a", " ", "  ", "/", "b/c", "\t", "-v"]), 0..=6).map(|v| v.concat());
    property(g, |_cx, s| {
        let n = short_name(&s);
        prop_assert!(!n.contains('/') && !n.contains(char::is_whitespace));
        prop_assert!(s.contains(&n));
        prop_assert_eq!(short_name(&n), n.clone());
    })
    .check();
}

/// Trusted only when argv0 begins the command line: then it is argv0's base name.
#[tear_pbt::test]
fn exec_name_needs_argv0_to_begin_the_line() {
    property(gens::tuple((word(), gens::vec(word(), 0..=3), word())), |cx, (exe, args, other)| {
        let full = std::iter::once(exe.clone()).chain(args.iter().cloned()).collect::<Vec<_>>().join(" ");
        let base = exe.rsplit('/').next().expect("rsplit yields one").to_string();
        prop_assert_eq!(exec_name(&full, &exe), base);
        let unrelated = exec_name(&full, &other);
        cx.collect(if unrelated.is_empty() { "rejected" } else { "accepted" });
        if unrelated.is_empty() {
            return;
        }
        prop_assert!(full == other || full.starts_with(&format!("{other} ")));
        prop_assert_eq!(exec_name(&full, ""), String::new());
    })
    .check();
}

#[tear_pbt::test]
fn ps_comm_round_trips_and_last_pid_wins() {
    let name = gens::string_of(gens::constant_from(['a', 'b', ' ', '/', '(']), 1..=8).map(|s| format!("x{s}"));
    property(gens::vec(gens::tuple((gens::u32_range(1..=9), name)), 0..=8), |_cx, rows| {
        let text: String = rows.iter().map(|(p, n)| format!("{p:>5} {n}\n")).collect();
        let got = parse_ps_comm(&text);
        let mut want = std::collections::HashMap::new();
        for (p, n) in &rows {
            want.insert(i64::from(*p), n.trim_start_matches(' ').trim_end().to_string());
        }
        // Trailing spaces in comm are trimmed by the line trim.
        prop_assert_eq!(got, want);
    })
    .check();
}

#[tear_pbt::test]
fn ps_parsers_never_panic() {
    const V: &[&str] =
        &["1", " ", "\n", "-3", "1.5", "99999999999999999999", "Mon", "Jan", "2", "15:04:05", "2006", "bob", "/bin/x", "NaN", "inf", "0"];
    let g = gens::vec(gens::constant_from(V.to_vec()), 0..=30).map(|v| v.concat());
    property(g, |_cx, s| {
        let _ = parse_ps(&s, &TimeZone::UTC);
        let _ = parse_row(&s, &TimeZone::UTC);
        let _ = parse_ps_comm(&s);
    })
    .check();
}

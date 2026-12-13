//! timeline: merge ordering, windows, sanitizing and rendering.

use jiff::Timestamp;
use jiff::tz::TimeZone;
use spectra_base::gojson::{GoDuration, GoTime};
use spectra_base::proc::CancelToken;
use spectra_store::timeline::{Event, Severity, Source, Timeline, collect, collect_until, merge, report, sanitize};
use tear_pbt::prelude::*;

fn event() -> Gen<Event> {
    let text = gens::frequency([
        (3, gens::string_of(gens::constant_from(['a', 'b', ' ']), 0..=4)),
        (
            1,
            gens::string_of(
                gens::constant_from(['\t', '\n', '\u{1b}', '\u{7f}', '\u{85}', '\u{9f}', '\u{a0}', '\u{e9}', '\u{2028}', 'x']),
                0..=6,
            ),
        ),
    ]);
    gens::tuple((gens::i64_range(0..=40), text.clone(), gens::constant_from([Severity::Info, Severity::Warn, Severity::Error]), text)).map(
        |(secs, source, severity, summary)| Event {
            time: GoTime::utc(Timestamp::new(1_800_000_000 + secs, 0).expect("in range")),
            source,
            severity,
            summary,
            ref_: None,
        },
    )
}

fn events() -> Gen<Vec<Event>> {
    gens::vec(event(), 0..=8)
}

fn key(e: &Event) -> (Timestamp, &str, &str) {
    (e.time.instant, e.source.as_str(), e.summary.as_str())
}

fn sorted_keys(v: &[Event]) -> Vec<(Timestamp, String, String, &'static str)> {
    let mut k: Vec<_> = v.iter().map(|e| (e.time.instant, e.source.clone(), e.summary.clone(), e.severity.as_str())).collect();
    k.sort();
    k
}

#[tear_pbt::test]
fn merge_sorts_by_time_source_summary_and_keeps_every_event() {
    property(gens::vec(events(), 0..=3), |cx, groups| {
        let all: Vec<Event> = groups.iter().flatten().cloned().collect();
        let tl = merge(groups);
        cx.collect(if all.is_empty() { "empty" } else { "events" });
        prop_assert!(tl.events.windows(2).all(|w| key(&w[0]) <= key(&w[1])), "unsorted");
        prop_assert_eq!(sorted_keys(&tl.events), sorted_keys(&all));
        // Merging an already merged timeline changes nothing.
        prop_assert_eq!(merge([tl.events.clone()]), tl);
    })
    .check();
}

/// Go's Merge is a stable sort on (time, source, summary): events equal on that key, differing in
/// severity alone, keep the order the groups gave them.
#[tear_pbt::test]
fn merge_is_stable_on_equal_keys() {
    let sev = gens::constant_from([Severity::Info, Severity::Warn, Severity::Error]);
    property(gens::tuple((event(), sev.clone(), sev)), |_cx, (e, s1, s2)| {
        let (a, b) = (Event { severity: s1, ..e.clone() }, Event { severity: s2, ..e });
        prop_assert_eq!(merge([vec![a.clone()], vec![b.clone()]]).events, vec![a, b]);
    })
    .check();
}

#[tear_pbt::test]
fn since_is_a_monotone_filter() {
    property(gens::tuple((events(), gens::i64_range(-5..=45), gens::i64_range(0..=10))), |_cx, (evs, c, d)| {
        let tl = merge([evs]);
        let c1 = Timestamp::new(1_800_000_000 + c, 0).expect("ts");
        let c2 = Timestamp::new(1_800_000_000 + c + d, 0).expect("ts");
        let (a, b) = (tl.since(c1), tl.since(c2));
        prop_assert!(a.events.iter().all(|e| e.time.instant >= c1));
        prop_assert_eq!(a.events.len(), tl.events.iter().filter(|e| e.time.instant >= c1).count());
        prop_assert!(b.events.len() <= a.events.len());
        prop_assert_eq!(a.since(c2), b);
        prop_assert_eq!(a.since(c1), a);
    })
    .check();
}

#[tear_pbt::test]
fn sanitize_drops_controls_and_is_idempotent() {
    let s = gens::string_of(
        gens::constant_from([
            'a', ' ', '\t', '\n', '\r', '\u{0}', '\u{1b}', '\u{1f}', '\u{7e}', '\u{7f}', '\u{80}', '\u{9f}', '\u{a0}', '\u{e9}', '\u{2028}',
        ]),
        0..=10,
    );
    property(s, |_cx, s| {
        let out = sanitize(&s);
        prop_assert!(!out.chars().any(|c| (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32))), "{out:?}");
        prop_assert_eq!(sanitize(&out), out.clone());
        prop_assert_eq!(
            out.chars().count(),
            s.chars().filter(|c| !((*c as u32) < 0x20 && *c != '\t' || (0x7f..=0x9f).contains(&(*c as u32)))).count()
        );
    })
    .check();
}

#[tear_pbt::test]
fn render_writes_one_clean_line_per_event() {
    property(events(), |cx, evs| {
        let tl = merge([evs]);
        let mut out = Vec::new();
        tl.render(&mut out, &TimeZone::UTC).expect("render");
        cx.collect(if tl.events.is_empty() { "empty" } else { "events" });
        if tl.events.is_empty() {
            prop_assert_eq!(out, b"(no events in the window)\n".to_vec());
            return;
        }
        prop_assert_eq!(out.iter().filter(|b| **b == b'\n').count(), tl.events.len());
        prop_assert!(out.ends_with(b"\n"));
        for line in out.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            prop_assert!(line.iter().all(|b| *b >= 0x20 && *b != 0x7f), "control byte in {:?}", String::from_utf8_lossy(line));
            prop_assert!(line.starts_with(b"2027-01-15 "), "{:?}", String::from_utf8_lossy(line));
        }
    })
    .check();
}

#[derive(Clone, Debug)]
struct Fixed {
    name: String,
    events: Result<Vec<Event>, String>,
}

impl Source for Fixed {
    fn name(&self) -> &str {
        &self.name
    }
    fn events(&self, _since: Timestamp) -> Result<Vec<Event>, String> {
        self.events.clone()
    }
}

fn sources() -> Gen<Vec<Fixed>> {
    gens::vec(gens::tuple((events(), gens::bool())), 0..=4).map(|v| {
        v.into_iter()
            .enumerate()
            .map(|(i, (evs, ok))| Fixed { name: format!("s{i}"), events: if ok { Ok(evs) } else { Err(format!("boom{i}")) } })
            .collect()
    })
}

#[tear_pbt::test]
fn collect_reports_each_failing_source_and_merges_the_rest() {
    property(gens::tuple((sources(), gens::i64_range(-5..=45))), |_cx, (srcs, c)| {
        let refs: Vec<&dyn Source> = srcs.iter().map(|s| s as &dyn Source).collect();
        let since = Timestamp::new(1_800_000_000 + c, 0).expect("ts");
        let (tl, errs) = collect(since, &refs);
        let want_errs: Vec<String> = srcs.iter().filter_map(|s| s.events.as_ref().err().map(|e| format!("{}: {e}", s.name))).collect();
        prop_assert_eq!(errs, want_errs);
        let all: Vec<Event> = srcs.iter().filter_map(|s| s.events.clone().ok()).flatten().filter(|e| e.time.instant >= since).collect();
        prop_assert_eq!(sorted_keys(&tl.events), sorted_keys(&all));

        let cancelled = CancelToken::new();
        cancelled.cancel();
        let (none, errs) = collect_until(since, &refs, &cancelled);
        prop_assert!(none.events.is_empty());
        prop_assert_eq!(errs.len(), srcs.len());
        prop_assert!(errs.iter().all(|e| e.ends_with(": context canceled")));
    })
    .check();
}

#[tear_pbt::test]
fn report_window_is_now_minus_since() {
    property(gens::tuple((sources(), gens::i64_range(0..=60), gens::i64_range(0..=60))), |_cx, (srcs, back, now_off)| {
        let refs: Vec<&dyn Source> = srcs.iter().map(|s| s as &dyn Source).collect();
        let now = Timestamp::new(1_800_000_000 + now_off, 0).expect("ts");
        let since = GoDuration(back * 1_000_000_000);
        let (tl, _) = report(since, now, &refs);
        let cutoff = Timestamp::new(1_800_000_000 + now_off - back, 0).expect("ts");
        let (direct, _) = collect(cutoff, &refs);
        prop_assert_eq!(&tl, &direct);
        prop_assert!(tl.events.iter().all(|e| e.time.instant >= cutoff));
        let _: &Timeline = &tl;
    })
    .check();
}

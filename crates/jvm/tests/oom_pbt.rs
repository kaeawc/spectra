//! oom: OutOfMemoryError lines classify by their phrase, keep their line numbers, and arbitrary
//! text never panics.

use spectra_jvm::oom::{self, Event, Variant};
use tear_pbt::prelude::*;

const PHRASES: [(&str, Variant); 8] = [
    ("Java heap space", Variant::HeapSpace),
    ("GC overhead limit exceeded", Variant::GcOverhead),
    ("Metaspace", Variant::Metaspace),
    ("Compressed class space", Variant::CompressedClassSpace),
    ("Direct buffer memory", Variant::DirectBuffer),
    ("unable to create native thread: possibly out of memory", Variant::NativeThread),
    ("Requested array size exceeds VM limit", Variant::ArraySize),
    ("Map failed", Variant::NativeMemory),
];

fn phrase() -> Gen<(&'static str, Variant)> {
    gens::constant_from(PHRASES)
}

#[tear_pbt::test]
fn phrases_classify_regardless_of_case_and_surroundings() {
    property(
        (phrase(), gens::constant_from(["", " ", ": "]), gens::constant_from(["", " at x"]), gens::u8_range(0..=2)),
        |_cx, ((p, v), pre, post, case)| {
            let p = match case {
                0 => p.to_string(),
                1 => p.to_uppercase(),
                _ => p.to_lowercase(),
            };
            prop_assert_eq!(oom::classify(&format!("{pre}{p}{post}")), v, "{p:?}");
        },
    )
    .check();
}

#[tear_pbt::test]
fn the_first_matching_phrase_in_priority_order_wins() {
    property((phrase(), phrase()), |_cx, ((p1, v1), (p2, v2))| {
        let got = oom::classify(&format!("{p1} / {p2}"));
        let rank = |v: Variant| {
            [
                Variant::CompressedClassSpace,
                Variant::Metaspace,
                Variant::HeapSpace,
                Variant::GcOverhead,
                Variant::DirectBuffer,
                Variant::NativeThread,
                Variant::ArraySize,
                Variant::NativeMemory,
            ]
            .iter()
            .position(|x| *x == v)
            .expect("known variant")
        };
        let want = if rank(v1) <= rank(v2) { v1 } else { v2 };
        prop_assert_eq!(got, want);
    })
    .check();
}

fn lines() -> Gen<Vec<Option<(&'static str, Variant)>>> {
    gens::vec(gens::option(phrase()), 0..=8)
}

#[tear_pbt::test]
fn scan_reports_one_event_per_marker_line_with_its_number() {
    property((lines(), gens::bool()), |cx, (ls, crlf)| {
        let sep = if crlf { "\r\n" } else { "\n" };
        let text = ls
            .iter()
            .map(|l| match l {
                Some((p, _)) => format!("Exception in thread \"main\" java.lang.OutOfMemoryError: {p}"),
                None => "INFO something else".to_string(),
            })
            .collect::<Vec<_>>()
            .join(sep);
        let events = oom::scan(text.as_bytes());
        cx.collect(if events.is_empty() { "no events" } else { "events" });
        let want: Vec<Event> = ls
            .iter()
            .enumerate()
            .filter_map(|(i, l)| l.map(|(p, v)| Event { variant: v, message: p.to_string(), line_no: i as i64 + 1 }))
            .collect();
        prop_assert_eq!(events, want);
    })
    .check();
}

#[tear_pbt::test]
fn variant_names_and_texts_are_total() {
    property(phrase(), |_cx, (_, v)| {
        prop_assert!(!v.as_str().is_empty() && !v.human().is_empty() && !v.remediation().is_empty());
    })
    .check();
}

/// Go lowers U+0130 (capital dotted I) to a plain `i`, so a message whose `i` is dotted still
/// classifies; Rust's `to_lowercase` makes it `i` plus a combining dot.
// BUG #1301: classify lowercases with str::to_lowercase, so "GC overhead lİmit exceeded" is Unknown here but GcOverhead in Go
#[tear_pbt::test]
#[should_panic(expected = "Minimal counterexample")]
fn dotted_capital_i_classifies_like_plain_i() {
    property(phrase(), |_cx, (p, _)| {
        let dotted = p.replace('i', "\u{130}");
        prop_assert_eq!(oom::classify(&dotted), oom::classify(p), "{dotted:?}");
    })
    .failure_dir("none")
    .check();
}

#[tear_pbt::test]
fn arbitrary_text_never_panics() {
    let words = ["java.lang.OutOfMemoryError", ":", " ", "Java heap space", "\n", "\r", "\u{e9}", "metaspace", "OutOfMemoryError", "\u{0}"];
    property(gens::vec(gens::constant_from(words), 0..=12).map(|w| w.concat()), |_cx, t| {
        for e in oom::scan(t.as_bytes()) {
            prop_assert!(e.line_no >= 1);
            prop_assert_eq!(e.message.as_str(), e.message.trim());
        }
    })
    .check();
}

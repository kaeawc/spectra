//! Native Memory Tracking text: summaries built from a model parse back to it (largest category
//! first); summary diffs and category diffs are mirror images; detail parsing keeps its regions
//! and sites; extreme and malformed numbers never panic.

use std::collections::BTreeMap;

use spectra_jvm::jvm::nmt::{self, Breakdown, Category};
use tear_pbt::prelude::*;

const NAMES: [&str; 6] = ["Java Heap", "Class", "Thread", "Code", "GC", "Internal"];

fn cats() -> Gen<BTreeMap<&'static str, (i64, i64)>> {
    gens::btree_map(gens::constant_from(NAMES), gens::tuple((gens::i64_range(0..=1 << 40), gens::i64_range(0..=1 << 40))), 0..=6)
}

fn render(c: &BTreeMap<&str, (i64, i64)>) -> String {
    let (r, m): (i64, i64) = c.values().fold((0, 0), |a, v| (a.0 + v.0, a.1 + v.1));
    let mut s =
        format!("Native Memory Tracking:\n\n(Omitting categories weighting less than 1KB)\n\nTotal: reserved={r}KB, committed={m}KB\n");
    for (n, (res, com)) in c {
        s.push_str(&format!("-{n:>20} (reserved={res}KB, committed={com}KB)\n                            (malloc=3KB #4)\n\n"));
    }
    s
}

#[tear_pbt::test]
fn summaries_parse_back_largest_committed_first() {
    property(cats(), |cx, c| {
        let b = nmt::parse_summary(&render(&c));
        cx.collect(if c.is_empty() { "no categories" } else { "categories" });
        prop_assert!(b.enabled);
        prop_assert_eq!(b.total_reserved_kib, c.values().map(|v| v.0).sum::<i64>());
        prop_assert_eq!(b.total_committed_kib, c.values().map(|v| v.1).sum::<i64>());
        let got: BTreeMap<&str, (i64, i64)> = b.categories.iter().map(|x| (x.name.as_str(), (x.reserved_kib, x.committed_kib))).collect();
        prop_assert_eq!(got, c);
        prop_assert!(b.categories.windows(2).all(|w| w[0].committed_kib >= w[1].committed_kib));
    })
    .check();
}

#[tear_pbt::test]
fn disabled_output_has_no_categories() {
    property(gens::constant_from(["", "Native memory tracking is not enabled", "NOT ENABLED"]), |_cx, t| {
        prop_assert_eq!(nmt::parse_summary(t), Breakdown::default());
        prop_assert!(!nmt::parse_detail(t).summary.enabled);
        prop_assert!(nmt::says_disabled(t.as_bytes()) == !t.is_empty());
    })
    .check();
}

fn breakdown(c: &BTreeMap<&str, (i64, i64)>) -> Breakdown {
    nmt::parse_summary(&render(c))
}

#[tear_pbt::test]
fn summary_diff_is_antisymmetric_and_ordered() {
    property((cats(), cats()), |_cx, (a, b)| {
        let (ba, bb) = (breakdown(&a), breakdown(&b));
        let ab = nmt::diff_summaries(&ba, &bb);
        let back = nmt::diff_summaries(&bb, &ba);
        prop_assert_eq!(ab.delta_committed_kib, -back.delta_committed_kib);
        prop_assert_eq!(ab.delta_reserved_kib, -back.delta_reserved_kib);
        prop_assert_eq!(ab.categories.len(), back.categories.len());
        let names: std::collections::BTreeSet<_> = a.keys().chain(b.keys()).collect();
        prop_assert_eq!(ab.categories.len(), names.len());
        for c in &ab.categories {
            let (br, bc) = a.get(c.name.as_str()).copied().unwrap_or((0, 0));
            let (ar, ac) = b.get(c.name.as_str()).copied().unwrap_or((0, 0));
            prop_assert_eq!((c.before_reserved_kib, c.before_committed_kib, c.after_reserved_kib, c.after_committed_kib), (br, bc, ar, ac));
            prop_assert_eq!((c.delta_reserved_kib, c.delta_committed_kib), (ar - br, ac - bc));
        }
        prop_assert!(ab.categories.windows(2).all(|w| w[0].delta_committed_kib >= w[1].delta_committed_kib));
        prop_assert!(nmt::diff_summaries(&ba, &ba).categories.iter().all(|c| c.delta_committed_kib == 0));
    })
    .check();
}

fn signed(v: i64) -> String {
    if v >= 0 { format!("+{v}") } else { v.to_string() }
}

#[tear_pbt::test]
fn summary_diff_text_recovers_before_values() {
    property(
        gens::btree_map(
            gens::constant_from(NAMES),
            gens::tuple((
                gens::i64_range(0..=1 << 40),
                gens::i64_range(-(1 << 30)..=1 << 30),
                gens::i64_range(0..=1 << 40),
                gens::i64_range(-(1 << 30)..=1 << 30),
            )),
            0..=6,
        ),
        |_cx, m| {
            let mut t = String::from("Native Memory Tracking:\n\nTotal: reserved=100KB +5KB, committed=50KB -2KB\n");
            for (n, (r, dr, c, dc)) in &m {
                t.push_str(&format!("-  {n} (reserved={r}KB {}KB, committed={c}KB {}KB)\n", signed(*dr), signed(*dc)));
            }
            let d = nmt::parse_summary_diff(&t).expect("diff parses");
            prop_assert_eq!((d.before_reserved_kib, d.before_committed_kib), (95, 52));
            prop_assert_eq!(d.categories.len(), m.len());
            for c in &d.categories {
                let (r, dr, cm, dc) = m[c.name.as_str()];
                prop_assert_eq!((c.before_reserved_kib, c.before_committed_kib), (r - dr, cm - dc));
            }
            prop_assert!(d.categories.windows(2).all(|w| w[0].delta_committed_kib >= w[1].delta_committed_kib));
        },
    )
    .check();
}

fn number() -> Gen<String> {
    gens::frequency([
        (3, gens::u64_range(0..=100_000).map(|n| n.to_string())),
        (1, gens::constant_from(["9223372036854775807", "9223372036854775808", "99999999999999999999", "0", "00012"]).map(String::from)),
    ])
}

/// The NMT text a JVM prints is untrusted input, so absurd sizes must not abort the parse.
// Regression for #1300: parse_summary_diff computes `after - delta` unchecked, so a delta of i64::MIN overflows (a debug-build panic, silent wrap in release)
#[tear_pbt::test]
fn extreme_numbers_in_diff_text_never_panic() {
    property((number(), number(), number(), number(), gens::constant_from(["+", "-"])), |_cx, (a, b, c, d, sign)| {
        let t = format!("Total: reserved={a}KB {sign}{b}KB, committed={c}KB {sign}{d}KB\n-  Heap (reserved={a}KB {sign}{d}KB, committed={c}KB {sign}{b}KB)\n");
        let _ = nmt::parse_summary_diff(&t);
    })
    .check();
}

#[tear_pbt::test]
fn extreme_numbers_in_summaries_never_panic() {
    property((number(), number(), number(), number()), |_cx, (a, b, c, d)| {
        let s = format!("Total: reserved={a}KB, committed={c}KB\n-  Heap (reserved={b}KB, committed={d}KB)\n");
        let x = nmt::parse_summary(&s);
        let empty = Breakdown { enabled: true, ..Breakdown::default() };
        let _ = nmt::diff_summaries(&x, &empty);
        let _ = nmt::diff_summaries(&empty, &x);
        prop_assert!(x.categories.iter().all(|c: &Category| c.committed_kib >= 0));
    })
    .check();
}

fn detail_soup() -> Gen<String> {
    let lines = [
        "Native Memory Tracking:",
        "Total: reserved=10KB, committed=5KB",
        "-  Heap (reserved=1KB, committed=1KB)",
        "Virtual memory map:",
        "Details:",
        "[0x1 - 0x2] reserved 4KB for Heap from",
        "[0x1 - 0x2] reserved and committed 4KB",
        "[0x1 - 0x2] committed 4KB from",
        "[0x10] Foo::bar()",
        "[0xzz] bad",
        "(malloc=3KB type=Class #4)",
        "(mmap: reserved=4KB, committed=2KB Thread)",
        "",
        "   ",
        "\u{e9}",
        "[0x1 - 0x2] reserved 99999999999999999999KB",
    ];
    gens::vec(gens::constant_from(lines), 0..=14).map(|l| l.join("\n"))
}

#[tear_pbt::test]
fn detail_soup_never_panics_and_keeps_sites_ordered() {
    property(detail_soup(), |_cx, t| {
        let d = nmt::parse_detail(&t);
        prop_assert!(d.sites.windows(2).all(|w| w[0].committed_kib >= w[1].committed_kib));
        let again = nmt::parse_detail(&t);
        prop_assert_eq!(d.regions.len(), again.regions.len());
        let _ = nmt::diff_call_sites(&d.sites, &again.sites);
        let _ = nmt::check_capture_totals(&t);
        prop_assert!(nmt::diff_call_sites(&d.sites, &d.sites).is_empty());
    })
    .check();
}

#[tear_pbt::test]
fn call_site_diff_is_ordered_and_mirror_symmetric() {
    property((detail_soup(), detail_soup()), |_cx, (ta, tb)| {
        let (a, b) = (nmt::parse_detail(&ta).sites, nmt::parse_detail(&tb).sites);
        let ab = nmt::diff_call_sites(&a, &b);
        let ba = nmt::diff_call_sites(&b, &a);
        prop_assert_eq!(ab.len(), ba.len());
        prop_assert!(ab.windows(2).all(|w| w[0].delta_committed_kib >= w[1].delta_committed_kib));
        let sum = |v: &[nmt::CallSiteDelta]| v.iter().map(|d| d.delta_committed_kib).sum::<i64>();
        prop_assert_eq!(sum(&ab), -sum(&ba));
    })
    .check();
}

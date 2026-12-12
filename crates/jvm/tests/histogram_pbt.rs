//! heap class histograms: rows built from a model parse back to it; comparisons are mirror
//! images; rankings are ordered and bounded; arbitrary text never panics.

use std::collections::BTreeMap;

use spectra_jvm::heap::histogram::{self, ClassEntry, Histogram};
use tear_pbt::prelude::*;

const CLASSES: [&str; 5] = ["java.lang.String", "[B", "java.util.HashMap$Node", "com.x.Foo", "[Ljava.lang.Object;"];

fn entries() -> Gen<Vec<(&'static str, &'static str, i64, i64)>> {
    gens::btree_map(
        gens::tuple((gens::constant_from(CLASSES), gens::constant_from(["", "java.base@21", "app"]))),
        gens::tuple((gens::i64_range(0..=100_000), gens::i64_range(0..=1 << 40))),
        0..=6,
    )
    .map(|m| m.into_iter().map(|((c, module), (n, b))| (c, module, n, b)).collect())
}

fn render(rows: &[(&str, &str, i64, i64)]) -> String {
    let mut out =
        String::from(" num     #instances         #bytes  class name (module)\n-------------------------------------------------------\n");
    for (i, (class, module, n, b)) in rows.iter().enumerate() {
        let m = if module.is_empty() { String::new() } else { format!(" ({module})") };
        out.push_str(&format!("{:>4}: {n:>14} {b:>14}  {class}{m}\n", i + 1));
    }
    out.push_str(&format!("Total {:>14} {:>14}\n", rows.iter().map(|r| r.2).sum::<i64>(), rows.iter().map(|r| r.3).sum::<i64>()));
    out
}

fn hist(rows: &[(&str, &str, i64, i64)]) -> Histogram {
    histogram::parse_histogram(&render(rows)).expect("generated histogram parses")
}

#[tear_pbt::test]
fn rows_round_trip() {
    property(entries(), |cx, rows| {
        let h = hist(&rows);
        cx.collect(if rows.is_empty() { "empty" } else { "rows" });
        prop_assert_eq!(h.entries.len(), rows.len());
        for (i, (e, (class, module, n, b))) in h.entries.iter().zip(&rows).enumerate() {
            prop_assert_eq!((e.rank, e.instances, e.bytes), (i as i64 + 1, *n, *b));
            prop_assert_eq!((e.class_name.as_str(), e.module.as_str()), (*class, *module));
        }
        prop_assert_eq!(h.total.bytes, rows.iter().map(|r| r.3).sum::<i64>());
        prop_assert!(h.skipped.is_empty(), "{:?}", h.skipped);
    })
    .check();
}

fn by_identity(h: &Histogram) -> BTreeMap<String, (i64, i64)> {
    h.entries
        .iter()
        .map(|e| (format!("{}:{}", e.module, e.class_name).trim_start_matches(':').to_string(), (e.instances, e.bytes)))
        .collect()
}

#[tear_pbt::test]
fn compare_is_a_mirror_image_and_ordered() {
    property((entries(), entries()), |_cx, (ra, rb)| {
        let (a, b) = (hist(&ra), hist(&rb));
        let ab = histogram::compare_histograms(&a, &b);
        let ba = histogram::compare_histograms(&b, &a);
        prop_assert_eq!(ab.len(), ba.len());
        let key = |d: &histogram::HistogramDelta| (d.class_name.clone(), d.before_bytes, d.after_bytes);
        let mut m1: Vec<_> =
            ab.iter().map(|d| (d.class_name.clone(), d.before_bytes, d.after_bytes, d.delta_bytes, d.delta_count)).collect();
        let mut m2: Vec<_> =
            ba.iter().map(|d| (d.class_name.clone(), d.after_bytes, d.before_bytes, -d.delta_bytes, -d.delta_count)).collect();
        m1.sort();
        m2.sort();
        prop_assert_eq!(m1, m2);
        prop_assert!(ab.windows(2).all(|w| w[0].delta_bytes >= w[1].delta_bytes), "largest growth first");
        let _ = key;
        prop_assert!(histogram::compare_histograms(&a, &a).iter().all(|d| d.delta_bytes == 0 && d.delta_count == 0));
        let ids = by_identity(&a).len() + by_identity(&b).keys().filter(|k| !by_identity(&a).contains_key(*k)).count();
        prop_assert_eq!(ab.len(), ids);
    })
    .check();
}

#[tear_pbt::test]
fn rankings_are_ordered_bounded_and_positive() {
    property((entries(), entries(), gens::i64_range(-1..=8)), |_cx, (ra, rb, limit)| {
        let (a, b) = (hist(&ra), hist(&rb));
        let largest = histogram::rank_histogram_suspects(&a, limit);
        prop_assert_eq!(largest.len(), if limit <= 0 { 0 } else { a.entries.len().min(limit as usize) });
        prop_assert!(largest.windows(2).all(|w| w[0].bytes >= w[1].bytes));
        let max = a.entries.iter().map(|e| e.bytes).max().unwrap_or(0);
        prop_assert!(largest.first().is_none_or(|s| s.bytes == max));
        let growth = histogram::rank_growth_suspects(&a, &b, limit);
        prop_assert!(growth.len() <= limit.max(0) as usize);
        prop_assert!(growth.iter().all(|s| s.delta_bytes > 0));
        prop_assert!(growth.windows(2).all(|w| w[0].delta_bytes >= w[1].delta_bytes));
    })
    .check();
}

#[tear_pbt::test]
fn arbitrary_text_never_panics() {
    let words = [
        "num",
        "#instances",
        "-----",
        "1:",
        "2:",
        "123",
        "456",
        "java.lang.String",
        "(java.base@21)",
        " (",
        ")",
        "Total",
        "x",
        "99999999999999999999",
        "-5",
        "\n",
        "  ",
        "\t",
        "[B",
        ":",
    ];
    property(gens::vec(gens::constant_from(words), 0..=16).map(|w| w.join(" ")), |_cx, t| {
        if let Ok(h) = histogram::parse_histogram(&t) {
            let _ = histogram::rank_histogram_suspects(&h, 3);
            let _ = histogram::compare_histograms(&h, &Histogram::default());
        }
        let _ = ClassEntry::default();
    })
    .check();
}

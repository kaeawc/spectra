//! vmmap: the REGION TYPE table parsed from a model of `vmmap --summary` output; parse_size on
//! integer tokens and arbitrary text; ranking and top-n truncation; no panic on token soup.

use spectra_macos::vmmap::{self, Region};
use tear_pbt::prelude::*;

const KINDS: [&str; 7] = ["MALLOC_LARGE", "Memory Tag 22", "__TEXT", "VM_ALLOCATE (reserved)", "Stack", "mapped file", "IOKit 7"];

fn suffix() -> Gen<(&'static str, i64)> {
    gens::constant_from([("", 1), ("K", 1 << 10), ("M", 1 << 20), ("G", 1 << 30), ("T", 1 << 40)])
}

/// One size column: its text and the byte value it stands for.
fn size_col() -> Gen<(String, i64)> {
    gens::tuple((gens::i64_range(0..=5000), suffix())).map(|(n, (s, m))| (format!("{n}{s}"), n * m))
}

fn row() -> Gen<(String, Vec<(String, i64)>)> {
    gens::tuple((gens::constant_from(KINDS), gens::vec(size_col(), 4..=7))).map(|(k, v)| (k.to_string(), v))
}

fn render(rows: &[(String, Vec<(String, i64)>)], cols: usize, total: bool) -> String {
    let mut out = String::from("Physical footprint:         12.5M\nPhysical footprint (peak):  1G\nREGION TYPE  VIRTUAL RSDNT\n");
    out.push_str(&format!("===========  {}\n", vec!["======="; cols].join(" ")));
    for (k, v) in rows {
        let cells: Vec<&str> = v.iter().take(cols).map(|c| c.0.as_str()).collect();
        out.push_str(&format!("{k}  {}\n", cells.join(" ")));
    }
    if total {
        out.push_str(&format!("TOTAL  {}\n", vec!["1K"; cols].join(" ")));
        out.push_str("REGION TYPE  X\n===  ===\nNEVER 1 2 3 4\n");
    }
    out
}

fn sorted_by_dirty(rs: &[Region]) -> bool {
    rs.windows(2).all(|w| w[0].dirty_bytes > w[1].dirty_bytes || (w[0].dirty_bytes == w[1].dirty_bytes && w[0].kind <= w[1].kind))
}

#[tear_pbt::test]
fn table_rows_round_trip_ranked() {
    property((gens::vec(row(), 0..=8), gens::bool()), |cx, (rows, total)| {
        let cols = rows.iter().map(|r| r.1.len()).min().unwrap_or(4);
        let rows: Vec<_> = rows.into_iter().map(|(k, v)| (k, v.into_iter().take(cols).collect::<Vec<_>>())).collect();
        let s = vmmap::parse(&render(&rows, cols, total), 0);
        cx.collect(if total { "total" } else { "no total" });
        prop_assert_eq!(s.regions.len(), rows.len());
        prop_assert!(sorted_by_dirty(&s.regions), "{:?}", s.regions);
        let mut want: Vec<(String, i64, i64, i64, i64)> = rows.iter().map(|(k, v)| (k.clone(), v[0].1, v[1].1, v[2].1, v[3].1)).collect();
        let mut got: Vec<_> =
            s.regions.iter().map(|r| (r.kind.clone(), r.virtual_bytes, r.resident_bytes, r.dirty_bytes, r.swapped_bytes)).collect();
        want.sort();
        got.sort();
        prop_assert_eq!(got, want);
        prop_assert_eq!(s.footprint_bytes, (12.5 * f64::from(1 << 20)) as i64);
        prop_assert_eq!(s.footprint_peak_bytes, 1 << 30);
        let want_total = if total { 1 << 10 } else { 0 };
        prop_assert_eq!(s.total_virtual_bytes, want_total);
        prop_assert_eq!(s.total_swapped_bytes, want_total);
    })
    .check();
}

#[tear_pbt::test]
fn top_n_is_a_prefix_of_the_full_ranking() {
    property((gens::vec(row(), 0..=8), gens::i64_range(-2..=10)), |_cx, (rows, n)| {
        let cols = rows.iter().map(|r| r.1.len()).min().unwrap_or(4);
        let rows: Vec<_> = rows.into_iter().map(|(k, v)| (k, v.into_iter().take(cols).collect::<Vec<_>>())).collect();
        let text = render(&rows, cols, false);
        let all = vmmap::parse(&text, 0).regions;
        let top = vmmap::parse(&text, n).regions;
        let keep = if n > 0 { all.len().min(n as usize) } else { all.len() };
        prop_assert_eq!(top.as_slice(), &all[..keep]);
    })
    .check();
}

#[tear_pbt::test]
fn parse_size_matches_integer_model() {
    property((gens::i64_range(0..=1_000_000), suffix(), gens::bool()), |_cx, (n, (s, m), b)| {
        let tok = if b && s.is_empty() { format!("{n}B") } else { format!("{n}{s}") };
        prop_assert_eq!(vmmap::parse_size(&tok), n * m, "{tok}");
        prop_assert_eq!(vmmap::parse_size(&format!("  {tok}\t")), n * m);
    })
    .check();
}

fn soup() -> Gen<String> {
    let words = [
        "Physical footprint:",
        "Physical footprint (peak):",
        "REGION TYPE",
        "===========",
        "======= =======",
        "TOTAL",
        "MALLOC",
        "Memory Tag 22",
        "12K",
        "1.5M",
        "0",
        "-5K",
        "NaN",
        "inf",
        "1e9T",
        "99999999999999999999T",
        "\u{b5}",
        "\t",
        " ",
        "",
        "SM=PRV",
    ];
    gens::vec(gens::vec(gens::constant_from(words), 0..=7).map(|w| w.join(" ")), 0..=10).map(|l| l.join("\n"))
}

#[tear_pbt::test]
fn soup_never_panics_and_stays_ranked() {
    property((soup(), gens::i64_range(-1..=4)), |_cx, (text, n)| {
        let s = vmmap::parse(&text, n);
        prop_assert!(sorted_by_dirty(&s.regions));
        if n > 0 {
            prop_assert!(s.regions.len() <= n as usize);
        }
    })
    .check();
}

#[tear_pbt::test]
fn parse_size_never_panics_on_arbitrary_text() {
    property(gens::string().max_len(10), |_cx, s| {
        let _ = vmmap::parse_size(&s);
    })
    .check();
}

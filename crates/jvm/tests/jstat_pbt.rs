//! jstat, jcmd and jps text: tables parse by header name, mismatched rows are errors, and the
//! line-oriented parsers never panic.

use spectra_jvm::jvm::{jcmd, jps, jstat};
use tear_pbt::prelude::*;

const COLS: [&str; 17] =
    ["S0C", "S1C", "S0U", "S1U", "EC", "EU", "OC", "OU", "MC", "MU", "CCSC", "CCSU", "YGC", "YGCT", "FGC", "FGCT", "GCT"];

#[tear_pbt::test]
fn gc_table_columns_are_read_by_name() {
    property((gens::vec(gens::u32_range(0..=1_000_000), 17..=17), gens::vec(gens::u32_range(0..=9), 17..=17)), |_cx, (vals, junk)| {
        let header = COLS.join("  ");
        let old = junk.iter().map(|v| format!("{v}.0")).collect::<Vec<_>>().join("  ");
        let row = vals
            .iter()
            .enumerate()
            .map(|(i, v)| if matches!(COLS[i], "YGC" | "FGC") { v.to_string() } else { format!("{v}.5") })
            .collect::<Vec<_>>()
            .join("  ");
        let s = jstat::parse_gc_stats(&format!("{header}\n{old}\n{row}\n")).expect("table parses");
        prop_assert_eq!(s.ygc, i64::from(vals[12]));
        prop_assert_eq!(s.fgc, i64::from(vals[14]));
        prop_assert_eq!(s.s0c, f64::from(vals[0]) + 0.5);
        prop_assert_eq!(s.gct, f64::from(vals[16]) + 0.5);
        prop_assert_eq!(s.ou, f64::from(vals[7]) + 0.5);
    })
    .check();
}

#[tear_pbt::test]
fn malformed_tables_are_errors() {
    property((gens::usize_range(0..=3), gens::usize_range(0..=3), gens::constant_from(["", "\n", "  \n  "])), |_cx, (h, v, pad)| {
        let header = vec!["YGC"; h].join(" ");
        let row = vec!["1"; v].join(" ");
        let text = format!("{pad}{header}\n{row}{pad}");
        let r = jstat::parse_gc_stats(&text);
        let lines = text.trim().split('\n').count();
        prop_assert_eq!(r.is_err(), lines < 2 || h != v, "{text:?}: {r:?}");
        let c = jstat::parse_class_stats(&text);
        prop_assert_eq!(c.is_err(), r.is_err());
    })
    .check();
}

#[tear_pbt::test]
fn class_table_uses_the_first_and_second_bytes_column() {
    property(
        (gens::u32_range(0..=9999), gens::u32_range(0..=9999), gens::u32_range(0..=9999), gens::u32_range(0..=9999)),
        |_cx, (l, lb, u, ub)| {
            let t = format!("Loaded  Bytes  Unloaded  Bytes     Time\n{l} {lb}.5 {u} {ub}.25 0.5\n");
            let c = jstat::parse_class_stats(&t).expect("parses");
            prop_assert_eq!((c.loaded, c.unloaded), (i64::from(l), i64::from(u)));
            prop_assert_eq!(c.loaded_kib, f64::from(lb) + 0.5);
            prop_assert_eq!(c.unloaded_kib, f64::from(ub) + 0.25);
        },
    )
    .check();
}

#[tear_pbt::test]
fn jps_lists_pids_and_skips_the_jps_tools() {
    property(
        gens::vec(
            gens::tuple((
                gens::i64_range(-3..=99_999),
                gens::constant_from(["", "com.x.Main", "app.jar", "sun.tools.jps.Jps", "jdk.jcmd/sun.tools.jps.Jps", "a b"]),
            )),
            0..=6,
        ),
        |_cx, rows| {
            let text = rows.iter().map(|(p, m)| format!("{p} {m}")).collect::<Vec<_>>().join("\n");
            let got = jps::parse_jps(&text);
            let mut want = std::collections::BTreeMap::new();
            for (p, m) in &rows {
                if !m.starts_with("sun.tools.") && !m.contains("/sun.tools.") {
                    want.insert(*p, m.trim().to_string());
                }
            }
            prop_assert_eq!(got, want);
        },
    )
    .check();
}

#[tear_pbt::test]
fn jcmd_helpers_never_panic() {
    let words = [
        "java.version=21",
        "user.dir=/x\\ny",
        "=",
        "k=v",
        "jvm_args: -Xmx1g",
        "VM Flags: -XX:+UseG1GC",
        ":",
        "\n",
        " ",
        "\u{e9}",
        "\"t\" #1",
        "java.home=/jdk",
    ];
    property(gens::vec(gens::constant_from(words), 0..=10).map(|w| w.join("\n")), |_cx, t| {
        if let Some(m) = jcmd::parse_sys_props(&t) {
            prop_assert!(!m.is_empty() && m.values().all(|v| v == v.trim()));
        }
        let _ = jcmd::parse_command_line(&t);
        let _ = jcmd::count_threads(&t);
        let _ = jstat::parse_gc_stats(&t);
        let _ = jstat::parse_class_stats(&t);
        let _ = jps::parse_jps(&t);
    })
    .check();
}

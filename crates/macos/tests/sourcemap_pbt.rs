//! sourcemap: mappings encoded from a segment model decode and look up as modeled (including
//! negative and multi-digit VLQ deltas); arbitrary mappings and documents never panic.

use serde_json::json;
use spectra_macos::sourcemap;
use tear_pbt::prelude::*;

const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn vlq(v: i64) -> String {
    let mut x = ((v.unsigned_abs()) << 1) | u64::from(v < 0);
    let mut out = String::new();
    loop {
        let mut d = (x & 31) as usize;
        x >>= 5;
        if x != 0 {
            d |= 32;
        }
        out.push(B64[d] as char);
        if x == 0 {
            return out;
        }
    }
}

#[derive(Clone, Debug)]
struct Seg {
    col: i64,
    src: Option<(i64, i64, i64, Option<i64>)>,
}

fn seg() -> Gen<Seg> {
    let src = gens::tuple((
        gens::i64_range(0..=2),
        gens::i64_range(0..=70_000),
        gens::i64_range(0..=5_000),
        gens::option(gens::i64_range(0..=2)),
    ));
    gens::tuple((gens::i64_range(1..=40), gens::option(src))).map(|(gap, src)| Seg { col: gap, src })
}

/// Lines of segments with strictly increasing generated columns (the gap is turned into a column).
fn lines() -> Gen<Vec<Vec<Seg>>> {
    gens::vec(gens::vec(seg(), 0..=4), 1..=4).map(|mut ls| {
        for l in &mut ls {
            let mut col = 0;
            for s in l.iter_mut() {
                col += s.col;
                s.col = col;
            }
        }
        ls
    })
}

fn encode(ls: &[Vec<Seg>]) -> String {
    let (mut si, mut sl, mut sc, mut ni) = (0, 0, 0, 0);
    let mut out = Vec::new();
    for l in ls {
        let mut prev = 0;
        let mut segs = Vec::new();
        for s in l {
            let mut t = vlq(s.col - prev);
            prev = s.col;
            if let Some((i, line, col, name)) = s.src {
                t += &(vlq(i - si) + &vlq(line - sl) + &vlq(col - sc));
                (si, sl, sc) = (i, line, col);
                if let Some(n) = name {
                    t += &vlq(n - ni);
                    ni = n;
                }
            }
            segs.push(t);
        }
        out.push(segs.join(","));
    }
    out.join(";")
}

fn doc(mappings: &str, root: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({ "version": 3, "sourceRoot": root, "sources": ["a.ts", "b.ts", "c.ts"], "names": ["n0", "n1", "n2"], "mappings": mappings }))
        .expect("json")
}

fn check_segment(sm: &sourcemap::SourceMap, root: &str, line: i64, col: i64, s: &Seg) -> Result<(), String> {
    let got = sm.lookup(line, col);
    let Some((i, ol, oc, name)) = s.src else {
        return if got.is_none() { Ok(()) } else { Err(format!("unmapped segment at {line}:{col} resolved to {got:?}")) };
    };
    let Some(p) = got else { return Err(format!("mapped segment at {line}:{col} not found")) };
    let want_source = format!("{root}{}", ["a.ts", "b.ts", "c.ts"][i as usize]);
    let want_name = name.map_or(String::new(), |n| format!("n{n}"));
    if (p.source.as_str(), p.line, p.column, p.name.as_str()) == (want_source.as_str(), ol + 1, oc, want_name.as_str()) {
        Ok(())
    } else {
        Err(format!("at {line}:{col} got {p:?}, want {want_source} {} {oc} {want_name}", ol + 1))
    }
}

fn check_line(sm: &sourcemap::SourceMap, root: &str, line: i64, segs: &[Seg], extra: i64) -> Result<(), String> {
    for (k, s) in segs.iter().enumerate() {
        let next = segs.get(k + 1).map_or(i64::MAX, |n| n.col);
        // Exactly on the segment, and anywhere before the next one.
        for col in [s.col, (s.col + extra).min(next - 1)] {
            check_segment(sm, root, line, col, s)?;
        }
    }
    match segs.first() {
        Some(first) if first.col > 0 && sm.lookup(line, first.col - 1).is_some() => {
            Err(format!("column before the first segment of line {line} resolved"))
        }
        _ => Ok(()),
    }
}

#[tear_pbt::test]
fn lookups_follow_the_segment_model() {
    property((lines(), gens::constant_from(["", "src/"]), gens::i64_range(0..=3)), |cx, (ls, root, extra)| {
        let sm = sourcemap::parse(&doc(&encode(&ls), root)).expect("encoded mappings decode");
        cx.collect(if ls.iter().any(|l| l.iter().any(|s| s.src.is_some())) { "mapped" } else { "unmapped" });
        for (li, l) in ls.iter().enumerate() {
            if let Err(e) = check_line(&sm, root, li as i64 + 1, l, extra) {
                prop_assert!(false, "{e}");
            }
        }
        prop_assert_eq!(sm.lookup(0, 0), None);
        prop_assert_eq!(sm.lookup(ls.len() as i64 + 1, 0), None);
        prop_assert_eq!(sm.lookup(i64::MIN, i64::MAX), None);
    })
    .check();
}

#[tear_pbt::test]
fn vlq_values_round_trip_through_a_one_segment_map() {
    property(gens::i64_range(-(1 << 40)..=1 << 40), |_cx, v| {
        let m = format!("{}AAA", vlq(v));
        // A 4-field segment at generated column v: only the column carries the value.
        let sm = sourcemap::parse(&doc(&m, "")).expect("decodes");
        prop_assert_eq!(sm.lookup(1, v).is_some(), true, "{m}");
        if v > i64::MIN + 1 {
            prop_assert_eq!(sm.lookup(1, v.wrapping_sub(1)), None);
        }
    })
    .check();
}

#[tear_pbt::test]
fn arbitrary_mappings_never_panic() {
    let alphabet: Vec<char> = "AaZz09+/;,=!? \u{e9}gh".chars().collect();
    property(gens::string_of(gens::constant_from(alphabet), 0..=24), |_cx, m| {
        if let Ok(sm) = sourcemap::parse(&doc(&m, "")) {
            let _ = sm.lookup(1, 0);
            let _ = sm.lookup(2, 5);
        }
    })
    .check();
}

#[tear_pbt::test]
fn versions_other_than_zero_and_three_are_rejected() {
    property(gens::i64_range(-3..=9), |_cx, v| {
        let d = serde_json::to_vec(&json!({ "version": v, "mappings": "" })).expect("json");
        prop_assert_eq!(sourcemap::parse(&d).is_ok(), v == 0 || v == 3, "version {v}");
    })
    .check();
}

#[tear_pbt::test]
fn arbitrary_documents_never_panic() {
    let toks = [
        "{",
        "}",
        "[",
        "]",
        "\"version\"",
        "\"sources\"",
        "\"names\"",
        "\"mappings\"",
        "\"sourceRoot\"",
        ":",
        ",",
        "3",
        "null",
        "\"AAAA\"",
        "\"\"",
        "1e999",
        "\"\\ud800\"",
    ];
    property(gens::vec(gens::constant_from(toks), 0..=14).map(|t| t.concat()), |_cx, text| {
        let _ = sourcemap::parse(text.as_bytes());
    })
    .check();
}

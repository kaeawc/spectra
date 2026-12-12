//! gclog: unified-logging pause lines built from a model parse back to it; the summary counts
//! agree with the lines; merging two summaries equals parsing the concatenated logs; arbitrary
//! text never panics.

use spectra_jvm::gclog::{self, Summary};
use tear_pbt::prelude::*;

#[derive(Clone, Debug)]
struct P {
    id: u32,
    kind: &'static str,
    cause: &'static str,
    ms_tenths: u32,
    heap: Option<(u32, char, u32, char, u32, char)>,
    sub_phase: bool,
    fail: bool,
}

fn unit() -> Gen<char> {
    gens::constant_from(['B', 'K', 'M', 'G'])
}

fn pause() -> Gen<P> {
    let heap = gens::tuple((gens::u32_range(0..=5000), unit(), gens::u32_range(0..=5000), unit(), gens::u32_range(0..=5000), unit()));
    gens::tuple((
        gens::u32_range(0..=99_999),
        gens::constant_from(["Young", "Full", "Mixed", "Remark", "Cleanup", "Weird"]),
        gens::constant_from(["", "(Normal) (G1 Evacuation Pause)", "(System.gc())", "(Allocation Failure)", "(G1 Humongous Allocation)"]),
        gens::u32_range(0..=250_000),
    ))
    .flat_map(move |(id, kind, cause, ms)| {
        gens::tuple((gens::option(heap.clone()), gens::bool(), gens::bool())).map(move |(heap, sub_phase, fail)| P {
            id,
            kind,
            cause,
            ms_tenths: ms,
            heap,
            sub_phase,
            fail,
        })
    })
}

fn render(p: &P) -> String {
    let mut s = format!("[1.5s][info][gc] GC({}) Pause {}", p.id, p.kind);
    if !p.cause.is_empty() {
        s.push(' ');
        s.push_str(p.cause);
    }
    if p.fail {
        s.push_str(" (to-space exhausted)");
    }
    if p.sub_phase {
        s.push_str(" 0.5ms");
    }
    if let Some((a, au, b, bu, c, cu)) = p.heap {
        s.push_str(&format!(" {a}{au}->{b}{bu}({c}{cu})"));
    }
    s.push_str(&format!(" {}.{}ms", p.ms_tenths / 10, p.ms_tenths % 10));
    s
}

fn to_mb(n: u32, u: char) -> i64 {
    let n = i64::from(n);
    match u {
        'B' => n / (1 << 20),
        'K' => n / 1024,
        'G' => n * 1024,
        _ => n,
    }
}

fn noise() -> Gen<String> {
    gens::constant_from([
        "",
        "[0.1s][info][gc,init] Version: 21",
        "GC(3) Pause Young (Normal)",
        "Pause Full 3ms",
        "GC(x) Pause Y 1.0ms",
        "\u{e9}\u{e9}",
        "[gc] GC(4) Concurrent Mark Cycle 12ms",
    ])
    .map(String::from)
}

type Log = (Vec<P>, Vec<(usize, String)>);

fn log() -> Gen<Log> {
    gens::tuple((gens::vec(pause(), 0..=6), gens::vec(gens::tuple((gens::usize_range(0..=6), noise())), 0..=3)))
}

fn text(ps: &[P], noise: &[(usize, String)]) -> String {
    let mut lines: Vec<String> = ps.iter().map(render).collect();
    for (at, n) in noise {
        lines.insert((*at).min(lines.len()), n.clone());
    }
    lines.join("\n")
}

fn approx(a: f64, b: f64) -> bool {
    (a - b).abs() <= 1e-6 * a.abs().max(b.abs()).max(1.0)
}

#[tear_pbt::test]
fn pause_lines_parse_back_to_the_model() {
    property(pause(), |cx, p| {
        let got = gclog::parse_pause(&render(&p)).expect("generated pause parses");
        cx.collect(if p.heap.is_some() { "with heap" } else { "no heap" });
        prop_assert_eq!(got.id, i64::from(p.id));
        let kind = if matches!(p.kind, "Weird") { "Other" } else { p.kind };
        prop_assert_eq!(got.kind.as_str(), kind);
        prop_assert!(approx(got.pause_ms, f64::from(p.ms_tenths) / 10.0), "{} vs {}", got.pause_ms, p.ms_tenths);
        let (b, a, h) = p.heap.map_or((0, 0, 0), |(x, xu, y, yu, z, zu)| (to_mb(x, xu), to_mb(y, yu), to_mb(z, zu)));
        prop_assert_eq!((got.before_mb, got.after_mb, got.heap_mb), (b, a, h));
        let cause = if p.fail { format!("{} (to-space exhausted)", p.cause) } else { p.cause.to_string() };
        let cause = if p.sub_phase { format!("{cause} 0.5ms") } else { cause };
        // With a heap transition the cause stops there; without one it runs to the end of the line.
        if p.heap.is_some() {
            prop_assert_eq!(got.cause, cause.trim().to_string());
        }
    })
    .check();
}

#[tear_pbt::test]
fn summary_counts_agree_with_the_lines() {
    property(log(), |cx, (ps, noise)| {
        let s = gclog::parse(text(&ps, &noise).as_bytes());
        cx.collect(if ps.is_empty() { "no pauses" } else { "pauses" });
        prop_assert_eq!(s.pauses, ps.len() as i64);
        prop_assert_eq!(s.full_gc_count, ps.iter().filter(|p| p.kind == "Full").count() as i64);
        prop_assert_eq!(s.young_gc_count, ps.iter().filter(|p| matches!(p.kind, "Young" | "Mixed")).count() as i64);
        prop_assert_eq!(s.system_gc_count, ps.iter().filter(|p| p.cause.contains("System.gc")).count() as i64);
        prop_assert!(s.system_full_gc_count <= s.system_gc_count && s.system_full_gc_count <= s.full_gc_count);
        prop_assert_eq!(s.evacuation_failures, ps.iter().filter(|p| p.fail).count() as i64);
        let total: f64 = ps.iter().map(|p| f64::from(p.ms_tenths) / 10.0).sum();
        prop_assert!(approx(s.total_pause_ms, total));
        let max = ps.iter().map(|p| f64::from(p.ms_tenths) / 10.0).fold(0.0, f64::max);
        prop_assert!(approx(s.max_pause_ms, max));
        prop_assert_eq!(s.longest_pause.is_some(), max > 0.0);
        if s.pauses > 0 {
            prop_assert!(approx(s.avg_pause_ms, s.total_pause_ms / s.pauses as f64));
        }
        prop_assert_eq!(s.causes.values().sum::<i64>() <= s.pauses, true);
    })
    .check();
}

fn same(a: &Summary, b: &Summary) -> bool {
    a.pauses == b.pauses
        && approx(a.total_pause_ms, b.total_pause_ms)
        && approx(a.max_pause_ms, b.max_pause_ms)
        && approx(a.avg_pause_ms, b.avg_pause_ms)
        && (a.full_gc_count, a.young_gc_count, a.system_gc_count, a.system_full_gc_count, a.evacuation_failures)
            == (b.full_gc_count, b.young_gc_count, b.system_gc_count, b.system_full_gc_count, b.evacuation_failures)
        && a.causes == b.causes
        && a.longest_pause == b.longest_pause
}

#[tear_pbt::test]
fn merging_summaries_equals_parsing_both_logs_in_order() {
    property((log(), log()), |_cx, ((pa, na), (pb, nb))| {
        let (ta, tb) = (text(&pa, &na), text(&pb, &nb));
        let merged = gclog::merge(&gclog::parse(ta.as_bytes()), &gclog::parse(tb.as_bytes()));
        let both = gclog::parse(format!("{ta}\n{tb}").as_bytes());
        prop_assert!(same(&merged, &both), "{merged:?}\n{both:?}");
        let empty = Summary::default();
        let alone = gclog::parse(ta.as_bytes());
        prop_assert!(same(&gclog::merge(&alone, &empty), &alone), "merge with an empty summary changes it");
        prop_assert!(same(&gclog::merge(&empty, &alone), &alone), "merge into an empty summary changes it");
    })
    .check();
}

#[tear_pbt::test]
fn arbitrary_text_never_panics() {
    let words = [
        "GC(",
        "1",
        ")",
        " Pause ",
        "Young",
        "Full",
        "(",
        "G1",
        "ms",
        "12.5ms",
        "25M->5M(256M)",
        "9999999999999999999999M->1M(1M)",
        "->",
        "\n",
        "\u{e9}",
        " ",
    ];
    property(gens::vec(gens::constant_from(words), 0..=14).map(|w| w.concat()), |_cx, t| {
        let s = gclog::parse(t.as_bytes());
        prop_assert!(s.pauses >= 0 && s.max_pause_ms >= 0.0);
        let _ = gclog::parse_pause(&t);
    })
    .check();
}

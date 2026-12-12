//! spindump: per-process heaviest-symbol summaries from a report model; ordering, truncation and
//! no panic on report-shaped soup.

use std::collections::BTreeMap;

use spectra_macos::spindump::{self, Report};
use tear_pbt::prelude::*;

type Proc = (String, i64, Vec<(String, i64)>);

fn procs() -> Gen<Vec<Proc>> {
    let sym = gens::constant_from(["main", "start", "work", "-[A b]", "mach_msg_trap", "poll", "Thread_1", "read"]).map(String::from);
    let frames = gens::vec(gens::tuple((sym, gens::i64_range(1..=500))), 0..=9);
    gens::vec(
        gens::tuple((gens::constant_from(["Safari", "Dock", "com.x helper"]).map(String::from), gens::i64_range(0..=99_999), frames)),
        0..=3,
    )
}

fn render(ps: &[Proc]) -> String {
    let mut out = String::from("Date/Time: now\nDuration:        10.00s\nArchitecture:    arm64e\n\n");
    for (name, pid, frames) in ps {
        out.push_str(&format!("Process:          {name} [{pid}]\n  Thread 0x1  DispatchQueue \"x\"\n"));
        for (sym, n) in frames {
            out.push_str(&format!("    {n}  {sym} + 123 (libx.dylib + 456) [0x1000]\n"));
        }
        out.push('\n');
    }
    out
}

fn model(frames: &[(String, i64)]) -> Vec<(String, i64)> {
    let mut best: BTreeMap<String, i64> = BTreeMap::new();
    for (s, n) in frames {
        if s.starts_with("Thread_") {
            continue;
        }
        let e = best.entry(s.clone()).or_insert(0);
        *e = (*e).max(*n);
    }
    let mut v: Vec<_> = best.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(5);
    v
}

#[tear_pbt::test]
fn heaviest_symbols_match_the_model() {
    property(procs(), |cx, ps| {
        let r = spindump::parse(&render(&ps));
        prop_assert_eq!(r.duration.as_str(), "10.00s");
        cx.collect(if ps.is_empty() { "no process" } else { "processes" });
        prop_assert_eq!(r.processes.is_none(), ps.is_empty());
        let got = r.processes.unwrap_or_default();
        prop_assert_eq!(got.len(), ps.len());
        for (g, (name, pid, frames)) in got.iter().zip(&ps) {
            prop_assert_eq!((g.name.as_str(), g.pid), (name.as_str(), *pid));
            let have: Vec<_> = g.heaviest.iter().map(|f| (f.symbol.clone(), f.samples)).collect();
            prop_assert_eq!(have, model(frames));
        }
    })
    .check();
}

fn soup() -> Gen<String> {
    let words = [
        "Process:",
        "Duration:",
        "Architecture:",
        "arm64",
        "[12]",
        "Safari",
        "Binary Images:",
        "0x10 - 0x20",
        "5",
        "99999999999999999999",
        "main",
        "+ 3",
        "(lib + 1)",
        "[0x15]",
        "Thread_9",
        "DispatchQueue",
        "<AAAAAAAA-0000-0000-0000-000000000000>",
        "/lib/x",
        "",
    ];
    gens::vec(gens::vec(gens::constant_from(words), 0..=8).map(|w| format!("  {}", w.join(" "))), 0..=10).map(|l| l.join("\n"))
}

#[tear_pbt::test]
fn soup_never_panics_and_keeps_rank_order() {
    property(soup(), |_cx, text| {
        let r: Report = spindump::parse(&text);
        for p in r.processes.iter().flatten() {
            prop_assert!(p.heaviest.len() <= 5);
            prop_assert!(
                p.heaviest.windows(2).all(|w| w[0].samples > w[1].samples || (w[0].samples == w[1].samples && w[0].symbol < w[1].symbol))
            );
        }
        let _ = spindump::frame_symbol(&text);
        let _ = spindump::is_thread_header(&text);
    })
    .check();
}

#[tear_pbt::test]
fn frame_symbol_strips_qualifiers() {
    property((gens::constant_from(["main", "-[A b]", "f::g"]), gens::bool(), gens::bool()), |_cx, (sym, off, addr)| {
        let mut s = sym.to_string();
        if off {
            s.push_str(" + 12");
        }
        if addr {
            s.push_str(" [0x1f]");
        }
        let got = spindump::frame_symbol(&format!("{s} (lib + 4)"));
        prop_assert!(got == sym || got.starts_with(sym), "{got}");
        prop_assert!(!got.contains(" (") && !got.contains(" ["));
    })
    .check();
}

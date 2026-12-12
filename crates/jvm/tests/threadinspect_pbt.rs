//! Thread dumps: `Thread.print` text built from a model parses to the same threads, states and
//! categories; summaries, filters, diffs and timelines stay consistent; diffs are deterministic;
//! arbitrary text never panics.

use std::collections::BTreeSet;

use spectra_base::gojson::GoTime;
use spectra_jvm::jvm::threads;
use spectra_jvm::threadinspect::{self, Filter, Snapshot, Thread};
use tear_pbt::prelude::*;

#[derive(Clone, Debug)]
struct T {
    name: &'static str,
    daemon: bool,
    state: &'static str,
    detail: &'static str,
    frames: u8,
    lock: bool,
}

fn thread() -> Gen<T> {
    gens::tuple((
        gens::constant_from(["main", "GC Thread#0", "pool-1-thread-1", "http exec", ""]),
        gens::bool(),
        gens::constant_from(["RUNNABLE", "BLOCKED", "WAITING", "TIMED_WAITING", "TERMINATED"]),
        gens::constant_from(["", "sleeping", "parking", "on object monitor", "in Object.wait()"]),
        gens::u8_range(0..=3),
        gens::bool(),
    ))
    .map(|(name, daemon, state, detail, frames, lock)| T { name, daemon, state, detail, frames, lock })
}

fn render(ts: &[T]) -> String {
    let mut out = String::from("2026-01-01 00:00:00\nFull thread dump OpenJDK 64-Bit Server VM (21+35 mixed mode):\n\n");
    for (i, t) in ts.iter().enumerate() {
        let daemon = if t.daemon { " daemon" } else { "" };
        out.push_str(&format!("\"{}\" #{}{daemon} prio=5 os_prio=0 tid=0x{i:x} nid=0x{:x} runnable\n", t.name, i + 1, 0x100 + i));
        let detail = if t.detail.is_empty() { String::new() } else { format!(" ({})", t.detail) };
        out.push_str(&format!("   java.lang.Thread.State: {}{detail}\n", t.state));
        for f in 0..t.frames {
            out.push_str(&format!("\tat com.x.C{f}.m(C.java:{f})\n"));
        }
        if t.lock {
            out.push_str("\t- waiting to lock <0x000000076ab3f0d8> (a java.lang.Object)\n");
        }
        out.push('\n');
    }
    out
}

fn category(t: &T) -> &'static str {
    let waiting = matches!(t.state, "WAITING" | "TIMED_WAITING");
    match t.state {
        "RUNNABLE" => "running",
        "BLOCKED" => "monitor",
        _ if waiting && t.detail.contains("sleeping") => "sleeping",
        _ if waiting && t.detail.contains("parking") => "park",
        _ if waiting => "wait",
        _ => "unknown",
    }
}

#[tear_pbt::test]
fn dumps_parse_to_the_modelled_threads() {
    property(gens::vec(thread(), 0..=6), |cx, ts| {
        let snap = threads::parse_thread_dump(&render(&ts), GoTime::zero());
        cx.collect(if ts.is_empty() { "empty" } else { "threads" });
        prop_assert_eq!(snap.threads.is_none(), ts.is_empty());
        prop_assert_eq!(snap.threads().len(), ts.len());
        for (i, (got, want)) in snap.threads().iter().zip(&ts).enumerate() {
            prop_assert_eq!(got.name.as_str(), want.name);
            prop_assert_eq!(got.state.as_str(), want.state);
            prop_assert_eq!(got.category.as_str(), category(want));
            prop_assert_eq!(got.daemon, want.daemon);
            prop_assert_eq!(got.runtime_id.clone(), (i + 1).to_string());
            prop_assert_eq!(got.native_id.as_str(), format!("0x{:x}", 0x100 + i));
            prop_assert_eq!(got.stack.len(), usize::from(want.frames), "{:?}", got.stack);
            prop_assert_eq!(got.top_frame.is_empty(), want.frames == 0);
            prop_assert_eq!(!got.lock.is_empty(), want.lock);
        }
    })
    .check();
}

#[tear_pbt::test]
fn summary_filter_and_timeline_agree_with_the_threads() {
    property(gens::vec(thread(), 0..=6), |_cx, ts| {
        let snap = threads::parse_thread_dump(&render(&ts), GoTime::zero());
        let s = threadinspect::summarize(&snap);
        prop_assert_eq!(s.total, ts.len() as i64);
        prop_assert_eq!(s.daemon, ts.iter().filter(|t| t.daemon).count() as i64);
        prop_assert_eq!(s.by_state.values().sum::<i64>(), s.total);
        prop_assert_eq!(s.by_category.values().sum::<i64>(), s.total);
        let all = Filter { include_daemon: true, ..Filter::default() };
        prop_assert_eq!(threadinspect::filter_threads(&snap, &all).len(), ts.len());
        let user = threadinspect::filter_threads(&snap, &Filter::default());
        prop_assert_eq!(user.len(), ts.iter().filter(|t| !t.daemon).count());
        let blocked = Filter { include_daemon: true, states: vec!["BLOCKED".into()], ..Filter::default() };
        prop_assert!(threadinspect::filter_threads(&snap, &blocked).iter().all(|t| t.state == "BLOCKED"));
        let by_name = Filter { include_daemon: true, name_contains: "POOL".into(), ..Filter::default() };
        prop_assert_eq!(threadinspect::filter_threads(&snap, &by_name).len(), ts.iter().filter(|t| t.name.contains("pool")).count());
        let tl = threadinspect::build_timeline(&[snap.clone(), snap.clone()]);
        prop_assert_eq!(tl.points.len(), 2);
        prop_assert_eq!(tl.points[0].total, s.total);
        prop_assert_eq!(tl.points[0].by_state.clone(), s.by_state);
    })
    .check();
}

fn mk(name: &str, native: &str, state: &str, top: &str) -> Thread {
    Thread {
        name: name.into(),
        native_id: native.into(),
        state: state.into(),
        category: state.to_lowercase(),
        top_frame: top.into(),
        ..Thread::default()
    }
}

fn side() -> Gen<Vec<Thread>> {
    gens::btree_map(
        gens::u8_range(0..=4),
        gens::tuple((gens::constant_from(["a", "b"]), gens::constant_from(["RUNNABLE", "BLOCKED"]), gens::constant_from(["", "f", "g"]))),
        0..=5,
    )
    .map(|m| m.into_iter().map(|(id, (name, state, top))| mk(name, &format!("0x{id}"), state, top)).collect())
}

fn snapshot(threads: Vec<Thread>) -> Snapshot {
    Snapshot { threads: (!threads.is_empty()).then_some(threads), ..Snapshot::default() }
}

fn ids(ts: &[Thread]) -> BTreeSet<String> {
    ts.iter().map(|t| t.native_id.clone()).collect()
}

#[tear_pbt::test]
fn diff_is_mirror_symmetric() {
    property((side(), side()), |cx, (a, b)| {
        let (sa, sb) = (snapshot(a.clone()), snapshot(b.clone()));
        let ab = threadinspect::diff_snapshots(&sa, &sb);
        let ba = threadinspect::diff_snapshots(&sb, &sa);
        prop_assert_eq!(ids(&ab.added), ids(&ba.removed));
        prop_assert_eq!(ids(&ab.removed), ids(&ba.added));
        prop_assert_eq!(ab.state_changed.len(), ba.state_changed.len());
        prop_assert_eq!(ab.deadlock_delta, -ba.deadlock_delta);
        prop_assert_eq!(ab.category_delta.values().sum::<i64>(), b.len() as i64 - a.len() as i64);
        let same = threadinspect::diff_snapshots(&sa, &sa);
        prop_assert!(same.added.is_empty() && same.removed.is_empty() && same.state_changed.is_empty() && same.deadlock_delta == 0);
        prop_assert!(same.category_delta.values().chain(same.state_delta.values()).all(|d| *d == 0));
        cx.collect(if ab.state_changed.is_empty() { "no changes" } else { "changes" });
    })
    .check();
}

/// Two threads can share a name (pool workers, "Attach Listener"); the diff still has to list
/// them in one order every time, because its output is printed and snapshotted.
// Regression for #1299: diff_snapshots sorts state_changed by name only and builds it from HashMap iteration, so same-named threads come out in a random order
#[tear_pbt::test]
fn diff_output_order_is_deterministic() {
    property((side(), side()), |_cx, (a, b)| {
        let (sa, sb) = (snapshot(a), snapshot(b));
        let first = threadinspect::diff_snapshots(&sa, &sb);
        for _ in 0..24 {
            prop_assert_eq!(threadinspect::diff_snapshots(&sa, &sb), first.clone());
        }
    })
    .check();
}

#[tear_pbt::test]
fn arbitrary_dump_text_never_panics() {
    let words = [
        "\"t\" #1 daemon",
        "\"",
        "#",
        "java.lang.Thread.State: WAITING (parking)",
        "java.lang.Thread.State: RUNNABLE",
        "\tat a.B.c(B.java:1)",
        "\t- waiting to lock <0x1> (a X)",
        "\t- parking to wait for  <0x2> (a Y)",
        "Found one Java-level deadlock:",
        "=====",
        "\"A\":",
        "  waiting to lock monitor 0x1 (object 0x2, a X),",
        "  which is held by \"B\"",
        "Java stack information for the threads listed above:",
        "Found 1 deadlock.",
        "",
        "\u{e9}",
        "owned by \"w\" Id=7",
    ];
    property(gens::vec(gens::constant_from(words), 0..=14).map(|w| w.join("\n")), |_cx, t| {
        let snap = threads::parse_thread_dump(&t, GoTime::zero());
        let s = threadinspect::summarize(&snap);
        prop_assert_eq!(s.total, snap.threads().len() as i64);
        for c in &snap.deadlocks {
            prop_assert!(c.threads.len() > 1);
        }
    })
    .check();
}

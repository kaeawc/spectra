//! hostcpu: /proc/stat parsing and the tick-delta split.
use spectra_host::hostcpu::{between, parse_proc_stat, Ticks};
use tear_pbt::prelude::*;

fn ticks_gen(max: u64) -> Gen<Ticks> {
    gen::vec(gen::u64_range(0..=max), 8..=8).map(|v| Ticks {
        user: v[0],
        nice: v[1],
        system: v[2],
        idle: v[3],
        iowait: v[4],
        irq: v[5],
        softirq: v[6],
        steal: v[7],
    })
}

fn line(t: &Ticks) -> String {
    format!(
        "cpu  {} {} {} {} {} {} {} {} 0 0\ncpu0 1 2 3 4 5 6 7 8\nintr 1 2\n",
        t.user, t.nice, t.system, t.idle, t.iowait, t.irq, t.softirq, t.steal
    )
}

#[tear_pbt::test]
fn proc_stat_round_trips() {
    property(ticks_gen(u64::MAX), |_cx, t| {
        prop_assert_eq!(parse_proc_stat(&line(&t)), Some(t));
    })
    .runs(3000)
    .check();
}

#[tear_pbt::test]
fn proc_stat_never_panics() {
    let text = gen::string_of(gen::constant_from(['c', 'p', 'u', ' ', '\n', '1', '9', '-', 'x', '\t']), 0..=40);
    property(text, |_cx, s| {
        let _ = parse_proc_stat(&s);
    })
    .runs(3000)
    .check();
}

/// Fewer columns (old kernels) read the missing ones as zero.
#[tear_pbt::test]
fn proc_stat_short_lines_zero_fill() {
    property((ticks_gen(1000), gen::usize_range(1..=8)), |_cx, (t, n)| {
        let f = [t.user, t.nice, t.system, t.idle, t.iowait, t.irq, t.softirq, t.steal];
        let cols: Vec<String> = f[..n].iter().map(|v| v.to_string()).collect();
        let got = parse_proc_stat(&format!("cpu {}\n", cols.join(" "))).expect("parses");
        let g = [got.user, got.nice, got.system, got.idle, got.iowait, got.irq, got.softirq, got.steal];
        for i in 0..8 {
            prop_assert_eq!(g[i], if i < n { f[i] } else { 0 });
        }
    })
    .runs(3000)
    .check();
}

/// Every share lies in 0..=1, user + system + idle is 1, and iowait is part of idle.
#[tear_pbt::test]
fn between_shares_are_fractions() {
    property((ticks_gen(1 << 40), ticks_gen(1 << 20)), |cx, (prev, d)| {
        let cur = Ticks {
            user: prev.user + d.user,
            nice: prev.nice + d.nice,
            system: prev.system + d.system,
            idle: prev.idle + d.idle,
            iowait: prev.iowait + d.iowait,
            irq: prev.irq + d.irq,
            softirq: prev.softirq + d.softirq,
            steal: prev.steal + d.steal,
        };
        let Some(c) = between(&prev, &cur) else {
            prop_assert_eq!(d, Ticks::default());
            return;
        };
        cx.collect(if d.idle + d.iowait == 0 { "fully busy" } else { "some idle" });
        for v in [c.user, c.system, c.idle, c.iowait] {
            // Rounding below zero is covered by fully_busy_window_has_nonnegative_idle.
            prop_assert!((-1e-12..=1.0 + 1e-12).contains(&v), "share {v} out of range: {c:?}");
        }
        prop_assert!((c.user + c.system + c.idle - 1.0).abs() < 1e-9);
        prop_assert!(c.iowait <= c.idle + 1e-12);
    })
    .runs(3000)
    .check();
}

#[tear_pbt::test]
fn between_rejects_backwards_and_empty_windows() {
    property((ticks_gen(5), ticks_gen(5)), |_cx, (a, b)| {
        prop_assert_eq!(between(&a, &a), None);
        let fa = [a.user, a.nice, a.system, a.idle, a.iowait, a.irq, a.softirq, a.steal];
        let fb = [b.user, b.nice, b.system, b.idle, b.iowait, b.irq, b.softirq, b.steal];
        if fa.iter().zip(&fb).any(|(x, y)| y < x) {
            prop_assert_eq!(between(&a, &b), None);
        }
    })
    .runs(3000)
    .check();
}

/// A fully busy window (no idle or iowait ticks) must not read as negative idle, which would
/// make `busy()` exceed 1.
// BUG: `between` computes idle as `1.0 - user - system`, which rounds to about -5.6e-17 for
// e.g. nice=6114, steal=176996 (doc says every share is in 0.0..=1.0); `busy()` then exceeds 1.
#[should_panic(expected = "Minimal counterexample")]
#[tear_pbt::test]
fn fully_busy_window_has_nonnegative_idle() {
    property(gen::vec(gen::u64_range(0..=1 << 20), 6..=6), |_cx, v| {
        let prev = Ticks::default();
        let cur = Ticks { user: v[0], nice: v[1], system: v[2], irq: v[3], softirq: v[4], steal: v[5], idle: 0, iowait: 0 };
        let Some(c) = between(&prev, &cur) else { return };
        prop_assert!(c.idle >= 0.0, "idle {} busy {}", c.idle, c.busy());
        prop_assert!(c.busy() <= 1.0, "busy {}", c.busy());
    })
    .runs(5000)
    .failure_dir("none")
    .check();
}

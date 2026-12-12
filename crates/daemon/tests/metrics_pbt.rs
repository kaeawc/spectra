//! metrics: the per-pid ring buffer, minute aggregates and the flush/commit protocol.

use std::collections::VecDeque;
use std::time::Duration;

use jiff::Timestamp;
use spectra_base::gojson::GoTime;
use spectra_daemon::metrics::{Aggregate, Collector, DEFAULT_RETAIN_WINDOW, RingBuffer, Sample};
use tear_pbt::prelude::*;

const BASE: i64 = 1_800_000_037;

fn at(secs: i64) -> GoTime {
    GoTime::utc(Timestamp::new(BASE + secs, 0).expect("in range"))
}

fn sample(pid: i64, secs: i64, rss: i64, cpu: f64) -> Sample {
    Sample { taken_at: at(secs), pid, rss_kib: rss, cpu_pct: cpu, vsize_kib: rss * 2 }
}

#[derive(Clone, Debug)]
struct Add {
    step: i64,
    pid: i64,
    rss: i64,
    cpu: f64,
}

fn adds() -> Gen<Vec<Add>> {
    let step = gens::frequency([(6, gens::i64_range(0..=45)), (2, gens::i64_range(600..=2400)), (1, gens::i64_range(-90..=-1))]);
    let one = gens::tuple((step, gens::i64_range(1..=2), gens::i64_range(0..=1 << 40), gens::f64_range(0.0..=800.0)))
        .map(|(step, pid, rss, cpu)| Add { step, pid, rss, cpu });
    gens::vec(one, 0..=40)
}

fn minute(secs: i64) -> i64 {
    (BASE + secs).div_euclid(60) * 60
}

/// Per-pid model of the ring: drop the front while it is over the cap or older than the window
/// before the new sample.
fn model_add(m: &mut VecDeque<Sample>, s: Sample) {
    let cutoff = s.taken_at.instant.as_second() - DEFAULT_RETAIN_WINDOW.as_secs() as i64;
    while m.front().is_some_and(|f| m.len() >= 1800 || f.taken_at.instant.as_second() < cutoff) {
        m.pop_front();
    }
    m.push_back(s);
}

#[tear_pbt::test]
fn ring_buffer_keeps_the_window_and_the_cap() {
    property(adds(), |cx, adds| {
        let mut rb = RingBuffer::default();
        let mut model = VecDeque::new();
        let mut now = 0;
        for a in adds {
            now = (now + a.step).max(0);
            let s = sample(1, now, a.rss, a.cpu);
            rb.add(s.clone());
            model_add(&mut model, s);
            prop_assert_eq!(rb.samples(), model.iter().cloned().collect::<Vec<_>>());
            prop_assert_eq!(rb.len(), model.len());
            prop_assert_eq!(rb.is_empty(), model.is_empty());
        }
        for limit in [0usize, 1, 3, 5000] {
            let want: Vec<Sample> = model.iter().skip(if limit > 0 { model.len().saturating_sub(limit) } else { 0 }).cloned().collect();
            prop_assert_eq!(rb.tail(limit), want, "limit {limit}");
        }
        cx.collect(if model.len() > 1 { "several" } else { "few" });
    })
    .check();
}

#[tear_pbt::test]
fn a_full_second_rate_run_stays_under_the_cap() {
    property(gens::usize_range(1700..=2200), |_cx, n| {
        let mut rb = RingBuffer::default();
        for i in 0..n {
            rb.add(sample(1, i as i64 % 1700, 1, 1.0));
        }
        prop_assert!(rb.len() <= 1800, "{}", rb.len());
    })
    .check();
}

fn model_aggregate(samples: &[Sample]) -> Vec<Aggregate> {
    let mut keys: Vec<(i64, i64)> = samples.iter().map(|s| (s.pid, minute(s.taken_at.instant.as_second() - BASE))).collect();
    keys.sort_unstable();
    keys.dedup();
    keys.into_iter()
        .map(|(pid, m)| {
            let group: Vec<&Sample> =
                samples.iter().filter(|s| s.pid == pid && minute(s.taken_at.instant.as_second() - BASE) == m).collect();
            let n = group.len() as i64;
            Aggregate {
                pid,
                minute_at: GoTime::utc(Timestamp::new(m, 0).expect("ts")),
                avg_rss_kib: group.iter().map(|s| s.rss_kib).sum::<i64>() / n,
                max_rss_kib: group.iter().map(|s| s.rss_kib).max().unwrap_or(0),
                avg_cpu_pct: group.iter().map(|s| s.cpu_pct).sum::<f64>() / n as f64,
                max_cpu_pct: group.iter().map(|s| s.cpu_pct).fold(0.0, f64::max),
                sample_count: n,
            }
        })
        .collect()
}

#[tear_pbt::test]
fn aggregates_are_the_per_pid_per_minute_summaries() {
    property(adds(), |_cx, adds| {
        let c = Collector::new();
        let mut now = 0;
        for a in &adds {
            now = (now + a.step).max(0);
            c.add(sample(a.pid, now, a.rss, a.cpu));
        }
        let mut stored: Vec<Sample> = Vec::new();
        for pid in c.pids() {
            stored.extend(c.recent(pid, 0).unwrap_or_default());
        }
        let (got, commit) = c.flush_aggregates(Timestamp::new(BASE + now, 0).expect("ts"), Duration::from_secs(3600));
        commit.commit();
        let mut want = model_aggregate(&stored);
        want.sort_by_key(|a| (a.pid, a.minute_at.instant));
        let mut got = got;
        got.sort_by_key(|a| (a.pid, a.minute_at.instant));
        prop_assert_eq!(got.len(), want.len());
        for (g, w) in got.iter().zip(&want) {
            prop_assert_eq!(
                (g.pid, g.minute_at, g.sample_count, g.max_rss_kib, g.avg_rss_kib),
                (w.pid, w.minute_at, w.sample_count, w.max_rss_kib, w.avg_rss_kib)
            );
            prop_assert!((g.avg_cpu_pct - w.avg_cpu_pct).abs() < 1e-9 && g.max_cpu_pct == w.max_cpu_pct);
            prop_assert!(g.avg_rss_kib <= g.max_rss_kib && g.avg_cpu_pct <= g.max_cpu_pct + 1e-9);
        }
    })
    .check();
}

#[tear_pbt::test]
fn a_committed_flush_is_not_repeated_and_an_uncommitted_one_is() {
    property(gens::tuple((adds(), gens::bool())), |cx, (adds, do_commit)| {
        let c = Collector::new();
        let mut now = 0;
        for a in &adds {
            now = (now + a.step.abs()).max(0);
            c.add(sample(a.pid, now, a.rss, a.cpu));
        }
        let when = Timestamp::new(BASE + now, 0).expect("ts");
        let (first, commit) = c.flush_aggregates(when, Duration::from_secs(1 << 30));
        if do_commit {
            commit.commit();
        } else {
            drop(commit);
        }
        let (second, _) = c.flush_aggregates(when, Duration::from_secs(1 << 30));
        cx.collect(format!("{do_commit} {}", first.len().min(2)));
        if !do_commit {
            prop_assert_eq!(second, first);
        } else {
            // Only each pid's newest, possibly partial, minute may come back.
            prop_assert!(second.len() <= c.len().max(1) || second.len() <= first.len(), "{} > {}", second.len(), first.len());
            let mut pids: Vec<i64> = second.iter().map(|a| a.pid).collect();
            pids.dedup();
            prop_assert!(pids.len() == second.len(), "more than one minute per pid re-sent: {second:?}");
        }
    })
    .check();
}

#[tear_pbt::test]
fn idle_pids_are_evicted_by_the_flush() {
    property(gens::tuple((adds(), gens::i64_range(0..=7200))), |_cx, (adds, later)| {
        let c = Collector::new();
        let mut now = 0;
        for a in &adds {
            now = (now + a.step.abs()).max(0);
            c.add(sample(a.pid, now, a.rss, a.cpu));
        }
        let retain = Duration::from_secs(1800);
        let (_, commit) = c.flush_aggregates(Timestamp::new(BASE + now + later, 0).expect("ts"), retain);
        commit.commit();
        // Anything left was written within the retain window of the flush time.
        for pid in c.pids() {
            let newest = c.recent(pid, 1).and_then(|v| v.last().cloned()).expect("has data");
            prop_assert!(newest.taken_at.instant.as_second() >= BASE + now + later - 1800, "pid {pid} kept past retain");
        }
    })
    .check();
}

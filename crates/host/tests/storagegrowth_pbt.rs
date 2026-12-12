//! storagegrowth: ranking and totals of the diff between two storage states.
use spectra_base::gojson::GoTime;
use spectra_host::storagegrowth::compute;
use spectra_host::storagestate::{AppSize, State, Volume};
use tear_pbt::prelude::*;

fn at(secs: i64) -> GoTime {
    GoTime { instant: jiff::Timestamp::from_second(secs).expect("in range"), offset: jiff::tz::Offset::UTC }
}

fn bytes() -> Gen<i64> {
    gens::i64_range(0..=1_000_000)
}

fn label() -> Gen<String> {
    gens::constant_from(vec!["/", "/data", "/mnt/a", "/Applications/A.app", "/Applications/B.app", "/Applications/C.app"]).map(String::from)
}

fn state_gen() -> Gen<State> {
    let vols = gens::unique_vec_by(gens::tuple((label(), bytes())), 0..=4, |(l, _)| l.clone());
    let apps = gens::unique_vec_by(gens::tuple((label(), bytes())), 0..=4, |(l, _)| l.clone());
    gens::tuple((vols, apps, bytes(), bytes())).map(|(v, a, lib, caches)| State {
        volumes: v.into_iter().map(|(m, u)| Volume { mount_point: m, used_bytes: u, ..Volume::default() }).collect(),
        largest_apps: a.into_iter().map(|(p, b)| AppSize { path: p, on_disk_bytes: b }).collect(),
        user_library_bytes: lib,
        app_caches_bytes: caches,
        ..State::default()
    })
}

fn last_wins(items: &[(String, i64)]) -> std::collections::HashMap<&str, i64> {
    items.iter().map(|(k, v)| (k.as_str(), *v)).collect()
}

/// The total counts every area, shrinking ones included; the ranking holds only growers.
#[tear_pbt::test]
fn total_growth_is_the_sum_over_all_areas() {
    property(gens::tuple((state_gen(), state_gen(), gens::i64_range(1..=10_000_000))), |_cx, (b, a, dt)| {
        let r = compute(&b, &a, at(1_000_000), at(1_000_000 + dt), 0);
        let before_v: Vec<_> = b.volumes.iter().map(|v| (v.mount_point.clone(), v.used_bytes)).collect();
        let before_a: Vec<_> = b.largest_apps.iter().map(|v| (v.path.clone(), v.on_disk_bytes)).collect();
        let (bv, ba) = (last_wins(&before_v), last_wins(&before_a));
        let mut want = (a.user_library_bytes - b.user_library_bytes) + (a.app_caches_bytes - b.app_caches_bytes);
        want += a.volumes.iter().map(|v| v.used_bytes - bv.get(v.mount_point.as_str()).copied().unwrap_or(0)).sum::<i64>();
        want += a.largest_apps.iter().map(|v| v.on_disk_bytes - ba.get(v.path.as_str()).copied().unwrap_or(0)).sum::<i64>();
        prop_assert_eq!(r.total_growth_bytes, want);
        prop_assert!(r.deltas.iter().all(|d| d.growth_bytes > 0 && d.growth_bytes == d.after_bytes - d.before_bytes));
    })
    .check();
}

/// Largest growth first, ties by label; `top_n` is a prefix of the full ranking.
#[tear_pbt::test]
fn ranking_is_sorted_and_top_n_is_a_prefix() {
    property(gens::tuple((state_gen(), state_gen(), gens::i64_range(-3..=8))), |cx, (b, a, n)| {
        let all = compute(&b, &a, at(0), at(86_400), 0);
        let top = compute(&b, &a, at(0), at(86_400), n);
        prop_assert!(all.deltas.windows(2).all(|w| (w[1].growth_bytes, &w[0].label) <= (w[0].growth_bytes, &w[1].label)));
        let keep = if n > 0 { (n as usize).min(all.deltas.len()) } else { all.deltas.len() };
        cx.collect(if keep < all.deltas.len() { "truncated" } else { "complete" });
        prop_assert_eq!(&top.deltas[..], &all.deltas[..keep]);
        prop_assert_eq!(top.total_growth_bytes, all.total_growth_bytes);
    })
    .check();
}

/// Rates scale with the interval: one day gives bytes/day = growth, and a non-positive interval
/// zeroes every rate and says so.
#[tear_pbt::test]
fn rates_follow_the_interval() {
    property(gens::tuple((state_gen(), state_gen(), gens::i64_range(-100_000..=100_000))), |cx, (b, a, dt)| {
        let r = compute(&b, &a, at(500_000), at(500_000 + dt), 0);
        cx.collect(if dt <= 0 { "non-positive" } else { "positive" });
        prop_assert!((r.days - dt as f64 / 86_400.0).abs() < 1e-9);
        prop_assert_eq!(r.note.is_empty(), dt > 0);
        for d in &r.deltas {
            if dt <= 0 {
                prop_assert_eq!(d.bytes_per_day, 0.0);
            } else {
                prop_assert!(d.bytes_per_day > 0.0 && d.bytes_per_day.is_finite());
            }
        }
    })
    .check();
}

/// Comparing a state with itself grows nothing.
#[tear_pbt::test]
fn identical_states_do_not_grow() {
    property(state_gen(), |_cx, s| {
        let r = compute(&s, &s, at(0), at(3600), 5);
        prop_assert!(r.deltas.is_empty());
    })
    .check();
}

use std::collections::BTreeMap;

use super::*;

const DAY_NS: i128 = 86_400 * 1_000_000_000;

fn at(day: i128) -> GoTime {
    let base: jiff::Timestamp = "2026-01-01T00:00:00Z".parse().expect("ts");
    GoTime::utc(jiff::Timestamp::from_nanosecond(base.as_nanosecond() + day * DAY_NS).expect("ts"))
}

fn state(vols: &[(&str, i64)], lib: i64, caches: i64, apps: &[(&str, i64)]) -> State {
    State {
        user_library_bytes: lib,
        app_caches_bytes: caches,
        volumes: vols.iter().map(|(m, u)| Volume { mount_point: (*m).into(), used_bytes: *u, ..Volume::default() }).collect(),
        largest_apps: apps.iter().map(|(p, b)| AppSize { path: (*p).into(), on_disk_bytes: *b }).collect(),
        ..State::default()
    }
}

fn delta_for<'a>(rep: &'a Report, cat: &str, label: &str) -> Option<&'a Delta> {
    rep.deltas.iter().find(|d| d.category == cat && d.label == label)
}

// Go: TestComputeRanksGrowthAndRate.
#[test]
fn ranks_growth_and_rate() {
    let before = state(&[("/", 1000)], 500, 200, &[("/Applications/Foo.app", 100)]);
    let after = state(&[("/", 1600)], 520, 1000, &[("/Applications/Foo.app", 100), ("/Applications/Bar.app", 300)]);
    let rep = compute(&before, &after, at(0), at(2), 0);
    assert!((rep.days - 2.0).abs() < f64::EPSILON);
    assert_eq!((rep.deltas[0].category.as_str(), rep.deltas[0].growth_bytes), ("app-caches", 800));
    assert!((rep.deltas[0].bytes_per_day - 400.0).abs() < f64::EPSILON);
    let bar = delta_for(&rep, "app", "/Applications/Bar.app").expect("new app");
    assert_eq!((bar.before_bytes, bar.growth_bytes), (0, 300));
    assert!(delta_for(&rep, "app", "/Applications/Foo.app").is_none(), "an unchanged app is not a grower");
}

// Go: TestComputeExcludesShrinkersFromRankingButCountsTotal.
#[test]
fn shrinkers_are_unranked_but_counted() {
    let rep = compute(&state(&[("/", 2000)], 0, 0, &[]), &state(&[("/", 1500)], 0, 0, &[]), at(0), at(1), 0);
    assert!(rep.deltas.is_empty(), "{:?}", rep.deltas);
    assert_eq!(rep.total_growth_bytes, -500);
}

// Go: TestComputeTopN.
#[test]
fn top_n_keeps_the_biggest_growers() {
    let before = state(&[("/", 100), ("/data", 100)], 100, 100, &[]);
    let after = state(&[("/", 400), ("/data", 300)], 250, 600, &[]);
    let rep = compute(&before, &after, at(0), at(1), 2);
    assert_eq!(rep.deltas.iter().map(|d| d.growth_bytes).collect::<Vec<_>>(), vec![500, 300]);
}

// Go: TestComputeNonPositiveInterval.
#[test]
fn a_non_positive_interval_notes_and_zeroes_rates() {
    let rep = compute(&state(&[("/", 100)], 0, 0, &[]), &state(&[("/", 500)], 0, 0, &[]), at(0), at(0), 0);
    assert_eq!(rep.note, "non-positive interval between snapshots; rates are zero");
    assert_eq!(delta_for(&rep, "volume", "/").expect("volume").bytes_per_day, 0.0);
}

// Go: TestComputeFootprintRateUsesAsOf.
#[test]
fn footprint_rate_uses_its_own_measurement_times() {
    let mut before = state(&[], 1000, 100, &[]);
    let mut after = state(&[], 5000, 500, &[]);
    before.user_footprint_as_of = at(-2);
    after.user_footprint_as_of = at(2);
    let rep = compute(&before, &after, at(0), at(2), 0);
    let lib = delta_for(&rep, "user-library", "~/Library").expect("library");
    assert!((lib.bytes_per_day - 1000.0).abs() < f64::EPSILON, "4 days between measurements: {}", lib.bytes_per_day);
    assert!((delta_for(&rep, "app-caches", "~/Library/Caches").expect("caches").bytes_per_day - 100.0).abs() < f64::EPSILON);
    assert!((rep.days - 2.0).abs() < f64::EPSILON, "the report keeps the snapshot interval");
}

// Go: TestComputeFootprintRateFallsBackWithoutAsOf.
#[test]
fn footprint_rate_falls_back_without_as_of() {
    let rep = compute(&state(&[], 1000, 0, &[]), &state(&[], 3000, 0, &[]), at(0), at(2), 0);
    assert!((delta_for(&rep, "user-library", "~/Library").expect("library").bytes_per_day - 1000.0).abs() < f64::EPSILON);
}

#[test]
fn equal_growth_ranks_by_label() {
    let rep = compute(&state(&[("/b", 0), ("/a", 0)], 0, 0, &[]), &state(&[("/b", 10), ("/a", 10)], 0, 0, &[]), at(0), at(1), 0);
    assert_eq!(rep.deltas.iter().map(|d| d.label.as_str()).collect::<Vec<_>>(), vec!["/a", "/b"]);
}

#[test]
fn report_json_matches_gos_shape() {
    let rep = compute(&state(&[("/", 100)], 0, 0, &[]), &state(&[("/", 300)], 0, 0, &[]), at(0), at(1), 0);
    let json = String::from_utf8(spectra_base::gojson::to_vec(&rep).expect("json")).expect("utf8");
    let v: BTreeMap<String, serde_json::Value> = serde_json::from_str(&json).expect("parse");
    assert_eq!(v.keys().map(String::as_str).collect::<Vec<_>>(), vec!["after_at", "before_at", "days", "deltas", "total_growth_bytes"]);
    assert!(json.starts_with(r#"{"before_at":"2026-01-01T00:00:00Z","after_at":"2026-01-02T00:00:00Z","days":1,"#), "{json}");
}

//! Go's `internal/anomaly/anomaly_test.go`.

use jiff::{SignedDuration, Timestamp};

use super::*;

fn series(key: &str, values: &[f64]) -> Series {
    let base: Timestamp = "2026-08-06T00:00:00Z".parse().expect("test value");
    let points = values
        .iter()
        .enumerate()
        .map(|(i, &value)| Point { value, at: GoTime::utc(base + SignedDuration::from_mins(i64::try_from(i).expect("test value"))) })
        .collect();
    Series { key: key.into(), points }
}

#[test]
fn spike_is_flagged() {
    // A noisy baseline near 100, then a large spike.
    let s = series("leaky", &[98.0, 102.0, 99.0, 101.0, 100.0, 103.0, 97.0, 1000.0]);
    let f = detect(&[s], 5, 3.0);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].key, "leaky");
    assert!(f[0].z >= 3.0);
    assert_eq!(f[0].latest, 1000.0);
    assert_eq!(f[0].samples, 7);
}

#[test]
fn normal_series_is_ignored() {
    let s = series("steady", &[98.0, 102.0, 99.0, 101.0, 100.0, 103.0, 97.0, 100.0]);
    assert!(detect(&[s], 5, 3.0).is_empty());
}

#[test]
fn cold_start_is_ignored() {
    assert!(detect(&[series("young", &[100.0, 5000.0])], 5, 3.0).is_empty());
}

#[test]
fn flat_baseline_is_ignored() {
    // A zero-variance baseline can't produce a z-score even with a jump.
    assert!(detect(&[series("flat", &[100.0, 100.0, 100.0, 100.0, 100.0, 100.0, 900.0])], 5, 3.0).is_empty());
}

#[test]
fn sorted_by_descending_z() {
    let calm = [98.0, 102.0, 99.0, 101.0, 100.0, 103.0, 97.0];
    let with = |last: f64| [&calm[..], &[last]].concat();
    let f = detect(&[series("small", &with(400.0)), series("big", &with(5000.0))], 5, 3.0);
    assert_eq!(f.iter().map(|f| f.key.as_str()).collect::<Vec<_>>(), ["big", "small"]);
}

#[test]
fn points_are_sorted_by_time_first() {
    let mut s = series("leaky", &[98.0, 102.0, 99.0, 101.0, 100.0, 103.0, 97.0, 1000.0]);
    s.points.reverse();
    let f = detect(&[s], 5, 3.0);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].latest, 1000.0);
}

#[test]
fn finding_json_uses_go_tags() {
    let f = Finding { key: "1".into(), latest: 2.0, mean: 1.5, std_dev: 0.25, z: -3.5, samples: 6 };
    assert_eq!(
        String::from_utf8(spectra_base::gojson::to_vec(&f).expect("test value")).expect("test value"),
        r#"{"key":"1","latest":2,"baseline_mean":1.5,"baseline_stddev":0.25,"z":-3.5,"samples":6}"#
    );
}

#[test]
fn one_point_passes_any_floor_without_panicking() {
    // Go's `TestDetectOnePointAnySampleFloor`.
    for min in [0, -1, i64::MIN] {
        assert!(detect(&[series("one", &[5000.0])], min, 0.0).is_empty(), "min_samples {min}");
    }
}

#[test]
fn empty_series_with_negative_floor_is_skipped() {
    // Go panics indexing the empty series; the port finds nothing.
    assert!(detect(&[series("none", &[])], -1, 0.0).is_empty());
}

#[test]
fn min_samples_plus_one_wraps_like_go() {
    // Go's `TestDetectMinSamplesWraps`: `minSamples+1` overflows, so `MaxInt` floors nothing.
    let f = detect(&[series("short", &[98.0, 102.0, 1000.0])], i64::MAX, 3.0);
    let want = Finding { key: "short".into(), latest: 1000.0, mean: 99.2, std_dev: 1.833030277982336, z: 491.4266888114548, samples: 2 };
    assert_eq!(f, vec![want]);
}

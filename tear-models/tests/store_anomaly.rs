//! anomaly: the EWMA z-score detector.
use spectra_base::gojson::GoTime;
use spectra_store::anomaly::{detect, Point, Series};
use tear_pbt::prelude::*;

fn at(secs: i64) -> GoTime {
    GoTime::parse_rfc3339(&format!("2026-01-01T{:02}:{:02}:{:02}Z", secs / 3600, secs / 60 % 60, secs % 60)).expect("valid time")
}

/// A series with distinct times (index * 7 s), values from a small set so ties and steps occur.
fn series(key: &'static str) -> Gen<Series> {
    gen::vec(gen::frequency([(4, gen::f64_range(-3.0..=3.0)), (1, gen::constant_from([0.0, 1.0, 100.0, -1e9, 1e12]))]), 0..=12).map(
        move |vals| Series {
            key: key.to_string(),
            points: vals.into_iter().enumerate().map(|(i, value)| Point { value, at: at(i as i64 * 7) }).collect(),
        },
    )
}

#[tear_pbt::test]
fn findings_respect_threshold_guard_and_order() {
    let all = gen::tuple((series("a"), series("b"), series("c"))).map(|(a, b, c)| vec![a, b, c]);
    property((all, gen::i64_range(-2..=6), gen::f64_range(0.0..=4.0)), |cx, (ss, min, thr)| {
        let out = detect(&ss, min, thr);
        cx.collect(if out.is_empty() { "no findings" } else { "findings" });
        for f in &out {
            prop_assert!(f.z.abs() >= thr && f.std_dev > 0.0, "{f:?}");
            prop_assert!(f.samples >= min, "{f:?}");
            let s = ss.iter().find(|s| s.key == f.key).unwrap();
            prop_assert_eq!(f.samples as usize, s.points.len() - 1);
            prop_assert_eq!(f.latest, s.points.last().unwrap().value);
            prop_assert!(f.z.is_finite() && f.mean.is_finite(), "{f:?}");
        }
        prop_assert!(out.windows(2).all(|w| w[0].z.abs() >= w[1].z.abs()));
    })
    .runs(3000)
    .check();
}

/// Points arrive "in any order": shuffling distinct-time points does not change the result.
#[tear_pbt::test]
fn point_order_does_not_matter() {
    property((series("k"), gen::u64_range(0..=u64::MAX)), |_cx, (s, seed)| {
        let mut shuffled = s.clone();
        let n = shuffled.points.len();
        let mut x = seed | 1;
        for i in (1..n).rev() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            shuffled.points.swap(i, (x % (i as u64 + 1)) as usize);
        }
        prop_assert_eq!(detect(&[s], 2, 1.0), detect(&[shuffled], 2, 1.0));
    })
    .runs(2000)
    .check();
}

/// A flat baseline never yields a finding, whatever the latest value.
#[tear_pbt::test]
fn flat_baseline_is_never_anomalous() {
    property((gen::f64_range(-5.0..=5.0), gen::usize_range(0..=10), gen::f64_range(-1e6..=1e6)), |_cx, (v, n, last)| {
        let mut pts: Vec<Point> = (0..n).map(|i| Point { value: v, at: at(i as i64) }).collect();
        pts.push(Point { value: last, at: at(n as i64) });
        prop_assert!(detect(&[Series { key: "k".into(), points: pts }], 0, 0.0).is_empty());
    })
    .runs(2000)
    .check();
}

#[tear_pbt::test]
fn empty_and_negative_guard_do_not_panic() {
    property((gen::i64_range(i64::MIN..=i64::MAX), gen::f64().allow_nan(true)), |_cx, (min, thr)| {
        let _ = detect(&[Series { key: "e".into(), points: vec![] }], min, thr);
    })
    .runs(1000)
    .check();
}

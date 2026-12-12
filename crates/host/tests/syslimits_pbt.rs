//! syslimits: usage thresholds.
use spectra_host::syslimits::usage;
use tear_pbt::prelude::*;

#[tear_pbt::test]
fn usage_thresholds() {
    property(gens::tuple((gens::i64_range(0..=1_000_000), gens::i64_range(-2..=1_000_000))), |cx, (current, limit)| {
        let u = usage(current, limit);
        prop_assert_eq!((u.current, u.limit), (current, limit));
        if limit <= 0 {
            prop_assert!(u.pct == 0.0 && !u.warn && !u.critical);
            return;
        }
        let pct = current as f64 / limit as f64 * 100.0;
        prop_assert_eq!(u.pct, pct);
        prop_assert_eq!(u.warn, pct > 80.0);
        prop_assert_eq!(u.critical, pct > 95.0);
        prop_assert!(!u.critical || u.warn, "critical implies warn");
        cx.collect(if u.critical {
            "critical"
        } else if u.warn {
            "warn"
        } else {
            "ok"
        });
    })
    .check();
}

/// More usage never lowers the alarm.
#[tear_pbt::test]
fn usage_is_monotonic_in_current() {
    property(
        gens::tuple((gens::i64_range(0..=100_000), gens::i64_range(0..=100_000), gens::i64_range(1..=100_000))),
        |_cx, (a, b, limit)| {
            let (lo, hi) = (a.min(b), a.max(b));
            let (l, h) = (usage(lo, limit), usage(hi, limit));
            prop_assert!(l.pct <= h.pct && (!l.warn || h.warn) && (!l.critical || h.critical));
        },
    )
    .check();
}

/// Huge counts must not overflow or produce NaN.
#[tear_pbt::test]
fn usage_is_finite_at_the_extremes() {
    property(gens::tuple((gens::i64_range(i64::MIN..=i64::MAX), gens::i64_range(i64::MIN..=i64::MAX))), |_cx, (c, l)| {
        let u = usage(c, l);
        prop_assert!(u.pct.is_finite());
    })
    .check();
}

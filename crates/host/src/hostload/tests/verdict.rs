use super::super::verdict::*;

const GB: u64 = 1 << 30;

fn reading(load1: f64, cpus: i64, avail: u64, known: bool) -> Reading {
    Reading { load1, cpus, avail_bytes: avail, mem_known: known }
}

// Go: TestDecide.
#[test]
fn decide_applies_backoff_then_hold_then_admit() {
    let th = Thresholds { max_load_per_cpu: 1.5, min_free_gb: 8.0, backoff_free_gb: 4.0 };
    let cases = [
        ("admit", reading(3.0, 8, 20 * GB, true), Verdict::Admit, "20.0 GiB"),
        ("load exactly at limit holds", reading(12.0, 8, 20 * GB, true), Verdict::Hold, "12.00"),
        ("load just under limit admits", reading(11.99, 8, 20 * GB, true), Verdict::Admit, ""),
        ("memory exactly at min passes", reading(1.0, 8, 8 * GB, true), Verdict::Admit, ""),
        ("memory below min holds", reading(1.0, 8, 8 * GB - (1 << 20), true), Verdict::Hold, "minimum 8.0"),
        ("memory exactly at backoff holds not backoff", reading(1.0, 8, 4 * GB, true), Verdict::Hold, "4.0 GiB is below the minimum"),
        ("memory below backoff", reading(1.0, 8, 3 * GB, true), Verdict::Backoff, "backoff threshold 4.0"),
        ("backoff beats hold", reading(99.0, 8, GB, true), Verdict::Backoff, "1.0 GiB"),
        ("unknown memory fails closed", reading(1.0, 8, 0, false), Verdict::Hold, "could not be read"),
        ("unknown memory still holds on load", reading(50.0, 8, 0, false), Verdict::Hold, "50.00"),
        ("zero cpus treated as one", reading(1.5, 0, 20 * GB, true), Verdict::Hold, "1 CPUs"),
    ];
    for (name, r, want, has) in cases {
        let d = decide(&r, &th);
        assert_eq!(d.verdict, want, "{name}: {}", d.reason);
        assert!(d.reason.contains(has), "{name}: reason {:?} lacks {has:?}", d.reason);
    }
    assert_eq!((Verdict::Hold.exit_code(), Verdict::Backoff.exit_code(), Verdict::Admit.exit_code()), (3, 4, 0));
}

// Go: TestDecideRoundsLimit.
#[test]
fn decide_rounds_the_limit() {
    // 1.1 x 3 is 3.3000000000000003 in f64; a load of 3.30 must still hold.
    let th = Thresholds { max_load_per_cpu: 1.1, min_free_gb: 1.0, backoff_free_gb: 0.0 };
    let d = decide(&reading(3.30, 3, 10 * GB, true), &th);
    assert_eq!((d.verdict, d.load_limit), (Verdict::Hold, 3.3));
    assert_eq!(decide(&reading(3.29, 3, 10 * GB, true), &th).verdict, Verdict::Admit);
}

// Go's `%.2g`, as the hold reason prints the per-CPU limit.
#[test]
fn fmt_g_matches_go() {
    for (v, want) in [
        (1.5, "1.5"),
        (2.0, "2"),
        (0.25, "0.25"),
        (10.0, "10"),
        (100.0, "1e+02"),
        (123.0, "1.2e+02"),
        (0.0001, "0.0001"),
        (0.00001, "1e-05"),
        (0.0, "0"),
        (1.0 / 3.0, "0.33"),
        (99.5, "1e+02"),
        (9.96, "10"),
        (-1.5, "-1.5"),
        (1e21, "1e+21"),
    ] {
        assert_eq!(fmt_g(v, 2), want, "{v}");
    }
    assert_eq!((fmt_g(f64::NAN, 2), fmt_g(f64::INFINITY, 2), fmt_g(f64::NEG_INFINITY, 2)), ("NaN".into(), "+Inf".into(), "-Inf".into()));
    assert_eq!(fmt_g(1.23456, 6), "1.23456");
    assert_eq!(fmt_g(1234567.0, 6), "1.23457e+06");
    assert_eq!((fmt_f(f64::NAN, 2), fmt_f(f64::INFINITY, 1), fmt_f(1.005, 2)), ("NaN".into(), "+Inf".into(), "1.00".into()));
}

#[test]
fn an_infinite_limit_prints_as_go_does() {
    let th = Thresholds { max_load_per_cpu: f64::INFINITY, min_free_gb: 1.0, backoff_free_gb: 0.0 };
    let d = decide(&reading(3.0, 2, 10 * GB, true), &th);
    assert!(d.reason.contains("below the limit +Inf"), "{}", d.reason);
}

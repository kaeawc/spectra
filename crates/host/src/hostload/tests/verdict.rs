use super::super::verdict::*;

const GB: u64 = 1 << 30;

fn reading(load1: f64, cpus: i64, avail: u64, known: bool) -> Reading {
    Reading { load1, cpus, avail_bytes: avail, mem_known: known, ..Reading::default() }
}

// Go: TestDecide.
#[test]
fn decide_applies_backoff_then_hold_then_admit() {
    let th = Thresholds { max_load_per_cpu: 1.5, min_free_gb: 8.0, backoff_free_gb: 4.0, ..Thresholds::default() };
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
    let th = Thresholds { max_load_per_cpu: 1.1, min_free_gb: 1.0, backoff_free_gb: 0.0, ..Thresholds::default() };
    let d = decide(&reading(3.30, 3, 10 * GB, true), &th);
    assert_eq!((d.verdict, d.load_limit), (Verdict::Hold, 3.3));
    assert_eq!(decide(&reading(3.29, 3, 10 * GB, true), &th).verdict, Verdict::Admit);
}

// The disk gate mirrors memory: backoff, hold when unreadable, hold below the minimum, and
// leaves every reason unchanged when no disk threshold is set.
#[test]
fn the_disk_gate_orders_like_memory_and_names_the_path() {
    let th =
        Thresholds { max_load_per_cpu: 1.5, min_free_gb: 8.0, backoff_free_gb: 4.0, min_free_disk_gb: 10.0, backoff_free_disk_gb: 2.0 };
    let disk = |bytes, known| Reading {
        load1: 1.0,
        cpus: 8,
        avail_bytes: 20 * GB,
        mem_known: true,
        disk_bytes: bytes,
        disk_known: known,
        disk_path: "/w".into(),
        ..Reading::default()
    };
    let d = decide(&disk(5 * GB, true), &th);
    assert_eq!((d.verdict, d.disk), (Verdict::Hold, true));
    assert_eq!(d.reason, "free disk space 5.0 GiB on /w is below the minimum 10.0 GiB");
    let d = decide(&disk(GB, true), &th);
    assert_eq!((d.verdict, d.disk), (Verdict::Backoff, true));
    assert_eq!(d.reason, "free disk space 1.0 GiB on /w is below the backoff threshold 2.0 GiB");
    let d = decide(&disk(0, false), &th);
    assert_eq!((d.verdict, d.disk), (Verdict::Hold, true));
    assert_eq!(d.reason, "free disk space on /w could not be read");
    let d = decide(&disk(20 * GB, true), &th);
    assert_eq!((d.verdict, d.disk), (Verdict::Admit, false));
    assert_eq!(
        d.reason,
        "1-minute load 1.00 is below the limit 12.00 and available memory 20.0 GiB is at least 8.0 GiB and free disk space 20.0 GiB on /w is at least 10.0 GiB"
    );
    // Memory backoff wins over disk backoff.
    let mut r = disk(GB, true);
    r.avail_bytes = GB;
    let d = decide(&r, &th);
    assert_eq!((d.verdict, d.disk), (Verdict::Backoff, false));
    assert!(d.reason.starts_with("available memory 1.0 GiB"), "{}", d.reason);
    // A disk hold comes after the load hold, so the load hold decides.
    let mut r = disk(5 * GB, true);
    r.load1 = 99.0;
    let d = decide(&r, &th);
    assert_eq!((d.verdict, d.disk), (Verdict::Hold, false));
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
    let th = Thresholds { max_load_per_cpu: f64::INFINITY, min_free_gb: 1.0, backoff_free_gb: 0.0, ..Thresholds::default() };
    let d = decide(&reading(3.0, 2, 10 * GB, true), &th);
    assert!(d.reason.contains("below the limit +Inf"), "{}", d.reason);
}

// #1021: a cgroup's available memory tighter than the host's decides the verdict, and the reason
// says so.
#[test]
fn a_tighter_cgroup_memory_binds_the_verdict() {
    let th = Thresholds { max_load_per_cpu: 1.5, min_free_gb: 8.0, backoff_free_gb: 4.0, ..Thresholds::default() };
    let host = reading(1.0, 8, 64 * GB, true);
    let before = decide(&host, &th);
    assert_eq!(before.verdict, Verdict::Admit, "{}", before.reason);

    let mut r = host.clone();
    r.bound_by(Some(512 << 20));
    let d = decide(&r, &th);
    assert_eq!(d.verdict, Verdict::Backoff, "{}", d.reason);
    assert_eq!(d.reason, "cgroup available memory 0.5 GiB is below the backoff threshold 4.0 GiB");

    let mut r = reading(0.5, 8, 16 * GB, true);
    r.bound_by(Some(10 * GB));
    let d = decide(&r, &th);
    assert_eq!((d.verdict, d.load_limit), (Verdict::Admit, 12.0));
    assert_eq!(d.reason, "1-minute load 0.50 is below the limit 12.00 and cgroup available memory 10.0 GiB is at least 8.0 GiB");
}

// The load limit stays host-wide: load1 is /proc/loadavg, which counts every cgroup's tasks, so an
// idle container with a 2-CPU quota on a busy 32-core host must not HOLD on the host's load.
#[test]
fn a_cpu_quota_does_not_scale_the_load_limit() {
    let th = Thresholds { max_load_per_cpu: 1.5, min_free_gb: 8.0, backoff_free_gb: 4.0, ..Thresholds::default() };
    let mut r = reading(20.0, 32, 64 * GB, true);
    r.bound_by(Some(16 * GB));
    let d = decide(&r, &th);
    assert_eq!((d.verdict, d.load_limit), (Verdict::Admit, 48.0), "{}", d.reason);
}

// A cgroup no tighter than the host, no cgroup (macOS, unlimited Linux), or unknown memory leaves
// the decision exactly as before.
#[test]
fn a_loose_or_absent_cgroup_changes_nothing() {
    let th = Thresholds { max_load_per_cpu: 1.5, min_free_gb: 8.0, backoff_free_gb: 4.0, ..Thresholds::default() };
    for (host, avail) in [
        (reading(3.0, 8, 20 * GB, true), None),
        (reading(3.0, 8, 20 * GB, true), Some(20 * GB)),
        (reading(3.0, 8, 20 * GB, true), Some(40 * GB)),
        (reading(1.0, 8, 0, false), Some(GB)),
        (reading(12.0, 8, 3 * GB, true), None),
    ] {
        let mut r = host.clone();
        r.bound_by(avail);
        assert_eq!(r, host, "{avail:?}");
        assert_eq!(decide(&r, &th), decide(&host, &th));
    }
}

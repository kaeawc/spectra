use super::*;
use crate::testfs::MapFs;

fn stat(cpu: &str) -> MapFs {
    let text = format!("cpu  {cpu}\ncpu0 1 1 1 1 1 1 1 1 0 0\nintr 0\nbtime 1600000000\n");
    MapFs::new([("/proc/stat", text.as_str())])
}

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}

#[test]
fn parses_the_aggregate_line_only() {
    let t = parse_proc_stat("cpu0 9 9 9 9\ncpu  10 2 30 400 5 6 7 8 0 0\n").expect("a reading");
    let want = Ticks { user: 10, nice: 2, system: 30, idle: 400, iowait: 5, irq: 6, softirq: 7, steal: 8 };
    assert_eq!(t, want);
    let old = parse_proc_stat("cpu 1 2 3 4\n").expect("a reading");
    assert_eq!((old.idle, old.steal), (4, 0), "missing columns read as zero");
    assert_eq!(parse_proc_stat("cpu0 1 2 3 4\n"), None);
    assert_eq!(parse_proc_stat("cpu x 2 3 4\n"), None);
}

#[test]
fn splits_the_window_between_two_samples() {
    let mut s = Sampler::default();
    assert_eq!(s.sample(Kind::Linux, &stat("100 0 100 800 0 0 0 0 0 0")), None, "the first sample only baselines");
    // Over the window: user 30 + nice 10, system 20 + irq 5 + softirq 3 + steal 2, idle 100 + iowait 30.
    let c = s.sample(Kind::Linux, &stat("130 10 120 900 30 5 3 2 0 0")).expect("a reading");
    assert!(close(c.user, 40.0 / 200.0), "{c:?}");
    assert!(close(c.system, 30.0 / 200.0), "{c:?}");
    assert!(close(c.idle, 130.0 / 200.0), "{c:?}");
    assert!(close(c.iowait, 30.0 / 200.0), "{c:?}");
    assert!(close(c.busy(), 70.0 / 200.0), "{c:?}");
}

#[test]
fn a_counter_reset_skips_one_window_then_measures_from_the_new_sample() {
    let mut s = Sampler::default();
    s.sample(Kind::Linux, &stat("1000 0 1000 8000 0 0 0 0"));
    assert_eq!(s.sample(Kind::Linux, &stat("10 0 10 80 0 0 0 0")), None, "counters went backwards");
    let c = s.sample(Kind::Linux, &stat("60 0 10 130 0 0 0 0")).expect("a reading");
    assert!(close(c.user, 0.5) && close(c.idle, 0.5), "{c:?}");
}

#[test]
fn a_fully_busy_window_has_no_negative_idle() {
    // Counterexamples from a property test: user + system rounded to just under 1.
    for (nice, steal) in [(6114, 176_996), (19106, 142_408)] {
        let cur = Ticks { nice, steal, ..Ticks::default() };
        let c = between(&Ticks::default(), &cur).expect("a reading");
        for share in [c.user, c.system, c.idle, c.iowait, c.busy()] {
            assert!((0.0..=1.0).contains(&share), "{c:?}");
        }
        assert_eq!(c.idle, 0.0, "{c:?}");
        assert_eq!(c.busy(), 1.0, "{c:?}");
        assert!(close(c.user + c.system + c.idle, 1.0), "{c:?}");
    }
}

#[test]
fn no_time_passed_reads_nothing() {
    let t = Ticks { user: 5, idle: 5, ..Ticks::default() };
    assert_eq!(between(&t, &t), None);
}

#[test]
fn a_failed_read_drops_the_baseline() {
    let mut s = Sampler::default();
    s.sample(Kind::Linux, &stat("1 0 1 8 0 0 0 0"));
    assert_eq!(s.sample(Kind::Linux, &MapFs::default()), None);
    assert_eq!(s.sample(Kind::Linux, &stat("2 0 2 16 0 0 0 0")), None, "no baseline after the failed read");
}

#[test]
fn darwin_has_no_backend_yet() {
    let mut s = Sampler::default();
    let fs = stat("1 0 1 8 0 0 0 0");
    assert_eq!(read(Kind::Darwin, &fs), None);
    assert_eq!(s.sample(Kind::Darwin, &fs), None);
    assert_eq!(s.sample(Kind::Darwin, &fs), None);
}

#[test]
fn mach_ticks_map_user_system_idle_nice() {
    let t = from_mach([10, 20, 30, 4]);
    assert_eq!(t, Ticks { user: 10, system: 20, idle: 30, nice: 4, ..Ticks::default() });
    let mut s = Sampler::default();
    assert_eq!(s.observe(Some(t)), None, "the first sample only baselines");
    // Over the window: user 20 + nice 10, system 10, idle 60.
    let c = s.observe(Some(from_mach([30, 30, 90, 14]))).expect("a reading");
    assert!(close(c.user, 0.3) && close(c.system, 0.1) && close(c.idle, 0.6), "{c:?}");
    assert_eq!(c.iowait, 0.0);
}

#[test]
fn a_wrapped_mach_counter_skips_one_window() {
    let mut s = Sampler::default();
    s.observe(Some(from_mach([u32::MAX - 5, 0, 100, 0])));
    assert_eq!(s.observe(Some(from_mach([5, 0, 110, 0]))), None, "user wrapped past u32::MAX");
    let c = s.observe(Some(from_mach([15, 0, 120, 0]))).expect("a reading");
    assert!(close(c.busy(), 0.5), "{c:?}");
    assert_eq!(s.observe(None), None, "a failed read");
    assert_eq!(s.observe(Some(from_mach([25, 0, 130, 0]))), None, "and the next read baselines again");
}

#[test]
fn read_has_no_darwin_backend_of_its_own() {
    assert_eq!(read(Kind::Darwin, &stat("1 1 1 1 0 0 0 0")), None);
}

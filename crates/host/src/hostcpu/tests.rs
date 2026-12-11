use super::*;
use crate::testfs::MapFs;

fn stat(cpu: &str) -> MapFs {
    let text = format!("{cpu}\ncpu0 1 2 3 4 5 6 7 8 0 0\nintr 12345\nbtime 1600000000\n");
    MapFs::new([("/proc/stat", text.as_str())])
}

const BASE: &str = "cpu  1000 100 500 8000 200 50 50 100 30 0";

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}

#[test]
fn parses_the_aggregate_line_only() {
    let t = parse_proc_stat("cpu0 9 9 9 9\ncpu  1 2 3 4 5 6 7 8 9 10\n").expect("a reading");
    assert_eq!(t, Ticks { user: 1, nice: 2, system: 3, idle: 4, iowait: 5, irq: 6, softirq: 7, steal: 8 });
}

#[test]
fn an_old_kernel_without_steal_reads_it_as_zero() {
    let t = parse_proc_stat("cpu 1 2 3 4 5 6 7\n").expect("a reading");
    assert_eq!((t.softirq, t.steal), (7, 0));
}

#[test]
fn rejects_a_short_or_garbled_line() {
    assert_eq!(parse_proc_stat("cpu 1 2 3\n"), None);
    assert_eq!(parse_proc_stat("cpu 1 2 x 4\n"), None);
    assert_eq!(parse_proc_stat("intr 1\n"), None);
}

#[test]
fn tick_deltas_split_busy_and_idle() {
    let mut s = Sampler::new(Kind::Linux);
    assert_eq!(s.sample(&stat(BASE)), None, "the first reading is only a baseline");
    // +300 user, +100 nice, +150 system, +300 idle, +100 iowait, +25 irq, +15 softirq, +10 steal,
    // and guest time, which user already holds: 1000 ticks in all.
    let u = s.sample(&stat("cpu  1300 200 650 8300 300 75 65 110 90 0")).expect("a reading");
    assert!(close(u.user, 0.4), "user and nice: {u:?}");
    assert!(close(u.system, 0.2), "system, irq, softirq and steal: {u:?}");
    assert!(close(u.idle, 0.4), "idle and iowait: {u:?}");
    assert!(close(u.iowait, 0.1), "{u:?}");
    assert!(close(u.busy(), 0.6), "{u:?}");
}

#[test]
fn a_counter_reset_yields_nothing_then_rebases() {
    let mut s = Sampler::new(Kind::Linux);
    s.sample(&stat(BASE));
    assert_eq!(s.sample(&stat("cpu  10 0 5 80 0 0 0 0 0 0")), None, "counters went backwards");
    let u = s.sample(&stat("cpu  20 0 5 170 0 0 0 0 0 0")).expect("a reading");
    assert!(close(u.user, 0.1) && close(u.idle, 0.9), "{u:?}");
}

#[test]
fn no_time_passed_is_no_reading() {
    let t = parse_proc_stat(BASE).expect("a reading");
    assert_eq!(between(&t, &t), None);
}

#[test]
fn a_missing_proc_stat_is_no_reading() {
    let mut s = Sampler::new(Kind::Linux);
    let empty = MapFs::new([]);
    assert_eq!(s.sample(&empty), None);
    assert_eq!(s.sample(&stat(BASE)), None);
}

#[test]
fn darwin_has_no_backend_yet() {
    let mut s = Sampler::new(Kind::Darwin);
    assert_eq!(read(&stat(BASE), Kind::Darwin), None);
    s.sample(&stat(BASE));
    assert_eq!(s.sample(&stat("cpu  2000 100 500 8000 200 50 50 100 30 0")), None);
}

/// Two `/proc/stat` readings 1000 ticks apart with `idle` of them idle (`iowait` of those with
/// I/O outstanding) and the rest user time.
fn usage(idle: u64, iowait: u64) -> Usage {
    let mut s = Sampler::new(Kind::Linux);
    s.sample(&stat("cpu  0 0 0 0 0 0 0 0 0 0"));
    s.sample(&stat(&format!("cpu  {} 0 0 {} {iowait} 0 0 0 0 0", 1000 - idle, idle - iowait))).expect("a reading")
}

#[test]
fn high_load_with_high_idle_is_waiting_in_the_kernel() {
    let u = usage(700, 500);
    assert_eq!(load_meaning(3.1, Some(&u)), LoadMeaning::Waiting);
}

#[test]
fn high_load_with_low_idle_is_starved() {
    let u = usage(20, 0);
    assert_eq!(load_meaning(3.1, Some(&u)), LoadMeaning::Starved);
}

#[test]
fn otherwise_the_load_is_plain() {
    assert_eq!(load_meaning(0.6, Some(&usage(20, 0))), LoadMeaning::Plain, "low load, busy CPU");
    assert_eq!(load_meaning(0.6, Some(&usage(700, 0))), LoadMeaning::Plain);
    assert_eq!(load_meaning(1.5, Some(&usage(100, 0))), LoadMeaning::Plain, "between the bands");
    assert_eq!(load_meaning(3.1, None), LoadMeaning::Plain, "no idle reading");
}

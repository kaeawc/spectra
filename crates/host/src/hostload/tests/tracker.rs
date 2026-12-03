use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use spectra_base::clock::{Clock, FakeClock, FakeSleeper, SystemClock, SystemSleeper};
use spectra_base::hostos::Kind;

use super::super::tracker::*;
use super::sample::{SharedFs, stat_line};

fn at(secs: i64) -> Timestamp {
    Timestamp::from_second(secs).expect("time")
}

/// A tracker that reads only on `record`, over the files of `fs` and the fake `clock`.
pub(super) fn tracker_for(fs: &Arc<SharedFs>, clock: &Arc<FakeClock>) -> Arc<Tracker> {
    tracker_on(Kind::Linux, fs, clock)
}

fn tracker_on(os: Kind, fs: &Arc<SharedFs>, clock: &Arc<FakeClock>) -> Arc<Tracker> {
    let mut t = Tracker::new(os, Arc::clone(fs) as _, Arc::clone(clock) as _, Arc::new(FakeSleeper::new()));
    t.no_loop = true;
    Arc::new(t)
}

fn proc_fs() -> Arc<SharedFs> {
    let fs = Arc::new(SharedFs::default());
    fs.set("/proc/1/stat", stat_line(1, 1, 1));
    fs.set("/proc/2/stat", stat_line(2, 2, 2));
    fs.set("/proc/self/stat", "not a pid\n".to_string());
    fs.set("/proc/meminfo", "MemAvailable: 1 kB\n".to_string());
    fs
}

// Go: TestTrackerBaselineAge.
#[test]
fn baseline_age_picks_the_newest_reading_old_enough_and_not_too_stale() {
    let fs = proc_fs();
    let clock = Arc::new(FakeClock::new(at(1000)));
    let t = tracker_for(&fs, &clock);
    t.record(); // t=1000
    clock.advance(Duration::from_secs(1));
    t.record(); // t=1001
    clock.advance(Duration::from_millis(300));

    assert!(t.baseline(Duration::from_secs(5)).is_none(), "no reading is 5s old, want none");
    let b = t.baseline(Duration::from_secs(1)).expect("the 1.3s-old reading");
    assert_eq!(b.at, at(1000));
    let b = t.baseline(Duration::from_millis(200)).expect("the newest reading old enough");
    assert_eq!(b.at, at(1001));
    clock.advance(Duration::from_secs(60));
    assert!(t.baseline(Duration::from_secs(1)).is_none(), "readings a minute old are too stale for a 1s window");
    assert_eq!(t.held_pids(0), [1, 2], "only numeric /proc entries");
}

// Go: TestTrackerRecordDropsOldReadings.
#[test]
fn record_drops_readings_older_than_keep() {
    let fs = Arc::new(SharedFs::default());
    let clock = Arc::new(FakeClock::new(at(1000)));
    let mut t = Tracker::new(Kind::Linux, Arc::clone(&fs) as _, Arc::clone(&clock) as _, Arc::new(FakeSleeper::new()));
    t.no_loop = true;
    t.keep = Duration::from_secs(3);
    for _ in 0..10 {
        t.record();
        clock.advance(Duration::from_secs(1));
    }
    assert_eq!(t.held(), 4, "readings within keep");
}

// Go: TestTrackerOffLinux.
#[test]
fn the_tracker_does_nothing_off_linux() {
    let fs = proc_fs();
    let clock = Arc::new(FakeClock::new(at(1000)));
    let t = tracker_on(Kind::Darwin, &fs, &clock);
    t.record();
    clock.advance(Duration::from_secs(1));
    assert!(t.baseline(Duration::from_millis(500)).is_none(), "tracker answered on macOS");
}

// Go: TestTrackerLoopStopsWhenUnused.
#[test]
#[allow(clippy::disallowed_methods)] // a real clock and real threads: the loop is what is under test
fn the_reading_loop_stops_when_unused() {
    let fs = Arc::new(SharedFs::default());
    let mut t = Tracker::new(Kind::Linux, fs, Arc::new(SystemClock), Arc::new(SystemSleeper));
    t.interval = Duration::from_millis(5);
    t.idle = Duration::from_millis(20);
    let t = Arc::new(t);
    t.baseline(Duration::from_secs(1));
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if !t.running() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("reading loop still running long after its last use");
}

#[test]
fn a_real_clock_reads_now() {
    assert!(SystemClock.now() > at(1_700_000_000));
}

// #1093 review: a watched cgroup's cpu.stat is taken with every reading, so the baseline carries
// the first reading of the cgroup CPU check's window.
#[test]
fn record_takes_the_cpu_stat_of_watched_cgroups() {
    let fs = proc_fs();
    fs.set("/sys/fs/cgroup/job.scope/cpu.stat", "usage_usec 7\nnr_periods 3\nnr_throttled 1\n".to_string());
    let clock = Arc::new(FakeClock::new(at(1000)));
    let t = tracker_for(&fs, &clock);
    t.record();
    t.watch_cgroup_cpu("/sys/fs/cgroup/job.scope");
    t.watch_cgroup_cpu("/sys/fs/cgroup/missing.scope");
    clock.advance(Duration::from_secs(1));
    t.record(); // t=1001
    clock.advance(Duration::from_secs(1));
    let b = t.baseline(Duration::from_secs(1)).expect("the 1s-old reading");
    assert_eq!(b.at, at(1001));
    let want = super::super::cgroupcpu::CpuStatReading {
        stat: super::super::cgroupcpu::CpuStat { usage_usec: 7, nr_periods: Some(3), nr_throttled: Some(1) },
        at: at(1001),
    };
    assert_eq!(b.cgroup_cpu.into_iter().collect::<Vec<_>>(), [("/sys/fs/cgroup/job.scope".to_string(), want)]);
    let first = t.baseline(Duration::from_secs(2)).expect("the 2s-old reading");
    assert!(first.cgroup_cpu.is_empty(), "taken before the watch");
}

// #1096: watched cgroups are capped at 64 and the least recently watched is evicted, so a fresh
// cgroup is never refused; re-watching refreshes recency.
#[test]
fn watching_past_the_cap_evicts_the_least_recently_watched() {
    let fs = proc_fs();
    let clock = Arc::new(FakeClock::new(at(1000)));
    let t = tracker_for(&fs, &clock);
    let dir = |i: usize| format!("/sys/fs/cgroup/c{i}.scope");
    for i in 0..64 {
        fs.set(&format!("{}/cpu.stat", dir(i)), "usage_usec 1\n".to_string());
        t.watch_cgroup_cpu(&dir(i));
    }
    fs.set(&format!("{}/cpu.stat", dir(64)), "usage_usec 1\n".to_string());
    t.watch_cgroup_cpu(&dir(0)); // refreshed: c1 is now the oldest
    t.watch_cgroup_cpu(&dir(64));
    t.record();
    clock.advance(Duration::from_secs(1));
    let b = t.baseline(Duration::from_secs(1)).expect("baseline");
    assert_eq!(b.cgroup_cpu.len(), 64);
    assert!(b.cgroup_cpu.contains_key(&dir(64)), "the new cgroup is watched");
    assert!(b.cgroup_cpu.contains_key(&dir(0)), "a refreshed one stays");
    assert!(!b.cgroup_cpu.contains_key(&dir(1)), "the least recently watched goes");
}

//! The service's sustained-CPU probe (Go's `sustained_service_test.go`, `sustained_probe_test.go`,
//! `sustained_probefail_test.go`, `sustained_restart_test.go` and
//! `sustained_restartdetail_test.go`).

#![allow(clippy::disallowed_methods)] // real temp files for sample(1) reports, and waits

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use spectra_base::clock::FakeClock;
use spectra_base::hostos::Kind;
use spectra_base::idgen::Sequence;
use spectra_base::logger::{Capture, Level};
use spectra_base::proc::CancelToken;

use super::common::{FnFs, ProcFnFs, ScriptRunner, SequenceCollector, TestStore, script_host, stat_line, test_db, wait_for};
use crate::hostwatch::{Alert, Config, Event, ProcObs, Sample, Service, ServiceOptions, SustainedFinding, sustained_detail};

const MINUTE_NS: i64 = 60_000_000_000;

fn t0() -> Timestamp {
    "2026-01-01T12:00:00Z".parse().expect("timestamp")
}

fn minutes(m: i64) -> Timestamp {
    t0().checked_add(SignedDuration::from_nanos(m * MINUTE_NS)).expect("in range")
}

fn started() -> Timestamp {
    minutes(-300)
}

fn fmt_etime(ns: i64) -> String {
    let s = ns / 1_000_000_000;
    format!("{}-{:02}:{:02}:{:02}", s / 86400, s / 3600 % 24, s / 60 % 60, s % 60)
}

fn since(now: &AtomicI64, start: Timestamp) -> i64 {
    super::super::elapsed_nanos(minutes(0).checked_add(SignedDuration::from_nanos(now.load(Ordering::SeqCst))).expect("in range"), start)
}

/// A `ps` listing of one `diagnosticd` aged by `now` (minutes after T0 in nanoseconds), CPU
/// from `cpu` and alive while `alive`.
struct Script {
    now: Arc<AtomicI64>,
    cpu: Arc<Mutex<f64>>,
    alive: Arc<AtomicBool>,
    runner: Arc<ScriptRunner>,
}

fn script(sample_out: &str) -> Script {
    let now = Arc::new(AtomicI64::new(0));
    let cpu = Arc::new(Mutex::new(90.0));
    let alive = Arc::new(AtomicBool::new(true));
    let (n, c, a) = (Arc::clone(&now), Arc::clone(&cpu), Arc::clone(&alive));
    let runner = ScriptRunner::new(move || {
        if !a.load(Ordering::SeqCst) {
            return "1 0 0.0 9-00:00:00 /sbin/launchd\n".to_string();
        }
        format!("412 1 {:.1} {} /usr/libexec/diagnosticd\n", *c.lock().expect("lock"), fmt_etime(since(&n, started())))
    });
    *runner.sample_out.lock().expect("lock") = sample_out.to_string();
    Script { now, cpu, alive, runner }
}

impl Script {
    fn set_now(&self, m: i64) -> Timestamp {
        self.now.store(m * MINUTE_NS, Ordering::SeqCst);
        minutes(m)
    }
}

fn darwin_service(runner: Arc<ScriptRunner>, store: Arc<TestStore>) -> Arc<Service> {
    Service::new(ServiceOptions {
        store: Some(store),
        host: Some(script_host(Kind::Darwin, runner, Arc::new(FnFs(Box::new(|_| Err(std::io::ErrorKind::NotFound.into())))))),
        ids: Some(Arc::new(Sequence::new("a"))),
        collector: Some(Arc::new(SequenceCollector::new(Vec::new()))),
        ..ServiceOptions::default()
    })
}

fn firing(svc: &Service) -> Vec<Alert> {
    svc.alerts("firing", 10).expect("alerts")
}

fn tick(svc: &Service, at: Timestamp) {
    svc.tick_sustained(&CancelToken::new(), at);
}

// Go: TestServiceSustainedAlertEndToEnd.
#[test]
fn the_service_fires_renders_and_resolves_a_sustained_alert() {
    let (db, _dir) = test_db();
    let mut cfg = Config::default();
    cfg.sustained.allowlist = vec!["backupd".to_string()];
    let s = script("Sort by top of stack, same collapsing path:\n  __ulock_wait 1000\n\n");
    // The scripted `ps` also lists a busy, allowlisted `backupd`.
    let (n, c) = (Arc::clone(&s.now), Arc::clone(&s.cpu));
    let runner = ScriptRunner::new(move || {
        let age = fmt_etime(since(&n, started()));
        format!(
            "1 0 0.0 9-00:00:00 /sbin/launchd\n412 1 {:.1} {age} /usr/libexec/diagnosticd\n600 1 99.0 01:00:00 /usr/bin/backupd\n",
            *c.lock().expect("lock")
        )
    });
    *runner.sample_out.lock().expect("lock") = "Sort by top of stack, same collapsing path:\n  __ulock_wait 1000\n\n".to_string();
    let svc = Service::new(ServiceOptions {
        store: Some(TestStore::new(db)),
        config: Some(cfg),
        host: Some(script_host(Kind::Darwin, runner.clone(), Arc::new(FnFs(Box::new(|_| Err(std::io::ErrorKind::NotFound.into())))))),
        ids: Some(Arc::new(Sequence::new("a"))),
        collector: Some(Arc::new(SequenceCollector::new(Vec::new()))),
        ..ServiceOptions::default()
    });
    for m in 0..=20 {
        tick(&svc, s.set_now(m));
    }
    let alerts = firing(&svc);
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    let a = &alerts[0];
    for want in [
        "diagnosticd (pid 412)",
        "owner chain: launchd(1) > diagnosticd(412)",
        "log stream",
        "sample top of stack: __ulock_wait 1000",
        "next: sample 412 10",
        "up 5h",
    ] {
        assert!(a.detail.contains(want), "detail lacks {want:?}: {}", a.detail);
    }
    assert!(a.key == "cpu.sustained:diagnosticd:412" && !a.detail.contains("backupd"), "key/allowlist: {a:?}");
    assert_eq!(runner.count("sample"), 1, "sample should run once per alert");
    // Load drops: the alert resolves after the window drains and two clear ticks.
    *s.cpu.lock().expect("lock") = 1.0;
    for m in 21..=40 {
        tick(&svc, s.set_now(m));
    }
    assert!(firing(&svc).is_empty(), "alert did not resolve");
    assert_eq!(svc.alerts("resolved", 10).expect("alerts").len(), 1);
}

// Go: TestSustainedSampleFailureDetailAndBackoff.
#[test]
fn a_failed_sample_says_so_and_is_retried_after_thirty_minutes() {
    let (db, _dir) = test_db();
    let s = script("");
    s.runner.sample_err.store(true, Ordering::SeqCst);
    let svc = darwin_service(s.runner.clone(), TestStore::new(db));
    for m in 0..=50 {
        tick(&svc, s.set_now(m));
    }
    let alerts = firing(&svc);
    assert!(alerts.len() == 1 && alerts[0].detail.contains("sample unavailable (needs root: run `sudo sample 412 10`)"), "{alerts:?}");
    assert_eq!(s.runner.count("sample"), 2, "one initial attempt plus one retry after the 30 minute backoff");
}

// Go: TestSustainedOneSamplePerTick.
#[test]
fn at_most_one_sample_runs_per_tick() {
    let (db, _dir) = test_db();
    let now = Arc::new(AtomicI64::new(0));
    let n = Arc::clone(&now);
    let runner = ScriptRunner::new(move || {
        let age = fmt_etime(since(&n, started()));
        format!("412 1 90.0 {age} /usr/libexec/diagnosticd\n413 1 90.0 {age} /usr/libexec/OSLogService\n")
    });
    *runner.sample_out.lock().expect("lock") = "Sort by top of stack, same collapsing path:\n  spin 1\n\n".to_string();
    let svc = darwin_service(runner.clone(), TestStore::new(db));
    for m in 0..=30 {
        now.store(m * MINUTE_NS, Ordering::SeqCst);
        let before = runner.count("sample");
        tick(&svc, minutes(m));
        assert!(runner.count("sample") - before <= 1, "minute {m} ran {} samples in one tick", runner.count("sample") - before);
    }
    assert_eq!(runner.count("sample"), 2, "expected both findings sampled eventually");
    for a in firing(&svc) {
        assert!(a.detail.contains("sample top of stack: spin 1"), "{} lacks summary: {}", a.key, a.detail);
    }
}

// Go: TestSustainedPersistRefreshEveryFiveMinutes.
#[test]
fn the_stored_row_is_refreshed_every_five_minutes() {
    let (db, _dir) = test_db();
    let s = script("x");
    let store = TestStore::new(db);
    let svc = darwin_service(s.runner.clone(), store.clone());
    let (mut fired, mut base) = (-1_i64, 0);
    for m in 0..=40 {
        tick(&svc, s.set_now(m));
        let upserts = store.alerts.load(Ordering::SeqCst);
        if fired < 0 && upserts > 0 {
            (fired, base) = (m, upserts);
        } else if fired >= 0 && m < fired + 5 {
            assert_eq!(upserts, base, "minute {m} wrote before the refresh interval");
        } else if fired >= 0 && m == fired + 5 {
            assert_eq!(upserts, base + 1, "minute {m}: refresh did not write");
        }
    }
    assert!(fired >= 0, "never fired");
}

// Go: TestSustainedProcessExitResolves.
#[test]
fn an_exited_process_resolves() {
    let (db, _dir) = test_db();
    let s = script("x");
    let svc = darwin_service(s.runner.clone(), TestStore::new(db));
    for m in 0..=20 {
        tick(&svc, s.set_now(m));
    }
    assert_eq!(firing(&svc).len(), 1, "expected a firing alert");
    s.alive.store(false, Ordering::SeqCst);
    for m in 21..=23 {
        tick(&svc, s.set_now(m));
    }
    assert!(firing(&svc).is_empty(), "exited process still firing");
}

// Go: TestSustainedSleepGapKeepsAlertID.
#[test]
fn an_alert_keeps_its_id_across_a_sleep_and_resolves_when_fresh_samples_disprove_it() {
    let (db, _dir) = test_db();
    let s = script("x");
    let svc = darwin_service(s.runner.clone(), TestStore::new(db));
    for m in 0..=20 {
        tick(&svc, s.set_now(m));
    }
    let before = firing(&svc);
    assert_eq!(before.len(), 1, "{before:?}");
    // The host sleeps for two hours, then the daemon is still busy.
    for m in 140..=145 {
        tick(&svc, s.set_now(m));
    }
    let after = firing(&svc);
    assert!(after.len() == 1 && after[0].id == before[0].id, "alert changed across sleep: {before:?} {after:?}");
    *s.cpu.lock().expect("lock") = 1.0;
    for m in 146..=160 {
        tick(&svc, s.set_now(m));
    }
    assert!(firing(&svc).is_empty(), "carried alert never resolved");
}

/// Simulates `/proc` and `ps` for the Linux delta path.
struct LinuxHost {
    now: Arc<AtomicI64>,
    start: Timestamp,
    /// Cumulative utime+stime in clock ticks.
    ticks: Arc<AtomicI64>,
    failing: Arc<AtomicBool>,
}

impl LinuxHost {
    fn new(start: Timestamp, ticks: i64) -> LinuxHost {
        LinuxHost {
            now: Arc::new(AtomicI64::new(0)),
            start,
            ticks: Arc::new(AtomicI64::new(ticks)),
            failing: Arc::new(AtomicBool::new(false)),
        }
    }

    fn lifetime(&self) -> f64 {
        let secs = since(&self.now, self.start) as f64 / 1e9;
        self.ticks.load(Ordering::SeqCst) as f64 / 100.0 / secs * 100.0
    }

    /// `/proc` lists pid 412 throughout; its `stat` read fails while `failing`. Boot was 1000s
    /// before the process started.
    fn fs(&self) -> Arc<ProcFnFs> {
        let (ticks, failing, start) = (Arc::clone(&self.ticks), Arc::clone(&self.failing), self.start);
        Arc::new(ProcFnFs {
            read: Box::new(move |p| match p {
                "/proc/stat" => Ok(format!("cpu  1 2 3\nbtime {}\n", start.as_second() - 1000).into_bytes()),
                "/proc/412/stat" if !failing.load(Ordering::SeqCst) => {
                    Ok(stat_line(412, "diagnosticd", "S", 1, (ticks.load(Ordering::SeqCst), 0), 1000 * 100, 100).into_bytes())
                }
                _ => Err(std::io::Error::other("no such file")),
            }),
            pids: Box::new(|| vec![412]),
        })
    }

    /// Answers only the one-shot thread look: the process list comes from `/proc`.
    fn runner(&self) -> Arc<ScriptRunner> {
        ScriptRunner::new(|| panic!("the Linux probe ran ps for its process list"))
    }

    fn service(&self, db: Arc<TestStore>) -> Arc<Service> {
        Service::new(ServiceOptions {
            store: Some(db),
            host: Some(script_host(Kind::Linux, self.runner(), self.fs())),
            ids: Some(Arc::new(Sequence::new("a"))),
            collector: Some(Arc::new(SequenceCollector::new(Vec::new()))),
            ..ServiceOptions::default()
        })
    }

    fn at(&self, m: i64) -> Timestamp {
        self.now.store(m * MINUTE_NS, Ordering::SeqCst);
        minutes(m)
    }

    /// 90% of one CPU for a minute.
    fn burn(&self) {
        self.ticks.fetch_add(100 * 60 * 90 / 100, Ordering::SeqCst);
    }
}

// Go: TestSustainedLinuxNewlyPinnedOldDaemonFires.
#[test]
fn a_newly_pinned_old_linux_daemon_fires_from_cpu_deltas() {
    // Ten days of near-idle history keep the lifetime average under 1%, which the old %cpu
    // signal would never lift above the threshold.
    let (db, _dir) = test_db();
    let h = LinuxHost::new(minutes(-240 * 60), 100 * 3600);
    let svc = h.service(TestStore::new(db));
    for m in 0..=25 {
        let at = h.at(m);
        if m > 0 {
            h.burn();
        }
        tick(&svc, at);
    }
    let alerts = firing(&svc);
    assert!(alerts.len() == 1 && alerts[0].detail.contains("averaged 90% CPU") && alerts[0].detail.contains("top -H -p 412"), "{alerts:?}");
}

// Go: TestSustainedLinuxIdleAfterBusyResolves.
#[test]
fn an_idle_linux_daemon_resolves_though_its_lifetime_average_stays_high() {
    let (db, _dir) = test_db();
    let h = LinuxHost::new(minutes(-24 * 60), 100 * 86400 * 90 / 100);
    let svc = h.service(TestStore::new(db));
    let mut busy = true;
    for m in 0..=60 {
        let at = h.at(m);
        if busy && m > 0 {
            h.burn();
        }
        if m == 20 {
            assert_eq!(firing(&svc).len(), 1, "expected firing while busy");
            busy = false;
        }
        tick(&svc, at);
    }
    assert!(firing(&svc).is_empty(), "idle daemon still alerting from lifetime average");
    assert!(h.lifetime() >= 50.0, "test premise broken, lifetime avg {}", h.lifetime());
}

// Go: TestSustainedLinuxFirstSightingYieldsNoSample.
#[test]
fn a_first_sighting_has_no_cpu_delta_and_a_new_start_time_is_a_new_process() {
    let h = LinuxHost::new(minutes(-60), 1000);
    let host = script_host(Kind::Linux, h.runner(), h.fs());
    let mut st = super::super::sustained_probe::SustainedState::new_for_test(&host);
    let start = h.start;
    let proc = |started: Timestamp| {
        vec![ProcObs { pid: 412, name: "diagnosticd".into(), cpu_pct: 99.0, started: Some(started), ..ProcObs::default() }]
    };
    assert!(st.cpu_observations(proc(start), t0()).is_empty(), "first sighting produced an observation");
    h.ticks.fetch_add(500, Ordering::SeqCst); // 5s of CPU in 10s
    let at10 = t0().checked_add(SignedDuration::from_secs(10)).expect("in range");
    let got = st.cpu_observations(proc(start), at10);
    assert!(got.len() == 1 && (49.9..=50.1).contains(&got[0].cpu_pct), "delta cpu: {got:?}");
    // The same pid with a new start time is a different process.
    let at20 = t0().checked_add(SignedDuration::from_secs(20)).expect("in range");
    let reused = start.checked_add(SignedDuration::from_secs(3600)).expect("in range");
    assert!(st.cpu_observations(proc(reused), at20).is_empty(), "pid reuse produced an observation");
}

// Go: TestSustainedLinuxTransientStatFailureKeepsAlert.
#[test]
fn a_transient_stat_failure_keeps_a_linux_alert() {
    let (db, _dir) = test_db();
    let h = LinuxHost::new(minutes(-240 * 60), 100 * 3600);
    let svc = h.service(TestStore::new(db));
    let mut id = String::new();
    for m in 0..=30 {
        let at = h.at(m);
        h.burn();
        h.failing.store(m == 22 || m == 23, Ordering::SeqCst);
        tick(&svc, at);
        if m == 21 {
            let a = firing(&svc);
            assert_eq!(a.len(), 1, "expected firing before the failure: {a:?}");
            id = a[0].id.clone();
        }
    }
    let a = firing(&svc);
    assert!(a.len() == 1 && a[0].id == id, "alert lost or refired across stat failure: {a:?} (id {id})");
    assert!(svc.alerts("resolved", 10).expect("alerts").is_empty(), "alert resolved during transient failure");
    // The delta after the failure spans both skipped ticks and stays near 90%.
    assert!(a[0].detail.contains("averaged 90% CPU"), "detail: {}", a[0].detail);
}

// Go: TestReadLinuxCPUHugeCounterDoesNotOverflow.
#[test]
fn a_huge_cpu_counter_neither_overflows_nor_mis_scales() {
    let ticks: i64 = 20_000_000_000; // ~6.3 CPU-years; overflowed when scaled by 1e9 first
    let fs = FnFs(Box::new(move |_| Ok(format!("412 (d) S 1 0 0 0 0 0 0 0 0 0 {} {}", ticks / 2, ticks / 2).into_bytes())));
    let got = super::super::sustained_probe::read_linux_cpu_for_test(&fs, 412).expect("cpu");
    assert!(got == ticks * 10_000_000 && got > 0, "cpu = {got}");
    let h = LinuxHost::new(minutes(-24 * 60), ticks);
    let host = script_host(Kind::Linux, h.runner(), h.fs());
    let mut st = super::super::sustained_probe::SustainedState::new_for_test(&host);
    let procs = vec![ProcObs { pid: 412, name: "d".into(), started: Some(h.start), ..ProcObs::default() }];
    st.cpu_observations(procs.clone(), t0());
    h.ticks.fetch_add(500, Ordering::SeqCst);
    let obs = st.cpu_observations(procs, t0().checked_add(SignedDuration::from_secs(10)).expect("in range"));
    assert!(
        obs.len() == 1 && !obs[0].skip && (49.9..=50.1).contains(&obs[0].cpu_pct),
        "huge counter reset or mis-scaled the delta: {obs:?}"
    );
}

// Go: TestValidateWatchIntervalAndTrackerGap.
#[test]
fn the_sustained_window_widens_for_the_watch_interval() {
    let mut c = Config::default();
    c.sustained.window = spectra_base::gojson::GoDuration(20_000_000_000);
    assert!(c.validate_watch_interval(Duration::from_secs(15)).is_err());
    assert_eq!(c.sustained.window, spectra_base::gojson::GoDuration(4 * MINUTE_NS), "window not widened");
    assert!(c.validate_watch_interval(Duration::from_secs(15)).is_ok(), "valid window rejected");
}

// Go: TestSustainedTickUsesFreshTimestamp.
#[test]
fn the_sustained_tick_uses_its_own_timestamp_not_the_stale_sample_time() {
    let (db, _dir) = test_db();
    let clk = Arc::new(FakeClock::new(t0()));
    let clk2 = Arc::clone(&clk);
    let runner = ScriptRunner::new(move || {
        use spectra_base::clock::Clock;
        format!("412 1 90.0 {} /usr/libexec/diagnosticd\n", fmt_etime(super::super::elapsed_nanos(clk2.now(), started())))
    });
    let samples: Vec<Sample> =
        (0..30).map(|_| Sample { at: spectra_base::gojson::GoTime::utc(t0()), data_free_gb: 100.0, ..Sample::default() }).collect();
    let svc = Service::new(ServiceOptions {
        store: Some(TestStore::new(db)),
        host: Some(script_host(Kind::Darwin, runner, Arc::new(FnFs(Box::new(|_| Err(std::io::ErrorKind::NotFound.into())))))),
        clock: Some(clk.clone()),
        ids: Some(Arc::new(Sequence::new("a"))),
        collector: Some(Arc::new(SequenceCollector::new(samples))),
        ..ServiceOptions::default()
    });
    for _ in 0..22 {
        clk.advance(Duration::from_secs(60));
        svc.tick(&CancelToken::new()).expect("tick");
    }
    assert_eq!(firing(&svc).len(), 1, "stale sample.at discarded the process history");
}

/// A second service over the same store, as after a daemon restart.
fn restarted(first_store: &Arc<TestStore>, runner: Arc<ScriptRunner>) -> Arc<Service> {
    let svc = Service::new(ServiceOptions {
        store: Some(first_store.clone()),
        host: Some(script_host(Kind::Darwin, runner, Arc::new(FnFs(Box::new(|_| Err(std::io::ErrorKind::NotFound.into())))))),
        ids: Some(Arc::new(Sequence::new("b"))),
        collector: Some(Arc::new(SequenceCollector::new(Vec::new()))),
        ..ServiceOptions::default()
    });
    svc.restore_for_test().expect("restore");
    svc
}

// Go: TestSustainedRestoredAlertSurvivesWarmupWhileBusy.
#[test]
fn a_restored_alert_survives_the_warmup_while_the_process_stays_busy() {
    let (db, _dir) = test_db();
    let store = TestStore::new(db);
    let s = script("x");
    let first = darwin_service(s.runner.clone(), store.clone());
    for m in 0..=20 {
        tick(&first, s.set_now(m));
    }
    let before = firing(&first);
    assert_eq!(before.len(), 1, "{before:?}");
    let second = restarted(&store, s.runner.clone());
    for m in 21..=30 {
        tick(&second, s.set_now(m));
    }
    let after = firing(&second);
    assert!(after.len() == 1 && after[0].id == before[0].id, "restored alert changed across restart: {before:?} {after:?}");
    assert_eq!(second.alerts("all", 10).expect("alerts").len(), 1, "duplicate alert after restart");
}

// Go: TestSustainedRestoredAlertResolvesWhenIdleOrGone.
#[test]
fn a_restored_alert_resolves_when_the_process_is_idle_or_gone() {
    for mode in ["idle", "gone"] {
        let (db, _dir) = test_db();
        let store = TestStore::new(db);
        let s = script("x");
        let first = darwin_service(s.runner.clone(), store.clone());
        for m in 0..=20 {
            tick(&first, s.set_now(m));
        }
        let second = restarted(&store, s.runner.clone());
        *s.cpu.lock().expect("lock") = 1.0;
        s.alive.store(mode == "idle", Ordering::SeqCst);
        for m in 21..=(21 + 4 + 3) {
            tick(&second, s.set_now(m));
        }
        assert!(firing(&second).is_empty(), "{mode}: restored alert never resolved");
        assert_eq!(second.alerts("resolved", 10).expect("alerts").len(), 1, "{mode}");
    }
}

// Go: TestSustainedProbeFailureKeepsAlertsAndIDs.
#[test]
fn a_ps_failure_keeps_the_alert_and_its_id() {
    let (db, _dir) = test_db();
    let s = script("x");
    let svc = darwin_service(s.runner.clone(), TestStore::new(db));
    for m in 0..=20 {
        tick(&svc, s.set_now(m));
    }
    let before = firing(&svc);
    assert_eq!(before.len(), 1);
    s.runner.ps_fails.store(true, Ordering::SeqCst);
    for m in 21..=26 {
        tick(&svc, s.set_now(m));
    }
    let got = firing(&svc);
    assert!(got.len() == 1 && got[0].id == before[0].id, "ps failure resolved the alert: {got:?}");
    s.runner.ps_fails.store(false, Ordering::SeqCst);
    for m in 27..=32 {
        tick(&svc, s.set_now(m));
    }
    let got = firing(&svc);
    let all = svc.alerts("all", 10).expect("alerts");
    assert!(got.len() == 1 && got[0].id == before[0].id && all.len() == 1, "alert refired under a new id: firing {got:?} all {all:?}");
}

/// Restores an alert for a process started five hours before T0, restarts the service at
/// minute 21, and ticks three more minutes with `ps` reporting `restarted_start`.
fn restart_after_busy(restarted_start: Timestamp) -> (Arc<Service>, Arc<Service>, Vec<Alert>, super::common::KeepAlive) {
    let (db, dir) = test_db();
    let store = TestStore::new(db);
    let now = Arc::new(AtomicI64::new(0));
    let start = Arc::new(Mutex::new(started()));
    let (n, st) = (Arc::clone(&now), Arc::clone(&start));
    let runner = ScriptRunner::new(move || {
        let s = *st.lock().expect("lock");
        format!("412 1 90.0 {} /usr/libexec/diagnosticd\n", fmt_etime(since(&n, s)))
    });
    let first = darwin_service(runner.clone(), store.clone());
    for m in 0..=20 {
        now.store(m * MINUTE_NS, Ordering::SeqCst);
        tick(&first, minutes(m));
    }
    let orig = firing(&first);
    assert_eq!(orig.len(), 1, "setup: {orig:?}");
    *start.lock().expect("lock") = restarted_start;
    let second = restarted(&store, runner);
    for m in 21..=23 {
        now.store(m * MINUTE_NS, Ordering::SeqCst);
        tick(&second, minutes(m));
    }
    let keep = super::common::KeepAlive(Box::new((dir, store, now)));
    (first, second, orig, keep)
}

// Go: TestSustainedRestoredAlertKeepsOriginalSince.
#[test]
fn a_restored_alert_keeps_its_original_since_time() {
    let (_first, second, orig, _keep) = restart_after_busy(started());
    let got = firing(&second);
    assert!(got.len() == 1 && got[0].id == orig[0].id, "alert not carried: {got:?}");
    let want = format!("since {};", crate::hostwatch::rfc3339_utc(t0()));
    assert!(got[0].detail.contains(&want), "detail lost original since {want:?} (fired_at {}): {}", orig[0].fired_at, got[0].detail);
}

// Go: TestSustainedRestoredAlertNotAdoptedByReusedPID.
#[test]
fn a_reused_pid_with_a_new_start_time_does_not_adopt_a_restored_alert() {
    let (_first, second, _orig, keep) = restart_after_busy(minutes(11));
    for m in 24..=30 {
        tick(&second, minutes(m));
    }
    assert!(firing(&second).is_empty(), "reused pid adopted the old alert");
    drop(keep);
}

// Go: TestSustainedLegacyDetailHasNoIdentity and TestSustainedDetailRoundTripsIdentity.
#[test]
fn the_detail_round_trips_the_process_identity() {
    let parsed = super::super::sustained::parse_restored_ident("diagnosticd (pid 412) averaged 90% CPU for 20m0s; up 5h0m0s; next: x");
    assert!(parsed.since.is_none() && parsed.started.is_none(), "legacy detail parsed: {parsed:?}");
    let f = SustainedFinding {
        pid: 412,
        name: "/usr/libexec/diagnosticd".into(),
        started: Some(minutes(-300)),
        since: minutes(-20),
        duration: 20 * MINUTE_NS,
        avg_cpu: 90.0,
        fraction: 1.0,
    };
    let detail = sustained_detail(&f, t0(), &[], "darwin", "");
    let got = super::super::sustained::parse_restored_ident(&detail);
    assert!(got.since == Some(f.since) && got.started == f.started, "round trip: {got:?}");
    let flagged =
        super::super::sustained::parse_restored_ident(&format!("{detail}{}", super::super::sustained_probe::PROBE_UNAVAILABLE_NOTE));
    assert!(flagged.since == Some(f.since) && flagged.started == f.started, "flagged round trip: {flagged:?}");
}

struct Probe {
    svc: Arc<Service>,
    s: Script,
    log: Arc<Capture>,
    store: Arc<TestStore>,
    _dir: crate::testutil::ShortDir,
}

fn probe() -> Probe {
    let (db, dir) = test_db();
    let store = TestStore::new(db);
    let log = Arc::new(Capture::new(Level::Debug));
    let s = script("x");
    let svc = Service::new(ServiceOptions {
        store: Some(store.clone()),
        host: Some(script_host(Kind::Darwin, s.runner.clone(), Arc::new(FnFs(Box::new(|_| Err(std::io::ErrorKind::NotFound.into())))))),
        ids: Some(Arc::new(Sequence::new("a"))),
        logger: Some(log.clone()),
        collector: Some(Arc::new(SequenceCollector::new(Vec::new()))),
        ..ServiceOptions::default()
    });
    Probe { svc, s, log, store, _dir: dir }
}

impl Probe {
    fn tick(&self, m: i64) {
        tick(&self.svc, self.s.set_now(m));
    }

    fn fail(&self, f: bool) {
        self.s.runner.ps_fails.store(f, Ordering::SeqCst);
    }
}

const FAIL_LIMIT: i64 = 5;

// Go: TestSustainedPersistentProbeFailureIsFlagged.
#[test]
fn a_persistent_probe_failure_is_flagged_on_the_alert_and_cleared_on_recovery() {
    let h = probe();
    for m in 0..=20 {
        h.tick(m);
    }
    let before = firing(&h.svc);
    assert!(before.len() == 1 && !before[0].detail.contains("probe unavailable"), "setup: {before:?}");
    h.fail(true);
    for m in 21..21 + FAIL_LIMIT - 1 {
        h.tick(m);
    }
    assert!(!firing(&h.svc)[0].detail.contains("probe unavailable"), "flagged before {FAIL_LIMIT} consecutive failures");
    assert!(h.log.filter_level(Level::Warn).is_empty(), "warned before the failure limit");
    h.tick(21 + FAIL_LIMIT - 1);
    let got = firing(&h.svc);
    assert!(
        got.len() == 1 && got[0].id == before[0].id && got[0].detail.contains("probe unavailable"),
        "alert not flagged (and kept) after {FAIL_LIMIT} failures: {got:?}"
    );
    assert!(!h.log.filter_level(Level::Warn).is_empty(), "no warning logged at the failure limit");
    let rows = h.store.db.list_alerts("firing", 10).expect("rows");
    assert!(rows.len() == 1 && rows[0].detail.contains("probe unavailable"), "flag not persisted: {rows:?}");
    // Repeated failures must not duplicate the note.
    h.tick(40);
    assert_eq!(firing(&h.svc)[0].detail.matches("probe unavailable").count(), 1, "note duplicated");
    // Recovery clears the note and keeps the id.
    h.fail(false);
    h.tick(41);
    let got = firing(&h.svc);
    assert!(
        got.len() == 1 && got[0].id == before[0].id && !got[0].detail.contains("probe unavailable"),
        "flag not cleared on recovery: {got:?}"
    );
}

// Go: TestSustainedProbeFailureCounterResetsOnSuccess.
#[test]
fn intermittent_probe_failures_are_not_flagged() {
    let h = probe();
    for m in 0..=20 {
        h.tick(m);
    }
    let mut m = 21;
    for _ in 0..3 {
        h.fail(true);
        for _ in 0..FAIL_LIMIT - 1 {
            h.tick(m);
            m += 1;
        }
        h.fail(false);
        h.tick(m);
        m += 1;
    }
    let got = firing(&h.svc);
    assert!(got.len() == 1 && !got[0].detail.contains("probe unavailable"), "intermittent failures flagged: {got:?}");
}

// Go: TestSustainedProbeNoteEmitsUpdatedEvents.
#[test]
fn the_probe_note_reaches_subscribers_when_added_and_when_cleared() {
    let h = probe();
    let (id, mut rx) = h.svc.add_subscriber_for_test(false);
    let details = Arc::new(Mutex::new(Vec::<String>::new()));
    let d2 = Arc::clone(&details);
    let reader = std::thread::spawn(move || {
        while let Some(n) = rx.blocking_recv() {
            if let Some(Event { kind, alert }) = n.event().cloned()
                && kind == "updated"
            {
                d2.lock().expect("lock").push(alert.detail);
            }
        }
    });
    for m in 0..=20 {
        h.tick(m);
    }
    h.fail(true);
    for m in 21..=21 + FAIL_LIMIT {
        h.tick(m);
    }
    assert!(wait_for(Duration::from_secs(2), || !details.lock().expect("lock").is_empty()));
    {
        let got = details.lock().expect("lock").clone();
        assert!(got.len() == 1 && got[0].contains("probe unavailable"), "flag events: {got:?}");
    }
    h.fail(false);
    h.tick(40);
    assert!(wait_for(Duration::from_secs(2), || details.lock().expect("lock").len() >= 2));
    {
        let got = details.lock().expect("lock").clone();
        assert!(got.len() == 2 && !got[1].contains("probe unavailable"), "recovery events: {got:?}");
    }
    let rows = h.store.db.list_alerts("firing", 10).expect("rows");
    assert!(rows.len() == 1 && !rows[0].detail.contains("probe unavailable"), "cleared detail not stored immediately: {rows:?}");
    h.svc.unsubscribe_for_test(id);
    reader.join().expect("reader");
}

// Go: TestSustainedProbeNoteWriteRetried.
#[test]
fn a_failed_write_of_the_flagged_detail_is_retried() {
    let h = probe();
    for m in 0..=20 {
        h.tick(m);
    }
    *h.store.fail_upsert.lock().expect("lock") = Some(("probe unavailable".to_string(), 1));
    h.fail(true);
    for m in 21..=21 + FAIL_LIMIT {
        h.tick(m);
    }
    h.tick(40);
    let rows = h.store.db.list_alerts("firing", 10).expect("rows");
    assert!(rows.len() == 1 && rows[0].detail.contains("probe unavailable"), "flag never persisted after a failed write: {rows:?}");
}

// Go: TestEngineSustainedScopeIsolation.
#[test]
fn the_sustained_scope_is_isolated_from_the_slow_and_spawn_scopes() {
    use crate::hostwatch::{Condition, Engine};
    let mut e = Engine::new(Some(Arc::new(Sequence::new("s"))));
    let now = spectra_base::gojson::GoTime::utc(t0());
    let cond = Condition::new("cpu.sustained:diagnosticd:412", "warn", "t", "d");
    let ev = e.evaluate_sustained(&now, std::slice::from_ref(&cond));
    assert!(ev.len() == 1 && ev[0].kind == "fired", "fire: {ev:?}");
    // Slow and spawn evaluations with no conditions must not resolve it.
    for _ in 0..5 {
        assert!(e.evaluate_slow(&now, &[]).is_empty(), "slow scope resolved a sustained alert");
        assert!(e.evaluate_spawn(&now, &[], None).is_empty(), "spawn scope resolved a sustained alert");
    }
    assert!(e.evaluate_sustained(&now, &[]).is_empty(), "resolved too early");
    let ev = e.evaluate_sustained(&now, &[]);
    assert!(ev.len() == 1 && ev[0].kind == "resolved", "resolve: {ev:?}");
}

// Go: TestParseEtime, TestParseProcObs and TestSampleSummaries.
#[test]
fn ps_output_and_sample_reports_parse_like_go() {
    use super::super::sustained_probe::{parse_etime, parse_proc_obs, summarize_darwin_sample, summarize_linux_threads};
    for (input, want) in [("00:07", 7), ("12:34", 12 * 60 + 34), ("01:02:03", 3600 + 2 * 60 + 3), ("2-03:04:05", 51 * 3600 + 4 * 60 + 5)] {
        assert_eq!(parse_etime(input), Ok(want * 1_000_000_000), "{input}");
    }
    for input in ["", "5", "a:b", "x-01:02", "1:2:3:4", "-1:00"] {
        assert!(parse_etime(input).is_err(), "parse_etime({input:?}) accepted");
    }
    let now = minutes(0);
    let out = b"  1     0   0.0 5-00:00:00 /sbin/launchd\n412 1 87,5 05:00:10 /usr/libexec/diagnosticd\n7 1 1.0 00:05 Some App Helper\nbad line\n";
    let got = parse_proc_obs(out, now);
    assert_eq!(got.len(), 3);
    assert!(got[1].cpu_pct == 87.5 && got[1].name == "/usr/libexec/diagnosticd" && got[2].name == "Some App Helper", "{got:?}");
    assert_eq!(got[1].started, Some(now.checked_sub(SignedDuration::from_secs(5 * 3600 + 10)).expect("in range")));
    let darwin = "Call graph:\n    1000 Thread_1\n\nTotal number in stack\n\nSort by top of stack, same collapsing path:\n        __ulock_wait  (in libsystem_kernel.dylib)        1000\n        mach_msg2_trap  (in libsystem_kernel.dylib)  500\n\nBinary Images:\n";
    let got = summarize_darwin_sample(darwin);
    assert!(
        got.contains("__ulock_wait (in libsystem_kernel.dylib) 1000 | mach_msg2_trap") && !got.contains("Binary"),
        "darwin summary: {got:?}"
    );
    assert_eq!(summarize_darwin_sample("nothing useful"), "");
    let linux = "11 2.0 worker\n12 80.5 hot thread\n13 9.0 io\n14 1.0 idle\n";
    assert_eq!(summarize_linux_threads(linux), "busiest threads: tid 12 hot thread 80% | tid 13 io 9% | tid 11 worker 2%");
}

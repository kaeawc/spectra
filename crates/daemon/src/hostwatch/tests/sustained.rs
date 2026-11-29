//! The sustained-CPU tracker (Go's `sustained_test.go`, `sustained_coverage_test.go` and
//! `sustained_edge_test.go`).

use jiff::{SignedDuration, Timestamp};
use spectra_base::gojson::GoDuration;

use crate::hostwatch::{
    ChainLink, ProcObs, SustainedConfig, SustainedFinding, SustainedTracker, allowed, parent_chain, path_match, sustained_detail,
};

const SECOND: i64 = 1_000_000_000;
const MINUTE: i64 = 60 * SECOND;
const HOUR: i64 = 60 * MINUTE;

fn t0() -> Timestamp {
    "2026-01-01T00:00:00Z".parse().expect("timestamp")
}

fn at_ns(ns: i64) -> Timestamp {
    t0().checked_add(SignedDuration::from_nanos(ns)).expect("in range")
}

/// `min` minutes after T0, as Go's `at(float64)`.
fn at(min: f64) -> Timestamp {
    at_ns((min * MINUTE as f64) as i64)
}

fn obs(pid: i64, name: &str, cpu: f64, started: Timestamp) -> ProcObs {
    ProcObs { pid, ppid: 1, name: name.to_string(), cpu_pct: cpu, started: Some(started), skip: false }
}

fn skip_obs(started: Timestamp) -> ProcObs {
    ProcObs { skip: true, ..obs(10, "d", 0.0, started) }
}

struct Step {
    min: f64,
    cpu: f64,
}

/// Runs steps against one process; a negative CPU means the process is absent.
fn run_steps(tr: &mut SustainedTracker, name: &str, started: Timestamp, steps: &[Step]) -> (Vec<SustainedFinding>, bool) {
    let mut last = Vec::new();
    let mut fired = false;
    for s in steps {
        let procs = if s.cpu >= 0.0 { vec![obs(10, name, s.cpu, started)] } else { Vec::new() };
        last = tr.observe(at(s.min), &procs);
        fired |= !last.is_empty();
    }
    (last, fired)
}

fn ramp(from: f64, to: f64, every: f64, cpu: f64) -> Vec<Step> {
    let mut out = Vec::new();
    let mut m = from;
    while m <= to + 1e-9 {
        out.push(Step { min: m, cpu });
        m += every;
    }
    out
}

fn burst(total: i64, on: i64, off: i64) -> Vec<Step> {
    (0..=total * 4)
        .map(|q| {
            let m = q as f64 / 4.0;
            Step { min: m, cpu: if (m as i64) % (on + off) < on { 95.0 } else { 5.0 } }
        })
        .collect()
}

fn default_cfg() -> SustainedConfig {
    SustainedConfig::default()
}

// Go: TestSustainedTrackerTable.
#[test]
fn the_tracker_fires_only_on_sustained_load() {
    let started = at(-300.0);
    let mut cfg = default_cfg();
    cfg.allowlist = vec!["backupd*".to_string()];
    let mut dip = ramp(0.0, 10.0, 0.25, 90.0);
    dip.push(Step { min: 10.25, cpu: 5.0 });
    dip.extend(ramp(10.5, 20.0, 0.25, 90.0));
    let mut then_idle = ramp(0.0, 20.0, 0.25, 90.0);
    then_idle.extend(ramp(20.25, 40.0, 0.25, 1.0));
    let mut then_gone = ramp(0.0, 20.0, 0.25, 90.0);
    then_gone.push(Step { min: 20.25, cpu: -1.0 });
    let cases: Vec<(&str, &str, Vec<Step>, bool, bool)> = vec![
        ("steady 90% for 20m fires", "diagnosticd", ramp(0.0, 20.0, 0.25, 90.0), true, true),
        ("just under window does not fire", "diagnosticd", ramp(0.0, 12.0, 0.25, 90.0), false, false),
        ("below threshold never fires", "diagnosticd", ramp(0.0, 60.0, 0.25, 20.0), false, false),
        ("allowlisted never fires", "backupd-helper", ramp(0.0, 60.0, 0.25, 99.0), false, false),
        ("allowlist matches path basename", "/usr/libexec/Backupd", ramp(0.0, 60.0, 0.25, 99.0), false, false),
        ("bursty 2m on / 2m off never fires", "diagnosticd", burst(60, 2, 2), false, false),
        ("single dip inside window tolerated", "diagnosticd", dip, true, true),
        ("fires then clears after sustained drop", "diagnosticd", then_idle, true, false),
        ("process exit clears", "diagnosticd", then_gone, true, false),
    ];
    for (name, proc, steps, want_fired, want_last) in cases {
        let mut tr = SustainedTracker::new(cfg.clone());
        let (last, fired) = run_steps(&mut tr, proc, started, &steps);
        assert!(fired == want_fired && !last.is_empty() == want_last, "{name}: fired={fired} last={last:?}");
    }
}

// Go: TestSustainedDurationExceedsWindowAndSince.
#[test]
fn a_long_run_reports_its_since_time_and_average() {
    let mut tr = SustainedTracker::new(default_cfg());
    let (last, _) = run_steps(&mut tr, "OSLogService", at(-60.0), &ramp(0.0, 180.0, 0.5, 90.0));
    assert_eq!(last.len(), 1, "{last:?}");
    let f = &last[0];
    assert!(f.duration >= 160 * MINUTE && f.since <= at(16.0) && f.avg_cpu >= 89.0 && f.fraction == 1.0, "{f:?}");
}

// Go: TestSustainedPIDReuseKeyedByStartTime.
#[test]
fn a_reused_pid_starts_a_fresh_history() {
    let mut tr = SustainedTracker::new(default_cfg());
    let old_start = at(-300.0);
    assert!(run_steps(&mut tr, "diagnosticd", old_start, &ramp(0.0, 20.0, 0.25, 90.0)).1, "expected the first process to fire");
    // Same pid, new process started a minute ago: the history must reset.
    let got = tr.observe(at(20.25), &[obs(10, "mdworker", 90.0, at(20.0))]);
    assert!(got.is_empty(), "reused pid inherited history: {got:?}");
    // Jitter within the tolerance keeps the same identity.
    let mut tr = SustainedTracker::new(default_cfg());
    let mut last = Vec::new();
    let mut m = 0.0;
    while m <= 20.0 {
        let jitter = ((m * 4.0) as i64 % 2) * SECOND;
        last = tr.observe(at(m), &[obs(10, "diagnosticd", 90.0, at_ns(-300 * MINUTE + jitter))]);
        m += 0.25;
    }
    assert_eq!(last.len(), 1, "start-time jitter broke tracking: {last:?}");
}

// Go: TestSustainedGapResetsTracking.
#[test]
fn a_suspend_gap_is_not_continuous_load() {
    let mut tr = SustainedTracker::new(default_cfg());
    let started = at(-300.0);
    run_steps(&mut tr, "diagnosticd", started, &ramp(0.0, 10.0, 0.25, 90.0));
    let got = tr.observe(at(70.0), &[obs(10, "diagnosticd", 90.0, started)]);
    assert!(got.is_empty(), "gap counted as sustained: {got:?}");
}

// Go: TestSustainedWindowEviction.
#[test]
fn the_window_is_evicted_and_idle_processes_are_forgotten() {
    let mut tr = SustainedTracker::new(default_cfg());
    let started = at(-300.0);
    run_steps(&mut tr, "diagnosticd", started, &ramp(0.0, 20.0, 0.25, 90.0));
    assert!(tr.max_points_for_test() <= 15 * 4 + 2, "window not evicted: {} points", tr.max_points_for_test());
    run_steps(&mut tr, "diagnosticd", started, &ramp(20.25, 40.0, 0.25, 1.0));
    assert_eq!(tr.entries_for_test(), 0, "idle process still tracked");
}

fn chain_text(chain: &[ChainLink]) -> String {
    chain.iter().map(|l| format!("{}({})", l.name, l.pid)).collect::<Vec<_>>().join(" > ")
}

// Go: TestParentChain.
#[test]
fn the_parent_chain_walks_up_and_cuts_cycles() {
    let table: std::collections::BTreeMap<i64, ProcObs> =
        [(1, 0, "/sbin/launchd"), (50, 1, "/usr/bin/Terminal"), (60, 50, "zsh"), (70, 60, "log"), (900, 901, "loopA"), (901, 900, "loopB")]
            .into_iter()
            .map(|(pid, ppid, name)| (pid, ProcObs { pid, ppid, name: name.to_string(), ..ProcObs::default() }))
            .collect();
    assert_eq!(chain_text(&parent_chain(&table, 70, 8)), "launchd(1) > Terminal(50) > zsh(60) > log(70)");
    assert_eq!(chain_text(&parent_chain(&table, 70, 1)), "zsh(60) > log(70)", "depth limit");
    assert_eq!(parent_chain(&table, 900, 8).len(), 2, "cycle not cut");
    assert!(parent_chain(&table, 12345, 8).is_empty(), "unknown pid");
}

// Go: TestSustainedDetailHints.
#[test]
fn the_detail_names_the_chain_the_hint_and_the_next_command() {
    let mut f = SustainedFinding {
        pid: 412,
        name: "diagnosticd".into(),
        started: Some(at(-300.0)),
        since: at(0.0),
        duration: 3 * HOUR,
        avg_cpu: 87.0,
        fraction: 1.0,
    };
    let chain = [ChainLink { pid: 1, name: "launchd".into() }, ChainLink { pid: 412, name: "diagnosticd".into() }];
    type DetailCase<'a> = (&'a str, &'a str, &'a str, Vec<&'a str>, Vec<&'a str>);
    let cases: Vec<DetailCase<'_>> = vec![
        (
            "diagnosticd",
            "darwin",
            "top: __ulock_wait",
            vec![
                "unified log",
                "`log stream`",
                "OSLogStore",
                "launchd(1) > diagnosticd(412)",
                "for 3h0m0s",
                "up 5h0m0s",
                "next: sample 412 10",
                "top: __ulock_wait",
                "87% CPU",
            ],
            vec![],
        ),
        ("OSLogService", "darwin", "", vec!["unified log"], vec!["sample top", "unavailable"]),
        ("/usr/libexec/mds_stores", "darwin", "", vec!["Spotlight"], vec!["unified log"]),
        ("java", "linux", "", vec!["next: top -H -p 412"], vec!["hint:"]),
    ];
    for (name, goos, sample, want, absent) in cases {
        f.name = name.to_string();
        let got = sustained_detail(&f, at(0.0), &chain, goos, sample);
        for w in want {
            assert!(got.contains(w), "{name} detail lacks {w:?}: {got}");
        }
        for w in absent {
            assert!(!got.contains(w), "{name} detail has unexpected {w:?}: {got}");
        }
    }
}

#[test]
fn the_detail_text_is_byte_exact() {
    let f = SustainedFinding {
        pid: 412,
        name: "diagnosticd".into(),
        started: Some(at(-300.0)),
        since: at(-20.0),
        duration: 20 * MINUTE + 29 * SECOND,
        avg_cpu: 89.5,
        fraction: 1.0,
    };
    let chain = [ChainLink { pid: 1, name: "launchd".into() }, ChainLink { pid: 412, name: "diagnosticd".into() }];
    assert_eq!(
        sustained_detail(&f, at(0.0), &chain, "darwin", "sample top of stack: spin 1"),
        "diagnosticd (pid 412) averaged 90% CPU for 20m0s since 2025-12-31T23:40:00Z; up 5h0m0s (started 2025-12-31T19:00:00Z); owner chain: launchd(1) > diagnosticd(412); hint: sustained load usually means a client is polling or streaming the unified log (`log stream`, `log show`, OSLogStore); look for those clients; sample top of stack: spin 1; next: sample 412 10"
    );
}

fn tick_cfg(window: i64, base: i64) -> SustainedConfig {
    SustainedConfig { window: GoDuration(window), interval: GoDuration(base), max_gap: GoDuration(12 * base), ..default_cfg() }
}

fn periods(base: i64) -> Vec<(&'static str, i64)> {
    vec![
        ("base", base),
        ("base+10ms", base + 10_000_000),
        ("base*1.01", base + base / 100),
        ("4x backoff", 4 * base),
        ("4x backoff+10ms", 4 * base + 10_000_000),
        ("4x backoff*1.01", 4 * base + 4 * base / 100),
    ]
}

// Go: TestSustainedFiresAfterWindowUnderJitter.
#[test]
fn it_fires_one_tick_after_the_window_whatever_the_tick_period() {
    let started = at_ns(-5 * HOUR);
    let base = 15 * SECOND;
    for (wname, window) in [("default 15m", 15 * MINUTE), ("minimum 16*base", 16 * base)] {
        for (pname, period) in periods(base) {
            let mut tr = SustainedTracker::new(tick_cfg(window, base));
            let mut fired = 0;
            let mut d = 0;
            while d <= window + 3 * period {
                let got = tr.observe(at_ns(d), &[obs(10, "d", 99.0, started)]);
                if !got.is_empty() && fired == 0 {
                    fired = d;
                }
                assert!(!(d < window && !got.is_empty()), "{wname}/{pname}: fired after only {d} of a {window} window");
                d += period;
            }
            assert!(
                fired != 0 && fired <= window + period,
                "{wname}/{pname}: fired at {fired}, want within one tick of the {window} window"
            );
        }
    }
}

// Go: TestSustainedNeverFiresOnShortOrSingleSample.
#[test]
fn it_never_fires_on_a_single_or_a_short_run_of_samples() {
    let started = at_ns(-5 * HOUR);
    let base = 15 * SECOND;
    for (pname, period) in periods(base) {
        let mut tr = SustainedTracker::new(tick_cfg(16 * base, base));
        assert!(tr.observe(at_ns(0), &[obs(10, "d", 99.0, started)]).is_empty(), "{pname}: single sample fired");
        let mut tr = SustainedTracker::new(tick_cfg(16 * base, base));
        let mut d = 0;
        while d + period < 16 * base {
            assert!(tr.observe(at_ns(d), &[obs(10, "d", 99.0, started)]).is_empty(), "{pname}: fired at {d}, short of the window");
            d += period;
        }
    }
    // Two readings at the window's edges with nothing between must not fire.
    let mut tr = SustainedTracker::new(tick_cfg(16 * base, base));
    tr.observe(at_ns(0), &[obs(10, "d", 99.0, started)]);
    let mut d = base;
    while d < 16 * base {
        tr.observe(at_ns(d), &[skip_obs(started)]);
        d += base;
    }
    assert!(tr.observe(at_ns(16 * base), &[obs(10, "d", 99.0, started)]).is_empty(), "two edge samples fired");
}

// Go: TestSustainedMinAbovePointsReachable.
#[test]
fn the_required_above_samples_fit_in_the_window_at_the_worst_period() {
    let base = 15 * SECOND;
    for w in [16 * base, 32 * base, 15 * MINUTE] {
        let tr = SustainedTracker::new(tick_cfg(w, base));
        let worst = 4 * base + 4 * base / 100;
        let held = usize::try_from(w / worst).expect("small");
        assert!(
            tr.min_above_points_for_test() <= held,
            "window {w}: needs {} above samples but only {held} fit at {worst}",
            tr.min_above_points_for_test()
        );
    }
}

fn fire_at_min_window() -> (SustainedTracker, Timestamp, i64) {
    let base = 15 * SECOND;
    let period = base + 10_000_000;
    let mut tr = SustainedTracker::new(tick_cfg(16 * base, base));
    let started = at_ns(-5 * HOUR);
    let mut got = Vec::new();
    let mut d = 0;
    while d <= 17 * base {
        got = tr.observe(at_ns(d), &[obs(10, "d", 99.0, started)]);
        d += period;
    }
    assert_eq!(got.len(), 1, "expected firing: {got:?}");
    (tr, started, d)
}

// Go: TestSustainedSingleLowSampleDoesNotClear.
#[test]
fn one_low_sample_does_not_clear_an_alert() {
    let period = 15 * SECOND + 10_000_000;
    let (mut tr, started, d) = fire_at_min_window();
    assert_eq!(tr.observe(at_ns(d), &[obs(10, "d", 1.0, started)]).len(), 1, "one low sample cleared the alert");
    let mut got = Vec::new();
    for i in 1..=20 {
        got = tr.observe(at_ns(d + i * period), &[obs(10, "d", 1.0, started)]);
    }
    assert!(got.is_empty(), "sustained idle did not clear: {got:?}");
    // A carried entry after a gap: one low sample keeps it, fresh ones drop it.
    let (mut tr, started, d) = fire_at_min_window();
    let d = d + HOUR;
    assert_eq!(tr.observe(at_ns(d), &[obs(10, "d", 1.0, started)]).len(), 1, "one low sample dropped the carried entry");
    for i in 1..=3 {
        got = tr.observe(at_ns(d + i * period), &[obs(10, "d", 1.0, started)]);
    }
    assert!(got.is_empty(), "fresh idle samples did not drop the carried entry: {got:?}");
}

// Go: TestSustainedPermanentSkipAgesOut.
#[test]
fn a_permanently_unreadable_process_ages_out() {
    let base = 15 * SECOND;
    let period = base + 10_000_000;
    let (mut tr, started, mut d) = fire_at_min_window();
    let last_good = d - period;
    while d < last_good + 16 * base {
        let got = tr.observe(at_ns(d), &[skip_obs(started)]);
        assert_eq!(got.len(), 1, "aged out early at {}: {got:?}", d - last_good);
        d += period;
    }
    assert!(tr.observe(at_ns(d), &[skip_obs(started)]).is_empty(), "permanently unreadable process still firing");
}

// Go: TestSustainedPIDReuseDuringSkipResets.
#[test]
fn a_pid_reused_during_a_skip_does_not_inherit_the_alert() {
    let (mut tr, _, d) = fire_at_min_window();
    let reused = ProcObs { name: "other".into(), ..skip_obs(at_ns(d - SECOND)) };
    assert!(tr.observe(at_ns(d), &[reused]).is_empty(), "reused pid inherited the old alert");
}

// Go: TestSustainedSkippedRunDoesNotFakeCoverage.
#[test]
fn a_skipped_run_does_not_fake_window_coverage() {
    let base = 15 * SECOND;
    let window = 16 * base;
    let started = at_ns(-5 * HOUR);
    let mut tr = SustainedTracker::new(tick_cfg(window, base));
    tr.observe(at_ns(0), &[obs(10, "d", 99.0, started)]);
    let mut d = base;
    while d < 15 * base {
        tr.observe(at_ns(d), &[skip_obs(started)]);
        d += base;
    }
    let resume = 15 * base;
    let mut fired_at = 0;
    let mut d = resume;
    while d <= resume + window + 2 * base {
        if !tr.observe(at_ns(d), &[obs(10, "d", 99.0, started)]).is_empty() {
            fired_at = d;
            break;
        }
        d += base;
    }
    assert!(fired_at != 0, "never fired once a full window of fresh readings existed");
    assert!(fired_at - resume >= window, "fired {} after readings resumed, want at least a full {window} window", fired_at - resume);
}

// Go: TestSustainedSkippedRunKeepsFiringAlert.
#[test]
fn a_skipped_run_keeps_a_firing_alerts_since_time() {
    let base = 15 * SECOND;
    let (mut tr, started, mut d) = fire_at_min_window();
    let since = tr.observe(at_ns(d), &[obs(10, "d", 99.0, started)]).first().map(|f| f.since);
    for _ in 1..=12 {
        d += base;
        let got = tr.observe(at_ns(d), &[skip_obs(started)]);
        assert!(got.is_empty() || Some(got[0].since) == since, "since changed during skips: {got:?}");
    }
    d += base;
    let got = tr.observe(at_ns(d), &[obs(10, "d", 99.0, started)]);
    assert!(got.len() == 1 && Some(got[0].since) == since, "firing alert lost across skipped run: {got:?}");
}

// Go: TestSustainedTrackerCarriesFiringAcrossGap.
#[test]
fn a_firing_finding_is_carried_across_a_gap_until_fresh_samples_disprove_it() {
    let mut tr = SustainedTracker::new(default_cfg());
    let started = at(-300.0);
    let (last, _) = run_steps(&mut tr, "diagnosticd", started, &ramp(0.0, 20.0, 0.25, 90.0));
    assert_eq!(last.len(), 1, "expected a finding before the gap");
    let since = last[0].since;
    let got = tr.observe(at(200.0), &[obs(10, "diagnosticd", 2.0, started)]);
    assert!(got.len() == 1 && got[0].since == since, "carried finding lost: {got:?}");
    let mut got = got;
    for i in 1..=8 {
        got = tr.observe(at(200.0 + f64::from(i) * 0.25), &[obs(10, "diagnosticd", 2.0, started)]);
    }
    assert!(got.is_empty(), "fresh idle samples did not clear: {got:?}");
}

// Go: TestSustainedClearsWhenWindowHoldsFewerThanFourSamples.
#[test]
fn a_short_window_still_clears() {
    let mut cfg = default_cfg();
    cfg.window = GoDuration(3 * MINUTE);
    cfg.interval = GoDuration(MINUTE);
    let started = at(-300.0);
    let mut tr = SustainedTracker::new(cfg.clone());
    let mut last = Vec::new();
    for m in 0..=6 {
        last = tr.observe(at(f64::from(m)), &[obs(10, "diagnosticd", 90.0, started)]);
    }
    assert_eq!(last.len(), 1, "expected a finding: {last:?}");
    for m in 7..=14 {
        last = tr.observe(at(f64::from(m)), &[obs(10, "diagnosticd", 1.0, started)]);
    }
    assert!(last.is_empty(), "alert stuck with window < 4 intervals: {last:?}");
    // A carried entry (gap reset) must also leave the carried state.
    let mut tr = SustainedTracker::new(cfg);
    for m in 0..=6 {
        tr.observe(at(f64::from(m)), &[obs(10, "diagnosticd", 90.0, started)]);
    }
    for m in 60..=70 {
        last = tr.observe(at(f64::from(m)), &[obs(10, "diagnosticd", 1.0, started)]);
    }
    assert!(last.is_empty() && tr.entries_for_test() == 0, "carried entry never cleared: {last:?}");
}

// Go: TestSustainedTrackerSkipKeepsState.
#[test]
fn a_skipped_observation_keeps_the_state() {
    let mut tr = SustainedTracker::new(default_cfg());
    let started = at(-300.0);
    let (last, _) = run_steps(&mut tr, "diagnosticd", started, &ramp(0.0, 20.0, 0.25, 90.0));
    assert_eq!(last.len(), 1);
    let skip = ProcObs { skip: true, ..obs(10, "diagnosticd", 0.0, started) };
    let got = tr.observe(at(20.25), &[skip]);
    assert!(got.len() == 1 && got[0].since == last[0].since, "skip dropped state: {got:?}");
}

#[test]
fn the_suspend_gap_threshold_has_a_floor() {
    let mut cfg = default_cfg();
    assert_eq!(SustainedTracker::new(cfg.clone()).max_gap_for_test(), 5 * MINUTE, "default gap");
    cfg.max_gap = GoDuration(12 * MINUTE);
    assert_eq!(SustainedTracker::new(cfg).max_gap_for_test(), 12 * MINUTE, "interval gap");
}

// Go: path.Match as the allowlist uses it.
#[test]
fn the_allowlist_matches_like_path_match() {
    let m = |p: &str, n: &str| path_match(p, n).expect("well-formed");
    assert!(
        m("backupd*", "backupd-helper") && m("*", "x") && m("a?c", "abc") && m("[a-c]x", "bx") && m("[^a-c]x", "dx") && m("a\\*", "a*")
    );
    assert!(!m("a*", "b") && !m("a?c", "ac") && !m("[a-c]x", "dx") && !m("*", "a/b") && !m("a\\*", "ab"));
    assert!(path_match("[", "a").is_err() && path_match("a\\", "a").is_err() && path_match("[]a]", "x").is_err());
    // Recorded from Go's `path.Match`.
    assert!(m("a*b*c", "aXbYc") && !m("a*b*c", "abc/") && !m("[a-z]*", "Zed") && m("*x", "yx") && !m("*x", "yxz"));
    assert!(path_match("[a-", "a").is_err() && path_match("a[", "b").is_err(), "a malformed pattern is reported even after a mismatch");
    assert!(allowed(&["BACKUPD*".to_string()], "/usr/libexec/backupd") && !allowed(&[], "x") && !allowed(&["[".to_string()], "x"));
}

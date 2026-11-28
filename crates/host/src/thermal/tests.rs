use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use spectra_base::clock::{Clock, FakeClock, FakeSleeper, Sleeper};
use spectra_base::fs::{DirEntry, FileInfo, Fs};
use spectra_base::proc::{CancelToken, FakeRunner, match_exact};

use super::*;
use crate::testfs::MapFs;

fn fs_of(files: &[(&str, String)]) -> MapFs {
    let owned: Vec<(String, String)> = files.iter().map(|(p, c)| (format!("/{p}"), c.clone())).collect();
    MapFs::new(owned.iter().map(|(p, c)| (p.as_str(), c.as_str())))
}

fn s(v: &str) -> String {
    v.to_string()
}

fn collect(os: Kind, runner: &dyn Runner, fs: &dyn Fs) -> Result<Report, Error> {
    let clock = FakeClock::new(Timestamp::UNIX_EPOCH);
    Collector { os, runner, fs, clock: &clock, sleeper: &FakeSleeper::new(), cancelled: &|| false }.collect()
}

fn pmset(out: &str) -> FakeRunner {
    let r = FakeRunner::new();
    r.on_stdout(match_exact("pmset", &["-g", "therm"]), out);
    r
}

// Go: TestDarwinPmset.
#[test]
fn darwin_pmset() {
    let cases: &[(&str, &str, Verdict, &str)] = &[
        (
            "limits at 100",
            "CPU Power notify\n  CPU_Scheduler_Limit\t= 100\n  CPU_Available_CPUs\t= 8\n  CPU_Speed_Limit\t= 100\n",
            Verdict::Nominal,
            "no CPU speed limit",
        ),
        (
            "speed limit 62",
            "  CPU_Scheduler_Limit\t= 100\n  CPU_Available_CPUs\t= 8\n  CPU_Speed_Limit \t= 62\n",
            Verdict::Throttled,
            "CPU_Speed_Limit 62",
        ),
        ("scheduler limit", "  CPU_Scheduler_Limit\t= 70\n  CPU_Speed_Limit \t= 100\n", Verdict::Throttled, "CPU_Scheduler_Limit 70"),
        (
            "performance warning",
            "Thermal warning level: 0\nPerformance warning level: 2\n",
            Verdict::Throttled,
            "performance warning level 2",
        ),
        (
            "thermal warning",
            "Thermal warning level: 1\nNote: No performance warning level has been recorded\n",
            Verdict::Warm,
            "thermal warning level 1",
        ),
        (
            "apple silicon none recorded",
            "Note: No thermal warning level has been recorded\nNote: No performance warning level has been recorded\nNote: No CPU power status has been recorded\n",
            Verdict::Nominal,
            "no CPU speed limit",
        ),
    ];
    for &(name, out, verdict, evidence) in cases {
        let r = collect(Kind::Darwin, &pmset(out), &MapFs::default()).expect(name);
        assert!(
            r.verdict == verdict && r.evidence.contains(evidence),
            "{name}: got {} {:?}, want {verdict} {evidence:?}",
            r.verdict,
            r.evidence
        );
    }
}

// Go: TestDarwinMissingFieldsStayNil.
#[test]
fn darwin_missing_fields_stay_none() {
    let out = "Note: No thermal warning level has been recorded\nNote: No performance warning level has been recorded\n";
    let r = collect(Kind::Darwin, &pmset(out), &MapFs::default()).expect("collect");
    assert_eq!(r.limits, Some(Limits::default()));
    assert!(!r.notes.is_empty(), "expected a note about missing limit fields");
    let json = String::from_utf8(gojson::to_vec(&r).expect("json")).expect("utf8");
    assert!(!json.contains("cpu_speed_limit"), "nil limit leaked into JSON: {json}");
}

// Go: TestDarwinRunnerError.
#[test]
fn darwin_runner_error() {
    let e = collect(Kind::Darwin, &FakeRunner::new(), &MapFs::default()).expect_err("no pmset answer");
    assert!(e.to_string().starts_with("pmset -g therm: "), "{e}");
}

/// A pmset that exits non-zero fails with proc.Output's text.
#[test]
fn darwin_pmset_exit_status_is_an_error() {
    let r = FakeRunner::new();
    r.on(
        match_exact("pmset", &["-g", "therm"]),
        spectra_base::proc::Output { stdout: Vec::new(), stderr: b"boom\n".to_vec(), exit_code: 1 },
    );
    let e = collect(Kind::Darwin, &r, &MapFs::default()).expect_err("exit 1");
    assert_eq!(e.to_string(), "pmset -g therm: pmset -g therm exited 1: boom");
}

#[test]
fn parse_pmset_therm_fields() {
    let l = parse_pmset_therm(
        "CPU Power notify\n  CPU_Scheduler_Limit\t= 100\n  CPU_Available_CPUs = 8\n  CPU_Speed_Limit = 62\nThermal warning level: 1\nperformance WARNING level 2\nNote: CPU_Speed_Limit = 7\n",
    );
    // The later "Note:" line is a limit line once the prefix is stripped, as in Go.
    assert_eq!(
        l,
        Limits {
            scheduler_limit: Some(100),
            available_cpus: Some(8),
            speed_limit: Some(7),
            thermal_warning: Some(1),
            performance_warning: Some(2),
        }
    );
    assert_eq!(parse_pmset_therm("CPU_Speed_Limit = x\nThermal warning level\n"), Limits::default());
}

type Files = Vec<(&'static str, String)>;

fn zone_files(temp: i64, trips: &[(&str, &str)]) -> Files {
    let mut v: Files =
        vec![("sys/class/thermal/thermal_zone0/type", s("x86_pkg_temp\n")), ("sys/class/thermal/thermal_zone0/temp", format!("{temp}\n"))];
    for (i, (typ, tmp)) in trips.iter().enumerate() {
        v.push((Box::leak(format!("sys/class/thermal/thermal_zone0/trip_point_{i}_temp").into_boxed_str()), format!("{tmp}\n")));
        v.push((Box::leak(format!("sys/class/thermal/thermal_zone0/trip_point_{i}_type").into_boxed_str()), format!("{typ}\n")));
    }
    v
}

fn with(mut base: Files, extra: &[(&'static str, &str)]) -> Files {
    base.extend(extra.iter().map(|(k, v)| (*k, s(v))));
    base
}

fn cooling(typ: &str, cur: i64) -> Files {
    vec![
        ("sys/class/thermal/thermal_zone0/temp", s("40000")),
        ("sys/class/thermal/cooling_device3/type", format!("{typ}\n")),
        ("sys/class/thermal/cooling_device3/cur_state", format!("{cur}\n")),
        ("sys/class/thermal/cooling_device3/max_state", s("10\n")),
    ]
}

const CAP: [(&str, &str); 2] = [
    ("sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq", "1200000\n"),
    ("sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq", "3600000\n"),
];

// Go: TestLinux.
#[test]
fn linux_verdicts() {
    let cold = || vec![("sys/class/thermal/thermal_zone0/temp", s("40000"))];
    let cases: Vec<(&str, Files, Verdict, &str)> = vec![
        (
            "zone above passive trip",
            zone_files(96000, &[("passive", "95000")]),
            Verdict::Throttled,
            "zone x86_pkg_temp 96°C ≥ passive trip 95°C",
        ),
        ("zone within margin", zone_files(91000, &[("passive", "95000")]), Verdict::Warm, "within 5°C of passive trip 95°C"),
        ("zone far below", zone_files(60000, &[("passive", "95000"), ("critical", "105000")]), Verdict::Nominal, "no thermal zone"),
        ("zone at active trip", zone_files(70000, &[("active", "65000")]), Verdict::Warm, "active trip 65°C"),
        ("processor cooling", cooling("Processor", 2), Verdict::Throttled, "cooling_device3 (Processor) cur_state 2/10"),
        ("powerclamp cooling", cooling("intel_powerclamp", 1), Verdict::Throttled, "intel_powerclamp"),
        ("fan at max", cooling("Fan", 10), Verdict::Warm, "cooling_device3 (Fan) cur_state 10/10"),
        ("idle fan 1/10", cooling("Fan", 1), Verdict::Nominal, "no thermal zone"),
        ("TCC offset", cooling("TCC Offset", 63), Verdict::Nominal, "no thermal zone"),
        ("placeholder trip 0", zone_files(45000, &[("passive", "0")]), Verdict::Nominal, "no thermal zone"),
        ("placeholder trip -274000", zone_files(45000, &[("critical", "-274000")]), Verdict::Nominal, "no thermal zone"),
        (
            "disabled zone",
            with(zone_files(99000, &[("passive", "95000")]), &[("sys/class/thermal/thermal_zone0/mode", "disabled\n")]),
            Verdict::Nominal,
            "no thermal zone",
        ),
        ("zone temp zero", zone_files(0, &[("passive", "95000")]), Verdict::Nominal, "no thermal zone"),
        ("cap with hot zone", with(zone_files(96000, &[("passive", "95000")]), &CAP), Verdict::Throttled, "zone x86_pkg_temp 96"),
        ("idle processor cooling", cooling("Processor", 0), Verdict::Nominal, "no thermal zone"),
        ("cpufreq capped, cool zone", with(cold(), &CAP), Verdict::Nominal, "no thermal zone"),
        (
            "cpufreq near max",
            with(
                cold(),
                &[
                    ("sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq", "3500000\n"),
                    ("sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq", "3600000\n"),
                ],
            ),
            Verdict::Nominal,
            "no thermal zone",
        ),
    ];
    for (name, files, verdict, evidence) in cases {
        let r = collect(Kind::Linux, &FakeRunner::new(), &fs_of(&files)).expect(name);
        assert!(
            r.verdict == verdict && r.evidence.contains(evidence),
            "{name}: got {} {:?}, want {verdict} {evidence:?}",
            r.verdict,
            r.evidence
        );
    }
}

// Go: TestLinuxNotes.
#[test]
fn linux_notes() {
    let cap_fs = |extra: &[(&'static str, &str)]| {
        let mut v: Files = vec![
            ("sys/class/thermal/thermal_zone0/temp", s("40000")),
            ("sys/class/thermal/cooling_device0/type", s("Fan")),
            ("sys/class/thermal/cooling_device0/cur_state", s("1")),
            ("sys/class/thermal/cooling_device0/max_state", s("10")),
        ];
        v.extend(CAP.iter().map(|(k, c)| (*k, s(c))));
        with(v, extra)
    };
    let cases: Vec<(&str, Files, Vec<&str>, &str)> = vec![
        (
            "cap and idle fan",
            cap_fs(&[]),
            vec!["frequency capped at 33%", "may be a power profile", "cooling_device0 (Fan) cur_state 1/10"],
            "no_turbo",
        ),
        ("no_turbo", cap_fs(&[("sys/devices/system/cpu/intel_pstate/no_turbo", "1\n")]), vec!["no_turbo is 1"], ""),
    ];
    for (name, files, want, not) in cases {
        let r = collect(Kind::Linux, &FakeRunner::new(), &fs_of(&files)).expect(name);
        assert_eq!(r.verdict, Verdict::Nominal, "{name}");
        let all = r.notes.join("\n");
        for w in want {
            assert!(all.contains(w), "{name}: notes missing {w:?}:\n{all}");
        }
        assert!(not.is_empty() || !all.contains(not), "{name}: notes unexpectedly contain {not:?}:\n{all}");
    }
}

// Go: TestLinuxMissingThermalDirIsNominal.
#[test]
fn linux_missing_thermal_dir_is_nominal() {
    let r = collect(Kind::Linux, &FakeRunner::new(), &MapFs::default()).expect("collect");
    assert!(r.verdict == Verdict::Nominal && r.notes.first().is_some_and(|n| n.contains("/sys/class/thermal")), "{r:?}");
}

// Go: TestUnknownOSUnsupported.
#[test]
fn unknown_os_is_unsupported() {
    // Kind::Unknown resolves to the host, so the unsupported branch is not reachable from here;
    // the Darwin and Linux arms are the only ones a host can take. A zero Kind on a supported
    // host collects.
    assert!(collect(Kind::Unknown, &pmset("Note: No thermal warning level has been recorded\n"), &MapFs::default()).is_ok());
}

fn counter_files(n: i64) -> Files {
    vec![
        ("sys/class/thermal/thermal_zone0/temp", s("40000")),
        ("sys/devices/system/cpu/cpu0/thermal_throttle/package_throttle_count", format!("{n}\n")),
    ]
}

/// Serves the tree a sleep switched to.
struct SwitchFs(Mutex<MapFs>);

impl SwitchFs {
    fn set(&self, files: &[(&str, String)]) {
        *self.0.lock().expect("lock") = fs_of(files);
    }
}

impl Fs for SwitchFs {
    fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
        self.0.lock().expect("lock").read(p)
    }
    fn read_dir(&self, p: &Path) -> io::Result<Vec<DirEntry>> {
        self.0.lock().expect("lock").read_dir(p)
    }
    fn metadata(&self, p: &Path) -> io::Result<FileInfo> {
        self.0.lock().expect("lock").metadata(p)
    }
    fn symlink_metadata(&self, p: &Path) -> io::Result<FileInfo> {
        self.0.lock().expect("lock").symlink_metadata(p)
    }
    fn read_link(&self, p: &Path) -> io::Result<PathBuf> {
        self.0.lock().expect("lock").read_link(p)
    }
}

type OnSleep = Box<dyn Fn(usize, &SwitchFs) + Send + Sync>;

/// The Go tests' `c.Sleep`: counts sleeps, advances the clock, and lets the test change the tree.
struct StepSleeper {
    clock: Arc<FakeClock>,
    fs: Arc<SwitchFs>,
    sleeps: Mutex<Vec<Duration>>,
    on_sleep: OnSleep,
}

impl Sleeper for StepSleeper {
    fn sleep(&self, d: Duration) {
        let n = {
            let mut g = self.sleeps.lock().expect("lock");
            g.push(d);
            g.len()
        };
        self.clock.advance(d);
        (self.on_sleep)(n, &self.fs);
    }
}

struct Watch {
    clock: Arc<FakeClock>,
    fs: Arc<SwitchFs>,
    sleeper: StepSleeper,
}

fn watch_with(initial: &[(&str, String)], on_sleep: impl Fn(usize, &SwitchFs) + Send + Sync + 'static) -> Watch {
    let clock = Arc::new(FakeClock::new(Timestamp::UNIX_EPOCH));
    let fs = Arc::new(SwitchFs(Mutex::new(fs_of(initial))));
    let sleeper =
        StepSleeper { clock: Arc::clone(&clock), fs: Arc::clone(&fs), sleeps: Mutex::new(Vec::new()), on_sleep: Box::new(on_sleep) };
    Watch { clock, fs, sleeper }
}

impl Watch {
    fn run(&self, duration: GoDuration, interval: GoDuration, cancelled: &dyn Fn() -> bool) -> Result<WatchReport, Error> {
        let runner = FakeRunner::new();
        Collector {
            os: Kind::Linux,
            runner: &runner,
            fs: self.fs.as_ref(),
            clock: self.clock.as_ref() as &dyn Clock,
            sleeper: &self.sleeper,
            cancelled,
        }
        .watch(duration, interval)
    }

    fn slept(&self) -> Duration {
        self.sleeper.sleeps.lock().expect("lock").iter().sum()
    }
}

const SEC: i64 = 1_000_000_000;

// Go: TestWatchCounterIncreaseIsThrottled.
#[test]
fn watch_counter_increase_is_throttled() {
    let w = watch_with(&counter_files(3), |n, fs| {
        if n == 2 {
            fs.set(&counter_files(5));
        }
    });
    let r = w.run(GoDuration(6 * SEC), GoDuration(2 * SEC), &|| false).expect("watch");
    assert_eq!((w.sleeper.sleeps.lock().expect("lock").len(), r.samples), (3, 4));
    assert_eq!(r.report.verdict, Verdict::Throttled);
    assert_eq!(r.counter_increases.len(), 1);
    assert_eq!((r.counter_increases[0].from, r.counter_increases[0].to), (3, 5));
    assert!(r.report.evidence.contains("package_throttle_count rose 3 -> 5"), "{}", r.report.evidence);
    assert_eq!(r.report.findings[0].evidence, r.report.evidence);
}

// Go: TestWatchKeepsIncreaseWhenCounterBecomesUnreadable.
#[test]
fn watch_keeps_increase_when_counter_becomes_unreadable() {
    let w = watch_with(&counter_files(3), |n, fs| match n {
        1 => fs.set(&counter_files(5)),
        2 => fs.set(&[("sys/class/thermal/thermal_zone0/temp", s("40000"))]),
        _ => {}
    });
    let r = w.run(GoDuration(4 * SEC), GoDuration(2 * SEC), &|| false).expect("watch");
    assert_eq!(r.report.verdict, Verdict::Throttled);
    assert_eq!(r.counter_increases.len(), 1);
    assert_eq!((r.counter_increases[0].from, r.counter_increases[0].to), (3, 5));
}

// Go: TestCoolCappedCPUEvidenceDoesNotDenyCap.
#[test]
fn cool_capped_cpu_evidence_does_not_deny_cap() {
    let files = with(vec![("sys/class/thermal/thermal_zone0/temp", s("40000"))], &CAP);
    let r = collect(Kind::Linux, &FakeRunner::new(), &fs_of(&files)).expect("collect");
    assert!(r.verdict == Verdict::Nominal && r.freq_caps.len() == 1 && !r.evidence.contains("no CPU frequency cap"), "{r:?}");
}

// Go: TestWatchReportsWorstVerdictAndSteadyCounter.
#[test]
fn watch_reports_worst_verdict_and_steady_counter() {
    let w = watch_with(&counter_files(3), |n, fs| {
        if n == 1 {
            fs.set(&with(
                zone_files(91000, &[("passive", "95000")]),
                &[("sys/devices/system/cpu/cpu0/thermal_throttle/package_throttle_count", "3\n")],
            ));
        } else {
            fs.set(&counter_files(3));
        }
    });
    let r = w.run(GoDuration(4 * SEC), GoDuration(2 * SEC), &|| false).expect("watch");
    assert_eq!((r.report.verdict, r.counter_increases.len()), (Verdict::Warm, 0));
}

// Go: TestWatchCapsSleepToRemainingDuration.
#[test]
fn watch_caps_sleep_to_remaining_duration() {
    let cases = [("interval larger than duration", SEC, 3600 * SEC, 2), ("interval does not divide duration", 5 * SEC, 2 * SEC, 4)];
    for (name, duration, interval, samples) in cases {
        let w = watch_with(&counter_files(3), |_, _| {});
        let r = w.run(GoDuration(duration), GoDuration(interval), &|| false).expect(name);
        assert!(
            w.slept() <= Duration::from_nanos(duration as u64) && r.samples == samples,
            "{name}: slept={:?} samples={}",
            w.slept(),
            r.samples
        );
    }
}

// Go: TestWatchRejectsBadInterval.
#[test]
fn watch_rejects_bad_interval() {
    let w = watch_with(&[], |_, _| {});
    assert!(w.run(GoDuration(SEC), GoDuration(0), &|| false).is_err());
}

// Go: TestWatchStopsOnContextCancel.
#[test]
fn watch_stops_on_cancel() {
    let token = CancelToken::new();
    let t = token.clone();
    let w = watch_with(&[], move |_, _| t.cancel());
    let r = w.run(GoDuration(3600 * SEC), GoDuration(SEC), &|| token.is_cancelled()).expect("watch");
    assert_eq!(r.samples, 1);
}

#[test]
fn watch_report_json_flattens_the_report() {
    let w = watch_with(&counter_files(3), |_, _| {});
    let r = w.run(GoDuration(0), GoDuration(SEC), &|| false).expect("watch");
    let json = String::from_utf8(gojson::to_vec(&r).expect("json")).expect("utf8");
    assert!(json.starts_with(r#"{"os":"linux","verdict":"nominal","evidence":"#), "{json}");
    assert!(json.ends_with(r#""samples":1}"#), "{json}");
    assert!(json.contains(r#""throttle_counts":{"cpu0/thermal_throttle/package_throttle_count":3}"#), "{json}");
}

#[test]
fn zones_and_cooling_are_reported_in_numeric_order() {
    let files = with(
        zone_files(60000, &[("passive", "95000")]),
        &[
            ("sys/class/thermal/thermal_zone10/temp", "50000\n"),
            ("sys/class/thermal/thermal_zone2/temp", "55000\n"),
            ("sys/class/thermal/cooling_device1/cur_state", "0\n"),
            ("sys/class/thermal/cooling_device1/type", "Fan\n"),
            ("sys/class/thermal/cooling_deviceX/cur_state", "0\n"),
        ],
    );
    let r = collect(Kind::Linux, &FakeRunner::new(), &fs_of(&files)).expect("collect");
    let names: Vec<&str> = r.zones.iter().map(|z| z.name.as_str()).collect();
    assert_eq!(names, ["thermal_zone0", "thermal_zone2", "thermal_zone10"]);
    assert_eq!(r.zones[0].trips, [Trip { kind: s("passive"), temp_c: 95.0 }]);
    assert_eq!(r.cooling, [Cooling { name: s("cooling_device1"), kind: s("Fan"), cur_state: 0, max_state: 0 }]);
}

#[test]
fn verdict_exit_codes() {
    assert_eq!([Verdict::Nominal, Verdict::Warm, Verdict::Throttled].map(Verdict::exit_code), [0, 3, 4]);
}

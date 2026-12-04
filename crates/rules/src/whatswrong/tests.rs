//! Ported from `internal/whatswrong/whatswrong_test.go`, `family_test.go` and `xpc_test.go`.
//! Go's probe-concurrency and probe-panic tests have no counterpart: the Rust probes run in
//! order and do not panic.

use std::cell::Cell;

use spectra_base::gojson::{GoDuration, GoTime};
use spectra_host::process::Info as ProcessInfo;
use spectra_host::sysinfo::power::PowerState;
use spectra_host::sysload::Load;
use spectra_macos::xpcattr::{Attribution, Client, ProcRef};

use super::watch::{Alert, Sample};
use super::*;

fn proc_(pid: i64, command: &str, cpu: f64) -> ProcessInfo {
    ProcessInfo { pid, command: command.into(), cpu_pct: cpu, ..ProcessInfo::default() }
}

#[test]
fn rank_critical_memory_first() {
    let sig = Signals {
        load: Load { memory_pressure: "critical".into(), swap_used_mb: 9200.0, swap_total_mb: 10240.0, ..Load::default() },
        procs: vec![proc_(5, "hog", 95.0)],
        ..Signals::default()
    };
    let causes = rank_causes(&sig);
    assert!(causes.len() >= 2, "{causes:?}");
    assert_eq!((causes[0].severity.as_str(), causes[0].title.as_str()), ("high", "Memory pressure is critical"));
    assert_eq!(causes[0].detail, "swap in use: 9200 MiB of 10240 MiB \u{2014} the machine is out of RAM headroom");
}

#[test]
fn rank_thermal_throttle() {
    let sig = Signals {
        power: PowerState {
            thermal_throttled: true,
            percent_thermal_throttled: 42,
            thermal_pressure: "serious".into(),
            ..PowerState::default()
        },
        ..Signals::default()
    };
    let causes = rank_causes(&sig);
    assert_eq!(causes.len(), 1);
    assert_eq!((causes[0].severity.as_str(), causes[0].title.as_str()), ("high", "CPU is thermally throttled"));
}

#[test]
fn rank_cpu_hog() {
    let causes = rank_causes(&Signals { procs: vec![proc_(1, "idle", 2.0), proc_(2, "busy", 190.0)], ..Signals::default() });
    assert_eq!(causes.len(), 1);
    assert_eq!(causes[0].detail, "busy (pid 2) at 190% CPU");
}

#[test]
fn rank_healthy_is_empty() {
    let sig = Signals {
        load: Load { memory_pressure: "normal".into(), swap_used_mb: 100.0, ..Load::default() },
        power: PowerState { thermal_pressure: "nominal".into(), ..PowerState::default() },
        procs: vec![ProcessInfo { rss_kib: 50_000, ..proc_(1, "chill", 3.0) }],
        ..Signals::default()
    };
    assert!(rank_causes(&sig).is_empty());
}

struct FakeWatch;

impl WatchClient for FakeWatch {
    fn current(&self) -> Result<Vec<Alert>, String> {
        Ok(vec![Alert { title: "Disk nearly full".into(), severity: "warning".into(), ..Alert::default() }])
    }

    fn samples(&self, _: GoTime, _: i64) -> Result<Vec<Sample>, String> {
        Ok(vec![Sample { at: GoTime::utc(jiff::Timestamp::from_second(10).expect("t")), load1: 1.5, ..Sample::default() }])
    }
}

fn deps<'a>(procs: &'a dyn Fn() -> Vec<ProcessInfo>, connect: Option<&'a ConnectFn<'a>>, self_pid: i64) -> Deps<'a> {
    Deps {
        load: &Load::default,
        power: &PowerState::default,
        procs,
        connect,
        now: jiff::Timestamp::from_second(1_000_000).expect("now"),
        cpus: 0,
        self_pid,
        xpc: None,
        darwin: false,
    }
}

#[test]
fn watch_enriches() {
    let connect = || Some(Box::new(FakeWatch) as Box<dyn WatchClient>);
    let r = collect(&deps(&Vec::new, Some(&connect), 0));
    assert_eq!((r.daemon_alerts.len(), r.causes().len()), (1, 1));
    assert_eq!(r.causes()[0].severity, "medium");
    assert_eq!(r.trend, "load 1.50/0.00/0.00; memory pressure normal");
}

#[test]
fn collect_drops_own_probe_children() {
    let procs = || {
        vec![
            ProcessInfo { ppid: 1, ..proc_(10, "spectra", 5.0) },
            ProcessInfo { ppid: 10, ..proc_(11, "top", 150.0) },
            ProcessInfo { ppid: 1, ..proc_(12, "busy", 90.0) },
        ]
    };
    let r = collect(&deps(&procs, None, 10));
    assert_eq!(r.signals.top_cpu.as_ref().map(|p| p.command.as_str()), Some("busy"));
    assert_eq!(r.causes().len(), 1);
    assert!(r.causes()[0].detail.contains("busy"));
}

#[test]
fn healthy_report_has_empty_causes() {
    let r = collect(&deps(&Vec::new, None, 0));
    let json = String::from_utf8(spectra_base::gojson::to_vec(&r).expect("json")).expect("utf8");
    assert!(json.starts_with("{\"causes\":[],\"signals\":"), "{json}");
}

#[test]
fn render_names_the_host_per_os() {
    let causes = [cause("high", "x", "")];
    let heading = |os| {
        let mut out = Vec::new();
        render(&mut out, &causes, os).expect("render");
        String::from_utf8(out).expect("utf8").lines().next().unwrap_or_default().to_string()
    };
    assert_eq!(heading(Kind::Darwin), "Why this Mac may be slow right now:");
    assert_eq!(heading(Kind::Linux), "Why this machine may be slow right now:");
}

fn family_test_procs(udids: &[&str], children: i64, cpu_each: f64) -> Vec<ProcessInfo> {
    let three_hours = GoDuration(3 * 3_600_000_000_000);
    let mut procs = Vec::new();
    for (i, udid) in udids.iter().enumerate() {
        let root = 1000 * (i as i64 + 1);
        procs.push(ProcessInfo {
            pid: root,
            ppid: 1,
            command: "launchd_sim".into(),
            full_command_line: format!(
                "launchd_sim /Users/x/Library/Developer/CoreSimulator/Devices/{udid}/data/var/run/launchd_bootstrap.plist"
            ),
            elapsed: three_hours,
            ..ProcessInfo::default()
        });
        for c in 1..=children {
            procs.push(ProcessInfo {
                pid: root + c,
                ppid: root,
                command: format!("svc{c}"),
                cpu_pct: cpu_each,
                elapsed: three_hours,
                ..ProcessInfo::default()
            });
        }
    }
    procs
}

#[test]
fn rank_simulator_families_named_by_udid() {
    let udids = ["AAAAAAAA-1111-2222-3333-444444444444", "BBBBBBBB-1111-2222-3333-444444444444", "CCCCCCCC-1111-2222-3333-444444444444"];
    let mut procs = family_test_procs(&udids, 100, 2.5);
    procs.push(ProcessInfo { ppid: 1, ..proc_(9, "git", 91.0) });
    let causes =
        rank_causes(&Signals { procs, cores: 16, now: Some(jiff::Timestamp::from_second(1_000_000).expect("now")), ..Signals::default() });
    assert_eq!(causes.len(), 4, "{causes:?}");
    for (c, udid) in causes.iter().zip(udids) {
        assert_eq!(c.severity, "high");
        assert!(c.title.contains(udid) && c.title.contains("16%") && c.title.contains("of machine CPU"), "{c:?}");
        assert!(c.detail.contains("250% CPU (2.5 cores busy) across 101 processes") && c.detail.contains("3h0m"), "{}", c.detail);
    }
    assert!(causes[3].detail.contains("git (pid 9)"));
}

#[test]
fn family_causes_ignore_singletons_and_low_cpu() {
    let procs = vec![proc_(1, "git", 91.0), proc_(2, "make", 10.0), ProcessInfo { ppid: 2, ..proc_(3, "clang", 10.0) }];
    let mut got = Vec::new();
    append_family_causes(&mut got, &family::group_families(&procs, jiff::Timestamp::UNIX_EPOCH, 0), 16);
    assert!(got.is_empty(), "{got:?}");
}

#[test]
fn family_causes_unknown_cores_fall_back_to_process_share() {
    let causes =
        rank_causes(&Signals { procs: family_test_procs(&["AAAAAAAA-1111-2222-3333-444444444444"], 10, 30.0), ..Signals::default() });
    assert!(causes.first().is_some_and(|c| c.title.contains("of total process CPU")), "{causes:?}");
}

#[test]
fn noisy_families_need_higher_bar_and_cap_medium() {
    let chrome = |n: i64, each: f64| {
        let mut procs = vec![ProcessInfo {
            executable_path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into(),
            ..proc_(1, "Google Chrome", each)
        }];
        for i in 2..=n {
            procs.push(ProcessInfo {
                ppid: 1,
                executable_path:
                    "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"
                        .into(),
                ..proc_(i, "Google Chrome Helper", each)
            });
        }
        procs
    };
    let causes = |procs: Vec<ProcessInfo>, cores: i64| {
        let mut got = Vec::new();
        append_family_causes(&mut got, &family::group_families(&procs, jiff::Timestamp::UNIX_EPOCH, 0), cores);
        got
    };
    assert!(causes(chrome(10, 30.0), 16).is_empty());
    let got = causes(chrome(10, 60.0), 16);
    assert_eq!(got.iter().map(|c| c.severity.as_str()).collect::<Vec<_>>(), ["medium"]);
    assert_eq!(causes(chrome(10, 20.0), 4).len(), 1);
}

fn xpc_deps<'a>(xpc: &'a XpcAttributeFn<'a>, darwin: bool) -> Deps<'a> {
    Deps { xpc: Some(xpc), darwin, ..deps(&Vec::new, None, 0) }
}

#[test]
fn append_xpc_causes_names_the_driver() {
    let busy = vec![ProcessInfo { executable_path: "/usr/libexec/OSLogService".into(), ..proc_(17874, "OSLogService", 95.0) }];
    let calls = Cell::new(0);
    let ok = |_: i64, _: &[ProcessInfo]| {
        calls.set(calls.get() + 1);
        Ok(Attribution {
            pid: 17874,
            clients: vec![Client {
                pid: 17649,
                name: "Runner".into(),
                launcher: Some(ProcRef { pid: 17491, name: "xcodebuild".into() }),
                ..Client::default()
            }],
            ..Attribution::default()
        })
    };
    let got = append_xpc_causes(Vec::new(), &busy, &xpc_deps(&ok, true));
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].detail, "OSLogService (17874) busy, driven by Runner (17649), launched by xcodebuild (17491)");
    assert_eq!(calls.get(), 1);
    let failing = |_: i64, _: &[ProcessInfo]| Err("sample failed".to_string());
    assert!(append_xpc_causes(Vec::new(), &busy, &xpc_deps(&failing, true)).is_empty());
}

#[test]
fn append_xpc_causes_gating() {
    let calls = Cell::new(0);
    let f = |_: i64, _: &[ProcessInfo]| {
        calls.set(calls.get() + 1);
        Ok(Attribution::default())
    };
    let idle = vec![proc_(1, "OSLogService", 10.0)];
    let non_service =
        vec![ProcessInfo { executable_path: "/Applications/Slack.app/Contents/MacOS/Slack".into(), ..proc_(2, "Slack", 99.0) }];
    append_xpc_causes(Vec::new(), &idle, &xpc_deps(&f, true));
    append_xpc_causes(Vec::new(), &non_service, &xpc_deps(&f, true));
    // Off Darwin nothing is sampled.
    append_xpc_causes(Vec::new(), &[proc_(3, "OSLogService", 99.0)], &xpc_deps(&f, false));
    assert_eq!(calls.get(), 0);
}

#[test]
fn trend_reads_the_latest_sample_and_any_pressure() {
    let at = |s: i64| GoTime::utc(jiff::Timestamp::from_second(s).expect("t"));
    let samples = [
        Sample { at: at(20), load1: 2.0, load5: 1.5, load15: 1.25, memory_pressure: "normal".into() },
        Sample { at: at(10), load1: 9.0, memory_pressure: "warn".into(), ..Sample::default() },
    ];
    assert_eq!(summarize_trend(&samples), "load 2.00/1.50/1.25; memory pressure elevated in the last 5 min");
    assert_eq!(summarize_trend(&[]), "");
}

//! Go's `cmd/spectra/timeline_test.go`.

use std::sync::Arc;

use jiff::Timestamp;
use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, Output};
use spectra_host::process::Info;
use spectra_macos::logquery::LogEntry;
use spectra_macos::updates::InstallEntry;
use spectra_store::timeline::{InstallSource, LogSource, ProcessStartSource, Severity, Source};

use super::*;

fn at(s: &str) -> Timestamp {
    s.parse().expect("test time")
}

fn ctx(os: Kind) -> Ctx {
    Ctx {
        os,
        env: Arc::new(MapEnv::default()),
        clock: Arc::new(FakeClock::new(at("2026-01-01T12:00:00Z"))),
        tz: jiff::tz::TimeZone::UTC,
        ..Ctx::system("test")
    }
}

fn run_with_sources(args: &[&str], sources: &[&dyn Source]) -> (i32, String, String) {
    let ctx = ctx(Kind::Linux);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = {
        let mut cli = Cli::new(&ctx, false, &mut out, &mut err);
        run_with(&mut cli, &args.iter().map(|s| s.to_string()).collect::<Vec<_>>(), sources)
    };
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

fn procs() -> Vec<Info> {
    let info = |pid: i64, command: &str, start: Option<&str>| Info {
        pid,
        command: command.into(),
        start_time: start.map_or_else(GoTime::zero, |s| GoTime::utc(at(s))),
        ..Info::default()
    };
    vec![
        info(10, "recent", Some("2026-01-01T11:30:00Z")),
        info(20, "old", Some("2026-01-01T08:00:00Z")),
        info(30, "nostart", None), // a zero start time is excluded
    ]
}

fn proc_source() -> ProcessStartSource<impl Fn() -> Vec<Info>> {
    ProcessStartSource { procs }
}

#[test]
fn sources_per_os() {
    let names = |kind| host_sources(&ctx(kind), kind).0.iter().map(|s| s.name().to_string()).collect::<Vec<_>>();
    let c = ctx(Kind::Linux);
    let (linux, note) = host_sources(&c, Kind::Linux);
    assert_eq!(linux.iter().map(|s| s.name()).collect::<Vec<_>>(), ["process", "log"]);
    assert!(note.contains("install history is macOS-only") && note.contains("linux"), "{note}");
    assert_eq!(names(Kind::Darwin).join(","), "process,log,update");
    assert_eq!(host_sources(&ctx(Kind::Darwin), Kind::Darwin).1, "");
}

#[test]
fn windows_and_summary() {
    let (code, out, err) = run_with_sources(&["--since", "1h"], &[&proc_source()]);
    assert_eq!((code, err.as_str()), (0, ""));
    assert!(out.contains("recent [10] started"), "{out}");
    assert!(!out.contains("old [20]") && !out.contains("nostart"), "{out}");
}

#[test]
fn json() {
    let (code, out, _) = run_with_sources(&["--since", "6h", "--json"], &[&proc_source()]);
    assert_eq!(code, 0);
    assert!(out.contains("\"events\"") && out.contains("\"source\""), "{out}");
    assert!(out.contains("\"time\": \"2026-01-01T11:30:00Z\""), "{out}");
    assert!(out.contains("\"events\": ["), "{out}");
}

#[test]
fn empty_window_prints_an_empty_array() {
    let (code, out, _) = run_with_sources(&["--since", "1s", "--json"], &[&proc_source()]);
    assert_eq!((code, out.as_str()), (0, "{\n  \"events\": []\n}\n"));
    let (_, text, _) = run_with_sources(&["--since", "1s"], &[&proc_source()]);
    assert_eq!(text, "(no events in the window)\n");
}

#[test]
fn argument_validation() {
    for args in [&["--since", "0"][..], &["extra"], &["--since", "-5m"], &["--nope"]] {
        assert_eq!(run_with_sources(args, &[&proc_source()]).0, 2, "{args:?}");
    }
    let (_, _, err) = run_with_sources(&["extra"], &[]);
    assert_eq!(err, "usage: spectra timeline [--since <dur>] [--json]\n");
    let (_, _, err) = run_with_sources(&["--since", "0"], &[]);
    assert_eq!(err, "timeline: --since must be positive\n");
}

fn entry(process: &str, msg: &str, kind: &str, ts: &str) -> LogEntry {
    LogEntry {
        timestamp: GoTime::utc(at(ts)),
        process: process.into(),
        event_message: msg.into(),
        message_type: kind.into(),
        ..LogEntry::default()
    }
}

#[test]
fn log_source_maps_entries() {
    let src = LogSource {
        run: |q: &logquery::Query| {
            assert_eq!(q.min_level, "error");
            assert_eq!(q.end, Some(at("2026-01-01T12:00:00Z")));
            Ok(vec![
                entry("WindowServer", "boom", "Fault", "2026-01-01T12:00:00Z"),
                entry("kernel", "warn", "Default", "2026-01-01T12:00:00Z"),
            ])
        },
        now: || at("2026-01-01T12:00:00Z"),
    };
    let evs = src.events(at("2026-01-01T11:00:00Z")).expect("events");
    assert_eq!((evs[0].summary.as_str(), evs[0].severity), ("WindowServer: boom", Severity::Error));
    assert_eq!(evs[1].severity, Severity::Warn);
}

#[test]
fn install_source_filters_and_maps() {
    let install = |name: &str, version: &str, date: &str| InstallEntry {
        name: name.into(),
        version: version.into(),
        install_date: GoTime::utc(at(date)),
        ..InstallEntry::default()
    };
    let src = InstallSource {
        fetch: || Ok(vec![install("Xcode", "16.2", "2026-01-01T12:00:00Z"), install("OldApp", "1.0", "2025-12-30T12:00:00Z")]),
    };
    let evs = src.events(at("2026-01-01T11:00:00Z")).expect("events");
    assert_eq!(evs.len(), 1);
    assert_eq!((evs[0].summary.as_str(), evs[0].source.as_str()), ("installed Xcode 16.2", "update"));
}

#[test]
fn merges_all_sources_in_order() {
    let logs = LogSource {
        run: |_: &logquery::Query| Ok(vec![entry("kernel", "oops", "Error", "2026-01-01T11:45:00Z")]),
        now: || at("2026-01-01T12:00:00Z"),
    };
    let installs = InstallSource {
        fetch: || {
            Ok(vec![InstallEntry { name: "App".into(), install_date: GoTime::utc(at("2026-01-01T11:50:00Z")), ..InstallEntry::default() }])
        },
    };
    let (code, out, err) = run_with_sources(&["--since", "1h"], &[&proc_source(), &logs, &installs]);
    assert_eq!((code, err.as_str()), (0, ""));
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3, "{out}");
    assert!(lines[0].ends_with("recent [10] started"), "{out}");
    assert!(lines[1].ends_with("kernel: oops") && lines[1].contains("error"), "{out}");
    assert!(lines[2].ends_with("installed App"), "{out}");
}

#[test]
fn best_effort_on_a_failing_source() {
    let failing = LogSource { run: |_: &logquery::Query| Err("log unavailable".to_string()), now: || at("2026-01-01T12:00:00Z") };
    let (code, out, err) = run_with_sources(&["--since", "1h"], &[&proc_source(), &failing]);
    assert_eq!(code, 0, "best effort");
    assert!(out.contains("recent [10] started"), "{out}");
    assert_eq!(err, "timeline: log: log unavailable\n");
}

#[test]
fn collect_reports_the_note_off_macos() {
    let runner = Arc::new(FakeRunner::new());
    runner.on(Box::new(|c| c.name == "journalctl"), Output::default());
    let c = Ctx { runner, ..ctx(Kind::Linux) };
    let r = collect(&c, &Options::default());
    assert!(r.note.starts_with("install history is macOS-only"), "{}", r.note);
}

#[test]
fn linux_log_errors_come_from_the_journal() {
    let runner = Arc::new(FakeRunner::new());
    let line = r#"{"__REALTIME_TIMESTAMP":"1767268800000000","PRIORITY":"3","SYSLOG_IDENTIFIER":"dockerd","_PID":"812","MESSAGE":"failed to start daemon"}"#;
    runner.on(Box::new(|c| c.name == "journalctl"), Output { stdout: format!("{line}\n").into_bytes(), ..Output::default() });
    let c = Ctx { runner: runner.clone(), ..ctx(Kind::Linux) };
    let (sources, _) = host_sources(&c, Kind::Linux);
    let evs = sources[1].events(at("2026-01-01T11:00:00Z")).expect("events");
    assert_eq!(evs.len(), 1);
    assert_eq!(
        (evs[0].summary.as_str(), evs[0].severity, evs[0].source.as_str()),
        ("dockerd: failed to start daemon", Severity::Error, "log")
    );
    let args = runner.calls()[0].args.clone();
    assert_eq!(args, ["--output=json", "--no-pager", "--priority=err", "--since=@1767265200", "--until=@1767268800"]);
}

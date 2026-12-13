//! `spectra timeline --from --until`: the range checks, which sources each OS reads, the stored
//! sources over a scratch database, and the command's output.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_store::store::{AlertRow, Db};
use spectra_store::timeline::Event;

use super::*;

fn at(s: &str) -> jiff::Timestamp {
    s.parse().expect("test time")
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("spectra-cli-timeline-window-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn ctx(os: Kind, dir: &Path) -> Ctx {
    Ctx {
        os,
        env: Arc::new(MapEnv::new([("HOME", "/Users/user")])),
        clock: Arc::new(FakeClock::new(at("2026-01-01T12:00:00Z"))),
        tz: jiff::tz::TimeZone::UTC,
        local: Arc::new(spectra_store::RootedDisk(dir.to_path_buf())),
        // Files such as the artifact manifest come from the scratch root, never the host.
        fs: Arc::new(spectra_base::fs::RootedFs::new(dir)),
        ..Ctx::system("test")
    }
}

/// The database the stored sources read, under the scratch HOME.
fn db_path(dir: &Path) -> PathBuf {
    dir.join("Users/user/.spectra/spectra.db")
}

fn run_timeline(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = super::super::run_with(&mut Cli::new(ctx, false, &mut out, &mut err), &args, &[]);
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

fn names(sources: &[Box<dyn Source + '_>]) -> Vec<String> {
    sources.iter().map(|s| s.name().to_string()).collect()
}

#[test]
fn each_os_reads_the_sources_it_has_unless_told_otherwise() {
    let dir = scratch("names");
    let (linux, darwin) = (ctx(Kind::Linux, &dir), ctx(Kind::Darwin, &dir));
    assert_eq!(
        names(&sources(&linux, Kind::Linux, &[], &CancelToken::new())),
        ["process", "log", "alert", "snapshot", "metric", "artifact"]
    );
    assert_eq!(
        names(&sources(&darwin, Kind::Darwin, &[], &CancelToken::new())),
        ["process", "log", "update", "alert", "snapshot", "crash", "metric", "artifact"]
    );
    let wanted = ["metric".to_string(), "crash".to_string(), "artifact".to_string()];
    assert_eq!(names(&sources(&linux, Kind::Linux, &wanted, &CancelToken::new())), ["crash", "metric", "artifact"], "in report order");
}

#[test]
fn a_source_asked_for_that_this_os_lacks_says_why() {
    let dir = scratch("unsupported");
    let c = ctx(Kind::Linux, &dir);
    let opts = Options::parse(&c, "2026-01-01T10:00:00Z", "2026-01-01T11:00:00Z", GoDuration(0), GoDuration(0), "crash,update,artifact")
        .expect("valid");
    let r = collect(&c, &opts, &CancelToken::new());
    let errors = r.errors();
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert_eq!(errors[0], "update: this source is macOS-only (linux)");
    assert_eq!(errors[1], "crash: this source is macOS-only (linux)");
    assert_eq!(r.sources[2].source, "artifact");
    assert_eq!(r.sources[2].error, "", "the artifact manifest is read on every OS");
}

#[test]
fn the_range_defaults_and_checks() {
    let dir = scratch("parse");
    let c = ctx(Kind::Linux, &dir);
    let hour = GoDuration(3_600_000_000_000);
    let o = Options::parse(&c, "", "", hour, GoDuration(0), "").expect("defaults");
    assert_eq!((o.from.instant, o.until.instant), (at("2026-01-01T11:00:00Z"), at("2026-01-01T12:00:00Z")));
    let o = Options::parse(&c, "2026-01-01T05:00:00-06:00", "", hour, GoDuration(0), " alert , metric ").expect("from");
    assert_eq!(o.from.offset.seconds(), -6 * 3600, "the offset as written");
    assert_eq!(o.sources, ["alert", "metric"]);
    for (from, until, bucket, sources, want) in [
        ("yesterday", "", 0, "", "--from must be an RFC3339 time"),
        ("", "soon", 0, "", "--until must be an RFC3339 time"),
        ("2026-01-01T12:00:00Z", "2026-01-01T12:00:00Z", 0, "", "--from must be before --until"),
        ("2026-01-01T10:00:00Z", "", -1, "", "--bucket must be positive"),
        (
            "2026-01-01T10:00:00Z",
            "",
            0,
            "log,nope",
            "unknown source \"nope\" (want process, log, update, alert, snapshot, crash, metric, artifact)",
        ),
    ] {
        assert_eq!(Options::parse(&c, from, until, hour, GoDuration(bucket), sources), Err(want.to_string()), "{from} {until} {sources}");
    }
}

#[test]
fn without_a_database_the_stored_sources_are_empty_and_none_is_created() {
    let dir = scratch("no-db");
    let c = ctx(Kind::Linux, &dir);
    let opts = Options::parse(&c, "2026-01-01T10:00:00Z", "", GoDuration(0), GoDuration(0), "alert,snapshot,metric").expect("valid");
    let r = collect(&c, &opts, &CancelToken::new());
    assert!(r.errors().is_empty(), "{:?}", r.errors());
    assert!(r.events.is_empty() && r.series.is_empty());
    assert!(!db_path(&dir).exists());
}

fn sample(load1: f64, pressure: &str, cpu: Option<f64>) -> Vec<u8> {
    let cpu = cpu.map_or_else(String::new, |c| format!(r#","host_cpu_pct":{c}"#));
    format!(r#"{{"load1":{load1},"memory_pressure":"{pressure}","swap_used_mb":10,"mem_free_pct":40,"top_cpu":null{cpu}}}"#).into_bytes()
}

#[test]
fn the_stored_sources_read_the_daemons_alerts_and_samples() {
    let dir = scratch("db");
    let path = db_path(&dir);
    {
        let db = Db::open(&path).expect("open");
        db.upsert_alert(&AlertRow {
            id: "al-1".into(),
            key: "load.high".into(),
            severity: "warn".into(),
            title: "Host load is high".into(),
            state: "resolved".into(),
            fired_at: GoTime::utc(at("2026-01-01T10:05:00Z")),
            resolved_at: Some(GoTime::utc(at("2026-01-01T10:25:00Z"))),
            ..AlertRow::default()
        })
        .expect("alert");
        for (t, load, p, cpu) in [
            ("2026-01-01T10:01:00Z", 1.0, "normal", Some(10.0)),
            ("2026-01-01T10:02:00Z", 3.0, "warn", Some(30.0)),
            ("2026-01-01T10:31:00Z", 2.0, "normal", None),
        ] {
            db.save_host_sample(GoTime::utc(at(t)), &sample(load, p, cpu)).expect("sample");
        }
        db.save_host_sample(GoTime::utc(at("2026-01-01T10:40:00Z")), b"not json").expect("bad sample");
    }
    let c = ctx(Kind::Linux, &dir);
    let opts =
        Options::parse(&c, "2026-01-01T10:00:00Z", "2026-01-01T11:00:00Z", GoDuration(0), GoDuration(30 * 60_000_000_000), "alert,metric")
            .expect("valid");
    let r = collect(&c, &opts, &CancelToken::new());
    assert!(r.errors().is_empty(), "{:?}", r.errors());
    let summaries: Vec<&str> = r.events.iter().map(|e: &Event| e.summary.as_str()).collect();
    assert_eq!(summaries, ["alert raised: Host load is high", "alert cleared: Host load is high"]);
    let load = r.series.iter().find(|s| s.name == "load1").expect("load1");
    assert_eq!(load.points, vec![(GoTime::utc(at("2026-01-01T10:00:00Z")), 2.0), (GoTime::utc(at("2026-01-01T10:30:00Z")), 2.0)]);
    let pressure = r.series.iter().find(|s| s.name == "memory_pressure").expect("pressure");
    assert_eq!(pressure.points[0].1, 1.0, "the worst level in the bucket");
    let cpu = r.series.iter().find(|s| s.name == "cpu_percent").expect("cpu_percent");
    assert_eq!(cpu.points, vec![(GoTime::utc(at("2026-01-01T10:00:00Z")), 20.0)], "only the buckets whose samples read the host CPU");
    assert_eq!(r.bucket, "30m0s");
}

#[test]
fn the_artifact_source_reads_the_manifest_and_never_writes_one() {
    let dir = scratch("artifacts");
    let writer = Arc::new(spectra_host::artifact::MemWriter::default());
    let c = Ctx { artifacts: writer.clone(), ..ctx(Kind::Linux, &dir) };
    let opts = Options::parse(&c, "2026-01-01T10:00:00Z", "", GoDuration(0), GoDuration(0), "artifact").expect("valid");
    let r = collect(&c, &opts, &CancelToken::new());
    assert!(r.errors().is_empty() && r.events.is_empty(), "no manifest is no history: {:?}", r.errors());
    let manifest = dir.join("Users/user/.spectra/artifacts.json");
    assert!(!manifest.exists());

    std::fs::create_dir_all(manifest.parent().expect("dir")).expect("mkdir");
    let write = |body: &str| spectra_base::fsutil::write_file_atomic(&manifest, body.as_bytes(), 0o600).expect("manifest");
    write(
        r#"[
  {"id": "art-a", "kind": "flamegraph", "sensitivity": "medium-high", "command": "spectra jvm flamegraph",
   "path": "/Users/user/.spectra/42-x.html", "pid": 42, "created_at": "2026-01-01T10:30:00Z"},
  {"id": "art-b", "kind": "heap_dump", "sensitivity": "very-high", "created_at": "2026-01-01T09:00:00Z"}
]"#,
    );
    let r = collect(&c, &opts, &CancelToken::new());
    assert!(r.errors().is_empty(), "{:?}", r.errors());
    let summaries: Vec<&str> = r.events.iter().map(|e: &Event| e.summary.as_str()).collect();
    assert_eq!(summaries, ["flamegraph of pid 42 (spectra jvm flamegraph)"]);
    let r#ref = r.events[0].ref_.as_ref().expect("ref");
    assert_eq!((r#ref.id.as_str(), r#ref.path.as_str()), ("art-a", "/Users/user/.spectra/42-x.html"));
    assert_eq!((r.sources[0].count, r.sources[0].cap), (1, ARTIFACT_CAP));

    write("{");
    let r = collect(&c, &opts, &CancelToken::new());
    assert_eq!(r.errors().len(), 1);
    assert!(r.errors()[0].starts_with("artifact: artifact manifest decode: "), "{:?}", r.errors());
    assert!(writer.writes().is_empty(), "reading the manifest writes nothing");
}

#[test]
fn an_old_window_finds_its_alerts_past_newer_ones_and_a_clearing_inside_it() {
    let dir = scratch("old-window");
    {
        let db = Db::open(&db_path(&dir)).expect("open");
        let alert = |id: &str, fired: &str, resolved: Option<&str>| AlertRow {
            id: id.into(),
            title: id.into(),
            fired_at: GoTime::utc(at(fired)),
            resolved_at: resolved.map(|t| GoTime::utc(at(t))),
            ..AlertRow::default()
        };
        db.upsert_alert(&alert("early", "2025-12-31T23:00:00Z", Some("2026-01-01T10:10:00Z"))).expect("early");
        db.upsert_alert(&alert("inside", "2026-01-01T10:20:00Z", None)).expect("inside");
        for i in 0..5 {
            db.upsert_alert(&alert(&format!("newer-{i}"), &format!("2026-01-01T11:3{i}:00Z"), None)).expect("newer");
        }
    }
    let c = ctx(Kind::Linux, &dir);
    let opts = Options::parse(&c, "2026-01-01T10:00:00Z", "2026-01-01T11:00:00Z", GoDuration(0), GoDuration(0), "alert").expect("valid");
    let r = collect(&c, &opts, &CancelToken::new());
    let summaries: Vec<&str> = r.events.iter().map(|e: &Event| e.summary.as_str()).collect();
    assert_eq!(summaries, ["alert cleared: early", "alert raised: inside"]);
}

#[test]
fn a_cancelled_metric_scan_stops_and_says_so() {
    let dir = scratch("cancel");
    {
        let db = Db::open(&db_path(&dir)).expect("open");
        db.save_host_sample(GoTime::utc(at("2026-01-01T10:01:00Z")), &sample(1.0, "normal", None)).expect("sample");
    }
    let c = ctx(Kind::Linux, &dir);
    let cancel = CancelToken::new();
    let built = sources(&c, Kind::Linux, &["metric".to_string()], &cancel);
    let s = &built[0];
    cancel.cancel();
    let w = Window {
        from: GoTime::utc(at("2026-01-01T10:00:00Z")),
        until: GoTime::utc(at("2026-01-01T11:00:00Z")),
        bucket: GoDuration(60_000_000_000),
    };
    assert_eq!(s.window(&w).expect_err("cancelled"), "context canceled");
}

#[test]
fn a_range_flag_prints_the_range_report() {
    let dir = scratch("run");
    let c = ctx(Kind::Linux, &dir);
    let (code, out, err) = run_timeline(&c, &["--from", "2026-01-01T10:00:00Z", "--source", "alert", "--json"]);
    assert_eq!((code, err.as_str()), (0, ""));
    let want = "{\n  \"from\": \"2026-01-01T10:00:00Z\",\n  \"until\": \"2026-01-01T12:00:00Z\",\n  \"bucket\": \"1m0s\",\n  \"events\": [],\n  \"series\": [],\n  \"sources\": [\n    {\n      \"source\": \"alert\",\n      \"count\": 0,\n      \"truncated\": false,\n      \"cap\": 2000\n    }\n  ]\n}\n";
    assert_eq!(out, want);
    let (code, out, err) = run_timeline(&c, &["--until", "2026-01-01T12:00:00Z", "--source", "update"]);
    assert_eq!((code, out.as_str()), (0, "(no events in the window)\n"));
    assert_eq!(err, "timeline: update: this source is macOS-only (linux)\n");
}

#[test]
fn range_flag_errors_exit_2() {
    let dir = scratch("errors");
    let c = ctx(Kind::Linux, &dir);
    let (code, _, err) = run_timeline(&c, &["--since", "2h", "--from", "2026-01-01T10:00:00Z"]);
    assert_eq!((code, err.as_str()), (2, "timeline: --since and --from cannot be combined\n"));
    let (code, _, err) = run_timeline(&c, &["--source", "bogus"]);
    assert_eq!(code, 2);
    assert!(err.starts_with("timeline: unknown source \"bogus\""), "{err}");
    let (code, _, err) = run_timeline(&c, &["--bucket", "5m", "extra"]);
    assert_eq!(code, 2);
    assert!(err.starts_with("usage: spectra timeline [--from"), "{err}");
}

#[test]
fn a_daemon_range_is_checked_as_the_flags_are() {
    let dir = scratch("daemon");
    let c = ctx(Kind::Linux, &dir);
    let range = TimelineRange { since: GoDuration(3_600_000_000_000), sources: vec!["nope".into()], ..TimelineRange::default() };
    assert!(Options::from_range(&c, &range).expect_err("bad source").starts_with("unknown source"));
    let range = TimelineRange {
        from: Some(GoTime::utc(at("2026-01-01T10:00:00Z"))),
        until: Some(GoTime::utc(at("2026-01-01T11:00:00Z"))),
        bucket: GoDuration(60_000_000_000),
        ..TimelineRange::default()
    };
    let o = Options::from_range(&c, &range).expect("valid");
    assert_eq!((o.from, o.until, o.bucket), (range.from.expect("from"), range.until.expect("until"), range.bucket));
}

#[test]
fn a_cancelled_crash_sweep_stops_and_says_so() {
    let dir = scratch("crash-cancel");
    let c = ctx(Kind::Darwin, &dir);
    let cancel = CancelToken::new();
    let built = sources(&c, Kind::Darwin, &["crash".to_string()], &cancel);
    cancel.cancel();
    let w = Window {
        from: GoTime::utc(at("2026-01-01T10:00:00Z")),
        until: GoTime::utc(at("2026-01-01T11:00:00Z")),
        bucket: GoDuration(60_000_000_000),
    };
    assert_eq!(built[0].window(&w).expect_err("cancelled"), "context canceled");
}

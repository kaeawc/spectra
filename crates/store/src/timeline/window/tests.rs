//! The absolute-range timeline: bounding, per-source counts and caps, failures, the new sources
//! and metric downsampling.

use spectra_base::gojson;
use spectra_base::proc::CancelToken;
use spectra_macos::crashreport::Report as CrashReport;

use super::*;
use crate::timeline::ProcessStartSource;

fn at(s: &str) -> Timestamp {
    s.parse().expect("test value")
}

fn utc(s: &str) -> GoTime {
    GoTime::utc(at(s))
}

fn window(from: &str, until: &str, bucket_mins: i64) -> Window {
    Window { from: utc(from), until: utc(until), bucket: GoDuration(bucket_mins * 60_000_000_000) }
}

fn ev(time: &str, source: &str, summary: &str) -> Event {
    Event { time: utc(time), source: source.into(), severity: Severity::Info, summary: summary.into(), ref_: None }
}

struct Fixed(&'static str, Vec<Event>);

impl Source for Fixed {
    fn name(&self) -> &str {
        self.0
    }

    fn events(&self, since: Timestamp) -> Result<Vec<Event>, String> {
        Ok(self.1.iter().filter(|e| e.time.instant >= since).cloned().collect())
    }
}

fn summaries(r: &Report) -> Vec<&str> {
    r.events.iter().map(|e| e.summary.as_str()).collect()
}

#[test]
fn events_outside_the_window_are_left_out_and_counted_per_source() {
    let a = Fixed("a", vec![ev("2026-01-01T09:00:00Z", "a", "before"), ev("2026-01-01T10:30:00Z", "a", "inside")]);
    let b = Fixed("b", vec![ev("2026-01-01T10:00:00Z", "b", "at from"), ev("2026-01-01T12:00:01Z", "b", "after")]);
    let r = report(&window("2026-01-01T10:00:00Z", "2026-01-01T12:00:00Z", 5), &[&a, &b], &CancelToken::new());
    assert_eq!(summaries(&r), ["at from", "inside"]);
    assert_eq!(r.sources.iter().map(|s| (s.source.as_str(), s.count)).collect::<Vec<_>>(), [("a", 1), ("b", 1)]);
    assert_eq!(r.bucket, "5m0s");
}

#[test]
fn a_failing_source_says_so_and_the_others_still_count() {
    let ok = Fixed("ok", vec![ev("2026-01-01T10:30:00Z", "ok", "x")]);
    let bad = Unavailable { name: "artifact", why: "no artifact store".into() };
    let r = report(&window("2026-01-01T10:00:00Z", "2026-01-01T12:00:00Z", 5), &[&bad, &ok], &CancelToken::new());
    assert_eq!(summaries(&r), ["x"]);
    assert_eq!(r.sources[0], SourceStat { source: "artifact".into(), error: "no artifact store".into(), ..SourceStat::default() });
    assert_eq!(r.errors(), ["artifact: no artifact store"]);
}

#[test]
fn a_cancelled_report_names_each_source_not_asked() {
    let cancel = CancelToken::new();
    cancel.cancel();
    let a = Fixed("a", vec![ev("2026-01-01T10:30:00Z", "a", "x")]);
    let r = report(&window("2026-01-01T10:00:00Z", "2026-01-01T12:00:00Z", 5), &[&a], &cancel);
    assert!(r.events.is_empty());
    assert_eq!(r.sources[0].error, "context canceled");
}

#[test]
fn the_report_prints_the_sketched_shape() {
    let src = AlertSource {
        fetch: |_: &Window| {
            Ok(vec![AlertRow {
                id: "al-1".into(),
                severity: "critical".into(),
                title: "Swap <growing>".into(),
                fired_at: utc("2026-01-01T10:10:00Z"),
                ..AlertRow::default()
            }])
        },
        cap: 2000,
    };
    let r = report(&window("2026-01-01T10:00:00Z", "2026-01-01T11:00:00Z", 5), &[&src], &CancelToken::new());
    let json = String::from_utf8(gojson::to_vec_indent(&r).expect("writes")).expect("utf8");
    let want = r#"{
  "from": "2026-01-01T10:00:00Z",
  "until": "2026-01-01T11:00:00Z",
  "bucket": "5m0s",
  "events": [
    {
      "time": "2026-01-01T10:10:00Z",
      "source": "alert",
      "severity": "error",
      "summary": "alert raised: Swap \u003cgrowing\u003e",
      "ref": {
        "kind": "alert",
        "id": "al-1"
      }
    }
  ],
  "series": [],
  "sources": [
    {
      "source": "alert",
      "count": 1,
      "truncated": false,
      "cap": 2000
    }
  ]
}"#;
    assert_eq!(json.trim_end(), want);
}

#[test]
fn alerts_give_raise_acknowledge_and_clear_events_and_flag_the_cap() {
    let src = AlertSource {
        fetch: |_: &Window| {
            Ok(vec![
                AlertRow {
                    id: "a".into(),
                    severity: "warn".into(),
                    title: "Load".into(),
                    fired_at: utc("2026-01-01T10:00:00Z"),
                    acked_at: Some(utc("2026-01-01T10:05:00Z")),
                    resolved_at: Some(utc("2026-01-01T10:20:00Z")),
                    ..AlertRow::default()
                },
                AlertRow { id: "b".into(), title: "Old".into(), fired_at: utc("2025-12-01T10:00:00Z"), ..AlertRow::default() },
            ])
        },
        cap: 2,
    };
    let r = report(&window("2026-01-01T09:00:00Z", "2026-01-01T11:00:00Z", 5), &[&src], &CancelToken::new());
    assert_eq!(summaries(&r), ["alert raised: Load", "alert acknowledged: Load", "alert cleared: Load"]);
    assert_eq!(r.events[0].severity, Severity::Warn);
    assert_eq!((r.sources[0].count, r.sources[0].truncated, r.sources[0].cap), (3, true, 2));
}

#[test]
fn snapshots_name_their_kind_and_label_and_refer_by_id() {
    let src = SnapshotSource {
        fetch: |_: &Window| {
            Ok(vec![
                SnapshotRow {
                    id: "s1".into(),
                    kind: "baseline".into(),
                    name: "clean".into(),
                    taken_at: utc("2026-01-01T10:00:00Z"),
                    ..SnapshotRow::default()
                },
                SnapshotRow { id: "s2".into(), kind: "live".into(), taken_at: utc("2026-01-01T10:30:00Z"), ..SnapshotRow::default() },
            ])
        },
        cap: 100,
    };
    let r = report(&window("2026-01-01T09:00:00Z", "2026-01-01T11:00:00Z", 5), &[&src], &CancelToken::new());
    assert_eq!(summaries(&r), ["baseline snapshot clean (s1)", "live snapshot s2"]);
    assert_eq!(r.events[1].ref_, Some(Ref { kind: "snapshot".into(), id: "s2".into(), ..Ref::default() }));
    assert!(!r.sources[0].truncated);
}

fn record(id: &str, kind: &str, pid: i64, created: &str) -> Record {
    Record {
        id: id.into(),
        kind: kind.into(),
        command: format!("spectra {kind}"),
        path: format!("/Users/user/.spectra/{id}"),
        pid,
        created_at: utc(created),
        ..Record::default()
    }
}

#[test]
fn artifacts_in_the_window_refer_by_id_and_path_newest_kept_at_the_cap() {
    let src = ArtifactSource {
        fetch: || {
            Ok(vec![
                record("art-old", "heap_dump", 7, "2026-01-01T08:00:00Z"),
                record("art-1", "flamegraph", 42, "2026-01-01T10:10:00Z"),
                record("art-2", "packet_capture", 0, "2026-01-01T10:20:00Z"),
                record("art-3", "process_sample", 42, "2026-01-01T10:30:00Z"),
                record("art-late", "jfr", 9, "2026-01-01T12:00:01Z"),
            ])
        },
        cap: 2,
    };
    let r = report(&window("2026-01-01T09:00:00Z", "2026-01-01T12:00:00Z", 5), &[&src], &CancelToken::new());
    assert_eq!(summaries(&r), ["packet_capture (spectra packet_capture)", "process_sample of pid 42 (spectra process_sample)"]);
    assert_eq!(
        r.events[1].ref_,
        Some(Ref { kind: "artifact".into(), id: "art-3".into(), pid: 42, path: "/Users/user/.spectra/art-3".into(), ..Ref::default() })
    );
    assert_eq!((r.sources[0].count, r.sources[0].truncated, r.sources[0].cap), (2, true, 2), "art-1 is cut");

    let all = ArtifactSource { fetch: src.fetch, cap: 3 };
    let r = report(&window("2026-01-01T09:00:00Z", "2026-01-01T12:00:00Z", 5), &[&all], &CancelToken::new());
    assert_eq!((r.sources[0].count, r.sources[0].truncated), (3, false), "exactly the cap is not cut");
    let json = String::from_utf8(gojson::to_vec(&r.events[1].ref_).expect("writes")).expect("utf8");
    assert_eq!(json, r#"{"kind":"artifact","id":"art-2","path":"/Users/user/.spectra/art-2"}"#, "no pid is left out");
}

#[test]
fn an_unreadable_manifest_is_the_artifact_sources_error() {
    let src = ArtifactSource { fetch: || Err("artifact manifest decode: bad".to_string()), cap: 10 };
    let r = report(&window("2026-01-01T09:00:00Z", "2026-01-01T12:00:00Z", 5), &[&src], &CancelToken::new());
    assert_eq!(r.errors(), ["artifact: artifact manifest decode: bad"]);
}

fn swept(file: &str, report: CrashReport) -> Swept {
    Swept { file: file.into(), report }
}

#[test]
fn crash_reports_keep_their_offset_and_classify_kills_and_hangs() {
    let src = CrashSource {
        fetch: || {
            Ok(vec![
                swept(
                    "/r/seg.ips",
                    CrashReport {
                        process: "Seg".into(),
                        kind: "crash".into(),
                        exception: "EXC_BAD_ACCESS".into(),
                        time: "2026-01-01 05:10:00.00 -0500".into(),
                        ..CrashReport::default()
                    },
                ),
                swept(
                    "/r/hang.ips",
                    CrashReport {
                        process: "Hung".into(),
                        kind: "hang".into(),
                        time: "2026-01-01 10:20:00.00 +0000".into(),
                        ..CrashReport::default()
                    },
                ),
                swept(
                    "/r/jet.ips",
                    CrashReport {
                        process: "Big".into(),
                        bug_type: "298".into(),
                        time: "2026-01-01 10:30:00.00 +0000".into(),
                        ..CrashReport::default()
                    },
                ),
                swept("/r/bad.ips", CrashReport { process: "NoTime".into(), time: "yesterday".into(), ..CrashReport::default() }),
            ])
        },
    };
    let r = report(&window("2026-01-01T10:00:00Z", "2026-01-01T11:00:00Z", 5), &[&src], &CancelToken::new());
    assert_eq!(summaries(&r), ["Seg crash: EXC_BAD_ACCESS", "Hung hang", "Big killed: jetsam / low-memory kill"]);
    assert_eq!(r.events[0].time.offset.seconds(), -5 * 3600);
    assert_eq!(r.events[0].time.instant, at("2026-01-01T10:10:00Z"));
    assert_eq!(r.events.iter().map(|e| e.severity).collect::<Vec<_>>(), [Severity::Error, Severity::Warn, Severity::Error]);
    assert_eq!(r.events[2].ref_.as_ref().map(|x| x.id.as_str()), Some("/r/jet.ips"));
}

#[test]
fn metrics_are_downsampled_to_one_point_per_bucket() {
    let src = MetricSource {
        scan: |w: &Window, visit: &mut MetricScan<'_>| {
            assert_eq!(w.from, utc("2026-01-01T10:00:00Z"));
            let readings = [
                ("2026-01-01T10:00:00Z", 1.0, 0.0),
                ("2026-01-01T10:01:00Z", 2.0, 2.0),
                ("2026-01-01T10:04:59Z", 3.0, 1.0),
                ("2026-01-01T10:12:00Z", 5.555, 0.0),
            ];
            for (t, load, pressure) in readings {
                visit(
                    at(t),
                    &[
                        Metric { name: "load1", value: load, agg: Agg::Mean },
                        Metric { name: "memory_pressure", value: pressure, agg: Agg::Max },
                        Metric { name: "nan", value: f64::NAN, agg: Agg::Mean },
                    ],
                );
            }
            Ok(())
        },
    };
    let r = report(&window("2026-01-01T10:00:00Z", "2026-01-01T11:00:00Z", 5), &[&src], &CancelToken::new());
    let names: Vec<&str> = r.series.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["load1", "memory_pressure"], "a metric with no finite reading has no series");
    assert_eq!(r.series[0].points, vec![(utc("2026-01-01T10:00:00Z"), 2.0), (utc("2026-01-01T10:10:00Z"), 5.56)]);
    assert_eq!(r.series[1].points, vec![(utc("2026-01-01T10:00:00Z"), 2.0), (utc("2026-01-01T10:10:00Z"), 0.0)]);
    assert_eq!(r.sources[0].count, 0);
}

#[test]
fn a_metric_scan_failure_is_the_sources_error() {
    let src = MetricSource { scan: |_: &Window, _: &mut MetricScan<'_>| Err("store: database is locked".to_string()) };
    let r = report(&window("2026-01-01T10:00:00Z", "2026-01-01T11:00:00Z", 5), &[&src], &CancelToken::new());
    assert_eq!(r.sources[0].error, "store: database is locked");
}

#[test]
fn process_starts_carry_a_pid_and_start_time_ref_in_a_window_only() {
    let p = spectra_host::process::Info {
        pid: 42,
        command: "node".into(),
        start_time: utc("2026-01-01T10:30:00Z"),
        ..spectra_host::process::Info::default()
    };
    let src = ProcessStartSource { procs: || vec![p.clone()] };
    let r = report(&window("2026-01-01T10:00:00Z", "2026-01-01T11:00:00Z", 5), &[&src], &CancelToken::new());
    let want = Ref { kind: "process".into(), pid: 42, start_time: Some(utc("2026-01-01T10:30:00Z")), ..Ref::default() };
    assert_eq!(r.events[0].ref_, Some(want));
    let (legacy, _) = crate::timeline::collect(at("2026-01-01T10:00:00Z"), &[&src]);
    assert_eq!(legacy.events[0].ref_, None, "the --since timeline keeps its recorded shape");
}

#[test]
fn a_bucket_far_from_the_start_keeps_its_time() {
    let start = at("1600-01-01T00:00:00Z");
    let minute = 60_000_000_000;
    let idx = i128::from(at("2026-11-01T00:00:00Z").duration_since(start).as_secs() / 60);
    assert_eq!(bucket_start(start, idx, minute), at("2026-11-01T00:00:00Z"));
}

#[test]
fn the_default_bucket_aims_for_a_few_hundred_points() {
    let minute = 60_000_000_000;
    assert_eq!(default_bucket(at("2026-01-01T00:00:00Z"), at("2026-01-08T00:00:00Z")), GoDuration(34 * minute));
    assert_eq!(default_bucket(at("2026-01-01T00:00:00Z"), at("2026-01-02T00:00:00Z")), GoDuration(5 * minute));
    assert_eq!(default_bucket(at("2026-01-01T00:00:00Z"), at("2026-01-01T01:00:00Z")), GoDuration(minute));
    assert_eq!(default_bucket(at("2026-01-02T00:00:00Z"), at("2026-01-01T00:00:00Z")), GoDuration(minute));
}

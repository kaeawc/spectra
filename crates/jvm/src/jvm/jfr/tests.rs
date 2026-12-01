//! Go's `jfr_summary_test.go` and `jfr_events_test.go`.

use super::*;
use crate::testrun::{FnRunner, fail, ok};

#[test]
fn parse_summary_reads_header_and_events() {
    let out = "Version: 2.1
Chunks: 1
Start: 2026-05-05 21:00:00 (UTC)
Duration: 60 s

Event Type                                   Count  Size (bytes)
---------------------------------------------------------------
jdk.CPULoad                                     60        1,920
jdk.ExecutionSample                          1,234       98,765
";
    let got = parse_summary("/tmp/test.jfr", out);
    assert_eq!((got.path.as_str(), got.version.as_str(), got.chunks, got.duration.as_str()), ("/tmp/test.jfr", "2.1", 1, "60 s"));
    assert_eq!(got.start, "2026-05-05 21:00:00 (UTC)");
    assert_eq!(got.events.len(), 2, "{:?}", got.events);
    assert_eq!(got.events[1], EventSummary { event_type: "jdk.ExecutionSample".into(), count: 1234, size_bytes: 98765 });
    assert!(got.metadata.is_empty());
}

#[test]
fn summarize_runs_jfr_summary() {
    let run = FnRunner::new(|_, _| ok("Version: 2.1\nChunks: 1\njdk.CPULoad 3 96\n"));
    let got = summarize("/tmp/test.jfr", &run).expect("summary");
    assert_eq!(run.calls(), vec![vec!["jfr", "summary", "/tmp/test.jfr"]]);
    assert_eq!(got.events.len(), 1);
    assert_eq!(got.events[0].count, 3);
}

#[test]
fn summarize_propagates_runner_error() {
    let run = FnRunner::new(|_, _| fail("no jfr"));
    assert_eq!(summarize("/tmp/test.jfr", &run), Err("no jfr".into()));
}

#[test]
fn parse_view_table() {
    let out = "
Longest GC Pauses

Start Time                 Duration  GC Cause
------------------------------------------------
21:00:01.123               45.1 ms   Allocation Failure
21:00:15.002               12.3 ms   Metadata GC Threshold
";
    let got = parse_view("/tmp/test.jfr", VIEW_GC_PAUSES, out);
    assert_eq!((got.path.as_str(), got.view.as_str()), ("/tmp/test.jfr", VIEW_GC_PAUSES));
    assert_eq!(got.tables.len(), 1, "{:?}", got.tables);
    let t = &got.tables[0];
    assert_eq!(t.title, "Longest GC Pauses");
    assert_eq!(t.columns, ["Start Time", "Duration", "GC Cause"]);
    assert_eq!(t.rows.len(), 2);
    assert_eq!((t.rows[0]["Duration"].as_str(), t.rows[0]["GC Cause"].as_str()), ("45.1 ms", "Allocation Failure"));
}

#[test]
fn parse_view_tables_split_by_separator_and_blank_lines() {
    let out = "Title A\nA  B\n----\n1  2\n3  4\n----\n5  6\n\nOnly\nC  D\n-----\nx  y";
    let got = parse_view("/r.jfr", "v", out);
    let shape: Vec<(&str, Vec<&str>, usize)> =
        got.tables.iter().map(|t| (t.title.as_str(), t.columns.iter().map(String::as_str).collect(), t.rows.len())).collect();
    assert_eq!(shape, vec![("Title A", vec!["A", "B"], 2), ("", vec!["3", "4"], 1), ("Only", vec!["C", "D"], 1)]);
}

#[test]
fn view_runs_jfr_view() {
    let run = FnRunner::new(|_, _| ok("Method  Samples\n---------------\nmain    10\n"));
    let got = view("/tmp/test.jfr", VIEW_HOT_METHODS, &run).expect("view");
    assert_eq!(run.calls(), vec![vec!["jfr", "view", VIEW_HOT_METHODS, "/tmp/test.jfr"]]);
    assert_eq!(got.tables[0].rows[0]["Method"], "main");
}

#[test]
fn analyze_collects_views_and_narrative() {
    let run = FnRunner::new(|name: &str, args: &[String]| {
        assert_eq!(name, "jfr");
        match (args[0].as_str(), args.get(1).map(String::as_str)) {
            ("summary", _) => ok("Version: 2.1\njdk.GarbageCollection 2 64\njdk.ObjectAllocationInNewTLAB 50 800\n"),
            ("view", Some(VIEW_GC_PAUSES)) => ok("Start Time  Duration\n--------------------\n21:00:01    45 ms\n"),
            ("view", Some(VIEW_ALLOCATION_SITE)) => ok("Class  Bytes\n------------\nbyte[]  1024\n"),
            _ => fail(format!("unexpected args {args:?}")),
        }
    });
    let got = analyze("/tmp/test.jfr", &[VIEW_GC_PAUSES.into(), VIEW_ALLOCATION_SITE.into()], &run).expect("analyze");
    assert_eq!(got.views.len(), 2);
    assert_eq!((got.artifact.kind.as_str(), got.artifact.runtime.as_str(), got.artifact.architecture.as_str()), ("jfr", "jvm", "java"));
    assert_eq!(got.narrative.len(), 4, "{:?}", got.narrative);
    assert_eq!(got.narrative[2].detail, "Duration=45 ms Start Time=21:00:01");
}

#[test]
fn analyzer_implements_recording_analyzer() {
    let run = FnRunner::new(|_, args: &[String]| match args[0].as_str() {
        "summary" => ok("Version: 2.1\n"),
        _ => ok("Method  Samples\n---------------\nmain    10\n"),
    });
    let analyzer = JfrAnalyzer { runner: &run, views: Vec::new() };
    let a: &dyn Analyzer<Summary> = &analyzer;
    let got = a.analyze_recording("/tmp/test.jfr", &recording::Options { views: vec![VIEW_HOT_METHODS.into()] }).expect("analyze");
    assert_eq!(got.artifact.kind, "jfr");
    assert_eq!(got.views.len(), 1);
    assert_eq!(got.views[0].view, VIEW_HOT_METHODS);
}

#[test]
fn analyze_propagates_view_error() {
    let run = FnRunner::new(|_, args: &[String]| if args[0] == "summary" { ok("Version: 2.1\n") } else { fail("view failed") });
    assert_eq!(analyze("/tmp/test.jfr", &[VIEW_GC_PAUSES.into()], &run), Err("view gc-pauses: view failed".into()));
}

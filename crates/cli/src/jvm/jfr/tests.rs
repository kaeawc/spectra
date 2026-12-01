//! Go's `jvm_jfr_test.go`, and the summary text.

use spectra_jvm::jvm::jfr::{EventSummary, VIEW_GC_PAUSES, parse_view};
use spectra_jvm::recording::{Finding, View};

use super::*;

const SAMPLE_VIEW: &str = "
Longest GC Pauses

Start Time                 Duration  GC Cause
------------------------------------------------
21:00:01.123               45.1 ms   Allocation Failure
21:00:15.002               12.3 ms   Metadata GC Threshold
";

fn text(f: impl FnOnce(&mut Vec<u8>) -> io::Result<()>) -> String {
    let mut out = Vec::new();
    f(&mut out).expect("write");
    String::from_utf8(out).expect("utf8")
}

#[test]
fn view_renders_table() {
    let v = parse_view("/tmp/rec.jfr", VIEW_GC_PAUSES, SAMPLE_VIEW);
    assert!(!v.tables.is_empty());
    assert_eq!(
        text(|w| write_view(w, &v)),
        "JFR view \"gc-pauses\" (/tmp/rec.jfr)\n  Longest GC Pauses\n    Start Time | Duration | GC Cause\n    21:00:01.123 | 45.1 ms | Allocation Failure\n    21:00:15.002 | 12.3 ms | Metadata GC Threshold\n"
    );
    let empty = View { path: "/r.jfr".into(), view: "file-io".into(), ..View::default() };
    assert_eq!(text(|w| write_view(w, &empty)), "JFR view \"file-io\" (/r.jfr)\n  (no tables parsed)\n");
}

#[test]
fn analysis_renders_findings() {
    let mut a = JfrAnalysis::default();
    a.artifact.path = "/tmp/rec.jfr".into();
    a.narrative = vec![Finding {
        area: "gc".into(),
        severity: "warn".into(),
        summary: "long GC pause observed".into(),
        detail: "45.1 ms allocation failure".into(),
    }];
    a.views = vec![View { view: VIEW_GC_PAUSES.into(), ..View::default() }];
    assert_eq!(
        text(|w| write_analysis(w, &a)),
        "JFR analysis: /tmp/rec.jfr\n  Findings (1):\n    [warn] gc: long GC pause observed\n      45.1 ms allocation failure\n  Views: gc-pauses\n"
    );
}

#[test]
fn analysis_without_findings() {
    assert!(text(|w| write_analysis(w, &JfrAnalysis::default())).contains("No incident findings."));
}

#[test]
fn summary_truncates_long_event_types() {
    let s = Summary {
        path: "/r.jfr".into(),
        chunks: 2,
        events: vec![EventSummary { event_type: "x".repeat(50), count: 3, size_bytes: 96 }],
        ..Summary::default()
    };
    let got = text(|w| write_summary(w, &s));
    assert!(got.starts_with("File      /r.jfr\nVersion   -\nChunks    2\nStart     -\nDuration  -\n\nEvents:\n"), "{got}");
    assert!(got.ends_with(&format!("{}… {:>10} {:>12}\n", "x".repeat(47), 3, 96)), "{got}");
}

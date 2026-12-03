//! The history report types read the JSON the build writes: each captured contract answer reads
//! back and writes out byte-identical, and a Go `null` slice reads as empty.

use serde::Serialize;
use serde::de::DeserializeOwned;
use spectra_base::gojson;
use spectra_store::anomaly::Finding;
use spectra_store::diff::{ChangeKind, Result as Diff};
use spectra_store::store::SnapshotRow;
use spectra_store::timeline::{Event, Severity, Timeline};

/// `json` read as `T` and written as `spectra ... --json` writes it.
fn again<T: Serialize + DeserializeOwned>(json: &str) -> (T, String) {
    let value: T = serde_json::from_str(json).expect("the captured answer reads");
    let out = String::from_utf8(gojson::to_vec_indent(&value).expect("writes")).expect("utf8");
    (value, out)
}

fn assert_round_trip<T: Serialize + DeserializeOwned>(json: &str) -> T {
    let (value, out) = again::<T>(json);
    assert_eq!(out.trim_end(), json.trim_end());
    value
}

#[test]
fn diffs_round_trip() {
    let d: Diff = assert_round_trip(include_str!("../../../contract/cases/diff/json/expected.stdout"));
    assert!(d.has_changes());
    assert!(d.sections.iter().flat_map(|s| &s.changes).any(|c| c.kind == ChangeKind::Changed));
    for json in [
        include_str!("../../../contract/cases/diff/since-json/expected.stdout"),
        include_str!("../../../contract/cases/diff/baseline-live-json/expected.stdout"),
        include_str!("../../../contract/cases/diff/identical-json/expected.stdout"),
        include_str!("../../../contract/cases/diff/null-blob-json/expected.stdout"),
    ] {
        assert_round_trip::<Diff>(json);
    }
}

#[test]
fn a_section_with_null_changes_reads_empty() {
    let d: Diff =
        serde_json::from_str(r#"{"AID":"a","BID":"b","Sections":[{"Name":"host","Changes":null},{"Name":"vpn"}]}"#).expect("reads");
    assert_eq!(d.sections.len(), 2);
    assert!(d.sections.iter().all(|s| s.changes.is_empty()));
    let none: Diff = serde_json::from_str(r#"{"AID":"a","BID":"b","Sections":null}"#).expect("reads");
    assert!(none.sections.is_empty());
}

#[test]
fn anomalies_round_trip() {
    let found: Vec<Finding> = assert_round_trip(include_str!("../../../contract/cases/anomalies/json/expected.stdout"));
    assert!(!found.is_empty());
    assert_round_trip::<Vec<Finding>>(include_str!("../../../contract/cases/anomalies/json-clean/expected.stdout"));
}

#[test]
fn anomalies_null_is_none() {
    let none: Option<Vec<Finding>> = serde_json::from_str("null").expect("reads");
    assert!(none.is_none());
}

#[test]
fn timeline_events_round_trip() {
    let json = include_str!("../../../contract/cases/timeline/darwin-json/expected.stdout");
    let t: Timeline = serde_json::from_str(json).expect("the captured answer reads");
    assert!(!t.events.is_empty());
    assert_eq!(String::from_utf8(gojson::to_vec_indent(&t).expect("writes")).expect("utf8").trim_end(), json.trim_end());
    let event: Event =
        serde_json::from_str(r#"{"time":"2026-11-20T05:42:05-06:00","source":"log","severity":"warn","summary":"x"}"#).expect("reads");
    assert_eq!(event.severity, Severity::Warn);
}

#[test]
fn snapshot_rows_round_trip() {
    let rows: Vec<SnapshotRow> = assert_round_trip(include_str!("../../../contract/cases/snapshot/list-json/expected.stdout"));
    assert!(!rows.is_empty());
}

#[test]
fn a_timeline_with_null_events_reads_empty() {
    for json in [r#"{"events":null}"#, "{}"] {
        let t: Timeline = serde_json::from_str(json).expect("reads");
        assert!(t.events.is_empty());
    }
}

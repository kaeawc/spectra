//! `whatswrong`'s report reads the JSON `spectra whatswrong --json` writes: each captured
//! contract answer reads back and writes out byte-identical, and a `null` (or missing) slice
//! reads as empty.

use spectra_base::gojson;
use spectra_rules::whatswrong::Report;

macro_rules! case {
    ($name:literal) => {
        ($name, include_str!(concat!("../../../contract/cases/whatswrong/", $name, "/expected.stdout")))
    };
}

#[test]
fn captured_reports_round_trip() {
    let mut any_cause = false;
    let mut any_family = false;
    for (name, json) in [
        case!("busy-json"),
        case!("healthy-json"),
        case!("daemon-json"),
        case!("daemon-disabled-json"),
        case!("daemon-samples-fail-json"),
        case!("swap-json"),
        case!("unknown-json"),
        case!("warn-json"),
        case!("xpc-json"),
    ] {
        let report: Report = serde_json::from_str(json).unwrap_or_else(|e| panic!("{name}: {e}"));
        let out = String::from_utf8(gojson::to_vec_indent(&report).expect("writes")).expect("utf8");
        assert_eq!(out.trim_end(), json.trim_end(), "{name}");
        any_cause |= !report.causes.is_empty();
        any_family |= !report.families.is_empty();
    }
    assert!(any_cause && any_family);
}

#[test]
fn null_and_missing_slices_read_empty() {
    for json in [
        r#"{"causes":null,"families":null,"daemon_alerts":null,"signals":{"load":{},"power":{"assertions":null}}}"#,
        r#"{"signals":{}}"#,
        "{}",
    ] {
        let r: Report = serde_json::from_str(json).expect("reads");
        assert!(r.causes.is_empty() && r.families.is_empty() && r.daemon_alerts.is_empty(), "{json}");
    }
    let r: Report = serde_json::from_str(r#"{"causes":[],"families":[{"key":"k","heaviest":null}]}"#).expect("reads");
    assert!(r.families[0].heaviest.is_empty());
}

//! Ports of `internal/updates/install_history_test.go` and `install_log_test.go`.

use std::io::Write;

use spectra_base::proc::{FakeRunner, Output, match_exact};

use super::*;
use crate::testfs::MemFs;

const HISTORY: &str = include_str!("../../testdata/updates/install_history.xml");
const PREPARED: &str = "2026-05-01 10:00:00-05 mac softwareupdated[100]: SUOSUBackgroundDownloadEvaluator: <SUOSUMajorProduct: MSU_UPDATE_25F71_patch_26.5_major>(Title:macOS Tahoe 26.5 Version:26.5, Identifier:(null), IconSize:1052006, Size:123456789, Deferred:0) is already prepared";
const PREVIOUS: &str = "2026-06-01 13:14:29-05 mac softwareupdated[93419]: Previous: SUMacControllerDescriptor(UUID:7B97 SU:macOS Sequoia 15.7.7 24G720 (Customer)(SU) SFR:macOS Sequoia 15.7.7 24G720 (Customer) BRAIN:24G720)";
const CURRENT: &str = "2026-06-01 13:14:29-05 mac softwareupdated[93419]: Current: SUMacControllerDescriptor(UUID:7B97 SU:macOS Tahoe 26.5 25F71 (Customer)(SU) SFR:macOS Tahoe 26.5 25F71 (Customer) BRAIN:25F71)";

fn at(s: &str) -> Timestamp {
    s.parse().expect("time")
}

// Go: TestCollectHistoryUnsupportedOffDarwin.
#[test]
fn collect_history_unsupported_off_darwin() {
    let runner = FakeRunner::new();
    assert!(collect(Kind::Linux, &runner, GoTime::zero()).is_err_and(|e| e.contains("unsupported on host OS")));
    assert!(runner.calls().is_empty(), "system_profiler must not run off Darwin");
}

// Go: TestParseInstallHistoryFixture.
#[test]
fn parse_install_history_fixture() {
    let collected = GoTime::utc(at("2026-06-01T12:00:00Z"));
    let h = parse_install_history(HISTORY.as_bytes(), collected).expect("parse");
    assert_eq!(h.collected_at, collected);
    let entries = h.entries.expect("entries");
    assert_eq!(entries.len(), 2);
    let first = &entries[0];
    assert_eq!((first.name.as_str(), first.version.as_str(), first.source.as_str()), ("XProtectPlistConfigData", "5278", "Apple"));
    assert_eq!(first.package_ids, vec!["com.apple.pkg.XProtectPlistConfigData_10_15.16U5278"]);
    assert_eq!(entries[1].source, "3rd Party");
    assert!(parse_install_history(b"", collected).is_err_and(|e| e.contains("`dictionary'")), "blank is an empty dictionary to Go");
    assert!(parse_install_history(b"<plist><dict/></plist>", collected).is_err_and(|e| e.contains("type mismatch")));
}

// Go: TestFilterHistory.
#[test]
fn filter_history_by_since_source_and_grep() {
    let e = |name: &str, source: &str, version: &str, date: &str| InstallEntry {
        name: name.into(),
        source: source.into(),
        version: version.into(),
        install_date: GoTime::utc(at(date)),
        ..InstallEntry::default()
    };
    let h = InstallHistory {
        entries: Some(vec![
            e("Apple Config", "Apple", "", "2026-05-18T00:00:00Z"),
            e("ExampleTool", "3rd Party", "1.2.3", "2026-05-20T00:00:00Z"),
        ]),
        ..InstallHistory::default()
    };
    let q = HistoryQuery { since: Some(at("2026-05-19T00:00:00Z")), source: "third-party".into(), grep: r"Example.*1\.2".into() };
    let got = filter_history(&h, &q).expect("filter").entries.expect("entries");
    assert!(got.len() == 1 && got[0].name == "ExampleTool");
    assert_eq!(
        filter_history(&h, &HistoryQuery { source: "bad".into(), ..HistoryQuery::default() }).err().as_deref(),
        Some("source must be apple or third-party")
    );
    assert_eq!(
        filter_history(&h, &HistoryQuery { grep: "[".into(), ..HistoryQuery::default() }).err().as_deref(),
        Some("grep: error parsing regexp: missing closing ]: `[`")
    );
    assert_eq!(filter_history(&h, &HistoryQuery { grep: "nothing".into(), ..HistoryQuery::default() }).expect("filter").entries, None);
}

// Go: TestCollectHistoryUsesRunnerOnce.
#[test]
fn collect_history_uses_runner_once() {
    let runner = FakeRunner::new();
    runner.on_stdout(match_exact("system_profiler", &["-xml", "SPInstallHistoryDataType"]), HISTORY);
    let h = collect(Kind::Darwin, &runner, GoTime::zero()).expect("collect");
    assert_eq!(runner.calls().len(), 1);
    assert_eq!(h.entries.map(|e| e.len()), Some(2));
    let failing = FakeRunner::new();
    failing.on(match_exact("system_profiler", &["-xml", "SPInstallHistoryDataType"]), Output { exit_code: 1, ..Output::default() });
    assert_eq!(collect(Kind::Darwin, &failing, GoTime::zero()).err().as_deref(), Some("exit status 1"));
}

// Go: TestQueryInstallLogUnsupportedOffDarwin. Linux reads its package managers' logs now
// (#1028), so with none there it finds nothing rather than refusing.
#[test]
fn query_install_log_on_linux_reads_no_install_log() {
    let fs = MemFs::new();
    fs.file(INSTALL_LOG, "2026-05-01 10:00:00-05 mac installd[1]: PackageKit: Installed x\n");
    assert_eq!(query_install_log(&fs, &Query { os: Kind::Linux, ..Query::default() }), Ok(LogResult::default()));
}

// Go: TestParseInstallLogLine.
#[test]
fn parse_install_log_line_fields() {
    let e = parse_install_log_line(PREPARED).expect("parse");
    assert_eq!((e.process.as_str(), e.pid, e.hostname.as_str()), ("softwareupdated", 100, "mac"));
    assert_eq!(e.timestamp.to_string(), "2026-05-01T10:00:00-05:00");
    assert!(parse_install_log_line("2026-13-01 10:00:00-05 mac p[1]: x").is_none());
    assert!(parse_install_log_line("no timestamp").is_none());
}

// Go: TestParseMajorUpdatePrepared.
#[test]
fn parse_major_update_prepared_fields() {
    let got = parse_major_update_prepared(PREPARED).expect("prepared");
    assert_eq!(got.asset_id, "MSU_UPDATE_25F71_patch_26.5_major");
    assert_eq!((got.title.as_str(), got.version.as_str(), got.size_bytes), ("macOS Tahoe 26.5", "26.5", 123_456_789));
}

// Go: TestParseOSControllerTransition.
#[test]
fn parse_os_controller_transition_labels() {
    assert_eq!(parse_os_controller_transition(PREVIOUS).map(|t| t.previous_label), Some("macOS Sequoia 15.7.7 24G720".into()));
    assert_eq!(parse_os_controller_transition(CURRENT).map(|t| t.current_label), Some("macOS Tahoe 26.5 25F71".into()));
    assert!(parse_os_controller_transition("nothing here").is_none());
}

fn gzip(data: &str) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data.as_bytes()).expect("write");
    enc.finish().expect("finish")
}

// Go: TestQueryInstallLogReadsGzip.
#[test]
fn query_install_log_reads_gzip() {
    let fs = MemFs::new();
    fs.file("/d/install.log", format!("{PREPARED}\n"));
    fs.file("/d/install.log.1.gz", gzip(&format!("{CURRENT}\n")));
    let q = Query {
        os: Kind::Darwin,
        since: Some(at("2026-01-01T00:00:00Z")),
        max_lines: 10,
        paths: vec!["/d/install.log".into(), "/d/install.log.1.gz".into()],
        ..Query::default()
    };
    let r = query_install_log(&fs, &q).expect("query");
    assert_eq!(r.entries.map(|e| e.len()), Some(2));
    assert_eq!(r.files_read.map(|f| f.len()), Some(2));
}

#[test]
fn query_install_log_defaults_truncation_and_skips() {
    let fs = MemFs::new();
    fs.file("/var/log/install.log", format!("{CURRENT}\n{PREPARED}\r\n"));
    fs.file("/var/log/install.log.0.gz", gzip(&format!("{PREVIOUS}\n")));
    fs.file("/var/log/install.log.9.gz", "not gzip");
    fs.file("/var/log/install.log.txt", format!("{PREVIOUS}\n"));
    let q = Query { os: Kind::Darwin, ..Query::default() };
    let r = query_install_log(&fs, &q).expect("query");
    assert_eq!(r.files_read, Some(vec!["/var/log/install.log".to_string(), "/var/log/install.log.0.gz".to_string()]));
    let entries = r.entries.expect("entries");
    assert_eq!(entries.len(), 3);
    assert!(entries[0].message.contains("SUOSUMajorProduct"), "sorted by time");
    let r = query_install_log(&fs, &Query { max_lines: 1, ..q.clone() }).expect("query");
    assert!(r.truncated && r.entries.map(|e| e.len()) == Some(1));
    let r = query_install_log(&fs, &Query { grep: "Sequoia".into(), process: "softwareupdated".into(), ..q.clone() }).expect("query");
    assert_eq!(r.entries.map(|e| e.len()), Some(1));
    let r = query_install_log(&fs, &Query { since: Some(at("2026-05-15T00:00:00Z")), ..q }).expect("query");
    assert_eq!(r.entries.map(|e| e.len()), Some(2));
}

//! Ports of `internal/logquery/show_test.go` and `stream_test.go`.

use spectra_base::clock::FakeClock;
use spectra_base::proc::{FakeRunner, Output, match_prefix};

use super::*;

const NDJSON: &str = concat!(
    r#"{"timestamp":"2026-06-01 13:27:26.997252-0500","messageType":"Info","eventType":"logEvent","processImagePath":"/usr/libexec/backupd","senderImagePath":"/usr/libexec/backupd","processID":123,"threadID":7,"eventMessage":"fs_snapshot_list failed","formatString":"%{public}s","activityIdentifier":9,"parentActivityIdentifier":8,"traceID":6}"#,
    "\n",
    r#"{"timestamp":"2026-06-01 13:27:27.000000-0500","messageType":"Error","eventType":"logEvent","processImagePath":"/usr/libexec/backupd","processID":123,"eventMessage":"Snapshot deletion not completed"}"#,
    "\n"
);

fn darwin(q: Query) -> Query {
    Query { os: Kind::Darwin, ..q }
}

fn clock() -> FakeClock {
    FakeClock::new(jiff::Timestamp::UNIX_EPOCH)
}

// Go: TestRunParsesNDJSONAndStderrClockWarning.
#[test]
fn run_parses_ndjson_and_the_clock_warning() {
    let r = FakeRunner::new();
    r.on(match_prefix(LOG, &["show"]), Output { stdout: NDJSON.into(), stderr: b"Wall Clock adjustment detected".to_vec(), exit_code: 0 });
    let q = darwin(Query { process: "backupd".into(), last: GoDuration(MINUTE), max_rows: 10, ..Query::default() });
    let res = run(&r, &clock(), &q).expect("run");
    let entries = res.entries.expect("entries");
    assert_eq!(entries.len(), 2);
    let e = &entries[0];
    assert_eq!((e.process.as_str(), e.pid, e.log_type.as_str()), ("backupd", 123, "Info"));
    assert_eq!(e.timestamp.to_string(), "2026-06-01T13:27:26.997252-05:00");
    assert!(res.clock.wall_clock_adjusted);
    assert_eq!(r.calls()[0].args, build_args(&with_defaults(q)));
}

// Go: TestRunRejectsLargeWindow.
#[test]
fn run_rejects_a_large_window() {
    let r = FakeRunner::new();
    let err = run(&r, &clock(), &darwin(Query { last: GoDuration(30 * 24 * HOUR), ..Query::default() })).expect_err("window");
    assert_eq!(err, Error::WindowTooLarge(GoDuration(30 * 24 * HOUR), GoDuration(24 * HOUR)));
    assert!(
        run(&r, &clock(), &darwin(Query { last: GoDuration(30 * 24 * HOUR), allow_long_window: true, ..Query::default() }))
            .is_err_and(|e| matches!(e, Error::Run(_)))
    );
}

// Go: TestRunRejectsUnsafePredicate.
#[test]
fn run_rejects_an_unsafe_predicate() {
    let r = FakeRunner::new();
    assert_eq!(
        run(&r, &clock(), &darwin(Query { predicate: r#"eventMessage CONTAINS "x""#.into(), ..Query::default() })),
        Err(Error::UnsafePredicate)
    );
    assert!(r.calls().is_empty());
}

// Go: TestRunHonorsMaxRows.
#[test]
fn run_honors_max_rows() {
    let r = FakeRunner::new();
    r.on_stdout(match_prefix(LOG, &["show"]), NDJSON.repeat(60));
    let res = run(&r, &clock(), &darwin(Query { last: GoDuration(MINUTE), max_rows: 100, ..Query::default() })).expect("run");
    assert!(res.truncated && res.entries.map(|e| e.len()) == Some(100));
}

// Go: TestBuildPredicate.
#[test]
fn build_predicate_escapes_and_joins() {
    let got = build_predicate(&Query {
        process: r#"backup"d"#.into(),
        subsystem: "com.apple.TimeMachine".into(),
        min_level: "Error".into(),
        ..Query::default()
    });
    assert_eq!(
        got,
        r#"process == "backup\"d" AND subsystem == "com.apple.TimeMachine" AND (messageType == "Error" OR messageType == "Fault")"#
    );
    assert_eq!(build_predicate(&Query { min_level: "Debug".into(), predicate: "a == 1".into(), ..Query::default() }), "(a == 1)");
}

#[test]
fn build_args_pick_last_or_a_window() {
    assert_eq!(duration_arg(GoDuration(2 * HOUR)), "2h");
    assert_eq!(duration_arg(GoDuration(90 * MINUTE)), "90m");
    assert_eq!(duration_arg(GoDuration(90 * SECOND + 5)), "90s");
    let args = build_args(&Query { last: GoDuration(-1), ..Query::default() });
    assert_eq!(args[4..], ["--start", "0001-01-01 00:00:00", "--end", "0001-01-01 00:00:00"]);
}

// Go: TestRunAndStreamUnsupportedOffDarwin, before Linux read the journal: Linux runs
// journalctl and never `log`.
#[test]
fn linux_runs_journalctl_not_log() {
    let r = FakeRunner::new();
    r.on(Box::new(|c| c.name == journal::JOURNALCTL), Output::default());
    assert_eq!(run(&r, &clock(), &Query { os: Kind::Linux, ..Query::default() }).map(|res| res.entries), Ok(None));
    assert_eq!(stream(&r, &Query { os: Kind::Linux, ..Query::default() }, &CancelToken::new(), &mut |_| {}), Ok(()));
    let calls = r.calls();
    assert_eq!(calls.len(), 2);
    assert!(calls.iter().all(|c| c.name == journal::JOURNALCTL), "log must not run on Linux: {calls:?}");
}

#[test]
fn darwin_runs_log_not_journalctl() {
    let r = FakeRunner::new();
    r.on(match_prefix(LOG, &["show"]), Output { stdout: NDJSON.into(), ..Output::default() });
    let res = run(&r, &clock(), &darwin(Query::default())).expect("run");
    assert_eq!(res.entries.map(|e| e.len()), Some(2));
    assert!(r.calls().iter().all(|c| c.name == LOG), "journalctl must not run on macOS");
}

// Go: TestStreamReaderEmitsEntries.
#[test]
fn stream_emits_entries_and_skips_banners() {
    let r = FakeRunner::new();
    r.on_stdout(match_prefix(LOG, &["stream"]), format!("Filtering the log data using process == kernel\n{NDJSON}"));
    let mut got = Vec::new();
    stream(&r, &darwin(Query::default()), &CancelToken::new(), &mut |e| got.push(e)).expect("stream");
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].event_message, "fs_snapshot_list failed");
}

// Go: TestStreamReaderReportsDecodeError.
#[test]
fn stream_reports_a_decode_error() {
    let r = FakeRunner::new();
    r.on_stdout(match_prefix(LOG, &["stream"]), "{bad json}\n");
    assert!(matches!(stream(&r, &darwin(Query::default()), &CancelToken::new(), &mut |_| {}), Err(Error::Run(_))));
}

// Go: TestBuildStreamArgs.
#[test]
fn build_stream_args_carry_the_predicate() {
    let got = build_stream_args(&Query { process: "kernel".into(), min_level: "Error".into(), ..Query::default() }).join(" ");
    assert!(got.contains("stream") && got.contains(r#"process == "kernel""#) && got.contains(r#"messageType == "Error""#), "{got}");
}

// Go: TestStreamRejectsUnsafePredicate.
#[test]
fn stream_rejects_an_unsafe_predicate() {
    let r = FakeRunner::new();
    assert_eq!(
        stream(&r, &darwin(Query { predicate: "x".into(), ..Query::default() }), &CancelToken::new(), &mut |_| {}),
        Err(Error::UnsafePredicate)
    );
}

#[test]
fn entries_decode_like_encoding_json() {
    let e = parse_log_entry(br#"{"PROCESSID":5,"processImagePath":"","eventMessage":null,"timestamp":"2026-01-02T03:04:05.5Z"}"#)
        .expect("decode");
    assert_eq!((e.pid, e.process.as_str(), e.sender.as_str()), (5, ".", "."));
    assert_eq!(e.timestamp.to_string(), "2026-01-02T03:04:05.5Z");
    assert!(parse_log_entry(br#"{"processID":"x"}"#).is_err());
    assert!(parse_log_entry(br#"{"threadID":-1}"#).is_err());
    assert_eq!(parse_log_entry(b"null").expect("null").pid, 0);
    assert!(parse_log_timestamp("2026-01-02 03:04:05-0600").is_some_and(|t| t.to_string() == "2026-01-02T03:04:05-06:00"));
    assert!(
        parse_log_timestamp("2026-01-02 03:04:05.1234567891-0600").is_some_and(|t| t.to_string() == "2026-01-02T03:04:05.123456789-06:00")
    );
    assert!(parse_log_timestamp("yesterday").is_none());
}

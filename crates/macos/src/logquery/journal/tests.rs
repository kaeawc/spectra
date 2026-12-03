use spectra_base::clock::FakeClock;
use spectra_base::proc::{FakeRunner, Output};

use super::*;

/// `journalctl --output=json` lines in the shape systemd 255 writes them: a system unit, a kernel
/// message, a stdout line whose MESSAGE holds escape bytes (so it is a byte array), and a
/// syslog entry with a repeated MESSAGE (an array of strings) and a `null` field.
const ENTRIES: &str = include_str!("../../../testdata/journal/entries.jsonl");

fn now() -> jiff::Timestamp {
    "2026-11-23T10:00:00Z".parse().expect("time")
}

fn linux(q: Query) -> Query {
    Query { os: Kind::Linux, ..q }
}

fn journalctl(r: &FakeRunner, out: Output) {
    r.on(Box::new(|c| c.name == JOURNALCTL), out);
}

#[test]
fn entries_decode_into_log_entries() {
    let res = parse_json_lines(ENTRIES.as_bytes(), 100);
    let entries = res.entries.expect("entries");
    assert_eq!(entries.len(), 4);
    assert!(!res.truncated);

    let e = &entries[0];
    assert_eq!(e.timestamp.to_string(), "2026-11-23T09:15:00.123456Z");
    assert_eq!((e.process.as_str(), e.pid, e.subsystem.as_str()), ("systemd", 1, "init.scope"));
    assert_eq!((e.log_type.as_str(), e.message_type.as_str()), ("Error", "Error"));
    assert_eq!((e.sender.as_str(), e.sender_image_path.as_str()), ("systemd", "/usr/lib/systemd/systemd"));
    assert_eq!(e.event_message, "Failed to start docker.service - Docker Application Container Engine.");

    let k = &entries[1];
    assert_eq!((k.process.as_str(), k.pid, k.log_type.as_str(), k.subsystem.as_str()), ("kernel", 0, "Fault", ""));
    assert_eq!((k.sender.as_str(), k.sender_image_path.as_str()), ("", ""), "no _EXE leaves the sender empty");

    let g = &entries[2];
    assert_eq!(g.event_message, "build \u{1b}[32mok\u{1b}[0m", "a byte-array MESSAGE decodes as text");
    assert_eq!((g.process.as_str(), g.pid, g.log_type.as_str()), ("gradle", 4242, "Info"));
    assert_eq!(g.subsystem, "user@1000.service", "the system unit wins over the user unit");

    let s = &entries[3];
    assert_eq!(s.event_message, "Connection closed by 10.0.0.9 port 51234", "a repeated field keeps its first value");
    assert_eq!((s.pid, s.log_type.as_str()), (777, "Default"), "SYSLOG_PID stands in for a missing _PID");
}

#[test]
fn the_json_keeps_the_log_entry_shape() {
    let res = parse_json_lines(ENTRIES.lines().next().expect("line").as_bytes(), 10);
    let got = serde_json::to_string(&res.entries.expect("entries")[0]).expect("json");
    assert_eq!(
        got,
        r#"{"timestamp":"2026-11-23T09:15:00.123456Z","process":"systemd","pid":1,"sender":"systemd","sender_image_path":"/usr/lib/systemd/systemd","subsystem":"init.scope","log_type":"Error","message_type":"Error","event_message":"Failed to start docker.service - Docker Application Container Engine."}"#
    );
}

#[test]
fn priorities_map_to_log_levels() {
    let got: Vec<&str> = ["0", "1", "2", "3", "4", "5", "6", "7", "", "x", "8"].iter().map(|p| priority_level(p)).collect();
    assert_eq!(got, ["Fault", "Fault", "Fault", "Error", "Default", "Default", "Info", "Debug", "", "", ""]);
}

#[test]
fn bad_lines_are_skipped_and_max_rows_truncates() {
    let data = format!("-- No entries --\n{{not json\n[1,2]\n{{\"MESSAGE\":\"no timestamp\"}}\n{ENTRIES}");
    let res = parse_json_lines(data.as_bytes(), 2);
    assert!(res.truncated);
    assert_eq!(res.entries.map(|e| e.len()), Some(2));
    assert_eq!(parse_json_lines(b"", 10).entries, None, "no entries is null, as on macOS");
}

#[test]
fn args_map_the_filters_and_the_window() {
    let q = Query {
        process: "sshd".into(),
        subsystem: "ssh.service".into(),
        min_level: "Error".into(),
        last: GoDuration(3_600_000_000_000),
        ..Query::default()
    };
    assert_eq!(
        build_args(&q, now()),
        ["--output=json", "--no-pager", "--identifier=sshd", "--unit=ssh.service", "--priority=err", "--since=@1795424400"]
    );
    let start: jiff::Timestamp = "2026-11-23T09:00:00Z".parse().expect("time");
    let q = Query { min_level: "fault".into(), start: Some(start), end: Some(now()), ..Query::default() };
    assert_eq!(build_args(&q, now()), ["--output=json", "--no-pager", "--priority=crit", "--since=@1795424400", "--until=@1795428000"]);
    assert_eq!(build_stream_args(&Query::default()), ["--output=json", "--no-pager", "--priority=info", "--follow", "--lines=0"]);
}

#[test]
fn a_window_reaching_before_the_epoch_starts_at_it() {
    let q = Query { last: GoDuration(500_000 * 3_600_000_000_000), ..Query::default() };
    assert_eq!(build_args(&q, now()).last().map(String::as_str), Some("--since=@0"));
    let q = Query { start: Some(jiff::Timestamp::MIN), end: Some(now()), ..Query::default() };
    assert_eq!(build_args(&q, now())[3..], ["--since=@0", "--until=@1795428000"]);
}

#[test]
fn run_reads_the_journal_through_the_runner() {
    let r = FakeRunner::new();
    journalctl(&r, Output { stdout: ENTRIES.into(), ..Output::default() });
    let clock = FakeClock::new(now());
    let res = super::super::run(&r, &clock, &linux(Query { max_rows: 3, ..Query::default() })).expect("run");
    assert!(res.truncated && res.entries.map(|e| e.len()) == Some(3));
    assert!(!res.clock.wall_clock_adjusted);
    let calls = r.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].args,
        ["--output=json", "--no-pager", "--priority=info", "--since=@1795424400"],
        "the default window is the last hour"
    );
}

#[test]
fn a_missing_journalctl_is_a_clear_error() {
    let r = FakeRunner::new();
    r.on_error(Box::new(|c| c.name == JOURNALCTL), "executable file not found in $PATH");
    let err = super::super::run(&r, &FakeClock::new(now()), &linux(Query::default())).expect_err("no journalctl");
    assert_eq!(err, Error::Run("journalctl: executable file not found in $PATH (is systemd-journald installed?)".into()));
}

#[test]
fn an_unreadable_journal_reports_its_stderr() {
    let r = FakeRunner::new();
    journalctl(&r, Output { stderr: b"\nFailed to open files: Permission denied\n".to_vec(), exit_code: 1, ..Output::default() });
    let err = super::super::run(&r, &FakeClock::new(now()), &linux(Query::default())).expect_err("unreadable");
    assert_eq!(err, Error::Run("journalctl: exit status 1: Failed to open files: Permission denied".into()));

    let r = FakeRunner::new();
    journalctl(&r, Output { stdout: ENTRIES.into(), exit_code: 1, ..Output::default() });
    let res = super::super::run(&r, &FakeClock::new(now()), &linux(Query::default())).expect("partial");
    assert_eq!(res.entries.map(|e| e.len()), Some(4), "entries read before a failure are kept");
}

const HINT: &str = "Hint: You are currently not seeing messages from other users and the system.";

#[test]
fn a_hint_on_stderr_becomes_a_note_next_to_the_entries() {
    let r = FakeRunner::new();
    let stderr = format!("{HINT}\n      Users in groups 'adm', 'systemd-journal' can see all messages.\n").into_bytes();
    journalctl(&r, Output { stdout: ENTRIES.into(), stderr, ..Output::default() });
    let res = super::super::run(&r, &FakeClock::new(now()), &linux(Query::default())).expect("run");
    assert_eq!(res.entries.map(|e| e.len()), Some(4));
    assert_eq!(res.notes, [HINT]);
}

#[test]
fn a_hint_with_no_entries_is_a_note_not_an_error() {
    let r = FakeRunner::new();
    journalctl(&r, Output { stderr: format!("  {HINT}\n").into_bytes(), ..Output::default() });
    let res = super::super::run(&r, &FakeClock::new(now()), &linux(Query::default())).expect("run");
    assert!(res.entries.is_none());
    assert_eq!(res.notes, [HINT]);
}

#[test]
fn no_hint_leaves_notes_empty_and_out_of_the_json() {
    for stderr in ["", "-- No entries --\n"] {
        let r = FakeRunner::new();
        journalctl(&r, Output { stdout: ENTRIES.into(), stderr: stderr.into(), ..Output::default() });
        let res = super::super::run(&r, &FakeClock::new(now()), &linux(Query::default())).expect("run");
        assert!(res.notes.is_empty());
        assert!(!serde_json::to_string(&res).expect("json").contains("notes"));
    }
}

#[test]
fn a_raw_predicate_is_refused_before_journalctl_runs() {
    let r = FakeRunner::new();
    let q = linux(Query { predicate: "x == 1".into(), ..Query::default() });
    assert_eq!(super::super::run(&r, &FakeClock::new(now()), &q), Err(Error::UnsafePredicate));
    let q = Query { allow_unsafe_predicate: true, ..q };
    let err = super::super::run(&r, &FakeClock::new(now()), &q).expect_err("predicate");
    assert_eq!(err, Error::Unsupported(Unsupported::new(PREDICATE_FEATURE, Kind::Linux)));
    assert!(r.calls().is_empty());
}

#[test]
fn stream_follows_the_journal() {
    let r = FakeRunner::new();
    journalctl(&r, Output { stdout: ENTRIES.into(), ..Output::default() });
    let mut got = Vec::new();
    super::super::stream(&r, &linux(Query { process: "sshd".into(), ..Query::default() }), &CancelToken::new(), &mut |e| {
        got.push(e.process)
    })
    .expect("stream");
    assert_eq!(got, ["systemd", "kernel", "gradle", "sshd"]);
    assert_eq!(r.calls()[0].args, ["--output=json", "--no-pager", "--identifier=sshd", "--priority=info", "--follow", "--lines=0"]);

    let r = FakeRunner::new();
    journalctl(&r, Output { stderr: b"No journal files were found.\n".to_vec(), exit_code: 1, ..Output::default() });
    assert_eq!(
        super::super::stream(&r, &linux(Query::default()), &CancelToken::new(), &mut |_| {}),
        Err(Error::Run("journalctl: exit status 1: No journal files were found.".into()))
    );
}

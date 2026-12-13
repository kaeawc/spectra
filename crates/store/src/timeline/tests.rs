//! Go's `internal/timeline/timeline_test.go` and the sources' behaviour.

use spectra_base::proc::CancelToken;

use super::*;

fn at(s: &str) -> Timestamp {
    s.parse().expect("test value")
}

fn ev(time: &str, source: &str, summary: &str) -> Event {
    Event { time: GoTime::utc(at(time)), source: source.into(), severity: Severity::Info, summary: summary.into(), ref_: None }
}

fn summaries(t: &Timeline) -> Vec<&str> {
    t.events.iter().map(|e| e.summary.as_str()).collect()
}

#[test]
fn merge_sorts_by_time() {
    let a = vec![ev("2026-01-01T10:00:03Z", "log", "c")];
    let b = vec![ev("2026-01-01T10:00:01Z", "process", "a"), ev("2026-01-01T10:00:02Z", "update", "b")];
    assert_eq!(summaries(&merge([a, b])), ["a", "b", "c"]);
}

#[test]
fn merge_tie_break_is_source_then_summary() {
    let t = "2026-01-01T10:00:00Z";
    let tl = merge([vec![ev(t, "process", "z"), ev(t, "log", "a"), ev(t, "process", "y")]]);
    assert_eq!(summaries(&tl), ["a", "y", "z"]);
    assert_eq!(tl.events[0].source, "log");
}

#[test]
fn since_keeps_the_cutoff_instant() {
    let tl =
        merge([vec![ev("2026-01-01T09:00:00Z", "", "old"), ev("2026-01-01T10:00:00Z", "", "edge"), ev("2026-01-01T11:00:00Z", "", "new")]]);
    assert_eq!(summaries(&tl.since(at("2026-01-01T10:00:00Z"))), ["edge", "new"]);
}

struct Fake {
    name: &'static str,
    events: Result<Vec<Event>, String>,
}

impl Source for Fake {
    fn name(&self) -> &str {
        self.name
    }

    fn events(&self, _since: Timestamp) -> Result<Vec<Event>, String> {
        self.events.clone()
    }
}

#[test]
fn collect_is_best_effort() {
    let good = Fake { name: "good", events: Ok(vec![ev("2026-01-01T10:00:00Z", "good", "ok")]) };
    let bad = Fake { name: "bad", events: Err("boom".into()) };
    let (tl, errs) = collect(at("2026-01-01T00:00:00Z"), &[&good, &bad]);
    assert_eq!(summaries(&tl), ["ok"]);
    assert_eq!(errs, ["bad: boom"]);
}

#[test]
fn collect_applies_the_window() {
    let src = Fake { name: "s", events: Ok(vec![ev("2026-01-01T09:00:00Z", "", "old"), ev("2026-01-01T11:00:00Z", "", "new")]) };
    let (tl, _) = collect(at("2026-01-01T10:00:00Z"), &[&src]);
    assert_eq!(summaries(&tl), ["new"]);
}

/// A source that cancels `cancel` when asked for its events.
struct Cancelling<'a> {
    cancel: &'a CancelToken,
}

impl Source for Cancelling<'_> {
    fn name(&self) -> &str {
        "first"
    }

    fn events(&self, _since: Timestamp) -> Result<Vec<Event>, String> {
        self.cancel.cancel();
        Ok(vec![ev("2026-01-01T10:00:00Z", "first", "kept")])
    }
}

#[test]
fn collect_until_stops_asking_once_cancelled() {
    // Go's `Collect` checks `ctx` before each source: the source that saw the cancel keeps its
    // events, and every later one is reported as cancelled without being asked.
    let cancel = CancelToken::new();
    let first = Cancelling { cancel: &cancel };
    let later = Fake { name: "later", events: Ok(vec![ev("2026-01-01T11:00:00Z", "later", "dropped")]) };
    let bad = Fake { name: "bad", events: Err("boom".into()) };
    let (tl, errs) = collect_until(at("2026-01-01T00:00:00Z"), &[&first, &later, &bad], &cancel);
    assert_eq!(summaries(&tl), ["kept"]);
    assert_eq!(errs, ["later: context canceled", "bad: context canceled"]);

    let (tl, errs) = report_until(GoDuration(3_600_000_000_000), at("2026-01-01T10:30:00Z"), &[&later], &cancel);
    assert!(tl.events.is_empty());
    assert_eq!(errs, ["later: context canceled"]);
}

#[test]
fn report_reaches_back_from_now() {
    let src = Fake { name: "s", events: Ok(vec![ev("2026-01-01T09:00:00Z", "", "old"), ev("2026-01-01T09:45:00Z", "", "new")]) };
    let (tl, _) = report(GoDuration(3_600_000_000_000), at("2026-01-01T10:00:00Z"), &[&src]);
    assert_eq!(summaries(&tl), ["old", "new"]);
    let (tl, _) = report(GoDuration(1_800_000_000_000), at("2026-01-01T10:00:00Z"), &[&src]);
    assert_eq!(summaries(&tl), ["new"]);
}

fn render(tl: &Timeline) -> String {
    let mut out = Vec::new();
    tl.render(&mut out, &TimeZone::UTC).expect("test value");
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn render_empty_and_populated() {
    assert_eq!(render(&Timeline::default()), "(no events in the window)\n");
    let mut e = ev("2026-01-01T10:00:00Z", "process", "hello");
    e.severity = Severity::Warn;
    assert_eq!(render(&merge([vec![e]])), "2026-01-01 10:00:00  warn   process   hello\n");
}

#[test]
fn render_uses_the_given_zone() {
    let tz = TimeZone::fixed(jiff::tz::offset(-6));
    let mut out = Vec::new();
    merge([vec![ev("2026-01-01T10:00:00Z", "log", "x")]]).render(&mut out, &tz).expect("test value");
    assert!(String::from_utf8(out).expect("test value").starts_with("2026-01-01 04:00:00  info   log       x"));
}

#[test]
fn render_strips_control_bytes_and_truncates_the_source() {
    let out = render(&merge([vec![ev("2026-01-01T10:00:00Z", "pro\u{1b}cess-long", "ev\u{7}il\u{1b}[31m\there\u{85}")]]));
    assert!(!out.contains(['\u{1b}', '\u{7}', '\u{85}']), "{out:?}");
    // The source is cut at 8 bytes; a tab in the summary is a space.
    assert_eq!(out, "2026-01-01 10:00:00  info   process-  evil[31m here\n");
}

#[test]
fn render_pads_by_runes_and_cuts_by_bytes() {
    // Go's %-8s pads to 8 runes, and s[:8] can cut a multi-byte character.
    let out = Timeline { events: vec![ev("2026-01-01T10:00:00Z", "caf\u{e9}", "x"), ev("2026-01-01T10:00:00Z", "abcdefg\u{e9}", "y")] };
    let mut buf = Vec::new();
    out.render(&mut buf, &TimeZone::UTC).expect("test value");
    let lines: Vec<&[u8]> = buf.split(|&b| b == b'\n').collect();
    assert_eq!(lines[0], "2026-01-01 10:00:00  info   caf\u{e9}      x".as_bytes());
    // "abcdefg" + the first byte of é: 8 bytes, 8 runes (one invalid), no padding.
    let mut want = b"2026-01-01 10:00:00  info   abcdefg".to_vec();
    want.extend_from_slice(&[0xc3, b' ', b' ', b'y']);
    assert_eq!(lines[1], want.as_slice());
}

struct Broken;

impl Write for Broken {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("broken pipe"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn render_propagates_write_errors() {
    let tl = merge([vec![ev("2026-01-01T10:00:00Z", "s", "x")]]);
    assert_eq!(tl.render(&mut Broken, &TimeZone::UTC).expect_err("test error").to_string(), "broken pipe");
}

fn proc(pid: i64, command: &str, bsd: &str, start: &str) -> process::Info {
    let start_time = if start.is_empty() { GoTime::zero() } else { GoTime::utc(at(start)) };
    process::Info { pid, command: command.into(), bsd_name: bsd.into(), start_time, ..Default::default() }
}

#[test]
fn process_start_source_filters_and_names() {
    let src = ProcessStartSource {
        procs: || {
            vec![
                proc(1, "/sbin/launchd", "launchd", "2026-01-01T08:00:00Z"),
                proc(2, "/usr/bin/vim", "vim", "2026-01-01T10:30:00Z"),
                proc(3, "", "kworker", "2026-01-01T10:40:00Z"),
                proc(4, "zero", "zero", ""),
            ]
        },
    };
    let evs = src.events(at("2026-01-01T10:00:00Z")).expect("test value");
    assert_eq!(evs.iter().map(|e| e.summary.as_str()).collect::<Vec<_>>(), ["/usr/bin/vim [2] started", "kworker [3] started"]);
    assert!(evs.iter().all(|e| e.source == "process" && e.severity == Severity::Info));
    assert_eq!(src.name(), "process");
}

fn entry(process: &str, message_type: &str, log_type: &str, msg: &str) -> LogEntry {
    LogEntry {
        timestamp: GoTime::utc(at("2026-01-01T10:00:00Z")),
        process: process.into(),
        message_type: message_type.into(),
        log_type: log_type.into(),
        event_message: msg.into(),
        ..Default::default()
    }
}

#[test]
fn log_source_severity_is_an_exact_match() {
    let src = LogSource {
        run: |q: &Query| {
            assert_eq!(q.start, Some(at("2026-01-01T09:00:00Z")));
            assert_eq!(q.end, Some(at("2026-01-01T10:00:00Z")), "a zero end becomes --end 0001-01-01");
            assert_eq!(q.min_level, "error");
            assert!(q.allow_long_window);
            Ok(vec![
                entry("kernel", "Fault", "", "panic"),
                entry("", "Error", "", "bad"),
                entry("app", "Default", "", "meh"),
                entry("app", "", "fault", "from log type"),
            ])
        },
        now: || at("2026-01-01T10:00:00Z"),
    };
    let evs = src.events(at("2026-01-01T09:00:00Z")).expect("test value");
    let got: Vec<_> = evs.iter().map(|e| (e.severity, e.summary.as_str())).collect();
    assert_eq!(
        got,
        [
            (Severity::Error, "kernel: panic"),
            (Severity::Error, "bad"),
            (Severity::Warn, "app: meh"),
            (Severity::Error, "app: from log type")
        ]
    );
    assert_eq!(src.name(), "log");
}

#[test]
fn log_source_passes_the_error_through() {
    let src = LogSource { run: |_: &Query| Err("exit status 1".to_string()), now: || at("2026-01-01T10:00:00Z") };
    assert_eq!(src.events(at("2026-01-01T09:00:00Z")).expect_err("test error"), "exit status 1");
}

#[test]
fn install_source_filters_and_summarizes() {
    let entry = |name: &str, version: &str, date: &str| InstallEntry {
        name: name.into(),
        version: version.into(),
        install_date: if date.is_empty() { GoTime::zero() } else { GoTime::utc(at(date)) },
        ..Default::default()
    };
    let src = InstallSource {
        fetch: || {
            Ok(vec![
                entry("Old", "1", "2026-01-01T08:00:00Z"),
                entry("Tool", "1.2", "2026-01-01T10:30:00Z"),
                entry("NoVersion", "", "2026-01-01T10:31:00Z"),
                entry("NoDate", "9", ""),
            ])
        },
    };
    let evs = src.events(at("2026-01-01T10:00:00Z")).expect("test value");
    assert_eq!(evs.iter().map(|e| e.summary.as_str()).collect::<Vec<_>>(), ["installed Tool 1.2", "installed NoVersion"]);
    assert!(evs.iter().all(|e| e.source == "update"));
    assert_eq!(src.name(), "update");
}

#[test]
fn json_shape() {
    let tl = Timeline { events: vec![ev("2026-01-01T10:00:00Z", "process", "x")] };
    assert_eq!(
        String::from_utf8(spectra_base::gojson::to_vec(&tl).expect("test value")).expect("test value"),
        r#"{"events":[{"time":"2026-01-01T10:00:00Z","source":"process","severity":"info","summary":"x"}]}"#
    );
    assert_eq!(
        String::from_utf8(spectra_base::gojson::to_vec(&Timeline::default()).expect("test value")).expect("test value"),
        r#"{"events":[]}"#
    );
}

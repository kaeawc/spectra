//! Bounded unified-log queries (Go's `internal/logquery`): `log show --style ndjson` and
//! `log stream --style ndjson` through [`spectra_base::proc::Runner`], with the predicate built
//! from the filters and each NDJSON line decoded as Go's `encoding/json` decodes it. On Linux
//! the same query reads the systemd journal through `journalctl` ([`journal`]).

use crate::gostrings::go_to_lower;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use spectra_base::clock::Clock;
use spectra_base::gojson::{self, GoDuration, GoTime};
use spectra_base::hostos::{Kind, Unsupported};
use spectra_base::proc::{CancelToken, Cmd, RunError, Runner};

use crate::detect::gopath;

pub mod journal;

/// What `spectra logs` reports for a feature off macOS (Go's `logquery.Feature`).
pub const FEATURE: &str = "unified log queries";
/// Go's `logquery.OffDarwinHint`.
pub const OFF_DARWIN_HINT: &str = "on Linux, use journalctl";
const LOG: &str = "/usr/bin/log";
/// The rows a query returns when it names no `max_rows`.
pub const DEFAULT_MAX_ROWS: i64 = 5000;
const HOUR: i64 = 3_600_000_000_000;
const MINUTE: i64 = 60_000_000_000;
const SECOND: i64 = 1_000_000_000;
/// bufio.Scanner's largest line, as Go sizes it here.
const MAX_LINE: usize = 1024 * 1024;

/// What a query asks for (Go's `logquery.Query` without its seams).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Query {
    pub os: Kind,
    /// A raw NSPredicate; needs `allow_unsafe_predicate`.
    pub predicate: String,
    pub process: String,
    pub subsystem: String,
    /// Default, Info, Error or Fault.
    pub min_level: String,
    pub start: Option<jiff::Timestamp>,
    pub end: Option<jiff::Timestamp>,
    pub last: GoDuration,
    /// 0 or less is 5000.
    pub max_rows: i64,
    /// 0 or less is 24 hours.
    pub max_window: GoDuration,
    pub allow_long_window: bool,
    pub allow_unsafe_predicate: bool,
}

/// One unified-log entry (Go's `logquery.LogEntry`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LogEntry {
    pub timestamp: GoTime,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub process: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pid: i32,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub sender: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub sender_image_path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub subsystem: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub category: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub event_type: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub log_type: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub message_type: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub thread_id: u64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub event_message: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub format_string: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub activity_id: u64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub parent_activity_id: u64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub trace_id: u64,
}

/// What the log said about its clock.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClockState {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub wall_clock_adjusted: bool,
}

/// A query's result (Go's `logquery.Result`); `None` entries is Go's nil slice, `null`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LogResult {
    pub entries: Option<Vec<LogEntry>>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub truncated: bool,
    /// What the backend said that the caller needs to read the result correctly, such as journalctl's
    /// "Hint:" lines about entries the caller may not see. Absent from the JSON when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    pub clock: ClockState,
    pub query_duration: GoDuration,
}

/// Why a query did not run (Go's sentinel errors and the failures it prints).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported(Unsupported),
    /// Go's `ErrUnsafePredicate`.
    UnsafePredicate,
    /// Go's `ErrWindowTooLarge`: the window asked for and the cap.
    WindowTooLarge(GoDuration, GoDuration),
    /// `log` could not run or exited non-zero (`exit status N`), or a streamed line did not
    /// decode.
    Run(String),
}

/// Go's `ErrUnsafePredicate` text.
pub const UNSAFE_PREDICATE: &str = "raw predicate requires unsafe opt-in";
/// Go's `ErrWindowTooLarge` text.
pub const WINDOW_TOO_LARGE: &str = "log query window too large";

fn check_os(q: &Query) -> Result<(), Error> {
    match q.os.resolve() {
        Kind::Darwin | Kind::Linux => Ok(()),
        os => Err(Error::Unsupported(Unsupported::new(FEATURE, os))),
    }
}

fn with_defaults(mut q: Query) -> Query {
    if q.max_rows <= 0 {
        q.max_rows = DEFAULT_MAX_ROWS;
    }
    if q.max_window.0 <= 0 {
        q.max_window = GoDuration(24 * HOUR);
    }
    if q.last.0 == 0 && q.start.is_none() && q.end.is_none() {
        q.last = GoDuration(HOUR);
    }
    q
}

fn validate(q: &Query) -> Result<(), Error> {
    if !q.predicate.is_empty() && !q.allow_unsafe_predicate {
        return Err(Error::UnsafePredicate);
    }
    if q.allow_long_window {
        return Ok(());
    }
    if q.last > q.max_window {
        return Err(Error::WindowTooLarge(q.last, q.max_window));
    }
    if let (Some(s), Some(e)) = (q.start, q.end) {
        let window = GoDuration(i64::try_from(e.as_nanosecond() - s.as_nanosecond()).unwrap_or(i64::MAX));
        if window > q.max_window {
            return Err(Error::WindowTooLarge(window, q.max_window));
        }
    }
    Ok(())
}

/// The `log show` arguments for `q` (Go's `buildArgs`).
pub fn build_args(q: &Query) -> Vec<String> {
    let mut args: Vec<String> = ["show", "--style", "ndjson", "--info"].map(String::from).to_vec();
    let predicate = build_predicate(q);
    if !predicate.is_empty() {
        args.push("--predicate".into());
        args.push(predicate);
    }
    if q.last.0 > 0 {
        args.push("--last".into());
        args.push(duration_arg(q.last));
    } else {
        args.extend(["--start".into(), log_time(q.start), "--end".into(), log_time(q.end)]);
    }
    args
}

/// The `log stream` arguments for `q` (Go's `buildStreamArgs`).
pub fn build_stream_args(q: &Query) -> Vec<String> {
    let mut args: Vec<String> = ["stream", "--style", "ndjson", "--info"].map(String::from).to_vec();
    let predicate = build_predicate(q);
    if !predicate.is_empty() {
        args.push("--predicate".into());
        args.push(predicate);
    }
    args
}

/// The NSPredicate the filters make, joined with AND (Go's `buildPredicate`).
pub fn build_predicate(q: &Query) -> String {
    let mut parts = Vec::new();
    if !q.predicate.is_empty() {
        parts.push(format!("({})", q.predicate));
    }
    if !q.process.is_empty() {
        parts.push(format!("process == \"{}\"", escape_predicate_string(&q.process)));
    }
    if !q.subsystem.is_empty() {
        parts.push(format!("subsystem == \"{}\"", escape_predicate_string(&q.subsystem)));
    }
    if !q.min_level.is_empty() {
        parts.push(min_level_predicate(&q.min_level).to_string());
    }
    parts.retain(|p| !p.is_empty());
    parts.join(" AND ")
}

fn min_level_predicate(level: &str) -> &'static str {
    match go_to_lower(level).as_str() {
        "fault" => r#"messageType == "Fault""#,
        "error" => r#"(messageType == "Error" OR messageType == "Fault")"#,
        "info" => r#"(messageType == "Info" OR messageType == "Default" OR messageType == "Error" OR messageType == "Fault")"#,
        _ => "",
    }
}

fn escape_predicate_string(s: &str) -> String {
    s.replace('\\', r"\\").replace('"', "\\\"")
}

/// `--last` as hours, minutes or seconds (Go's `durationArg`).
fn duration_arg(d: GoDuration) -> String {
    if d.0 % HOUR == 0 {
        return format!("{}h", d.0 / HOUR);
    }
    if d.0 % MINUTE == 0 {
        return format!("{}m", d.0 / MINUTE);
    }
    format!("{}s", d.0 / SECOND)
}

/// `t.UTC().Format("2006-01-02 15:04:05")`; `None` is Go's zero time.
fn log_time(t: Option<jiff::Timestamp>) -> String {
    let Some(t) = t else { return "0001-01-01 00:00:00".into() };
    let dt = jiff::tz::Offset::UTC.to_datetime(t);
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute(), dt.second())
}

/// Runs `log show` for `q` and parses its NDJSON (Go's `logquery.Run` with a Runner): a line
/// that does not decode ends the entries, and a failed run is an error only when nothing was
/// read.
pub fn run(runner: &dyn Runner, clock: &dyn Clock, q: &Query) -> Result<LogResult, Error> {
    check_os(q)?;
    let q = with_defaults(q.clone());
    validate(&q)?;
    if q.os.resolve() == Kind::Linux {
        return journal::run(runner, clock, &q);
    }
    let started = clock.now();
    let (stdout, stderr, err) = match runner.run(&Cmd::new(LOG, build_args(&q))) {
        Ok(o) => {
            let err = (o.exit_code != 0).then(|| format!("exit status {}", o.exit_code));
            (o.stdout, o.stderr, err)
        }
        Err(e) => (Vec::new(), Vec::new(), Some(e.to_string())),
    };
    let mut result = parse_ndjson(&stdout, q.max_rows);
    let elapsed = clock.now().as_nanosecond() - started.as_nanosecond();
    result.query_duration = GoDuration(i64::try_from(elapsed).unwrap_or(i64::MAX));
    result.clock.wall_clock_adjusted = stderr.windows(30).any(|w| w == b"Wall Clock adjustment detected");
    if let Some(e) = err
        && result.entries.as_ref().is_none_or(Vec::is_empty)
    {
        return Err(Error::Run(e));
    }
    Ok(result)
}

/// [`run`], keeping the entries `grep` matches (Go's `logquery.Report`).
pub fn report(runner: &dyn Runner, clock: &dyn Clock, q: &Query, grep: Option<&Regex>) -> Result<LogResult, Error> {
    let mut result = run(runner, clock, q)?;
    if let Some(re) = grep {
        result.entries = Some(filter(result.entries.take().unwrap_or_default(), re));
    }
    Ok(result)
}

/// The entries whose message or format string `re` matches (Go's `logquery.Filter`).
pub fn filter(entries: Vec<LogEntry>, re: &Regex) -> Vec<LogEntry> {
    entries.into_iter().filter(|e| re.is_match(&e.event_message) || re.is_match(&e.format_string)).collect()
}

/// bufio.Scanner's lines: `\r\n` trimmed, a final unterminated line kept, nothing from a line
/// over 1 MiB on.
fn scan_lines(data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let (line, next) = match rest.iter().position(|&b| b == b'\n') {
            Some(i) => (&rest[..i], &rest[i + 1..]),
            None => (rest, &rest[rest.len()..]),
        };
        if line.len() >= MAX_LINE {
            break;
        }
        out.push(line.strip_suffix(b"\r").unwrap_or(line));
        rest = next;
    }
    out
}

fn parse_ndjson(data: &[u8], max_rows: i64) -> LogResult {
    let mut result = LogResult::default();
    let max = usize::try_from(max_rows).unwrap_or(usize::MAX);
    for line in scan_lines(data) {
        let entries = result.entries.get_or_insert_with(Vec::new);
        if entries.len() >= max {
            result.truncated = true;
            break;
        }
        match parse_log_entry(line) {
            Ok(e) => entries.push(e),
            Err(_) => break,
        }
    }
    if result.entries.as_ref().is_some_and(Vec::is_empty) {
        result.entries = None;
    }
    result
}

/// Streams `log stream` for `q`, handing each decoded entry to `on_entry` as it arrives (Go's
/// `logquery.Stream` and `StreamReader`): lines that do not start with `{` are skipped, and one
/// that does not decode ends the stream with its error. Cancelling `cancel` ends it cleanly, as
/// Ctrl-C does in Go.
pub fn stream(runner: &dyn Runner, q: &Query, cancel: &CancelToken, on_entry: &mut dyn FnMut(LogEntry)) -> Result<(), Error> {
    check_os(q)?;
    if !q.predicate.is_empty() && !q.allow_unsafe_predicate {
        return Err(Error::UnsafePredicate);
    }
    if q.os.resolve() == Kind::Linux {
        return journal::stream(runner, q, cancel, on_entry);
    }
    let mut pending: Vec<u8> = Vec::new();
    let mut failed: Option<String> = None;
    let mut handle_line = |line: &[u8], failed: &mut Option<String>| {
        if failed.is_some() {
            return;
        }
        let line = line.trim_ascii();
        if !line.starts_with(b"{") {
            return;
        }
        match parse_log_entry(line) {
            Ok(e) => on_entry(e),
            Err(e) => *failed = Some(e),
        }
    };
    let cmd = Cmd::new(LOG, build_stream_args(q)).cancel(cancel.clone());
    let res = runner.run_streaming(&cmd, &mut |chunk| {
        pending.extend_from_slice(chunk);
        while let Some(i) = pending.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = pending.drain(..=i).collect();
            handle_line(&line[..line.len() - 1], &mut failed);
        }
    });
    if !pending.is_empty() {
        handle_line(&std::mem::take(&mut pending), &mut failed);
    }
    if let Some(e) = failed {
        return Err(Error::Run(e));
    }
    match res {
        Ok(o) if o.exit_code != 0 && !cancel.is_cancelled() => Err(Error::Run(format!("exit status {}", o.exit_code))),
        Ok(_) | Err(RunError::Cancelled { .. }) => Ok(()),
        Err(_) if cancel.is_cancelled() => Ok(()),
        Err(e) => Err(Error::Run(e.to_string())),
    }
}

/// One NDJSON line as Go's `json.Unmarshal` fills `rawEntry`: field names matched exactly, else
/// case-insensitively; `null` leaves a field zero; a value of the wrong type fails the line.
pub fn parse_log_entry(line: &[u8]) -> Result<LogEntry, String> {
    let v: Value = serde_json::from_slice(line).map_err(|e| e.to_string())?;
    let obj = match v {
        Value::Object(m) => m,
        Value::Null => Map::new(),
        other => return Err(format!("json: cannot unmarshal {} into Go value of type logquery.rawEntry", json_kind(&other))),
    };
    let s = |k: &str| -> Result<String, String> {
        match field(&obj, k) {
            None | Some(Value::Null) => Ok(String::new()),
            Some(Value::String(s)) => Ok(s.clone()),
            Some(other) => Err(type_error(other, k, "string")),
        }
    };
    let u = |k: &str| -> Result<u64, String> {
        match field(&obj, k) {
            None | Some(Value::Null) => Ok(0),
            Some(Value::Number(n)) => n.as_u64().ok_or_else(|| type_error(&Value::Number(n.clone()), k, "uint64")),
            Some(other) => Err(type_error(other, k, "uint64")),
        }
    };
    let pid = match field(&obj, "processID") {
        None | Some(Value::Null) => 0,
        Some(Value::Number(n)) => {
            n.as_i64().and_then(|n| i32::try_from(n).ok()).ok_or_else(|| type_error(&Value::Number(n.clone()), "processID", "int32"))?
        }
        Some(other) => return Err(type_error(other, "processID", "int32")),
    };
    let process_path = s("processImagePath")?;
    let sender_path = s("senderImagePath")?;
    let message_type = s("messageType")?;
    Ok(LogEntry {
        timestamp: parse_log_timestamp(&s("timestamp")?).unwrap_or_default(),
        process: gopath::base(&process_path),
        pid,
        sender: gopath::base(&sender_path),
        sender_image_path: sender_path,
        subsystem: s("subsystem")?,
        category: s("category")?,
        event_type: s("eventType")?,
        log_type: message_type.clone(),
        message_type,
        thread_id: u("threadID")?,
        event_message: s("eventMessage")?,
        format_string: s("formatString")?,
        activity_id: u("activityIdentifier")?,
        parent_activity_id: u("parentActivityIdentifier")?,
        trace_id: u("traceID")?,
    })
}

/// The value of Go field `name` in `obj`: an exact key, else the last key equal under case
/// folding (encoding/json keeps the last match it sees).
fn field<'a>(obj: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    obj.get(name).or_else(|| obj.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v).next_back())
}

fn json_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn type_error(v: &Value, field: &str, go_type: &str) -> String {
    let kind = match v {
        Value::Number(n) => format!("number {n}"),
        other => json_kind(other).to_string(),
    };
    format!("json: cannot unmarshal {kind} into Go struct field rawEntry.{field} of type {go_type}")
}

/// `2006-01-02 15:04:05.999999-0700` (any number of fraction digits, or none), else RFC 3339
/// with nanoseconds (Go's `parseLogTimestamp`).
pub fn parse_log_timestamp(value: &str) -> Option<GoTime> {
    parse_log_layout(value).or_else(|| {
        let t = GoTime::parse_rfc3339(value).ok()?;
        (value.as_bytes().get(10) == Some(&b'T')).then_some(t)
    })
}

fn parse_log_layout(value: &str) -> Option<GoTime> {
    if value.len() < 19 || value.as_bytes()[10] != b' ' {
        return None;
    }
    let civil = jiff::civil::DateTime::strptime("%Y-%m-%d %H:%M:%S", value.get(..19)?).ok()?;
    let mut rest = &value[19..];
    let mut nanos: i64 = 0;
    if let Some(frac) = rest.strip_prefix(['.', ',']) {
        let digits = frac.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        let kept = &frac[..digits.min(9)];
        nanos = format!("{kept:0<9}").parse().ok()?;
        rest = &frac[digits..];
    }
    let (sign, zone) = match rest.as_bytes().first()? {
        b'+' => (1, &rest[1..]),
        b'-' => (-1, &rest[1..]),
        _ => return None,
    };
    if zone.len() != 4 || !zone.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (hh, mm): (i32, i32) = (zone[..2].parse().ok()?, zone[2..].parse().ok()?);
    if hh > 24 || mm > 59 {
        return None;
    }
    let offset = jiff::tz::Offset::from_seconds(sign * (hh * 3600 + mm * 60)).ok()?;
    let instant = offset.to_timestamp(civil).ok()?.checked_add(jiff::SignedDuration::from_nanos(nanos)).ok()?;
    Some(GoTime { instant, offset })
}

#[cfg(test)]
mod tests;

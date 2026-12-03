//! The Linux backend of [`super`]: the same [`Query`] answered from the systemd journal through
//! `journalctl --output=json`, each line decoded into the [`LogEntry`] `log show` produces.
//!
//! Filters map as follows: `process` is `--identifier` (`SYSLOG_IDENTIFIER`), `subsystem` is
//! `--unit`, and `min_level` is `--priority` (Fault is `crit` and above, Error `err`, anything
//! else `info`, which leaves out debug as `log show --info` does). The window is `--since` and
//! `--until` in Unix seconds from the clock. No `--user`: none of the flags asks for a user
//! scope, and journalctl already shows a non-root caller what it may read.
//!
//! `PRIORITY` becomes the entry's level: 0-2 Fault, 3 Error, 4-5 Default, 6 Info, 7 Debug.

use serde_json::{Map, Value};
use spectra_base::clock::Clock;
use spectra_base::gojson::{GoDuration, GoTime};
use spectra_base::hostos::{Kind, Unsupported};
use spectra_base::proc::{CancelToken, Cmd, RunError, Runner};

use super::{Error, LogEntry, LogResult, Query, go_to_lower, scan_lines};
use crate::detect::gopath;

/// The journal's query tool, found on `PATH`.
pub const JOURNALCTL: &str = "journalctl";

/// What a raw NSPredicate is called when the journal cannot take one.
const PREDICATE_FEATURE: &str = "raw NSPredicate log queries";

fn base_args() -> Vec<String> {
    ["--output=json", "--no-pager"].map(String::from).to_vec()
}

fn filter_args(q: &Query, args: &mut Vec<String>) {
    if !q.process.is_empty() {
        args.push(format!("--identifier={}", q.process));
    }
    if !q.subsystem.is_empty() {
        args.push(format!("--unit={}", q.subsystem));
    }
    args.push(format!("--priority={}", priority_arg(&q.min_level)));
}

/// The highest `PRIORITY` (lowest severity) a level keeps.
fn priority_arg(level: &str) -> &'static str {
    match go_to_lower(level).as_str() {
        "fault" => "crit",
        "error" => "err",
        _ => "info",
    }
}

/// Unix seconds, no earlier than the epoch: journalctl rejects `@-N`, and the journal holds
/// nothing older.
fn epoch_seconds(t: jiff::Timestamp) -> i64 {
    t.as_second().max(0)
}

/// The `journalctl` arguments for `q` at `now`, after the defaults are applied.
pub fn build_args(q: &Query, now: jiff::Timestamp) -> Vec<String> {
    let mut args = base_args();
    filter_args(q, &mut args);
    let (since, until) = if q.last.0 > 0 {
        (now.checked_sub(jiff::SignedDuration::from_nanos(q.last.0)).unwrap_or(jiff::Timestamp::MIN), None)
    } else {
        (q.start.unwrap_or(jiff::Timestamp::UNIX_EPOCH), q.end)
    };
    args.push(format!("--since=@{}", epoch_seconds(since)));
    if let Some(until) = until {
        args.push(format!("--until=@{}", epoch_seconds(until)));
    }
    args
}

/// The `journalctl --follow` arguments for `q`: new entries only.
pub fn build_stream_args(q: &Query) -> Vec<String> {
    let mut args = base_args();
    filter_args(q, &mut args);
    args.extend(["--follow".into(), "--lines=0".into()]);
    args
}

fn refuse_predicate(q: &Query) -> Result<(), Error> {
    if q.predicate.is_empty() {
        return Ok(());
    }
    Err(Error::Unsupported(Unsupported::new(PREDICATE_FEATURE, Kind::Linux)))
}

/// Why journalctl gave nothing: it is missing, could not start, or exited non-zero (an
/// unreadable journal), with the first line it printed on stderr.
fn run_error(e: &RunError) -> String {
    match e {
        RunError::Spawn { source, .. } => format!("{JOURNALCTL}: {source} (is systemd-journald installed?)"),
        other => format!("{JOURNALCTL}: {other}"),
    }
}

fn exit_error(code: i32, stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    match text.lines().map(str::trim).find(|l| !l.is_empty()) {
        Some(line) => format!("{JOURNALCTL}: exit status {code}: {line}"),
        None => format!("{JOURNALCTL}: exit status {code}"),
    }
}

/// The `Hint:` lines journalctl wrote on stderr, such as the one telling a caller outside
/// `systemd-journal`/`adm`/`wheel` that other users' and the system's messages are not shown.
fn hint_notes(stderr: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(stderr).lines().map(str::trim).filter(|l| l.starts_with("Hint:")).map(String::from).collect()
}

/// [`super::run`] on Linux: `q` already has its defaults and passed validation. As with
/// `log show`, a failed run is an error only when nothing was read.
pub fn run(runner: &dyn Runner, clock: &dyn Clock, q: &Query) -> Result<LogResult, Error> {
    refuse_predicate(q)?;
    let started = clock.now();
    let (stdout, err, notes) = match runner.run(&Cmd::new(JOURNALCTL, build_args(q, started))) {
        Ok(o) => {
            let err = (o.exit_code != 0).then(|| exit_error(o.exit_code, &o.stderr));
            let notes = hint_notes(&o.stderr);
            (o.stdout, err, notes)
        }
        Err(e) => (Vec::new(), Some(run_error(&e)), Vec::new()),
    };
    let mut result = parse_json_lines(&stdout, q.max_rows);
    result.notes = notes;
    let elapsed = clock.now().as_nanosecond() - started.as_nanosecond();
    result.query_duration = GoDuration(i64::try_from(elapsed).unwrap_or(i64::MAX));
    if let Some(e) = err
        && result.entries.as_ref().is_none_or(Vec::is_empty)
    {
        return Err(Error::Run(e));
    }
    Ok(result)
}

/// The first `max_rows` entries of journalctl's JSON lines; a line that does not decode is
/// skipped rather than ending the read.
pub fn parse_json_lines(data: &[u8], max_rows: i64) -> LogResult {
    let mut result = LogResult::default();
    let max = usize::try_from(max_rows).unwrap_or(usize::MAX);
    let mut entries = Vec::new();
    for line in scan_lines(data) {
        let Some(e) = parse_entry(line) else { continue };
        if entries.len() >= max {
            result.truncated = true;
            break;
        }
        entries.push(e);
    }
    result.entries = (!entries.is_empty()).then_some(entries);
    result
}

/// [`super::stream`] on Linux: `journalctl --follow`, each decoded line handed to `on_entry`
/// until the command ends or `cancel` fires.
pub fn stream(runner: &dyn Runner, q: &Query, cancel: &CancelToken, on_entry: &mut dyn FnMut(LogEntry)) -> Result<(), Error> {
    refuse_predicate(q)?;
    let mut pending: Vec<u8> = Vec::new();
    let mut handle = |line: &[u8]| {
        if let Some(e) = parse_entry(line) {
            on_entry(e);
        }
    };
    let cmd = Cmd::new(JOURNALCTL, build_stream_args(q)).cancel(cancel.clone());
    let res = runner.run_streaming(&cmd, &mut |chunk| {
        pending.extend_from_slice(chunk);
        while let Some(i) = pending.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = pending.drain(..=i).collect();
            handle(&line[..line.len() - 1]);
        }
    });
    if !pending.is_empty() {
        handle(&std::mem::take(&mut pending));
    }
    match res {
        Ok(o) if o.exit_code != 0 && !cancel.is_cancelled() => Err(Error::Run(exit_error(o.exit_code, &o.stderr))),
        Ok(_) | Err(RunError::Cancelled { .. }) => Ok(()),
        Err(_) if cancel.is_cancelled() => Ok(()),
        Err(e) => Err(Error::Run(run_error(&e))),
    }
}

/// One `journalctl -o json` line, or `None` when it is not a JSON object with a timestamp.
pub fn parse_entry(line: &[u8]) -> Option<LogEntry> {
    let line = line.trim_ascii();
    if !line.starts_with(b"{") {
        return None;
    }
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(line) else { return None };
    let timestamp = realtime(&field(&obj, "__REALTIME_TIMESTAMP"))?;
    let process = Some(field(&obj, "SYSLOG_IDENTIFIER")).filter(|s| !s.is_empty()).unwrap_or_else(|| field(&obj, "_COMM")).to_string();
    let exe = field(&obj, "_EXE");
    let pid = [field(&obj, "_PID"), field(&obj, "SYSLOG_PID")].iter().find_map(|s| s.trim().parse::<i32>().ok()).unwrap_or(0);
    let level = priority_level(&field(&obj, "PRIORITY"));
    let unit = Some(field(&obj, "_SYSTEMD_UNIT")).filter(|s| !s.is_empty()).unwrap_or_else(|| field(&obj, "_SYSTEMD_USER_UNIT"));
    Some(LogEntry {
        timestamp,
        process,
        pid,
        sender: if exe.is_empty() { String::new() } else { gopath::base(&exe) },
        sender_image_path: exe,
        subsystem: unit,
        log_type: level.to_string(),
        message_type: level.to_string(),
        event_message: field(&obj, "MESSAGE"),
        ..LogEntry::default()
    })
}

/// A journal field as text. journalctl writes a field as a string, as an array of byte values
/// when it is not valid UTF-8 or holds control bytes, as `null` when it is too large to show,
/// and as an array of those when the entry repeats the field (the first one is kept).
fn field(obj: &Map<String, Value>, name: &str) -> String {
    obj.get(name).map(text).unwrap_or_default()
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Array(items) if items.iter().all(Value::is_u64) => {
            let bytes: Vec<u8> = items.iter().filter_map(Value::as_u64).filter_map(|b| u8::try_from(b).ok()).collect();
            String::from_utf8_lossy(&bytes).into_owned()
        }
        Value::Array(items) => items.first().map(text).unwrap_or_default(),
        _ => String::new(),
    }
}

/// `__REALTIME_TIMESTAMP`: microseconds since the Unix epoch, as UTC.
fn realtime(micros: &str) -> Option<GoTime> {
    let us: i64 = micros.trim().parse().ok()?;
    let instant = jiff::Timestamp::from_nanosecond(i128::from(us) * 1000).ok()?;
    Some(GoTime { instant, offset: jiff::tz::Offset::UTC })
}

/// The `log show` level a syslog `PRIORITY` maps to.
pub fn priority_level(priority: &str) -> &'static str {
    match priority.trim().parse::<u8>() {
        Ok(0..=2) => "Fault",
        Ok(3) => "Error",
        Ok(4 | 5) => "Default",
        Ok(6) => "Info",
        Ok(7) => "Debug",
        _ => "",
    }
}

#[cfg(test)]
mod tests;

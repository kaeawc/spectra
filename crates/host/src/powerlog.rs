//! macOS power history from `pmset` (Go's `internal/powerlog`): the sleep/wake log
//! (`pmset -g log`) and the current sleep-blocking assertions (`pmset -g assertions`), both
//! without root, to answer "why did my Mac wake, not sleep, or run hot overnight?". The parsers
//! are deliberately tolerant: they key on the entry type and skip lines they do not recognize
//! rather than failing.

use serde::{Serialize, Serializer};
use spectra_base::gojson::{self, GoTime};
use spectra_base::proc::Runner;

use crate::cmdrun::bounded;
use crate::goerr::parse_int;

/// One sleep/wake power event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Event {
    /// The zero time when the log line's time did not parse; Go's `omitempty` never omits it.
    pub time: GoTime,
    pub raw_time: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub detail: String,
}

/// A process currently holding a sleep-preventing assertion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SleepBlocker {
    pub pid: i64,
    pub process: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub held: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub reason: String,
}

/// The parsed power history. An empty list is `null` in JSON, as Go's nil slices are.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    #[serde(serialize_with = "null_if_empty")]
    pub events: Vec<Event>,
    #[serde(serialize_with = "null_if_empty")]
    pub sleep_blockers: Vec<SleepBlocker>,
}

fn null_if_empty<T: Serialize, S: Serializer>(v: &[T], s: S) -> Result<S::Ok, S::Error> {
    if v.is_empty() { s.serialize_none() } else { s.collect_seq(v) }
}

/// Go's `Collect`: runs `pmset` through `runner` and parses the sleep/wake log and the current
/// sleep blockers. The error is Go's text (`pmset -g log: exit status 1`).
pub fn collect(runner: &dyn Runner) -> Result<Report, String> {
    let (log, err) = bounded(runner, "pmset", &["-g", "log"]);
    if let Some(e) = err {
        return Err(format!("pmset -g log: {e}"));
    }
    let (assertions, err) = bounded(runner, "pmset", &["-g", "assertions"]);
    if let Some(e) = err {
        return Err(format!("pmset -g assertions: {e}"));
    }
    Ok(Report {
        events: parse_log(&String::from_utf8_lossy(&log)),
        sleep_blockers: parse_assertions(&String::from_utf8_lossy(&assertions)),
    })
}

/// Go's `\s`: the ASCII whitespace RE2 knows.
fn is_space(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\x0c' | '\r' | ' ')
}

/// Go's `ParseLog`: sleep, wake and darkwake events from `pmset -g log` output.
pub fn parse_log(text: &str) -> Vec<Event> {
    let mut events = Vec::new();
    for line in text.split('\n') {
        let Some((raw_time, kind, detail)) = log_line(line) else { continue };
        if !matches!(kind, "Sleep" | "Wake" | "DarkWake") {
            continue;
        }
        let detail = detail.trim();
        // "Wake Requests" lines list *scheduled* wake requests, not an actual wake; the leading
        // token collides with real Wake events.
        if kind == "Wake" && detail.starts_with("Requests") {
            continue;
        }
        let time = parse_log_time(raw_time).unwrap_or_default();
        events.push(Event { time, raw_time: raw_time.to_string(), kind: kind.to_string(), detail: detail.to_string() });
    }
    events
}

/// `^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [-+]\d{4})\s+(\S+)\s*(.*)$`: the time, the entry
/// type and the rest of the line.
fn log_line(line: &str) -> Option<(&str, &str, &str)> {
    const TIME_LEN: usize = "2006-01-02 15:04:05 -0700".len();
    let b = line.as_bytes();
    if b.len() <= TIME_LEN {
        return None;
    }
    let shape = b"dddd-dd-dd dd:dd:dd Sdddd";
    let ok = b[..TIME_LEN].iter().zip(shape).all(|(c, s)| match s {
        b'd' => c.is_ascii_digit(),
        b'S' => matches!(c, b'-' | b'+'),
        lit => c == lit,
    });
    if !ok {
        return None;
    }
    let rest = &line[TIME_LEN..];
    let after_space = rest.trim_start_matches(is_space);
    if after_space.len() == rest.len() {
        return None; // `\s+` needs at least one
    }
    let kind_end = after_space.find(is_space).unwrap_or(after_space.len());
    let (kind, tail) = after_space.split_at(kind_end);
    Some((&line[..TIME_LEN], kind, tail.trim_start_matches(is_space)))
}

/// `time.Parse("2006-01-02 15:04:05 -0700", s)` for a string of exactly that shape, or `None`
/// where Go's parse fails (an impossible date or time, or an offset out of range).
fn parse_log_time(s: &str) -> Option<GoTime> {
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i32>().ok();
    let (year, month, day) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let (hour, min, sec) = (n(11..13)?, n(14..16)?, n(17..19)?);
    let (off_h, off_m) = (n(21..23)?, n(23..25)?);
    // Go: hour < 24, minute and second < 60, zone hour <= 24 and minute <= 60.
    if hour >= 24 || min >= 60 || sec >= 60 || off_h > 24 || off_m > 60 {
        return None;
    }
    let date = jiff::civil::DateTime::new(
        i16::try_from(year).ok()?,
        i8::try_from(month).ok()?,
        i8::try_from(day).ok()?,
        hour as i8,
        min as i8,
        sec as i8,
        0,
    )
    .ok()?;
    let secs = (off_h * 60 + off_m) * 60;
    let offset = jiff::tz::Offset::from_seconds(if s.as_bytes()[20] == b'-' { -secs } else { secs }).ok()?;
    let instant = offset.to_timestamp(date).ok()?;
    Some(GoTime { instant, offset })
}

/// Go's `ParseAssertions`: current sleep-blocking assertion holders from `pmset -g assertions`
/// output.
pub fn parse_assertions(text: &str) -> Vec<SleepBlocker> {
    text.split('\n')
        .filter_map(assertion_line)
        .filter(|(_, _, _, kind, _)| matches!(*kind, "PreventUserIdleSystemSleep" | "PreventSystemSleep"))
        .map(|(pid, process, held, kind, reason)| SleepBlocker {
            pid: parse_int(pid).unwrap_or_else(|e| e.value),
            process: process.to_string(),
            kind: kind.to_string(),
            held: held.to_string(),
            reason: reason.to_string(),
        })
        .collect()
}

/// `pid (\d+)\(([^)]+)\):\s+\[[^\]]+\]\s+(\S+)\s+(\S+)\s+named:\s+"([^"]*)"`, found anywhere in
/// the line: the pid, process, held duration, assertion type and reason.
fn assertion_line(line: &str) -> Option<(&str, &str, &str, &str, &str)> {
    line.match_indices("pid ").find_map(|(i, _)| assertion_at(&line[i + 4..]))
}

fn assertion_at(s: &str) -> Option<(&str, &str, &str, &str, &str)> {
    let digits = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    if digits == 0 {
        return None;
    }
    let (pid, s) = s.split_at(digits);
    let s = s.strip_prefix('(')?;
    let close = s.find(')').filter(|&c| c > 0)?;
    let process = &s[..close];
    let s = s[close + 1..].strip_prefix(':')?;
    let s = skip_space(s)?;
    let s = s.strip_prefix('[')?;
    let bracket = s.find(']').filter(|&c| c > 0)?;
    let s = skip_space(&s[bracket + 1..])?;
    let (held, s) = word(s)?;
    let s = skip_space(s)?;
    let (kind, s) = word(s)?;
    let s = skip_space(s)?.strip_prefix("named:")?;
    let s = skip_space(s)?.strip_prefix('"')?;
    let reason = &s[..s.find('"')?];
    Some((pid, process, held, kind, reason))
}

/// `\s+`: at least one whitespace character, all skipped.
fn skip_space(s: &str) -> Option<&str> {
    let rest = s.trim_start_matches(is_space);
    (rest.len() < s.len()).then_some(rest)
}

/// `\S+`: a non-empty run of non-whitespace, and what follows it.
fn word(s: &str) -> Option<(&str, &str)> {
    let end = s.find(is_space).unwrap_or(s.len());
    (end > 0).then(|| s.split_at(end))
}

#[cfg(test)]
mod tests;

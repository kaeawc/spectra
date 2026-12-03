//! Structured logging (Go's `internal/logger`, a small interface over `log/slog`). Production
//! code logs to stderr as text or JSON through [`new`]; tests substitute [`Capture`] to assert on
//! the records that were emitted.
//!
//! Attributes are `(key, value)` pairs where the value is a [`serde_json::Value`]
//! (`("k", 42.into())`), the Rust counterpart of slog's alternating `args ...any`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

pub use serde_json::Value;

use jiff::Timestamp;
use jiff::tz::TimeZone;

use crate::clock::{Clock, SystemClock};

/// One `key, value` pair of a record.
pub type Attr<'a> = (&'a str, Value);

/// A record's severity, ordered like slog's levels (Debug < Info < Warn < Error).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    /// slog's name for the level, as written in the `level` field.
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Debug => "DEBUG",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
        }
    }
}

/// The structured-logging interface. `with` returns a child that prepends `attrs` to every
/// record.
pub trait Logger: Send + Sync {
    fn log(&self, level: Level, msg: &str, attrs: &[Attr]);
    /// Whether the logger accepts records at `level`.
    fn enabled(&self, level: Level) -> bool;
    fn with(&self, attrs: &[Attr]) -> Arc<dyn Logger>;

    fn debug(&self, msg: &str, attrs: &[Attr]) {
        self.log(Level::Debug, msg, attrs);
    }
    fn info(&self, msg: &str, attrs: &[Attr]) {
        self.log(Level::Info, msg, attrs);
    }
    fn warn(&self, msg: &str, attrs: &[Attr]) {
        self.log(Level::Warn, msg, attrs);
    }
    fn error(&self, msg: &str, attrs: &[Attr]) {
        self.log(Level::Error, msg, attrs);
    }
}

/// The on-wire representation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Format {
    /// Human-readable `key=value` lines (slog's `TextHandler`). Go's zero value, so ours.
    #[default]
    Text,
    /// One JSON object per record (slog's `JSONHandler`).
    Json,
}

/// Controls [`new`]. The default writes text at info level to stderr, like Go's zero `Config`.
#[derive(Default)]
pub struct Config {
    /// Receives the encoded records; stderr when `None`.
    pub writer: Option<Box<dyn Write + Send>>,
    pub format: Format,
    pub level: Option<Level>,
    /// Stamps each record; the real clock when `None`.
    pub clock: Option<Arc<dyn Clock>>,
    /// The zone records are stamped in (Go's `time.Local`); UTC when `None`.
    pub tz: Option<TimeZone>,
}

/// A logger writing to `cfg.writer` (stderr by default) in `cfg.format`.
pub fn new(cfg: Config) -> Arc<dyn Logger> {
    let writer: Box<dyn Write + Send> = cfg.writer.unwrap_or_else(|| Box::new(std::io::stderr()));
    let clock = cfg.clock.unwrap_or_else(|| Arc::new(SystemClock));
    let tz = cfg.tz.unwrap_or(TimeZone::UTC);
    let sink = Sink { writer: Mutex::new(writer), format: cfg.format, level: cfg.level.unwrap_or(Level::Info), clock, tz };
    Arc::new(WriterLogger { sink: Arc::new(sink), with: Vec::new() })
}

/// A logger that drops everything.
pub fn discard() -> Arc<dyn Logger> {
    new(Config { writer: Some(Box::new(std::io::sink())), ..Config::default() })
}

fn lock<T: ?Sized>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Sink {
    writer: Mutex<Box<dyn Write + Send>>,
    format: Format,
    level: Level,
    clock: Arc<dyn Clock>,
    tz: TimeZone,
}

struct WriterLogger {
    sink: Arc<Sink>,
    with: Vec<(String, Value)>,
}

impl Logger for WriterLogger {
    fn log(&self, level: Level, msg: &str, attrs: &[Attr]) {
        if level < self.sink.level {
            return;
        }
        let now = self.sink.clock.now();
        let all = self.with.iter().map(|(k, v)| (k.as_str(), v)).chain(attrs.iter().map(|(k, v)| (*k, v)));
        let mut line = match self.sink.format {
            Format::Json => encode_json(&rfc3339(now, &self.sink.tz, true), level, msg, all),
            Format::Text => encode_text(&rfc3339(now, &self.sink.tz, false), level, msg, all),
        };
        line.push('\n');
        // A log write that fails has nowhere to be reported.
        let _ = lock(&self.sink.writer).write_all(line.as_bytes());
    }

    fn enabled(&self, level: Level) -> bool {
        level >= self.sink.level
    }

    fn with(&self, attrs: &[Attr]) -> Arc<dyn Logger> {
        Arc::new(WriterLogger { sink: Arc::clone(&self.sink), with: concat(&self.with, attrs) })
    }
}

fn concat(base: &[(String, Value)], attrs: &[Attr]) -> Vec<(String, Value)> {
    base.iter().cloned().chain(attrs.iter().map(|(k, v)| ((*k).to_string(), v.clone()))).collect()
}

fn encode_json<'a>(time: &str, level: Level, msg: &str, attrs: impl Iterator<Item = (&'a str, &'a Value)>) -> String {
    let mut out = String::from("{");
    out.push_str("\"time\":");
    json_string(&mut out, time);
    out.push_str(",\"level\":");
    json_string(&mut out, level.as_str());
    out.push_str(",\"msg\":");
    json_string(&mut out, msg);
    for (k, v) in attrs {
        out.push(',');
        json_string(&mut out, k);
        out.push(':');
        match v {
            Value::String(s) => json_string(&mut out, s),
            other => out.push_str(&other.to_string()),
        }
    }
    out.push('}');
    out
}

/// slog's JSON string escaping: `"`, `\`, `\n`, `\r`, `\t`, other control characters and U+2028/9
/// as `\u00XX`-style escapes, nothing HTML-specific.
fn json_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' || c == '\u{2028}' || c == '\u{2029}' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// slog's timestamp: the text handler writes `2006-01-02T15:04:05.000Z07:00` and the JSON handler
/// RFC 3339 with up to nanoseconds (`nanos`), both in the record's zone, `Z` only at offset zero.
fn rfc3339(ts: Timestamp, tz: &TimeZone, nanos: bool) -> String {
    let offset = tz.to_offset(ts);
    let z = offset.to_datetime(ts);
    let mut out = format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}", z.year(), z.month(), z.day(), z.hour(), z.minute(), z.second());
    let ns = z.subsec_nanosecond();
    if !nanos {
        let _ = write!(out, ".{:03}", ns / 1_000_000);
    } else if ns != 0 {
        let frac = format!("{ns:09}");
        let _ = write!(out, ".{}", frac.trim_end_matches('0'));
    }
    let off = offset.seconds();
    if off == 0 {
        out.push('Z');
    } else {
        let a = off.abs();
        let _ = write!(out, "{}{:02}:{:02}", if off < 0 { '-' } else { '+' }, a / 3600, a % 3600 / 60);
    }
    out
}

fn encode_text<'a>(time: &str, level: Level, msg: &str, attrs: impl Iterator<Item = (&'a str, &'a Value)>) -> String {
    let mut out = format!("time={time} level={} msg=", level.as_str());
    text_string(&mut out, msg);
    for (k, v) in attrs {
        out.push(' ');
        text_string(&mut out, k);
        out.push('=');
        text_string(&mut out, &go_value(v));
    }
    out
}

/// A value as slog's text handler renders it: strings as they are, numbers as Go prints them
/// (floats through `strconv.FormatFloat(f, 'g', -1, 64)`), `nil` as `<nil>`, and arrays and
/// objects as `fmt`'s `%+v` (`[a b]`, `map[k:v]` with sorted keys).
fn go_value(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "<nil>".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.as_f64().filter(|_| n.is_f64()).map_or_else(|| n.to_string(), go_float),
        Value::Array(items) => format!("[{}]", items.iter().map(go_value).collect::<Vec<_>>().join(" ")),
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            format!("map[{}]", entries.into_iter().map(|(k, v)| format!("{k}:{}", go_value(v))).collect::<Vec<_>>().join(" "))
        }
    }
}

/// `strconv.FormatFloat(f, 'g', -1, 64)`: the shortest digits that round-trip, in `%e` form
/// (`1e+06`, `1.5e-07`) when the decimal exponent is below -4 or at least 6, otherwise plain
/// decimal.
fn go_float(f: f64) -> String {
    if f.is_nan() {
        return "NaN".to_string();
    }
    if f.is_infinite() {
        return if f < 0.0 { "-Inf" } else { "+Inf" }.to_string();
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0" } else { "0" }.to_string();
    }
    // `{:e}` is the shortest round-trip mantissa: `1.5e-7`, `1e21`, `-2.5e0`.
    let sci = format!("{:e}", f.abs());
    let (mantissa, exp) = sci.split_once('e').expect("exponent");
    let exp: i32 = exp.parse().expect("exponent digits");
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let sign = if f < 0.0 { "-" } else { "" };
    if !(-4..6).contains(&exp) {
        let rest = if digits.len() > 1 { format!(".{}", &digits[1..]) } else { String::new() };
        return format!("{sign}{}{rest}e{}{:02}", &digits[..1], if exp < 0 { '-' } else { '+' }, exp.abs());
    }
    if exp < 0 {
        return format!("{sign}0.{}{digits}", "0".repeat((-exp - 1) as usize));
    }
    let int_len = exp as usize + 1;
    if digits.len() <= int_len {
        format!("{sign}{digits}{}", "0".repeat(int_len - digits.len()))
    } else {
        format!("{sign}{}.{}", &digits[..int_len], &digits[int_len..])
    }
}

fn text_string(out: &mut String, s: &str) {
    if needs_quoting(s) {
        go_quote(out, s);
    } else {
        out.push_str(s);
    }
}

/// `strconv.Quote` of `s` as a new string.
pub(crate) fn go_quote_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    go_quote(&mut out, s);
    out
}

/// `strconv.Quote`: double quotes, `\a \b \f \n \r \t \v`, `\xNN` for other ASCII controls and
/// DEL, `\uNNNN` or `\UNNNNNNNN` for runes Go does not print.
fn go_quote(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            c if c < ' ' || c == '\u{7f}' => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c if go_is_print(c) => out.push(c),
            c if (c as u32) < 0x10000 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => {
                let _ = write!(out, "\\U{:08x}", c as u32);
            }
        }
    }
    out.push('"');
}

/// slog's `needsQuoting`: empty, or containing a space, `=`, `"`, a control character, U+FFFD or
/// any rune Go does not print (which includes every space but U+0020).
fn needs_quoting(s: &str) -> bool {
    s.is_empty()
        || s.chars().any(|c| {
            if c.is_ascii() {
                c != '\\' && (c == ' ' || c == '=' || c == '"' || c.is_ascii_control())
            } else {
                c == '\u{fffd}' || !go_is_print(c)
            }
        })
}

/// `unicode.IsPrint`: letters, marks, numbers, punctuation, symbols and the ASCII space. The
/// standard library has no category tables, so the rest is listed: controls, spaces, the format
/// (Cf) characters, private use and noncharacters. Unassigned code points count as printable.
fn go_is_print(c: char) -> bool {
    let u = c as u32;
    if u < 0x80 {
        return (0x20..0x7f).contains(&u);
    }
    !(c.is_control()
        || c.is_whitespace()
        || matches!(u, 0xa0 | 0x1680 | 0x2000..=0x200a | 0x2028 | 0x2029 | 0x202f | 0x205f | 0x3000)
        || matches!(
            u,
            0xad | 0x600..=0x605 | 0x61c | 0x6dd | 0x70f | 0x890 | 0x891 | 0x8e2 | 0x180e | 0x200b..=0x200f | 0x202a..=0x202e
                | 0x2060..=0x2064 | 0x2066..=0x206f | 0xfeff | 0xfff9..=0xfffb | 0x110bd | 0x110cd | 0x13430..=0x1343f
                | 0x1bca0..=0x1bca3 | 0x1d173..=0x1d17a | 0xe0001 | 0xe0020..=0xe007f
        )
        || matches!(u, 0xe000..=0xf8ff | 0xf0000..=0xffffd | 0x100000..=0x10fffd)
        || matches!(u, 0xfdd0..=0xfdef)
        || u & 0xfffe == 0xfffe)
}

/// A captured log entry.
#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    pub level: Level,
    pub msg: String,
    pub attrs: BTreeMap<String, Value>,
}

/// A [`Logger`] that buffers records in memory for assertions (Go's `logger.Capture`). Safe for
/// concurrent use.
#[derive(Debug)]
pub struct Capture {
    level: Level,
    with: Vec<(String, Value)>,
    records: Mutex<Vec<Record>>,
}

impl Capture {
    /// Records every entry at `level` or above.
    pub fn new(level: Level) -> Self {
        Capture { level, with: Vec::new(), records: Mutex::new(Vec::new()) }
    }

    /// A snapshot of every captured record.
    pub fn records(&self) -> Vec<Record> {
        lock(&self.records).clone()
    }

    pub fn reset(&self) {
        lock(&self.records).clear();
    }

    /// Whether any captured record's message contains `substr`.
    pub fn has_message(&self, substr: &str) -> bool {
        lock(&self.records).iter().any(|r| r.msg.contains(substr))
    }

    /// The records at exactly `level`.
    pub fn filter_level(&self, level: Level) -> Vec<Record> {
        lock(&self.records).iter().filter(|r| r.level == level).cloned().collect()
    }

    /// The child [`Logger::with`] returns, as a concrete `Capture` so a test can read it. As in
    /// Go, the child keeps its own record buffer, not the parent's.
    pub fn child(&self, attrs: &[Attr]) -> Capture {
        Capture { level: self.level, with: concat(&self.with, attrs), records: Mutex::new(Vec::new()) }
    }
}

impl Logger for Capture {
    fn log(&self, level: Level, msg: &str, attrs: &[Attr]) {
        if level < self.level {
            return;
        }
        let mut map = BTreeMap::new();
        for (k, v) in self.with.iter().map(|(k, v)| (k.as_str(), v)).chain(attrs.iter().map(|(k, v)| (*k, v))) {
            map.insert(k.to_string(), v.clone());
        }
        lock(&self.records).push(Record { level, msg: msg.to_string(), attrs: map });
    }

    fn enabled(&self, level: Level) -> bool {
        level >= self.level
    }

    fn with(&self, attrs: &[Attr]) -> Arc<dyn Logger> {
        Arc::new(self.child(attrs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FakeClock;
    use serde_json::json;

    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);

    impl Write for Buf {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            lock(&self.0).extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Buf {
        fn text(&self) -> String {
            String::from_utf8(lock(&self.0).clone()).expect("utf8")
        }
    }

    fn logger(buf: &Buf, format: Format, level: Option<Level>) -> Arc<dyn Logger> {
        let clock = Arc::new(FakeClock::new("2026-05-28T13:38:24Z".parse().expect("ts")));
        new(Config { writer: Some(Box::new(buf.clone())), format, level, clock: Some(clock), tz: None })
    }

    #[test]
    fn new_writes_json() {
        let buf = Buf::default();
        logger(&buf, Format::Json, Some(Level::Info)).info("hello", &[("k", 42.into())]);
        assert_eq!(buf.text(), "{\"time\":\"2026-05-28T13:38:24Z\",\"level\":\"INFO\",\"msg\":\"hello\",\"k\":42}\n");
        let rec: Value = serde_json::from_str(buf.text().trim()).expect("json");
        assert_eq!(rec["msg"], "hello");
        assert_eq!(rec["k"], json!(42));
    }

    #[test]
    fn new_text_format() {
        let buf = Buf::default();
        logger(&buf, Format::Text, None).info("started", &[("addr", ":8080".into())]);
        let out = buf.text();
        assert!(out.contains("msg=started"), "{out:?}");
        assert!(out.contains("addr=:8080"), "{out:?}");
        assert_eq!(out, "time=2026-05-28T13:38:24.000Z level=INFO msg=started addr=:8080\n");
    }

    #[test]
    fn text_quotes_values_that_need_it() {
        let buf = Buf::default();
        logger(&buf, Format::Text, None).info("two words", &[("empty", "".into()), ("eq", "a=b".into()), ("n", Value::Null)]);
        assert_eq!(buf.text(), "time=2026-05-28T13:38:24.000Z level=INFO msg=\"two words\" empty=\"\" eq=\"a=b\" n=<nil>\n");
    }

    /// The expected lines are what Go's `slog.NewTextHandler` printed for the same record.
    #[test]
    fn text_matches_slog_quoting() {
        let buf = Buf::default();
        let l = logger(&buf, Format::Text, Some(Level::Debug));
        l.debug(
            "ctl \u{1} \u{7f} \u{e9} \u{a0} \u{200b} \u{fffd} tab\t nl\n q\" bs\\ a b",
            &[("k\u{1}", "v\u{1}".into()), ("bs", "a\\b".into()), ("q", "\"".into()), ("emoji", "\u{1f600} x".into())],
        );
        l.debug(
            "bells",
            &[("bell", "\u{7}\u{8}\u{c}\u{b}\r".into()), ("u2028", "a\u{2028}b".into()), ("\u{85}", "x".into()), ("\u{ad} y", "e0".into())],
        );
        let want = "time=2026-05-28T13:38:24.000Z level=DEBUG msg=\"ctl \\x01 \\x7f \u{e9} \\u00a0 \\u200b \u{fffd} tab\\t nl\\n q\\\" bs\\\\ a b\" \"k\\x01\"=\"v\\x01\" bs=a\\b q=\"\\\"\" emoji=\"\u{1f600} x\"\n\
                    time=2026-05-28T13:38:24.000Z level=DEBUG msg=bells bell=\"\\a\\b\\f\\v\\r\" u2028=\"a\\u2028b\" \"\\u0085\"=x \"\\u00ad y\"=e0\n";
        assert_eq!(buf.text(), want);
    }

    #[test]
    fn text_renders_values_like_slog() {
        let buf = Buf::default();
        logger(&buf, Format::Text, Some(Level::Debug)).debug(
            "values",
            &[
                ("arr", json!(["a b", "c"])),
                ("one", json!(["a"])),
                ("ints", json!([1, 2])),
                ("m", json!({"b": 1, "a": 2})),
                ("nested", json!([[1, 2], {"k": null}])),
                ("f", json!(1.5)),
                ("big", json!(1e21)),
                ("small", json!(0.000001)),
                ("f6", json!(1000000.0)),
                ("f5", json!(123456.0)),
                ("f1", json!(100.0)),
                ("neg", json!(-0.00012)),
                ("b", json!(true)),
                ("u", json!(7)),
            ],
        );
        let want = "time=2026-05-28T13:38:24.000Z level=DEBUG msg=values arr=\"[a b c]\" one=[a] ints=\"[1 2]\" m=\"map[a:2 b:1]\" \
                    nested=\"[[1 2] map[k:<nil>]]\" f=1.5 big=1e+21 small=1e-06 f6=1e+06 f5=123456 f1=100 neg=-0.00012 b=true u=7\n";
        assert_eq!(buf.text(), want);
    }

    #[test]
    fn text_time_is_local_with_milliseconds() {
        let buf = Buf::default();
        let clock = Arc::new(FakeClock::new("2026-11-29T12:00:00.0075Z".parse().expect("ts")));
        let tz = TimeZone::fixed(jiff::tz::Offset::from_seconds(-6 * 3600).expect("offset"));
        let l = new(Config { writer: Some(Box::new(buf.clone())), clock: Some(clock), tz: Some(tz), ..Config::default() });
        l.info("x", &[]);
        assert_eq!(buf.text(), "time=2026-11-29T06:00:00.007-06:00 level=INFO msg=x\n");
    }

    #[test]
    fn json_time_is_local_with_trimmed_nanoseconds() {
        let buf = Buf::default();
        let clock = Arc::new(FakeClock::new("2026-11-29T12:00:00.5Z".parse().expect("ts")));
        let tz = TimeZone::fixed(jiff::tz::Offset::from_seconds(5 * 3600 + 1800).expect("offset"));
        let l = new(Config {
            writer: Some(Box::new(buf.clone())),
            format: Format::Json,
            clock: Some(clock),
            tz: Some(tz),
            ..Config::default()
        });
        l.info("x", &[]);
        assert_eq!(buf.text(), "{\"time\":\"2026-11-29T17:30:00.5+05:30\",\"level\":\"INFO\",\"msg\":\"x\"}\n");
    }

    #[test]
    fn json_escapes_like_slog() {
        let buf = Buf::default();
        logger(&buf, Format::Json, None).info("a\"b\u{8}<", &[]);
        assert!(buf.text().contains("\"msg\":\"a\\\"b\\u0008<\""), "{}", buf.text());
    }

    #[test]
    fn level_gating() {
        let buf = Buf::default();
        let l = logger(&buf, Format::Json, Some(Level::Warn));
        l.debug("dbg", &[]);
        l.info("inf", &[]);
        l.warn("wrn", &[]);
        assert_eq!(buf.text().matches('\n').count(), 1, "{}", buf.text());
    }

    #[test]
    fn with_prepends_args() {
        let buf = Buf::default();
        let child = logger(&buf, Format::Json, None).with(&[("svc", "auth".into())]);
        child.info("ok", &[("k", 1.into())]);
        assert!(buf.text().contains("\"msg\":\"ok\",\"svc\":\"auth\",\"k\":1"), "{}", buf.text());
    }

    #[test]
    fn logger_enabled_on_writer_impl() {
        let l = logger(&Buf::default(), Format::Json, Some(Level::Warn));
        assert!(!l.enabled(Level::Info));
        assert!(l.enabled(Level::Error));
    }

    #[test]
    fn capture_basics() {
        let c = Capture::new(Level::Debug);
        c.info("hello", &[("k", 1.into())]);
        c.warn("careful", &[("n", 2.into())]);
        let recs = c.records();
        assert_eq!(recs.len(), 2);
        assert_eq!((recs[0].level, recs[0].msg.as_str(), recs[0].attrs["k"].clone()), (Level::Info, "hello", json!(1)));
        assert!(c.has_message("careful"));
        assert!(c.has_message("car"));
        assert!(!c.has_message("absent"));
    }

    #[test]
    fn capture_level_gate() {
        let c = Capture::new(Level::Warn);
        c.debug("dbg", &[]);
        c.info("inf", &[]);
        c.warn("wrn", &[]);
        c.error("err", &[]);
        assert_eq!(c.records().len(), 2);
    }

    #[test]
    fn capture_filter_level() {
        let c = Capture::new(Level::Debug);
        c.info("a", &[]);
        c.warn("b", &[]);
        c.info("c", &[]);
        assert_eq!(c.filter_level(Level::Info).len(), 2);
    }

    #[test]
    fn capture_reset() {
        let c = Capture::new(Level::Debug);
        c.info("x", &[]);
        c.reset();
        assert!(c.records().is_empty());
    }

    #[test]
    fn capture_concurrent() {
        let c = Arc::new(Capture::new(Level::Debug));
        let handles: Vec<_> = (0..100)
            .map(|i| {
                let c = Arc::clone(&c);
                std::thread::spawn(move || c.info("msg", &[("i", i.into())]))
            })
            .collect();
        for h in handles {
            h.join().expect("thread");
        }
        assert_eq!(c.records().len(), 100);
    }

    #[test]
    fn capture_enabled() {
        let c = Capture::new(Level::Info);
        assert!(!c.enabled(Level::Debug));
        assert!(c.enabled(Level::Info));
    }

    #[test]
    fn capture_with_prepends_and_keeps_its_own_buffer() {
        let c = Capture::new(Level::Debug);
        let child = c.child(&[("svc", "auth".into()), ("k", 1.into())]);
        child.info("ok", &[("k", 2.into())]);
        assert_eq!(child.records()[0].attrs["svc"], json!("auth"));
        assert_eq!(child.records()[0].attrs["k"], json!(2));
        assert!(c.records().is_empty());
    }

    #[test]
    fn discard_swallows_everything() {
        let l = discard();
        l.info("noop", &[]);
        l.error("also noop", &[]);
    }
}

//! Go's `time.Parse(time.RFC3339, s)`, element by element, with its error texts.

use super::Timestamp;

const LAYOUT: &str = "2006-01-02T15:04:05Z07:00";

/// What failed: Go's `ParseError` without the value and layout around it.
enum Fail {
    /// `cannot parse "<value>" as "<element>"`.
    Elem(String, &'static str),
    /// A message after the value (`: month out of range`).
    Message(String),
}

/// Go's `time.quote`: `"` and `\` escaped, bytes of anything outside printable ASCII as `\xNN`.
fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        if (c as u32) >= 0x80 || c < ' ' {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("\\x{b:02x}"));
            }
        } else {
            if c == '"' || c == '\\' {
                out.push('\\');
            }
            out.push(c);
        }
    }
    out.push('"');
    out
}

pub(super) fn parse(s: &str) -> Result<Timestamp, String> {
    parse_elements(s).map_err(|f| match f {
        Fail::Elem(value, elem) => {
            format!("parsing time {} as {}: cannot parse {} as {}", quote(s), quote(LAYOUT), quote(&value), quote(elem))
        }
        Fail::Message(m) => format!("parsing time {}{m}", quote(s)),
    })
}

fn is_digit(b: &[u8], i: usize) -> bool {
    b.get(i).is_some_and(u8::is_ascii_digit)
}

/// Go's `getnum`: one or two digits (`fixed`: exactly two).
fn getnum(b: &[u8], fixed: bool) -> Option<(u32, &[u8])> {
    if !is_digit(b, 0) {
        return None;
    }
    if !is_digit(b, 1) {
        return if fixed { None } else { Some((u32::from(b[0] - b'0'), &b[1..])) };
    }
    Some((u32::from(b[0] - b'0') * 10 + u32::from(b[1] - b'0'), &b[2..]))
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn literal(b: &[u8], c: u8) -> Result<&[u8], Fail> {
    match b.split_first() {
        Some((first, rest)) if *first == c => Ok(rest),
        _ => Err(Fail::Elem(text(b), literal_name(c))),
    }
}

fn literal_name(c: u8) -> &'static str {
    match c {
        b'-' => "-",
        b'T' => "T",
        _ => ":",
    }
}

fn range(what: &str) -> Fail {
    Fail::Message(format!(": {what} out of range"))
}

/// A two-digit (or, for the hour, one- or two-digit) field, range-checked below `limit`.
fn field<'a>(b: &'a [u8], fixed: bool, elem: &'static str, limit: u32, what: &str) -> Result<(u32, &'a [u8]), Fail> {
    let (n, rest) = getnum(b, fixed).ok_or_else(|| Fail::Elem(text(b), elem))?;
    if n >= limit {
        return Err(range(what));
    }
    Ok((n, rest))
}

fn parse_elements(s: &str) -> Result<Timestamp, Fail> {
    let b = s.as_bytes();
    if b.len() < 4 || !b[..4].iter().all(u8::is_ascii_digit) {
        return Err(Fail::Elem(s.to_string(), "2006"));
    }
    let year = b[..4].iter().fold(0, |n, d| n * 10 + u32::from(d - b'0'));
    let rest = literal(&b[4..], b'-')?;
    let (month, rest) = getnum(rest, true).ok_or_else(|| Fail::Elem(text(rest), "01"))?;
    if !(1..=12).contains(&month) {
        return Err(range("month"));
    }
    let rest = literal(rest, b'-')?;
    let (day, rest) = getnum(rest, true).ok_or_else(|| Fail::Elem(text(rest), "02"))?;
    let rest = literal(rest, b'T')?;
    let (hour, rest) = field(rest, false, "15", 24, "hour")?;
    let rest = literal(rest, b':')?;
    let (minute, rest) = field(rest, true, "04", 60, "minute")?;
    let rest = literal(rest, b':')?;
    let (second, rest) = field(rest, true, "05", 60, "second")?;
    let (nanos, rest) = fraction(rest);
    let (offset_minutes, rest) = zone(rest)?;
    if !rest.is_empty() {
        let extra = text(rest);
        return Err(Fail::Message(format!(": extra text: {}", quote(&extra))));
    }
    if day < 1 || day > super::days_in(month, year) {
        return Err(range("day"));
    }
    Ok(Timestamp { fields: [year, month, day, hour, minute, second], nanos, offset_minutes })
}

/// A `.` or `,` and digits after the seconds: nanoseconds (cut to nine digits) and the rest.
fn fraction(b: &[u8]) -> (u32, &[u8]) {
    if !matches!(b.first(), Some(b'.' | b',')) || !is_digit(b, 1) {
        return (0, b);
    }
    let n = 1 + b[1..].iter().take_while(|c| c.is_ascii_digit()).count();
    let nanos = b[1..n].iter().chain(std::iter::repeat(&b'0')).take(9).fold(0, |acc, d| acc * 10 + u32::from(d - b'0'));
    (nanos, &b[n..])
}

/// `Z` or `±hh:mm`: minutes east of UTC and the rest. Go's range test is `>`, so an offset of
/// 24 hours or 60 minutes parses.
fn zone(b: &[u8]) -> Result<(i32, &[u8]), Fail> {
    if let Some(rest) = b.strip_prefix(b"Z") {
        return Ok((0, rest));
    }
    let bad = || Fail::Elem(text(b), "Z07:00");
    if b.len() < 6 || b[3] != b':' {
        return Err(bad());
    }
    let hh = getnum(&b[1..3], true).map(|(n, _)| n);
    let mm = hh.and_then(|_| getnum(&b[4..6], true).map(|(n, _)| n));
    if hh.is_some_and(|h| h > 24) {
        return Err(range("time zone offset hour"));
    }
    if mm.is_some_and(|m| m > 60) {
        return Err(range("time zone offset minute"));
    }
    let (Some(hh), Some(mm)) = (hh, mm) else { return Err(bad()) };
    let minutes = i32::try_from(hh * 60 + mm).unwrap_or(0);
    match b[0] {
        b'+' => Ok((minutes, &b[6..])),
        b'-' => Ok((-minutes, &b[6..])),
        _ => Err(bad()),
    }
}

//! Time values as the Go build's driver (modernc.org/sqlite v1.62.0) stores and reads them.
//!
//! A Go `time.Time` argument is written as `t.String()`. A `DATETIME`, `DATE` or `TIMESTAMP`
//! column is read back through the driver's `parseTime` (the `t.String()` form first, then its
//! seven layouts with a trailing `Z` dropped and no location, so UTC), then `database/sql`'s
//! `RFC3339Nano` text and the store's `time.Parse(time.RFC3339)`: the result keeps the stored
//! offset, and text none of that understands reads as the zero time.

use jiff::Timestamp;
use jiff::civil::{Date, DateTime, Time};
use jiff::tz::Offset;
use spectra_base::gojson::GoTime;

/// Go's `t.String()` without a monotonic reading: `2006-01-02 15:04:05.999999999 -0700 MST`.
/// A zero offset prints `+0000 UTC`; any other offset has no zone name here (Go's
/// `FixedZone("", off)`), which Go prints as the offset again.
pub fn write(t: GoTime) -> String {
    let dt = t.offset.to_datetime(t.instant);
    let mut out = format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute(), dt.second());
    let nanos = dt.subsec_nanosecond();
    if nanos != 0 {
        let frac = format!("{nanos:09}");
        out.push('.');
        out.push_str(frac.trim_end_matches('0'));
    }
    let secs = t.offset.seconds();
    let sign = if secs < 0 { '-' } else { '+' };
    let mins = secs.unsigned_abs() / 60;
    let num = format!("{sign}{:02}{:02}", mins / 60, mins % 60);
    out.push(' ');
    out.push_str(&num);
    out.push(' ');
    out.push_str(if secs == 0 { "UTC" } else { &num });
    out
}

/// Go's `t.UTC().Format(time.RFC3339)`, the text `nowString`, `minute_at` and `ts` hold.
pub fn rfc3339_utc(t: Timestamp) -> String {
    let dt = Offset::UTC.to_datetime(t);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute(), dt.second())
}

/// A `DATETIME` column's text as the Go store sees it; the zero time when Go could not parse it.
pub fn read(raw: &str) -> GoTime {
    parse(raw).unwrap_or_default()
}

/// An optional `DATETIME` column: NULL reads as the zero time (Go scans NULL into the empty
/// string, which `time.Parse` rejects).
pub fn read_opt(raw: Option<String>) -> GoTime {
    raw.as_deref().map(read).unwrap_or_default()
}

fn parse(s: &str) -> Option<GoTime> {
    let cut = match s.find("m=") {
        Some(i) if i > 0 => &s[..i],
        _ => s,
    };
    if let Some(t) = parse_string_form(cut.trim()) {
        return Some(t);
    }
    let ts = s.strip_suffix('Z').unwrap_or(s);
    parse_layouts(ts)
}

/// `2006-01-02 15:04:05.999999999 -0700 MST`.
fn parse_string_form(s: &str) -> Option<GoTime> {
    let mut parts = s.split(' ');
    let (date, clock, num, abbr) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || !zone_abbreviation(abbr) {
        return None;
    }
    let date = parse_date(date)?;
    let (time, rest) = parse_clock(clock, true)?;
    if !rest.is_empty() {
        return None;
    }
    let offset = parse_offset(num, false)?;
    // A zone named UTC must carry offset 0, as Go's lookup of the name enforces.
    if abbr == "UTC" && offset != Offset::UTC {
        return None;
    }
    at(date, time, offset)
}

/// Go's `parseTimeZone` for an abbreviation (letters only; `GMT` and `+hh` names aside).
fn zone_abbreviation(s: &str) -> bool {
    if !s.bytes().all(|b| b.is_ascii_uppercase()) {
        return matches!(s, "ChST" | "MeST");
    }
    match s.len() {
        3 => true,
        4 => s.ends_with('T') || s == "WITA",
        5 => s.ends_with('T'),
        _ => false,
    }
}

/// The driver's `parseTimeFormats`, in order.
fn parse_layouts(s: &str) -> Option<GoTime> {
    let date = parse_date(s.get(..10)?)?;
    let rest = &s[10..];
    if rest.is_empty() {
        return at(date, Time::midnight(), Offset::UTC);
    }
    let sep = rest.as_bytes()[0];
    if sep != b' ' && sep != b'T' {
        return None;
    }
    let (time, tail) = parse_clock(&rest[1..], false)?;
    if tail.is_empty() {
        return at(date, time, Offset::UTC);
    }
    // Only the layouts with seconds carry an offset.
    if rest.len() < 9 || rest.as_bytes().get(6) != Some(&b':') {
        return None;
    }
    at(date, time, parse_offset(tail, true)?)
}

fn digits(s: &str, n: usize) -> Option<i32> {
    let d = s.get(..n)?;
    if !d.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    d.parse().ok()
}

fn parse_date(s: &str) -> Option<Date> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let (y, m, d) = (digits(s, 4)?, digits(&s[5..], 2)?, digits(&s[8..], 2)?);
    Date::new(i16::try_from(y).ok()?, i8::try_from(m).ok()?, i8::try_from(d).ok()?).ok()
}

/// `15:04`, then `:05` and an optional `.999999999` (required seconds when `need_secs`).
/// Returns the time and what follows it.
fn parse_clock(s: &str, need_secs: bool) -> Option<(Time, &str)> {
    let b = s.as_bytes();
    if b.len() < 5 || b[2] != b':' {
        return None;
    }
    let (h, m) = (digits(s, 2)?, digits(&s[3..], 2)?);
    let mut rest = &s[5..];
    let mut sec = 0;
    let mut nanos = 0;
    if rest.starts_with(':') {
        sec = digits(&rest[1..], 2)?;
        rest = &rest[3..];
        if let Some(frac) = rest.strip_prefix(['.', ',']) {
            let n = frac.bytes().take_while(u8::is_ascii_digit).count();
            if n == 0 {
                return None;
            }
            let padded = format!("{:0<9}", &frac[..n.min(9)]);
            nanos = padded.parse().ok()?;
            rest = &frac[n..];
        }
    } else if need_secs {
        return None;
    }
    let time = Time::new(i8::try_from(h).ok()?, i8::try_from(m).ok()?, i8::try_from(sec).ok()?, nanos).ok()?;
    Some((time, rest))
}

/// `-0700` (`colon` false) or `-07:00` (`colon` true), the whole of `s`.
fn parse_offset(s: &str, colon: bool) -> Option<Offset> {
    let sign = match s.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let (hh, mm) = if colon {
        if s.len() != 6 || s.as_bytes()[3] != b':' {
            return None;
        }
        (digits(&s[1..], 2)?, digits(&s[4..], 2)?)
    } else {
        if s.len() != 5 {
            return None;
        }
        (digits(&s[1..], 2)?, digits(&s[3..], 2)?)
    };
    if hh > 24 || mm > 59 {
        return None;
    }
    Offset::from_seconds(sign * (hh * 3600 + mm * 60)).ok()
}

fn at(date: Date, time: Time, offset: Offset) -> Option<GoTime> {
    let instant = offset.to_timestamp(DateTime::from_parts(date, time)).ok()?;
    Some(GoTime { instant, offset })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> GoTime {
        GoTime::parse_rfc3339(s).expect("time")
    }

    #[test]
    fn writes_go_time_string() {
        assert_eq!(write(t("2026-05-03T12:00:00Z")), "2026-05-03 12:00:00 +0000 UTC");
        assert_eq!(write(t("2026-05-03T12:00:00.1234Z")), "2026-05-03 12:00:00.1234 +0000 UTC");
        assert_eq!(write(t("2026-05-03T06:00:00-06:00")), "2026-05-03 06:00:00 -0600 -0600");
        assert_eq!(write(GoTime::zero()), "0001-01-01 00:00:00 +0000 UTC");
    }

    #[test]
    fn reads_what_go_writes() {
        for (raw, want) in [
            ("2026-05-03 12:00:00 +0000 UTC", "2026-05-03T12:00:00Z"),
            ("2026-05-03 12:00:00.5 +0000 UTC", "2026-05-03T12:00:00.5Z"),
            ("2026-05-03 06:00:00.25 -0600 CST m=+0.001", "2026-05-03T06:00:00.25-06:00"),
            ("2026-05-03T12:00:00Z", "2026-05-03T12:00:00Z"),
            ("2026-05-03 12:00:00", "2026-05-03T12:00:00Z"),
            ("2026-05-03T12:00:00.000001+02:00", "2026-05-03T12:00:00.000001+02:00"),
            ("2026-05-03 12:00", "2026-05-03T12:00:00Z"),
            ("2026-05-03", "2026-05-03T00:00:00Z"),
        ] {
            let got = read(raw);
            assert_eq!(got.to_string(), want, "{raw}");
        }
    }

    #[test]
    fn unparseable_text_reads_as_zero() {
        // Go writes a nameless fixed offset twice, which its own parser cannot read back.
        for raw in ["2026-05-03 06:00:00 -0600 -0600", "garbage", "", "2026-13-03"] {
            assert!(read(raw).is_zero(), "{raw}");
        }
    }

    #[test]
    fn rfc3339_seconds_in_utc() {
        assert_eq!(rfc3339_utc(t("2026-05-07T12:34:56.789+01:00").instant), "2026-05-07T11:34:56Z");
    }
}

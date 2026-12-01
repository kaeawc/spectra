//! How modernc's SQLite driver reads the text of a `DATE`, `DATETIME` or `TIMESTAMP` column: it
//! tries the SQLite date-time formats (and Go's `time.Time.String` form) with `time.Parse`, and
//! hands out a `time.Time` when one fits, which a sample shows as RFC 3339 in UTC. Text that
//! fits none stays text.

use jiff::civil::DateTime;
use jiff::tz::Offset;

/// Go's `parseTime` on `s`: the instant the text names (no offset means UTC), or `None` when no
/// layout fits.
pub(crate) fn parse_time(s: &str) -> Option<jiff::Timestamp> {
    parse_go_string(s).or_else(|| {
        // One trailing "Z" is dropped; the layouts then read the text as UTC unless it carries
        // an offset of its own.
        let s = s.strip_suffix('Z').unwrap_or(s);
        parse_sqlite(s)
    })
}

/// A cursor over ASCII bytes.
struct Cur<'a>(&'a [u8]);

impl Cur<'_> {
    fn eat(&mut self, b: u8) -> bool {
        match self.0.split_first() {
            Some((&c, rest)) if c == b => {
                self.0 = rest;
                true
            }
            _ => false,
        }
    }

    /// Exactly `n` digits, as a number.
    fn digits(&mut self, n: usize) -> Option<i64> {
        let (head, rest) = self.0.split_at_checked(n)?;
        if !head.iter().all(u8::is_ascii_digit) {
            return None;
        }
        self.0 = rest;
        Some(head.iter().fold(0, |acc, d| acc * 10 + i64::from(d - b'0')))
    }

    fn done(&self) -> bool {
        self.0.is_empty()
    }

    /// A fraction after the seconds: `.` or `,`, then digits (more than nine are cut).
    fn fraction(&mut self) -> i32 {
        let [sep, first, ..] = self.0 else { return 0 };
        if !matches!(sep, b'.' | b',') || !first.is_ascii_digit() {
            return 0;
        }
        let digits = self.0[1..].iter().take_while(|b| b.is_ascii_digit()).count();
        let mut nanos = 0i32;
        for i in 0..9 {
            let d = self.0.get(1 + i).filter(|_| i < digits).map_or(0, |b| i32::from(b - b'0'));
            nanos = nanos * 10 + d;
        }
        self.0 = &self.0[1 + digits..];
        nanos
    }
}

fn date(c: &mut Cur<'_>) -> Option<(i16, i8, i8)> {
    let year = c.digits(4)?;
    c.eat(b'-').then_some(())?;
    let month = c.digits(2)?;
    c.eat(b'-').then_some(())?;
    let day = c.digits(2)?;
    Some((i16::try_from(year).ok()?, i8::try_from(month).ok()?, i8::try_from(day).ok()?))
}

/// The layouts of `parseTimeFormats`: a date alone, a date and `HH:MM`, or a date and
/// `HH:MM:SS[.fraction]` with an optional `±HH:MM` offset; `T` or a space between.
fn parse_sqlite(s: &str) -> Option<jiff::Timestamp> {
    let mut c = Cur(s.as_bytes());
    let (y, mo, d) = date(&mut c)?;
    let (mut h, mut mi, mut sec, mut nanos, mut offset) = (0, 0, 0, 0, 0);
    if !c.done() {
        (c.eat(b' ') || c.eat(b'T')).then_some(())?;
        h = c.digits(2)?;
        c.eat(b':').then_some(())?;
        mi = c.digits(2)?;
        if !c.done() {
            c.eat(b':').then_some(())?;
            sec = c.digits(2)?;
            nanos = c.fraction();
            if !c.done() {
                offset = numeric_offset(&mut c)?;
            }
        }
    }
    if !c.done() {
        return None;
    }
    timestamp(y, mo, d, h, mi, sec, nanos, offset)
}

/// `-07:00`: a sign, hours and minutes.
fn numeric_offset(c: &mut Cur<'_>) -> Option<i32> {
    let sign = if c.eat(b'+') {
        1
    } else if c.eat(b'-') {
        -1
    } else {
        return None;
    };
    let h = c.digits(2)?;
    c.eat(b':').then_some(())?;
    let m = c.digits(2)?;
    if h > 24 || m > 60 {
        return None;
    }
    i32::try_from(sign * (h * 3600 + m * 60)).ok()
}

/// `time.Time.String`'s `2006-01-02 15:04:05.999999999 -0700 MST` (a trailing monotonic `m=`
/// reading dropped): the numeric offset decides, the zone abbreviation is only checked for shape.
fn parse_go_string(s: &str) -> Option<jiff::Timestamp> {
    let s = match s.find("m=") {
        Some(i) if i > 0 => &s[..i],
        _ => s,
    };
    let mut c = Cur(s.trim().as_bytes());
    let (y, mo, d) = date(&mut c)?;
    c.eat(b' ').then_some(())?;
    let h = c.digits(2)?;
    c.eat(b':').then_some(())?;
    let mi = c.digits(2)?;
    c.eat(b':').then_some(())?;
    let sec = c.digits(2)?;
    let nanos = c.fraction();
    c.eat(b' ').then_some(())?;
    let sign = if c.eat(b'+') {
        1
    } else if c.eat(b'-') {
        -1
    } else {
        return None;
    };
    let oh = c.digits(2)?;
    let om = c.digits(2)?;
    c.eat(b' ').then_some(())?;
    let zone = c.0;
    if !(3..=5).contains(&zone.len()) || !zone.iter().all(u8::is_ascii_uppercase) {
        return None;
    }
    let offset = i32::try_from(sign * (oh * 3600 + om * 60)).ok()?;
    timestamp(y, mo, d, h, mi, sec, nanos, offset)
}

#[allow(clippy::too_many_arguments)]
fn timestamp(y: i16, mo: i8, d: i8, h: i64, mi: i64, s: i64, nanos: i32, offset: i32) -> Option<jiff::Timestamp> {
    let dt = DateTime::new(y, mo, d, i8::try_from(h).ok()?, i8::try_from(mi).ok()?, i8::try_from(s).ok()?, nanos).ok()?;
    Offset::from_seconds(offset).ok()?.to_timestamp(dt).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dbinspect::value::rfc3339_nano_utc;

    fn utc(s: &str) -> Option<String> {
        parse_time(s).map(rfc3339_nano_utc)
    }

    #[test]
    fn sqlite_date_time_formats_become_rfc3339_utc() {
        for (text, want) in [
            ("2024-03-09", "2024-03-09T00:00:00Z"),
            ("2024-03-09 10:11", "2024-03-09T10:11:00Z"),
            ("2024-03-09T10:11", "2024-03-09T10:11:00Z"),
            ("2024-03-09 10:11:12", "2024-03-09T10:11:12Z"),
            ("2024-03-09T10:11:12", "2024-03-09T10:11:12Z"),
            ("2024-03-09 10:11:12.5", "2024-03-09T10:11:12.5Z"),
            ("2024-03-09 10:11:12.123456789123", "2024-03-09T10:11:12.123456789Z"),
            ("2024-03-09T10:11:12Z", "2024-03-09T10:11:12Z"),
            ("2024-03-09 10:11:12.250Z", "2024-03-09T10:11:12.25Z"),
            // An offset is applied: the sample shows UTC.
            ("2024-03-09 10:11:12+02:00", "2024-03-09T08:11:12Z"),
            ("2024-03-09T10:11:12.5-05:30", "2024-03-09T15:41:12.5Z"),
            ("2024-03-09 00:30:00+01:00", "2024-03-08T23:30:00Z"),
        ] {
            assert_eq!(utc(text).as_deref(), Some(want), "{text}");
        }
    }

    #[test]
    fn time_dot_string_form_is_read_too() {
        assert_eq!(utc("2024-03-09 10:11:12.5 +0200 CEST").as_deref(), Some("2024-03-09T08:11:12.5Z"));
        assert_eq!(utc("2024-03-09 10:11:12 +0000 UTC m=+0.001").as_deref(), Some("2024-03-09T10:11:12Z"));
    }

    #[test]
    fn text_that_fits_no_layout_stays_text() {
        for text in [
            "",
            "yesterday",
            "2024-3-9",
            "2024-03-09 10",
            "2024-02-30",
            "2023-02-29",
            "2024-13-01",
            "2024-03-09 24:00:00",
            "2024-03-09 10:60",
            "2024-03-09 10:11:12 trailing",
            "2024-03-09 10:11+02:00",
            "10:11:12",
            "1700000000",
        ] {
            assert_eq!(utc(text), None, "{text:?}");
        }
        // A leap day is real.
        assert_eq!(utc("2024-02-29").as_deref(), Some("2024-02-29T00:00:00Z"));
    }
}

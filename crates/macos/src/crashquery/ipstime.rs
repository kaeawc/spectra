//! Go's `time.Parse("2006-01-02 15:04:05.00 -0700", s)` and the two layouts the CLI formats a
//! parsed time with, so a report's timestamp sorts and prints as the Go build's does. A time
//! that does not parse is Go's zero `time.Time` (year 1), which sorts before every real one.

/// An `.ips` timestamp: its instant and its wall clock in the offset it was written with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpsTime {
    /// Seconds since the Unix epoch and nanoseconds: the instant.
    pub secs: i64,
    pub nsec: i64,
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    min: i64,
    sec: i64,
}

/// Unix seconds of Go's zero time, 0001-01-01 00:00:00 UTC.
const ZERO_SECS: i64 = -62_135_596_800;

/// Go's zero `time.Time`, as a field skipped when deserializing reads.
impl Default for IpsTime {
    fn default() -> Self {
        IpsTime::ZERO
    }
}

impl IpsTime {
    /// Go's zero `time.Time`.
    pub const ZERO: IpsTime = IpsTime { secs: ZERO_SECS, nsec: 0, year: 1, month: 1, day: 1, hour: 0, min: 0, sec: 0 };

    /// Go's `IsZero`.
    pub fn is_zero(&self) -> bool {
        self.secs == ZERO_SECS && self.nsec == 0
    }

    /// Go's `After`.
    pub fn after(&self, o: &IpsTime) -> bool {
        (self.secs, self.nsec) > (o.secs, o.nsec)
    }

    /// Go's `Before`.
    pub fn before(&self, o: &IpsTime) -> bool {
        (self.secs, self.nsec) < (o.secs, o.nsec)
    }

    /// The offset from UTC the time was written with, in seconds east.
    pub fn offset_seconds(&self) -> i64 {
        days_from_civil(self.year, self.month, self.day) * 86_400 + self.hour * 3600 + self.min * 60 + self.sec - self.secs
    }

    /// `Format("2006-01-02 15:04")`.
    pub fn format_minute(&self) -> String {
        format!("{}-{:02}-{:02} {:02}:{:02}", go_year(self.year), self.month, self.day, self.hour, self.min)
    }

    /// `Format("2006-01-02 15:04:05")`.
    pub fn format_second(&self) -> String {
        format!("{}:{:02}", self.format_minute(), self.sec)
    }
}

/// Go's `appendInt(b, year, 4)`.
fn go_year(y: i64) -> String {
    if y < 0 { format!("-{:04}", y.unsigned_abs()) } else { format!("{y:04}") }
}

fn is_digit(s: &[u8], i: usize) -> bool {
    s.get(i).is_some_and(u8::is_ascii_digit)
}

/// Go's `getnum`: one or two digits (exactly two when `fixed`).
fn getnum(s: &[u8], fixed: bool) -> Option<(i64, &[u8])> {
    if !is_digit(s, 0) {
        return None;
    }
    if !is_digit(s, 1) {
        return (!fixed).then(|| (i64::from(s[0] - b'0'), &s[1..]));
    }
    Some((i64::from(s[0] - b'0') * 10 + i64::from(s[1] - b'0'), &s[2..]))
}

/// Go's `atoi`: an optional sign, then ASCII digits only.
fn atoi(s: &[u8]) -> Option<i64> {
    let (neg, digits) = match s.first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut n: i64 = 0;
    for &b in digits {
        n = n.checked_mul(10)?.checked_add(i64::from(b - b'0'))?;
    }
    Some(if neg { -n } else { n })
}

fn literal<'a>(v: &'a [u8], lit: &[u8]) -> Option<&'a [u8]> {
    v.strip_prefix(lit)
}

fn days_in(month: i64, year: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 to the proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// One numeric field after the literal `sep`: Go's `getnum` and its range check.
fn field<'a>(v: &'a [u8], sep: &[u8], fixed: bool, range: std::ops::RangeInclusive<i64>) -> Option<(i64, &'a [u8])> {
    let (n, rest) = getnum(literal(v, sep)?, fixed)?;
    range.contains(&n).then_some((n, rest))
}

/// `-0700`: Go's `stdNumTZ`, the offset in seconds.
fn zone(v: &[u8]) -> Option<i64> {
    if v.len() != 5 {
        return None;
    }
    let (hr, _) = getnum(&v[1..3], true)?;
    let (mm, _) = getnum(&v[3..5], true)?;
    if hr > 24 || mm > 60 {
        return None;
    }
    let offset = (hr * 60 + mm) * 60;
    match v[0] {
        b'+' => Some(offset),
        b'-' => Some(-offset),
        _ => None,
    }
}

/// `time.Parse(IPSTimeLayout, s)`, or `None` where Go returns an error.
pub fn parse(s: &str) -> Option<IpsTime> {
    let v = s.as_bytes();
    let year = atoi(v.get(..4)?)?;
    let (month, v) = field(&v[4..], b"-", true, 1..=12)?;
    let (day, v) = field(v, b"-", true, 0..=31)?;
    let (hour, v) = field(v, b" ", false, 0..=23)?;
    let (min, v) = field(v, b":", true, 0..=59)?;
    let (sec, v) = field(v, b":", true, 0..=59)?;
    // ".00": a comma or period and exactly two digits (Go's `parseNanoseconds` through `atoi`).
    if v.len() < 3 || !matches!(v[0], b'.' | b',') {
        return None;
    }
    let frac = atoi(&v[1..3]).filter(|f| *f >= 0)?;
    let offset = zone(literal(&v[3..], b" ")?)?;
    if day < 1 || day > days_in(month, year) {
        return None;
    }
    let local = days_from_civil(year, month, day) * 86_400 + hour * 3600 + min * 60 + sec;
    Some(IpsTime { secs: local - offset, nsec: frac * 10_000_000, year, month, day, hour, min, sec })
}

/// [`parse`], or Go's zero time when it does not parse (Go's `crashquery.ParseTime`).
pub fn parse_or_zero(s: &str) -> IpsTime {
    parse(s).unwrap_or(IpsTime::ZERO)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_ips_layout() {
        let t = parse("2026-08-05 23:17:34.00 -0500").expect("parse");
        assert_eq!((t.secs, t.nsec), (1_785_989_854, 0));
        assert_eq!(t.format_minute(), "2026-08-05 23:17");
        assert_eq!(t.format_second(), "2026-08-05 23:17:34");
        let t = parse("2026-01-09 1:02:03.45 +0130").expect("one-digit hour");
        assert_eq!((t.format_second(), t.nsec), ("2026-01-09 01:02:03".to_string(), 450_000_000));
        assert!(parse("2026-08-05 10:00:00,00 -0500").is_some(), "a comma separates the fraction too");
    }

    #[test]
    fn rejects_what_go_rejects() {
        for bad in [
            "",
            "2026-08-05 10:00:00 -0500",
            "2026-08-05 10:00:00.0 -0500",
            "2026-08-05 10:00:00.000 -0500",
            "2026-13-05 10:00:00.00 -0500",
            "2026-02-30 10:00:00.00 -0500",
            "2026-08-05 24:00:00.00 -0500",
            "2026-08-05 10:00:60.00 -0500",
            "2026-08-05 10:00:00.00 -05",
            "2026-08-05 10:00:00.00 -05:00",
            "2026-08-05 10:00:00.00 -0500 extra",
            "2026-8-05 10:00:00.00 -0500",
            "2026-08-05 10:00:00.00 x0500",
        ] {
            assert!(parse(bad).is_none(), "{bad}");
        }
        assert!(parse("2024-02-29 10:00:00.00 +0000").is_some(), "leap day");
        assert!(IpsTime::ZERO.is_zero() && parse_or_zero("nope").is_zero());
        assert!(parse("0001-01-01 00:00:00.00 +0000").expect("year 1").is_zero(), "Go's zero time parsed is zero");
    }
}

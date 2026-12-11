//! Go's `time.ParseDuration`, `Duration.String` and `Duration.Round`: the one implementation every
//! crate shares (flag values, `watch.yml` durations, and the progress and alert texts that print one).

use crate::gojson::GoDuration;
use crate::goquote::quote;

const NANOSECOND: u64 = 1;
const MICROSECOND: u64 = 1000 * NANOSECOND;
const MILLISECOND: u64 = 1000 * MICROSECOND;
const SECOND: u64 = 1000 * MILLISECOND;
const MINUTE: u64 = 60 * SECOND;
const HOUR: u64 = 60 * MINUTE;

fn unit(u: &str) -> Option<u64> {
    Some(match u {
        "ns" => NANOSECOND,
        "us" | "\u{b5}s" | "\u{3bc}s" => MICROSECOND,
        "ms" => MILLISECOND,
        "s" => SECOND,
        "m" => MINUTE,
        "h" => HOUR,
        _ => return None,
    })
}

/// Go's `time.ParseDuration`: a signed sequence of decimal numbers, each with an optional
/// fraction and a unit (`ns`, `us`/`µs`, `ms`, `s`, `m`, `h`), such as `300ms` or `-1.5h`.
/// The error text matches Go's.
pub fn parse_duration(orig: &str) -> Result<GoDuration, String> {
    let invalid = || format!("time: invalid duration {}", quote(orig));
    let mut s = orig.as_bytes();
    let mut neg = false;
    if let Some(&c @ (b'-' | b'+')) = s.first() {
        neg = c == b'-';
        s = &s[1..];
    }
    if s == b"0" {
        return Ok(GoDuration(0));
    }
    if s.is_empty() {
        return Err(invalid());
    }
    let mut d: u64 = 0;
    while !s.is_empty() {
        if !(s[0] == b'.' || s[0].is_ascii_digit()) {
            return Err(invalid());
        }
        let before = s.len();
        let (v, rest) = leading_int(s).ok_or_else(invalid)?;
        s = rest;
        let pre = before != s.len();
        let (mut f, mut scale, mut post) = (0u64, 1.0f64, false);
        if s.first() == Some(&b'.') {
            s = &s[1..];
            let before = s.len();
            (f, scale, s) = leading_fraction(s);
            post = before != s.len();
        }
        if !pre && !post {
            return Err(invalid());
        }
        let i = s.iter().position(|&c| c == b'.' || c.is_ascii_digit()).unwrap_or(s.len());
        if i == 0 {
            return Err(format!("time: missing unit in duration {}", quote(orig)));
        }
        let u = String::from_utf8_lossy(&s[..i]).into_owned();
        s = &s[i..];
        let Some(unit) = unit(&u) else {
            return Err(format!("time: unknown unit {} in duration {}", quote(&u), quote(orig)));
        };
        let mut v = v;
        if v > (1u64 << 63) / unit {
            return Err(invalid());
        }
        v *= unit;
        if f > 0 {
            // Go adds the fraction in float64 and truncates, so fractional nanoseconds drop.
            v += (f as f64 * (unit as f64 / scale)) as u64;
            if v > 1 << 63 {
                return Err(invalid());
            }
        }
        d += v;
        if d > 1 << 63 {
            return Err(invalid());
        }
    }
    if neg {
        return Ok(GoDuration(0i64.wrapping_sub_unsigned(d)));
    }
    i64::try_from(d).map(GoDuration).map_err(|_| invalid())
}

fn leading_int(s: &[u8]) -> Option<(u64, &[u8])> {
    let mut x: u64 = 0;
    let mut i = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        if x > (1 << 63) / 10 {
            return None;
        }
        x = x * 10 + u64::from(s[i] - b'0');
        if x > 1 << 63 {
            return None;
        }
        i += 1;
    }
    Some((x, &s[i..]))
}

fn leading_fraction(s: &[u8]) -> (u64, f64, &[u8]) {
    let (mut x, mut scale, mut overflow) = (0u64, 1.0f64, false);
    let mut i = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        let c = s[i];
        i += 1;
        if overflow {
            continue;
        }
        if x > ((1u64 << 63) - 1) / 10 {
            overflow = true;
            continue;
        }
        let y = x * 10 + u64::from(c - b'0');
        if y > 1 << 63 {
            overflow = true;
            continue;
        }
        x = y;
        scale *= 10.0;
    }
    (x, scale, &s[i..])
}

/// Go's `time.Duration.String`, such as `1h2m0.5s`, `1.5ms` or `0s`.
pub fn format_duration(d: GoDuration) -> String {
    let neg = d.0 < 0;
    let mut u = d.0.unsigned_abs();
    let mut out = String::new();
    if u < SECOND {
        let (prec, unit) = match u {
            0 => return "0s".into(),
            u if u < MICROSECOND => (0, "ns"),
            u if u < MILLISECOND => (3, "\u{b5}s"),
            _ => (6, "ms"),
        };
        let frac;
        (frac, u) = fraction(u, prec);
        out.push_str(&format!("{u}{frac}{unit}"));
    } else {
        let frac;
        (frac, u) = fraction(u, 9);
        let secs = format!("{}{frac}s", u % 60);
        u /= 60;
        if u > 0 {
            let mins = u % 60;
            u /= 60;
            if u > 0 {
                out.push_str(&format!("{u}h"));
            }
            out.push_str(&format!("{mins}m"));
        }
        out.push_str(&secs);
    }
    if neg {
        out.insert(0, '-');
    }
    out
}

/// Go's `fmtFrac`: the low `prec` digits of `v` as `.ddd` without trailing zeros, and `v` with
/// them removed.
fn fraction(mut v: u64, prec: u32) -> (String, u64) {
    let mut digits = Vec::new();
    let mut print = false;
    for _ in 0..prec {
        let digit = v % 10;
        print = print || digit != 0;
        if print {
            digits.push(char::from(b'0' + digit as u8));
        }
        v /= 10;
    }
    if !print {
        return (String::new(), v);
    }
    digits.push('.');
    (digits.into_iter().rev().collect(), v)
}

/// Go's `Duration.Round`: `d` rounded to the nearest multiple of `m`, halves away from zero, and
/// saturating at the extremes.
pub fn round(d: GoDuration, m: GoDuration) -> GoDuration {
    if m.0 <= 0 {
        return d;
    }
    let r = d.0 % m.0;
    if d.0 < 0 {
        let r = -r;
        if less_than_half(r, m.0) {
            return GoDuration(d.0 + r);
        }
        return d.0.checked_sub(m.0 - r).map_or(GoDuration(i64::MIN), GoDuration);
    }
    if less_than_half(r, m.0) {
        return GoDuration(d.0 - r);
    }
    d.0.checked_add(m.0 - r).map_or(GoDuration(i64::MAX), GoDuration)
}

/// Go's `lessThanHalf`: `x+x < y` with the add done in `u64`, so a multiple above 2^62 does not
/// overflow.
fn less_than_half(x: i64, y: i64) -> bool {
    (x as u64).wrapping_add(x as u64) < y as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: i64 = 1_000_000_000;
    const M: i64 = 60 * S;

    // Cases from Go's time_test.go parseDurationTests.
    #[test]
    fn parse_duration_matches_go() {
        const NS: i64 = 1;
        const US: i64 = 1000;
        const MS: i64 = 1_000_000;
        const S: i64 = 1_000_000_000;
        const M: i64 = 60 * S;
        const H: i64 = 60 * M;
        let ok: &[(&str, i64)] = &[
            ("0", 0),
            ("5s", 5 * S),
            ("30s", 30 * S),
            ("1478s", 1478 * S),
            ("-5s", -5 * S),
            ("+5s", 5 * S),
            ("-0", 0),
            ("+0", 0),
            ("5.0s", 5 * S),
            ("5.6s", 5 * S + 600 * MS),
            ("5.s", 5 * S),
            (".5s", 500 * MS),
            ("1.0s", S),
            ("1.00s", S),
            ("1.004s", S + 4 * MS),
            ("1.0040s", S + 4 * MS),
            ("100.00100s", 100 * S + MS),
            ("10ns", 10 * NS),
            ("11us", 11 * US),
            ("12µs", 12 * US),
            ("12μs", 12 * US),
            ("13ms", 13 * MS),
            ("14s", 14 * S),
            ("15m", 15 * M),
            ("16h", 16 * H),
            ("3h30m", 3 * H + 30 * M),
            ("10.5s4m", 4 * M + 10 * S + 500 * MS),
            ("-2m3.4s", -(2 * M + 3 * S + 400 * MS)),
            ("1h2m3s4ms5us6ns", H + 2 * M + 3 * S + 4 * MS + 5 * US + 6 * NS),
            ("39h9m14.425s", 39 * H + 9 * M + 14 * S + 425 * MS),
            ("52763797000ns", 52763797000 * NS),
            ("0.3333333333333333333h", 20 * M),
            ("9007199254740993ns", (1 << 53) + 1),
            ("9223372036854775807ns", i64::MAX),
            ("9223372036854775.807us", i64::MAX),
            ("9223372036s854ms775us807ns", i64::MAX),
            ("-9223372036854775808ns", i64::MIN),
            ("-9223372036854775.808us", i64::MIN),
            ("-9223372036s854ms775us808ns", i64::MIN),
            ("-9223372036854775808ns", -1 << 63),
            ("-2562047h47m16.854775808s", -1 << 63),
            ("0.100000000000000000000h", 6 * M),
            ("0.830103483285477580700h", 49 * M + 48 * S + 372539827 * NS),
        ];
        for &(s, want) in ok {
            assert_eq!(parse_duration(s), Ok(GoDuration(want)), "{s}");
        }
        for s in
            ["", "3", "-", "s", ".", "-.", ".s", "+.s", "1d", "\u{85}\u{85}", "\u{fffd}", "9223372036854775808ns", "-9223372036854775809ns"]
        {
            assert!(parse_duration(s).is_err(), "{s:?} parsed");
        }
        assert_eq!(parse_duration("3").expect_err("3"), "time: missing unit in duration \"3\"");
        assert_eq!(parse_duration("1d").expect_err("1d"), "time: unknown unit \"d\" in duration \"1d\"");
        assert_eq!(parse_duration("x").expect_err("x"), "time: invalid duration \"x\"");
    }

    // Cases from Go's time_test.go durationTests.
    #[test]
    fn format_duration_matches_go() {
        const US: i64 = 1000;
        const MS: i64 = 1_000_000;
        const S: i64 = 1_000_000_000;
        const M: i64 = 60 * S;
        const H: i64 = 60 * M;
        let cases: &[(&str, i64)] = &[
            ("0s", 0),
            ("1ns", 1),
            ("1.1µs", 1100),
            ("2.2ms", 2200 * US),
            ("3.3s", 3300 * MS),
            ("4m5s", 4 * M + 5 * S),
            ("4m5.001s", 4 * M + 5001 * MS),
            ("5h6m7.001s", 5 * H + 6 * M + 7001 * MS),
            ("8m0.000000001s", 8 * M + 1),
            ("2562047h47m16.854775807s", i64::MAX),
            ("-2562047h47m16.854775808s", i64::MIN),
            ("5s", 5 * S),
            ("1h0m0s", H),
        ];
        for &(want, d) in cases {
            assert_eq!(format_duration(GoDuration(d)), want, "{d}");
        }
    }

    // Go: time_test.go roundTests, the minute rows.
    #[test]
    fn round_matches_go() {
        let cases = [(0, 0), (29 * S, 0), (30 * S, M), (89 * S, M), (90 * S, 2 * M), (-29 * S, 0), (-30 * S, -M), (-90 * S, -2 * M)];
        for (d, want) in cases {
            assert_eq!(round(GoDuration(d), GoDuration(M)), GoDuration(want), "{d}");
        }
        assert_eq!(round(GoDuration(i64::MAX), GoDuration(M)), GoDuration(i64::MAX - i64::MAX % M), "rounds down near the limit");
    }

    // The mcp crate's `go_duration` cases.
    #[test]
    fn format_duration_mcp_cases() {
        for (ns, want) in [
            (0, "0s"),
            (1_000_000_000, "1s"),
            (1_500_000, "1.5ms"),
            (250_000_000, "250ms"),
            (60_000_000_000, "1m0s"),
            (3_661_500_000_000, "1h1m1.5s"),
            (1_500, "1.5\u{b5}s"),
            (-2_000_000_000, "-2s"),
            (-1_500_000, "-1.5ms"),
            (999, "999ns"),
            (3_600_000_000_000, "1h0m0s"),
        ] {
            assert_eq!(format_duration(GoDuration(ns)), want, "{ns}");
        }
    }

    #[test]
    fn parse_overflow_and_micro_signs() {
        for s in [
            "9223372036854775808ns",
            "-9223372036854775809ns",
            "9223372036854775807ns1ns",
            "9223372036854775808us",
            "2562048h",
            "99999999999999999999s",
        ] {
            assert_eq!(parse_duration(s).expect_err(s), format!("time: invalid duration \"{s}\""), "{s}");
        }
        assert_eq!(parse_duration("1.5e3s").expect_err("e"), "time: unknown unit \"e\" in duration \"1.5e3s\"");
        assert_eq!(parse_duration("12\u{b5}s"), Ok(GoDuration(12_000)));
        assert_eq!(parse_duration("12\u{3bc}s"), Ok(GoDuration(12_000)));
        assert_eq!(parse_duration("-1.5\u{b5}s"), Ok(GoDuration(-1_500)));
        assert_eq!(parse_duration("1US").expect_err("1US"), "time: unknown unit \"US\" in duration \"1US\"");
        assert_eq!(format_duration(parse_duration("-0.5h").expect("ok")), "-30m0s");
        assert_eq!(parse_duration("\u{85}").expect_err("nel"), "time: invalid duration \"\\u0085\"");
    }

    // Go: time_test.go roundTests.
    #[test]
    fn round_go_reference_cases() {
        const MS: i64 = 1_000_000;
        let cases: &[(i64, i64, i64)] = &[
            (0, S, 0),
            (S, S, S),
            (S + 499 * MS, S, S),
            (S + 500 * MS, S, 2 * S),
            (-S - 500 * MS, S, -2 * S),
            (-S - 499 * MS, S, -S),
            (1, 0, 1),
            (7, -3, 7),
            (1_500_000, 1_000_000, 2_000_000),
            (-1_500_000, 1_000_000, -2_000_000),
            (i64::MAX, S, i64::MAX),
            (i64::MIN, S, i64::MIN),
            (i64::MAX - 1, 2, i64::MAX - 1),
            (i64::MAX, i64::MAX, i64::MAX),
            (i64::MIN + 1, i64::MAX, -i64::MAX),
            (1 << 62, (1 << 62) + 1, (1 << 62) + 1),
            (-(1 << 62), (1 << 62) + 1, -(1 << 62) - 1),
            ((1 << 62) - 1, i64::MAX, 0),
            (-(1 << 62) + 1, i64::MAX, 0),
            (1 << 62, i64::MAX, i64::MAX),
        ];
        for &(d, m, want) in cases {
            assert_eq!(round(GoDuration(d), GoDuration(m)), GoDuration(want), "round({d},{m})");
        }
    }
}

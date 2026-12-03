//! The pieces of Go's `strconv` and `time` that the `flag` package leans on: parsing flag values
//! (`ParseBool`, `ParseInt`/`ParseUint` with base 0, `ParseFloat`, `time.ParseDuration`) and
//! printing defaults (`FormatFloat(f, 'g', -1, 64)`, `Duration.String`, `strconv.Quote`).

use spectra_base::goerr::{self, NumErrorKind};

/// Go's `strconv.ErrSyntax`, as the `flag` package words it.
pub const PARSE_ERROR: &str = "parse error";
/// Go's `strconv.ErrRange`, as the `flag` package words it.
pub const RANGE_ERROR: &str = "value out of range";

/// Why a number did not parse (`strconv.NumError.Err`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumError {
    Syntax,
    Range,
}

impl NumError {
    /// The `flag` package's wording.
    pub fn as_str(self) -> &'static str {
        match self {
            NumError::Syntax => PARSE_ERROR,
            NumError::Range => RANGE_ERROR,
        }
    }
}

/// `strconv.ParseUint(s, 0, 64)`: `0b`, `0o`, `0x` and leading-`0` octal prefixes, and `_`
/// separators where Go allows them.
pub fn parse_uint(s: &str) -> Result<u64, NumError> {
    if s.is_empty() {
        return Err(NumError::Syntax);
    }
    let b = s.as_bytes();
    let (base, digits): (u64, &[u8]) = if b[0] == b'0' {
        match b.get(1).map(u8::to_ascii_lowercase) {
            Some(b'b') if b.len() >= 3 => (2, &b[2..]),
            Some(b'o') if b.len() >= 3 => (8, &b[2..]),
            Some(b'x') if b.len() >= 3 => (16, &b[2..]),
            _ => (8, &b[1..]),
        }
    } else {
        (10, b)
    };
    let cutoff = u64::MAX / base + 1;
    let mut n: u64 = 0;
    let mut underscores = false;
    for &c in digits {
        let d = match c {
            b'_' => {
                underscores = true;
                continue;
            }
            b'0'..=b'9' => u64::from(c - b'0'),
            _ if c.is_ascii_alphabetic() => u64::from(c.to_ascii_lowercase() - b'a') + 10,
            _ => return Err(NumError::Syntax),
        };
        if d >= base {
            return Err(NumError::Syntax);
        }
        if n >= cutoff {
            return Err(NumError::Range);
        }
        n = (n * base).checked_add(d).ok_or(NumError::Range)?;
    }
    if underscores && !goerr::underscore_ok(s) {
        return Err(NumError::Syntax);
    }
    Ok(n)
}

/// `strconv.ParseInt(s, 0, 64)`.
pub fn parse_int(s: &str) -> Result<i64, NumError> {
    if s.is_empty() {
        return Err(NumError::Syntax);
    }
    let (neg, rest) = match s.as_bytes()[0] {
        b'+' => (false, &s[1..]),
        b'-' => (true, &s[1..]),
        _ => (false, s),
    };
    let un = parse_uint(rest)?;
    let cutoff = 1u64 << 63;
    if (!neg && un >= cutoff) || (neg && un > cutoff) {
        return Err(NumError::Range);
    }
    // un <= 2^63 here, and -(2^63) is i64::MIN.
    Ok(if neg { 0i64.wrapping_sub_unsigned(un) } else { un as i64 })
}

/// `strconv.ParseFloat(s, 64)`.
pub fn parse_float(s: &str) -> Result<f64, NumError> {
    goerr::parse_float(s).map_err(|e| match e.kind {
        NumErrorKind::Syntax => NumError::Syntax,
        NumErrorKind::Range => NumError::Range,
    })
}

/// `strconv.FormatFloat(f, 'g', -1, 64)`: the shortest text that round-trips, in `%e` form when
/// the decimal exponent is below -4 or at least 6 (Go's rule for shortest `%g`).
pub fn format_float(f: f64) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "+Inf".into() } else { "-Inf".into() };
    }
    let neg = f.is_sign_negative();
    let sign = if neg { "-" } else { "" };
    if f == 0.0 {
        return format!("{sign}0");
    }
    // Rust's `{:e}` prints the shortest round-tripping digits, like Go's shortest mode.
    let e = format!("{:e}", f.abs());
    let (mantissa, exp) = e.split_once('e').unwrap_or((&e, "0"));
    let digits: Vec<u8> = mantissa.bytes().filter(u8::is_ascii_digit).collect();
    let exp: i64 = exp.parse().unwrap_or(0);
    let nd = digits.len() as i64;
    let dp = exp + 1;
    if !(-4..6).contains(&exp) {
        let mut out = String::from(sign);
        out.push(char::from(digits[0]));
        if digits.len() > 1 {
            out.push('.');
            out.extend(digits[1..].iter().map(|&d| char::from(d)));
        }
        let (esign, eabs) = if exp < 0 { ('-', -exp) } else { ('+', exp) };
        out.push_str(&format!("e{esign}{eabs:02}"));
        return out;
    }
    let digit = |i: i64| -> char { if (0..nd).contains(&i) { char::from(digits[i as usize]) } else { '0' } };
    let mut out = String::from(sign);
    if dp > 0 {
        (0..dp).for_each(|i| out.push(digit(i)));
    } else {
        out.push('0');
    }
    let frac = (nd - dp).max(0);
    if frac > 0 {
        out.push('.');
        (0..frac).for_each(|i| out.push(digit(dp + i)));
    }
    out
}

pub use spectra_base::goduration::{format_duration, parse_duration};
pub use spectra_base::goerr::{parse_bool, quote};

#[cfg(test)]
mod tests {
    use super::*;

    // Cases from Go's strconv atoi_test.go (parseInt64BaseTests, base 0).
    #[test]
    fn parse_int_base_zero_matches_go() {
        let ok: &[(&str, i64)] = &[
            ("0", 0),
            ("-0", 0),
            ("1", 1),
            ("-1", -1),
            ("12345", 12345),
            ("012345", 0o12345),
            ("0x1f", 0x1f),
            ("-0X1F", -0x1f),
            ("0b101", 5),
            ("0o17", 15),
            ("0x_1_2_3", 0x123),
            ("1_000", 1000),
            ("9223372036854775807", i64::MAX),
            ("-9223372036854775808", i64::MIN),
        ];
        for &(s, want) in ok {
            assert_eq!(parse_int(s), Ok(want), "{s}");
        }
        let bad: &[(&str, NumError)] = &[
            ("", NumError::Syntax),
            ("x", NumError::Syntax),
            ("0x", NumError::Syntax),
            ("08", NumError::Syntax),
            ("1__2", NumError::Syntax),
            ("_12", NumError::Syntax),
            ("12_", NumError::Syntax),
            ("9223372036854775808", NumError::Range),
            ("-9223372036854775809", NumError::Range),
            ("123456789012345678901", NumError::Range),
        ];
        for &(s, want) in bad {
            assert_eq!(parse_int(s), Err(want), "{s}");
        }
    }

    #[test]
    fn parse_float_matches_go() {
        assert_eq!(parse_float("2718e28"), Ok(2718e28));
        assert_eq!(parse_float("-1.5"), Ok(-1.5));
        assert_eq!(parse_float("+Inf"), Ok(f64::INFINITY));
        assert_eq!(parse_float("-infinity"), Ok(f64::NEG_INFINITY));
        assert!(parse_float("NaN").is_ok_and(f64::is_nan));
        assert_eq!(parse_float("+nan"), Err(NumError::Syntax));
        assert_eq!(parse_float("1e1000"), Err(NumError::Range));
        assert_eq!(parse_float("x"), Err(NumError::Syntax));
        assert_eq!(parse_float(""), Err(NumError::Syntax));
    }

    // Expected strings are Go's strconv.FormatFloat(f, 'g', -1, 64).
    #[test]
    fn format_float_matches_go() {
        let cases: &[(f64, &str)] = &[
            (0.0, "0"),
            (-0.0, "-0"),
            (1.0, "1"),
            (2.7, "2.7"),
            (0.5, "0.5"),
            (100000.0, "100000"),
            (1e6, "1e+06"),
            (123456789.0, "1.23456789e+08"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (2718e28, "2.718e+31"),
            (-3.25, "-3.25"),
            (f64::INFINITY, "+Inf"),
            (f64::NEG_INFINITY, "-Inf"),
            (f64::NAN, "NaN"),
        ];
        for &(f, want) in cases {
            assert_eq!(format_float(f), want, "{f}");
        }
    }
}

//! The pieces of Go's `strconv` and `time` that the `flag` package leans on: parsing flag values
//! (`ParseBool`, `ParseInt`/`ParseUint` with base 0, `ParseFloat`, `time.ParseDuration`) and
//! printing defaults (`FormatFloat(f, 'g', -1, 64)`, `Duration.String`, `strconv.Quote`).

/// Go's `strconv.ErrSyntax`, as the `flag` package words it.
pub const PARSE_ERROR: &str = "parse error";
/// Go's `strconv.ErrRange`, as the `flag` package words it.
pub const RANGE_ERROR: &str = "value out of range";

/// `strconv.ParseBool`.
pub fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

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
    if underscores && !underscore_ok(s) {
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

/// Go's `underscoreOK`: `_` only between digits, or right after a base prefix.
fn underscore_ok(s: &str) -> bool {
    let mut b = s.as_bytes();
    if let Some(&(b'-' | b'+')) = b.first() {
        b = &b[1..];
    }
    let mut saw = b'^';
    let mut i = 0;
    let mut hex = false;
    if b.len() >= 2 && b[0] == b'0' && matches!(b[1].to_ascii_lowercase(), b'b' | b'o' | b'x') {
        i = 2;
        saw = b'0';
        hex = b[1].eq_ignore_ascii_case(&b'x');
    }
    while i < b.len() {
        let c = b[i];
        i += 1;
        if c.is_ascii_digit() || (hex && c.is_ascii_hexdigit()) {
            saw = b'0';
            continue;
        }
        if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
            continue;
        }
        if saw == b'_' {
            return false;
        }
        saw = b'!';
    }
    saw != b'_'
}

/// `strconv.ParseFloat(s, 64)` for decimal input, `inf`/`infinity` and `nan`. Go also accepts
/// hexadecimal floats (`0x1p-2`) and `_` after a base prefix; those report a syntax error here.
pub fn parse_float(s: &str) -> Result<f64, NumError> {
    let unsigned = s.strip_prefix(['+', '-']).unwrap_or(s);
    if unsigned.len() != s.len() && unsigned.eq_ignore_ascii_case("nan") {
        return Err(NumError::Syntax);
    }
    // Rust and Go agree on the decimal grammar; Rust also takes "infinity" and "inf" any case.
    let v: f64 = s.parse().map_err(|_| NumError::Syntax)?;
    let literal_inf = unsigned.eq_ignore_ascii_case("inf") || unsigned.eq_ignore_ascii_case("infinity");
    if v.is_infinite() && !literal_inf {
        return Err(NumError::Range);
    }
    Ok(v)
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

/// `strconv.Quote`. Go's `unicode.IsPrint` is approximated: non-ASCII control and space
/// characters and the common format characters (zero-width and bidi controls, BOM, soft hyphen)
/// are escaped; every other non-ASCII character is printed.
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if is_print(c) => out.push(c),
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x0b' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c == '\x7f' => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push_str(&format!("\\U{:08x}", c as u32)),
        }
    }
    out.push('"');
    out
}

fn is_print(c: char) -> bool {
    if c.is_ascii() {
        return (' '..='~').contains(&c);
    }
    let format_char = matches!(c as u32, 0xad | 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x2064 | 0xfeff | 0xfff9..=0xfffb);
    !c.is_control() && !c.is_whitespace() && !format_char
}

pub use spectra_base::goduration::{format_duration, parse_duration};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bool_accepts_gos_spellings() {
        for s in ["1", "t", "T", "TRUE", "true", "True"] {
            assert_eq!(parse_bool(s), Some(true), "{s}");
        }
        for s in ["0", "f", "F", "FALSE", "false", "False"] {
            assert_eq!(parse_bool(s), Some(false), "{s}");
        }
        for s in ["", "yes", "tRUE", "2", "x"] {
            assert_eq!(parse_bool(s), None, "{s}");
        }
    }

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

    #[test]
    fn quote_matches_go() {
        assert_eq!(quote("0"), r#""0""#);
        assert_eq!(quote(""), r#""""#);
        assert_eq!(quote("a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(quote("\n\t\x07\x01\x7f"), r#""\n\t\a\x01\x7f""#);
        assert_eq!(quote("héllo ☺"), "\"héllo ☺\"");
        assert_eq!(quote("\u{a0}\u{200b}\u{85}"), r#""\u00a0\u200b\u0085""#);
    }
}

//! The parts of Go's `strconv.ParseFloat` that Rust's `f64::from_str` lacks: hexadecimal
//! mantissas with a `p` exponent, and `_` digit separators.

/// Go's `underscoreOK`: underscores only between digits, or between a base prefix and a digit.
pub(super) fn underscore_ok(s: &str) -> bool {
    let s = s.strip_prefix(['+', '-']).unwrap_or(s).as_bytes();
    let mut saw = b'^';
    let mut i = 0;
    let mut hex = false;
    if s.len() >= 2 && s[0] == b'0' && matches!(s[1].to_ascii_lowercase(), b'b' | b'o' | b'x') {
        i = 2;
        saw = b'0';
        hex = s[1].eq_ignore_ascii_case(&b'x');
    }
    for &c in &s[i..] {
        if c.is_ascii_digit() || hex && c.is_ascii_hexdigit() {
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

/// How a hexadecimal float parsed: its value, and whether it overflowed to infinity.
pub(super) enum Hex {
    Value(f64),
    Range(f64),
}

/// Go's `readFloat` and `atofHex` for `s` starting (after an optional sign) with `0x` and at
/// least one more byte. `None` is a syntax error.
pub(super) fn parse_hex(s: &str) -> Option<Hex> {
    let b = s.as_bytes();
    let neg = b[0] == b'-';
    let mut i = usize::from(matches!(b[0], b'+' | b'-')) + 2;
    let (mut mantissa, mut nd, mut nd_mant, mut dp) = (0u64, 0i64, 0i64, 0i64);
    let (mut sawdot, mut sawdigits, mut trunc, mut underscores) = (false, false, false, false);
    while i < b.len() {
        let c = b[i];
        match c {
            b'_' => underscores = true,
            b'.' if sawdot => break,
            b'.' => {
                sawdot = true;
                dp = nd;
            }
            b'0' if nd == 0 => {
                sawdigits = true;
                dp -= 1;
            }
            c if c.is_ascii_hexdigit() => {
                sawdigits = true;
                nd += 1;
                if nd_mant < 16 {
                    mantissa = mantissa * 16 + u64::from((c as char).to_digit(16).unwrap_or(0));
                    nd_mant += 1;
                } else if c != b'0' {
                    trunc = true;
                }
            }
            _ => break,
        }
        i += 1;
    }
    if !sawdigits {
        return None;
    }
    if !sawdot {
        dp = nd;
    }
    dp *= 4;
    nd_mant *= 4;
    if !b.get(i).is_some_and(|c| c.eq_ignore_ascii_case(&b'p')) {
        return None;
    }
    let (e, exp_underscores) = exponent(&b[i + 1..])?;
    dp += e;
    if (underscores || exp_underscores) && !underscore_ok(s) {
        return None;
    }
    let exp = if mantissa != 0 { dp - nd_mant } else { 0 };
    Some(atof_hex(mantissa, exp, neg, trunc))
}

/// The required `p` exponent after its letter: an optional sign and decimal digits (`_` allowed,
/// capped at 10 000 as Go caps it), running to the end of the input. The value and whether it
/// held an underscore; `None` is a syntax error.
fn exponent(b: &[u8]) -> Option<(i64, bool)> {
    let (sign, digits) = match b.first() {
        Some(b'+') => (1, &b[1..]),
        Some(b'-') => (-1, &b[1..]),
        _ => (1, b),
    };
    if !digits.first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let mut e = 0i64;
    let mut underscores = false;
    for &c in digits {
        match c {
            b'_' => underscores = true,
            b'0'..=b'9' if e < 10_000 => e = e * 10 + i64::from(c - b'0'),
            b'0'..=b'9' => {}
            _ => return None,
        }
    }
    Some((e * sign, underscores))
}

/// Go's `atofHex` for float64: rounds `mantissa * 2^exp` to nearest even, denormals included.
fn atof_hex(mut mantissa: u64, mut exp: i64, neg: bool, trunc: bool) -> Hex {
    const MANTBITS: u32 = 52;
    const BIAS: i64 = -1023;
    const MAX_EXP: i64 = 1023;
    const MIN_EXP: i64 = BIAS + 1;
    exp += i64::from(MANTBITS);
    while mantissa != 0 && mantissa >> (MANTBITS + 2) == 0 {
        mantissa <<= 1;
        exp -= 1;
    }
    if trunc {
        mantissa |= 1;
    }
    while mantissa >> (1 + MANTBITS + 2) != 0 {
        mantissa = mantissa >> 1 | mantissa & 1;
        exp += 1;
    }
    while mantissa > 1 && exp < MIN_EXP - 2 {
        mantissa = mantissa >> 1 | mantissa & 1;
        exp += 1;
    }
    let mut round = mantissa & 3;
    mantissa >>= 2;
    round |= mantissa & 1;
    exp += 2;
    if round == 3 {
        mantissa += 1;
        if mantissa == 1 << (1 + MANTBITS) {
            mantissa >>= 1;
            exp += 1;
        }
    }
    if mantissa >> MANTBITS == 0 {
        exp = BIAS;
    }
    let overflow = exp > MAX_EXP;
    if overflow {
        mantissa = 1 << MANTBITS;
        exp = MAX_EXP + 1;
    }
    let mut bits = mantissa & ((1 << MANTBITS) - 1);
    bits |= (((exp - BIAS) & 0x7ff) as u64) << MANTBITS;
    if neg {
        bits |= 1 << 63;
    }
    let v = f64::from_bits(bits);
    if overflow { Hex::Range(v) } else { Hex::Value(v) }
}

#[cfg(test)]
mod tests {
    use super::super::parse_float;

    /// `strconv.ParseFloat(s, 64)`'s bits and error, from Go 1.26.
    #[test]
    fn matches_go_parse_float() {
        for (s, bits, err) in [
            ("0x1p-2", 0x3fd0000000000000u64, "<nil>"),
            ("0X1.8P1", 0x4008000000000000, "<nil>"),
            ("0x0p0", 0x0000000000000000, "<nil>"),
            ("-0x0p0", 0x8000000000000000, "<nil>"),
            ("0x1", 0, "strconv.ParseFloat: parsing \"0x1\": invalid syntax"),
            ("0x", 0, "strconv.ParseFloat: parsing \"0x\": invalid syntax"),
            ("0xp1", 0, "strconv.ParseFloat: parsing \"0xp1\": invalid syntax"),
            ("0x.8p1", 0x3ff0000000000000, "<nil>"),
            ("0x1_0p0", 0x4030000000000000, "<nil>"),
            ("0x_1p0", 0x3ff0000000000000, "<nil>"),
            ("0x1__0p0", 0, "strconv.ParseFloat: parsing \"0x1__0p0\": invalid syntax"),
            ("1_000", 0x408f400000000000, "<nil>"),
            ("0x1p+1_0", 0x4090000000000000, "<nil>"),
            ("0x1.fffffffffffff8p1023", 0x7ff0000000000000, "strconv.ParseFloat: parsing \"0x1.fffffffffffff8p1023\": value out of range"),
            ("0x1p1024", 0x7ff0000000000000, "strconv.ParseFloat: parsing \"0x1p1024\": value out of range"),
            ("-0x1p1024", 0xfff0000000000000, "strconv.ParseFloat: parsing \"-0x1p1024\": value out of range"),
            ("0x1p-1074", 0x0000000000000001, "<nil>"),
            ("0x1p-1075", 0x0000000000000000, "<nil>"),
            ("0x1.8p-1074", 0x0000000000000002, "<nil>"),
            ("0x1.00000000000008p0", 0x3ff0000000000000, "<nil>"),
            ("0x1.00000000000018p0", 0x3ff0000000000002, "<nil>"),
            ("0x123456789abcdef123p0", 0x44323456789abcdf, "<nil>"),
            ("0x1p", 0, "strconv.ParseFloat: parsing \"0x1p\": invalid syntax"),
            ("0x1p-", 0, "strconv.ParseFloat: parsing \"0x1p-\": invalid syntax"),
            ("+0x1p0", 0x3ff0000000000000, "<nil>"),
            ("0x1.p0", 0x3ff0000000000000, "<nil>"),
            ("0x.p0", 0, "strconv.ParseFloat: parsing \"0x.p0\": invalid syntax"),
            ("inf", 0x7ff0000000000000, "<nil>"),
            ("+Inf", 0x7ff0000000000000, "<nil>"),
            ("Infinity", 0x7ff0000000000000, "<nil>"),
            ("-nan", 0, "strconv.ParseFloat: parsing \"-nan\": invalid syntax"),
            ("1e400", 0x7ff0000000000000, "strconv.ParseFloat: parsing \"1e400\": value out of range"),
        ] {
            let (got_bits, got_err) = match parse_float(s) {
                Ok(v) => (v.to_bits(), "<nil>".to_string()),
                Err(e) => (if e.kind == super::super::NumErrorKind::Range { e.value.to_bits() } else { 0 }, e.to_string()),
            };
            assert_eq!((got_bits, got_err.as_str()), (bits, err), "{s}");
        }
        assert!(parse_float("nan").expect("nan").is_nan());
    }
}

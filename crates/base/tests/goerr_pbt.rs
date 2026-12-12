//! goerr (strconv number parsing, errno text) and fsutil's error helpers.

use std::io;

use spectra_base::fsutil;
use spectra_base::goerr::{self, NumErrorKind};
use tear_pbt::prelude::*;

fn digits(max: usize) -> Gen<String> {
    gens::string_of(gens::constant_from(['0', '1', '5', '9', '_', '+', '-', 'x', 'a', ' ', '.']), 0..=max)
}

fn int_text() -> Gen<String> {
    gens::frequency([
        (3, gens::i64_range(i64::MIN..=i64::MAX).map(|n| n.to_string())),
        (2, gens::tuple((gens::bool(), gens::u64_range(0..=u64::MAX))).map(|(neg, n)| format!("{}{n}", if neg { "-" } else { "" }))),
        (
            2,
            gens::tuple((gens::constant_from(["", "+", "-"]), gens::string_of(gens::constant_from(['0', '9']), 0..=22)))
                .map(|(s, d)| format!("{s}{d}")),
        ),
        (2, digits(8)),
    ])
}

#[tear_pbt::test]
fn parse_int_matches_i64_from_str_except_where_go_is_stricter() {
    property(int_text(), |cx, s| {
        let mine = goerr::parse_int(&s);
        let std: Result<i64, _> = s.parse();
        match (&mine, &std) {
            (Ok(a), Ok(b)) => prop_assert_eq!(a, b, "{s:?}"),
            (Err(e), Ok(b)) => prop_assert!(false, "{s:?}: go refused ({e}) what std read as {b}"),
            (Ok(a), Err(e)) => prop_assert!(false, "{s:?}: go read {a}, std refused ({e})"),
            (Err(e), Err(se)) => {
                use std::num::IntErrorKind as K;
                let want = if matches!(se.kind(), K::PosOverflow | K::NegOverflow) { NumErrorKind::Range } else { NumErrorKind::Syntax };
                prop_assert_eq!(e.kind, want, "{s:?}");
                prop_assert_eq!(
                    e.value,
                    match (want, s.starts_with('-')) {
                        (NumErrorKind::Syntax, _) => 0,
                        (_, true) => i64::MIN,
                        (_, false) => i64::MAX,
                    }
                );
                prop_assert_eq!(&e.num, &s);
            }
        }
        cx.collect(if mine.is_ok() { "ok" } else { "err" });
    })
    .check();
}

#[tear_pbt::test]
fn parse_uint_matches_u64_from_str_without_a_plus() {
    property(int_text(), |_cx, s| {
        let mine = goerr::parse_uint(&s);
        let std: Result<u64, _> = s.parse();
        match (&mine, &std) {
            (Ok(a), Ok(b)) => prop_assert_eq!(a, b, "{s:?}"),
            // Rust takes a leading '+'; Go's ParseUint does not.
            (Err(e), Ok(_)) => prop_assert!(s.starts_with('+') && e.kind == NumErrorKind::Syntax, "{s:?}"),
            (Ok(a), Err(e)) => prop_assert!(false, "{s:?}: go read {a}, std refused ({e})"),
            (Err(e), Err(_)) => prop_assert_eq!(e.value, if e.kind == NumErrorKind::Range { u64::MAX } else { 0 }, "{s:?}"),
        }
    })
    .check();
}

#[tear_pbt::test]
fn int_round_trips_and_atoi_error_text_is_go_shaped() {
    property(gens::i64_range(i64::MIN..=i64::MAX), |_cx, n| {
        prop_assert_eq!(goerr::parse_int(&n.to_string()), Ok(n));
        prop_assert_eq!(goerr::parse_int(&format!("+{}", n.unsigned_abs())).ok(), i64::try_from(n.unsigned_abs()).ok());
        if let Ok(un) = u64::try_from(n) {
            prop_assert_eq!(goerr::parse_uint(&un.to_string()), Ok(un));
        }
    })
    .check();
    property(digits(10), |_cx, s| {
        if let Err(e) = goerr::parse_int(&s) {
            let why = if e.kind == NumErrorKind::Syntax { "invalid syntax" } else { "value out of range" };
            prop_assert_eq!(e.to_string(), format!("strconv.ParseInt: parsing {}: {why}", goerr::quote(&s)));
        }
    })
    .check();
}

fn float_text() -> Gen<String> {
    gens::frequency([
        (3, gens::f64().allow_nan(false).map(|f| format!("{f:?}"))),
        (2, gens::f64().allow_nan(false).map(|f| format!("{f:e}"))),
        (2, gens::string_of(gens::constant_from(['0', '1', '7', '.', 'e', 'E', '-', '+', '_', 'x', 'p', 'i', 'n', 'f', 'a', 'N']), 0..=8)),
        (
            1,
            gens::constant_from([
                "inf",
                "-Inf",
                "+INFINITY",
                "nan",
                "NaN",
                "+nan",
                "-nan",
                "1e400",
                "-1e400",
                "1e-400",
                "1_0.5",
                "_1",
                "1_",
                "0x1p-2",
                "0x_1p0",
                "0X1.8P1",
                ".",
                "e5",
            ])
            .map(String::from),
        ),
    ])
}

#[tear_pbt::test]
fn parse_float_ok_values_agree_with_std_and_errors_carry_go_values() {
    property(float_text(), |cx, s| match goerr::parse_float(&s) {
        Ok(v) => {
            cx.collect("ok");
            if !s.contains(['_', 'x', 'X']) {
                let std: f64 = s.parse().expect("std reads what go read");
                prop_assert!(v.to_bits() == std.to_bits() || (v.is_nan() && std.is_nan()), "{s:?}: {v:e} vs {std:e}");
            }
        }
        Err(e) => {
            cx.collect("err");
            match e.kind {
                NumErrorKind::Syntax => prop_assert_eq!(e.value, 0.0, "{s:?}"),
                NumErrorKind::Range => prop_assert!(e.value.is_infinite(), "{s:?}: {}", e.value),
            }
            prop_assert_eq!(e.to_string().starts_with("strconv.ParseFloat: parsing "), true);
        }
    })
    .check();
}

#[tear_pbt::test]
fn parse_float_reads_hex_floats_exactly() {
    property(
        gens::tuple((gens::u64_range(1..=(1 << 53)), gens::i64_range(-900..=900), gens::bool(), gens::bool())),
        |_cx, (m, e, neg, upper)| {
            let text = if upper { format!("0X{m:X}P{e}") } else { format!("0x{m:x}p{e}") };
            let text = if neg { format!("-{text}") } else { text };
            let want = m as f64 * 2f64.powi(e as i32) * if neg { -1.0 } else { 1.0 };
            let got = goerr::parse_float(&text).unwrap_or_else(|er| panic!("{text}: {er}"));
            prop_assert!(got == want, "{text}: {got:e} vs {want:e}");
        },
    )
    .check();
}

#[tear_pbt::test]
fn underscore_ok_never_accepts_edge_underscores() {
    property(float_text(), |_cx, s| {
        if goerr::underscore_ok(&s) {
            let body = s.strip_prefix(['+', '-']).unwrap_or(&s);
            prop_assert!(!body.ends_with('_') && !s.contains("__"), "{s:?}");
            if !body.starts_with("0x") && !body.starts_with("0X") {
                prop_assert!(!body.starts_with('_'), "{s:?}");
            }
        }
    })
    .check();
}

#[tear_pbt::test]
fn parse_bool_accepts_exactly_the_twelve_spellings() {
    let spellings = ["1", "t", "T", "TRUE", "true", "True", "0", "f", "F", "FALSE", "false", "False"];
    property(gens::one_of(vec![gens::constant_from(spellings.to_vec()).map(String::from), gens::string().max_len(5)]), |_cx, s| {
        let pos = spellings.iter().position(|x| *x == s);
        prop_assert_eq!(goerr::parse_bool(&s), pos.map(|i| i < 6), "{s:?}");
    })
    .check();
}

#[tear_pbt::test]
fn errno_text_has_no_rust_suffix_and_matches_fsutil() {
    property(gens::i64_range(0..=200), |_cx, code| {
        let e = io::Error::from_raw_os_error(code as i32);
        let a = goerr::errno_text(&e);
        prop_assert!(!a.contains("(os error"), "{a}");
        prop_assert_eq!(&a, &fsutil::go_errno_text(&e), "code {code}");
        prop_assert!(!a.starts_with(|c: char| c.is_uppercase()), "{a}");
        prop_assert_eq!(goerr::path_error("open", "/p", &e), format!("open /p: {a}"));
    })
    .check();
}

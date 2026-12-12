//! gojson encoder properties: output is valid JSON that decodes back to the value, floats are laid
//! out as Go's strconv/encoding/json does (checked against Rust std's shortest formatting), HTML
//! and U+2028/2029 escaping, indent vs compact.

use std::collections::BTreeMap;

use spectra_base::gojson::{self, Encoder, Layout};
use spectra_base::gojsondecode;
use spectra_base::logger::Value as SJ;
use tear_pbt::prelude::*;

#[derive(Clone, Debug)]
enum J {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<J>),
    Obj(BTreeMap<String, J>),
}

impl J {
    fn to_sj(&self) -> SJ {
        match self {
            J::Null => SJ::Null,
            J::Bool(b) => SJ::Bool(*b),
            J::Int(i) => SJ::from(*i),
            J::Float(f) => SJ::from(*f),
            J::Str(s) => SJ::from(s.clone()),
            J::Arr(v) => SJ::from(v.iter().map(J::to_sj).collect::<Vec<_>>()),
            J::Obj(m) => m.iter().map(|(k, v)| (k.clone(), v.to_sj())).collect::<SJ>(),
        }
    }
}

fn tricky_char() -> Gen<char> {
    gens::frequency([
        (
            3,
            gens::constant_from([
                '<',
                '>',
                '&',
                '\u{2028}',
                '\u{2029}',
                '"',
                '\\',
                '\n',
                '\u{1}',
                '\u{7f}',
                '\u{8}',
                '\u{c}',
                'a',
                '/',
                '\u{fffd}',
                '\u{1f600}',
            ]),
        ),
        (1, gens::char()),
    ])
}

fn tricky_string() -> Gen<String> {
    gens::string_of(tricky_char(), 0..=6)
}

fn finite_f64() -> Gen<f64> {
    gens::frequency([
        (2, gens::u64_range(0..=u64::MAX).map(f64::from_bits).filter(|f| f.is_finite())),
        (
            2,
            gens::constant_from([
                0.0,
                -0.0,
                1e21,
                1e-6,
                9.999999999999999e20,
                1e21 - 65536.0,
                9.99999999999e-7,
                1e-7,
                5e-324,
                f64::MAX,
                f64::MIN_POSITIVE,
                0.1,
                100.0,
                123456789.0,
                1e20,
            ]),
        ),
        (1, gens::f64_range(-1e25..=1e25)),
    ])
}

fn json() -> Gen<J> {
    let leaf = gens::one_of([
        gens::constant(J::Null),
        gens::bool().map(J::Bool),
        gens::i64_range(i64::MIN..=i64::MAX).map(J::Int),
        finite_f64().map(J::Float),
        tricky_string().map(J::Str),
    ]);
    gens::recursive(leaf, |inner| {
        gens::one_of([gens::vec(inner.clone(), 0..=3).map(J::Arr), gens::btree_map(tricky_string(), inner, 0..=3).map(J::Obj)])
    })
}

/// The decoded gojsondecode value compared against the model, floats parsed with std.
fn same(model: &J, got: &gojsondecode::Value<'_>) -> bool {
    use gojsondecode::Value as V;
    match (model, got) {
        (J::Null, V::Null) => true,
        (J::Bool(a), V::Bool(b)) => a == b,
        (J::Int(a), V::Number(n)) => n.parse::<i64>().ok() == Some(*a),
        (J::Float(a), V::Number(n)) => n.parse::<f64>().ok().map(f64::to_bits) == Some(a.to_bits()),
        (J::Str(a), V::String(s)) => a == &**s,
        (J::Arr(a), V::Array(b)) => a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same(x, y)),
        (J::Obj(a), V::Object(b)) => a.len() == b.len() && a.iter().zip(b).all(|((ka, va), (kb, vb))| ka == kb && same(va, vb)),
        _ => false,
    }
}

/// serde_json's reading compared with the model: Go writes 0.0 as `0`, which reads as an integer.
fn sj_same(model: &J, got: &SJ) -> bool {
    match (model, got) {
        (J::Null, SJ::Null) => true,
        (J::Bool(a), SJ::Bool(b)) => a == b,
        (J::Int(a), SJ::Number(n)) => n.as_i64() == Some(*a),
        (J::Float(a), SJ::Number(n)) => n.as_f64() == Some(*a),
        (J::Str(a), SJ::String(b)) => a == b,
        (J::Arr(a), SJ::Array(b)) => a.len() == b.len() && a.iter().zip(b).all(|(x, y)| sj_same(x, y)),
        (J::Obj(a), SJ::Object(b)) => a.len() == b.len() && a.iter().zip(b).all(|((ka, va), (kb, vb))| ka == kb && sj_same(va, vb)),
        _ => false,
    }
}

fn encoders() -> Gen<Encoder> {
    gens::tuple((gens::bool(), gens::bool())).map(|(indent, escape_html)| Encoder { indent, escape_html })
}

#[tear_pbt::test]
fn encoder_output_decodes_back_to_the_value() {
    property((json(), encoders()), |cx, (j, enc)| {
        let out = enc.encode_to_vec(&j.to_sj()).expect("encode");
        prop_assert!(out.ends_with(b"\n"));
        let text = std::str::from_utf8(&out).expect("utf8");
        // serde_json reads it, and gives back the same structure (exact with float_roundtrip).
        let back: SJ = text.parse().expect("serde_json parses gojson output");
        prop_assert!(sj_same(&j, &back), "{back}");
        // Go's own scanner port accepts it and the parser yields the same value.
        let ok = gojsondecode::decode(&out, |v| Ok(same(&j, &v))).expect("gojsondecode accepts gojson output");
        cx.collect(if enc.indent { "indent" } else { "compact" });
        prop_assert!(ok);
    })
    .check();
}

#[tear_pbt::test]
fn html_and_line_separators_are_escaped() {
    property((tricky_string(), gens::bool()), |_cx, (s, escape_html)| {
        let enc = Encoder { indent: false, escape_html };
        let mut m = BTreeMap::new();
        m.insert(s.clone(), s.clone());
        let out = String::from_utf8(enc.encode_to_vec(&m).expect("encode")).expect("utf8");
        prop_assert!(!out.contains('\u{2028}') && !out.contains('\u{2029}'));
        if escape_html {
            prop_assert!(!out.contains(['<', '>', '&']), "{out}");
        } else {
            for c in ['<', '>', '&'] {
                prop_assert_eq!(out.matches(c).count(), 2 * s.matches(c).count(), "{out}");
            }
        }
        // Control characters never appear raw.
        prop_assert!(!out.trim_end_matches('\n').chars().any(|c| (c as u32) < 0x20), "{out:?}");
    })
    .check();
}

/// Go: 'f' layout for 1e-6 <= |f| < 1e21, else 'e' with exponent at least two digits and then
/// `e-0X` trimmed to `e-X`. Rust's `{}` and `{:e}` print the same shortest digits.
fn go_expect_f64(f: f64) -> String {
    let abs = f.abs();
    if abs == 0.0 || (1e-6..1e21).contains(&abs) {
        return format!("{f}");
    }
    let e = format!("{f:e}");
    let (m, exp) = e.split_once('e').expect("ok");
    let n: i32 = exp.parse().expect("ok");
    if n < 0 { format!("{m}e-{}", -n) } else { format!("{m}e+{n:02}") }
}

fn go_expect_f32(f: f32) -> String {
    let abs = f.abs();
    if abs == 0.0 || (1e-6f32..1e21f32).contains(&abs) {
        return format!("{f}");
    }
    let e = format!("{f:e}");
    let (m, exp) = e.split_once('e').expect("ok");
    let n: i32 = exp.parse().expect("ok");
    if n < 0 { format!("{m}e-{}", -n) } else { format!("{m}e+{n:02}") }
}

fn same_but_tie(out: &str, want: &str) -> bool {
    if out == want {
        return true;
    }
    let (o, w) = (out.as_bytes(), want.as_bytes());
    o.len() == w.len() && o.iter().zip(w).filter(|(a, b)| a != b).count() == 1 && {
        let i = o.iter().zip(w).position(|(a, b)| a != b).expect("ok");
        // the differing digit is the last significant one
        o[i + 1..].iter().all(|c| !c.is_ascii_digit() || o[i + 1..].contains(&b'e')) && (o[i] as i32 - w[i] as i32).abs() == 1
    }
}

#[tear_pbt::test]
fn f64_layout_matches_std_shortest_digits() {
    property(finite_f64(), |cx, f| {
        let out = String::from_utf8(gojson::to_vec(&f).expect("finite")).expect("utf8");
        cx.collect(if out.contains('e') { "exp" } else { "fixed" });
        let want = go_expect_f64(f);
        prop_assert!(same_but_tie(&out, &want), "bits {:#x}: {out} vs {want}", f.to_bits());
        prop_assert_eq!(out.parse::<f64>().map(f64::to_bits), Ok(f.to_bits()));
    })
    .check();
}

#[tear_pbt::test]
fn f32_layout_matches_std_shortest_digits() {
    let g = gens::frequency([
        (3, gens::u32_range(0..=u32::MAX).map(f32::from_bits).filter(|f| f.is_finite())),
        (1, gens::constant_from([0.0f32, -0.0, 1e21, 1e-6, 1e-7, 9.999999e20, f32::MAX, f32::MIN_POSITIVE, 1e-45])),
    ]);
    property(g, |_cx, f| {
        let out = String::from_utf8(gojson::to_vec(&f).expect("finite")).expect("utf8");
        // Rust std breaks an exact tie between two shortest candidates upward; Go's strconv (and
        // ryu) to even. Accept a last-digit difference of equal length that still round-trips.
        let want = go_expect_f32(f);
        prop_assert!(same_but_tie(&out, &want), "bits {:#x}: {out} vs {want}", f.to_bits());
        prop_assert_eq!(out.parse::<f32>().map(f32::to_bits), Ok(f.to_bits()));
    })
    .check();
}

fn strip_ws_outside_strings(s: &str) -> String {
    let (mut out, mut in_str, mut esc) = (String::new(), false, false);
    for c in s.chars() {
        if in_str {
            in_str = esc || c != '"';
            esc = !esc && c == '\\';
        } else if c.is_ascii_whitespace() {
            continue;
        } else {
            in_str = c == '"';
        }
        out.push(c);
    }
    out
}

#[tear_pbt::test]
fn indent_is_compact_plus_whitespace() {
    property(json(), |_cx, j| {
        let v = j.to_sj();
        let compact = String::from_utf8(gojson::to_vec(&v).expect("ok")).expect("ok");
        let indent = String::from_utf8(gojson::to_vec_indent(&v).expect("ok")).expect("ok");
        prop_assert_eq!(strip_ws_outside_strings(&indent), compact);
        // Go's MarshalIndent: no trailing space on any line, empty containers kept on one line.
        prop_assert!(indent.lines().all(|l| !l.ends_with(' ')), "{indent}");
        let mut buf = Vec::new();
        gojson::to_writer_encoder(&mut buf, &v, Layout::Compact).expect("ok");
        prop_assert_eq!(buf, format!("{compact}\n").into_bytes());
    })
    .check();
}

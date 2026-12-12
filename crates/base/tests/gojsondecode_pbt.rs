//! gojsondecode: Go's checkValid port agrees with serde_json on ASCII token soup, strings decode
//! invalid UTF-8 and \u escapes as Go's `unquote` does, and nothing panics on arbitrary bytes.

use spectra_base::gojsondecode::{self, Value};
use spectra_base::logger::Value as SJ;
use tear_pbt::prelude::*;

fn token_soup() -> Gen<String> {
    let tok = gens::constant_from([
        "{",
        "}",
        "[",
        "]",
        ",",
        ":",
        " ",
        "\"a\"",
        "\"",
        "\\",
        "\"\\u00e9\"",
        "\"\\ud83d\"",
        "\"\\u12",
        "1",
        "-",
        "0",
        ".",
        "e",
        "E",
        "+",
        "true",
        "nul",
        "null",
        "false",
        "01",
        "\t",
        "\n",
        "x",
    ]);
    gens::vec(tok, 0..=10).map(|v| v.concat())
}

#[tear_pbt::test]
fn check_valid_agrees_with_serde_json() {
    property(token_soup(), |cx, s| {
        // serde_json refuses a lone surrogate escape, which Go reads as U+FFFD.
        assume!(!s.contains("\\ud83d"));
        let go = gojsondecode::check_valid(s.as_bytes()).is_ok();
        let serde = s.parse::<SJ>().is_ok();
        cx.collect(if go { "valid" } else { "invalid" });
        prop_assert_eq!(go, serde, "{s:?}: {:?}", gojsondecode::check_valid(s.as_bytes()));
    })
    .check();
}

#[tear_pbt::test]
fn valid_json_decodes_to_what_serde_json_reads() {
    property(token_soup(), |_cx, s| {
        let Ok(want) = s.parse::<SJ>() else { return };
        let ok = gojsondecode::decode(s.as_bytes(), |v| Ok(same(&v, &want))).expect("check_valid accepted");
        prop_assert!(ok, "{s:?}");
    })
    .check();
}

fn same(got: &Value<'_>, want: &SJ) -> bool {
    match (got, want) {
        (Value::Null, SJ::Null) => true,
        (Value::Bool(a), SJ::Bool(b)) => a == b,
        (Value::Number(n), SJ::Number(m)) => n.parse::<f64>().ok() == m.as_f64(),
        (Value::String(a), SJ::String(b)) => &***a == b,
        (Value::Array(a), SJ::Array(b)) => a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same(x, y)),
        // Go keeps every member in order; serde_json keeps the last of duplicate keys.
        (Value::Object(a), SJ::Object(b)) => {
            a.iter().all(|(k, _)| b.contains_key(k))
                && b.iter().all(|(k, v)| a.iter().rev().find(|(ka, _)| ka == k).is_some_and(|(_, va)| same(va, v)))
        }
        _ => false,
    }
}

/// Go's `unquote` on raw bytes: each byte of an invalid sequence becomes U+FFFD (utf8.DecodeRune
/// returns width 1 for any invalid start).
fn go_lossy(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
        for _ in chunk.invalid() {
            out.push('\u{fffd}');
        }
    }
    out
}

fn string_body_bytes() -> Gen<Vec<u8>> {
    gens::vec(
        gens::frequency([
            (3, gens::constant_from([b'a', 0xe2, 0x82, 0xac, 0xf0, 0x9f, 0x98, 0x80, 0xed, 0xa0, 0xc0, 0xc2, 0xa9, 0xf4, 0x90, 0xff])),
            (1, gens::u8_range(0x20..=0xff).filter(|b| *b != b'"' && *b != b'\\')),
        ]),
        0..=8,
    )
}

#[tear_pbt::test]
fn invalid_utf8_in_strings_reads_as_go_does() {
    property(string_body_bytes(), |cx, body| {
        let mut data = vec![b'"'];
        data.extend_from_slice(&body);
        data.push(b'"');
        if std::str::from_utf8(&body).is_err() {
            cx.collect("invalid utf8");
        }
        let got = gojsondecode::decode(&data, |v| match v {
            Value::String(s) => Ok(s.to_string()),
            other => Err(format!("{other:?}")),
        })
        .expect("Go's scanner accepts any byte >= 0x20 in a string");
        prop_assert_eq!(got, go_lossy(&body));
    })
    .check();
}

/// A string written as \u escapes and plain letters; Go pairs a high surrogate with a directly
/// following low one and turns every other surrogate into U+FFFD, which is what
/// `String::from_utf16_lossy` does with the same code units.
#[tear_pbt::test]
fn surrogate_escapes_read_as_go_does() {
    let unit = gens::constant_from([0xd83du16, 0xde00, 0xd800, 0xdc00, 0xdbff, 0xdfff, 0x41, 0xe9, 0xfffd]);
    property((gens::vec(unit, 0..=6), gens::vec(gens::bool(), 6..=6)), |_cx, (units, plain)| {
        let mut text = String::from("\"");
        for (i, u) in units.iter().enumerate() {
            if plain[i] && *u == 0x41 {
                text.push('A');
            } else {
                text.push_str(&format!("\\u{u:04x}"));
            }
        }
        text.push('"');
        let got = gojsondecode::decode(text.as_bytes(), |v| match v {
            Value::String(s) => Ok(s.to_string()),
            other => Err(format!("{other:?}")),
        })
        .expect("valid");
        prop_assert_eq!(got, String::from_utf16_lossy(&units), "{text}");
    })
    .check();
}

#[tear_pbt::test]
fn decode_never_panics_on_bytes() {
    let g = gens::frequency([
        (1, gens::bytes_len(0..=24)),
        (
            3,
            gens::tuple((token_soup(), string_body_bytes())).map(|(s, b)| {
                let mut v = s.into_bytes();
                v.extend(b);
                v
            }),
        ),
    ]);
    property(g, |_cx, data| {
        let r = gojsondecode::decode(&data, |v| Ok(format!("{v:?}")));
        prop_assert!(r.err().as_deref() != Some("json: decoder panicked"));
        let mut t = spectra_base::gojson::GoTime::zero();
        let _ = gojsondecode::time_json(&data, &mut t);
        let _ = gojsondecode::go_parse_rfc3339(&data);
    })
    .check();
}

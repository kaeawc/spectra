//! plistany: dictionary decoding never panics on semi-structured plist text, the printers cover
//! every value kind, and marshal fails exactly for non-finite reals.

use std::collections::BTreeMap;

use spectra_base::plist::Value;
use spectra_macos::plistany;
use tear_pbt::prelude::*;

fn scalar() -> Gen<Value> {
    gens::frequency([
        (2, gens::constant_from(["", "a", "b c", "\u{e9}", "\"q\"", "</string>"]).map(|s| Value::String(s.to_string()))),
        (2, gens::i64_range(i64::MIN..=i64::MAX).map(Value::Int)),
        (1, gens::constant_from([0.0, -0.0, 1.5, 1e21, 1e-7, f64::NAN, f64::INFINITY, f64::NEG_INFINITY]).map(Value::Float)),
        (1, gens::bool().map(Value::Bool)),
        (1, gens::bytes().max_len(4).map(Value::Data)),
    ])
}

fn value() -> Gen<Value> {
    let inner = gens::vec(scalar(), 0..=3);
    gens::frequency([
        (3, scalar()),
        (1, inner.clone().map(Value::Array)),
        (
            1,
            gens::vec(gens::tuple((gens::constant_from(["k", "a", "z"]).map(String::from), scalar())), 0..=3)
                .map(|kv| Value::Dict(kv.into_iter().collect::<BTreeMap<_, _>>())),
        ),
    ])
}

fn has_non_finite(v: &Value) -> bool {
    match v {
        Value::Float(f) => !f.is_finite(),
        Value::Array(a) => a.iter().any(has_non_finite),
        Value::Dict(d) => d.values().any(has_non_finite),
        _ => false,
    }
}

#[tear_pbt::test]
fn marshal_fails_exactly_for_non_finite_reals() {
    property(value(), |cx, v| {
        let m = plistany::marshal(&v);
        cx.collect(if has_non_finite(&v) { "non-finite" } else { "finite" });
        prop_assert_eq!(m.is_none(), has_non_finite(&v), "{v:?}");
        if let Some(text) = m {
            let parsed: Result<serde_json::Value, _> = serde_json::from_str(&text);
            prop_assert!(parsed.is_ok(), "marshal output is not JSON: {text}");
        }
    })
    .check();
}

#[tear_pbt::test]
fn printers_never_panic_and_name_every_kind() {
    property(value(), |_cx, v| {
        let _ = plistany::sprint(&v);
        prop_assert!(!plistany::kind_name(&v).is_empty());
        if let Value::Dict(_) = v {
            prop_assert!(plistany::sprint(&v).starts_with("map["));
        }
    })
    .check();
}

fn soup() -> Gen<Vec<u8>> {
    let toks = [
        "<?xml version=\"1.0\"?>",
        "<plist version=\"1.0\">",
        "</plist>",
        "<dict>",
        "</dict>",
        "<key>",
        "</key>",
        "<string>",
        "</string>",
        "<integer>",
        "</integer>",
        "<array>",
        "</array>",
        "<true/>",
        "<real>",
        "</real>",
        "x",
        "9",
        "bplist00",
        "{",
        "}",
        "=",
        ";",
        "\"a\"",
        " ",
        "\n",
        "<date>",
        "</date>",
    ];
    gens::vec(gens::constant_from(toks), 0..=14).map(|t| t.concat().into_bytes())
}

#[tear_pbt::test]
fn decode_dict_never_panics_and_classifies_failures() {
    property(soup(), |_cx, data| match plistany::decode_dict(&data) {
        Ok(_) => {}
        Err(e) => prop_assert!(e.starts_with("plist: "), "{e}"),
    })
    .check();
}

#[tear_pbt::test]
fn blank_input_is_an_empty_dictionary() {
    property(gens::string_of(gens::constant_from([' ', '\t', '\n', '\r']), 0..=6), |_cx, s| {
        prop_assert_eq!(plistany::decode_dict(s.as_bytes()), Ok(BTreeMap::new()));
    })
    .check();
}

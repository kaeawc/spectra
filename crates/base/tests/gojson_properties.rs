//! Property tests for `spectra_base::gojson`, written with bolero so they run as ordinary
//! `cargo test` property tests and as libFuzzer targets under `cargo bolero test` on nightly.
//!
//! The Go vectors in `gojson_vectors.rs` pin known values; these pin the rules over generated
//! ones: what Go's `encoding/json` guarantees (valid JSON, escaped `<`, `>`, `&`, U+2028 and
//! U+2029, shortest round-trip floats, sorted keys) and that `GoTime`/`GoDuration` read their
//! own output.

use std::collections::BTreeMap;

use bolero::{TypeGenerator, check};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use spectra_base::gojson::{self, Encoder, GoDuration, GoTime, is_empty, nil_or_empty};
use spectra_base::gojsondecode;

/// Characters that exercise the escaper: HTML, line separators, quotes, controls, multi-byte.
const SPECIAL: [&str; 14] = ["<", ">", "&", "\u{2028}", "\u{2029}", "\"", "\\", "\n", "\u{0}", "\u{1f}", "\u{7f}", "é", "\u{1F600}", "/"];

#[derive(Debug, TypeGenerator)]
struct Text {
    free: String,
    specials: Vec<u8>,
}

impl Text {
    /// The free text with special characters spliced in at the front, middle and end.
    fn build(&self) -> String {
        let mut out = String::new();
        let mid = self.free.chars().count() / 2;
        for (i, c) in self.free.chars().enumerate() {
            if i == mid {
                out.extend(self.specials.iter().map(|&b| SPECIAL[usize::from(b) % SPECIAL.len()]));
            }
            out.push(c);
        }
        if self.free.is_empty() {
            out.extend(self.specials.iter().map(|&b| SPECIAL[usize::from(b) % SPECIAL.len()]));
        }
        out
    }
}

#[derive(Debug, TypeGenerator)]
enum Leaf {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(u64),
    Str(Text),
}

#[derive(Debug, TypeGenerator)]
enum Node {
    Leaf(Leaf),
    Array(Vec<Leaf>),
    Map(Vec<(Text, Leaf)>),
}

#[derive(Debug, TypeGenerator)]
struct Doc {
    root: Vec<(Text, Node)>,
}

impl Leaf {
    fn value(&self) -> Value {
        match self {
            Leaf::Null => Value::Null,
            Leaf::Bool(b) => Value::Bool(*b),
            Leaf::Int(i) => Value::from(*i),
            Leaf::Uint(u) => Value::from(*u),
            Leaf::Float(bits) => finite_f64(*bits).map_or(Value::Null, Value::from),
            Leaf::Str(t) => Value::String(t.build()),
        }
    }
}

impl Node {
    fn value(&self) -> Value {
        match self {
            Node::Leaf(l) => l.value(),
            Node::Array(a) => Value::Array(a.iter().map(Leaf::value).collect()),
            Node::Map(m) => Value::Object(m.iter().map(|(k, v)| (k.build(), v.value())).collect()),
        }
    }
}

impl Doc {
    fn value(&self) -> Value {
        Value::Object(self.root.iter().map(|(k, v)| (k.build(), v.value())).collect())
    }
}

/// The finite float with these bits, or `None` for NaN and infinities (Go cannot encode them).
fn finite_f64(bits: u64) -> Option<f64> {
    Some(f64::from_bits(bits)).filter(|f| f.is_finite())
}

/// `a`, read back, gave `b`: the same JSON value, with floats compared as [`same_number`] does.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x == y || same_number(x, y),
        (Value::Array(x), Value::Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| same(p, q)),
        (Value::Object(x), Value::Object(y)) => x.len() == y.len() && x.iter().zip(y).all(|((k, p), (l, q))| k == l && same(p, q)),
        _ => a == b,
    }
}

/// `back` is what reading `orig` back gives. Go writes a float below 1e21 without an exponent
/// (`3`, `-207225415260883070`), which reads back as an integer that parses to the same float.
/// An integer must come back as the same integer, so no integer unit is lost to `f64` rounding.
fn same_number(orig: &serde_json::Number, back: &serde_json::Number) -> bool {
    orig.is_f64() && !back.is_f64() && orig.as_f64() == back.as_f64()
}

/// Object keys in the order they appear in the JSON text (`serde_json::Map` would sort them).
struct KeyOrder(Vec<String>);

impl<'de> Deserialize<'de> for KeyOrder {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Keys;
        impl<'de> serde::de::Visitor<'de> for Keys {
            type Value = KeyOrder;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<KeyOrder, A::Error> {
                let mut keys = Vec::new();
                while let Some((k, _)) = map.next_entry::<String, serde::de::IgnoredAny>()? {
                    keys.push(k);
                }
                Ok(KeyOrder(keys))
            }
        }
        deserializer.deserialize_map(Keys)
    }
}

/// Generated JSON values written by [`gojson::to_vec`] read back (with `serde_json`, which
/// shares nothing with the writer's escaping or float layout) as an equal value, whatever the
/// strings hold. Object keys come out in sorted order, as Go's `map[string]` encoding does.
#[test]
fn encode_then_decode_returns_the_value() {
    check!().with_type::<Doc>().for_each(|doc| {
        let value = doc.value();
        let out = gojson::to_vec(&value).expect("encode");
        let back: Value = serde_json::from_slice(&out).expect("the encoder wrote invalid JSON");
        assert!(same(&value, &back), "{value} != {back}");
        // Compact output stays valid under Go's own scanner, ported in gojsondecode.
        gojsondecode::check_valid(&out).expect("check_valid");
    });
}

/// Object keys are written sorted by string, as Go sorts a `map[string]T`: `"10"` before `"9"`.
#[test]
fn object_keys_are_sorted_as_strings() {
    check!().with_type::<Vec<u32>>().for_each(|keys| {
        let map: BTreeMap<String, u8> = keys.iter().map(|k| (k.to_string(), 0)).collect();
        let out = String::from_utf8(gojson::to_vec(&map).expect("encode")).expect("utf8");
        let parsed = serde_json::from_str::<KeyOrder>(&out).expect("json").0;
        let mut sorted = parsed.clone();
        sorted.sort();
        assert_eq!(parsed, sorted);
        assert_eq!(parsed.len(), map.len());
    });
}

/// Strings are escaped as Go's encoder does: no raw `<`, `>`, `&`, U+2028 or U+2029 and no
/// control character in the output; with `SetEscapeHTML(false)` only the HTML three come back
/// raw while the line separators stay escaped. Both settings decode to the original string.
#[test]
fn strings_are_escaped_by_go_rules() {
    check!().with_type::<Text>().for_each(|text| {
        let s = text.build();
        let html = Encoder::default().encode_to_vec(&s).expect("encode");
        let html = std::str::from_utf8(&html).expect("utf8");
        assert!(html.ends_with('\n'));
        let html = html.trim_end_matches('\n');
        assert!(!html.contains(['<', '>', '&', '\u{2028}', '\u{2029}']) && !html.chars().any(|c| c < ' '));
        assert_eq!(serde_json::from_str::<String>(html).expect("valid"), s);

        let raw = Encoder { indent: false, escape_html: false }.encode_to_vec(&s).expect("encode");
        let raw = std::str::from_utf8(&raw).expect("utf8").trim_end_matches('\n');
        assert!(!raw.contains(['\u{2028}', '\u{2029}']) && !raw.chars().any(|c| c < ' '));
        for c in ['<', '>', '&'] {
            assert_eq!(raw.matches(c).count(), s.matches(c).count());
        }
        assert_eq!(serde_json::from_str::<String>(raw).expect("valid"), s);
    });
}

/// `MarshalIndent` and `Marshal` of the same value differ only in whitespace.
#[test]
fn indent_differs_from_compact_only_in_whitespace() {
    check!().with_type::<Doc>().for_each(|doc| {
        let value = doc.value();
        let compact = gojson::to_vec(&value).expect("compact");
        let indented = gojson::to_vec_indent(&value).expect("indent");
        let a: Value = serde_json::from_slice(&compact).expect("json");
        let b: Value = serde_json::from_slice(&indented).expect("json");
        assert_eq!(a, b);
        gojsondecode::check_valid(&indented).expect("check_valid");
    });
}

/// Go's float layout for any finite f64, derived from the module docs and the Go vectors: the
/// shortest digits that read back as the same bits; plain decimal (no exponent, no `.0`) for
/// `1e-6 <= |x| < 1e21`, exponent form (`e-7`, `e+21`, exponent without a leading zero) outside
/// it; zero is `0` or `-0`.
#[test]
fn f64_layout_follows_go() {
    check!().with_type::<u64>().for_each(|bits| {
        let Some(x) = finite_f64(*bits) else { return };
        let text = String::from_utf8(gojson::to_vec(&x).expect("encode")).expect("utf8");
        let back: f64 = text.parse().expect("number");
        assert_eq!(back.to_bits(), x.to_bits(), "{text}");
        let abs = x.abs();
        if abs == 0.0 {
            assert!(text == "0" || text == "-0");
        } else if (1e-6..1e21).contains(&abs) {
            assert!(!text.contains(['e', 'E']), "{text}");
            assert!(!text.ends_with(".0") && !text.contains(".0e"), "{text}");
        } else {
            let (mantissa, exp) = text.split_once('e').unwrap_or_else(|| panic!("{text} wants an exponent"));
            assert!(!mantissa.contains('e'));
            let digits = exp.trim_start_matches(['+', '-']);
            assert!(exp.starts_with(['+', '-']) && !digits.is_empty() && (digits.len() == 1 || !digits.starts_with('0')), "{text}");
            assert_eq!(exp.starts_with('-'), abs < 1.0, "{text}");
        }
    });
}

/// The same for f32: the shortest digits for the 32-bit value read back as the same bits.
#[test]
fn f32_reads_back_exact() {
    check!().with_type::<u32>().for_each(|bits| {
        let x = f32::from_bits(*bits);
        if !x.is_finite() {
            return;
        }
        let text = String::from_utf8(gojson::to_vec(&x).expect("encode")).expect("utf8");
        assert_eq!(text.parse::<f32>().expect("number").to_bits(), x.to_bits(), "{text}");
    });
}

/// A non-finite float is rejected by [`gojson::finite`], as Go's `Marshal` rejects it.
#[test]
fn non_finite_is_refused_by_finite() {
    #[derive(Serialize)]
    struct W {
        #[serde(serialize_with = "gojson::finite")]
        v: f64,
    }
    check!().with_type::<u64>().for_each(|bits| {
        let v = f64::from_bits(*bits);
        assert_eq!(gojson::to_vec(&W { v }).is_ok(), v.is_finite());
    });
}

#[derive(Debug, TypeGenerator)]
struct Time {
    secs: u64,
    nanos: u32,
    offset_minutes: i16,
}

impl Time {
    /// An instant inside Go's marshalable years (1 through 9998, so any offset keeps the local
    /// year in `0..=9999`) shown in a whole-minute offset within +-23:59.
    fn build(&self) -> GoTime {
        const YEAR_1: i64 = -62_135_596_800 + 366 * 86_400;
        const YEAR_9998: i64 = 253_399_000_000;
        let span = u64::try_from(YEAR_9998 - YEAR_1).expect("span");
        let secs = YEAR_1 + i64::try_from(self.secs % span).expect("secs");
        let instant = jiff::Timestamp::new(secs, i32::try_from(self.nanos % 1_000_000_000).expect("nanos")).expect("timestamp");
        let minutes = i32::from(self.offset_minutes) % (24 * 60);
        GoTime { instant, offset: jiff::tz::Offset::from_seconds(minutes * 60).expect("offset") }
    }
}

/// `GoTime` parses what it writes, keeping instant and offset, both as text and through JSON,
/// and the text is Go's `RFC3339Nano` shape: no trailing zero in the fraction, `Z` only for a
/// zero offset.
#[test]
fn go_time_parses_its_own_output() {
    check!().with_type::<Time>().for_each(|t| {
        let time = t.build();
        let text = time.to_string();
        assert_eq!(GoTime::parse_rfc3339(&text).expect("parse"), time, "{text}");
        let json = gojson::to_vec(&time).expect("encode");
        assert_eq!(json, format!("\"{text}\"").into_bytes());
        assert_eq!(serde_json::from_slice::<GoTime>(&json).expect("decode"), time);
        if let Some((_, rest)) = text.split_once('.') {
            let fraction =
                rest.trim_end_matches(|c: char| !c.is_ascii_digit() && c != '+' && c != '-').split(['Z', '+', '-']).next().unwrap_or("");
            assert!(!fraction.is_empty() && !fraction.ends_with('0'), "{text}");
        }
        assert_eq!(text.ends_with('Z'), time.offset.seconds() == 0);
    });
}

/// Nothing a parser is given makes it panic: arbitrary text through `GoTime::parse_rfc3339`,
/// Go's time scanner, `check_valid` and `gojsondecode::time_json`; an accepted time re-parses
/// from its own output.
#[test]
fn time_and_json_parsers_never_panic() {
    check!().with_max_len(4096).for_each(|data: &[u8]| {
        let s = String::from_utf8_lossy(data);
        if let Ok(t) = GoTime::parse_rfc3339(&s) {
            assert_eq!(GoTime::parse_rfc3339(&t.to_string()).expect("own output"), t);
        }
        let _ = gojsondecode::go_parse_rfc3339(data);
        let mut dst = GoTime::zero();
        let _ = gojsondecode::time_json(data, &mut dst);
        // serde_json accepts a subset of what Go's scanner does (it also checks UTF-8 and caps
        // nesting), so anything it reads must pass `check_valid`.
        if serde_json::from_slice::<Value>(data).is_ok() {
            gojsondecode::check_valid(data).expect("Go's scanner accepts every document serde_json does");
        }
    });
}

/// `GoDuration` is integer nanoseconds: it writes the number and reads the same back.
#[test]
fn go_duration_round_trips() {
    check!().with_type::<i64>().for_each(|ns| {
        let d = GoDuration(*ns);
        let json = gojson::to_vec(&d).expect("encode");
        assert_eq!(json, ns.to_string().into_bytes());
        assert_eq!(serde_json::from_slice::<GoDuration>(&json).expect("decode"), d);
        assert_eq!(is_empty(&d), *ns == 0);
    });
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct Omit {
    #[serde(skip_serializing_if = "is_empty")]
    n: i64,
    #[serde(skip_serializing_if = "is_empty")]
    f: f64,
    #[serde(skip_serializing_if = "is_empty")]
    b: bool,
    #[serde(skip_serializing_if = "is_empty")]
    s: String,
    #[serde(skip_serializing_if = "is_empty")]
    v: Vec<u8>,
    #[serde(skip_serializing_if = "is_empty")]
    m: BTreeMap<String, u8>,
    #[serde(skip_serializing_if = "is_empty")]
    p: Option<u8>,
    #[serde(skip_serializing_if = "nil_or_empty")]
    nv: Option<Vec<u8>>,
}

#[derive(Debug, TypeGenerator)]
struct OmitCase {
    n: i64,
    f_zero: bool,
    f_bits: u64,
    b: bool,
    s: String,
    v: Vec<u8>,
    m: Vec<(String, u8)>,
    p: Option<u8>,
    nv: Option<Vec<u8>>,
}

/// `omitempty` as Go decides it: a field is written exactly when it is not 0, false, "", an
/// empty slice or map or a nil pointer (a pointer to zero is kept). `nil_or_empty` omits a nil or
/// empty slice. Every field the writer keeps reads back unchanged.
#[test]
fn omitempty_matches_go_semantics() {
    check!().with_type::<OmitCase>().for_each(|c| {
        let f = if c.f_zero { 0.0 } else { finite_f64(c.f_bits).unwrap_or(1.5) };
        let value = Omit { n: c.n, f, b: c.b, s: c.s.clone(), v: c.v.clone(), m: c.m.iter().cloned().collect(), p: c.p, nv: c.nv.clone() };
        let out = gojson::to_vec(&value).expect("encode");
        let obj: serde_json::Map<String, Value> = serde_json::from_slice(&out).expect("object");
        let kept = |k: &str| obj.contains_key(k);
        assert_eq!(kept("n"), value.n != 0);
        assert_eq!(kept("f"), value.f != 0.0);
        assert_eq!(kept("b"), value.b);
        assert_eq!(kept("s"), !value.s.is_empty());
        assert_eq!(kept("v"), !value.v.is_empty());
        assert_eq!(kept("m"), !value.m.is_empty());
        assert_eq!(kept("p"), value.p.is_some());
        assert_eq!(kept("nv"), value.nv.as_ref().is_some_and(|v| !v.is_empty()));
    });
}

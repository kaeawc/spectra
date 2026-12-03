//! Go's `encoding/json` decode rules for the wire structs, which the Go module decodes with
//! `json.Unmarshal`: only an object (or `null`) fills a struct, keys match a field exactly or
//! case-insensitively, members are applied in document order so the last of two keys naming one
//! field wins, a `null` leaves a value field as it was and clears a pointer, slice or raw value
//! (a raw value then holds `null`), and a string's lone surrogate escape reads as U+FFFD.
//!
//! A value of the wrong type is Go's `UnmarshalTypeError` text, naming the innermost struct, the
//! field path and the Go type; the first one in document order is reported once the whole input
//! has been read. Syntax is checked first by `serde_json`, whose text a syntax error keeps.

use serde::de::IgnoredAny;
use serde_json::value::RawValue;

/// One JSON value, members in document order, with the text it was written as.
pub(crate) struct Node<'a> {
    pub raw: &'a str,
    pub value: Value<'a>,
}

pub(crate) enum Value<'a> {
    Null,
    Bool(bool),
    Number(&'a str),
    String(String),
    Array(Vec<Node<'a>>),
    Object(Vec<(String, Node<'a>)>),
}

impl Value<'_> {
    /// The kind as Go's `UnmarshalTypeError` names it.
    pub fn kind(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Bool(_) => "bool",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        }
    }
}

/// Where a value decodes: the innermost struct's name and the field path from the top.
#[derive(Clone, Copy)]
pub(crate) struct At<'a> {
    pub strukt: &'a str,
    pub path: &'a str,
}

/// A wire struct decoded by Go's rules.
pub(crate) trait GoStruct: Default {
    /// The Go type, as an error names it (`v1.Request`).
    const GO_TYPE: &'static str;
    /// The struct's name in a field error (`Request`).
    const NAME: &'static str;
    /// The JSON field names.
    const FIELDS: &'static [&'static str];

    /// Decodes `v` into the field `name` (one of [`GoStruct::FIELDS`]).
    fn field(&mut self, d: &mut Decoder, name: &str, v: &Node<'_>, at: At<'_>) -> Result<(), String>;
}

/// Decodes `data` into `T` as Go's `json.Unmarshal` does. The error is `serde_json`'s text for a
/// syntax error and Go's otherwise.
pub(crate) fn from_slice<T: GoStruct>(data: &[u8]) -> Result<T, String> {
    serde_json::from_slice::<IgnoredAny>(data).map_err(|e| e.to_string())?;
    // Go reads each byte of invalid UTF-8 as U+FFFD.
    from_valid(&String::from_utf8_lossy(data))
}

/// [`from_slice`] of text already known to be one valid JSON value.
pub(crate) fn from_valid<T: GoStruct>(text: &str) -> Result<T, String> {
    decode_valid(text, Decoder::default())
}

/// [`from_valid`] with Go's `Decoder.DisallowUnknownFields`: a key that names no field, at any
/// depth, is the error `json: unknown field "k"` (kept, like a type error, if it comes first).
pub(crate) fn from_valid_strict<T: GoStruct>(text: &str) -> Result<T, String> {
    decode_valid(text, Decoder { saved: None, strict: true })
}

fn decode_valid<T: GoStruct>(text: &str, mut d: Decoder) -> Result<T, String> {
    let node = Parser { data: text, pos: 0 }.value();
    let mut out = T::default();
    match &node.value {
        Value::Null => {}
        Value::Object(entries) => d.fields(entries, &mut out, "")?,
        other => d.save(other.kind(), None, T::GO_TYPE),
    }
    d.saved.map_or(Ok(out), Err)
}

/// Collects the first `UnmarshalTypeError`, as Go's decoder keeps the first one it saves.
#[derive(Default)]
pub(crate) struct Decoder {
    saved: Option<String>,
    strict: bool,
}

impl Decoder {
    fn save(&mut self, value: &str, at: Option<At<'_>>, go_type: &str) {
        self.saved.get_or_insert_with(|| match at {
            Some(at) => format!("json: cannot unmarshal {value} into Go struct field {}.{} of type {go_type}", at.strukt, at.path),
            None => format!("json: cannot unmarshal {value} into Go value of type {go_type}"),
        });
    }

    fn fields<T: GoStruct>(&mut self, entries: &[(String, Node<'_>)], dst: &mut T, parent: &str) -> Result<(), String> {
        for (key, v) in entries {
            let Some(name) = match_field(key, T::FIELDS) else {
                if self.strict {
                    self.saved.get_or_insert_with(|| format!("json: unknown field {}", go_quote(key)));
                }
                continue;
            };
            let path = if parent.is_empty() { name.to_string() } else { format!("{parent}.{name}") };
            dst.field(self, name, v, At { strukt: T::NAME, path: &path })?;
        }
        Ok(())
    }

    /// A `string` (or named string type `go_type`) field: a string sets it, `null` leaves it.
    pub fn string(&mut self, v: &Node<'_>, at: At<'_>, go_type: &str, dst: &mut String) {
        match &v.value {
            Value::String(s) => dst.clone_from(s),
            Value::Null => {}
            other => self.save(other.kind(), Some(at), go_type),
        }
    }

    /// A named string type held as a `Cow` (`Operation`, `ErrorCode`).
    pub fn cow(&mut self, v: &Node<'_>, at: At<'_>, go_type: &str, dst: &mut std::borrow::Cow<'static, str>) {
        let mut s = dst.to_string();
        self.string(v, at, go_type, &mut s);
        *dst = std::borrow::Cow::Owned(s);
    }

    pub fn bool(&mut self, v: &Node<'_>, at: At<'_>, dst: &mut bool) {
        match &v.value {
            Value::Bool(b) => *dst = *b,
            Value::Null => {}
            other => self.save(other.kind(), Some(at), "bool"),
        }
    }

    /// An `int` or `int64`: an integer literal in range; `1.5` or `1e3` is an error naming it.
    pub fn int(&mut self, v: &Node<'_>, at: At<'_>, go_type: &str, dst: &mut i64) {
        match &v.value {
            Value::Number(n) => match n.parse::<i64>() {
                Ok(i) => *dst = i,
                Err(_) => self.save(&format!("number {n}"), Some(at), go_type),
            },
            Value::Null => {}
            other => self.save(other.kind(), Some(at), go_type),
        }
    }

    /// A `json.RawMessage`: any value, `null` included, kept as written.
    pub fn raw(&mut self, v: &Node<'_>, dst: &mut Option<Box<RawValue>>) {
        *dst = RawValue::from_string(v.raw.to_string()).ok();
    }

    /// A struct-typed field: an object decodes into what is there, `null` leaves it.
    pub fn strukt<T: GoStruct>(&mut self, v: &Node<'_>, at: At<'_>, dst: &mut T) -> Result<(), String> {
        match &v.value {
            Value::Object(entries) => self.fields(entries, dst, at.path),
            Value::Null => Ok(()),
            other => {
                self.save(other.kind(), Some(at), T::GO_TYPE);
                Ok(())
            }
        }
    }

    /// A pointer to a struct: `null` clears it, an object decodes into the one there (or a new one).
    pub fn pointer<T: GoStruct>(&mut self, v: &Node<'_>, at: At<'_>, dst: &mut Option<T>) -> Result<(), String> {
        match &v.value {
            Value::Null => {
                *dst = None;
                Ok(())
            }
            _ => self.strukt(v, at, dst.get_or_insert_with(T::default)),
        }
    }

    /// A slice: each element decodes into the one already at its index, the slice is then cut to
    /// the array's length, and `null` clears it.
    pub fn slice<T: Default>(
        &mut self,
        v: &Node<'_>,
        at: At<'_>,
        go_type: &str,
        dst: &mut Option<Vec<T>>,
        mut elem: impl FnMut(&mut Decoder, &Node<'_>, &mut T) -> Result<(), String>,
    ) -> Result<(), String> {
        match &v.value {
            Value::Array(items) => {
                let out = dst.get_or_insert_with(Vec::new);
                out.resize_with(out.len().max(items.len()), T::default);
                for (item, slot) in items.iter().zip(out.iter_mut()) {
                    elem(self, item, slot)?;
                }
                out.truncate(items.len());
            }
            Value::Null => *dst = None,
            other => self.save(other.kind(), Some(at), go_type),
        }
        Ok(())
    }
}

/// Go's `json.Unmarshal` of a request's `params` into `map[string]json.RawMessage`: the error,
/// with whether the value was `null` (a nil map) told apart.
pub(crate) fn params_object(raw: &str) -> Result<bool, String> {
    let node = Parser { data: raw, pos: 0 }.value();
    match node.value {
        Value::Object(_) => Ok(true),
        Value::Null => Ok(false),
        other => Err(format!("json: cannot unmarshal {} into Go value of type map[string]json.RawMessage", other.kind())),
    }
}

/// Unicode format characters (category Cf, Unicode 16) that Go's `strconv.Quote` escapes.
/// Unassigned code points are not escaped (there is no full Unicode table here).
const FORMAT_CHARS: &[(u32, u32)] = &[
    (0x00AD, 0x00AD),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
];

fn is_format_char(c: char) -> bool {
    let u = c as u32;
    FORMAT_CHARS.iter().any(|&(lo, hi)| (lo..=hi).contains(&u))
}

/// Go's `strconv.Quote` for the text an error names: printable characters as they are, the rest
/// escaped.
pub fn go_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\u{b}' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if is_format_char(c) => {
                if (c as u32) > 0xffff {
                    out.push_str(&format!("\\U{:08x}", c as u32));
                } else {
                    out.push_str(&format!("\\u{:04x}", c as u32));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Which of `fields` the key `key` names: an exact match, else Go's case-insensitive one
/// (`bytes.EqualFold`, where only `ſ` and the Kelvin sign fold onto ASCII letters).
fn match_field<'f>(key: &str, fields: &[&'f str]) -> Option<&'f str> {
    if let Some(f) = fields.iter().find(|f| **f == key) {
        return Some(f);
    }
    fields.iter().find(|f| equal_fold(key, f)).copied()
}

fn equal_fold(key: &str, field: &str) -> bool {
    let mut k = key.chars();
    for want in field.chars() {
        let Some(got) = k.next() else { return false };
        let same = got.eq_ignore_ascii_case(&want)
            || (got == '\u{17f}' && want.eq_ignore_ascii_case(&'s'))
            || (got == '\u{212a}' && want.eq_ignore_ascii_case(&'k'));
        if !same {
            return false;
        }
    }
    k.next().is_none()
}

/// Reads one value from text already checked to be valid JSON.
struct Parser<'a> {
    data: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn byte(&self) -> Option<u8> {
        self.data.as_bytes().get(self.pos).copied()
    }

    fn skip_space(&mut self) {
        while matches!(self.byte(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn value(&mut self) -> Node<'a> {
        self.skip_space();
        let start = self.pos;
        let value = match self.byte() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Value::String(self.string()),
            Some(b't') => {
                self.pos += 4;
                Value::Bool(true)
            }
            Some(b'f') => {
                self.pos += 5;
                Value::Bool(false)
            }
            Some(b'n') => {
                self.pos += 4;
                Value::Null
            }
            Some(_) => {
                while matches!(self.byte(), Some(b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')) {
                    self.pos += 1;
                }
                Value::Number(&self.data[start..self.pos])
            }
            None => Value::Null,
        };
        Node { raw: &self.data[start..self.pos], value }
    }

    fn object(&mut self) -> Value<'a> {
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            self.skip_space();
            match self.byte() {
                Some(b'}') | None => {
                    self.pos += 1;
                    return Value::Object(out);
                }
                Some(b',') => self.pos += 1,
                _ => {
                    let key = self.string();
                    self.skip_space();
                    self.pos += 1; // ':'
                    out.push((key, self.value()));
                }
            }
        }
    }

    fn array(&mut self) -> Value<'a> {
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            self.skip_space();
            match self.byte() {
                Some(b']') | None => {
                    self.pos += 1;
                    return Value::Array(out);
                }
                Some(b',') => self.pos += 1,
                _ => out.push(self.value()),
            }
        }
    }

    /// Go's `unquote`: escapes decoded, a lone or invalid surrogate replaced by U+FFFD.
    fn string(&mut self) -> String {
        self.skip_space();
        self.pos += 1; // opening quote
        let mut out = String::new();
        loop {
            let rest = &self.data[self.pos..];
            let Some(stop) = rest.find(['"', '\\']) else {
                out.push_str(rest);
                self.pos = self.data.len();
                return out;
            };
            out.push_str(&rest[..stop]);
            self.pos += stop;
            if self.byte() == Some(b'"') {
                self.pos += 1;
                return out;
            }
            self.escape(&mut out);
        }
    }

    fn hex4(&self, at: usize) -> Option<u32> {
        u32::from_str_radix(self.data.get(at..at + 4)?, 16).ok()
    }

    fn escape(&mut self, out: &mut String) {
        let e = self.data.as_bytes().get(self.pos + 1).copied().unwrap_or(b'"');
        self.pos += 2;
        let c = match e {
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let Some(r) = self.hex4(self.pos) else { return };
                self.pos += 4;
                if (0xd800..0xdc00).contains(&r)
                    && self.data.get(self.pos..self.pos + 2) == Some("\\u")
                    && let Some(r2) = self.hex4(self.pos + 2)
                    && (0xdc00..0xe000).contains(&r2)
                {
                    self.pos += 6;
                    char::from_u32(0x10000 + ((r - 0xd800) << 10) + (r2 - 0xdc00)).unwrap_or('\u{fffd}')
                } else {
                    char::from_u32(r).unwrap_or('\u{fffd}')
                }
            }
            other => char::from(other),
        };
        out.push(c);
    }
}

/// Implements `Deserialize` for a [`GoStruct`] through [`from_valid`], so `serde_json` callers get
/// Go's rules too. The value must come from `serde_json` text.
macro_rules! go_deserialize {
    ($($t:ty),* $(,)?) => {
        $(
            impl<'de> serde::Deserialize<'de> for $t {
                fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                    let raw = <Box<serde_json::value::RawValue> as serde::Deserialize>::deserialize(d)?;
                    $crate::godecode::from_valid(raw.get()).map_err(<D::Error as serde::de::Error>::custom)
                }
            }
        )*
    };
}

pub(crate) use go_deserialize;

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default, Debug, PartialEq)]
    struct Pair {
        name: String,
        n: i64,
    }

    impl GoStruct for Pair {
        const GO_TYPE: &'static str = "v1.Pair";
        const NAME: &'static str = "Pair";
        const FIELDS: &'static [&'static str] = &["name", "n"];

        fn field(&mut self, d: &mut Decoder, name: &str, v: &Node<'_>, at: At<'_>) -> Result<(), String> {
            match name {
                "name" => d.string(v, at, "string", &mut self.name),
                _ => d.int(v, at, "int", &mut self.n),
            }
            Ok(())
        }
    }

    #[test]
    fn keys_fold_and_the_last_wins() {
        let got: Pair = from_slice(br#"{"NAME":"a","name":"b","N":1,"n":null,"x":[]}"#).expect("decode");
        assert_eq!(got, Pair { name: "b".into(), n: 1 });
        let got: Pair = from_slice(br#"{"name":"a\ud800b\ud83d\ude00\udc00"}"#).expect("decode");
        assert_eq!(got.name, "a\u{fffd}b\u{1f600}\u{fffd}");
    }

    #[test]
    fn errors_are_go_text_in_document_order() {
        let err = |raw: &str| from_slice::<Pair>(raw.as_bytes()).expect_err(raw);
        assert_eq!(err(r#"{"n":"x","name":1}"#), "json: cannot unmarshal string into Go struct field Pair.n of type int");
        assert_eq!(err(r#"{"n":1.5}"#), "json: cannot unmarshal number 1.5 into Go struct field Pair.n of type int");
        assert_eq!(err("[]"), "json: cannot unmarshal array into Go value of type v1.Pair");
        assert!(err("{").starts_with("EOF"));
    }

    #[test]
    fn go_quote_escapes_format_characters() {
        assert_eq!(go_quote("\u{200b}"), "\"\\u200b\"");
        assert_eq!(go_quote("\u{feff}"), "\"\\ufeff\"");
        assert_eq!(go_quote("\u{e0001}"), "\"\\U000e0001\"");
        assert_eq!(go_quote("a\u{ad}b"), "\"a\\u00adb\"");
        for plain in ["abc", "\u{e9}", "\u{1f600}"] {
            assert_eq!(go_quote(plain), format!("\"{plain}\""));
        }
    }
}

//! Go's `json.Unmarshal` for the small structs the asar, sourcemap, crash report, uninstall plan, JVM agent and artifact manifest decoders read.
//!
//! Go checks the whole input with its scanner before decoding, so a syntax error carries the
//! scanner's text ([`check_valid`] is that state machine, ported). The decode then walks the
//! values in document order: keys match a struct field exactly or case-insensitively, a value of
//! the wrong type is an error naming the innermost struct, the field path and the Go type, and
//! only the first such error is reported. [`decode`] hands those decoders the values in order, with
//! numbers as their literal text.

use std::fmt;
use std::ops::Deref;

use crate::gojson::GoTime;

/// One JSON value, keys in document order and numbers as written.
#[derive(Clone, Debug, PartialEq)]
pub enum Value<'a> {
    Null,
    Bool(bool),
    Number(&'a str),
    String(Str<'a>),
    Array(Vec<Value<'a>>),
    Object(Vec<(String, Value<'a>)>),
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

/// A JSON string: the text Go's `unquote` decodes, which it derefs to, and the bytes between the
/// quotes as written, which a type's own `UnmarshalJSON` (like `time.Time`'s) reads instead.
#[derive(Clone, Debug)]
pub struct Str<'a> {
    text: String,
    raw: &'a [u8],
}

impl<'a> Str<'a> {
    /// The bytes between the quotes, escapes not decoded.
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
}

impl Deref for Str<'_> {
    type Target = String;

    fn deref(&self) -> &String {
        &self.text
    }
}

/// Strings compare by their text, however they were written.
impl PartialEq for Str<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.text == other.text
    }
}

impl fmt::Display for Str<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// A string written without escapes.
impl<'a> From<&'a str> for Str<'a> {
    fn from(s: &'a str) -> Self {
        Str { text: s.to_string(), raw: s.as_bytes() }
    }
}

/// Go's `maxNestingDepth`.
const MAX_NESTING_DEPTH: usize = 10_000;

/// Validates `data` as Go's `checkValid` does, parses it and hands the value to `decode`. The
/// error is Go's text.
///
/// Go allows 10 000 levels of nesting, and parsing, decoding and dropping that deep recurses past
/// a default stack, so all three run on a thread with a large one.
pub fn decode<'a, T: Send>(data: &'a [u8], decode: impl FnOnce(Value<'a>) -> Result<T, String> + Send) -> Result<T, String> {
    check_valid(data)?;
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(256 << 20)
            .spawn_scoped(s, || {
                let mut p = Parser { data, pos: 0 };
                decode(p.value())
            })
            .map_err(|e| e.to_string())?
            .join()
            .unwrap_or_else(|_| Err("json: decoder panicked".to_string()))
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ps {
    ObjectKey,
    ObjectValue,
    ArrayValue,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum St {
    BeginValueOrEmpty,
    BeginValue,
    BeginStringOrEmpty,
    BeginString,
    EndValue,
    EndTop,
    InString,
    InStringEsc,
    InStringEscU(u8),
    Neg,
    One,
    Zero,
    Dot,
    Dot0,
    E,
    ESign,
    E0,
    /// Inside `true`, `false` or `null`: the word and how many of its bytes were seen.
    Lit(&'static str, usize),
    Error,
}

struct Scanner {
    step: St,
    ps: Vec<Ps>,
    end_top: bool,
    err: Option<String>,
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n')
}

/// `%q` of a byte as Go's `fmt` (and the JSON scanner's `quoteChar`) print it: the byte read as
/// the rune U+00XX, in single quotes, escaped where Go's `strconv` escapes it.
pub fn quote_byte(c: u8) -> String {
    let inner = match c {
        b'\'' => "\\'".to_string(),
        b'\\' => "\\\\".to_string(),
        0x07 => "\\a".to_string(),
        0x08 => "\\b".to_string(),
        0x0c => "\\f".to_string(),
        b'\n' => "\\n".to_string(),
        b'\r' => "\\r".to_string(),
        b'\t' => "\\t".to_string(),
        0x0b => "\\v".to_string(),
        c if c < 0x20 || c == 0x7f => format!("\\x{c:02x}"),
        // C1 controls, NO-BREAK SPACE and SOFT HYPHEN are not printable in Go.
        c if (0x80..=0xa0).contains(&c) || c == 0xad => format!("\\u{:04x}", u32::from(c)),
        c => char::from(c).to_string(),
    };
    format!("'{inner}'")
}

impl Scanner {
    fn error(&mut self, c: u8, context: &str) {
        self.step = St::Error;
        self.err = Some(format!("invalid character {} {context}", quote_byte(c)));
    }

    fn push(&mut self, c: u8, p: Ps) {
        self.ps.push(p);
        if self.ps.len() > MAX_NESTING_DEPTH {
            self.error(c, "exceeded max depth");
        }
    }

    fn pop(&mut self) {
        self.ps.pop();
        if self.ps.is_empty() {
            self.step = St::EndTop;
            self.end_top = true;
        } else {
            self.step = St::EndValue;
        }
    }

    fn step(&mut self, c: u8) {
        match self.step {
            St::BeginValueOrEmpty => {
                if is_space(c) {
                } else if c == b']' {
                    self.end_value(c);
                } else {
                    self.begin_value(c);
                }
            }
            St::BeginValue => self.begin_value(c),
            St::BeginStringOrEmpty => {
                if is_space(c) {
                } else if c == b'}' {
                    if let Some(last) = self.ps.last_mut() {
                        *last = Ps::ObjectValue;
                    }
                    self.end_value(c);
                } else {
                    self.begin_string(c);
                }
            }
            St::BeginString => self.begin_string(c),
            St::EndValue => self.end_value(c),
            St::EndTop => self.end_top(c),
            St::InString | St::InStringEsc | St::InStringEscU(_) => self.string(c),
            St::Neg | St::One | St::Zero | St::Dot | St::Dot0 | St::E | St::ESign | St::E0 => self.number(c),
            St::Lit(word, seen) => self.literal(c, word, seen),
            St::Error => {}
        }
    }

    fn begin_value(&mut self, c: u8) {
        if is_space(c) {
            return;
        }
        match c {
            b'{' => {
                self.step = St::BeginStringOrEmpty;
                self.push(c, Ps::ObjectKey);
            }
            b'[' => {
                self.step = St::BeginValueOrEmpty;
                self.push(c, Ps::ArrayValue);
            }
            b'"' => self.step = St::InString,
            b'-' => self.step = St::Neg,
            b'0' => self.step = St::Zero,
            b't' => self.step = St::Lit("true", 1),
            b'f' => self.step = St::Lit("false", 1),
            b'n' => self.step = St::Lit("null", 1),
            b'1'..=b'9' => self.step = St::One,
            _ => self.error(c, "looking for beginning of value"),
        }
    }

    fn begin_string(&mut self, c: u8) {
        if is_space(c) {
            return;
        }
        if c == b'"' {
            self.step = St::InString;
            return;
        }
        self.error(c, "looking for beginning of object key string");
    }

    fn end_value(&mut self, c: u8) {
        let Some(&ps) = self.ps.last() else {
            self.step = St::EndTop;
            self.end_top = true;
            self.end_top(c);
            return;
        };
        if is_space(c) {
            self.step = St::EndValue;
            return;
        }
        match ps {
            Ps::ObjectKey if c == b':' => {
                if let Some(last) = self.ps.last_mut() {
                    *last = Ps::ObjectValue;
                }
                self.step = St::BeginValue;
            }
            Ps::ObjectKey => self.error(c, "after object key"),
            Ps::ObjectValue if c == b',' => {
                if let Some(last) = self.ps.last_mut() {
                    *last = Ps::ObjectKey;
                }
                self.step = St::BeginString;
            }
            Ps::ObjectValue if c == b'}' => self.pop(),
            Ps::ObjectValue => self.error(c, "after object key:value pair"),
            Ps::ArrayValue if c == b',' => self.step = St::BeginValue,
            Ps::ArrayValue if c == b']' => self.pop(),
            Ps::ArrayValue => self.error(c, "after array element"),
        }
    }

    fn end_top(&mut self, c: u8) {
        if !is_space(c) {
            self.error(c, "after top-level value");
        }
    }

    fn string(&mut self, c: u8) {
        match self.step {
            St::InString => match c {
                b'"' => self.step = St::EndValue,
                b'\\' => self.step = St::InStringEsc,
                c if c < 0x20 => self.error(c, "in string literal"),
                _ => {}
            },
            St::InStringEsc => match c {
                b'b' | b'f' | b'n' | b'r' | b't' | b'\\' | b'/' | b'"' => self.step = St::InString,
                b'u' => self.step = St::InStringEscU(0),
                _ => self.error(c, "in string escape code"),
            },
            St::InStringEscU(n) => {
                if !c.is_ascii_hexdigit() {
                    self.error(c, "in \\u hexadecimal character escape");
                } else if n == 3 {
                    self.step = St::InString;
                } else {
                    self.step = St::InStringEscU(n + 1);
                }
            }
            _ => {}
        }
    }

    fn number(&mut self, c: u8) {
        match self.step {
            St::Neg => match c {
                b'0' => self.step = St::Zero,
                b'1'..=b'9' => self.step = St::One,
                _ => self.error(c, "in numeric literal"),
            },
            St::One if c.is_ascii_digit() => {}
            St::One | St::Zero => match c {
                b'.' => self.step = St::Dot,
                b'e' | b'E' => self.step = St::E,
                _ => self.end_value(c),
            },
            St::Dot if c.is_ascii_digit() => self.step = St::Dot0,
            St::Dot => self.error(c, "after decimal point in numeric literal"),
            St::Dot0 => match c {
                b'0'..=b'9' => {}
                b'e' | b'E' => self.step = St::E,
                _ => self.end_value(c),
            },
            St::E if c == b'+' || c == b'-' => self.step = St::ESign,
            St::E | St::ESign => {
                if c.is_ascii_digit() {
                    self.step = St::E0;
                } else {
                    self.error(c, "in exponent of numeric literal");
                }
            }
            St::E0 if c.is_ascii_digit() => {}
            St::E0 => self.end_value(c),
            _ => {}
        }
    }

    fn literal(&mut self, c: u8, word: &'static str, seen: usize) {
        let want = word.as_bytes()[seen];
        if c != want {
            let context = format!("in literal {word} (expecting {})", quote_byte(want));
            self.error(c, &context);
            return;
        }
        self.step = if seen + 1 == word.len() { St::EndValue } else { St::Lit(word, seen + 1) };
    }
}

/// Go's `checkValid`: the scanner's first syntax error, or "unexpected end of JSON input".
pub fn check_valid(data: &[u8]) -> Result<(), String> {
    let mut s = Scanner { step: St::BeginValue, ps: Vec::new(), end_top: false, err: None };
    for &c in data {
        s.step(c);
        if let Some(e) = s.err.take() {
            return Err(e);
        }
    }
    // Go's scanner.eof: a final space ends a top-level number.
    if s.end_top {
        return Ok(());
    }
    s.step(b' ');
    if s.end_top {
        return Ok(());
    }
    Err(s.err.unwrap_or_else(|| "unexpected end of JSON input".to_string()))
}

/// Parses input [`check_valid`] accepted.
struct Parser<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn skip_space(&mut self) {
        while self.data.get(self.pos).copied().is_some_and(is_space) {
            self.pos += 1;
        }
    }

    fn value(&mut self) -> Value<'a> {
        self.skip_space();
        let Some(&c) = self.data.get(self.pos) else { return Value::Null };
        match c {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => {
                let start = self.pos;
                let text = self.string();
                // `string` stops past the closing quote.
                let raw = self.data.get(start + 1..self.pos.saturating_sub(1)).unwrap_or_default();
                Value::String(Str { text, raw })
            }
            b't' => {
                self.pos += 4;
                Value::Bool(true)
            }
            b'f' => {
                self.pos += 5;
                Value::Bool(false)
            }
            b'n' => {
                self.pos += 4;
                Value::Null
            }
            _ => {
                let start = self.pos;
                while self.data.get(self.pos).is_some_and(|b| matches!(b, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')) {
                    self.pos += 1;
                }
                Value::Number(std::str::from_utf8(&self.data[start..self.pos]).unwrap_or("0"))
            }
        }
    }

    fn object(&mut self) -> Value<'a> {
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            self.skip_space();
            match self.data.get(self.pos) {
                Some(b'}') | None => {
                    self.pos += 1;
                    return Value::Object(out);
                }
                Some(b',') => self.pos += 1,
                _ => {
                    let key = self.string();
                    self.skip_space();
                    self.pos += 1; // ':'
                    let v = self.value();
                    out.push((key, v));
                }
            }
        }
    }

    fn array(&mut self) -> Value<'a> {
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            self.skip_space();
            match self.data.get(self.pos) {
                Some(b']') | None => {
                    self.pos += 1;
                    return Value::Array(out);
                }
                Some(b',') => self.pos += 1,
                _ => out.push(self.value()),
            }
        }
    }

    /// Go's `unquote`: escapes decoded, a lone or invalid surrogate and every byte of invalid
    /// UTF-8 replaced by U+FFFD.
    fn string(&mut self) -> String {
        self.skip_space();
        self.pos += 1; // opening quote
        let mut out = String::new();
        loop {
            let Some(&c) = self.data.get(self.pos) else { return out };
            match c {
                b'"' => {
                    self.pos += 1;
                    return out;
                }
                b'\\' => self.escape(&mut out),
                c if c < 0x80 => {
                    out.push(char::from(c));
                    self.pos += 1;
                }
                _ => self.utf8(&mut out),
            }
        }
    }

    fn utf8(&mut self, out: &mut String) {
        let rest = &self.data[self.pos..];
        let len = match rest[0] {
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => 1,
        };
        match rest.get(..len).and_then(|b| std::str::from_utf8(b).ok()) {
            Some(s) if len > 1 => {
                out.push_str(s);
                self.pos += len;
            }
            _ => {
                out.push('\u{fffd}');
                self.pos += 1;
            }
        }
    }

    fn hex4(&self, at: usize) -> Option<u32> {
        let b = self.data.get(at..at + 4)?;
        u32::from_str_radix(std::str::from_utf8(b).ok()?, 16).ok()
    }

    fn escape(&mut self, out: &mut String) {
        let e = self.data.get(self.pos + 1).copied().unwrap_or(b'"');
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
                    && self.data.get(self.pos..self.pos + 2) == Some(b"\\u")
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

/// Collects the first `UnmarshalTypeError`, as Go's decoder keeps the first one it saves.
#[derive(Default)]
pub struct Decoder {
    pub first_error: Option<String>,
}

impl Decoder {
    /// Records Go's `UnmarshalTypeError` for `value` (a kind, or `number <literal>`) decoded into
    /// `go_type` at `ctx`.
    pub fn type_error(&mut self, value: &str, ctx: &Field<'_>, go_type: &str) {
        if self.first_error.is_some() {
            return;
        }
        let field = (!ctx.strukt.is_empty() || !ctx.path.is_empty()).then_some((ctx.strukt, ctx.path));
        self.first_error = Some(unmarshal_type_error(value, go_type, field));
    }

    /// Go's `string` field: a string sets it, `null` leaves it, anything else is an error.
    pub fn string(&mut self, v: &Value<'_>, ctx: &Field<'_>, dst: &mut String) {
        match v {
            Value::String(s) => dst.clone_from(s),
            Value::Null => {}
            other => self.type_error(other.kind(), ctx, "string"),
        }
    }

    /// Go's `bool` field.
    pub fn bool(&mut self, v: &Value<'_>, ctx: &Field<'_>, dst: &mut bool) {
        match v {
            Value::Bool(b) => *dst = *b,
            Value::Null => {}
            other => self.type_error(other.kind(), ctx, "bool"),
        }
    }

    /// Go's `int`/`int64` field: an integer literal sets it; `1.5`, `1e3` or an overflow is an
    /// error naming the literal.
    pub fn int(&mut self, v: &Value<'_>, ctx: &Field<'_>, go_type: &str, dst: &mut i64) {
        match v {
            Value::Number(n) => match parse_int(n, 64) {
                Some(i) => *dst = i,
                None => self.type_error(&format!("number {n}"), ctx, go_type),
            },
            Value::Null => {}
            other => self.type_error(other.kind(), ctx, go_type),
        }
    }

    /// Go's `[]string` field: elements decode into the existing slice (a `null` element keeps
    /// what was there), which is then cut to the array's length; `null` clears it.
    pub fn strings(&mut self, v: &Value<'_>, ctx: &Field<'_>, dst: &mut Option<Vec<String>>) {
        match v {
            Value::Array(items) => {
                let out = dst.get_or_insert_with(Vec::new);
                for (i, item) in items.iter().enumerate() {
                    if i >= out.len() {
                        out.push(String::new());
                    }
                    self.string(item, ctx, &mut out[i]);
                }
                out.truncate(items.len());
            }
            Value::Null => *dst = None,
            other => self.type_error(other.kind(), ctx, "[]string"),
        }
    }
}

/// Go's `UnmarshalTypeError.Error`: `value` (a kind, or `number <literal>`) decoded into `go_type`,
/// in the field `(struct, path)` when there is one.
pub fn unmarshal_type_error(value: &str, go_type: &str, field: Option<(&str, &str)>) -> String {
    match field {
        Some((strukt, path)) => format!("json: cannot unmarshal {value} into Go struct field {strukt}.{path} of type {go_type}"),
        None => format!("json: cannot unmarshal {value} into Go value of type {go_type}"),
    }
}

/// Go's `strconv.ParseInt(lit, 10, 64)`, then the check that the value fits a `bits`-wide int.
pub fn parse_int(lit: &str, bits: u32) -> Option<i64> {
    let n = lit.parse::<i64>().ok()?;
    let fits = bits >= 64 || (n >> (bits - 1)) == 0 || (n >> (bits - 1)) == -1;
    fits.then_some(n)
}

/// Go's `strconv.ParseUint(lit, 10, 64)` (no sign allowed), then the check that the value fits a
/// `bits`-wide uint.
pub fn parse_uint(lit: &str, bits: u32) -> Option<u64> {
    if lit.starts_with('+') {
        return None;
    }
    let n = lit.parse::<u64>().ok()?;
    (bits >= 64 || n >> bits == 0).then_some(n)
}

/// Where a value sits for an error message: the innermost struct and the field path.
#[derive(Clone, Copy, Debug, Default)]
pub struct Field<'a> {
    pub strukt: &'a str,
    pub path: &'a str,
}

/// The path of field `name` of struct `strukt` below `parent`.
pub fn child_path(parent: &str, name: &str) -> String {
    if parent.is_empty() { name.to_string() } else { format!("{parent}.{name}") }
}

/// Which of `fields` the key `key` names: an exact match, else Go's case-insensitive one
/// (`bytes.EqualFold`, where only `ſ` and the Kelvin sign fold onto ASCII letters).
pub fn match_field<'f>(key: &str, fields: &[&'f str]) -> Option<&'f str> {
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

/// Go's `time.Time.UnmarshalJSON`: `null` leaves it, a non-string fails, a string must parse as
/// `time.Parse(time.RFC3339, s)` does. Go hands it the string's raw bytes without unescaping them
/// (go.dev/issue/47353), so a `\u005A` for `Z` fails. Its error ends the decode.
pub fn time(v: &Value<'_>, dst: &mut GoTime) -> Result<(), String> {
    match v {
        Value::Null => Ok(()),
        Value::String(s) => time_text(s.raw(), dst),
        _ => Err(NOT_A_JSON_STRING.to_string()),
    }
}

const NOT_A_JSON_STRING: &str = "Time.UnmarshalJSON: input is not a JSON string";

/// [`time`] on one JSON value as written (a serde `RawValue`): `null`, or a string whose bytes
/// between the quotes are parsed without decoding escapes.
pub fn time_json(data: &[u8], dst: &mut GoTime) -> Result<(), String> {
    if data == b"null" {
        return Ok(());
    }
    match data {
        [b'"', raw @ .., b'"'] => time_text(raw, dst),
        _ => Err(NOT_A_JSON_STRING.to_string()),
    }
}

fn time_text(raw: &[u8], dst: &mut GoTime) -> Result<(), String> {
    go_parse_rfc3339(raw)?;
    // Go's parse took only ASCII digits and separators.
    let text = std::str::from_utf8(raw).map_err(|e| e.to_string())?;
    *dst = GoTime::parse_rfc3339(text)?;
    Ok(())
}

/// A time [`go_parse_rfc3339`] accepted, rewritten in the strict form jiff reads: Go also takes a
/// one-digit hour, a `,` before the fraction and more than nine fraction digits (it keeps nine).
pub(crate) fn canonical_rfc3339(s: &str) -> String {
    let b = s.as_bytes();
    // `2006-01-02T` is fixed width; the hour is one or two digits.
    let hour_len = if b.get(12).is_some_and(u8::is_ascii_digit) { 2 } else { 1 };
    let mut out = String::with_capacity(s.len() + 1);
    out.push_str(&s[..11]);
    if hour_len == 1 {
        out.push('0');
    }
    let rest = &s[11..];
    // The hour, `:04:05`.
    let clock_end = hour_len + 6;
    out.push_str(&rest[..clock_end]);
    let mut tail = &rest[clock_end..];
    if tail.starts_with(['.', ',']) {
        let digits = tail[1..].bytes().take_while(u8::is_ascii_digit).count();
        out.push('.');
        out.push_str(&tail[1..1 + digits.min(9)]);
        tail = &tail[1 + digits..];
    }
    out.push_str(tail);
    out
}

/// Go's `time.quote`: non-ASCII, invalid and control bytes as `\x..`, `"` and `\` escaped.
fn time_quote(s: &[u8]) -> String {
    let mut out = String::from("\"");
    let hex = |out: &mut String, bytes: &[u8]| bytes.iter().for_each(|b| out.push_str(&format!("\\x{b:02x}")));
    for chunk in s.utf8_chunks() {
        for c in chunk.valid().chars() {
            if (c as u32) >= 0x80 || c < ' ' {
                let mut buf = [0u8; 4];
                hex(&mut out, c.encode_utf8(&mut buf).as_bytes());
            } else {
                if c == '"' || c == '\\' {
                    out.push('\\');
                }
                out.push(c);
            }
        }
        hex(&mut out, chunk.invalid());
    }
    out.push('"');
    out
}

const RFC3339: &str = "2006-01-02T15:04:05Z07:00";

fn is_digit(s: &[u8], i: usize) -> bool {
    s.get(i).is_some_and(u8::is_ascii_digit)
}

/// Go's `getnum`: one or two digits (two when `fixed`), and the rest.
fn getnum(s: &[u8], fixed: bool) -> Option<(i64, &[u8])> {
    if !is_digit(s, 0) {
        return None;
    }
    if !is_digit(s, 1) {
        return (!fixed).then(|| (i64::from(s[0] - b'0'), &s[1..]));
    }
    Some((i64::from(s[0] - b'0') * 10 + i64::from(s[1] - b'0'), &s[2..]))
}

fn days_in(month: i64, year: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The date fields Go validates after the walk.
struct Date {
    year: i64,
    month: i64,
    day: i64,
}

/// One numeric field of the layout: whether it parsed, and the range it broke.
fn number(field: &str, v: &mut &[u8], date: &mut Date) -> (bool, &'static str) {
    if field == "2006" {
        if v.len() < 4 || !v[..4].iter().all(u8::is_ascii_digit) {
            return (false, "");
        }
        date.year = v[..4].iter().fold(0, |n, b| n * 10 + i64::from(b - b'0'));
        *v = &v[4..];
        return (true, "");
    }
    let Some((n, rest)) = getnum(v, field != "15") else { return (false, "") };
    *v = rest;
    let range = match field {
        "01" if !(1..=12).contains(&n) => "month",
        "15" if n >= 24 => "hour",
        "04" if n >= 60 => "minute",
        "05" if n >= 60 => "second",
        _ => "",
    };
    match field {
        "01" => date.month = n,
        "02" => date.day = n,
        _ => {}
    }
    // A fractional second the layout does not name is still taken.
    if field == "05" && range.is_empty() && v.len() >= 2 && matches!(v[0], b'.' | b',') && is_digit(v, 1) {
        let n = 2 + v[2..].iter().take_while(|b| b.is_ascii_digit()).count();
        *v = &v[n..];
    }
    (true, range)
}

/// The `Z07:00` field: `Z`, or a sign, two hour digits, a colon and two minute digits.
fn zone(v: &mut &[u8]) -> (bool, &'static str) {
    if v.first() == Some(&b'Z') {
        *v = &v[1..];
        return (true, "");
    }
    if v.len() < 6 || v[3] != b':' {
        return (false, "");
    }
    let (sign, hour, min) = (v[0], &v[1..3], &v[4..6]);
    *v = &v[6..];
    let hr = getnum(hour, true);
    let mm = hr.and_then(|_| getnum(min, true));
    let mut range = "";
    if hr.is_some_and(|(h, _)| h > 24) {
        range = "time zone offset hour";
    }
    if mm.is_some_and(|(m, _)| m > 60) {
        range = "time zone offset minute";
    }
    (hr.is_some() && mm.is_some() && matches!(sign, b'+' | b'-'), range)
}

/// Whether Go's `time.Parse(time.RFC3339, value)` accepts `value`, with its error text when not.
/// The layout's chunks are walked as Go's `parse` walks them: a literal prefix, then a field;
/// a field that fails names the field's layout and what was left of the value, a value out of
/// range says so, and the day is checked against the month last.
pub fn go_parse_rfc3339(value: impl AsRef<[u8]>) -> Result<(), String> {
    let value = value.as_ref();
    let err = |layout_elem: &str, value_elem: &[u8], message: &str| {
        let q = |b: &[u8]| time_quote(b);
        if message.is_empty() {
            format!(
                "parsing time {} as {}: cannot parse {} as {}",
                q(value),
                q(RFC3339.as_bytes()),
                q(value_elem),
                q(layout_elem.as_bytes())
            )
        } else {
            format!("parsing time {}{message}", q(value))
        }
    };
    // (prefix, field) pairs of the layout.
    let chunks = [("", "2006"), ("-", "01"), ("-", "02"), ("T", "15"), (":", "04"), (":", "05"), ("", "Z07:00")];
    let mut v = value;
    let mut date = Date { year: 0, month: 1, day: 1 };
    for (prefix, field) in chunks {
        for p in prefix.bytes() {
            if v.first() != Some(&p) {
                return Err(err(prefix, v, ""));
            }
            v = &v[1..];
        }
        let hold = v;
        let (ok, range) = if field == "Z07:00" { zone(&mut v) } else { number(field, &mut v, &mut date) };
        if !range.is_empty() {
            return Err(err(field, v, &format!(": {range} out of range")));
        }
        if !ok {
            return Err(err(field, hold, ""));
        }
    }
    if !v.is_empty() {
        return Err(err("", v, &format!(": extra text: {}", time_quote(v))));
    }
    if date.day < 1 || date.day > days_in(date.month, date.year) {
        return Err(err("", v, ": day out of range"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;

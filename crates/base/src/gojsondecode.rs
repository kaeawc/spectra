//! Go's `json.Unmarshal` for the small structs the asar, sourcemap, crash report, uninstall plan, JVM agent and artifact manifest decoders read.
//!
//! Go checks the whole input with its scanner before decoding, so a syntax error carries the
//! scanner's text ([`check_valid`] is that state machine, ported). The decode then walks the
//! values in document order: keys match a struct field exactly or case-insensitively, a value of
//! the wrong type is an error naming the innermost struct, the field path and the Go type, and
//! only the first such error is reported. [`decode`] hands those decoders the values in order, with
//! numbers as their literal text.

/// One JSON value, keys in document order and numbers as written.
#[derive(Clone, Debug, PartialEq)]
pub enum Value<'a> {
    Null,
    Bool(bool),
    Number(&'a str),
    String(String),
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
            b'"' => Value::String(self.string()),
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
        let msg = if ctx.strukt.is_empty() || ctx.path.is_empty() {
            format!("json: cannot unmarshal {value} into Go value of type {go_type}")
        } else {
            format!("json: cannot unmarshal {value} into Go struct field {}.{} of type {go_type}", ctx.strukt, ctx.path)
        };
        self.first_error = Some(msg);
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
            Value::Number(n) => match n.parse::<i64>() {
                Ok(i) if !n.starts_with('+') => *dst = i,
                _ => self.type_error(&format!("number {n}"), ctx, go_type),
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

#[cfg(test)]
mod tests;

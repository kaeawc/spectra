//! Driver values and how a sample shows them (Go's `values.go`).

use std::fmt::Write as _;

use serde::{Serialize, Serializer};

use super::Error;

/// One value a driver returned, typed as Go's drivers hand them over.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    /// `bytea` or a BLOB.
    Bytes(Vec<u8>),
    Time(jiff::Timestamp),
    /// A text array (`array_agg` of names).
    Strings(Vec<String>),
    /// A driver type that JSON-encodes itself (numeric, ranges...): its compact JSON.
    Json(String),
}

/// One result row.
pub type Row = Vec<Value>;

/// A sample cell after [`display_value`]: what Go's `displayValue` returns, which the JSON
/// encoder writes and `%v` prints.
#[derive(Clone, Debug, PartialEq)]
pub enum Cell {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    /// A `json.RawMessage`.
    Raw(String),
}

impl Serialize for Cell {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Cell::Null => s.serialize_unit(),
            Cell::Bool(b) => s.serialize_bool(*b),
            Cell::Int(i) => s.serialize_i64(*i),
            Cell::Float(f) => s.serialize_f64(*f),
            Cell::Text(t) => s.serialize_str(t),
            Cell::Raw(r) => match parse_raw(r) {
                Some(tree) => tree.serialize(s),
                None => Err(serde::ser::Error::custom("invalid raw JSON")),
            },
        }
    }
}

/// A raw JSON value as a tree whose leaves keep their literal text. Go's indenting encoder
/// re-lays out a `json.RawMessage` along with everything around it (`json.Indent` over the whole
/// output), so a raw cell serializes as a structure, with only its scalars written verbatim.
#[derive(Debug, PartialEq)]
enum RawNode<'a> {
    Leaf(&'a str),
    Array(Vec<RawNode<'a>>),
    Object(Vec<(String, RawNode<'a>)>),
}

impl Serialize for RawNode<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{SerializeMap, SerializeSeq};
        match self {
            RawNode::Leaf(text) => match serde_json::value::RawValue::from_string((*text).to_string()) {
                Ok(raw) => raw.serialize(s),
                Err(e) => Err(serde::ser::Error::custom(e)),
            },
            RawNode::Array(items) => {
                let mut seq = s.serialize_seq(Some(items.len()))?;
                for i in items {
                    seq.serialize_element(i)?;
                }
                seq.end()
            }
            RawNode::Object(fields) => {
                let mut map = s.serialize_map(Some(fields.len()))?;
                for (k, v) in fields {
                    map.serialize_entry(k, v)?;
                }
                map.end()
            }
        }
    }
}

/// Parses `raw` (valid JSON) into a [`RawNode`] tree; `None` when it is not valid JSON.
fn parse_raw(raw: &str) -> Option<RawNode<'_>> {
    serde_json::from_str::<&serde_json::value::RawValue>(raw).ok()?;
    let mut p = RawParser { s: raw, i: 0 };
    let node = p.value()?;
    p.ws();
    (p.i == raw.len()).then_some(node)
}

struct RawParser<'a> {
    s: &'a str,
    i: usize,
}

impl<'a> RawParser<'a> {
    fn ws(&mut self) {
        while self.s.as_bytes().get(self.i).is_some_and(|b| b" \t\r\n".contains(b)) {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.as_bytes().get(self.i).copied()
    }

    fn string(&mut self) -> Option<&'a str> {
        let start = self.i;
        self.i += 1;
        while let Some(b) = self.peek() {
            self.i += 1;
            match b {
                b'\\' => self.i += 1,
                b'"' => return Some(&self.s[start..self.i]),
                _ => {}
            }
        }
        None
    }

    fn value(&mut self) -> Option<RawNode<'a>> {
        self.ws();
        match self.peek()? {
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek() == Some(b']') {
                    self.i += 1;
                    return Some(RawNode::Array(items));
                }
                loop {
                    items.push(self.value()?);
                    self.ws();
                    match self.peek()? {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            return Some(RawNode::Array(items));
                        }
                        _ => return None,
                    }
                }
            }
            b'{' => {
                self.i += 1;
                let mut fields = Vec::new();
                self.ws();
                if self.peek() == Some(b'}') {
                    self.i += 1;
                    return Some(RawNode::Object(fields));
                }
                loop {
                    self.ws();
                    let key: String = serde_json::from_str(self.string()?).ok()?;
                    self.ws();
                    if self.peek()? != b':' {
                        return None;
                    }
                    self.i += 1;
                    fields.push((key, self.value()?));
                    self.ws();
                    match self.peek()? {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            return Some(RawNode::Object(fields));
                        }
                        _ => return None,
                    }
                }
            }
            b'"' => self.string().map(RawNode::Leaf),
            _ => {
                let start = self.i;
                while self.peek().is_some_and(|b| !b",]} \t\r\n".contains(&b)) {
                    self.i += 1;
                }
                Some(RawNode::Leaf(&self.s[start..self.i]))
            }
        }
    }
}

impl Cell {
    /// Go's `fmt.Sprintf("%v", v)` of the cell (`NULL` is the caller's).
    pub fn go_v(&self) -> String {
        match self {
            Cell::Null => "<nil>".into(),
            Cell::Bool(b) => b.to_string(),
            Cell::Int(i) => i.to_string(),
            Cell::Float(f) => format_g(*f),
            Cell::Text(t) => t.clone(),
            // A json.RawMessage is a []byte: %v lists its bytes.
            Cell::Raw(r) => {
                let bytes: Vec<String> = r.bytes().map(|b| b.to_string()).collect();
                format!("[{}]", bytes.join(" "))
            }
        }
    }
}

/// Go's `displayValue`: bytes as `\x<hex>`, times as RFC 3339 in UTC, driver types as their
/// own JSON.
pub fn display_value(v: &Value) -> Cell {
    match v {
        Value::Null => Cell::Null,
        Value::Bool(b) => Cell::Bool(*b),
        Value::Int(i) => Cell::Int(*i),
        Value::Float(f) => Cell::Float(*f),
        Value::Text(t) => Cell::Text(t.clone()),
        Value::Bytes(b) => {
            let mut s = String::from("\\x");
            for byte in b {
                let _ = write!(s, "{byte:02x}");
            }
            Cell::Text(s)
        }
        Value::Time(t) => Cell::Text(rfc3339_nano_utc(*t)),
        Value::Strings(list) => Cell::Raw(go_json_strings(list)),
        Value::Json(raw) => Cell::Raw(compact_json(raw)),
    }
}

/// Go's `t.UTC().Format(time.RFC3339Nano)`.
pub(crate) fn rfc3339_nano_utc(t: jiff::Timestamp) -> String {
    let dt = jiff::tz::Offset::UTC.to_datetime(t);
    let mut s = format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}", dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute(), dt.second());
    let nanos = dt.subsec_nanosecond();
    if nanos > 0 {
        let frac = format!("{nanos:09}");
        s.push('.');
        s.push_str(frac.trim_end_matches('0'));
    }
    s.push('Z');
    s
}

fn go_json_strings(list: &[String]) -> String {
    String::from_utf8(spectra_base::gojson::to_vec(list).unwrap_or_default()).unwrap_or_default()
}

fn compact_json(raw: &str) -> String {
    match serde_json::value::RawValue::from_string(raw.to_string()) {
        Ok(v) => String::from_utf8(spectra_base::gojson::to_vec(&v).unwrap_or_default()).unwrap_or_default(),
        Err(_) => raw.to_string(),
    }
}

/// Go's `%v` of a float64: the shortest round-tripping digits, in `%e` form when the decimal
/// exponent is below -4 or at least 6 (the precision `%g` uses for the shortest form).
pub(crate) fn format_g(f: f64) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "+Inf".into() } else { "-Inf".into() };
    }
    let sign = if f.is_sign_negative() { "-" } else { "" };
    if f == 0.0 {
        return format!("{sign}0");
    }
    let e = format!("{:e}", f.abs());
    let (mantissa, exp) = e.split_once('e').unwrap_or((&e, "0"));
    let digits: Vec<char> = mantissa.chars().filter(char::is_ascii_digit).collect();
    let exp: i64 = exp.parse().unwrap_or(0);
    if !(-4..6).contains(&exp) {
        let mut out = format!("{sign}{}", digits[0]);
        if digits.len() > 1 {
            out.push('.');
            out.extend(&digits[1..]);
        }
        let (esign, eabs) = if exp < 0 { ('-', -exp) } else { ('+', exp) };
        let _ = write!(out, "e{esign}{eabs:02}");
        return out;
    }
    let digit_str: String = digits.iter().collect();
    let dp = exp + 1;
    let mut out = String::from(sign);
    if dp <= 0 {
        out.push_str("0.");
        out.extend(std::iter::repeat_n('0', dp.unsigned_abs() as usize));
        out.push_str(&digit_str);
    } else if dp as usize >= digit_str.len() {
        out.push_str(&digit_str);
        out.extend(std::iter::repeat_n('0', dp as usize - digit_str.len()));
    } else {
        let (int, frac) = digit_str.split_at(dp as usize);
        out.push_str(int);
        out.push('.');
        out.push_str(frac);
    }
    out
}

fn scan_error(i: usize, want: &str, got: &Value) -> Error {
    Error::Msg(format!("can't scan into dest[{i}]: cannot scan {} into {want}", kind(got)))
}

fn kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "NULL",
        Value::Bool(_) => "bool",
        Value::Int(_) => "int64",
        Value::Float(_) => "float64",
        Value::Text(_) => "string",
        Value::Bytes(_) => "[]byte",
        Value::Time(_) => "time.Time",
        Value::Strings(_) => "[]string",
        Value::Json(_) => "json",
    }
}

/// Typed reads of one row's columns (Go's `rows.Scan` into string, int64, bool and []string).
pub(crate) trait Scan {
    fn text(&self, i: usize) -> Result<String, Error>;
    fn int(&self, i: usize) -> Result<i64, Error>;
    fn boolean(&self, i: usize) -> Result<bool, Error>;
    fn strings(&self, i: usize) -> Result<Option<Vec<String>>, Error>;
}

impl Scan for [Value] {
    fn text(&self, i: usize) -> Result<String, Error> {
        match self.get(i) {
            Some(Value::Text(s)) => Ok(s.clone()),
            // database/sql formats integers and floats into a string destination.
            Some(Value::Int(n)) => Ok(n.to_string()),
            Some(Value::Float(f)) => Ok(format_g(*f)),
            Some(Value::Bytes(b)) => Ok(String::from_utf8_lossy(b).into_owned()),
            Some(v) => Err(scan_error(i, "*string", v)),
            None => Err(Error::Msg(format!("scan: no column {i}"))),
        }
    }

    fn int(&self, i: usize) -> Result<i64, Error> {
        match self.get(i) {
            Some(Value::Int(n)) => Ok(*n),
            Some(Value::Text(s)) => s.parse().map_err(|_| scan_error(i, "*int64", &Value::Text(s.clone()))),
            Some(v) => Err(scan_error(i, "*int64", v)),
            None => Err(Error::Msg(format!("scan: no column {i}"))),
        }
    }

    fn boolean(&self, i: usize) -> Result<bool, Error> {
        match self.get(i) {
            Some(Value::Bool(b)) => Ok(*b),
            Some(v) => Err(scan_error(i, "*bool", v)),
            None => Err(Error::Msg(format!("scan: no column {i}"))),
        }
    }

    fn strings(&self, i: usize) -> Result<Option<Vec<String>>, Error> {
        match self.get(i) {
            Some(Value::Strings(list)) => Ok(Some(list.clone())),
            Some(Value::Null) => Ok(None),
            Some(v) => Err(scan_error(i, "*[]string", v)),
            None => Err(Error::Msg(format!("scan: no column {i}"))),
        }
    }
}

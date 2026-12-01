//! Go's views of a property-list value decoded into `any` (`howett.net/plist` into a
//! `map[string]any`): `fmt.Sprint` of it and `json.Marshal` of it. Integers are Go's `uint64` or
//! `int64`, reals `float64`, dates `time.Time` in UTC and data `[]byte`.

use std::collections::BTreeMap;

use serde::{Serialize, Serializer};
use spectra_base::gojson::{self, GoTime};
use spectra_base::plist::Value;

use crate::detect::govalue::format_g;

/// `plist.Unmarshal(data, &map[string]any{})` as `howett.net/plist` does it: blank input is an
/// empty dictionary, any other root a type mismatch. A malformed plist fails with Go's prefix
/// for its format (binary, XML or text); the detail after it is this decoder's own.
pub fn decode_dict(data: &[u8]) -> Result<BTreeMap<String, Value>, String> {
    if data.iter().all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r')) {
        return Ok(BTreeMap::new());
    }
    match spectra_base::plist::decode(data) {
        Ok(Value::Dict(d)) => Ok(d),
        Ok(other) => Err(format!(
            "plist: type mismatch: tried to decode plist type `{}' into value of type `map[string]interface {{}}'",
            kind_name(&other)
        )),
        Err(e) => {
            let detail = match e {
                spectra_base::plist::Error::Decode { message, .. } => message,
                other => other.to_string(),
            };
            let format = if data.starts_with(b"bplist") {
                "binary"
            } else if data.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'<') {
                "XML"
            } else {
                "text"
            };
            Err(format!("plist: error parsing {format} property list: {detail}"))
        }
    }
}

/// `howett.net/plist`'s name for a value's kind.
pub fn kind_name(v: &Value) -> &'static str {
    match v {
        Value::String(_) => "string",
        Value::Int(_) => "integer",
        Value::Float(_) => "real",
        Value::Bool(_) => "boolean",
        Value::Date(_) => "date",
        Value::Data(_) => "data",
        Value::Array(_) => "array",
        Value::Dict(_) => "dictionary",
    }
}

/// `fmt.Sprint(v)`.
pub fn sprint(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => format_g(*f),
        Value::Bool(b) => b.to_string(),
        Value::Date(t) => go_time_string(*t),
        Value::Data(d) => format!("[{}]", d.iter().map(u8::to_string).collect::<Vec<_>>().join(" ")),
        Value::Array(items) => format!("[{}]", items.iter().map(sprint).collect::<Vec<_>>().join(" ")),
        Value::Dict(m) => format!("map[{}]", m.iter().map(|(k, v)| format!("{k}:{}", sprint(v))).collect::<Vec<_>>().join(" ")),
    }
}

/// Go's `time.Time.String()` of a UTC time: `2006-01-02 15:04:05.999999999 +0000 UTC`.
fn go_time_string(t: jiff::Timestamp) -> String {
    let dt = jiff::tz::Offset::UTC.to_datetime(t);
    let mut s = format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute(), dt.second());
    let nanos = dt.subsec_nanosecond();
    if nanos != 0 {
        s.push('.');
        s.push_str(format!("{nanos:09}").trim_end_matches('0'));
    }
    s.push_str(" +0000 UTC");
    s
}

/// `json.Marshal(v)` as text; `None` where Go's fails (a NaN or infinite real).
pub fn marshal(v: &Value) -> Option<String> {
    gojson::to_vec(&Any(v)).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// A value serialized as Go's `encoding/json` writes the `any` it decodes to.
pub struct Any<'a>(pub &'a Value);

impl Serialize for Any<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Value::String(s) => serializer.serialize_str(s),
            Value::Int(i) => serializer.serialize_i64(*i),
            Value::Float(f) => {
                if !f.is_finite() {
                    return Err(serde::ser::Error::custom("json: unsupported value"));
                }
                serializer.serialize_f64(*f)
            }
            Value::Bool(b) => serializer.serialize_bool(*b),
            Value::Date(t) => GoTime::utc(*t).serialize(serializer),
            Value::Data(d) => serializer.serialize_str(&base64(d)),
            Value::Array(items) => serializer.collect_seq(items.iter().map(Any)),
            Value::Dict(m) => {
                let sorted: BTreeMap<&String, Any<'_>> = m.iter().map(|(k, v)| (k, Any(v))).collect();
                serializer.collect_map(sorted)
            }
        }
    }
}

/// Standard base64 with padding (Go's `[]byte` in JSON).
fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], chunk.get(1).copied().unwrap_or(0), chunk.get(2).copied().unwrap_or(0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dict(pairs: &[(&str, Value)]) -> Value {
        Value::Dict(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect())
    }

    #[test]
    fn sprint_matches_fmt() {
        assert_eq!(sprint(&Value::Int(-5)), "-5");
        assert_eq!(sprint(&Value::Float(3600.0)), "3600");
        assert_eq!(sprint(&Value::Float(1e6)), "1e+06");
        assert_eq!(sprint(&Value::Bool(true)), "true");
        assert_eq!(sprint(&Value::Data(vec![1, 2])), "[1 2]");
        assert_eq!(sprint(&Value::Array(vec![Value::String("a".into()), Value::Int(1)])), "[a 1]");
        assert_eq!(sprint(&dict(&[("b", Value::Int(2)), ("a", Value::String("x".into()))])), "map[a:x b:2]");
        let t: jiff::Timestamp = "2026-01-02T03:04:05.5Z".parse().expect("time");
        assert_eq!(sprint(&Value::Date(t)), "2026-01-02 03:04:05.5 +0000 UTC");
    }

    #[test]
    fn marshal_matches_encoding_json() {
        let v = Value::Array(vec![
            dict(&[("Minute", Value::Int(15)), ("Hour", Value::Int(3))]),
            dict(&[("Note", Value::String("<sun> & co".into())), ("W", Value::Float(1.5)), ("D", Value::Data(b"hi!".to_vec()))]),
        ]);
        assert_eq!(marshal(&v).as_deref(), Some(r#"[{"Hour":3,"Minute":15},{"D":"aGkh","Note":"\u003csun\u003e \u0026 co","W":1.5}]"#));
        assert_eq!(base64(b"a"), "YQ==");
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(marshal(&Value::Float(f64::NAN)), None);
    }
}

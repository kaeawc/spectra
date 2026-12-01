//! Go's `encoding/json` decode of the job tools' small argument structs (Go's `decodeArgs`).
//!
//! Keys match a field exactly or, failing that, case-insensitively (`bytes.EqualFold`); the
//! last duplicate wins; a value of the wrong kind is an `UnmarshalTypeError` naming the field
//! of the anonymous struct (`Go struct field .job_id of type string`), or the whole struct for
//! a non-object. `decodeArgs` skips empty and `null` arguments and prefixes errors with
//! `invalid params: `.

use std::collections::BTreeMap;

use serde_json::value::RawValue;

use crate::wire::kind;

/// A field's Go type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldType {
    String,
    /// `json.RawMessage`: any value, kept as written.
    Raw,
}

/// One field of the anonymous struct.
pub struct Field {
    pub name: &'static str,
    pub ty: FieldType,
}

/// A decoded value.
#[derive(Clone, Debug)]
pub enum Decoded {
    String(String),
    Raw(Box<RawValue>),
}

/// The decoded fields by name; absent fields are missing.
#[derive(Debug, Default)]
pub struct Fields(BTreeMap<&'static str, Decoded>);

impl Fields {
    /// A string field, `""` when absent.
    pub fn string(&self, name: &str) -> String {
        match self.0.get(name) {
            Some(Decoded::String(s)) => s.clone(),
            _ => String::new(),
        }
    }

    /// A raw field, `None` when absent.
    pub fn raw(&self, name: &str) -> Option<&RawValue> {
        match self.0.get(name) {
            Some(Decoded::Raw(r)) => Some(r),
            _ => None,
        }
    }
}

/// Go's `decodeArgs(raw, &struct{...})`; `go_type` is the struct's `%T`-style name for
/// top-level type errors.
pub fn decode_args(raw: Option<&RawValue>, fields: &[Field], go_type: &str) -> Result<Fields, String> {
    let Some(raw) = raw else { return Ok(Fields::default()) };
    if raw.get().trim() == "null" {
        return Ok(Fields::default());
    }
    decode(raw, fields, go_type).map_err(|e| format!("invalid params: {e}"))
}

fn decode(raw: &RawValue, fields: &[Field], go_type: &str) -> Result<Fields, String> {
    let k = kind(raw.get());
    if k != "object" {
        return Err(format!("json: cannot unmarshal {k} into Go value of type {go_type}"));
    }
    let entries: Vec<(String, Box<RawValue>)> = ordered_entries(raw.get()).map_err(|e| format!("json: {e}"))?;
    let mut out = Fields::default();
    let mut first_err: Option<String> = None;
    for (key, value) in entries {
        let Some(field) = match_field(&key, fields) else { continue };
        match field.ty {
            FieldType::Raw => {
                out.0.insert(field.name, Decoded::Raw(value));
            }
            FieldType::String => match kind(value.get()) {
                "string" => {
                    let s: String = serde_json::from_str(value.get()).map_err(|e| format!("json: {e}"))?;
                    out.0.insert(field.name, Decoded::String(s));
                }
                "null" => {}
                other => {
                    first_err.get_or_insert_with(|| {
                        format!("json: cannot unmarshal {other} into Go struct field .{} of type string", field.name)
                    });
                }
            },
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(out),
    }
}

/// An object's members in document order, duplicates kept.
fn ordered_entries(s: &str) -> Result<Vec<(String, Box<RawValue>)>, serde_json::Error> {
    struct Entries;
    impl<'de> serde::de::Visitor<'de> for Entries {
        type Value = Vec<(String, Box<RawValue>)>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some((k, v)) = map.next_entry::<String, Box<RawValue>>()? {
                out.push((k, v));
            }
            Ok(out)
        }
    }
    let mut de = serde_json::Deserializer::from_str(s);
    serde::Deserializer::deserialize_map(&mut de, Entries)
}

/// The field `key` names: an exact match, else Go's case-insensitive one (`bytes.EqualFold`,
/// where `ſ` and the Kelvin sign fold onto ASCII `s` and `k`).
fn match_field<'f>(key: &str, fields: &'f [Field]) -> Option<&'f Field> {
    fields.iter().find(|f| f.name == key).or_else(|| fields.iter().find(|f| equal_fold(key, f.name)))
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

//! Helpers the service families share to answer RPC calls the way Go's handlers do.

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use spectra_base::gojsondecode::{self, Value, match_field};

use crate::server::{HandlerError, Request};

/// The `params` text of a request, `None` for no params or `null` (Go's `decodeParams` leaves the
/// target at its zero value for both).
pub fn raw_params(req: &Request) -> Option<&str> {
    req.params.as_deref().map(|r| r.get()).filter(|r| !r.is_empty() && *r != "null")
}

/// Go's `decodeParams` for a struct with nested values: no params, or `null`, leave the target
/// at its zero value; anything else is decoded, and a failure is an invalid-params error.
///
/// The text after `invalid params: ` is serde's, not Go's `json.Unmarshal`; the methods whose
/// params are only strings, integers and booleans use [`decode_scalars`], which writes Go's.
pub fn decode_params<T: DeserializeOwned + Default>(req: &Request) -> Result<T, HandlerError> {
    let Some(raw) = raw_params(req) else { return Ok(T::default()) };
    serde_json::from_str(raw).map_err(|e| HandlerError::invalid_params(format!("invalid params: {}", without_position(&e.to_string()))))
}

/// [`decode_params`] for a struct Go declares as `go_type`: params that are not an object fail
/// with Go's text for the whole value; a failure inside the object has serde's text.
pub fn decode_object_params<T: DeserializeOwned + Default>(req: &Request, go_type: &str) -> Result<T, HandlerError> {
    if let Some(raw) = raw_params(req)
        && let Ok(kind) = gojsondecode::decode(raw.as_bytes(), |v| Ok::<_, String>((!matches!(v, Value::Object(_))).then(|| v.kind())))
        && let Some(kind) = kind
    {
        return Err(HandlerError::invalid_params(format!("invalid params: json: cannot unmarshal {kind} into Go value of type {go_type}")));
    }
    decode_params(req)
}

/// serde's error text without its ` at line N column M` suffix.
fn without_position(text: &str) -> String {
    match text.find(" at line ") {
        Some(i) => text[..i].to_string(),
        None => text.to_string(),
    }
}

/// The type of a scalar field of an RPC params struct.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Str,
    Int,
    Bool,
}

/// A decoded scalar.
#[derive(Clone, Debug, PartialEq)]
pub enum Scalar {
    Str(String),
    Int(i64),
    Bool(bool),
}

/// An RPC params struct of scalar fields, as Go declares it: the text of its anonymous struct
/// type (which Go's decode errors print) and its fields, by JSON name.
#[derive(Clone, Copy, Debug)]
pub struct Spec {
    pub go_type: &'static str,
    pub fields: &'static [(&'static str, Kind)],
}

impl Kind {
    fn go_name(self) -> &'static str {
        match self {
            Kind::Str => "string",
            Kind::Int => "int",
            Kind::Bool => "bool",
        }
    }
}

/// Go's `json.Unmarshal` of `params` into an anonymous struct of scalar fields, with its error
/// texts: a value of the wrong kind for the whole struct or for a field, the first of them
/// reported. A field missing or `null` is absent from the result; a repeated one keeps its last
/// value. Keys match case-insensitively, and unknown keys are ignored.
pub fn decode_scalars(req: &Request, spec: &Spec) -> Result<BTreeMap<&'static str, Scalar>, HandlerError> {
    let Some(raw) = raw_params(req) else { return Ok(BTreeMap::new()) };
    let names: Vec<&'static str> = spec.fields.iter().map(|(n, _)| *n).collect();
    let decoded = gojsondecode::decode(raw.as_bytes(), |v| match v {
        Value::Object(pairs) => Ok(scalars_of(&pairs, spec, &names)),
        other => Err(format!("json: cannot unmarshal {} into Go value of type {}", other.kind(), spec.go_type)),
    })
    .and_then(|r| r);
    decoded.map_err(|e| HandlerError::invalid_params(format!("invalid params: {e}")))
}

fn scalars_of(pairs: &[(String, Value<'_>)], spec: &Spec, names: &[&'static str]) -> Result<BTreeMap<&'static str, Scalar>, String> {
    let mut out = BTreeMap::new();
    let mut first_error: Option<String> = None;
    for (key, value) in pairs {
        let Some(name) = match_field(key, names) else { continue };
        let kind = spec.fields.iter().find(|(n, _)| *n == name).map_or(Kind::Str, |(_, k)| *k);
        match (kind, value) {
            (_, Value::Null) => {}
            (Kind::Str, Value::String(s)) => {
                out.insert(name, Scalar::Str(s.clone()));
            }
            (Kind::Bool, Value::Bool(b)) => {
                out.insert(name, Scalar::Bool(*b));
            }
            (Kind::Int, Value::Number(n)) if n.parse::<i64>().is_ok() && !n.starts_with('+') => {
                out.insert(name, Scalar::Int(n.parse().unwrap_or_default()));
            }
            (kind, other) => {
                let value = match other {
                    Value::Number(n) if kind == Kind::Int => format!("number {n}"),
                    v => v.kind().to_string(),
                };
                first_error.get_or_insert_with(|| {
                    format!("json: cannot unmarshal {value} into Go struct field .{name} of type {}", kind.go_name())
                });
            }
        }
    }
    first_error.map_or(Ok(out), Err)
}

impl Scalar {
    /// The string, or empty.
    pub fn text(map: &BTreeMap<&'static str, Scalar>, name: &str) -> String {
        match map.get(name) {
            Some(Scalar::Str(s)) => s.clone(),
            _ => String::new(),
        }
    }

    /// The integer, or zero.
    pub fn int(map: &BTreeMap<&'static str, Scalar>, name: &str) -> i64 {
        match map.get(name) {
            Some(Scalar::Int(i)) => *i,
            _ => 0,
        }
    }

    /// The boolean, or false.
    pub fn flag(map: &BTreeMap<&'static str, Scalar>, name: &str) -> bool {
        matches!(map.get(name), Some(Scalar::Bool(true)))
    }
}

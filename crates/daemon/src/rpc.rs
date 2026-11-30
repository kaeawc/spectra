//! Helpers the service families share to answer RPC calls the way Go's handlers do.

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use spectra_base::gojsondecode::{self, Decoder, Value, match_field};

use crate::server::{HandlerError, Request};

/// The `params` text of a request, `None` for no params or `null` (Go's `decodeParams` leaves the
/// target at its zero value for both).
pub fn raw_params(req: &Request) -> Option<&str> {
    req.params.as_deref().map(|r| r.get()).filter(|r| !r.is_empty() && *r != "null")
}

/// Go's `decodeParams` through serde: no params, or `null`, leave the target at its zero value;
/// anything else is decoded, and a failure is an invalid-params error.
///
/// The text after `invalid params: ` is serde's, not Go's `json.Unmarshal`: params of only
/// strings, integers and booleans go through [`decode_scalars`], and nested ones through
/// [`decode_go_params`], which both write Go's.
pub fn decode_params<T: DeserializeOwned + Default>(req: &Request) -> Result<T, HandlerError> {
    let Some(raw) = raw_params(req) else { return Ok(T::default()) };
    serde_json::from_str(raw).map_err(|e| HandlerError::invalid_params(format!("invalid params: {}", without_position(&e.to_string()))))
}

/// Go's `decodeParams` (`json.Unmarshal`) for a params struct with nested values, which Go
/// declares as `go_type`: no params, or `null`, leave the target at its zero value; params that
/// are not an object fail with Go's text for the whole value; otherwise `fields` walks the
/// object's pairs in document order, recording type errors on the [`Decoder`] (the first one is
/// reported) and returning an error that ends the decode at once (`time.Time`'s, which replaces
/// any type error saved before it, as Go's `json.Unmarshal` does).
pub fn decode_go_params<T, F>(req: &Request, go_type: &str, fields: F) -> Result<T, HandlerError>
where
    T: Default + Send,
    F: FnOnce(&mut Decoder, &[(String, Value<'_>)], &mut T) -> Result<(), String> + Send,
{
    let Some(raw) = raw_params(req) else { return Ok(T::default()) };
    gojsondecode::decode(raw.as_bytes(), |v| {
        let Value::Object(pairs) = &v else {
            return Err(format!("json: cannot unmarshal {} into Go value of type {go_type}", v.kind()));
        };
        let mut d = Decoder::default();
        let mut out = T::default();
        fields(&mut d, pairs, &mut out)?;
        d.first_error.map_or(Ok(out), Err)
    })
    .map_err(|e| HandlerError::invalid_params(format!("invalid params: {e}")))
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
    /// `int64`: read like [`Kind::Int`], named differently in Go's errors.
    Int64,
    Bool,
    Float,
    /// `[]string`.
    Strs,
    /// `[]int`.
    Ints,
}

/// A decoded scalar.
#[derive(Clone, Debug, PartialEq)]
pub enum Scalar {
    Str(String),
    Int(i64),
    Bool(bool),
    Float(f64),
    Strs(Vec<String>),
    Ints(Vec<i64>),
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
            Kind::Int64 => "int64",
            Kind::Bool => "bool",
            Kind::Float => "float64",
            Kind::Strs => "[]string",
            Kind::Ints => "[]int",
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
        let mismatch = |kind: Kind, value: &Value<'_>| {
            let shown = match value {
                Value::Number(n) if matches!(kind, Kind::Int | Kind::Int64 | Kind::Float) => format!("number {n}"),
                v => v.kind().to_string(),
            };
            format!("json: cannot unmarshal {shown} into Go struct field {}.{name} of type {}", struct_name(spec), kind.go_name())
        };
        match (kind, value) {
            // `null` leaves a scalar as it was and empties a list.
            (Kind::Strs | Kind::Ints, Value::Null) => {
                out.remove(name);
            }
            (_, Value::Null) => {}
            (Kind::Str, Value::String(s)) => {
                out.insert(name, Scalar::Str(s.to_string()));
            }
            (Kind::Bool, Value::Bool(b)) => {
                out.insert(name, Scalar::Bool(*b));
            }
            (Kind::Int | Kind::Int64, Value::Number(n)) if is_int(n) => {
                out.insert(name, Scalar::Int(n.parse().unwrap_or_default()));
            }
            (Kind::Float, Value::Number(n)) if n.parse::<f64>().is_ok_and(f64::is_finite) => {
                out.insert(name, Scalar::Float(n.parse().unwrap_or_default()));
            }
            (Kind::Strs, Value::Array(items)) => {
                let mut list = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        Value::String(s) => list.push(s.to_string()),
                        Value::Null => list.push(String::new()),
                        other => {
                            first_error.get_or_insert_with(|| mismatch(Kind::Str, other));
                        }
                    }
                }
                out.insert(name, Scalar::Strs(list));
            }
            (Kind::Ints, Value::Array(items)) => {
                let mut list = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        Value::Number(n) if is_int(n) => list.push(n.parse().unwrap_or_default()),
                        Value::Null => list.push(0),
                        other => {
                            first_error.get_or_insert_with(|| mismatch(Kind::Int, other));
                        }
                    }
                }
                out.insert(name, Scalar::Ints(list));
            }
            (kind, other) => {
                first_error.get_or_insert_with(|| mismatch(kind, other));
            }
        }
    }
    first_error.map_or(Ok(out), Err)
}

/// Whether `n` is a JSON number Go reads into an `int`: whole, in range, with no fraction or exponent.
fn is_int(n: &str) -> bool {
    n.parse::<i64>().is_ok() && !n.starts_with('+')
}

/// What Go's field errors call the struct: nothing for an anonymous one, else its type's name
/// without the package (`daemonprocinfo.LineageParams` is `LineageParams`).
fn struct_name(spec: &Spec) -> &str {
    if spec.go_type.starts_with("struct {") { "" } else { spec.go_type.rsplit('.').next().unwrap_or(spec.go_type) }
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

    /// The float, or zero.
    pub fn float(map: &BTreeMap<&'static str, Scalar>, name: &str) -> f64 {
        match map.get(name) {
            Some(Scalar::Float(f)) => *f,
            _ => 0.0,
        }
    }

    /// The strings, or none.
    pub fn strs(map: &BTreeMap<&'static str, Scalar>, name: &str) -> Vec<String> {
        match map.get(name) {
            Some(Scalar::Strs(v)) => v.clone(),
            _ => Vec::new(),
        }
    }

    /// The integers, or none.
    pub fn ints(map: &BTreeMap<&'static str, Scalar>, name: &str) -> Vec<i64> {
        match map.get(name) {
            Some(Scalar::Ints(v)) => v.clone(),
            _ => Vec::new(),
        }
    }

    /// The boolean, or false.
    pub fn flag(map: &BTreeMap<&'static str, Scalar>, name: &str) -> bool {
        matches!(map.get(name), Some(Scalar::Bool(true)))
    }
}

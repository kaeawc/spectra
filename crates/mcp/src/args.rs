//! Go's `decodeArgs(raw, &struct{...})` for the tool handlers' anonymous argument structs.
//!
//! A handler declares the struct as a list of [`Arg`]s (its JSON key, Go field name and Go type);
//! [`decode_args`] then behaves as `json.Unmarshal` into that struct would: keys match a field
//! exactly or case-insensitively, the last duplicate wins, unknown keys are skipped, `null`
//! leaves a field alone, and a value of the wrong type is an `UnmarshalTypeError` naming the
//! field (`Go struct field .pid of type int`) or, for a non-object, the whole struct's Go type
//! (`Go value of type struct { PID int "json:\"pid\"" }`). Only the first such error is
//! reported, after the whole object was walked. Empty and `null` arguments decode to the zero
//! struct, and errors carry the `invalid params: ` prefix.

use std::collections::BTreeMap;

use serde_json::value::RawValue;
use spectra_base::gojsondecode::{self, Value, match_field};

/// A field's Go type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ty {
    /// `string`
    Str,
    /// `int`
    Int,
    /// `float64`
    Float,
    /// `bool`
    Bool,
    /// `[]string`
    Strs,
    /// `[]int`
    Ints,
    /// `*bool`
    PtrBool,
    /// `*int`
    PtrInt,
    /// `*float64`
    PtrFloat,
    /// `json.RawMessage`: the value as written.
    Raw,
}

impl Ty {
    fn go(self) -> &'static str {
        match self {
            Ty::Str => "string",
            Ty::Int => "int",
            Ty::Float => "float64",
            Ty::Bool => "bool",
            Ty::PtrBool => "*bool",
            Ty::Strs => "[]string",
            Ty::Ints => "[]int",
            Ty::PtrInt => "*int",
            Ty::PtrFloat => "*float64",
            Ty::Raw => "json.RawMessage",
        }
    }
}

/// One field of the argument struct.
#[derive(Clone, Copy, Debug)]
pub struct Arg {
    /// The JSON key (the `json:"..."` tag).
    pub key: &'static str,
    /// The Go field name, for the struct's type text.
    pub field: &'static str,
    pub ty: Ty,
}

impl Arg {
    pub const fn new(key: &'static str, field: &'static str, ty: Ty) -> Arg {
        Arg { key, field, ty }
    }
}

/// Go's `%T` of the anonymous struct: `struct { PID int "json:\"pid\""; ... }`.
pub fn go_type(args: &[Arg]) -> String {
    if args.is_empty() {
        return "struct {}".to_string();
    }
    let fields: Vec<String> = args.iter().map(|a| format!("{} {} \"json:\\\"{}\\\"\"", a.field, a.ty.go(), a.key)).collect();
    format!("struct {{ {} }}", fields.join("; "))
}

#[derive(Clone, Debug)]
enum Val {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Strs(Vec<String>),
    Ints(Vec<i64>),
    Raw(Box<RawValue>),
}

/// The decoded fields; a field the input did not set (or set to `null`) reads as Go's zero value.
#[derive(Clone, Debug, Default)]
pub struct Args(BTreeMap<&'static str, Val>);

impl Args {
    pub fn string(&self, key: &str) -> String {
        match self.0.get(key) {
            Some(Val::Str(s)) => s.clone(),
            _ => String::new(),
        }
    }

    pub fn int(&self, key: &str) -> i64 {
        self.opt_int(key).unwrap_or(0)
    }

    /// A `*int` (or `int` that was set): `None` when absent or `null`.
    pub fn opt_int(&self, key: &str) -> Option<i64> {
        match self.0.get(key) {
            Some(Val::Int(n)) => Some(*n),
            _ => None,
        }
    }

    pub fn float(&self, key: &str) -> f64 {
        self.opt_float(key).unwrap_or(0.0)
    }

    pub fn opt_float(&self, key: &str) -> Option<f64> {
        match self.0.get(key) {
            Some(Val::Float(n)) => Some(*n),
            _ => None,
        }
    }

    pub fn bool(&self, key: &str) -> bool {
        matches!(self.0.get(key), Some(Val::Bool(true)))
    }

    /// A `*bool`: `None` when absent or `null`.
    pub fn opt_bool(&self, key: &str) -> Option<bool> {
        match self.0.get(key) {
            Some(Val::Bool(b)) => Some(*b),
            _ => None,
        }
    }

    pub fn strings(&self, key: &str) -> Vec<String> {
        match self.0.get(key) {
            Some(Val::Strs(v)) => v.clone(),
            _ => Vec::new(),
        }
    }

    pub fn ints(&self, key: &str) -> Vec<i64> {
        match self.0.get(key) {
            Some(Val::Ints(v)) => v.clone(),
            _ => Vec::new(),
        }
    }

    pub fn raw(&self, key: &str) -> Option<&RawValue> {
        match self.0.get(key) {
            Some(Val::Raw(r)) => Some(r),
            _ => None,
        }
    }
}

/// Go's `decodeArgs`: `Err` is the text of the tool error.
pub fn decode_args(raw: Option<&RawValue>, args: &[Arg]) -> Result<Args, String> {
    decode_into(raw, "", args)
}

/// [`decode_args`] for a struct that has a name (`type jvmParams struct {...}` in package `mcp`):
/// Go then reports `Go struct field jvmParams.pid of type int` and `Go value of type
/// mcp.jvmParams`.
pub fn decode_named_args(raw: Option<&RawValue>, name: &str, args: &[Arg]) -> Result<Args, String> {
    decode_into(raw, name, args)
}

fn decode_into(raw: Option<&RawValue>, name: &str, args: &[Arg]) -> Result<Args, String> {
    let Some(raw) = raw else { return Ok(Args::default()) };
    if raw.get().is_empty() || raw.get() == "null" {
        return Ok(Args::default());
    }
    decode(raw, name, args).map_err(|e| format!("invalid params: {e}"))
}

fn decode(raw: &RawValue, name: &str, args: &[Arg]) -> Result<Args, String> {
    let go = if name.is_empty() { go_type(args) } else { format!("mcp.{name}") };
    gojsondecode::decode(raw.get().as_bytes(), |v| walk(&v, raw, args, &go, name))
}

fn walk(v: &Value<'_>, raw: &RawValue, args: &[Arg], go: &str, owner: &str) -> Result<Args, String> {
    let Value::Object(members) = v else {
        return Err(format!("json: cannot unmarshal {} into Go value of type {go}", v.kind()));
    };
    let keys: Vec<&str> = args.iter().map(|a| a.key).collect();
    let mut out = Args::default();
    let mut first: Option<String> = None;
    let raws = raw_members(raw.get());
    for (i, (key, value)) in members.iter().enumerate() {
        let Some(name) = match_field(key, &keys) else { continue };
        let Some(arg) = args.iter().find(|a| a.key == name) else { continue };
        let mut fail = |what: &str, ty: &str| {
            first.get_or_insert_with(|| format!("json: cannot unmarshal {what} into Go struct field {owner}.{} of type {ty}", arg.key));
        };
        if arg.ty != Ty::Raw && matches!(value, Value::Null) {
            // `null` leaves a plain field alone and resets a pointer or a slice.
            if matches!(arg.ty, Ty::PtrBool | Ty::PtrInt | Ty::PtrFloat | Ty::Strs | Ty::Ints) {
                out.0.remove(arg.key);
            }
            continue;
        }
        match arg.ty {
            Ty::Raw => {
                if let Some(Some(r)) = raws.get(i) {
                    out.0.insert(arg.key, Val::Raw(r.clone()));
                }
            }
            Ty::Str => match value {
                Value::String(s) => {
                    out.0.insert(arg.key, Val::Str(s.to_string()));
                }
                other => fail(other.kind(), "string"),
            },
            Ty::Bool | Ty::PtrBool => match value {
                Value::Bool(b) => {
                    out.0.insert(arg.key, Val::Bool(*b));
                }
                other => fail(other.kind(), "bool"),
            },
            Ty::Int | Ty::PtrInt => match int(value) {
                Ok(n) => {
                    out.0.insert(arg.key, Val::Int(n));
                }
                Err(what) => fail(&what, "int"),
            },
            Ty::Float | Ty::PtrFloat => match float(value) {
                Ok(n) => {
                    out.0.insert(arg.key, Val::Float(n));
                }
                Err(what) => fail(&what, "float64"),
            },
            Ty::Strs => match value {
                Value::Array(items) => {
                    out.0.insert(arg.key, Val::Strs(strings(items, &mut fail)));
                }
                other => fail(other.kind(), "[]string"),
            },
            Ty::Ints => match value {
                Value::Array(items) => {
                    out.0.insert(arg.key, Val::Ints(integers(items, &mut fail)));
                }
                other => fail(other.kind(), "[]int"),
            },
        }
    }
    first.map_or(Ok(out), Err)
}

/// The elements of a `[]string`: `null` is the empty string and a mistyped element is reported
/// and read as one.
fn strings(items: &[Value<'_>], fail: &mut dyn FnMut(&str, &str)) -> Vec<String> {
    items
        .iter()
        .map(|item| match item {
            Value::String(s) => s.to_string(),
            Value::Null => String::new(),
            other => {
                fail(other.kind(), "string");
                String::new()
            }
        })
        .collect()
}

/// The elements of a `[]int`: `null` is zero and a mistyped element is reported and read as one.
fn integers(items: &[Value<'_>], fail: &mut dyn FnMut(&str, &str)) -> Vec<i64> {
    items
        .iter()
        .map(|item| match item {
            Value::Null => 0,
            other => int(other).unwrap_or_else(|what| {
                fail(&what, "int");
                0
            }),
        })
        .collect()
}

/// A JSON number as Go's `int`: an integer literal that fits, else what `UnmarshalTypeError`
/// names (`number 1.5`).
fn int(v: &Value<'_>) -> Result<i64, String> {
    match v {
        Value::Number(n) => n.parse::<i64>().map_err(|_| format!("number {n}")),
        other => Err(other.kind().to_string()),
    }
}

fn float(v: &Value<'_>) -> Result<f64, String> {
    match v {
        Value::Number(n) => match n.parse::<f64>() {
            Ok(f) if f.is_finite() => Ok(f),
            _ => Err(format!("number {n}")),
        },
        other => Err(other.kind().to_string()),
    }
}

/// The top-level object's member values as written, in document order (`None` for a member
/// that cannot be re-read, which never happens for a validated value).
fn raw_members(s: &str) -> Vec<Option<Box<RawValue>>> {
    struct Members;
    impl<'de> serde::de::Visitor<'de> for Members {
        type Value = Vec<Option<Box<RawValue>>>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some((_, v)) = map.next_entry::<String, Box<RawValue>>()? {
                out.push(Some(v));
            }
            Ok(out)
        }
    }
    let mut de = serde_json::Deserializer::from_str(s);
    serde::Deserializer::deserialize_map(&mut de, Members).unwrap_or_default()
}

#[cfg(test)]
mod tests;

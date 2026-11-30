//! Go's `json.Unmarshal` into a `snapshot.Snapshot`, as far as whether it fails and with what
//! text. The model's serde decode reads the values; this walks a stored blob against the Go types
//! (`go_types.json`, generated from `snapshot.Snapshot` by `internal/snapshot/gotypes_test.go`) so
//! a wrongly typed value fails with encoding/json's `UnmarshalTypeError` text, naming the innermost
//! struct, the field path and the Go type.
//!
//! Go checks the whole input's syntax first, then decodes in document order: a value of the wrong
//! type is remembered (the first one wins) and the decode goes on, while an error from a type's
//! own `UnmarshalJSON` stops it and wins over a remembered one.

use std::sync::OnceLock;

use serde::Deserialize;
use spectra_base::gojson::GoTime;
use spectra_base::gojsondecode::{self, Value};

#[derive(Debug, Deserialize)]
struct GoType {
    go: String,
    kind: String,
    #[serde(default)]
    bits: u32,
    #[serde(default)]
    name: String,
    #[serde(default)]
    methods: usize,
    elem: Option<usize>,
    key: Option<usize>,
    #[serde(default)]
    fields: Vec<GoField>,
}

#[derive(Debug, Deserialize)]
struct GoField {
    json: String,
    #[serde(rename = "type")]
    ty: usize,
    #[serde(default)]
    via: Vec<String>,
}

fn types() -> &'static [GoType] {
    static TYPES: OnceLock<Vec<GoType>> = OnceLock::new();
    TYPES.get_or_init(|| serde_json::from_str(include_str!("go_types.json")).unwrap_or_default())
}

/// The struct and field path a value decodes into; `None` at the top level.
type Context<'a> = Option<(&'a str, &'a str)>;

/// Go's `json.Unmarshal(raw, &snapshot.Snapshot{})` error, or `Ok` when Go accepts `raw`.
pub fn check(raw: &[u8]) -> Result<(), String> {
    let types = types();
    if types.is_empty() {
        return Ok(());
    }
    gojsondecode::decode(raw, |v| {
        let mut w = Walk { types, saved: None };
        w.value(&v, 0, None)?;
        w.saved.map_or(Ok(()), Err)
    })
}

struct Walk<'t> {
    types: &'t [GoType],
    saved: Option<String>,
}

/// Go's `UnmarshalTypeError.Error`.
fn type_error(value: &str, go: &str, ctx: Context<'_>) -> String {
    match ctx {
        Some((strukt, path)) => format!("json: cannot unmarshal {value} into Go struct field {strukt}.{path} of type {go}"),
        None => format!("json: cannot unmarshal {value} into Go value of type {go}"),
    }
}

impl Walk<'_> {
    fn save(&mut self, value: &str, t: &GoType, ctx: Context<'_>) {
        if self.saved.is_none() {
            self.saved = Some(type_error(value, &t.go, ctx));
        }
    }

    /// Decodes `v` into type `ti`; `Err` is an error that stops the decode.
    fn value(&mut self, v: &Value<'_>, ti: usize, ctx: Context<'_>) -> Result<(), String> {
        let types = self.types;
        let Some(t) = types.get(ti) else { return Ok(()) };
        if matches!(v, Value::Null) {
            return Ok(());
        }
        match t.kind.as_str() {
            "pointer" => return t.elem.map_or(Ok(()), |e| self.value(v, e, ctx)),
            "unmarshaler" => return unmarshal_json(t, v, ctx),
            "text_unmarshaler" => {
                if !matches!(v, Value::String(_)) {
                    self.save(v.kind(), t, ctx);
                }
                return Ok(());
            }
            "interface" => {
                if t.methods > 0 {
                    self.save(v.kind(), t, ctx);
                }
                return Ok(());
            }
            _ => {}
        }
        match v {
            Value::Bool(_) if t.kind == "bool" => {}
            Value::String(_) if t.kind == "string" => {}
            // A `[]byte` reads base64; no snapshot type has one.
            Value::String(_) if t.kind == "slice" && t.elem.and_then(|e| types.get(e)).is_some_and(|e| e.kind == "uint" && e.bits == 8) => {
            }
            Value::Number(lit) => self.number(lit, t, ctx),
            Value::Array(items) if matches!(t.kind.as_str(), "slice" | "array") => {
                for item in items {
                    self.value(item, t.elem.unwrap_or(usize::MAX), ctx)?;
                }
            }
            Value::Object(entries) if t.kind == "struct" => self.object(entries, t, ctx)?,
            Value::Object(entries) if t.kind == "map" => self.map(entries, t, ctx)?,
            other => self.save(other.kind(), t, ctx),
        }
        Ok(())
    }

    fn number(&mut self, lit: &str, t: &GoType, ctx: Context<'_>) {
        let ok = match t.kind.as_str() {
            "int" => fits_int(lit, t.bits),
            "uint" => fits_uint(lit, t.bits),
            "float" => fits_float(lit, t.bits),
            _ => return self.save("number", t, ctx),
        };
        if !ok {
            self.save(&format!("number {lit}"), t, ctx);
        }
    }

    fn object(&mut self, entries: &[(String, Value<'_>)], t: &GoType, ctx: Context<'_>) -> Result<(), String> {
        let names: Vec<&str> = t.fields.iter().map(|f| f.json.as_str()).collect();
        let parent = ctx.map_or("", |(_, path)| path);
        for (key, v) in entries {
            let Some(name) = gojsondecode::match_field(key, &names) else { continue };
            let Some(f) = t.fields.iter().find(|f| f.json == name) else { continue };
            let path = f.via.iter().chain(std::iter::once(&f.json)).fold(parent.to_string(), |p, n| gojsondecode::child_path(&p, n));
            self.value(v, f.ty, Some((&t.name, &path)))?;
        }
        Ok(())
    }

    fn map(&mut self, entries: &[(String, Value<'_>)], t: &GoType, ctx: Context<'_>) -> Result<(), String> {
        let types = self.types;
        let key = t.key.and_then(|k| types.get(k));
        let key_ok: fn(&str, u32) -> bool = match key.map(|k| k.kind.as_str()) {
            Some("string" | "text_unmarshaler") | None => |_, _| true,
            Some("int") => fits_int,
            Some("uint") => fits_uint,
            Some(_) => {
                self.save("object", t, ctx);
                return Ok(());
            }
        };
        for (k, v) in entries {
            // Go decodes the element before it converts the key.
            self.value(v, t.elem.unwrap_or(usize::MAX), ctx)?;
            if let Some(kt) = key
                && !key_ok(k, kt.bits)
            {
                self.save(&format!("number {k}"), kt, ctx);
            }
        }
        Ok(())
    }
}

/// A type's own `UnmarshalJSON` (never called with `null`, which every one here takes as a no-op).
fn unmarshal_json(t: &GoType, v: &Value<'_>, ctx: Context<'_>) -> Result<(), String> {
    match t.go.as_str() {
        "time.Time" => match v {
            Value::String(s) => GoTime::parse_rfc3339(s).map(|_| ()),
            _ => Err("Time.UnmarshalJSON: input is not a JSON string".into()),
        },
        // A name, or the integer the type stored before it had names: Go decodes the latter into an
        // `int`, and that type error carries the field it was found in.
        "storagestate.SnapshotKind" | "storagestate.SpotlightStatus" => {
            let value = match v {
                Value::String(_) => return Ok(()),
                Value::Number(lit) if fits_int(lit, 64) => return Ok(()),
                Value::Number(lit) => format!("number {lit}"),
                other => other.kind().to_string(),
            };
            Err(type_error(&value, "int", ctx))
        }
        _ => Ok(()),
    }
}

/// Go's `strconv.ParseInt(lit, 10, 64)` succeeds and the value fits `bits`.
fn fits_int(lit: &str, bits: u32) -> bool {
    lit.parse::<i64>().is_ok_and(|n| bits >= 64 || (n >> (bits - 1)) == 0 || (n >> (bits - 1)) == -1)
}

/// Go's `strconv.ParseUint(lit, 10, 64)` succeeds and the value fits `bits`.
fn fits_uint(lit: &str, bits: u32) -> bool {
    !lit.starts_with('+') && lit.parse::<u64>().is_ok_and(|n| bits >= 64 || n >> bits == 0)
}

/// Go's `strconv.ParseFloat(lit, bits)` succeeds: it fails only past the type's range.
fn fits_float(lit: &str, bits: u32) -> bool {
    if bits == 32 { lit.parse::<f32>().is_ok_and(f32::is_finite) } else { lit.parse::<f64>().is_ok_and(f64::is_finite) }
}

#[cfg(test)]
mod tests;

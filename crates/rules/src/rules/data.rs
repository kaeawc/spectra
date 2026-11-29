//! The rule data model YAML rules see (Go's `SnapshotActivation` values): what CEL evaluates and
//! templates render. Each value keeps the Go type it had in the projection, because Go's `fmt`
//! names it in bad-verb output (`%!s(int=5)`, `%!s(int64=5)`).

use std::collections::BTreeMap;

use super::gofmt::format_g;

/// One projected value.
#[derive(Clone, Debug, PartialEq)]
pub enum Data {
    /// Go's nil (`gc` and `classes` when not collected, a missing key under `missingkey=zero`).
    Null,
    Bool(bool),
    /// Go `int`.
    Int(i64),
    /// Go `int64`.
    Int64(i64),
    /// Go `uint64`.
    Uint(u64),
    /// Go `float64`.
    Double(f64),
    String(String),
    /// A Go slice; `elem` is its element type name (`string`, `int`, `interface {}`).
    List(Vec<Data>, &'static str),
    /// A Go `map[string]...`; `elem` is its value type name.
    Map(BTreeMap<String, Data>, &'static str),
    /// A raw Go struct the projection passes through unmapped (orchestrator decision 4:
    /// `network`, `storage`, `power`, the brew/runtime toolchains, app login items). CEL cannot
    /// convert it (any use is an error, as in cel-go), and templates cannot look inside it: Go's
    /// field-name access (`.network.VPNActive`) is a documented gap.
    Opaque(&'static str),
}

impl Data {
    pub fn str(s: &str) -> Data {
        Data::String(s.to_string())
    }

    pub fn strings(items: &[String]) -> Data {
        Data::List(items.iter().map(|s| Data::str(s)).collect(), "string")
    }

    pub fn string_map(m: &BTreeMap<String, String>) -> Data {
        Data::Map(m.iter().map(|(k, v)| (k.clone(), Data::str(v))).collect(), "string")
    }

    /// Go's type name, as `%T` and bad-verb output print it.
    pub fn go_type(&self) -> String {
        match self {
            Data::Null => "<nil>".into(),
            Data::Bool(_) => "bool".into(),
            Data::Int(_) => "int".into(),
            Data::Int64(_) => "int64".into(),
            Data::Uint(_) => "uint64".into(),
            Data::Double(_) => "float64".into(),
            Data::String(_) => "string".into(),
            Data::List(_, elem) => format!("[]{elem}"),
            Data::Map(_, elem) => format!("map[string]{elem}"),
            Data::Opaque(name) => (*name).into(),
        }
    }

    /// Go's `fmt` `%v`. `None` for a raw struct, which this port cannot print.
    pub fn go_v(&self) -> Option<String> {
        Some(match self {
            Data::Null => "<nil>".into(),
            Data::Bool(b) => b.to_string(),
            Data::Int(n) | Data::Int64(n) => n.to_string(),
            Data::Uint(n) => n.to_string(),
            Data::Double(f) => format_g(*f),
            Data::String(s) => s.clone(),
            Data::List(items, _) => {
                let parts: Option<Vec<String>> = items.iter().map(Data::go_v).collect();
                format!("[{}]", parts?.join(" "))
            }
            Data::Map(m, _) => {
                let parts: Option<Vec<String>> = m.iter().map(|(k, v)| v.go_v().map(|v| format!("{k}:{v}"))).collect();
                format!("map[{}]", parts?.join(" "))
            }
            Data::Opaque(_) => return None,
        })
    }

    /// text/template's `isTrue`: the zero value of its type is false.
    pub fn truthy(&self) -> bool {
        match self {
            Data::Null => false,
            Data::Bool(b) => *b,
            Data::Int(n) | Data::Int64(n) => *n != 0,
            Data::Uint(n) => *n != 0,
            Data::Double(f) => *f != 0.0,
            Data::String(s) => !s.is_empty(),
            Data::List(items, _) => !items.is_empty(),
            Data::Map(m, _) => !m.is_empty(),
            // A struct is always true.
            Data::Opaque(_) => true,
        }
    }
}

//! Go's `json.Unmarshal` into the agent's answers, with its error texts: the scanner's syntax
//! errors, then the first `UnmarshalTypeError` (naming the innermost struct, the key path and the
//! Go type). Keys match a field exactly or case-insensitively, unknown keys are skipped, `null`
//! leaves a field as it was, and an `any` value keeps whatever JSON came, numbers as `float64`.

use spectra_macos::gojsondecode::{self, Value, child_path, match_field};

use super::client::{
    AgentCounter, AgentProbes, MBean, MBeanAttribute, MBeanAttributeValue, MBeanInvocation, MBeanOperation, MBeanParameter, MBeansResult,
    RuntimeProbe, ThreadsProbe, WorkflowProbe,
};

/// Go's `reflect.Type.String()` of `AgentProbes.Runtime` and `.Threads`, anonymous structs.
const RUNTIME_TYPE: &str = "struct { AvailableProcessors int \"json:\\\"available_processors\\\"\"; FreeMemory int64 \"json:\\\"free_memory\\\"\"; TotalMemory int64 \"json:\\\"total_memory\\\"\"; MaxMemory int64 \"json:\\\"max_memory\\\"\" }";
const THREADS_TYPE: &str = "struct { Live int \"json:\\\"live\\\"\" }";

/// Where a value sits: the innermost struct's name ("" for an anonymous one) and the key path.
#[derive(Clone, Copy)]
struct At<'a> {
    strukt: &'a str,
    path: &'a str,
}

const TOP: At<'static> = At { strukt: "", path: "" };

#[derive(Default)]
struct D {
    first_error: Option<String>,
}

impl D {
    /// Go's `UnmarshalTypeError.Error()`.
    fn type_error(&mut self, value: &str, at: At<'_>, go_type: &str) {
        if self.first_error.is_some() {
            return;
        }
        self.first_error = Some(if at.strukt.is_empty() && at.path.is_empty() {
            format!("json: cannot unmarshal {value} into Go value of type {go_type}")
        } else {
            format!("json: cannot unmarshal {value} into Go struct field {}.{} of type {go_type}", at.strukt, at.path)
        });
    }

    fn string(&mut self, v: &Value<'_>, at: At<'_>, dst: &mut String) {
        match v {
            Value::String(s) => dst.clone_from(s),
            Value::Null => {}
            other => self.type_error(other.kind(), at, "string"),
        }
    }

    fn bool(&mut self, v: &Value<'_>, at: At<'_>, dst: &mut bool) {
        match v {
            Value::Bool(b) => *dst = *b,
            Value::Null => {}
            other => self.type_error(other.kind(), at, "bool"),
        }
    }

    fn int(&mut self, v: &Value<'_>, at: At<'_>, go_type: &str, dst: &mut i64) {
        match v {
            Value::Number(n) => match spectra_host::goerr::parse_int(n) {
                Ok(i) => *dst = i,
                Err(_) => self.type_error(&format!("number {n}"), at, go_type),
            },
            Value::Null => {}
            other => self.type_error(other.kind(), at, go_type),
        }
    }

    /// An `any` field: `null` is nil, numbers are `float64`.
    fn any(&mut self, v: &Value<'_>, at: At<'_>, dst: &mut Option<serde_json::Value>) {
        *dst = self.any_value(v, at);
    }

    fn any_value(&mut self, v: &Value<'_>, at: At<'_>) -> Option<serde_json::Value> {
        Some(match v {
            Value::Null => return None,
            Value::Bool(b) => serde_json::Value::Bool(*b),
            Value::Number(n) => match spectra_host::goerr::parse_float(n) {
                Ok(f) => serde_json::Number::from_f64(f).map_or(serde_json::Value::Null, serde_json::Value::Number),
                Err(_) => {
                    self.type_error(&format!("number {n}"), at, "float64");
                    serde_json::Value::Null
                }
            },
            Value::String(s) => serde_json::Value::String(s.to_string()),
            Value::Array(items) => {
                serde_json::Value::Array(items.iter().map(|i| self.any_value(i, at).unwrap_or(serde_json::Value::Null)).collect())
            }
            Value::Object(kv) => {
                let mut m = serde_json::Map::new();
                for (k, val) in kv {
                    m.insert(k.clone(), self.any_value(val, at).unwrap_or(serde_json::Value::Null));
                }
                serde_json::Value::Object(m)
            }
        })
    }

    /// A slice of structs: elements decode into the existing slice (Go keeps what a `null` or a
    /// shorter object leaves), cut to the array's length; `null` clears it.
    fn slice<T: Default>(
        &mut self,
        v: &Value<'_>,
        at: At<'_>,
        go_type: &str,
        dst: &mut Option<Vec<T>>,
        mut elem: impl FnMut(&mut D, &Value<'_>, &mut T),
    ) {
        match v {
            Value::Array(items) => {
                let out = dst.get_or_insert_with(Vec::new);
                for (i, item) in items.iter().enumerate() {
                    if i >= out.len() {
                        out.push(T::default());
                    }
                    elem(self, item, &mut out[i]);
                }
                out.truncate(items.len());
            }
            Value::Null => *dst = None,
            other => self.type_error(other.kind(), at, go_type),
        }
    }

    /// The key/value pairs of a struct's object, or `None` (with the type error) for anything
    /// else; `null` is an empty struct.
    fn object<'v, 'a>(&mut self, v: &'v Value<'a>, at: At<'_>, go_type: &str) -> &'v [(String, Value<'a>)] {
        match v {
            Value::Object(kv) => kv,
            Value::Null => &[],
            other => {
                self.type_error(other.kind(), at, go_type);
                &[]
            }
        }
    }
}

/// Go's `json.Unmarshal` of `data` through `decode`, with the agent client's error prefix.
fn finish<T: Send>(data: &[u8], decode: impl FnOnce(&mut D, &Value<'_>, At<'_>) -> T + Send) -> Result<T, String> {
    gojsondecode::decode(data, |v| {
        let mut d = D::default();
        let out = decode(&mut d, &v, TOP);
        match d.first_error {
            Some(e) => Err(e),
            None => Ok(out),
        }
    })
    .map_err(|e| format!("decode agent response: {e}"))
}

const MBEANS_RESULT_FIELDS: &[&str] = &["mbeans"];
const MBEAN_FIELDS: &[&str] = &["name", "class", "attributes", "operations"];
const ATTRIBUTE_FIELDS: &[&str] = &["name", "type", "readable", "writable"];
const OPERATION_FIELDS: &[&str] = &["name", "return_type", "impact", "parameters"];
const PARAMETER_FIELDS: &[&str] = &["name", "type"];
const PROBES_FIELDS: &[&str] = &["runtime", "threads", "counters", "workflows"];
const RUNTIME_FIELDS: &[&str] = &["available_processors", "free_memory", "total_memory", "max_memory"];
const COUNTER_FIELDS: &[&str] = &["name", "mbean", "attribute", "type", "value", "error"];
const WORKFLOW_FIELDS: &[&str] = &["name", "counters", "error"];
const VALUE_FIELDS: &[&str] = &["mbean", "attribute", "type", "value", "error"];
const INVOCATION_FIELDS: &[&str] = &["mbean", "operation", "type", "value", "error"];

/// `GET /mbeans` into Go's `MBeansResult`.
pub fn mbeans(data: &[u8]) -> Result<MBeansResult, String> {
    finish(data, |d, v, at| {
        let mut out = MBeansResult::default();
        for (k, val) in d.object(v, at, "jvm.MBeansResult") {
            if match_field(k, MBEANS_RESULT_FIELDS).is_some() {
                let at = At { strukt: "MBeansResult", path: "mbeans" };
                d.slice(val, at, "[]jvm.MBean", &mut out.mbeans, |d, item, m| mbean(d, item, "mbeans", m));
            }
        }
        out
    })
}

fn mbean(d: &mut D, v: &Value<'_>, parent: &str, m: &mut MBean) {
    let at = At { strukt: "MBeansResult", path: parent };
    for (k, val) in d.object(v, at, "jvm.MBean") {
        let Some(name) = match_field(k, MBEAN_FIELDS) else { continue };
        let path = child_path(parent, name);
        let at = At { strukt: "MBean", path: &path };
        match name {
            "name" => d.string(val, at, &mut m.name),
            "class" => d.string(val, at, &mut m.class),
            "attributes" => d.slice(val, at, "[]jvm.MBeanAttribute", &mut m.attributes, |d, item, a| attribute(d, item, &path, a)),
            _ => d.slice(val, at, "[]jvm.MBeanOperation", &mut m.operations, |d, item, o| operation(d, item, &path, o)),
        }
    }
}

fn attribute(d: &mut D, v: &Value<'_>, parent: &str, a: &mut MBeanAttribute) {
    for (k, val) in d.object(v, At { strukt: "MBean", path: parent }, "jvm.MBeanAttribute") {
        let Some(name) = match_field(k, ATTRIBUTE_FIELDS) else { continue };
        let path = child_path(parent, name);
        let at = At { strukt: "MBeanAttribute", path: &path };
        match name {
            "name" => d.string(val, at, &mut a.name),
            "type" => d.string(val, at, &mut a.attr_type),
            "readable" => d.bool(val, at, &mut a.readable),
            _ => d.bool(val, at, &mut a.writable),
        }
    }
}

fn operation(d: &mut D, v: &Value<'_>, parent: &str, o: &mut MBeanOperation) {
    for (k, val) in d.object(v, At { strukt: "MBean", path: parent }, "jvm.MBeanOperation") {
        let Some(name) = match_field(k, OPERATION_FIELDS) else { continue };
        let path = child_path(parent, name);
        let at = At { strukt: "MBeanOperation", path: &path };
        match name {
            "name" => d.string(val, at, &mut o.name),
            "return_type" => d.string(val, at, &mut o.return_type),
            "impact" => d.int(val, at, "int", &mut o.impact),
            _ => d.slice(val, at, "[]jvm.MBeanParameter", &mut o.parameters, |d, item, p| parameter(d, item, &path, p)),
        }
    }
}

fn parameter(d: &mut D, v: &Value<'_>, parent: &str, p: &mut MBeanParameter) {
    for (k, val) in d.object(v, At { strukt: "MBeanOperation", path: parent }, "jvm.MBeanParameter") {
        let Some(name) = match_field(k, PARAMETER_FIELDS) else { continue };
        let path = child_path(parent, name);
        let at = At { strukt: "MBeanParameter", path: &path };
        match name {
            "name" => d.string(val, at, &mut p.name),
            _ => d.string(val, at, &mut p.param_type),
        }
    }
}

/// `GET /probes` into Go's `AgentProbes`.
pub fn probes(data: &[u8]) -> Result<AgentProbes, String> {
    finish(data, |d, v, at| {
        let mut out = AgentProbes::default();
        for (k, val) in d.object(v, at, "jvm.AgentProbes") {
            let Some(name) = match_field(k, PROBES_FIELDS) else { continue };
            let at = At { strukt: "AgentProbes", path: name };
            match name {
                "runtime" => runtime(d, val, at, &mut out.runtime),
                "threads" => threads(d, val, at, &mut out.threads),
                "counters" => {
                    d.slice(val, at, "[]jvm.AgentCounter", &mut out.counters, |d, item, c| counter(d, item, "AgentProbes", "counters", c))
                }
                _ => d.slice(val, at, "[]jvm.WorkflowProbe", &mut out.workflows, |d, item, w| workflow(d, item, "workflows", w)),
            }
        }
        out
    })
}

fn runtime(d: &mut D, v: &Value<'_>, at: At<'_>, r: &mut RuntimeProbe) {
    for (k, val) in d.object(v, at, RUNTIME_TYPE) {
        let Some(name) = match_field(k, RUNTIME_FIELDS) else { continue };
        let path = child_path(at.path, name);
        let f = At { strukt: "", path: &path };
        match name {
            "available_processors" => d.int(val, f, "int", &mut r.available_processors),
            "free_memory" => d.int(val, f, "int64", &mut r.free_memory),
            "total_memory" => d.int(val, f, "int64", &mut r.total_memory),
            _ => d.int(val, f, "int64", &mut r.max_memory),
        }
    }
}

fn threads(d: &mut D, v: &Value<'_>, at: At<'_>, t: &mut ThreadsProbe) {
    for (k, val) in d.object(v, at, THREADS_TYPE) {
        if match_field(k, &["live"]).is_some() {
            let path = child_path(at.path, "live");
            d.int(val, At { strukt: "", path: &path }, "int", &mut t.live);
        }
    }
}

/// An `AgentCounter` element of a slice at `parent` inside struct `outer`.
fn counter(d: &mut D, v: &Value<'_>, outer: &str, parent: &str, c: &mut AgentCounter) {
    for (k, val) in d.object(v, At { strukt: outer, path: parent }, "jvm.AgentCounter") {
        let Some(name) = match_field(k, COUNTER_FIELDS) else { continue };
        let path = child_path(parent, name);
        let at = At { strukt: "AgentCounter", path: &path };
        match name {
            "name" => d.string(val, at, &mut c.name),
            "mbean" => d.string(val, at, &mut c.mbean),
            "attribute" => d.string(val, at, &mut c.attribute),
            "type" => d.string(val, at, &mut c.value_type),
            "value" => d.any(val, at, &mut c.value),
            _ => d.string(val, at, &mut c.error),
        }
    }
}

fn workflow(d: &mut D, v: &Value<'_>, parent: &str, w: &mut WorkflowProbe) {
    for (k, val) in d.object(v, At { strukt: "AgentProbes", path: parent }, "jvm.WorkflowProbe") {
        let Some(name) = match_field(k, WORKFLOW_FIELDS) else { continue };
        let path = child_path(parent, name);
        let at = At { strukt: "WorkflowProbe", path: &path };
        match name {
            "name" => d.string(val, at, &mut w.name),
            "counters" => d.slice(val, at, "[]jvm.AgentCounter", &mut w.counters, |d, item, c| counter(d, item, "WorkflowProbe", &path, c)),
            _ => d.string(val, at, &mut w.error),
        }
    }
}

/// `GET /mbean-attribute` into Go's `MBeanAttributeValue`.
pub fn attribute_value(data: &[u8]) -> Result<MBeanAttributeValue, String> {
    finish(data, |d, v, at| {
        let mut out = MBeanAttributeValue::default();
        for (k, val) in d.object(v, at, "jvm.MBeanAttributeValue") {
            let Some(name) = match_field(k, VALUE_FIELDS) else { continue };
            let at = At { strukt: "MBeanAttributeValue", path: name };
            match name {
                "mbean" => d.string(val, at, &mut out.mbean),
                "attribute" => d.string(val, at, &mut out.attribute),
                "type" => d.string(val, at, &mut out.value_type),
                "value" => d.any(val, at, &mut out.value),
                _ => d.string(val, at, &mut out.error),
            }
        }
        out
    })
}

/// `POST /mbean-operation` into Go's `MBeanInvocation`.
pub fn invocation(data: &[u8]) -> Result<MBeanInvocation, String> {
    finish(data, |d, v, at| {
        let mut out = MBeanInvocation::default();
        for (k, val) in d.object(v, at, "jvm.MBeanInvocation") {
            let Some(name) = match_field(k, INVOCATION_FIELDS) else { continue };
            let at = At { strukt: "MBeanInvocation", path: name };
            match name {
                "mbean" => d.string(val, at, &mut out.mbean),
                "operation" => d.string(val, at, &mut out.operation),
                "type" => d.string(val, at, &mut out.value_type),
                "value" => d.any(val, at, &mut out.value),
                _ => d.string(val, at, &mut out.error),
            }
        }
        out
    })
}

#[cfg(test)]
mod tests;

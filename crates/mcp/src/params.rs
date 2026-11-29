//! The typed request params of the methods go-sdk serves for Spectra's resources, prompts,
//! completions and subscriptions, decoded as the SDK's JSON decoder does: keys match a field
//! exactly, the last duplicate wins, `null` leaves a field alone, and the first value of the
//! wrong type is the error, worded with the part of the document from that value on and the
//! chain of Go types it sits in (`Go struct field mcp.GetPromptParamsmap[string]string.arguments.pid`).
//!
//! A field whose type unmarshals itself (a completion's `ref`) decodes its own sub-document; what
//! it reports counts like any other error, the first one in the document being the one told.

use std::collections::{BTreeMap, HashMap};

use serde_json::value::RawValue;

use crate::wire::{CODE_INVALID_PARAMS, RpcError, kind, quote, quote_prefix};

/// A field's Go type.
#[derive(Clone, Copy)]
pub enum Ty {
    /// `string`
    Str,
    /// `bool`
    Bool,
    /// `[]string`
    StrList,
    /// `map[string]string`
    StrMap,
    /// `mcp.Meta`, a `map[string]any`
    Meta,
    /// A type whose values are not inspected.
    Any,
    /// A struct (or a pointer to one).
    Obj(&'static Obj),
    /// `*mcp.CompleteReference`
    Ref,
}

/// A Go struct: its type name and the fields it decodes.
pub struct Obj {
    pub go: &'static str,
    pub fields: &'static [(&'static str, Ty)],
}

/// A decoded value.
#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Str(String),
    Bool(bool),
    List(Vec<String>),
    Map(BTreeMap<String, String>),
    Obj(Fields),
    Ref(Reference),
}

/// `mcp.CompleteReference`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reference {
    pub kind: String,
    pub name: String,
    pub uri: String,
}

/// The fields a decode set, by their JSON keys.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Fields(HashMap<&'static str, Val>);

impl Fields {
    /// A string field, `""` when unset.
    pub fn str(&self, key: &str) -> &str {
        match self.0.get(key) {
            Some(Val::Str(s)) => s,
            _ => "",
        }
    }

    pub fn bool(&self, key: &str) -> bool {
        matches!(self.0.get(key), Some(Val::Bool(true)))
    }

    pub fn list(&self, key: &str) -> &[String] {
        match self.0.get(key) {
            Some(Val::List(l)) => l,
            _ => &[],
        }
    }

    pub fn map(&self, key: &str) -> Option<&BTreeMap<String, String>> {
        match self.0.get(key) {
            Some(Val::Map(m)) => Some(m),
            _ => None,
        }
    }

    pub fn obj(&self, key: &str) -> Option<&Fields> {
        match self.0.get(key) {
            Some(Val::Obj(o)) => Some(o),
            _ => None,
        }
    }

    pub fn reference(&self, key: &str) -> Option<&Reference> {
        match self.0.get(key) {
            Some(Val::Ref(r)) => Some(r),
            _ => None,
        }
    }

    /// Whether a non-null value was set.
    pub fn has(&self, key: &str) -> bool {
        self.0.contains_key(key)
    }
}

pub const META: (&str, Ty) = ("_meta", Ty::Meta);
const INPUT_RESPONSES: (&str, Ty) = ("inputResponses", Ty::Any);
const REQUEST_STATE: (&str, Ty) = ("requestState", Ty::Str);

/// `mcp.ListResourcesParams` and its siblings: a page cursor.
pub const LIST: &[(&str, Ty)] = &[META, ("cursor", Ty::Str)];
/// `mcp.ReadResourceParams`.
pub const READ: &[(&str, Ty)] = &[META, ("uri", Ty::Str), INPUT_RESPONSES, REQUEST_STATE];
/// `mcp.SubscribeParams` and `mcp.UnsubscribeParams`.
pub const SUBSCRIBE: &[(&str, Ty)] = &[META, ("uri", Ty::Str)];
/// `mcp.GetPromptParams`.
pub const GET_PROMPT: &[(&str, Ty)] = &[META, ("arguments", Ty::StrMap), ("name", Ty::Str), INPUT_RESPONSES, REQUEST_STATE];

static ARGUMENT: Obj = Obj { go: "mcp.CompleteParamsArgument", fields: &[("name", Ty::Str), ("value", Ty::Str)] };
static CONTEXT: Obj = Obj { go: "mcp.CompleteContext", fields: &[("arguments", Ty::StrMap)] };
static NOTIFICATIONS: Obj = Obj {
    go: "mcp.NotificationSubscriptions",
    fields: &[
        ("toolsListChanged", Ty::Bool),
        ("promptsListChanged", Ty::Bool),
        ("resourcesListChanged", Ty::Bool),
        ("resourceSubscriptions", Ty::StrList),
    ],
};
/// `mcp.CompleteParams`.
pub const COMPLETE: &[(&str, Ty)] = &[META, ("argument", Ty::Obj(&ARGUMENT)), ("context", Ty::Obj(&CONTEXT)), ("ref", Ty::Ref)];
/// `mcp.SubscriptionsListenParams`.
pub const LISTEN: &[(&str, Ty)] = &[META, ("notifications", Ty::Obj(&NOTIFICATIONS))];

static WIRE_REFERENCE: Obj = Obj { go: "mcp.wireCompleteReference", fields: &[("type", Ty::Str), ("name", Ty::Str), ("uri", Ty::Str)] };

/// Why a decode stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Fail {
    /// An `UnmarshalTypeError`: the value text (already quoted), the struct and field it names
    /// (either may be empty, for a value that is not in a struct field) and the Go type.
    Type { value: String, strukt: String, field: String, go: String },
    /// An error a field's own `UnmarshalJSON` returned.
    Plain(String),
}

impl Fail {
    fn text(&self) -> String {
        match self {
            Fail::Type { value, strukt, field, go } if strukt.is_empty() || field.is_empty() => {
                format!("json: cannot unmarshal {value} into Go value of type {go}")
            }
            Fail::Type { value, strukt, field, go } => {
                format!("json: cannot unmarshal {value} into Go struct field {strukt}.{field} of type {go}")
            }
            Fail::Plain(s) => s.clone(),
        }
    }
}

/// The members of a JSON object in document order, duplicates kept, each value a slice of `raw`.
fn entries(raw: &str) -> Vec<(String, &str)> {
    struct Visit;
    impl<'de> serde::de::Visitor<'de> for Visit {
        type Value = Vec<(String, &'de RawValue)>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(e) = map.next_entry::<String, &'de RawValue>()? {
                out.push(e);
            }
            Ok(out)
        }
    }
    let mut de = serde_json::Deserializer::from_str(raw);
    serde::Deserializer::deserialize_map(&mut de, Visit).map(|v| v.into_iter().map(|(k, r)| (k, r.get())).collect()).unwrap_or_default()
}

fn join(path: &str, key: &str) -> String {
    match (path.is_empty(), key.is_empty()) {
        (true, _) => key.to_string(),
        (_, true) => path.to_string(),
        _ => format!("{path}.{key}"),
    }
}

struct Walk<'a> {
    /// The document being decoded; a value's text runs from its start to the end of it.
    doc: &'a str,
    /// The first type error, which a decode reports once it has gone through the document.
    saved: Option<Fail>,
}

impl<'a> Walk<'a> {
    fn offset(&self, value: &str) -> usize {
        (value.as_ptr() as usize).saturating_sub(self.doc.as_ptr() as usize)
    }

    fn mismatch(&mut self, value: &str, strukt: &str, field: &str, go: &str) {
        let at = self.offset(value).min(self.doc.len());
        let fail =
            Fail::Type { value: quote_prefix(&self.doc[at..]), strukt: strukt.to_string(), field: field.to_string(), go: go.to_string() };
        self.saved.get_or_insert(fail);
    }

    /// Decodes the object `text` into `schema`'s fields.
    fn object(&mut self, text: &'a str, schema: &Obj, fields: &[(&'static str, Ty)], chain: &str, path: &str) -> Fields {
        let chain = format!("{chain}{}", schema.go);
        let mut out = Fields::default();
        for (key, value) in entries(text) {
            let Some(&(name, ty)) = fields.iter().find(|(n, _)| *n == key) else { continue };
            self.field(&mut out, name, ty, value, &chain, &join(path, name));
        }
        out
    }

    fn field(&mut self, out: &mut Fields, name: &'static str, ty: Ty, value: &'a str, chain: &str, path: &str) {
        let k = kind(value);
        if k == "null" {
            // A null slice, map or pointer is nil; a null string, bool or struct leaves the field as it was.
            if matches!(ty, Ty::StrList | Ty::StrMap | Ty::Ref | Ty::Obj(_)) {
                out.0.remove(name);
            }
            return;
        }
        match ty {
            Ty::Any => {
                out.0.insert(name, Val::Bool(false));
            }
            Ty::Meta => {
                if k != "object" {
                    self.mismatch(value, chain, path, "map[string]interface {}");
                }
            }
            Ty::Str => match (k, serde_json::from_str::<String>(value)) {
                ("string", Ok(s)) => {
                    out.0.insert(name, Val::Str(s));
                }
                _ => self.mismatch(value, chain, path, "string"),
            },
            Ty::Bool => match value {
                "true" | "false" => {
                    out.0.insert(name, Val::Bool(value == "true"));
                }
                _ => self.mismatch(value, chain, path, "bool"),
            },
            Ty::StrList => self.string_list(out, name, value, chain, path),
            Ty::StrMap => self.string_map(out, name, value, chain, path),
            Ty::Obj(schema) => {
                if k == "object" {
                    let inner = self.object(value, schema, schema.fields, chain, path);
                    out.0.insert(name, Val::Obj(inner));
                } else {
                    self.mismatch(value, chain, path, schema.go);
                }
            }
            Ty::Ref => match reference(value) {
                Ok(r) => {
                    out.0.insert(name, Val::Ref(r));
                }
                Err(f) => {
                    self.saved.get_or_insert(wrap(f, chain, path));
                }
            },
        }
    }

    /// A `[]string`: each element must be a string; one that is not names its index.
    fn string_list(&mut self, out: &mut Fields, name: &'static str, value: &'a str, chain: &str, path: &str) {
        if kind(value) != "array" {
            return self.mismatch(value, chain, path, "[]string");
        }
        let items: Vec<&RawValue> = serde_json::from_str(value).unwrap_or_default();
        let mut list = Vec::new();
        let chain = format!("{chain}[]string");
        for (i, item) in items.into_iter().enumerate() {
            match (kind(item.get()), serde_json::from_str::<String>(item.get())) {
                ("string", Ok(s)) => list.push(s),
                ("null", _) => list.push(String::new()),
                _ => self.mismatch(item.get(), &chain, &join(path, &i.to_string()), "string"),
            }
        }
        out.0.insert(name, Val::List(list));
    }

    /// A `map[string]string`: each value must be a string; the last of a repeated key wins.
    fn string_map(&mut self, out: &mut Fields, name: &'static str, value: &'a str, chain: &str, path: &str) {
        if kind(value) != "object" {
            return self.mismatch(value, chain, path, "map[string]string");
        }
        let chain = format!("{chain}map[string]string");
        let mut map = BTreeMap::new();
        for (key, item) in entries(value) {
            match (kind(item), serde_json::from_str::<String>(item)) {
                ("string", Ok(s)) => {
                    map.insert(key, s);
                }
                ("null", _) => {
                    map.insert(key, String::new());
                }
                _ => self.mismatch(item, &chain, &join(path, &key), "string"),
            }
        }
        out.0.insert(name, Val::Map(map));
    }
}

/// An error from a sub-document's own decode, placed in its outer struct and field.
fn wrap(f: Fail, chain: &str, path: &str) -> Fail {
    match f {
        Fail::Type { value, strukt, field, go } => Fail::Type { value, strukt: format!("{chain}{strukt}"), field: join(path, &field), go },
        plain @ Fail::Plain(_) => plain,
    }
}

/// `mcp.CompleteReference.UnmarshalJSON`.
fn reference(text: &str) -> Result<Reference, Fail> {
    let schema = &WIRE_REFERENCE;
    let mut w = Walk { doc: text, saved: None };
    let fields = if kind(text) == "object" {
        w.object(text, schema, schema.fields, "", "")
    } else {
        w.mismatch(text, "", "", schema.go);
        Fields::default()
    };
    if let Some(f) = w.saved {
        return Err(f);
    }
    let r = Reference { kind: fields.str("type").to_string(), name: fields.str("name").to_string(), uri: fields.str("uri").to_string() };
    match r.kind.as_str() {
        "ref/prompt" if !r.uri.is_empty() => Err(Fail::Plain(format!("reference of type {} must not have a URI set", quote(&r.kind)))),
        "ref/resource" if !r.name.is_empty() => Err(Fail::Plain(format!("reference of type {} must not have a Name set", quote(&r.kind)))),
        "ref/prompt" | "ref/resource" => Ok(r),
        other => Err(Fail::Plain(format!("unrecognized content type {}", quote(other)))),
    }
}

/// Go's `unmarshalParams` for a method whose params are an object (a non-object never gets
/// here): the typed fields of `fields`, or the SDK's `-32602` error.
pub fn decode(method: &str, go_type: &str, raw: &str, fields: &'static [(&'static str, Ty)]) -> Result<Fields, RpcError> {
    let schema = Obj { go: "", fields };
    let mut w = Walk { doc: raw, saved: None };
    let root = format!("mcp.{go_type}");
    let decoded = w.object(raw, &schema, fields, &root, "");
    let Some(fail) = w.saved.take() else { return Ok(decoded) };
    Err(RpcError::new(
        CODE_INVALID_PARAMS,
        format!("handling '{method}': invalid params: unmarshaling {} into a *mcp.{go_type}: {}", quote(raw), fail.text()),
    ))
}

/// The cursor of a list request: absent and empty both mean the first page.
pub fn cursor(fields: &Fields) -> &str {
    fields.str("cursor")
}

/// Go's `decodeCursor`: the `LastUID` of a page token, the base64 of a gob-encoded
/// `pageToken{LastUID string}`. Only what the SDK's encoder writes is accepted.
pub fn decode_cursor(cursor: &str) -> Option<String> {
    const HEADER: [u8; 35] = [
        0x22, 0x7f, 0x03, 0x01, 0x01, 0x09, 0x70, 0x61, 0x67, 0x65, 0x54, 0x6f, 0x6b, 0x65, 0x6e, 0x01, 0xff, 0x80, 0x00, 0x01, 0x01, 0x01,
        0x07, 0x4c, 0x61, 0x73, 0x74, 0x55, 0x49, 0x44, 0x01, 0x0c, 0x00, 0x00, 0x00,
    ];
    let bytes = base64_url_decode(cursor)?;
    let rest = bytes.strip_prefix(&HEADER[..])?;
    let (len, body) = gob_uint(rest)?;
    if usize::try_from(len).ok()? != body.len() {
        return None;
    }
    let body = body.strip_prefix(&[0xff, 0x80][..])?;
    if body == [0x00] {
        return Some(String::new());
    }
    let body = body.strip_prefix(&[0x01][..])?;
    let (n, text) = gob_uint(body)?;
    let text = text.strip_suffix(&[0x00][..])?;
    if usize::try_from(n).ok()? != text.len() {
        return None;
    }
    String::from_utf8(text.to_vec()).ok()
}

/// A gob unsigned integer and what follows it.
fn gob_uint(b: &[u8]) -> Option<(u64, &[u8])> {
    let (&first, rest) = b.split_first()?;
    if first < 0x80 {
        return Some((u64::from(first), rest));
    }
    let n = usize::from(first.wrapping_neg());
    if n == 0 || n > 8 || rest.len() < n {
        return None;
    }
    let value = rest[..n].iter().fold(0u64, |acc, &c| (acc << 8) | u64::from(c));
    Some((value, &rest[n..]))
}

/// `base64.URLEncoding.DecodeString`: padded, with `-` and `_`; newlines are skipped.
fn base64_url_decode(s: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = s.bytes().filter(|b| !matches!(b, b'\n' | b'\r')).collect();
    if !clean.len().is_multiple_of(4) {
        return None;
    }
    let value = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    let chunks = clean.len() / 4;
    for (i, chunk) in clean.chunks(4).enumerate() {
        let pad = chunk.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && i + 1 != chunks) {
            return None;
        }
        let mut acc = 0u32;
        for &c in &chunk[..4 - pad] {
            acc = (acc << 6) | value(c)?;
        }
        acc <<= 6 * pad;
        let bytes = acc.to_be_bytes();
        out.extend_from_slice(&bytes[1..4 - pad]);
    }
    Some(out)
}

/// The SDK's page token for `uid`, for tests: the base64 of a gob-encoded `pageToken`.
#[cfg(test)]
pub fn base64_url_encode_gob(uid: &str) -> String {
    let mut gob = vec![
        0x22, 0x7f, 0x03, 0x01, 0x01, 0x09, 0x70, 0x61, 0x67, 0x65, 0x54, 0x6f, 0x6b, 0x65, 0x6e, 0x01, 0xff, 0x80, 0x00, 0x01, 0x01, 0x01,
        0x07, 0x4c, 0x61, 0x73, 0x74, 0x55, 0x49, 0x44, 0x01, 0x0c, 0x00, 0x00, 0x00,
    ];
    let mut body = vec![0xff, 0x80];
    if uid.is_empty() {
        body.push(0x00);
    } else {
        body.extend([0x01, u8::try_from(uid.len()).expect("short uid")]);
        body.extend(uid.bytes());
        body.push(0x00);
    }
    gob.push(u8::try_from(body.len()).expect("short body"));
    gob.extend(body);
    base64_url_encode(&gob)
}

/// The base64 (`URLEncoding`) of `bytes`, for tests.
#[cfg(test)]
pub fn base64_url_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut acc = 0u32;
        for i in 0..3 {
            acc = (acc << 8) | u32::from(chunk.get(i).copied().unwrap_or(0));
        }
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((acc >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;

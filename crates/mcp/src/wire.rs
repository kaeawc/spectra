//! JSON-RPC 2.0 messages as the MCP Go SDK (`internal/jsonrpc2`) reads and writes them.
//!
//! Decoding follows `jsonrpc2.DecodeMessage`: keys match exactly (the SDK's decoder does not fold
//! case), the version tag must be `"2.0"`, an id is a string or a number (a number is a Go
//! `float64` truncated to `int64`, so `5.0` answers as `5`), and a message with a `method` key
//! is a request. Writing follows `jsonrpc2.EncodeMessage`: `jsonrpc`, `id`, then `result` or
//! `error`, compact, with HTML characters left unescaped.

use std::collections::HashMap;
use std::fmt::Write as _;

use serde::Serialize;
use serde_json::value::RawValue;
use spectra_base::gojson::{GoFormatter, Layout};

/// A request id, as `jsonrpc2.MakeID` coerces it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Id {
    Int(i64),
    Str(String),
}

impl Serialize for Id {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Id::Int(n) => s.serialize_i64(*n),
            Id::Str(v) => s.serialize_str(v),
        }
    }
}

/// One decoded message. Responses from the client are read and ignored: the server sends no
/// requests of its own.
#[derive(Debug)]
pub enum Message {
    Request(Request),
    Response,
}

/// A call (with an id) or a notification (without).
#[derive(Debug)]
pub struct Request {
    pub id: Option<Id>,
    pub method: String,
    /// The `params` value as written; `null` stays `Some("null")`, as Go's `json.RawMessage`.
    pub params: Option<Box<RawValue>>,
}

/// The kind of a JSON value, from its first byte, as Go's decoder names it in type errors.
pub fn kind(raw: &str) -> &'static str {
    match raw.trim_start().as_bytes().first() {
        Some(b'{') => "object",
        Some(b'[') => "array",
        Some(b'"') => "string",
        Some(b't' | b'f') => "bool",
        Some(b'n') => "null",
        _ => "number",
    }
}

/// Go's `%T` for a decoded `any`, for the invalid-id error.
fn go_any_type(raw: &str) -> &'static str {
    match kind(raw) {
        "object" => "map[string]interface {}",
        "array" => "[]interface {}",
        "bool" => "bool",
        "string" => "string",
        _ => "float64",
    }
}

/// `jsonrpc2.DecodeMessage`. Every error ends the session.
pub fn decode_message(raw: &RawValue) -> Result<Message, String> {
    let fields: HashMap<String, Box<RawValue>> = serde_json::from_str(raw.get()).map_err(|_| {
        format!("unmarshaling jsonrpc message: json: cannot unmarshal {} into Go value of type jsonrpc2.wireDecode", kind(raw.get()))
    })?;
    let version = match fields.get("jsonrpc") {
        Some(v) if kind(v.get()) == "null" => String::new(),
        Some(v) => serde_json::from_str::<String>(v.get()).map_err(|e| format!("unmarshaling jsonrpc message: {e}"))?,
        None => String::new(),
    };
    if version != "2.0" {
        return Err(format!("invalid message version tag {}; expected \"2.0\"", quote(&version)));
    }
    let id = match fields.get("id") {
        None => None,
        Some(v) => parse_id(v.get())?,
    };
    if let Some(method) = fields.get("method") {
        let method = if kind(method.get()) == "null" {
            String::new()
        } else {
            serde_json::from_str::<String>(method.get()).map_err(|e| format!("unmarshaling jsonrpc message: {e}"))?
        };
        let params = fields.get("params").cloned();
        return Ok(Message::Request(Request { id, method, params }));
    }
    if id.is_none() {
        return Err("invalid request".to_string());
    }
    Ok(Message::Response)
}

fn parse_id(raw: &str) -> Result<Option<Id>, String> {
    match kind(raw) {
        "null" => Ok(None),
        "string" => serde_json::from_str::<String>(raw).map(|s| Some(Id::Str(s))).map_err(|e| format!("unmarshaling jsonrpc message: {e}")),
        "number" => {
            let f: f64 = raw.trim().parse().map_err(|_| format!("unmarshaling jsonrpc message: invalid number {raw}"))?;
            // Go's int64(float64): truncation toward zero; out-of-range values saturate here.
            #[allow(clippy::cast_possible_truncation)]
            Ok(Some(Id::Int(f as i64)))
        }
        _ => Err(format!("parse error: invalid ID type {}", go_any_type(raw))),
    }
}

/// The messages in one frame: a batch (a JSON array) or a single message.
pub fn split_frame(raw: &RawValue) -> Result<(Vec<Message>, bool), String> {
    if kind(raw.get()) == "array" {
        let items: Vec<Box<RawValue>> = serde_json::from_str(raw.get()).map_err(|e| format!("unmarshaling jsonrpc message: {e}"))?;
        if items.is_empty() {
            return Err("empty batch".to_string());
        }
        let msgs = items.iter().map(|m| decode_message(m)).collect::<Result<Vec<_>, _>>()?;
        return Ok((msgs, true));
    }
    Ok((vec![decode_message(raw)?], false))
}

/// A JSON-RPC error object (`jsonrpc2.WireError`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    /// The error's `data` member as JSON text, when it has one.
    pub data: Option<String>,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> RpcError {
        RpcError { code, message: message.into(), data: None }
    }

    /// An error with `data` (already encoded JSON).
    pub fn with_data(code: i64, message: impl Into<String>, data: String) -> RpcError {
        RpcError { code, message: message.into(), data: Some(data) }
    }
}

pub const CODE_INVALID_REQUEST: i64 = -32600;
pub const CODE_METHOD_NOT_FOUND: i64 = -32601;
pub const CODE_INVALID_PARAMS: i64 = -32602;

#[derive(Serialize)]
struct WireError<'a> {
    code: i64,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Box<RawValue>>,
}

#[derive(Serialize)]
struct WireResult<'a> {
    jsonrpc: &'static str,
    id: &'a Id,
    result: &'a RawValue,
}

#[derive(Serialize)]
struct WireErrorReply<'a> {
    jsonrpc: &'static str,
    id: &'a Id,
    error: WireError<'a>,
}

#[derive(Serialize)]
struct WireNotification<'a> {
    jsonrpc: &'static str,
    method: &'a str,
    params: &'a RawValue,
}

/// Serializes as the SDK's wire encoder does: compact, HTML characters unescaped.
fn encode<T: Serialize>(v: &T) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    let mut ser = serde_json::Serializer::with_formatter(&mut out, GoFormatter::with_escape_html(Layout::Compact, false));
    // Serializing these plain structs into a Vec cannot fail.
    let _ = v.serialize(&mut ser);
    out
}

/// A success reply; `result` is already JSON.
pub fn encode_result(id: &Id, result: &RawValue) -> Vec<u8> {
    encode(&WireResult { jsonrpc: "2.0", id, result })
}

/// An error reply.
pub fn encode_error(id: &Id, err: &RpcError) -> Vec<u8> {
    let data = err.data.as_ref().and_then(|d| RawValue::from_string(d.clone()).ok());
    encode(&WireErrorReply { jsonrpc: "2.0", id, error: WireError { code: err.code, message: &err.message, data } })
}

/// A notification from the server.
pub fn encode_notification(method: &str, params: &RawValue) -> Vec<u8> {
    encode(&WireNotification { jsonrpc: "2.0", method, params })
}

/// A batch of replies, as the SDK writes it with `json.Marshal([]json.RawMessage)`: each reply
/// compacted again with HTML escaping on.
pub fn encode_batch(replies: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![b'['];
    for (i, r) in replies.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        // `<`, `>` and `&` only occur inside strings in valid JSON.
        for &b in r {
            match b {
                b'<' => out.extend_from_slice(b"\\u003c"),
                b'>' => out.extend_from_slice(b"\\u003e"),
                b'&' => out.extend_from_slice(b"\\u0026"),
                _ => out.push(b),
            }
        }
    }
    out.push(b']');
    out
}

/// `s` as a JSON string written by Go's `json.Marshal` (`escape_html`) or the SDK's encoder.
pub fn json_string(s: &str, escape_html: bool) -> String {
    let mut out = Vec::with_capacity(s.len() + 2);
    let mut ser = serde_json::Serializer::with_formatter(&mut out, GoFormatter::with_escape_html(Layout::Compact, escape_html));
    let _ = s.serialize(&mut ser);
    String::from_utf8(out).unwrap_or_default()
}

/// Go's `strconv.Quote(prefix(b))` as the SDK's JSON decoder (segmentio) names the value of a
/// type error: input under 32 bytes whole, else its first 32 bytes and `...`. The cut can fall
/// inside a character, whose bytes then print as `\x` escapes.
pub fn quote_prefix(s: &str) -> String {
    let b = s.as_bytes();
    if b.len() < 32 {
        return quote(s);
    }
    let mut out = String::from("\"");
    let mut rest = &b[..32];
    loop {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                out.push_str(&quote(valid)[1..quote(valid).len() - 1]);
                break;
            }
            Err(e) => {
                let (good, bad) = rest.split_at(e.valid_up_to());
                let good = std::str::from_utf8(good).unwrap_or_default();
                out.push_str(&quote(good)[1..quote(good).len() - 1]);
                let n = e.error_len().unwrap_or(bad.len());
                for byte in &bad[..n] {
                    let _ = write!(out, "\\x{byte:02x}");
                }
                rest = &bad[n..];
            }
        }
    }
    out.push_str("...\"");
    out
}

/// `strconv.QuoteRune` of `n` read as a rune, as `%q` prints an integer (Go's `%q` of an `int64`);
/// a value that is not a Unicode scalar prints U+FFFD.
pub fn quote_rune(n: i64) -> String {
    let c = u32::try_from(n).ok().and_then(char::from_u32).unwrap_or('\u{fffd}');
    let body = match c {
        '\'' => "\\'".to_string(),
        '\\' => "\\\\".to_string(),
        c if is_print(c) => c.to_string(),
        '\x07' => "\\a".to_string(),
        '\x08' => "\\b".to_string(),
        '\x0c' => "\\f".to_string(),
        '\n' => "\\n".to_string(),
        '\r' => "\\r".to_string(),
        '\t' => "\\t".to_string(),
        '\x0b' => "\\v".to_string(),
        c if (c as u32) < 0x20 || c == '\x7f' => format!("\\x{:02x}", c as u32),
        c if (c as u32) < 0x10000 => format!("\\u{:04x}", c as u32),
        c => format!("\\U{:08x}", c as u32),
    };
    format!("'{body}'")
}

/// `strconv.Quote` (Go's `%q` of a string). `unicode.IsPrint` is approximated as in the CLI's
/// flag port: non-ASCII control and space characters and the common format characters are
/// escaped, every other non-ASCII character is printed.
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if is_print(c) => out.push(c),
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x0b' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c == '\x7f' => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c if (c as u32) < 0x10000 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => {
                let _ = write!(out, "\\U{:08x}", c as u32);
            }
        }
    }
    out.push('"');
    out
}

fn is_print(c: char) -> bool {
    if c.is_ascii() {
        return (' '..='~').contains(&c);
    }
    let format_char = matches!(c as u32, 0xad | 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x2064 | 0xfeff | 0xfff9..=0xfffb);
    !c.is_control() && !c.is_whitespace() && !format_char
}

/// Go's `time.Duration.String` for a whole number of nanoseconds (`1s`, `1.5ms`, `1m0s`).
pub fn go_duration(ns: i64) -> String {
    if ns == 0 {
        return "0s".to_string();
    }
    let neg = ns < 0;
    let u = ns.unsigned_abs();
    let mut out = String::new();
    if u < 1_000_000_000 {
        let (unit, div) = match u {
            0..1_000 => ("ns", 1),
            1_000..1_000_000 => ("\u{b5}s", 1_000),
            _ => ("ms", 1_000_000),
        };
        out.push_str(&fraction(u, div));
        out.push_str(unit);
    } else {
        let secs = u / 1_000_000_000;
        let frac = u % 1_000_000_000;
        let (h, m, s) = (secs / 3600, (secs / 60) % 60, secs % 60);
        if h > 0 {
            let _ = write!(out, "{h}h");
        }
        if h > 0 || m > 0 {
            let _ = write!(out, "{m}m");
        }
        out.push_str(&fraction(s * 1_000_000_000 + frac, 1_000_000_000));
        out.push('s');
    }
    if neg { format!("-{out}") } else { out }
}

/// `v / div` with the fraction's trailing zeros trimmed.
fn fraction(v: u64, div: u64) -> String {
    let whole = v / div;
    let rem = v % div;
    if rem == 0 {
        return whole.to_string();
    }
    let width = div.to_string().len() - 1;
    let digits = format!("{rem:0width$}");
    format!("{whole}.{}", digits.trim_end_matches('0'))
}

#[cfg(test)]
mod tests;

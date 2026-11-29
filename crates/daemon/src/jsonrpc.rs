//! Newline-delimited JSON-RPC 2.0 framing (Go's `internal/jsonrpc`), as the MCP stdio transport
//! frames it: each message is one JSON object on its own line, terminated by `\n`. Messages are
//! encoded as Go's `json.Marshal` writes them ([`spectra_base::gojson`]).

use std::io::{self, BufRead};

use serde::Serialize;
use serde::ser::SerializeMap;
use serde_json::value::RawValue;
use spectra_base::gojson;

/// A JSON-RPC error object (Go's `jsonrpc.Error`). `data` is already-encoded JSON, omitted when
/// absent.
#[derive(Clone, Debug)]
pub struct Error {
    pub code: i64,
    pub message: String,
    pub data: Option<Box<RawValue>>,
}

impl Error {
    pub fn new(code: i64, message: impl Into<String>) -> Error {
        Error { code, message: message.into(), data: None }
    }
}

impl Serialize for Error {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(None)?;
        m.serialize_entry("code", &self.code)?;
        m.serialize_entry("message", &self.message)?;
        if let Some(data) = &self.data {
            m.serialize_entry("data", data)?;
        }
        m.end()
    }
}

/// Strips one line's `\r\n` / `\n` ending. Returns `None` for a blank line (Go's `ReadMessage`
/// skips those so stray whitespace from a peer does not end the loop).
pub fn trim_line(line: &[u8]) -> Option<&[u8]> {
    let mut end = line.len();
    while end > 0 && matches!(line[end - 1], b'\r' | b'\n') {
        end -= 1;
    }
    (end > 0).then(|| &line[..end])
}

/// Go's `ReadMessage`: the next non-blank line without its line ending, or `Ok(None)` at the end
/// of the stream. A last line without `\n` is still a message.
pub fn read_message(r: &mut dyn BufRead) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    loop {
        line.clear();
        if r.read_until(b'\n', &mut line)? == 0 {
            return Ok(None);
        }
        if let Some(msg) = trim_line(&line) {
            return Ok(Some(msg.to_vec()));
        }
    }
}

/// The `id` of a response: the request's raw id, or `null` when it had none.
fn id_or_null(id: Option<&RawValue>) -> &RawValue {
    id.unwrap_or(RawValue::NULL)
}

/// A success response line (Go's `successResponse`), with its `\n`. `result` is encoded JSON.
pub fn success_line(id: Option<&RawValue>, result: &RawValue) -> Vec<u8> {
    #[derive(Serialize)]
    struct Success<'a> {
        jsonrpc: &'static str,
        id: &'a RawValue,
        result: &'a RawValue,
    }
    line(&Success { jsonrpc: "2.0", id: id_or_null(id), result })
}

/// An error response line (Go's `errorResponse`), with its `\n`.
pub fn error_line(id: Option<&RawValue>, err: &Error) -> Vec<u8> {
    #[derive(Serialize)]
    struct Failure<'a> {
        jsonrpc: &'static str,
        id: &'a RawValue,
        error: &'a Error,
    }
    line(&Failure { jsonrpc: "2.0", id: id_or_null(id), error: err })
}

/// A notification line (Go's `Notification`), with its `\n`; `params` is omitted when `None`.
pub fn notification_line(method: &str, params: Option<&RawValue>) -> Vec<u8> {
    #[derive(Serialize)]
    struct Notification<'a> {
        jsonrpc: &'static str,
        method: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        params: Option<&'a RawValue>,
    }
    line(&Notification { jsonrpc: "2.0", method, params })
}

fn line<T: Serialize>(msg: &T) -> Vec<u8> {
    // These shapes hold only strings, integers and already-valid JSON, so encoding cannot fail.
    let mut out = gojson::to_vec(msg).unwrap_or_default();
    out.push(b'\n');
    out
}

/// `value` encoded as Go's `json.Marshal` would, as a raw JSON value.
pub fn to_raw<T: Serialize + ?Sized>(value: &T) -> Result<Box<RawValue>, gojson::Error> {
    let bytes = gojson::to_vec(value)?;
    let text = String::from_utf8(bytes).map_err(|e| <gojson::Error as serde::ser::Error>::custom(e.to_string()))?;
    RawValue::from_string(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_skips_blank_lines_and_strips_endings() {
        let mut r = io::Cursor::new(b"\n\r\n{\"a\":1}\r\n\n{\"b\":2}".to_vec());
        assert_eq!(read_message(&mut r).expect("read"), Some(b"{\"a\":1}".to_vec()));
        assert_eq!(read_message(&mut r).expect("read"), Some(b"{\"b\":2}".to_vec()));
        assert_eq!(read_message(&mut r).expect("read"), None);
    }

    #[test]
    fn lines_are_written_as_go_marshals_them() {
        let id = RawValue::from_string("7".into()).expect("id");
        let result = to_raw(&serde_json::json!({"ok": true, "html": "<a&b>"})).expect("raw");
        assert_eq!(
            String::from_utf8(success_line(Some(&id), &result)).expect("utf8"),
            "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"html\":\"\\u003ca\\u0026b\\u003e\",\"ok\":true}}\n"
        );
        assert_eq!(
            String::from_utf8(error_line(None, &Error::new(-32700, "parse error"))).expect("utf8"),
            "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"parse error\"}}\n"
        );
        let data = to_raw(&serde_json::json!({"n": 1})).expect("raw");
        let err = Error { code: -32603, message: "x".into(), data: Some(data) };
        assert_eq!(
            String::from_utf8(error_line(Some(&id), &err)).expect("utf8"),
            "{\"jsonrpc\":\"2.0\",\"id\":7,\"error\":{\"code\":-32603,\"message\":\"x\",\"data\":{\"n\":1}}}\n"
        );
        assert_eq!(String::from_utf8(notification_line("e", None)).expect("utf8"), "{\"jsonrpc\":\"2.0\",\"method\":\"e\"}\n");
    }
}

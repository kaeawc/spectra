//! Tool results (Go's `ToolResult`) and their wire form (the SDK's `CallToolResult`).

use serde::Serialize;
use serde_json::value::RawValue;
use spectra_base::gojson;

/// One content item of a tool result.
#[derive(Clone, Debug)]
pub enum Content {
    /// A text item (`{"type":"text","text":...}`).
    Text(String),
    /// An item already encoded as JSON, written after the text items as is (Go's
    /// `resource_link` items for artifacts, #813).
    Raw(Box<RawValue>),
}

impl PartialEq for Content {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Content::Text(a), Content::Text(b)) => a == b,
            (Content::Raw(a), Content::Raw(b)) => a.get() == b.get(),
            _ => false,
        }
    }
}

/// What a tool handler returns.
#[derive(Clone, Debug, Default)]
pub struct ToolResult {
    pub content: Vec<Content>,
    pub is_error: bool,
    /// The compact JSON of the value the text renders, sent as `structuredContent` on success.
    pub structured: Option<Box<RawValue>>,
}

impl ToolResult {
    /// Equal content, error flag and structured bytes.
    pub fn same(&self, other: &ToolResult) -> bool {
        self.content == other.content
            && self.is_error == other.is_error
            && self.structured.as_ref().map(|r| r.get()) == other.structured.as_ref().map(|r| r.get())
    }

    /// The text of every text item, concatenated.
    pub fn text(&self) -> String {
        self.content
            .iter()
            .filter_map(|c| match c {
                Content::Text(t) => Some(t.as_str()),
                Content::Raw(_) => None,
            })
            .collect()
    }

    /// The bytes of its text items, which a job's result cap counts (Go's `resultSize`).
    pub fn text_len(&self) -> usize {
        self.content
            .iter()
            .map(|c| match c {
                Content::Text(t) => t.len(),
                Content::Raw(_) => 0,
            })
            .sum()
    }
}

/// Go's `toolText`: the value indented as `json.MarshalIndent(v, "", "  ")`, with its compact
/// form as the structured content.
pub fn tool_text<T: Serialize + ?Sized>(value: &T) -> ToolResult {
    // `MarshalIndent` marshals compact and then indents the whole text, raw JSON a value carries
    // (a database cell holding an array) included; the formatter's own indentation leaves those
    // fragments compact.
    let marshalled = match gojson::to_vec(value) {
        Ok(b) => b,
        Err(e) => return tool_error(format!("marshal tool result: {e}")),
    };
    let text = String::from_utf8_lossy(&spectra_cli::snapshot::reindent(&marshalled)).into_owned();
    let structured = RawValue::from_string(compact(&text)).ok();
    ToolResult { content: vec![Content::Text(text)], is_error: false, structured }
}

/// Go's `toolError`.
pub fn tool_error(msg: impl Into<String>) -> ToolResult {
    ToolResult { content: vec![Content::Text(msg.into())], is_error: true, structured: None }
}

/// Go's `toolTextError`: a value as compact JSON text, flagged as an error.
pub fn tool_text_error<T: Serialize + ?Sized>(value: &T) -> ToolResult {
    match gojson::to_vec(value) {
        Ok(b) => tool_error(String::from_utf8_lossy(&b).into_owned()),
        Err(e) => tool_error(e.to_string()),
    }
}

/// `json.Compact`: whitespace outside strings removed, every escape kept.
fn compact(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let (mut in_string, mut escaped) = (false, false);
    for c in s.chars() {
        if in_string {
            in_string = escaped || c != '"';
            escaped = !escaped && c == '\\';
        } else if matches!(c, ' ' | '\t' | '\n' | '\r') {
            continue;
        } else {
            in_string = c == '"';
        }
        out.push(c);
    }
    out
}

#[derive(Serialize)]
#[serde(untagged)]
enum WireContent<'a> {
    Text {
        #[serde(rename = "type")]
        kind: &'static str,
        text: &'a str,
    },
    Raw(&'a RawValue),
}

#[derive(Serialize)]
struct WireCallToolResult<'a> {
    content: Vec<WireContent<'a>>,
    #[serde(rename = "structuredContent", skip_serializing_if = "Option::is_none")]
    structured: Option<&'a RawValue>,
    #[serde(rename = "isError", skip_serializing_if = "std::ops::Not::not")]
    is_error: bool,
}

/// The `result` of a `tools/call` reply, as the SDK marshals `CallToolResult` (`json.Marshal`,
/// so with HTML escaping): text items, then raw items, then `structuredContent` on success.
pub fn encode_call_result(res: &ToolResult) -> Box<RawValue> {
    let mut content: Vec<WireContent<'_>> = res
        .content
        .iter()
        .filter_map(|c| match c {
            Content::Text(t) => Some(WireContent::Text { kind: "text", text: t }),
            Content::Raw(_) => None,
        })
        .collect();
    content.extend(res.content.iter().filter_map(|c| match c {
        Content::Raw(r) => Some(WireContent::Raw(r)),
        Content::Text(_) => None,
    }));
    let structured = if res.is_error { None } else { res.structured.as_deref() };
    let wire = WireCallToolResult { content, structured, is_error: res.is_error };
    let bytes = gojson::to_vec(&wire).unwrap_or_else(|_| b"{\"content\":[]}".to_vec());
    raw(bytes)
}

/// Bytes the encoder produced, as a raw value.
pub fn raw(bytes: Vec<u8>) -> Box<RawValue> {
    let s = String::from_utf8(bytes).unwrap_or_default();
    RawValue::from_string(s).unwrap_or_else(|_| empty_object())
}

/// `{}`.
pub fn empty_object() -> Box<RawValue> {
    RawValue::from_string("{}".to_string()).expect("{} is valid JSON")
}

#[cfg(test)]
mod tests;

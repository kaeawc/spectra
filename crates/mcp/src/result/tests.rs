use std::collections::BTreeMap;

use super::*;

#[test]
fn tool_text_indents_and_keeps_the_compact_form() {
    let mut m = BTreeMap::new();
    m.insert("b", vec!["<x>"]);
    m.insert("a", vec![]);
    let res = tool_text(&m);
    assert_eq!(res.text(), "{\n  \"a\": [],\n  \"b\": [\n    \"\\u003cx\\u003e\"\n  ]\n}");
    assert_eq!(res.structured.as_deref().map(RawValue::get), Some(r#"{"a":[],"b":["\u003cx\u003e"]}"#));
    assert!(!res.is_error);
}

/// `json.MarshalIndent` indents what a raw message holds too: a database cell with an array.
#[test]
fn tool_text_indents_raw_json_inside_the_value() {
    let cell = RawValue::from_string(r#"{ "a": [1, 2], "b": "<x>" }"#.into()).expect("json");
    let res = tool_text(&BTreeMap::from([("cell", cell)]));
    assert_eq!(res.text(), "{\n  \"cell\": {\n    \"a\": [\n      1,\n      2\n    ],\n    \"b\": \"\\u003cx\\u003e\"\n  }\n}");
    assert_eq!(res.structured.as_deref().map(RawValue::get), Some(r#"{"cell":{"a":[1,2],"b":"\u003cx\u003e"}}"#));
}

#[test]
fn call_results_encode_as_the_sdk_does() {
    let ok = tool_text(&BTreeMap::from([("jobs", Vec::<u8>::new())]));
    assert_eq!(
        encode_call_result(&ok).get(),
        r#"{"content":[{"type":"text","text":"{\n  \"jobs\": []\n}"}],"structuredContent":{"jobs":[]}}"#
    );
    let err = tool_error("got \"<a&b>\"");
    assert_eq!(encode_call_result(&err).get(), r#"{"content":[{"type":"text","text":"got \"\u003ca\u0026b\u003e\""}],"isError":true}"#);
    let mut failed = ok.clone();
    failed.is_error = true;
    assert!(!encode_call_result(&failed).get().contains("structuredContent"), "an error result never carries structured content");
    let link = Content::Raw(RawValue::from_string(r#"{"type":"resource_link","uri":"spectra://artifact/sample/1"}"#.into()).expect("json"));
    let res = ToolResult { content: vec![link, Content::Text("t".into())], is_error: false, structured: None };
    assert_eq!(
        encode_call_result(&res).get(),
        r#"{"content":[{"type":"text","text":"t"},{"type":"resource_link","uri":"spectra://artifact/sample/1"}]}"#
    );
    assert_eq!(encode_call_result(&ToolResult::default()).get(), r#"{"content":[]}"#);
}

#[test]
fn text_error_is_compact_json() {
    let res = tool_text_error(&BTreeMap::from([("error", "unsupported_platform")]));
    assert_eq!(res.text(), r#"{"error":"unsupported_platform"}"#);
    assert!(res.is_error);
}

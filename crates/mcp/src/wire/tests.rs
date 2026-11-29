use super::*;

fn raw(s: &str) -> Box<RawValue> {
    RawValue::from_string(s.to_string()).expect("valid JSON")
}

fn request(s: &str) -> Request {
    match decode_message(&raw(s)) {
        Ok(Message::Request(r)) => r,
        other => panic!("{s}: {other:?}"),
    }
}

#[test]
fn ids_coerce_as_go() {
    assert_eq!(request(r#"{"jsonrpc":"2.0","id":5,"method":"ping"}"#).id, Some(Id::Int(5)));
    assert_eq!(request(r#"{"jsonrpc":"2.0","id":5.0,"method":"ping"}"#).id, Some(Id::Int(5)));
    assert_eq!(request(r#"{"jsonrpc":"2.0","id":1e0,"method":"ping"}"#).id, Some(Id::Int(1)));
    assert_eq!(request(r#"{"jsonrpc":"2.0","id":"a","method":"ping"}"#).id, Some(Id::Str("a".into())));
    assert_eq!(request(r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#).id, None);
    assert_eq!(request(r#"{"jsonrpc":"2.0","method":"ping"}"#).id, None);
}

#[test]
fn bad_messages_end_the_session_with_go_text() {
    let err = |s: &str| decode_message(&raw(s)).expect_err(s);
    assert_eq!(err(r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#), r#"invalid message version tag "1.0"; expected "2.0""#);
    assert_eq!(err(r#"{"id":1,"method":"ping"}"#), r#"invalid message version tag ""; expected "2.0""#);
    assert_eq!(err(r#"{"jsonrpc":"2.0","id":true,"method":"ping"}"#), "parse error: invalid ID type bool");
    assert_eq!(err(r#"{"jsonrpc":"2.0","id":{},"method":"ping"}"#), "parse error: invalid ID type map[string]interface {}");
    assert_eq!(err(r#"{"jsonrpc":"2.0"}"#), "invalid request");
    assert!(matches!(decode_message(&raw(r#"{"jsonrpc":"2.0","id":1,"result":{}}"#)), Ok(Message::Response)));
}

#[test]
fn params_stay_as_written() {
    let r = request(r#"{"jsonrpc":"2.0","id":1,"method":"m","params":null}"#);
    assert_eq!(r.params.as_deref().map(RawValue::get), Some("null"));
    let r = request(r#"{"jsonrpc":"2.0","id":1,"method":"m","params":{ "a" : 1 }}"#);
    assert_eq!(r.params.as_deref().map(RawValue::get), Some(r#"{ "a" : 1 }"#));
}

#[test]
fn batches_split_and_empty_ones_fail() {
    let (msgs, batch) = split_frame(&raw(r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"n"}]"#)).expect("batch");
    assert!(batch);
    assert_eq!(msgs.len(), 2);
    assert_eq!(split_frame(&raw("[]")).expect_err("empty"), "empty batch");
}

#[test]
fn replies_encode_without_html_escaping() {
    let e = encode_error(&Id::Int(2), &RpcError::new(CODE_METHOD_NOT_FOUND, "method not found: \"<x&y>\"\u{2028}"));
    assert_eq!(
        String::from_utf8_lossy(&e),
        r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"method not found: \"<x&y>\"\u2028"}}"#
    );
    let r = encode_result(&Id::Str("a<".into()), &raw("{}"));
    assert_eq!(String::from_utf8_lossy(&r), r#"{"jsonrpc":"2.0","id":"a<","result":{}}"#);
    assert_eq!(
        String::from_utf8_lossy(&encode_batch(&[e.clone(), r])),
        r#"[{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"method not found: \"\u003cx\u0026y\u003e\"\u2028"}},{"jsonrpc":"2.0","id":"a\u003c","result":{}}]"#
    );
}

#[test]
fn quote_is_go_percent_q() {
    assert_eq!(quote("<a&b>\u{2028}é\u{1}"), r#""<a&b>\u2028é\x01""#);
    assert_eq!(quote("tab\there \"q\" \\"), r#""tab\there \"q\" \\""#);
    assert_eq!(quote("\u{feff}\u{a0}"), r#""\ufeff\u00a0""#);
}

#[test]
fn durations_print_as_go() {
    assert_eq!(go_duration(0), "0s");
    assert_eq!(go_duration(1_000_000_000), "1s");
    assert_eq!(go_duration(1_500_000), "1.5ms");
    assert_eq!(go_duration(250_000_000), "250ms");
    assert_eq!(go_duration(60_000_000_000), "1m0s");
    assert_eq!(go_duration(3_661_500_000_000), "1h1m1.5s");
    assert_eq!(go_duration(1_500), "1.5\u{b5}s");
    assert_eq!(go_duration(-2_000_000_000), "-2s");
}

#[test]
fn quote_rune_is_percent_q_of_an_integer() {
    assert_eq!(quote_rune(65), "'A'");
    assert_eq!(quote_rune(1), r"'\x01'");
    assert_eq!(quote_rune(10), r"'\n'");
    assert_eq!(quote_rune(39), r"'\''");
    assert_eq!(quote_rune(92), r"'\\'");
    assert_eq!(quote_rune(0xe9), "'é'");
    assert_eq!(quote_rune(0x2028), r"'\u2028'");
    assert_eq!(quote_rune(0x110000), "'\u{fffd}'");
    assert_eq!(quote_rune(-1), "'\u{fffd}'");
    assert_eq!(quote_rune(0xd800), "'\u{fffd}'");
}

#[test]
fn quote_prefix_cuts_at_32_bytes_like_the_sdk_decoder() {
    assert_eq!(quote_prefix(r#"{"name":5}"#), r#""{\"name\":5}""#);
    let long = "0123456789012345678901234567890123456789";
    assert_eq!(quote_prefix(long), r#""01234567890123456789012345678901...""#);
    let multibyte = format!("{}é{}", "a".repeat(31), "b".repeat(10));
    assert_eq!(quote_prefix(&multibyte), format!(r#""{}\xc3...""#, "a".repeat(31)));
}

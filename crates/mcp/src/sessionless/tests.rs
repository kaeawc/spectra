use super::*;

fn raw(s: &str) -> Box<RawValue> {
    RawValue::from_string(s.to_string()).expect("valid JSON")
}

const CAPS: &str = r#""io.modelcontextprotocol/clientCapabilities":{}"#;

fn params(meta: &str) -> Box<RawValue> {
    raw(&format!(r#"{{"_meta":{{{meta}}}}}"#))
}

#[test]
fn a_call_is_sessionless_only_with_a_new_enough_string_version() {
    let p = |meta: &str| validate(Some(&params(meta)));
    assert_eq!(validate(None), Ok(None));
    assert_eq!(validate(Some(&raw("[1]"))), Ok(None));
    assert_eq!(validate(Some(&raw(r#"{"_meta":"x"}"#))), Ok(None));
    assert_eq!(validate(Some(&raw(r#"{"_meta":null}"#))), Ok(None));
    assert_eq!(p(r#""io.modelcontextprotocol/protocolVersion":5"#), Ok(None));
    assert_eq!(p(r#""io.modelcontextprotocol/protocolVersion":"2025-11-25""#), Ok(None));
    assert_eq!(p(&format!(r#""io.modelcontextprotocol/protocolVersion":"2026-07-28",{CAPS}"#)), Ok(Some("2026-07-28".to_string())));
}

#[test]
fn capabilities_and_client_info_are_checked() {
    let v = r#""io.modelcontextprotocol/protocolVersion":"2026-07-28""#;
    let err = |meta: String| validate(Some(&params(&meta))).expect_err("invalid");
    assert_eq!(err(v.to_string()).message, r#"missing or invalid _meta field "io.modelcontextprotocol/clientCapabilities""#);
    assert_eq!(err(format!(r#"{v},"io.modelcontextprotocol/clientCapabilities":[]"#)).message, err(v.to_string()).message);
    for info in ["5", "null", r#""x""#, r#"{"name":5}"#, r#"{"icons":5}"#] {
        let e = err(format!(r#"{v},{CAPS},"io.modelcontextprotocol/clientInfo":{info}"#));
        assert_eq!(e.message, r#"invalid _meta field "io.modelcontextprotocol/clientInfo""#, "{info}");
        assert_eq!(e.code, CODE_INVALID_PARAMS);
    }
    let ok = format!(r#"{v},{CAPS},"io.modelcontextprotocol/clientInfo":{{"name":"c","version":null,"icons":[]}}"#);
    assert_eq!(validate(Some(&params(&ok))), Ok(Some("2026-07-28".to_string())));
}

#[test]
fn an_unsupported_revision_names_the_served_ones() {
    let e =
        validate(Some(&params(&format!(r#""io.modelcontextprotocol/protocolVersion":"2099-01-01<",{CAPS}"#)))).expect_err("unsupported");
    assert_eq!((e.code, e.message.as_str()), (-32022, "unsupported protocol version"));
    assert_eq!(
        e.data.as_deref(),
        Some(r#"{"supported":["2026-07-28","2025-11-25","2025-06-18","2025-03-26","2024-11-05"],"requested":"2099-01-01\u003c"}"#)
    );
}

#[test]
fn results_carry_the_server_and_the_result_type_where_go_puts_them() {
    let info = r#""_meta":{"io.modelcontextprotocol/serverInfo":{"name":"spectra-mcp","version":"v1"}}"#;
    assert_eq!(
        annotate("tools/list", "v1", &raw(r#"{"ttlMs":0,"tools":[]}"#)).get(),
        format!(r#"{{"resultType":"complete",{info},"ttlMs":0,"tools":[]}}"#)
    );
    assert_eq!(
        annotate("tools/call", "v1", &raw(r#"{"content":[]}"#)).get(),
        format!(r#"{{{info},"content":[],"resultType":"complete"}}"#)
    );
    assert_eq!(annotate("ping", "v1", &raw("{}")).get(), "{}", "an empty result is left alone");
    assert_eq!(
        annotate("tools/list", "v<", &raw("{}")).get(),
        r#"{"resultType":"complete","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"spectra-mcp","version":"v\u003c"}}}"#
    );
}

#[test]
fn discover_lists_the_served_revisions() {
    assert!(discover().get().contains(r#""supportedVersions":["2026-07-28","2025-11-25","2025-06-18","2025-03-26","2024-11-05"]"#));
}

#[test]
fn a_legacy_session_that_asked_for_the_new_revision_gets_result_type_last() {
    assert_eq!(
        with_result_type(&raw(r#"{"content":[],"structuredContent":{}}"#)).get(),
        r#"{"content":[],"structuredContent":{},"resultType":"complete"}"#
    );
    assert_eq!(with_result_type(&raw("{}")).get(), r#"{"resultType":"complete"}"#);
}

#[test]
fn discover_advertises_the_tasks_extension_and_initialize_does_not() {
    let body = discover().get().to_string();
    assert!(body.contains(r#""extensions":{"io.modelcontextprotocol/tasks":{}}"#), "{body}");
    // The sessionful capabilities stay unchanged (initialize tops out at a revision without the extension).
    assert!(!CAPABILITIES.contains("extensions"), "{CAPABILITIES}");
}

use super::*;

fn token(uid: &str) -> String {
    base64_url_encode_gob(uid)
}

#[test]
fn cursors_are_the_sdks_gob_tokens() {
    // Bytes the Go SDK wrote for these.
    assert_eq!(token("abc"), "In8DAQEJcGFnZVRva2VuAf-AAAEBAQdMYXN0VUlEAQwAAAAI_4ABA2FiYwA=");
    assert_eq!(token(""), "In8DAQEJcGFnZVRva2VuAf-AAAEBAQdMYXN0VUlEAQwAAAAD_4AA");
    for uid in ["", "abc", "spectra://capabilities", "é", "~"] {
        assert_eq!(decode_cursor(&token(uid)).as_deref(), Some(uid), "{uid:?}");
    }
    for bad in ["", "abc", "!!", "AAAA", "In8DAQEJcGFnZVRva2Vu", "In8DAQEJcGFnZVRva2VuAf-AAAEBAQdMYXN0VUlEAQwAAAAI_4ABA2FiYwE="] {
        assert_eq!(decode_cursor(bad), None, "{bad:?}");
    }
}

#[test]
fn base64_round_trips() {
    for n in 0..9u8 {
        let bytes: Vec<u8> = (0..n).map(|i| i.wrapping_mul(97)).collect();
        assert_eq!(base64_url_decode(&base64_url_encode(&bytes)), Some(bytes));
    }
    assert_eq!(base64_url_decode("Zg=="), Some(b"f".to_vec()));
    assert_eq!(base64_url_decode("Zg"), None);
    assert_eq!(base64_url_decode("Z==="), None);
    assert_eq!(base64_url_decode("Zm9v\nYmFy"), Some(b"foobar".to_vec()));
}

fn err(method: &str, go_type: &str, raw: &str, fields: &'static [(&'static str, Ty)]) -> String {
    decode(method, go_type, raw, fields).expect_err("decode fails").message
}

#[test]
fn the_first_type_error_is_the_one_told() {
    let m = err("resources/read", "ReadResourceParams", r#"{"uri":5,"requestState":6}"#, READ);
    assert!(
        m.ends_with(r#"json: cannot unmarshal "5,\"requestState\":6}" into Go struct field mcp.ReadResourceParams.uri of type string"#),
        "{m}"
    );
    // A later valid duplicate does not clear it.
    let m = err("resources/read", "ReadResourceParams", r#"{"uri":5,"uri":"x"}"#, READ);
    assert!(m.contains("cannot unmarshal \"5,"), "{m}");
    assert!(decode("resources/read", "ReadResourceParams", r#"{"uri":"x","uri":"y"}"#, READ).is_ok_and(|f| f.str("uri") == "y"));
}

#[test]
fn nested_types_chain_their_go_names() {
    let m = err("prompts/get", "GetPromptParams", r#"{"arguments":{"a":1}}"#, GET_PROMPT);
    assert!(m.contains("Go struct field mcp.GetPromptParamsmap[string]string.arguments.a of type string"), "{m}");
    let m = err("completion/complete", "CompleteParams", r#"{"context":{"arguments":{"a":1}}}"#, COMPLETE);
    assert!(m.contains("mcp.CompleteParamsmcp.CompleteContextmap[string]string.context.arguments.a of type string"), "{m}");
    let m = err("subscriptions/listen", "SubscriptionsListenParams", r#"{"notifications":{"resourceSubscriptions":["a",5]}}"#, LISTEN);
    assert!(
        m.contains(
            "mcp.SubscriptionsListenParamsmcp.NotificationSubscriptions[]string.notifications.resourceSubscriptions.1 of type string"
        ),
        "{m}"
    );
}

#[test]
fn a_reference_validates_itself() {
    let ok = decode("completion/complete", "CompleteParams", r#"{"ref":{"type":"ref/resource","uri":"u"}}"#, COMPLETE).expect("ok");
    assert_eq!(ok.reference("ref"), Some(&Reference { kind: "ref/resource".into(), name: String::new(), uri: "u".into() }));
    for (raw, want) in [
        (r#"{"ref":{"type":"ref/prompt","uri":"u"}}"#, r#"reference of type "ref/prompt" must not have a URI set"#),
        (r#"{"ref":{"type":"ref/resource","name":"n"}}"#, r#"reference of type "ref/resource" must not have a Name set"#),
        (r#"{"ref":{"type":"nope"}}"#, r#"unrecognized content type "nope""#),
        (r#"{"ref":{}}"#, r#"unrecognized content type """#),
        (r#"{"ref":5}"#, r#"into Go struct field mcp.CompleteParams.ref of type mcp.wireCompleteReference"#),
        (r#"{"ref":{"type":5}}"#, r#"into Go struct field mcp.CompleteParamsmcp.wireCompleteReference.ref.type of type string"#),
    ] {
        let m = err("completion/complete", "CompleteParams", raw, COMPLETE);
        assert!(m.ends_with(want), "{raw}: {m}");
    }
    // null leaves the reference unset; the first error in the document wins over a later one.
    assert!(decode("completion/complete", "CompleteParams", r#"{"ref":null}"#, COMPLETE).is_ok_and(|f| f.reference("ref").is_none()));
    let m = err("completion/complete", "CompleteParams", r#"{"argument":{"name":5},"ref":{"type":5}}"#, COMPLETE);
    assert!(m.contains("argument.name"), "{m}");
}

#[test]
fn null_clears_maps_lists_and_references_only() {
    let f = decode("prompts/get", "GetPromptParams", r#"{"name":"a","name":null,"arguments":{"x":"1"},"arguments":null}"#, GET_PROMPT)
        .expect("ok");
    assert_eq!(f.str("name"), "a");
    assert!(f.map("arguments").is_none());
    let f = decode("prompts/get", "GetPromptParams", r#"{"arguments":{"x":null}}"#, GET_PROMPT).expect("ok");
    assert_eq!(f.map("arguments").and_then(|m| m.get("x")).map(String::as_str), Some(""));
}

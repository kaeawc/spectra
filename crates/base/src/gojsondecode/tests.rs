use super::*;

fn err(json: &[u8]) -> String {
    check_valid(json).expect_err("invalid")
}

#[test]
fn syntax_errors_carry_go_scanner_text() {
    let cases: &[(&[u8], &str)] = &[
        (b"", "unexpected end of JSON input"),
        (b"   ", "unexpected end of JSON input"),
        (b"{\"a\"", "unexpected end of JSON input"),
        (b"not json", "invalid character 'o' in literal null (expecting 'u')"),
        (b"tru", "invalid character ' ' in literal true (expecting 'e')"),
        (b"trx", "invalid character 'x' in literal true (expecting 'u')"),
        (b"fals", "invalid character ' ' in literal false (expecting 'e')"),
        (b"{} x", "invalid character 'x' after top-level value"),
        (b"{\"a\":1,}", "invalid character '}' looking for beginning of object key string"),
        (b"{\"a\" 1}", "invalid character '1' after object key"),
        (b"{\"a\":1 2}", "invalid character '2' after object key:value pair"),
        (b"[1 2]", "invalid character '2' after array element"),
        (b"[,]", "invalid character ',' looking for beginning of value"),
        (b"\"a\x01\"", "invalid character '\\x01' in string literal"),
        (b"\"\\q\"", "invalid character 'q' in string escape code"),
        (b"\"\\u12g4\"", "invalid character 'g' in \\u hexadecimal character escape"),
        (b"-x", "invalid character 'x' in numeric literal"),
        (b"1.x", "invalid character 'x' after decimal point in numeric literal"),
        (b"1.", "invalid character ' ' after decimal point in numeric literal"),
        (b"1e+", "invalid character ' ' in exponent of numeric literal"),
        (b"01", "invalid character '1' after top-level value"),
        (b"'", "invalid character '\\'' looking for beginning of value"),
        (b"\xc3", "invalid character '\u{c3}' looking for beginning of value"),
        (b"\x85", "invalid character '\\u0085' looking for beginning of value"),
        (b"{\"a\":\"\"\"}", "invalid character '\"' after object key:value pair"),
    ];
    for (json, want) in cases {
        assert_eq!(err(json), *want, "{:?}", String::from_utf8_lossy(json));
    }
    for ok in [&b"1"[..], b" 1e5 ", b"-0.5E-3", b"{\"a\":[true,false,null,{}]}", b"\"\\u00e9\xff\""] {
        assert_eq!(check_valid(ok), Ok(()), "{:?}", String::from_utf8_lossy(ok));
    }
    let deep = "[".repeat(MAX_NESTING_DEPTH + 1);
    assert_eq!(err(deep.as_bytes()), "invalid character '[' exceeded max depth");
}

#[test]
fn values_keep_document_order_and_literals() {
    let v = decode(br#"{"b":1.50,"a":[true,null,"x\n\u00e9\ud83d\ude00\ud800"],"c":-0}"#, Ok).expect("decode");
    let Value::Object(kv) = v else { panic!("object") };
    let keys: Vec<&str> = kv.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, ["b", "a", "c"]);
    assert_eq!(kv[0].1, Value::Number("1.50"));
    assert_eq!(kv[1].1, Value::Array(vec![Value::Bool(true), Value::Null, Value::String("x\né😀\u{fffd}".into())]));
    assert_eq!(kv[2].1, Value::Number("-0"));
    let v = decode(b"\"a\xffb\xf0\x9f\x98\"", Ok).expect("decode");
    assert_eq!(v, Value::String("a\u{fffd}b\u{fffd}\u{fffd}\u{fffd}".into()));
}

#[test]
fn deep_nesting_decodes_off_the_main_stack() {
    let depth = 9_000;
    let json = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    assert!(decode(json.as_bytes(), |v| Ok(matches!(v, Value::Array(_)))).expect("decode"));
}

#[test]
fn field_matching_folds_like_go() {
    let fields = ["size", "unpacked", "sourceRoot"];
    assert_eq!(match_field("size", &fields), Some("size"));
    assert_eq!(match_field("SIZE", &fields), Some("size"));
    assert_eq!(match_field("\u{17f}ize", &fields), Some("size"));
    assert_eq!(match_field("unpac\u{212a}ed", &fields), Some("unpacked"));
    assert_eq!(match_field("sourceroot", &fields), Some("sourceRoot"));
    assert_eq!(match_field("siz", &fields), None);
}

#[test]
fn quote_byte_is_go_percent_q() {
    let cases = [
        (b'a', "'a'"),
        (b'\'', "'\\''"),
        (b'"', "'\"'"),
        (b'\\', "'\\\\'"),
        (0x07, "'\\a'"),
        (0x7f, "'\\x7f'"),
        (0xa0, "'\\u00a0'"),
        (0xad, "'\\u00ad'"),
        (0xff, "'ÿ'"),
    ];
    for (b, want) in cases {
        assert_eq!(quote_byte(b), want, "{b:#x}");
    }
}

#[test]
fn rfc3339_parse_errors_match_go() {
    assert!(go_parse_rfc3339("2026-02-29T00:00:00Z").is_err_and(|e| e.ends_with(": day out of range")));
    assert!(go_parse_rfc3339("2024-02-29T1:00:00Z").is_ok(), "Go's Parse takes a one-digit hour");
    assert_eq!(
        go_parse_rfc3339("2026-01-01T00:00:00+25:00").expect_err("tz"),
        r#"parsing time "2026-01-01T00:00:00+25:00": time zone offset hour out of range"#
    );
}

#[test]
fn a_time_go_accepts_is_kept_not_zeroed() {
    let cases = [
        ("2026-01-01T1:00:00Z", "2026-01-01T01:00:00Z"),
        ("2026-01-01T00:00:00,5+01:00", "2026-01-01T00:00:00.5+01:00"),
        ("2026-01-01T00:00:00.1234567891Z", "2026-01-01T00:00:00.123456789Z"),
        ("2026-01-01T00:00:00.25-07:30", "2026-01-01T00:00:00.25-07:30"),
    ];
    for (input, want) in cases {
        let mut t = GoTime::zero();
        time(&Value::String(input.into()), &mut t).expect(input);
        assert_eq!(t, GoTime::parse_rfc3339(want).expect(want), "{input}");
    }
}

#[test]
fn a_string_keeps_its_raw_bytes() {
    let v = decode(br#"["a\u005Ab", "\u00e9\/"]"#, Ok).expect("decode");
    let Value::Array(items) = v else { panic!("array") };
    let [Value::String(a), Value::String(b)] = items.as_slice() else { panic!("strings") };
    assert_eq!((a.as_str(), a.raw()), ("aZb", br"a\u005Ab".as_slice()));
    assert_eq!((b.as_str(), b.raw()), ("\u{e9}/", br"\u00e9\/".as_slice()));
}

#[test]
fn time_parses_the_raw_string_as_go_does() {
    let parse = |json: &[u8]| decode(json, |v| time(&v, &mut GoTime::zero()));
    assert_eq!(
        parse(br#""2026-01-01T00:00:00\u005A""#).expect_err("escaped Z"),
        r#"parsing time "2026-01-01T00:00:00\\u005A" as "2006-01-02T15:04:05Z07:00": cannot parse "\\u005A" as "Z07:00""#
    );
    assert_eq!(
        parse(br#""2026-01-01T00:00:00z""#).expect_err("lower-case z"),
        r#"parsing time "2026-01-01T00:00:00z" as "2006-01-02T15:04:05Z07:00": cannot parse "z" as "Z07:00""#
    );
    assert!(parse(br#""2026-01-01T00:00:00Z""#).is_ok());
}

#[test]
fn type_error_names_the_field_or_the_value() {
    assert_eq!(
        unmarshal_type_error("number 1.5", "int", Some(("Query", "processes.pid"))),
        "json: cannot unmarshal number 1.5 into Go struct field Query.processes.pid of type int"
    );
    assert_eq!(unmarshal_type_error("string", "int", None), "json: cannot unmarshal string into Go value of type int");
}

#[test]
fn time_json_reads_a_raw_value_as_go_does() {
    let mut t = GoTime::zero();
    time_json(b"null", &mut t).expect("null");
    assert!(t.is_zero());
    assert_eq!(time_json(b"5", &mut t).expect_err("number"), "Time.UnmarshalJSON: input is not a JSON string");
    let err = time_json(br#""2026-01-01T00:00:00\u005a""#, &mut t).expect_err("escape");
    assert!(err.ends_with(r#"cannot parse "\\u005a" as "Z07:00""#), "{err}");
    time_json(br#""2026-01-01T1:00:00,5Z""#, &mut t).expect("one-digit hour");
    assert_eq!(t.to_string(), "2026-01-01T01:00:00.5Z");
}

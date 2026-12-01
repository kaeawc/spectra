use super::*;

const SPEC: Spec = Spec { name: "p", type_string: "helper.p", fields: &["label", "n"] };

fn strict(data: &str) -> Result<(String, i64), String> {
    let (mut label, mut n) = (String::new(), 0);
    decode_strict(data.as_bytes(), &SPEC, &mut |name, raw, f| {
        if name == "label" {
            label = f.string(raw).unwrap_or_else(|| label.clone());
        } else {
            n = f.int(raw).unwrap_or(n);
        }
    })?;
    Ok((label, n))
}

fn loose(data: &str) -> Result<(String, i64), String> {
    let (mut label, mut n) = (String::new(), 0);
    unmarshal(data.as_bytes(), &SPEC, &mut |name, raw, f| {
        if name == "label" {
            label = f.string(raw).unwrap_or_else(|| label.clone());
        } else {
            n = f.int(raw).unwrap_or(n);
        }
    })?;
    Ok((label, n))
}

// Go: TestLaunchdDispatcherErrorCodes' trailing-data check, and the json.Decoder texts.
#[test]
fn the_strict_decoder_takes_one_value_and_refuses_unknown_fields() {
    assert_eq!(strict(r#"{"label":"a.b","n":2}"#), Ok(("a.b".into(), 2)));
    assert_eq!(strict(r#" {"label":"a.b"}  "#), Ok(("a.b".into(), 0)));
    assert_eq!(strict("null"), Ok((String::new(), 0)));
    assert_eq!(strict(r#"{"label":"a.b"} {}"#), Err("trailing data after params".into()));
    assert_eq!(strict(r#"{"label":"a.b"}x"#), Err("trailing data after params".into()));
    assert_eq!(strict(r#"{"label":"a.b","x":1}"#), Err(r#"json: unknown field "x""#.into()));
    assert_eq!(strict(""), Err("EOF".into()));
    assert_eq!(strict("   "), Err("EOF".into()));
    assert_eq!(strict(r#"{"label":"a"#), Err("unexpected EOF".into()));
    assert_eq!(strict("5x"), Err("invalid character 'x' after top-level value".into()));
    assert_eq!(strict("5 x"), Err("json: cannot unmarshal number into Go value of type helper.p".into()));
    assert_eq!(strict("{]"), Err("invalid character ']' looking for beginning of object key string".into()));
    assert_eq!(strict(r#"{"n":"1","x":2}"#), Err("json: cannot unmarshal string into Go struct field p.n of type int".into()));
    assert_eq!(strict(r#"{"x":2,"n":"1"}"#), Err(r#"json: unknown field "x""#.into()));
}

#[test]
fn unmarshal_matches_go_texts() {
    assert_eq!(loose(""), Err("unexpected end of JSON input".into()));
    assert_eq!(loose("[]"), Err("json: cannot unmarshal array into Go value of type helper.p".into()));
    assert_eq!(loose(r#"{"label":true}"#), Err("json: cannot unmarshal bool into Go struct field p.label of type string".into()));
    assert_eq!(loose(r#"{"n":1.5}"#), Err("json: cannot unmarshal number 1.5 into Go struct field p.n of type int".into()));
    assert_eq!(
        loose(r#"{"n":99999999999999999999}"#),
        Err("json: cannot unmarshal number 99999999999999999999 into Go struct field p.n of type int".into())
    );
    assert_eq!(
        loose(r#"{"n":-0,"x":1,"LABEL":"a","label":null}"#),
        Ok(("a".into(), 0)),
        "unknown fields are ignored; case folds; null keeps"
    );
    assert_eq!(loose(r#"{"n":1}{"#), Err("invalid character '{' after top-level value".into()));
}

#[test]
fn requests_keep_raw_ids_and_params() {
    let r = parse_request(br#"{"jsonrpc":"2.0","id": {"a" : 1},"method":"m","params":[1, 2]}"#).expect("request");
    assert_eq!(r.jsonrpc, "2.0");
    assert_eq!(r.method, "m");
    assert_eq!(r.id, Some(&br#"{"a" : 1}"#[..]));
    assert_eq!(r.params, Some(&b"[1, 2]"[..]));
    assert_eq!(compact(r.id), br#"{"a":1}"#.to_vec());
    assert_eq!(compact(None), b"null".to_vec());
    assert_eq!(parse_request(b"null").expect("null"), Request::default());
    assert!(parse_request(b"[1]").is_err());
    assert!(parse_request(br#"{"method":1}"#).is_err());
    let escaped = compact(Some(br#""<a&b>""#));
    assert_eq!(String::from_utf8(escaped).expect("utf8"), "\"\\u003ca\\u0026b\\u003e\"");
    let sep = compact(Some("\"\u{2028}\"".as_bytes()));
    assert_eq!(String::from_utf8(sep).expect("utf8"), "\"\\u2028\"");
}

#[test]
fn string_arrays_decode_as_go_slices() {
    const S: Spec = Spec { name: "", type_string: "struct {}", fields: &["s"] };
    let decode = |data: &str| {
        let mut out: Option<Vec<String>> = None;
        unmarshal(data.as_bytes(), &S, &mut |_, raw, f| {
            if let Some(v) = f.strings(raw, &out) {
                out = v;
            }
        })
        .map(|()| out)
    };
    assert_eq!(decode(r#"{"s":["a","b"]}"#), Ok(Some(vec!["a".into(), "b".into()])));
    assert_eq!(decode(r#"{"s":["a","b"],"s":[null]}"#), Ok(Some(vec!["a".into()])), "a null element keeps what was there");
    assert_eq!(decode(r#"{"s":null}"#), Ok(None));
    assert_eq!(decode(r#"{"s":"a"}"#), Err("json: cannot unmarshal string into Go struct field .s of type []string".into()));
    assert_eq!(decode(r#"{"s":[1]}"#), Err("json: cannot unmarshal number into Go struct field .s of type string".into()));
}

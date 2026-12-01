use super::*;

// Go: TestDecodeVLQ.
#[test]
fn decode_vlq_values() {
    let cases: &[(&str, &[i64])] =
        &[("A", &[0]), ("C", &[1]), ("D", &[-1]), ("gB", &[16]), ("AAAA", &[0, 0, 0, 0]), ("AACA", &[0, 0, 1, 0]), ("CAAC", &[1, 0, 0, 1])];
    for (input, want) in cases {
        assert_eq!(decode_vlq(input.as_bytes()).expect("decode"), *want, "{input}");
    }
}

// Go: TestDecodeVLQBadChar.
#[test]
fn decode_vlq_bad_char() {
    assert_eq!(decode_vlq(b"A!").expect_err("bad"), "sourcemap: invalid base64 char '!'");
    assert_eq!(decode_vlq("é".as_bytes()).expect_err("latin"), "sourcemap: invalid base64 char 'Ã'");
    assert_eq!(decode_vlq(b"\x01").expect_err("control"), "sourcemap: invalid base64 char '\\x01'");
    assert_eq!(decode_vlq(b"g").expect_err("truncated"), "sourcemap: truncated VLQ sequence");
}

#[test]
fn decode_vlq_wraps_like_go() {
    // Thirteen continuation digits of 31 shift past 64 bits; Go drops the overflow.
    let v = decode_vlq(b"/////////////D").expect("decode");
    let mut value: i64 = 0;
    for k in 0..13u32 {
        value = value.wrapping_add(31i64.checked_shl(5 * k).unwrap_or(0));
    }
    let want = if value & 1 != 0 { (value >> 1).wrapping_neg() } else { value >> 1 };
    assert_eq!(v, [want]);
}

// Go: TestLookupBasic.
#[test]
fn lookup_basic() {
    let sm = parse(br#"{"version":3,"sources":["orig.js"],"names":[],"mappings":"AAAA;AACA"}"#).expect("parse");
    assert_eq!(sm.lookup(1, 0), Some(Position { source: "orig.js".into(), line: 1, column: 0, name: String::new() }));
    assert_eq!(sm.lookup(2, 5).map(|p| p.line), Some(2));
}

// Go: TestLookupColumnBinarySearch.
#[test]
fn lookup_column_binary_search() {
    let sm = parse(br#"{"version":3,"sources":["a.js"],"names":[],"mappings":"AAAA,CAAC"}"#).expect("parse");
    assert_eq!(sm.lookup(1, 0).map(|p| p.column), Some(0));
    assert_eq!(sm.lookup(1, 1).map(|p| p.column), Some(1));
    assert_eq!(sm.lookup(1, 9).map(|p| p.column), Some(1), "nearest preceding segment");
    assert_eq!(sm.lookup(1, -1), None);
}

// Go: TestLookupName.
#[test]
fn lookup_name() {
    let sm = parse(br#"{"version":3,"sources":["a.js"],"names":["myFunc"],"mappings":"AAAAA"}"#).expect("parse");
    assert_eq!(sm.lookup(1, 0).map(|p| p.name), Some("myFunc".into()));
}

// Go: TestLookupMisses.
#[test]
fn lookup_misses() {
    let sm = parse(br#"{"version":3,"sources":["a.js"],"names":[],"mappings":"AAAA"}"#).expect("parse");
    assert_eq!(sm.lookup(5, 0), None);
    assert_eq!(sm.lookup(0, 0), None);
    assert_eq!(sm.lookup(i64::MIN, 0), None);
}

// Go: TestSourceRootPrefixed.
#[test]
fn source_root_prefixed() {
    let sm = parse(br#"{"version":3,"sourceRoot":"src/","sources":["a.js"],"names":[],"mappings":"AAAA"}"#).expect("parse");
    assert_eq!(sm.lookup(1, 0).map(|p| p.source), Some("src/a.js".into()));
}

// Go: TestParseErrors.
#[test]
fn parse_errors() {
    assert_eq!(parse(b"not json").expect_err("json"), "sourcemap: invalid character 'o' in literal null (expecting 'u')");
    assert_eq!(parse(br#"{"version":2,"mappings":""}"#).expect_err("version"), "sourcemap: unsupported version 2");
    assert_eq!(
        parse(br#"{"version":"3"}"#).expect_err("type"),
        "sourcemap: json: cannot unmarshal string into Go struct field rawMap.version of type int"
    );
    assert_eq!(
        parse(br#"{"version":3,"names":"x","sources":5}"#).expect_err("names"),
        "sourcemap: json: cannot unmarshal string into Go struct field rawMap.names of type []string"
    );
    assert_eq!(
        parse(br#"{"version":3,"sources":[1]}"#).expect_err("elem"),
        "sourcemap: json: cannot unmarshal number into Go struct field rawMap.sources of type string"
    );
    assert_eq!(parse(b"[]").expect_err("top"), "sourcemap: json: cannot unmarshal array into Go value of type sourcemap.rawMap");
    assert_eq!(parse(br#"{"version":3,"mappings":"AA"}"#).expect_err("fields"), "sourcemap: segment has 2 fields, want 1, 4, or 5");
}

#[test]
fn null_elements_keep_what_the_slice_held() {
    let sm = parse(br#"{"sources":["a","b"],"sources":[null,"c",null],"mappings":"AAAA,CCAA,CCAA"}"#).expect("parse");
    let sources: Vec<String> = (1..=2).filter_map(|c| sm.lookup(1, c)).map(|p| p.source).collect();
    assert_eq!(sources, ["c", ""]);
    assert_eq!(sm.lookup(1, 0).map(|p| p.source), Some("a".into()));
}

#[test]
fn equal_columns_keep_go_sort_order() {
    let sm = parse(br#"{"sources":["a.js"],"mappings":"AAAA,AAAC,AAAC"}"#).expect("parse");
    assert_eq!(sm.lookup(1, 0).map(|p| p.column), Some(2), "the last of equal generated columns wins");
}

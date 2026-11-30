//! The walk against the Go-recorded `json.Unmarshal` outcomes in `go_decode_errors.json`
//! (`internal/snapshot/gotypes_test.go`).

use serde::Deserialize;

use spectra_base::gojsondecode::{parse_int, parse_uint};

use super::{check, types};

#[derive(Deserialize)]
struct Case {
    #[serde(rename = "in")]
    input: String,
    err: String,
}

#[test]
fn matches_go_unmarshal() {
    let cases: Vec<Case> = serde_json::from_str(include_str!("../go_decode_errors.json")).expect("cases");
    assert!(!cases.is_empty());
    for c in cases {
        let want = if c.err.is_empty() { Ok(()) } else { Err(c.err.clone()) };
        assert_eq!(check(c.input.as_bytes()), want, "input {:?}", c.input);
    }
}

#[test]
fn type_table_loads() {
    let t = types();
    assert_eq!(t.first().map(|t| t.go.as_str()), Some("snapshot.Snapshot"));
    // Every index the table holds points inside it.
    for g in t {
        let refs = g.elem.iter().chain(g.key.iter()).copied().chain(g.fields.iter().map(|f| f.ty));
        assert!(refs.into_iter().all(|i| i < t.len()), "{}", g.go);
    }
}

#[test]
fn integer_ranges_follow_go() {
    assert_eq!(parse_int("-2147483648", 32), Some(-2_147_483_648));
    assert_eq!(parse_int("2147483648", 32), None);
    assert_eq!(parse_int("-0", 64), Some(0));
    assert_eq!(parse_int("1e3", 64), None);
    assert_eq!(parse_uint("4294967295", 32), Some(4_294_967_295));
    assert_eq!(parse_uint("4294967296", 32), None);
    assert_eq!(parse_uint("-0", 64), None);
    assert_eq!(parse_uint("+1", 64), None, "ParseUint takes no sign");
}

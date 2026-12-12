//! Envelope validation, error codes, capability negotiation and result schemas against small models.

use std::borrow::Cow;

use serde_json::value::RawValue;
use spectra_protocol::*;
use tear_pbt::prelude::*;

fn name_text(extra: &'static [char]) -> Gen<String> {
    let mut alphabet = vec!['a', 'z', 'q', '0', '9', 'A', '-', ' ', '\u{e9}'];
    alphabet.extend_from_slice(extra);
    gens::frequency([
        (4, gens::string_of(gens::constant_from(alphabet), 0..=8)),
        (1, gens::string_of(gens::constant_from(['a', '_']), 62..=66)),
    ])
}

fn op() -> Gen<Operation> {
    gens::frequency([
        (2, gens::constant_from(["health", "inspect", "snapshot.create"]).map(|s| Operation(Cow::Borrowed(s)))),
        (3, name_text(&['.', '_']).map(|s| Operation(Cow::Owned(s)))),
    ])
}

fn model_op_ok(s: &str) -> bool {
    let cs: Vec<char> = s.chars().collect();
    (1..=64).contains(&cs.len())
        && cs[0].is_ascii_lowercase()
        && cs[1..].iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_' || *c == '.')
}

#[tear_pbt::test]
fn operation_well_formed_matches_its_regex_model() {
    property(op(), |cx, o| {
        let want = model_op_ok(o.as_str());
        cx.collect(want.to_string());
        prop_assert_eq!(o.well_formed(), want, "{:?}", o.as_str());
    })
    .check();
}

#[tear_pbt::test]
fn error_code_well_formed_matches_its_regex_model() {
    property(name_text(&['_']), |cx, s| {
        let want = model_op_ok(&s) && !s.contains('.');
        cx.collect(want.to_string());
        let c = ErrorCode(Cow::Owned(s.clone()));
        prop_assert_eq!(c.well_formed(), want, "{s:?}");
        if c.known() {
            prop_assert!(c.well_formed());
        }
    })
    .check();
}

fn request_id() -> Gen<String> {
    gens::frequency([
        (3, gens::string_of(gens::constant_from(['a', 'Z', '0', '.', '_', ':', '-']), 1..=12)),
        (2, gens::string_of(gens::constant_from(['a', 'Z', '0', '.', '_', ':', '-', ' ', '/', '\u{e9}', '\n']), 0..=6)),
        (1, gens::usize_range(126..=130).map(|n| "r".repeat(n))),
    ])
}

fn timeout() -> Gen<i64> {
    gens::frequency([(2, gens::i64_range(-3..=3)), (2, gens::i64_range(599_998..=600_003)), (1, gens::constant_from([i64::MIN, i64::MAX]))])
}

fn params() -> Gen<Option<&'static str>> {
    gens::option(gens::constant_from(["{}", "{\"a\":1}", "null", "[]", "1", "\"x\"", "{\"n\":1e400}", " { } "]))
}

fn request_model_ok(version: &str, id: &str, o: &Operation, t: i64, p: Option<&str>) -> bool {
    let id_ok = (1..=128).contains(&id.len()) && id.bytes().all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c));
    version == "v1" && id_ok && model_op_ok(o.as_str()) && (0..=600_000).contains(&t) && p.is_none_or(|p| p.trim_start().starts_with('{'))
}

#[tear_pbt::test]
fn request_validate_matches_the_rule_list() {
    let version = gens::constant_from(["v1", "v1", "v2", "", "V1"]);
    property(gens::tuple((version, request_id(), op(), timeout(), params())), |cx, (v, id, o, t, p)| {
        let req = Request {
            protocol_version: v.to_string(),
            request_id: id.clone(),
            operation: o.clone(),
            timeout_ms: t,
            params: p.map(|p| RawValue::from_string(p.to_string()).expect("raw json")),
        };
        let want = request_model_ok(v, &id, &o, t, p);
        cx.collect(want.to_string());
        let got = req.validate();
        prop_assert_eq!(got.is_ok(), want, "{req:?}: {got:?}");
        match got {
            Err(e) => {
                let code = request_error_code(Some(&e));
                let want_code = if v != "v1" { ErrorCode::UNSUPPORTED_PROTOCOL_VERSION } else { ErrorCode::INVALID_REQUEST };
                prop_assert_eq!(code, Some(want_code));
            }
            Ok(()) => prop_assert_eq!(request_error_code(None), None),
        }
    })
    .check();
}

fn raw(s: &str) -> Box<RawValue> {
    RawValue::from_string(s.to_string()).expect("raw json")
}

fn wire_error() -> Gen<WireError> {
    gens::tuple((name_text(&['_']), gens::usize_range(0..=3)))
        .map(|(c, n)| WireError { code: ErrorCode(Cow::Owned(c)), message: "m".repeat(n) })
}

#[tear_pbt::test]
fn response_needs_exactly_one_of_result_or_error() {
    let result = gens::option(gens::constant_from(["{}", "null", "[1]", " null ", "0"]));
    property(gens::tuple((gens::constant_from(["v1", "v0"]), result, gens::option(wire_error()))), |cx, (v, r, e)| {
        let resp = Response { protocol_version: v.to_string(), request_id: "r".to_string(), result: r.map(raw), error: e.clone() };
        let got = resp.validate();
        let want = v == "v1"
            && match (&r, &e) {
                (Some(r), None) => r.trim() != "null",
                (None, Some(e)) => e.validate().is_ok(),
                _ => false,
            };
        cx.collect(want.to_string());
        prop_assert_eq!(got.is_ok(), want, "{resp:?}: {got:?}");
    })
    .check();
}

#[tear_pbt::test]
fn validate_for_requires_the_same_non_empty_id() {
    property(gens::tuple((request_id(), request_id())), |_cx, (a, b)| {
        let req = Request { protocol_version: "v1".into(), request_id: a.clone(), operation: Operation::HEALTH, ..Request::default() };
        let resp = Response { protocol_version: "v1".into(), request_id: b.clone(), result: Some(raw("{}")), error: None };
        prop_assert_eq!(resp.validate_for(&req).is_ok(), !b.is_empty() && a == b, "{a:?} {b:?}");
    })
    .check();
}

#[tear_pbt::test]
fn wire_error_new_truncates_on_a_char_boundary_and_keeps_a_prefix() {
    let ch = gens::constant_from(['a', '\u{e9}', '\u{263a}', '\u{1f600}']);
    property(gens::tuple((gens::string_of(ch, 0..=2000), gens::bool())), |cx, (msg, _)| {
        let e = WireError::new(ErrorCode::INTERNAL, &msg);
        prop_assert!(msg.starts_with(&e.message));
        prop_assert!(e.message.len() <= MAX_ERROR_MESSAGE_BYTES);
        // At most one character is dropped beyond the cut (3 bytes of a 4-byte rune).
        prop_assert!(
            msg.len() <= MAX_ERROR_MESSAGE_BYTES && e.message == msg || e.message.len() + 4 > MAX_ERROR_MESSAGE_BYTES,
            "{}",
            e.message.len()
        );
        cx.collect(if msg.len() > MAX_ERROR_MESSAGE_BYTES { "cut" } else { "whole" });
        prop_assert_eq!(e.validate().is_ok(), !msg.is_empty());
    })
    .check();
}

// ---------- capabilities ----------

fn schema() -> Gen<SchemaRef> {
    gens::tuple((
        gens::constant_from(["spectra.inspect", "spectra.snapshot", "spectra.capabilities", "other", ""]),
        gens::i64_range(-1..=3),
    ))
    .map(|(name, version)| SchemaRef { name: name.to_string(), version })
}

fn capability() -> Gen<OperationCapability> {
    gens::tuple((op(), gens::option(schema()))).map(|(name, result_schema)| OperationCapability { name, result_schema })
}

fn limits() -> Gen<Limits> {
    let n = |max: i64| gens::frequency([(3, gens::i64_range(1..=max)), (1, gens::constant_from([-1, 0, max, max + 1, i64::MAX]))]);
    gens::tuple((n(MAX_REQUEST_BYTES), n(MAX_RESPONSE_BYTES), n(MAX_TIMEOUT_MS))).map(|(a, b, c)| Limits {
        max_request_bytes: a,
        max_response_bytes: b,
        max_timeout_ms: c,
    })
}

fn manifest() -> Gen<CapabilityManifest> {
    let versions = gens::option(gens::vec(gens::constant_from(["v1", "v2", ""]).map(String::from), 0..=2));
    gens::tuple((versions, gens::option(gens::vec(capability(), 0..=4)), limits())).map(|(protocol_versions, operations, limits)| {
        CapabilityManifest { protocol_versions, spectra_version: "1".into(), agent_version: String::new(), operations, limits }
    })
}

fn manifest_model_ok(m: &CapabilityManifest) -> bool {
    let l = &m.limits;
    let ops = m.operations.iter().flatten();
    let names: Vec<&str> = ops.clone().map(|o| o.name.as_str()).collect();
    let unique = names.iter().enumerate().all(|(i, n)| !names[..i].contains(n));
    m.protocol_versions.as_ref().is_some_and(|v| !v.is_empty())
        && ops.clone().all(|o| o.name.well_formed())
        && unique
        && (1..=MAX_REQUEST_BYTES).contains(&l.max_request_bytes)
        && (1..=MAX_RESPONSE_BYTES).contains(&l.max_response_bytes)
        && (1..=MAX_TIMEOUT_MS).contains(&l.max_timeout_ms)
}

#[tear_pbt::test]
fn manifest_validate_matches_the_rule_list() {
    property(manifest(), |cx, m| {
        let want = manifest_model_ok(&m);
        cx.collect(want.to_string());
        prop_assert_eq!(m.validate().is_ok(), want, "{m:?}: {:?}", m.validate());
    })
    .check();
}

#[tear_pbt::test]
fn negotiate_agrees_with_supports_and_the_schema_table() {
    property(gens::tuple((manifest(), op())), |cx, (m, o)| {
        let got = negotiate(&m, &o);
        let speaks = m.protocol_versions.iter().flatten().any(|v| v == "v1");
        let cap = m.supports(&o);
        let schema_ok = cap.is_none_or(|c| c.result_schema.as_ref().is_none_or(|s| check_result_schema(s).is_ok()));
        let want = speaks && cap.is_some() && schema_ok;
        cx.collect(want.to_string());
        prop_assert_eq!(got.is_ok(), want, "{got:?}");
        match got {
            Ok(c) => prop_assert_eq!(Some(&c), cap),
            Err(e) if !speaks => prop_assert_eq!(code_of(&e), ErrorCode::UNSUPPORTED_PROTOCOL_VERSION),
            Err(e) if cap.is_none() => prop_assert_eq!(code_of(&e), ErrorCode::UNSUPPORTED_OPERATION),
            Err(e) => prop_assert_eq!(code_of(&e), ErrorCode::INCOMPATIBLE_SPECTRA),
        }
    })
    .check();
}

#[tear_pbt::test]
fn result_schema_table_is_self_consistent() {
    property(schema(), |_cx, s| {
        prop_assert_eq!(check_result_schema(&s).is_ok(), supported_result_schema_version(&s.name) == Some(s.version));
    })
    .check();
    property(op(), |_cx, o| {
        if let Some(name) = result_schema_name(&o) {
            prop_assert_eq!(supported_result_schema_version(name), Some(1));
            prop_assert!(interface_for_operation(&o).is_some(), "{o}");
        }
        prop_assert_eq!(result_schema_name(&o).is_some(), interface_for_operation(&o).is_some());
    })
    .check();
}

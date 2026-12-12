//! The `spectra.capabilities` document: encode, decode, validate.

use spectra_protocol::*;
use tear_pbt::prelude::*;

fn json_schema(name: &str) -> Option<SchemaRef> {
    Some(SchemaRef { name: name.into(), version: 1 })
}

fn iface() -> Gen<SpectraInterface> {
    gens::tuple((
        gens::constant_from(["version", "inspect", "snapshot", "x-y.z_1", "Bad", "", "a b"]),
        gens::constant_from(["text", "json", "xml"]),
        gens::option(gens::constant_from([("spectra.inspect", 1), ("spectra.snapshot", 1), ("", 1), ("x", 0)])),
        gens::option(gens::vec(gens::constant_from(["spectra", "--json"]).map(String::from), 0..=2)),
    ))
    .map(|(name, output, schema, argv)| SpectraInterface {
        name: name.into(),
        argv,
        output: output.into(),
        result_schema: schema.map(|(n, v)| SchemaRef { name: n.into(), version: v }),
    })
}

fn doc() -> Gen<SpectraCapabilities> {
    gens::tuple((gens::vec(iface(), 0..=4), gens::bool(), gens::constant_from(["1.0", ""]), gens::i64_range(0..=2))).map(
        |(mut ifaces, with_caps, ver, schema_version)| {
            if with_caps {
                ifaces.push(SpectraInterface {
                    name: INTERFACE_CAPABILITIES.into(),
                    argv: Some(vec!["spectra".into(), "capabilities".into()]),
                    output: OUTPUT_JSON.into(),
                    result_schema: json_schema(SCHEMA_CAPABILITIES),
                });
            }
            SpectraCapabilities {
                schema: SchemaRef { name: SCHEMA_CAPABILITIES.into(), version: schema_version },
                spectra_version: ver.into(),
                os: "linux".into(),
                arch: "amd64".into(),
                interfaces: Some(ifaces),
            }
        },
    )
}

#[tear_pbt::test]
fn decode_agrees_with_validate_after_a_json_round_trip() {
    property(doc(), |cx, d| {
        let bytes = serde_json::to_vec(&d).expect("encode");
        let decoded = decode_spectra_capabilities(&bytes);
        let valid = d.validate();
        cx.collect(valid.is_ok().to_string());
        prop_assert_eq!(decoded.is_ok(), valid.is_ok(), "{d:?}: {decoded:?}");
        match (decoded, valid) {
            (Ok(back), Ok(())) => prop_assert_eq!(back, d),
            (Err(e), _) | (_, Err(e)) => prop_assert_eq!(code_of(&e), ErrorCode::INCOMPATIBLE_SPECTRA),
        }
    })
    .check();
}

#[tear_pbt::test]
fn result_schema_for_only_hands_back_the_declared_supported_schema() {
    property(
        gens::tuple((doc(), gens::constant_from([Operation::INSPECT, Operation::SNAPSHOT_CREATE, Operation::HEALTH]))),
        |_cx, (d, op)| match d.result_schema_for(&op) {
            Ok(s) => {
                prop_assert_eq!(Some(s.name.as_str()), result_schema_name(&op));
                prop_assert_eq!(Some(s.version), supported_result_schema_version(&s.name));
            }
            Err(e) if interface_for_operation(&op).is_none() => prop_assert_eq!(code_of(&e), ErrorCode::UNSUPPORTED_OPERATION),
            Err(e) => prop_assert_eq!(code_of(&e), ErrorCode::INCOMPATIBLE_SPECTRA),
        },
    )
    .check();
}

#[tear_pbt::test]
fn oversized_or_garbled_documents_are_incompatible_not_panics() {
    property(gens::bytes().max_len(64), |_cx, bytes| {
        if let Err(e) = decode_spectra_capabilities(&bytes) {
            prop_assert_eq!(code_of(&e), ErrorCode::INCOMPATIBLE_SPECTRA);
        }
    })
    .check();
    let big = vec![b' '; MAX_CAPABILITIES_BYTES + 1];
    assert!(decode_spectra_capabilities(&big).is_err());
}

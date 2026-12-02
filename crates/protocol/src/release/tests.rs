use super::*;

fn manifest() -> Manifest {
    Manifest {
        schema: MANIFEST_SCHEMA.into(),
        product: "spectra".into(),
        version: "v1.2.3".into(),
        published_at: Timestamp::parse_rfc3339("2026-09-24T00:00:00Z").expect("time"),
        key_id: "8552dd0ec84ef53d".into(),
        capabilities_schema_version: 1,
        artifacts: vec![Artifact {
            os: "darwin".into(),
            arch: "arm64".into(),
            path: "spectra-darwin-arm64.tar.gz".into(),
            sha256: "a".repeat(64),
            size: 123,
            format: "tar.gz".into(),
        }],
    }
}

#[test]
fn valid_manifest_passes() {
    manifest().validate().expect("valid");
}

#[test]
fn invalid_manifests_are_invalid_manifest_errors() {
    type Case = (&'static str, fn(&mut Manifest), &'static str);
    let cases: Vec<Case> = vec![
        ("parent path", |m| m.artifacts[0].path = "../spectra.tar.gz".into(), "artifact 0 path: invalid release manifest"),
        ("URL path", |m| m.artifacts[0].path = "https://x/y".into(), "artifact 0 path: invalid release manifest"),
        ("slash path", |m| m.artifacts[0].path = "a/b".into(), "artifact 0 path: invalid release manifest"),
        ("empty path", |m| m.artifacts[0].path = String::new(), "artifact 0 path: invalid release manifest"),
        ("backslash path", |m| m.artifacts[0].path = "a\\b".into(), "artifact 0 path: invalid release manifest"),
        ("long path", |m| m.artifacts[0].path = "a".repeat(256), "artifact 0 path: invalid release manifest"),
        (
            "duplicate platform",
            |m| m.artifacts.push(m.artifacts[0].clone()),
            "artifact 1 duplicate platform darwin/arm64: invalid release manifest",
        ),
        ("short sha256", |m| m.artifacts[0].sha256 = "abc".into(), "artifact 0 sha256: invalid release manifest"),
        ("nonhex sha256", |m| m.artifacts[0].sha256 = "z".repeat(64), "artifact 0 sha256: invalid release manifest"),
        ("upper sha256", |m| m.artifacts[0].sha256 = "A".repeat(64), "artifact 0 sha256: invalid release manifest"),
        ("zero size", |m| m.artifacts[0].size = 0, "artifact 0 size: invalid release manifest"),
        ("oversize", |m| m.artifacts[0].size = MAX_ARTIFACT_BYTES + 1, "artifact 0 size: invalid release manifest"),
        ("format", |m| m.artifacts[0].format = "zip".into(), "artifact 0 format: invalid release manifest"),
        ("os", |m| m.artifacts[0].os = "windows".into(), "artifact 0 os: invalid release manifest"),
        ("arch", |m| m.artifacts[0].arch = "386".into(), "artifact 0 arch: invalid release manifest"),
        ("no artifacts", |m| m.artifacts.clear(), "artifacts: invalid release manifest"),
        ("schema", |m| m.schema = "x".into(), "schema or product: invalid release manifest"),
        ("product", |m| m.product = "x".into(), "schema or product: invalid release manifest"),
        ("key id", |m| m.key_id = "8552DD0EC84EF53D".into(), "key_id: invalid release manifest"),
        ("capabilities", |m| m.capabilities_schema_version = 0, "capabilities_schema_version: invalid release manifest"),
        ("missing v", |m| m.version = "1.2.3".into(), "version: version \"1.2.3\": invalid release manifest"),
        ("missing patch", |m| m.version = "v1.2".into(), "version: version \"v1.2\": invalid release manifest"),
        ("build metadata", |m| m.version = "v1.2.3+meta".into(), "version: version \"v1.2.3+meta\": invalid release manifest"),
    ];
    for (name, edit, want) in cases {
        let mut m = manifest();
        edit(&mut m);
        let err = m.validate().expect_err(name);
        assert!(err.is(ReleaseErrorKind::InvalidManifest), "{name}: {err}");
        assert_eq!(err.message, want, "{name}");
    }
}

#[test]
fn versions_follow_the_go_pattern() {
    for good in ["v0.0.0", "v1.2.3", "v1.0.0-alpha", "v1.0.0-alpha.1", "v1.0.0-0.3.7", "v1.0.0-x-y-z.--", "v10.20.30-rc.1"] {
        parse_version(good).unwrap_or_else(|e| panic!("{good}: {e}"));
    }
    for bad in ["v01.2.3", "v1.2.3-01", "v1.2.3-", "v1.2.3+a", "v1.2.3-a..b", "V1.2.3", "v1.2.3.4", "v1..3", "v1.2.3-a_b", "v1.2.3\n"] {
        assert!(parse_version(bad).is_err(), "{bad}");
    }
    let v = parse_version("v1.2.3-rc.1").expect("parse");
    assert_eq!(v, Version { major: 1, minor: 2, patch: 3, prerelease: "rc.1".into() });
    assert_eq!(
        parse_version("v99999999999999999999.0.0").expect_err("overflow").message,
        "version \"v99999999999999999999.0.0\" component: invalid release manifest: strconv.Atoi: parsing \"99999999999999999999\": value out of range"
    );
    assert_eq!(
        parse_version("v1.2.3-01").expect_err("leading zero").message,
        "version \"v1.2.3-01\" numeric prerelease identifier: invalid release manifest"
    );
}

#[test]
fn timestamps_render_as_go_marshals_them() {
    let cases = [
        ("2026-12-01T06:11:47Z", "2026-12-01T06:11:47Z"),
        ("2026-12-01T06:11:47.500Z", "2026-12-01T06:11:47.5Z"),
        ("2026-12-01T06:11:47.000000000Z", "2026-12-01T06:11:47Z"),
        ("2026-12-01T06:11:47.1234567891234Z", "2026-12-01T06:11:47.123456789Z"),
        ("2026-12-01T06:11:47+00:00", "2026-12-01T06:11:47Z"),
        ("2026-12-01T06:11:47-00:00", "2026-12-01T06:11:47Z"),
        ("2026-12-01T06:11:47+05:30", "2026-12-01T06:11:47+05:30"),
        ("2024-02-29T23:59:59-08:00", "2024-02-29T23:59:59-08:00"),
    ];
    for (input, want) in cases {
        let t = Timestamp::parse_rfc3339(input).unwrap_or_else(|e| panic!("{input}: {e}"));
        assert_eq!(t.format().expect("format"), want, "{input}");
    }
    assert_eq!(Timestamp::default().format().expect("zero"), "0001-01-01T00:00:00Z");
}

#[test]
fn parse_takes_what_go_time_parse_takes() {
    // Go 1.26's time.Parse(time.RFC3339, s) and Time.UnmarshalJSON both take these.
    let loose = [
        ("2026-12-01T6:11:47Z", Ok("2026-12-01T06:11:47Z")),
        ("2026-12-01T06:11:47,5Z", Ok("2026-12-01T06:11:47.5Z")),
        ("2026-12-01T06:11:47+01:60", Ok("2026-12-01T06:11:47+02:00")),
        ("2026-12-01T06:11:47+23:59", Ok("2026-12-01T06:11:47+23:59")),
        ("2026-12-01T06:11:47+24:00", Err("Time.MarshalJSON: timezone hour outside of range [0,23]")),
    ];
    for (input, want) in loose {
        let t = Timestamp::parse_rfc3339(input).unwrap_or_else(|e| panic!("{input}: {e}"));
        assert_eq!(t.format().map_err(|e| e.message), want.map(String::from).map_err(String::from), "{input}");
    }
    for bad in [
        "2026-12-01 06:11:47Z",
        "2026-13-01T06:11:47Z",
        "2023-02-29T06:11:47Z",
        "2026-12-01T24:00:00Z",
        "2026-12-01T06:60:00Z",
        "2026-12-01T06:11:60Z",
        "2026-12-01T06:11:47",
        "2026-12-01T06:11:47z",
        "2026-12-01T06:11:47+0100",
        "2026-12-01T06:11:47+25:00",
        "26-12-01T06:11:47Z",
        "2026-12-01T06:11:47.Z",
        "2026-12-01T06:11:47\\u005a",
    ] {
        assert!(Timestamp::parse_rfc3339(bad).is_err(), "{bad}");
    }
}

#[test]
fn manifest_encodes_as_go_marshal_indent() {
    let got = String::from_utf8(encode_manifest(&manifest()).expect("encode")).expect("utf8");
    let want = r#"{
  "schema": "spectra.release/1",
  "product": "spectra",
  "version": "v1.2.3",
  "published_at": "2026-09-24T00:00:00Z",
  "key_id": "8552dd0ec84ef53d",
  "capabilities_schema_version": 1,
  "artifacts": [
    {
      "os": "darwin",
      "arch": "arm64",
      "path": "spectra-darwin-arm64.tar.gz",
      "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "size": 123,
      "format": "tar.gz"
    }
  ]
}
"#;
    assert_eq!(got, want);
    let mut far = manifest();
    far.published_at = Timestamp::parse_rfc3339("2026-12-01T06:11:47+24:00").expect("parse");
    assert_eq!(
        encode_manifest(&far).expect_err("offset").message,
        "marshal manifest: json: error calling MarshalJSON for type time.Time: Time.MarshalJSON: timezone hour outside of range [0,23]"
    );
}

#[test]
fn strict_decode_rejects_unknown_fields_and_trailing_data() {
    let raw = encode_manifest(&manifest()).expect("encode");
    assert_eq!(decode_manifest(&raw).expect("decode"), manifest());

    let text = String::from_utf8(raw.clone()).expect("utf8");
    let unknown = text.replacen(r#""product": "spectra""#, r#""product": "spectra", "unexpected": true"#, 1);
    assert_eq!(decode_manifest(unknown.as_bytes()).expect_err("unknown").message, "decode JSON: json: unknown field \"unexpected\"");
    let nested = text.replacen(r#""format": "tar.gz""#, r#""format": "tar.gz", "x": 1"#, 1);
    assert_eq!(decode_manifest(nested.as_bytes()).expect_err("nested").message, "decode JSON: json: unknown field \"x\"");

    let mut trailing = raw.clone();
    trailing.extend_from_slice(b" garbage");
    assert!(decode_manifest(&trailing).expect_err("garbage").message.starts_with("trailing JSON data: "));
    let mut second = raw.clone();
    second.extend_from_slice(b"{}");
    assert_eq!(decode_manifest(&second).expect_err("second").message, "trailing JSON value");
    let mut spaces = raw;
    spaces.extend_from_slice(b"\n \t\r\n");
    decode_manifest(&spaces).expect("trailing whitespace");

    assert!(decode_manifest(b"not JSON").expect_err("syntax").message.starts_with("decode JSON: "));
    assert!(decode_manifest(b"").is_err());
}

#[test]
fn decode_follows_go_field_rules() {
    // Case-insensitive keys, the last duplicate wins, null leaves a field, a missing
    // published_at is Go's zero time.
    let raw = br#"{"Schema":"x","schema":"spectra.release/1","product":"spectra","version":null,"key_id":"8552dd0ec84ef53d","capabilities_schema_version":2,"artifacts":[]}"#;
    let m = decode_manifest(raw).expect("decode");
    assert_eq!(m.schema, MANIFEST_SCHEMA);
    assert_eq!(m.version, "");
    assert_eq!(m.published_at, Timestamp::default());
    assert_eq!(m.capabilities_schema_version, 2);

    let loose_time = br#"{"published_at":"2026-12-01T6:11:47Z"}"#;
    assert_eq!(decode_manifest(loose_time).expect("one-digit hour").published_at.format().expect("format"), "2026-12-01T06:11:47Z");
    let bad_time = br#"{"published_at":"2026-12-01T06:11:47.Z"}"#;
    assert!(decode_manifest(bad_time).expect_err("bad time").message.starts_with("decode JSON: parsing time "));
    let not_string = br#"{"published_at":5}"#;
    assert_eq!(decode_manifest(not_string).expect_err("number").message, "decode JSON: Time.UnmarshalJSON: input is not a JSON string");
    let wrong_type = br#"{"capabilities_schema_version":1.5}"#;
    assert_eq!(
        decode_manifest(wrong_type).expect_err("float").message,
        "decode JSON: json: cannot unmarshal number 1.5 into Go struct field Manifest.capabilities_schema_version of type int"
    );
    let nested_type = br#"{"artifacts":[{"size":"1"}]}"#;
    assert_eq!(
        decode_manifest(nested_type).expect_err("size").message,
        "decode JSON: json: cannot unmarshal string into Go struct field Artifact.artifacts.size of type int64"
    );
}

#[test]
fn signature_document_round_trips() {
    let sig = Signature { schema: SIGNATURE_SCHEMA.into(), key_id: "8552dd0ec84ef53d".into(), signature: "AAAA+/==".into() };
    let raw = encode_signature(&sig);
    assert_eq!(raw, br#"{"schema":"spectra.release-signature/1","key_id":"8552dd0ec84ef53d","signature":"AAAA+/=="}"#);
    assert_eq!(decode_signature(&raw).expect("decode"), sig);
}

#[test]
fn signed_message_is_the_domain_then_the_raw_bytes() {
    assert_eq!(signed_message(b"{}\n"), b"spectra-release-manifest-v1\n{}\n");
}

#[test]
fn artifact_for_selects_an_exact_platform() {
    let m = manifest();
    assert_eq!(m.artifact_for("darwin", "arm64").expect("found").path, "spectra-darwin-arm64.tar.gz");
    let err = m.artifact_for("linux", "amd64").expect_err("missing");
    assert!(err.is(ReleaseErrorKind::UnsupportedPlatform));
    assert_eq!(err.message, "linux/amd64: unsupported release platform");
}

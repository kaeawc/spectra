use super::*;

/// Go's `buildWire`: junk, the sentinel, version, count, the status bytes, trailing junk.
fn build_wire(version: u8, statuses: &str) -> Vec<u8> {
    let mut w = b"some-preceding-bytes-".to_vec();
    w.extend_from_slice(SENTINEL);
    w.extend_from_slice(&[version, statuses.len() as u8]);
    w.extend_from_slice(statuses.as_bytes());
    w.extend_from_slice(b"-trailing");
    w
}

// Go: TestParseHardened.
#[test]
fn parse_hardened() {
    let cfg = parse(&build_wire(1, "000011011")).expect("parse");
    assert_eq!(cfg.version, 1);
    assert_eq!(cfg.fuses.len(), 9);
    assert_eq!(cfg.get("RunAsNode"), Some(Status::Disabled));
    assert_eq!(cfg.get("EnableEmbeddedAsarIntegrityValidation"), Some(Status::Enabled));
    assert!(cfg.audit().is_empty());
}

// Go: TestParseInsecure.
#[test]
fn parse_insecure() {
    let findings = parse(&build_wire(1, "101000000")).expect("parse").audit();
    let fuses: Vec<(&str, &str)> = findings.iter().map(|f| (f.fuse.as_str(), f.severity.as_str())).collect();
    assert_eq!(
        fuses,
        [
            ("RunAsNode", "critical"),
            ("EnableNodeOptionsEnvironmentVariable", "warn"),
            ("EnableEmbeddedAsarIntegrityValidation", "warn"),
            ("OnlyLoadAppFromAsar", "info")
        ]
    );
}

// Go: TestParseNoSentinel, TestParseTruncated, TestParseCountExceedsData.
#[test]
fn parse_errors() {
    assert_eq!(parse(b"nothing to see here"), Err(Error::NoSentinel));
    let mut w = b"x".to_vec();
    w.extend_from_slice(SENTINEL);
    assert_eq!(parse(&w), Err(Error::Truncated));
    let mut w = SENTINEL.to_vec();
    w.extend_from_slice(&[1, 20, b'0', b'0']);
    assert_eq!(parse(&w), Err(Error::CountExceedsData(20)));
    assert_eq!(Error::CountExceedsData(20).to_string(), "electronfuse: fuse count 20 exceeds data");
}

// Go: TestUnknownFuseIndexNamed.
#[test]
fn unknown_fuse_index_named() {
    let cfg = parse(&build_wire(1, "0000000000")).expect("parse");
    assert_eq!((cfg.fuses[8].name.as_str(), cfg.fuses[9].name.as_str()), ("Fuse8", "Fuse9"));
}

// Go: TestStatusFromByte.
#[test]
fn status_from_bytes() {
    for (b, want) in [(b'0', Status::Disabled), (b'1', Status::Enabled), (b'2', Status::Removed), (b'x', Status::Removed)] {
        assert_eq!(status_from_byte(b), want);
    }
}

#[test]
fn no_fuses_is_null() {
    let cfg = parse(&build_wire(2, "")).expect("parse");
    assert_eq!(spectra_base::gojson::to_vec(&cfg).expect("json"), br#"{"version":2,"fuses":null}"#);
}

use super::*;

/// The Go module's test key: the seed is SHA-256 of `spectra-release-test-key`.
fn test_key() -> SigningKey {
    SigningKey::from_seed(&sha256(b"spectra-release-test-key")).expect("seed")
}

#[test]
fn test_key_matches_the_go_module() {
    let key = test_key();
    assert_eq!(format_public_key(key.public()), "ed25519:5UZFRPeIBtPPQ3YyMlZ07u/tGoxTagFx2gk7aSANkH8=");
    assert_eq!(key_id(key.public()), "8552dd0ec84ef53d");
    let parsed = parse_public_key("ed25519:5UZFRPeIBtPPQ3YyMlZ07u/tGoxTagFx2gk7aSANkH8=").expect("parse");
    assert_eq!(parsed, TrustedKey { id: "8552dd0ec84ef53d".into(), key: key.public().to_vec() });
}

#[test]
fn base64_is_strict_and_ignores_newlines() {
    assert_eq!(decode_base64("AA\r\nAA").as_deref(), Some(&[0u8, 0, 0][..]));
    assert_eq!(decode_base64("AB=="), None, "non-zero bits under the padding");
    assert_eq!(decode_base64("AA"), None, "padding is required");
    assert_eq!(base64_error("AB=="), "illegal base64 data at input byte 2");
    assert_eq!(base64_error("AA=="), "illegal base64 data at input byte 2");
    assert_eq!(base64_error("AA=A"), "illegal base64 data at input byte 3");
    assert_eq!(base64_error("AAAAA"), "illegal base64 data at input byte 4");
    assert_eq!(base64_error("AAA*"), "illegal base64 data at input byte 3");
}

#[test]
fn verify_artifact_digest_reads_at_most_one_byte_past_the_size() {
    let content = b"artifact";
    let a = Artifact {
        os: "darwin".into(),
        arch: "arm64".into(),
        path: "a.tar.gz".into(),
        sha256: hex(&sha256(content)),
        size: 8,
        format: "tar.gz".into(),
    };
    let reader = |data: &'static [u8], max: std::rc::Rc<std::cell::Cell<u64>>| {
        move |off: u64, buf: &mut [u8]| {
            let start = usize::try_from(off).unwrap_or(usize::MAX).min(data.len());
            let n = buf.len().min(data.len() - start);
            buf[..n].copy_from_slice(&data[start..start + n]);
            max.set(max.get().max(off + n as u64));
            Ok(n)
        }
    };
    let seen = std::rc::Rc::new(std::cell::Cell::new(0));
    verify_artifact_digest(&a, reader(content, seen.clone())).expect("match");
    for data in [&b"artifac"[..], b"artifact!!!!", b"artifacT"] {
        let seen = std::rc::Rc::new(std::cell::Cell::new(0));
        let err = verify_artifact_digest(&a, reader(data, seen.clone())).expect_err("mismatch");
        assert!(err.is(ReleaseErrorKind::ArtifactMismatch), "{err}");
        assert!(seen.get() <= 9, "read {} bytes", seen.get());
    }
    let mut bad = a;
    bad.size = 0;
    assert!(verify_artifact_digest(&bad, reader(content, seen)).expect_err("metadata").is(ReleaseErrorKind::InvalidManifest));
}

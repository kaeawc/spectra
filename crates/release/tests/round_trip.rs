//! keygen, manifest, sign and verify end to end with a test key, and the Go module's own
//! `release/v1` fixtures (`testdata/go-fixtures`, signed by its test key).

mod support;

use std::os::unix::fs::PermissionsExt;

use spectra_protocol::release::ReleaseErrorKind;
use spectra_release::keys::{self, SigningKey, parse_public_key, sha256};
use support::{Scratch, run, strings};

const GO_TEST_PUBLIC: &str = "ed25519:5UZFRPeIBtPPQ3YyMlZ07u/tGoxTagFx2gk7aSANkH8=";

fn fixture(name: &str) -> Vec<u8> {
    #[allow(clippy::disallowed_methods)]
    std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/go-fixtures").join(name)).expect("fixture")
}

#[test]
fn go_module_fixtures() {
    let key = parse_public_key(GO_TEST_PUBLIC).expect("key");
    let m = keys::verify(&fixture("valid.manifest.json"), &fixture("valid.sig.json"), std::slice::from_ref(&key)).expect("valid");
    assert_eq!(m.version, "v1.2.3");
    let err =
        keys::verify(&fixture("tampered.manifest.json"), &fixture("valid.sig.json"), std::slice::from_ref(&key)).expect_err("tampered");
    assert!(err.is(ReleaseErrorKind::BadSignature), "{err}");
    let err =
        keys::verify(&fixture("valid.manifest.json"), &fixture("wrong-key.sig.json"), std::slice::from_ref(&key)).expect_err("wrong key");
    assert!(err.is(ReleaseErrorKind::UntrustedKey), "{err}");

    // Ed25519 is deterministic: signing the fixture again gives Go's signature document.
    let signer = SigningKey::from_seed(&sha256(b"spectra-release-test-key")).expect("seed");
    let mut want = fixture("valid.sig.json");
    assert_eq!(want.pop(), Some(b'\n'));
    assert_eq!(keys::sign(&fixture("valid.manifest.json"), &signer).expect("sign"), want);
}

/// Runs keygen in `dir` and returns the public key text.
#[allow(clippy::disallowed_methods)]
fn keygen(dir: &Scratch, seed: [u8; 32]) -> String {
    let got = run(&strings(&["keygen", "--private-out", &dir.s("key"), "--public-out", &dir.s("key.pub")]), &[], seed);
    assert_eq!((got.code, got.stderr.as_str()), (0, ""));
    let signer = SigningKey::from_seed(&seed).expect("seed");
    assert_eq!(got.stdout, format!("{}\n", keys::key_id(signer.public())));
    assert_eq!(dir.read("key"), format!("{}\n", keys::encode_base64(&seed)).into_bytes());
    let public = String::from_utf8(dir.read("key.pub")).expect("utf8");
    assert_eq!(public, format!("{}\n", keys::format_public_key(signer.public())));
    for f in ["key", "key.pub"] {
        assert_eq!(std::fs::metadata(dir.path(f)).expect("meta").permissions().mode() & 0o777, 0o600, "{f}");
    }

    // keygen never overwrites, and leaves no half pair behind.
    let again = run(&strings(&["keygen", "--private-out", &dir.s("key"), "--public-out", &dir.s("other.pub")]), &[], seed);
    assert_eq!(again.code, 1);
    assert!(again.stderr.contains("file exists"), "{}", again.stderr);
    let half = run(&strings(&["keygen", "--private-out", &dir.s("new.key"), "--public-out", &dir.s("key.pub")]), &[], seed);
    assert_eq!(half.code, 1);
    assert!(!dir.path("new.key").exists());
    public.trim().to_string()
}

#[test]
fn keygen_manifest_sign_verify() {
    let dir = Scratch::new("round-trip");
    let seed = sha256(b"round trip seed");
    let public = keygen(&dir, seed);
    let public = public.as_str();
    let signer = SigningKey::from_seed(&seed).expect("seed");
    dir.write("dist/spectra_v2.0.0_linux_amd64.tar.gz", b"fake-linux-amd64");
    dir.write("dist/spectra_v2.0.0_darwin_arm64.tar.gz", b"fake-darwin-arm64");
    let manifest = run(
        &strings(&[
            "manifest",
            "--version",
            "v2.0.0",
            "--public-key",
            public,
            "--capabilities-schema-version",
            "1",
            "--published-at",
            "2026-12-01T00:00:00Z",
            "--out",
            &dir.s("dist/spectra-release.json"),
            &dir.s("dist/spectra_v2.0.0_linux_amd64.tar.gz"),
            &dir.s("dist/spectra_v2.0.0_darwin_arm64.tar.gz"),
        ]),
        &[],
        seed,
    );
    assert_eq!((manifest.code, manifest.stderr.as_str()), (0, ""));
    let key_text = String::from_utf8(dir.read("key")).expect("utf8");
    let sign = run(
        &strings(&["sign", "--manifest", &dir.s("dist/spectra-release.json"), "--out", &dir.s("dist/spectra-release.json.sig")]),
        &[("SPECTRA_RELEASE_ED25519_KEY", key_text.trim())],
        seed,
    );
    assert_eq!((sign.code, sign.stderr.as_str()), (0, ""));
    let verify_args = strings(&[
        "verify",
        "--manifest",
        &dir.s("dist/spectra-release.json"),
        "--signature",
        &dir.s("dist/spectra-release.json.sig"),
        "--trusted-key",
        public,
        "--artifacts-dir",
        &dir.s("dist"),
    ]);
    let verify = run(&verify_args, &[], seed);
    assert_eq!(
        (verify.code, verify.stdout.clone(), verify.stderr.as_str()),
        (0, format!("ok v2.0.0 {}\n", keys::key_id(signer.public())), "")
    );

    dir.write("dist/spectra_v2.0.0_darwin_arm64.tar.gz", b"tampered");
    let tampered = run(&verify_args, &[], seed);
    assert_eq!(tampered.code, 1);
    assert!(tampered.stderr.contains("artifact digest or size mismatch"), "{}", tampered.stderr);
}

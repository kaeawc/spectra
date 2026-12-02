//! The signed manifests attached to the published releases (`testdata/published/<tag>`, from
//! `gh release download <tag> -p 'spectra-release.json*'`), checked against the committed trust
//! root: the port verifies the Go tool's signatures, writes the same manifest bytes from the same
//! fields, and rejects any changed byte.

mod support;

use spectra_protocol::release::{ReleaseErrorKind, decode_manifest, encode_manifest};
use spectra_release::keys::{self, parse_public_key};
use support::{Scratch, run, strings};

const TAGS: [&str; 5] = ["v0.1.0", "v0.1.1", "v0.1.2", "v0.1.3", "v0.3.1"];

fn trust_root() -> keys::TrustedKey {
    parse_public_key(include_str!("../../../packaging/release/spectra-release.pub").trim()).expect("trust root")
}

#[allow(clippy::disallowed_methods)] // fixtures on disk
fn published(tag: &str) -> (Vec<u8>, Vec<u8>) {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/published").join(tag);
    (std::fs::read(dir.join("spectra-release.json")).expect("manifest"), std::fs::read(dir.join("spectra-release.json.sig")).expect("sig"))
}

#[test]
fn every_published_manifest_verifies_against_the_trust_root() {
    let key = trust_root();
    for tag in TAGS {
        let (manifest, sig) = published(tag);
        let m = keys::verify(&manifest, &sig, std::slice::from_ref(&key)).unwrap_or_else(|e| panic!("{tag}: {e}"));
        assert_eq!(m.version, tag);
        assert_eq!(m.key_id, key.id);
        assert_eq!(m.artifacts.len(), 4, "{tag}");
    }
}

#[test]
fn the_cli_verifies_every_published_manifest() {
    let public = include_str!("../../../packaging/release/spectra-release.pub").trim();
    for tag in TAGS {
        let (manifest, sig) = published(tag);
        let dir = Scratch::new("published");
        dir.write("m.json", &manifest);
        dir.write("s.json", &sig);
        let got = run(
            &strings(&["verify", "--manifest", &dir.s("m.json"), "--signature", &dir.s("s.json"), "--trusted-key", public]),
            &[],
            [0; 32],
        );
        assert_eq!((got.code, got.stderr.as_str()), (0, ""), "{tag}");
        assert_eq!(got.stdout, format!("ok {tag} {}\n", trust_root().id));
    }
}

#[test]
fn the_port_writes_the_published_manifest_bytes() {
    for tag in TAGS {
        let (manifest, _) = published(tag);
        let m = decode_manifest(&manifest).expect("decode");
        assert_eq!(encode_manifest(&m).expect("encode"), manifest, "{tag}");
    }
}

#[test]
fn any_changed_byte_fails_verification() {
    let key = trust_root();
    let (manifest, sig) = published("v0.3.1");
    for i in [0, 40, manifest.len() / 2, manifest.len() - 1] {
        let mut tampered = manifest.clone();
        tampered[i] ^= 0x01;
        let err = keys::verify(&tampered, &sig, std::slice::from_ref(&key)).expect_err("tampered");
        assert!(err.is(ReleaseErrorKind::BadSignature), "byte {i}: {err}");
    }
    let other = parse_public_key("ed25519:5UZFRPeIBtPPQ3YyMlZ07u/tGoxTagFx2gk7aSANkH8=").expect("other");
    let err = keys::verify(&manifest, &sig, &[other]).expect_err("untrusted");
    assert!(err.is(ReleaseErrorKind::UntrustedKey), "{err}");
}

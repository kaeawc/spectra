//! The release key and signature scheme (the Go module's `release/v1` `sign.go`): Ed25519 over
//! [`signed_message`], keys written as `ed25519:<base64>`, key ids from SHA-256, and the
//! verification order `FORMAT.md` makes normative.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use spectra_base::gojsondecode::check_valid;
use spectra_protocol::release::{
    Artifact, MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES, Manifest, ReleaseError, ReleaseErrorKind, SIGNATURE_SCHEMA, Signature,
    decode_manifest_with, decode_signature_with, encode_signature, lower_hex, signed_message,
};

pub const SEED_SIZE: usize = 32;
pub const PUBLIC_KEY_SIZE: usize = 32;
pub const SIGNATURE_SIZE: usize = 64;
const PUBLIC_KEY_PREFIX: &str = "ed25519:";

/// Fills `buf` from the operating system's random source.
pub fn system_random(buf: &mut [u8]) -> Result<(), String> {
    use ring::rand::SecureRandom;
    ring::rand::SystemRandom::new().fill(buf).map_err(|_| "crypto/rand: no randomness available".to_string())
}

/// Go's `encoding/base64` `StdEncoding.Strict().DecodeString`: padded, no stray bits, and `\r` and
/// `\n` anywhere ignored.
pub fn decode_base64(s: &str) -> Option<Vec<u8>> {
    let cleaned: String = s.chars().filter(|c| *c != '\r' && *c != '\n').collect();
    STANDARD.decode(cleaned).ok()
}

pub fn encode_base64(b: &[u8]) -> String {
    STANDARD.encode(b)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, data).as_ref());
    out
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The lowercase hex of the first eight bytes of the key's SHA-256.
pub fn key_id(public: &[u8]) -> String {
    hex(&sha256(public)[..8])
}

/// `ed25519:` and the standard base64 of the 32-byte key.
pub fn format_public_key(public: &[u8]) -> String {
    format!("{PUBLIC_KEY_PREFIX}{}", encode_base64(public))
}

/// A public key the verifier trusts, with its id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedKey {
    pub id: String,
    pub key: Vec<u8>,
}

/// Go's `ParsePublicKey`.
pub fn parse_public_key(s: &str) -> Result<TrustedKey, ReleaseError> {
    let Some(encoded) = s.strip_prefix(PUBLIC_KEY_PREFIX) else {
        return Err(ReleaseError::wrap("public key prefix", ReleaseErrorKind::UntrustedKey));
    };
    let key = decode_base64(encoded).ok_or_else(|| ReleaseError::other(format!("public key base64: {}", base64_error(encoded))))?;
    if key.len() != PUBLIC_KEY_SIZE {
        return Err(ReleaseError::wrap("public key length", ReleaseErrorKind::UntrustedKey));
    }
    Ok(TrustedKey { id: key_id(&key), key })
}

/// Go's `base64.CorruptInputError` text for input the strict decoder refused: the offset of the
/// byte it stopped at.
fn base64_error(s: &str) -> String {
    let b: Vec<u8> = s.bytes().filter(|c| *c != b'\r' && *c != b'\n').collect();
    let data = b.iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'+' || **c == b'/').count();
    let offset = if data == b.len() {
        // Unpadded: Go reports the start of the last, short group (a lone character's own offset).
        if data % 4 == 1 { data - 1 } else { data - data % 4 }
    } else if b[data] == b'=' && data % 4 >= 2 {
        let want = 4 - data % 4;
        let pads = b[data..].iter().take_while(|c| **c == b'=').count();
        if pads < want {
            data + pads
        } else if data + want == b.len() {
            // Well-formed, so the strict decoder refused non-zero bits under the padding.
            data
        } else {
            data + want
        }
    } else {
        data
    };
    format!("illegal base64 data at input byte {offset}")
}

/// An Ed25519 signing key, from its 32-byte seed.
pub struct SigningKey(Ed25519KeyPair);

impl SigningKey {
    pub fn from_seed(seed: &[u8]) -> Option<Self> {
        Ed25519KeyPair::from_seed_unchecked(seed).ok().map(Self)
    }

    pub fn public(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.0.sign(msg).as_ref().to_vec()
    }
}

/// Go's `release.Sign`: checks the manifest bytes as a verifier will, then signs them as they are.
pub fn sign(manifest: &[u8], key: &SigningKey) -> Result<Vec<u8>, ReleaseError> {
    if manifest.len() > MAX_MANIFEST_BYTES {
        return Err(ReleaseError::wrap("manifest size", ReleaseErrorKind::InvalidManifest));
    }
    let m = decode_manifest_with(manifest, &check_valid).map_err(|e| manifest_json_error(&e))?;
    m.validate().map_err(|e| e.context("manifest validation"))?;
    if m.key_id != key_id(key.public()) {
        return Err(ReleaseError::wrap("manifest key_id differs from signing key", ReleaseErrorKind::InvalidManifest));
    }
    let sig =
        Signature { schema: SIGNATURE_SCHEMA.into(), key_id: m.key_id, signature: encode_base64(&key.sign(&signed_message(manifest))) };
    Ok(encode_signature(&sig))
}

/// `manifest JSON: invalid release manifest: <decode error>`.
fn manifest_json_error(e: &ReleaseError) -> ReleaseError {
    let kind = ReleaseErrorKind::InvalidManifest;
    ReleaseError { kind: Some(kind), message: format!("manifest JSON: {}: {e}", kind.text()) }
}

/// Go's `release.Verify`, in `FORMAT.md`'s order: size caps, the signature document, the trusted
/// key, Ed25519 over the raw bytes, and only then the manifest.
pub fn verify(manifest: &[u8], signature: &[u8], trusted: &[TrustedKey]) -> Result<Manifest, ReleaseError> {
    if signature.len() > MAX_MANIFEST_BYTES || manifest.len() > MAX_MANIFEST_BYTES {
        return Err(ReleaseError::wrap("release metadata size", ReleaseErrorKind::InvalidManifest));
    }
    let sig = decode_signature_with(signature, &check_valid).map_err(|e| {
        let kind = ReleaseErrorKind::BadSignature;
        ReleaseError { kind: Some(kind), message: format!("signature JSON: {}: {e}", kind.text()) }
    })?;
    if sig.schema != SIGNATURE_SCHEMA {
        return Err(ReleaseError::wrap("signature schema", ReleaseErrorKind::BadSignature));
    }
    let public = trusted
        .iter()
        .find(|k| k.id == sig.key_id && k.key.len() == PUBLIC_KEY_SIZE && key_id(&k.key) == k.id)
        .map(|k| k.key.as_slice())
        .ok_or_else(|| {
            ReleaseError::wrap(
                format!("signature key_id {}", spectra_protocol::release::go_quote(&sig.key_id)),
                ReleaseErrorKind::UntrustedKey,
            )
        })?;
    let raw = decode_base64(&sig.signature)
        .filter(|r| r.len() == SIGNATURE_SIZE)
        .ok_or_else(|| ReleaseError::wrap("signature encoding or length", ReleaseErrorKind::BadSignature))?;
    UnparsedPublicKey::new(&ED25519, public)
        .verify(&signed_message(manifest), &raw)
        .map_err(|_| ReleaseError::wrap("ed25519 verification", ReleaseErrorKind::BadSignature))?;
    let m = decode_manifest_with(manifest, &check_valid).map_err(|e| manifest_json_error(&e))?;
    m.validate().map_err(|e| e.context("manifest validation"))?;
    if m.key_id != sig.key_id {
        return Err(ReleaseError::wrap("manifest key_id differs from signature key_id", ReleaseErrorKind::InvalidManifest));
    }
    Ok(m)
}

/// Go's `VerifyArtifactDigest`: exactly the declared size and SHA-256. `read_at` reads the
/// archive from an offset (fewer bytes than asked at its end); at most `size + 1` bytes are read.
pub fn verify_artifact_digest(a: &Artifact, mut read_at: impl FnMut(u64, &mut [u8]) -> std::io::Result<usize>) -> Result<(), ReleaseError> {
    if a.size <= 0 || a.size > MAX_ARTIFACT_BYTES || !lower_hex(&a.sha256, 32) {
        return Err(ReleaseError::wrap("artifact metadata", ReleaseErrorKind::InvalidManifest));
    }
    let limit = u64::try_from(a.size).unwrap_or(0) + 1;
    let (n, digest) = digest_reader(limit, &mut read_at).map_err(|e| ReleaseError::other(format!("read artifact: {e}")))?;
    if n != limit - 1 {
        return Err(ReleaseError::wrap(format!("artifact size {n}, expected {}", a.size), ReleaseErrorKind::ArtifactMismatch));
    }
    // Both digests are public (one is in the signed manifest), so a plain compare is fine; Go's
    // constant-time compare is kept anyway.
    if !constant_time_eq(&digest, &unhex(&a.sha256)) {
        return Err(ReleaseError::wrap("artifact sha256", ReleaseErrorKind::ArtifactMismatch));
    }
    Ok(())
}

/// SHA-256 of up to `limit` bytes from `read_at`: the byte count and the digest.
pub fn digest_reader(limit: u64, read_at: &mut dyn FnMut(u64, &mut [u8]) -> std::io::Result<usize>) -> std::io::Result<(u64, [u8; 32])> {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = vec![0u8; 1 << 20];
    let mut n = 0u64;
    while n < limit {
        let want = usize::try_from((limit - n).min(buf.len() as u64)).unwrap_or(buf.len());
        let got = read_at(n, &mut buf[..want])?;
        if got == 0 {
            break;
        }
        ctx.update(&buf[..got]);
        n += got as u64;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    Ok((n, out))
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).filter_map(|i| u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()).collect()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests;

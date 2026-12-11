//! Signed release metadata, ported from the Go module's `release/v1` (see its `FORMAT.md`): the
//! manifest that lists one archive per platform, its detached signature document, and the
//! validation both sides apply. The Ed25519 and SHA-256 work lives in `kae-spectra-release`, so
//! this crate stays dependency-free beyond serde.
//!
//! The manifest is signed as written: [`signed_message`] is the domain prefix followed by the raw
//! file bytes, and [`encode_manifest`] writes the bytes Go's `json.MarshalIndent` writes.

use std::fmt;

use serde::Serialize;

/// Go's `strconv.Quote`, as the release errors print names and values.
pub use crate::godecode::go_quote;
use crate::godecode::{At, Decoder, GoStruct, Node};

pub const MANIFEST_SCHEMA: &str = "spectra.release/1";
pub const SIGNATURE_SCHEMA: &str = "spectra.release-signature/1";
/// Cap on the manifest and on the signature document.
pub const MAX_MANIFEST_BYTES: usize = 1 << 20;
/// Largest archive a manifest may list.
pub const MAX_ARTIFACT_BYTES: i64 = 512 << 20;
/// Prefix of the signed message, before the raw manifest bytes.
pub const SIGNATURE_DOMAIN: &str = "spectra-release-manifest-v1\n";

/// The Go module's sentinel errors (`errors.Is` targets).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseErrorKind {
    UntrustedKey,
    BadSignature,
    InvalidManifest,
    UnsupportedPlatform,
    ArtifactMismatch,
}

impl ReleaseErrorKind {
    pub fn text(self) -> &'static str {
        match self {
            Self::UntrustedKey => "untrusted release key",
            Self::BadSignature => "bad release signature",
            Self::InvalidManifest => "invalid release manifest",
            Self::UnsupportedPlatform => "unsupported release platform",
            Self::ArtifactMismatch => "artifact digest or size mismatch",
        }
    }
}

/// A release error: the Go error's text, and which sentinel it wraps (if any).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseError {
    pub kind: Option<ReleaseErrorKind>,
    pub message: String,
}

impl ReleaseError {
    /// `"<context>: <sentinel>"`, Go's `fmt.Errorf("context: %w", ErrX)`.
    pub fn wrap(context: impl fmt::Display, kind: ReleaseErrorKind) -> Self {
        Self { kind: Some(kind), message: format!("{context}: {}", kind.text()) }
    }

    /// An error with no sentinel behind it.
    pub fn other(message: impl Into<String>) -> Self {
        Self { kind: None, message: message.into() }
    }

    /// `"<context>: <self>"`, keeping the sentinel.
    pub fn context(self, context: impl fmt::Display) -> Self {
        Self { kind: self.kind, message: format!("{context}: {}", self.message) }
    }

    pub fn is(&self, kind: ReleaseErrorKind) -> bool {
        self.kind == Some(kind)
    }
}

impl fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ReleaseError {}

fn invalid(context: impl fmt::Display) -> ReleaseError {
    ReleaseError::wrap(context, ReleaseErrorKind::InvalidManifest)
}

/// One archive in the manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Artifact {
    pub os: String,
    pub arch: String,
    pub path: String,
    pub sha256: String,
    pub size: i64,
    pub format: String,
}

/// `spectra-release.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Manifest {
    pub schema: String,
    pub product: String,
    pub version: String,
    pub published_at: Timestamp,
    pub key_id: String,
    pub capabilities_schema_version: i64,
    pub artifacts: Vec<Artifact>,
}

/// `spectra-release.json.sig`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Signature {
    pub schema: String,
    pub key_id: String,
    pub signature: String,
}

/// A Go `time.Time` as the manifest carries it: the wall clock and offset it was written with,
/// rendered as Go's `MarshalJSON` renders it (RFC 3339, nanoseconds without trailing zeros, `Z`
/// for a zero offset). The default is Go's zero time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timestamp {
    /// `[year, month, day, hour, minute, second]`.
    fields: [u32; 6],
    nanos: u32,
    offset_minutes: i32,
}

impl Default for Timestamp {
    fn default() -> Self {
        Self { fields: [1, 1, 1, 0, 0, 0], nanos: 0, offset_minutes: 0 }
    }
}

impl Timestamp {
    /// Go's `time.Parse(time.RFC3339, s)`, which `Time.UnmarshalJSON` also accepts (Go 1.26): it
    /// takes a one-digit hour, a comma before the fraction, and an offset of up to 24 hours or
    /// 60 minutes.
    pub fn parse_rfc3339(s: &str) -> Result<Self, ReleaseError> {
        gotime::parse(s).map_err(ReleaseError::other)
    }

    /// Go's `MarshalJSON` text, without the quotes; an offset of 24 hours or more is Go's error.
    pub fn format(&self) -> Result<String, ReleaseError> {
        let [y, mo, d, h, mi, sec] = self.fields;
        let mut out = format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{sec:02}");
        if self.nanos != 0 {
            let frac = format!("{:09}", self.nanos);
            out.push('.');
            out.push_str(frac.trim_end_matches('0'));
        }
        if self.offset_minutes == 0 {
            out.push('Z');
            return Ok(out);
        }
        let abs = self.offset_minutes.unsigned_abs();
        if abs / 60 >= 24 {
            return Err(ReleaseError::other("Time.MarshalJSON: timezone hour outside of range [0,23]"));
        }
        let sign = if self.offset_minutes < 0 { '-' } else { '+' };
        out.push_str(&format!("{sign}{:02}:{:02}", abs / 60, abs % 60));
        Ok(out)
    }
}

impl Serialize for Timestamp {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let text = self
            .format()
            .map_err(|e| <S::Error as serde::ser::Error>::custom(format!("json: error calling MarshalJSON for type time.Time: {e}")))?;
        s.serialize_str(&text)
    }
}

fn days_in(month: u32, year: u32) -> u32 {
    match month {
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// A strict release version: `vMAJOR.MINOR.PATCH` with an optional SemVer prerelease and no
/// build metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Version {
    pub major: i64,
    pub minor: i64,
    pub patch: i64,
    pub prerelease: String,
}

/// Go's `release.ParseVersion`.
pub fn parse_version(s: &str) -> Result<Version, ReleaseError> {
    let bad = || invalid(format!("version {}", go_quote(s)));
    let rest = s.strip_prefix('v').ok_or_else(bad)?;
    let (core, pre) = match rest.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (rest, None),
    };
    let nums: Vec<&str> = core.split('.').collect();
    if nums.len() != 3 || !nums.iter().all(|n| numeric_component(n)) {
        return Err(bad());
    }
    let mut parsed = [0i64; 3];
    for (slot, n) in parsed.iter_mut().zip(&nums) {
        *slot = n.parse().map_err(|_| {
            let text = format!(
                "version {} component: {}: strconv.Atoi: parsing {}: value out of range",
                go_quote(s),
                ReleaseErrorKind::InvalidManifest.text(),
                go_quote(n)
            );
            ReleaseError { kind: Some(ReleaseErrorKind::InvalidManifest), message: text }
        })?;
    }
    let prerelease = pre.unwrap_or_default();
    if let Some(pre) = pre {
        let ids_ok = pre.split('.').all(|id| !id.is_empty() && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'));
        if !ids_ok {
            return Err(bad());
        }
        if pre.split('.').any(|id| id.len() > 1 && id.starts_with('0') && id.bytes().all(|c| c.is_ascii_digit())) {
            return Err(invalid(format!("version {} numeric prerelease identifier", go_quote(s))));
        }
    }
    Ok(Version { major: parsed[0], minor: parsed[1], patch: parsed[2], prerelease: prerelease.to_string() })
}

/// `0|[1-9][0-9]*`.
fn numeric_component(n: &str) -> bool {
    !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()) && (n == "0" || !n.starts_with('0'))
}

/// `len(s) == 2*bytes` and every character is `[0-9a-f]`.
pub fn lower_hex(s: &str, bytes: usize) -> bool {
    s.len() == bytes * 2 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn safe_file_name(p: &str) -> bool {
    !p.is_empty() && p.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

impl Manifest {
    /// Go's `Manifest.Validate`: every field that controls release selection and installation.
    pub fn validate(&self) -> Result<(), ReleaseError> {
        if self.schema != MANIFEST_SCHEMA || self.product != "spectra" {
            return Err(invalid("schema or product"));
        }
        parse_version(&self.version).map_err(|e| e.context("version"))?;
        if !lower_hex(&self.key_id, 8) {
            return Err(invalid("key_id"));
        }
        if self.capabilities_schema_version < 1 {
            return Err(invalid("capabilities_schema_version"));
        }
        if self.artifacts.is_empty() {
            return Err(invalid("artifacts"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for (i, a) in self.artifacts.iter().enumerate() {
            a.validate(i, &mut seen)?;
        }
        Ok(())
    }

    /// Go's `Manifest.ArtifactFor`: the archive for an exact os/arch pair.
    pub fn artifact_for(&self, os: &str, arch: &str) -> Result<&Artifact, ReleaseError> {
        self.artifacts
            .iter()
            .find(|a| a.os == os && a.arch == arch)
            .ok_or_else(|| ReleaseError::wrap(format!("{os}/{arch}"), ReleaseErrorKind::UnsupportedPlatform))
    }
}

impl Artifact {
    fn validate(&self, i: usize, seen: &mut std::collections::BTreeSet<String>) -> Result<(), ReleaseError> {
        if self.os != "darwin" && self.os != "linux" {
            return Err(invalid(format!("artifact {i} os")));
        }
        if self.arch != "amd64" && self.arch != "arm64" {
            return Err(invalid(format!("artifact {i} arch")));
        }
        let pair = format!("{}/{}", self.os, self.arch);
        if !seen.insert(pair.clone()) {
            return Err(invalid(format!("artifact {i} duplicate platform {pair}")));
        }
        if self.path.len() > 255 || self.path.starts_with('.') || !safe_file_name(&self.path) {
            return Err(invalid(format!("artifact {i} path")));
        }
        if !lower_hex(&self.sha256, 32) {
            return Err(invalid(format!("artifact {i} sha256")));
        }
        if self.size <= 0 || self.size > MAX_ARTIFACT_BYTES {
            return Err(invalid(format!("artifact {i} size")));
        }
        if self.format != "tar.gz" {
            return Err(invalid(format!("artifact {i} format")));
        }
        Ok(())
    }
}

/// The signed message: [`SIGNATURE_DOMAIN`] followed by the exact manifest bytes.
pub fn signed_message(manifest: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SIGNATURE_DOMAIN.len() + manifest.len());
    out.extend_from_slice(SIGNATURE_DOMAIN.as_bytes());
    out.extend_from_slice(manifest);
    out
}

/// The manifest file: Go's `json.MarshalIndent(m, "", "  ")` and a newline.
pub fn encode_manifest(m: &Manifest) -> Result<Vec<u8>, ReleaseError> {
    let mut out = Vec::new();
    let mut ser = serde_json::Serializer::with_formatter(&mut out, serde_json::ser::PrettyFormatter::with_indent(b"  "));
    m.serialize(&mut ser).map_err(|e| ReleaseError::other(format!("marshal manifest: {e}")))?;
    out.push(b'\n');
    Ok(out)
}

/// The signature file: Go's `json.Marshal(sig)`, no newline.
pub fn encode_signature(sig: &Signature) -> Vec<u8> {
    // Three strings: serializing cannot fail.
    serde_json::to_vec(sig).unwrap_or_default()
}

/// Checks JSON syntax and returns the error text to report: Go's scanner (`spectra_base`'s
/// `gojsondecode::check_valid`) where the caller has it.
pub type SyntaxCheck<'a> = &'a dyn Fn(&[u8]) -> Result<(), String>;

/// No syntax check of its own: a syntax error is `serde_json`'s text.
fn serde_text(_: &[u8]) -> Result<(), String> {
    Ok(())
}

/// Go's `decodeStrict` of a manifest: one JSON value, unknown fields rejected, nothing after it.
pub fn decode_manifest(data: &[u8]) -> Result<Manifest, ReleaseError> {
    decode_strict(data, &serde_text)
}

/// [`decode_manifest`] with syntax errors worded by `check`.
pub fn decode_manifest_with(data: &[u8], check: SyntaxCheck<'_>) -> Result<Manifest, ReleaseError> {
    decode_strict(data, check)
}

/// Go's `decodeStrict` of a signature document.
pub fn decode_signature(data: &[u8]) -> Result<Signature, ReleaseError> {
    decode_strict(data, &serde_text)
}

/// [`decode_signature`] with syntax errors worded by `check`.
pub fn decode_signature_with(data: &[u8], check: SyntaxCheck<'_>) -> Result<Signature, ReleaseError> {
    decode_strict(data, check)
}

/// Go's `json.Decoder` reading one value and then checking for another: `EOF` for no value,
/// `unexpected EOF` for a value cut short, the scanner's text for any other syntax error.
fn decode_strict<T: GoStruct>(data: &[u8], check: SyntaxCheck<'_>) -> Result<T, ReleaseError> {
    let syntax = |data: &[u8], e: serde_json::Error| match check(data) {
        Err(m) if m == "unexpected end of JSON input" => "unexpected EOF".to_string(),
        Err(m) => m,
        Ok(()) => e.to_string(),
    };
    let decode = |e: String| ReleaseError::other(format!("decode JSON: {e}"));
    let mut stream = serde_json::Deserializer::from_slice(data).into_iter::<serde::de::IgnoredAny>();
    match stream.next() {
        Some(Ok(_)) => {}
        Some(Err(e)) => return Err(decode(syntax(data, e))),
        None => return Err(decode("EOF".to_string())),
    }
    let end = stream.byte_offset();
    let text = crate::godecode::lossy_per_byte(&data[..end]);
    let value = crate::godecode::from_valid_strict::<T>(&text).map_err(decode)?;
    match stream.next() {
        None => Ok(value),
        Some(Ok(_)) => Err(ReleaseError::other("trailing JSON value")),
        Some(Err(e)) => Err(ReleaseError::other(format!("trailing JSON data: {}", syntax(&data[end..], e)))),
    }
}

impl GoStruct for Manifest {
    const GO_TYPE: &'static str = "release.Manifest";
    const NAME: &'static str = "Manifest";
    const FIELDS: &'static [&'static str] =
        &["schema", "product", "version", "published_at", "key_id", "capabilities_schema_version", "artifacts"];

    fn field(&mut self, d: &mut Decoder, name: &str, v: &Node<'_>, at: At<'_>) -> Result<(), String> {
        match name {
            "schema" => d.string(v, at, "string", &mut self.schema),
            "product" => d.string(v, at, "string", &mut self.product),
            "version" => d.string(v, at, "string", &mut self.version),
            "published_at" => return time_field(v, &mut self.published_at),
            "key_id" => d.string(v, at, "string", &mut self.key_id),
            "capabilities_schema_version" => d.int(v, at, "int", &mut self.capabilities_schema_version),
            _ => {
                let mut list = Some(std::mem::take(&mut self.artifacts));
                let result = d.slice(v, at, "[]release.Artifact", &mut list, |d, item, slot| d.strukt(item, at, slot));
                self.artifacts = list.unwrap_or_default();
                return result;
            }
        }
        Ok(())
    }
}

/// Go's `Time.UnmarshalJSON`, on the raw token: `null` leaves the value, anything but a string is
/// an error, and a string must be RFC 3339 (escapes are not decoded).
fn time_field(v: &Node<'_>, dst: &mut Timestamp) -> Result<(), String> {
    let raw = v.raw;
    if raw == "null" {
        return Ok(());
    }
    let Some(inner) = raw.strip_prefix('"').and_then(|r| r.strip_suffix('"')) else {
        return Err("Time.UnmarshalJSON: input is not a JSON string".to_string());
    };
    *dst = Timestamp::parse_rfc3339(inner).map_err(|e| e.message)?;
    Ok(())
}

impl GoStruct for Artifact {
    const GO_TYPE: &'static str = "release.Artifact";
    const NAME: &'static str = "Artifact";
    const FIELDS: &'static [&'static str] = &["os", "arch", "path", "sha256", "size", "format"];

    fn field(&mut self, d: &mut Decoder, name: &str, v: &Node<'_>, at: At<'_>) -> Result<(), String> {
        match name {
            "os" => d.string(v, at, "string", &mut self.os),
            "arch" => d.string(v, at, "string", &mut self.arch),
            "path" => d.string(v, at, "string", &mut self.path),
            "sha256" => d.string(v, at, "string", &mut self.sha256),
            "size" => d.int(v, at, "int64", &mut self.size),
            _ => d.string(v, at, "string", &mut self.format),
        }
        Ok(())
    }
}

impl GoStruct for Signature {
    const GO_TYPE: &'static str = "release.Signature";
    const NAME: &'static str = "Signature";
    const FIELDS: &'static [&'static str] = &["schema", "key_id", "signature"];

    fn field(&mut self, d: &mut Decoder, name: &str, v: &Node<'_>, at: At<'_>) -> Result<(), String> {
        match name {
            "schema" => d.string(v, at, "string", &mut self.schema),
            "key_id" => d.string(v, at, "string", &mut self.key_id),
            _ => d.string(v, at, "string", &mut self.signature),
        }
        Ok(())
    }
}

mod gotime;

#[cfg(test)]
mod tests;

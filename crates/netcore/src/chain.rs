//! What a handshake's presented chain says: names, keys, pins, trust, interception, expiry and
//! affected CAs (Go's `ProbeFromHandshake`, `analyzeChain` and `flagAffectedCAs`).

use base64::Engine as _;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use spectra_base::gojson;

use crate::x509::{Certificate, hex};

/// Days before the leaf's NotAfter at which it counts as expiring soon.
const EXPIRY_SOON_DAYS: i64 = 21;

/// Substrings of issuer/subject names used by common enterprise TLS-interception proxies.
const INTERCEPTION_VENDORS: &[&str] = &[
    "zscaler",
    "netskope",
    "forcepoint",
    "palo alto",
    "fortinet",
    "fortigate",
    "bluecoat",
    "blue coat",
    "mcafee web gateway",
    "cisco umbrella",
];

/// What one TLS handshake attempt observed (Go's `netdiag.TLSHandshake`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Handshake {
    /// The TCP connect time before the handshake.
    pub duration_ms: i64,
    /// A dial or handshake failure before the certificate stage (Go's text); empty otherwise.
    pub error: String,
    /// The handshake stopped at certificate verification: the endpoint speaks TLS but its chain
    /// did not validate, so the version is unknown.
    pub unverified: bool,
    /// The negotiated version (`0x0303`, `0x0304`).
    pub version: u16,
    pub alpn: String,
    /// The presented chain (DER), leaf first.
    pub chain: Vec<Vec<u8>>,
}

/// What a TLS handshake and its presented chain showed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TlsProbe {
    pub ok: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub duration_ms: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub server_name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub version: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub issuer: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub subject: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub alpn: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub dns_names: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub zscaler_hint: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub error: String,
    /// The presented chain, leaf first.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub chain: Vec<CertInfo>,
    /// The base64 SHA-256 of the leaf SubjectPublicKeyInfo.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub leaf_spki_pin: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub signature_algorithm: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub key_type: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub key_bits: i64,
    pub trust_valid: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub trust_error: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub intercepted: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub interception_reason: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub leaf_expires_in_days: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub expiring_soon: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub compromised_ca: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub compromised_ca_detail: String,
}

/// One certificate of a presented chain.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub is_ca: bool,
    pub days_to_expiry: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub spki_pin: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub compromised_ca: bool,
}

/// One certificate known to be affected by a CA key compromise (Go's `AffectedCA`), matched by
/// its SHA-256 fingerprint and/or its SPKI pin.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct AffectedCa {
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cert_sha256: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub spki_pin: String,
    pub role: String,
    pub source: String,
    pub as_of: String,
}

/// The shipped table (`affected_cas.json`, from Go's `internal/netdiag`).
pub const AFFECTED_CAS_JSON: &str = include_str!("affected_cas.json");

/// The shipped affected-CA table. It is compiled in, so a parse failure is a build defect.
pub fn affected_cas() -> Vec<AffectedCa> {
    serde_json::from_str(AFFECTED_CAS_JSON).unwrap_or_default()
}

/// Verifies a parsed chain for a host (the probe source's trust store).
pub type Verify<'a> = &'a dyn Fn(&[Certificate]) -> Result<(), String>;

/// Go's `ProbeFromHandshake`: the probe for one handshake with `host`, verified by `verify` at
/// `now`, flagged against `table`.
pub fn probe_from_handshake(host: &str, h: &Handshake, verify: Verify<'_>, now: Timestamp, table: &[AffectedCa]) -> TlsProbe {
    let mut probe = TlsProbe { server_name: host.to_string(), duration_ms: h.duration_ms, ..TlsProbe::default() };
    if !h.error.is_empty() {
        probe.error = h.error.clone();
        return probe;
    }
    let certs = match h.chain.iter().map(|d| Certificate::parse(d)).collect::<Result<Vec<_>, _>>() {
        Ok(certs) => certs,
        Err(e) => {
            probe.error = format!("tls: failed to parse certificate from server: {e}");
            return probe;
        }
    };
    probe.ok = true;
    if !h.unverified {
        probe.version = tls_version(h.version);
        probe.alpn = h.alpn.clone();
    }
    if let Some(cert) = certs.first() {
        probe.subject = cert.subject.to_string();
        probe.issuer = cert.issuer.to_string();
        probe.dns_names = cert.dns_names.clone();
        let names = format!("{} {} {} {}", probe.issuer, probe.subject, cert.issuer.decoded, cert.subject.decoded);
        probe.zscaler_hint = names.to_lowercase().contains("zscaler");
    }
    analyze_chain(&mut probe, &certs, verify, now, table);
    probe
}

fn tls_version(v: u16) -> String {
    match v {
        0x0303 => "TLS 1.2".into(),
        0x0304 => "TLS 1.3".into(),
        _ => format!("0x{v:04x}"),
    }
}

/// Go's `analyzeChain`.
fn analyze_chain(probe: &mut TlsProbe, certs: &[Certificate], verify: Verify<'_>, now: Timestamp, table: &[AffectedCa]) {
    let Some(leaf) = certs.first() else { return };
    probe.leaf_spki_pin = spki_pin(leaf);
    probe.signature_algorithm = leaf.signature_algorithm.go_string().to_string();
    let (key_type, key_bits) = leaf.key_detail();
    probe.key_type = key_type.to_string();
    probe.key_bits = key_bits;
    for c in certs {
        probe.chain.push(CertInfo {
            subject: cert_name(&c.subject),
            issuer: cert_name(&c.issuer),
            not_before: c.not_before_written.rfc3339(),
            not_after: c.not_after_written.rfc3339(),
            is_ca: c.is_ca,
            days_to_expiry: days_until(c.not_after, now),
            spki_pin: spki_pin(c),
            compromised_ca: false,
        });
    }
    match verify(certs) {
        Ok(()) => probe.trust_valid = true,
        Err(e) => probe.trust_error = e,
    }
    (probe.intercepted, probe.interception_reason) = interception_signal(leaf, probe.trust_valid, &probe.trust_error);
    probe.leaf_expires_in_days = days_until(leaf.not_after, now);
    probe.expiring_soon = probe.leaf_expires_in_days <= EXPIRY_SOON_DAYS;
    flag_affected_cas(probe, certs, table);
}

/// Go's `interceptionSignal`.
fn interception_signal(leaf: &Certificate, trust_valid: bool, trust_err: &str) -> (bool, String) {
    let (issuer, subject) = (leaf.issuer.to_string(), leaf.subject.to_string());
    let hay = format!("{issuer} {subject} {} {}", leaf.issuer.decoded, leaf.subject.decoded).to_lowercase();
    if let Some(v) = INTERCEPTION_VENDORS.iter().find(|v| hay.contains(*v)) {
        return (true, format!("issuer matches known interception vendor: {v}"));
    }
    if issuer == subject && !leaf.is_ca && leaf.is_self_signed() {
        return (true, "leaf certificate is self-signed".into());
    }
    if !trust_valid && trust_err.to_lowercase().contains("unknown authority") {
        return (true, "chain does not validate to a trusted root".into());
    }
    (false, String::new())
}

/// The base64 SHA-256 of the certificate's SubjectPublicKeyInfo.
pub fn spki_pin(c: &Certificate) -> String {
    base64::engine::general_purpose::STANDARD.encode(ring::digest::digest(&ring::digest::SHA256, &c.raw_spki))
}

/// The lowercase hex SHA-256 of `der`.
pub fn sha256_hex(der: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, der).as_ref())
}

/// Go's `certName`: the common name, else the whole name.
fn cert_name(n: &crate::x509::Name) -> String {
    if n.common_name.is_empty() { n.to_string() } else { n.common_name.clone() }
}

/// Go's `int(t.Sub(now).Hours() / 24)`, with `Sub` saturating at Go's `Duration` range.
pub(crate) fn days_until(t: Timestamp, now: Timestamp) -> i64 {
    let d = t.as_nanosecond() - now.as_nanosecond();
    let ns = i64::try_from(d).unwrap_or(if d < 0 { i64::MIN } else { i64::MAX });
    const HOUR: i64 = 3_600_000_000_000;
    let hours = (ns / HOUR) as f64 + (ns % HOUR) as f64 / 3.6e12;
    (hours / 24.0) as i64
}

/// Go's `flagAffectedCAs`.
fn flag_affected_cas(probe: &mut TlsProbe, certs: &[Certificate], table: &[AffectedCa]) {
    let mut details = Vec::new();
    for (i, c) in certs.iter().enumerate() {
        let (fp, pin) = (sha256_hex(&c.raw), spki_pin(c));
        let Some(e) = table.iter().find(|e| {
            (!e.cert_sha256.is_empty() && e.cert_sha256.eq_ignore_ascii_case(&fp)) || (!e.spki_pin.is_empty() && e.spki_pin == pin)
        }) else {
            continue;
        };
        if let Some(info) = probe.chain.get_mut(i) {
            info.compromised_ca = true;
        }
        details.push(format!("{} ({}, as of {}, source {})", e.name, e.role, e.as_of, e.source));
    }
    if details.is_empty() {
        return;
    }
    probe.compromised_ca = true;
    probe.compromised_ca_detail = format!("presented chain includes affected CA: {}", details.join("; "));
}

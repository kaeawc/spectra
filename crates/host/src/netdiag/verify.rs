//! Chain verification and its error texts.
//!
//! [`webpki_verify`] checks a chain against given roots (recorded cases, and the Linux system
//! roots) with rustls-webpki for server auth, then the host name, and [`webpki_text`] turns
//! webpki's error into one readable line. [`darwin_text`] maps the macOS platform verifier's
//! outcome to the texts Go's `systemVerify` gives there.

use std::net::IpAddr;

use jiff::Timestamp;
use jiff::tz::TimeZone;
use rustls::CertificateError;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};

use super::x509::{Certificate, check_signature, ip_string};

/// Why a chain did not build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainError {
    /// No path to a trusted root (Go's `UnknownAuthorityError`).
    UnknownAuthority,
    /// A certificate in the path had expired at the verification time.
    Expired { not_after: Timestamp },
    /// A certificate in the path was not yet valid.
    NotYetValid { not_before: Timestamp },
    /// The leaf is not for this host.
    Hostname,
    /// The leaf's extended key usage excludes serverAuth.
    IncompatibleUsage,
    /// An issuer is not a CA.
    NotAuthorizedToSign,
    /// Anything else, as text.
    Other(String),
}

/// Go's `time.Time.Format(time.RFC3339)` of `t` in `tz`.
pub(crate) fn rfc3339(t: Timestamp, tz: &TimeZone) -> String {
    let offset = tz.to_offset(t);
    let dt = offset.to_datetime(t);
    let secs = offset.seconds();
    let zone = if secs == 0 {
        "Z".to_string()
    } else {
        let sign = if secs < 0 { '-' } else { '+' };
        let mins = secs.unsigned_abs() / 60;
        format!("{sign}{:02}:{:02}", mins / 60, mins % 60)
    };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{zone}", dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute(), dt.second())
}

const EXPIRED: &str = "x509: certificate has expired or is not yet valid: ";

/// The macOS platform verifier's outcome in the texts Go's `systemVerify` gives. Apple's own
/// expiry detail is not available through rustls, so an expired chain ends at the colon.
pub fn darwin_text(e: ChainError, leaf: &Certificate, host: &str) -> String {
    match e {
        ChainError::UnknownAuthority => "x509: certificate signed by unknown authority".into(),
        ChainError::Expired { .. } | ChainError::NotYetValid { .. } => EXPIRED.into(),
        ChainError::Hostname => hostname_error(leaf, host),
        ChainError::IncompatibleUsage => "x509: certificate specifies an incompatible key usage".into(),
        ChainError::NotAuthorizedToSign => "x509: certificate is not authorized to sign other certificates".into(),
        ChainError::Other(s) => format!("x509: {s}"),
    }
}

/// An IP host may be written in brackets.
fn host_candidate(h: &str) -> &str {
    if h.len() >= 3 && h.starts_with('[') && h.ends_with(']') { &h[1..h.len() - 1] } else { h }
}

/// Go's `net.ParseIP` (no zones).
pub(crate) fn parse_ip(s: &str) -> Option<IpAddr> {
    s.parse().ok()
}

/// Go's `splitHostname`: the lowercase labels of a name without its trailing dot.
fn split_hostname(host: &str) -> Vec<String> {
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase().split('.').map(str::to_string).collect()
}

fn match_hostnames(pattern: &str, host: &[String]) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    if pattern.is_empty() || host.is_empty() {
        return false;
    }
    let parts: Vec<&str> = pattern.split('.').collect();
    parts.len() == host.len() && parts.iter().zip(host).enumerate().all(|(i, (p, h))| (i == 0 && *p == "*") || p == h)
}

/// Go's `HostnameError.Error`.
pub fn hostname_error(c: &Certificate, host: &str) -> String {
    if !c.has_san && match_hostnames(&c.subject.common_name, &split_hostname(host)) {
        return "x509: certificate relies on legacy Common Name field, use SANs instead".into();
    }
    let valid = if parse_ip(host).is_some() {
        if c.ip_addresses.is_empty() {
            return format!("x509: cannot validate certificate for {host} because it doesn't contain any IP SANs");
        }
        if c.ip_addresses.len() >= 100 {
            return format!("x509: certificate is valid for {} IP SANs, but none matched {host}", c.ip_addresses.len());
        }
        c.ip_addresses.iter().map(ip_string).collect::<Vec<_>>().join(", ")
    } else {
        if c.dns_names.len() >= 100 {
            return format!("x509: certificate is valid for {} names, but none matched {host}", c.dns_names.len());
        }
        c.dns_names.join(", ")
    };
    if valid.is_empty() {
        return format!("x509: certificate is not valid for any names, but wanted to match {host}");
    }
    format!("x509: certificate is valid for {valid}, not {host}")
}

/// A rustls verification failure as a [`ChainError`].
pub fn chain_error(e: &rustls::Error) -> ChainError {
    let rustls::Error::InvalidCertificate(ce) = e else {
        return ChainError::Other(e.to_string());
    };
    let unix = |t: &UnixTime| Timestamp::from_second(t.as_secs() as i64).unwrap_or(Timestamp::UNIX_EPOCH);
    match ce {
        CertificateError::UnknownIssuer | CertificateError::BadSignature => ChainError::UnknownAuthority,
        CertificateError::ExpiredContext { not_after, .. } => ChainError::Expired { not_after: unix(not_after) },
        CertificateError::NotValidYetContext { not_before, .. } => ChainError::NotYetValid { not_before: unix(not_before) },
        CertificateError::Expired => ChainError::Expired { not_after: Timestamp::UNIX_EPOCH },
        CertificateError::NotValidYet => ChainError::NotYetValid { not_before: Timestamp::UNIX_EPOCH },
        CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => ChainError::Hostname,
        CertificateError::InvalidPurpose | CertificateError::InvalidPurposeContext { .. } => ChainError::IncompatibleUsage,
        CertificateError::Revoked => ChainError::Other("certificate revoked".into()),
        other => ChainError::Other(other.to_string()),
    }
}

/// Runs `verifier` over the chain at `now`.
pub fn verify_with(verifier: &dyn ServerCertVerifier, chain: &[Certificate], host: &str, now: Timestamp) -> Result<(), ChainError> {
    let Some((leaf, rest)) = chain.split_first() else {
        return Err(ChainError::UnknownAuthority);
    };
    let name = ServerName::try_from(host_candidate(host).to_string()).map_err(|e| ChainError::Other(e.to_string()))?;
    let intermediates: Vec<CertificateDer<'_>> = rest.iter().map(|c| CertificateDer::from(c.raw.as_slice())).collect();
    let secs = u64::try_from(now.as_second()).unwrap_or(0);
    let at = UnixTime::since_unix_epoch(std::time::Duration::from_secs(secs));
    verifier
        .verify_server_cert(&CertificateDer::from(leaf.raw.as_slice()), &intermediates, &name, &[], at)
        .map(|_| ())
        .map_err(|e| chain_error(&e))
}

/// Verifies `chain` (leaf first, the rest the presented intermediates) against `roots` (DER) at
/// `now` with rustls-webpki, for server auth and, when `host` is not empty, for that name. `Err`
/// is [`webpki_text`]'s line, with times shown in `tz`.
pub fn webpki_verify(roots: &[Vec<u8>], chain: &[Certificate], host: &str, now: Timestamp, tz: &TimeZone) -> Result<(), String> {
    let Some((leaf, rest)) = chain.split_first() else {
        return Err("x509: no certificates to verify".into());
    };
    let root_ders: Vec<CertificateDer<'_>> = roots.iter().map(|r| CertificateDer::from(r.as_slice())).collect();
    let anchors: Vec<_> = root_ders.iter().filter_map(|r| anchor_from_trusted_cert(r).ok()).collect();
    let intermediates: Vec<CertificateDer<'_>> = rest.iter().map(|c| CertificateDer::from(c.raw.as_slice())).collect();
    let leaf_der = CertificateDer::from(leaf.raw.as_slice());
    let text = |e: webpki::Error| webpki_text(&e, host, now, tz);
    let ee = EndEntityCert::try_from(&leaf_der).map_err(text)?;
    let Ok(secs) = u64::try_from(now.as_second()) else {
        return Err(format!("x509: cannot verify at {now}: before the Unix epoch"));
    };
    let at = UnixTime::since_unix_epoch(std::time::Duration::from_secs(secs));
    ee.verify_for_usage(webpki::ALL_VERIFICATION_ALGS, &anchors, &intermediates, at, KeyUsage::server_auth(), None, None).map_err(|e| {
        if leaf_rejected_before_anchor(&e) && !reaches_root(chain, roots) { text(webpki::Error::UnknownIssuer) } else { text(e) }
    })?;
    if host.is_empty() {
        return Ok(());
    }
    let name = ServerName::try_from(host_candidate(host))
        .map_err(|_| format!("x509: cannot verify for {host}: not a DNS name or an IP address"))?;
    ee.verify_is_valid_for_subject_name(&name).map_err(|e| match e {
        webpki::Error::CertNotValidForName(_) => name_mismatch(leaf, host),
        e => text(e),
    })
}

/// The leaf checks webpki makes before it looks for a trust anchor, and Go made only on a built
/// chain (extended key usage) or not at all (a CA as the leaf). On an untrusted chain they would
/// hide that no root was reached.
#[allow(deprecated)] // webpki still returns the context-free EKU variant in places
fn leaf_rejected_before_anchor(e: &webpki::Error) -> bool {
    use webpki::Error as E;
    matches!(e, E::CaUsedAsEndEntity | E::RequiredEkuNotFound | E::RequiredEkuNotFoundContext(_) | E::EmptyEkuExtension)
}

/// Whether the presented chain, followed from the leaf through certificates whose issuer name
/// matches and whose signature verifies, ends at one of `roots` (a root itself, or issued by one).
pub(super) fn reaches_root(chain: &[Certificate], roots: &[Vec<u8>]) -> bool {
    let roots: Vec<Certificate> = roots.iter().filter_map(|r| Certificate::parse(r).ok()).collect();
    let mut used = vec![false; chain.len()];
    chain.first().is_some_and(|_| path_reaches_root(chain, &roots, 0, &mut used))
}

/// Depth-first over every issuer candidate, so a cross-signed intermediate that leads nowhere
/// does not hide one that reaches a root; `used` keeps a certificate off its own path.
fn path_reaches_root(chain: &[Certificate], roots: &[Certificate], at: usize, used: &mut [bool]) -> bool {
    let Some(current) = chain.get(at) else { return false };
    if roots.iter().any(|r| r.raw == current.raw || issued_by(current, r)) {
        return true;
    }
    used[at] = true;
    let found = (0..chain.len()).any(|i| !used[i] && issued_by(current, &chain[i]) && path_reaches_root(chain, roots, i, used));
    used[at] = false;
    found
}

fn issued_by(c: &Certificate, issuer: &Certificate) -> bool {
    c.raw_issuer == issuer.raw_subject
        && check_signature(c.signature_algorithm, &c.raw_tbs, &c.signature, &issuer.public_key, false).is_ok()
}

/// The leaf is not for `host`: its DNS and IP SANs, as the leaf itself holds them.
pub(super) fn name_mismatch(leaf: &Certificate, host: &str) -> String {
    let names: Vec<String> = leaf.dns_names.iter().cloned().chain(leaf.ip_addresses.iter().map(ip_string)).collect();
    if names.is_empty() {
        return format!("x509: certificate is not valid for any names, but wanted to match {}", host_candidate(host));
    }
    format!("x509: certificate is valid for {}, not {}", names.join(", "), host_candidate(host))
}

/// webpki's verification error as one line; `now` (the verification time) shows in `tz`, a
/// certificate's validity bound in UTC.
#[allow(deprecated)] // webpki still returns the context-free variants in places
pub fn webpki_text(e: &webpki::Error, host: &str, now: Timestamp, tz: &TimeZone) -> String {
    use webpki::Error as E;
    let utc = |t: &UnixTime| rfc3339(Timestamp::from_second(t.as_secs() as i64).unwrap_or(Timestamp::UNIX_EPOCH), &TimeZone::UTC);
    let text = match e {
        E::UnknownIssuer => "certificate signed by unknown authority".into(),
        E::CertExpired { not_after, .. } => {
            format!("certificate has expired: current time {} is after {}", rfc3339(now, tz), utc(not_after))
        }
        E::CertNotValidYet { not_before, .. } => {
            format!("certificate is not yet valid: current time {} is before {}", rfc3339(now, tz), utc(not_before))
        }
        // webpki_verify names the leaf's SANs; without the leaf, only the host.
        E::CertNotValidForName(_) => format!("certificate is not valid for {}", host_candidate(host)),
        // An issuer matched by name whose key does not verify the signature: still no trusted path.
        E::InvalidSignatureForPublicKey => {
            "certificate signed by unknown authority (its signature does not verify with the issuer's key)".into()
        }
        E::RequiredEkuNotFound | E::RequiredEkuNotFoundContext(_) | E::EmptyEkuExtension => {
            "certificate specifies an incompatible key usage".into()
        }
        E::NameConstraintViolation => "a root or intermediate certificate is not authorized to sign for this name".into(),
        E::PathLenConstraintViolated => "too many intermediates for path length constraint".into(),
        E::CaUsedAsEndEntity => "a CA certificate is used as the leaf".into(),
        E::EndEntityUsedAsCa => "certificate is not authorized to sign other certificates".into(),
        E::UnsupportedCriticalExtension => "unhandled critical extension".into(),
        E::UnsupportedSignatureAlgorithm | E::UnsupportedSignatureAlgorithmContext(_) => "unsupported signature algorithm".into(),
        E::UnsupportedSignatureAlgorithmForPublicKey | E::UnsupportedSignatureAlgorithmForPublicKeyContext(_) => {
            "signature algorithm does not match the issuer's public key".into()
        }
        other => variant_words(other),
    };
    format!("x509: {text}")
}

/// `MalformedExtensions` → `malformed extensions`: a webpki error with no text of its own.
fn variant_words(e: &webpki::Error) -> String {
    let debug = format!("{e:?}");
    let name = debug.split(['(', ' ', '{']).next().unwrap_or_default();
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_uppercase() && !out.is_empty() {
            out.push(' ');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

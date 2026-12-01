//! Chain verification with Go's `crypto/x509` error texts.
//!
//! [`go_verify`] is Go's pure-Go `Certificate.Verify` order (used on Linux, and wherever roots
//! are given): the leaf's critical extensions and validity period, then the hostname, then the
//! chain, which a [`ChainBuilder`] (WebPKI over the system or given roots) checks. Its outcome
//! maps back to Go's error types by hand. [`darwin_text`] maps the macOS platform verifier's
//! outcome to the texts Go's `systemVerify` gives there.

use std::net::IpAddr;
use std::sync::Arc;

use jiff::Timestamp;
use jiff::tz::TimeZone;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, RootCertStore};

use super::x509::{Certificate, ip_string};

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

/// Builds and checks the chain from the leaf (first) through the presented intermediates.
pub type ChainBuilder<'a> = &'a dyn Fn(&[Certificate], &str, Timestamp) -> Result<(), ChainError>;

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

/// Go's `CertificateInvalidError{Reason: Expired}` text for a validity check at `now`.
fn expiry_text(now: Timestamp, tz: &TimeZone, bound: &str, after: bool) -> String {
    let rel = if after { "after" } else { "before" };
    format!("{EXPIRED}current time {} is {rel} {bound}", rfc3339(now, tz))
}

/// Go's `Certificate.Verify` with `DNSName: host` and `CurrentTime: now` (shown in `tz`),
/// building the chain with `build`. `Err` is Go's error text.
pub fn go_verify(chain: &[Certificate], host: &str, now: Timestamp, tz: &TimeZone, build: ChainBuilder<'_>) -> Result<(), String> {
    let Some(leaf) = chain.first() else {
        return Err("x509: missing ASN.1 contents; use ParseCertificate".into());
    };
    if leaf.unhandled_critical {
        return Err("x509: unhandled critical extension".into());
    }
    if now < leaf.not_before {
        return Err(expiry_text(now, tz, &leaf.not_before_written.rfc3339(), false));
    }
    if now > leaf.not_after {
        return Err(expiry_text(now, tz, &leaf.not_after_written.rfc3339(), true));
    }
    if !host.is_empty() && !verify_hostname(leaf, host) {
        return Err(hostname_error(leaf, error_host(host)));
    }
    build(chain, host, now).map_err(|e| chain_text(e, leaf, host, now, tz))
}

fn chain_text(e: ChainError, leaf: &Certificate, host: &str, now: Timestamp, tz: &TimeZone) -> String {
    match e {
        ChainError::UnknownAuthority => "x509: certificate signed by unknown authority".into(),
        ChainError::Expired { not_after } => expiry_text(now, tz, &rfc3339(not_after, &TimeZone::UTC), true),
        ChainError::NotYetValid { not_before } => expiry_text(now, tz, &rfc3339(not_before, &TimeZone::UTC), false),
        ChainError::Hostname => hostname_error(leaf, error_host(host)),
        ChainError::IncompatibleUsage => "x509: certificate specifies an incompatible key usage".into(),
        ChainError::NotAuthorizedToSign => "x509: certificate is not authorized to sign other certificates".into(),
        ChainError::Other(s) => s,
    }
}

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

/// The host a `HostnameError` names: an IP without its brackets, a name as given.
pub(crate) fn error_host(h: &str) -> &str {
    let ip = host_candidate(h);
    if parse_ip(ip).is_some() { ip } else { h }
}

/// Go's `net.ParseIP` (no zones).
pub(crate) fn parse_ip(s: &str) -> Option<IpAddr> {
    s.parse().ok()
}

/// Go's `Certificate.VerifyHostname`.
pub fn verify_hostname(c: &Certificate, h: &str) -> bool {
    if let Some(ip) = parse_ip(host_candidate(h)) {
        return c.ip_addresses.iter().any(|cand| ip_equal(cand, &ip));
    }
    let name = h.to_ascii_lowercase();
    let valid_input = valid_hostname(&name, false);
    let parts = split_hostname(&name);
    c.dns_names.iter().any(|m| if valid_input && valid_hostname(m, true) { match_hostnames(m, &parts) } else { match_exactly(m, &name) })
}

/// Go's `net.IP.Equal`: an IPv4 address equals its IPv4-mapped form.
fn ip_equal(a: &IpAddr, b: &IpAddr) -> bool {
    let norm = |ip: &IpAddr| match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(*ip, IpAddr::V4),
        IpAddr::V4(_) => *ip,
    };
    norm(a) == norm(b)
}

fn valid_hostname(host: &str, pattern: bool) -> bool {
    let host = if pattern { host } else { host.strip_suffix('.').unwrap_or(host) };
    if host.is_empty() || host == "*" {
        return false;
    }
    host.split('.').enumerate().all(|(i, part)| {
        if part.is_empty() {
            return false;
        }
        if pattern && i == 0 && part == "*" {
            return true;
        }
        part.char_indices().all(|(j, c)| c.is_ascii_alphanumeric() || (c == '-' && j != 0) || c == '_')
    })
}

fn match_exactly(a: &str, b: &str) -> bool {
    if a.is_empty() || a == "." || b.is_empty() || b == "." {
        return false;
    }
    a.eq_ignore_ascii_case(b)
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

/// A WebPKI chain check against `roots` (DER): Go's chain building when roots are given. A leaf
/// that is itself a root is trusted, as Go's `CertPool.contains` makes it.
pub fn webpki_chain(roots: &[Vec<u8>], chain: &[Certificate], host: &str, now: Timestamp) -> Result<(), ChainError> {
    if chain.first().is_some_and(|leaf| roots.contains(&leaf.raw)) {
        return Ok(());
    }
    let mut store = RootCertStore::empty();
    for r in roots {
        let _ = store.add(CertificateDer::from(r.clone()));
    }
    if store.is_empty() {
        return Err(ChainError::UnknownAuthority);
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider).build().map_err(|e| ChainError::Other(e.to_string()))?;
    verify_with(verifier.as_ref(), chain, host, now)
}

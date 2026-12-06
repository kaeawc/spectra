//! The platform verifier's side of chain verification: a rustls verifier's outcome as a
//! [`ChainError`]. The given-roots verification and the error texts are in
//! [`spectra_netcore::verify`].

use jiff::Timestamp;
use rustls::CertificateError;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use spectra_netcore::verify::host_candidate;
pub use spectra_netcore::verify::{ChainError, darwin_text, webpki_verify};
use spectra_netcore::x509::Certificate;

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

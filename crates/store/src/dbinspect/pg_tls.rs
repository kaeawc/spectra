//! TLS for `spectra db` against PostgreSQL: pgx's `sslmode` rules (`configTLS` in pgconn) on
//! rustls with ring.
//!
//! * `disable` never asks for TLS; `allow` and `prefer` use it when the server does, unverified.
//! * `require` encrypts without checking the certificate, unless `sslrootcert` is set, when it
//!   behaves as `verify-ca` (libpq's backward-compatible rule, which pgx copies).
//! * `verify-ca` checks the chain against the roots and ignores the host name.
//! * `verify-full` checks the chain and the host name. `sslrootcert=system` is `verify-full` on
//!   the OS trust store.
//!
//! tokio-postgres parses only `disable`/`prefer`/`require`, so [`split_ssl`] takes the `ssl*`
//! settings out of the DSN before it sees it. No channel binding is offered, and client
//! certificates (`sslcert`/`sslkey`) are refused rather than silently dropped.

use std::future::Future;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use spectra_base::env::Env;
use spectra_base::fs::{Fs, OsFs};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};

use super::redact::{scan_keywords, unescape, unquote_keyword_value};
use crate::dbwire::{Verify, tls_config};

/// libpq's `sslmode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SslMode {
    Disable,
    Allow,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

/// Where the trusted roots come from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Roots {
    System,
    File(String),
}

/// The TLS settings of a DSN, with libpq's defaults (`prefer`, SNI on).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ssl {
    pub(crate) mode: SslMode,
    pub(crate) roots: Option<Roots>,
    pub(crate) sni: bool,
}

/// What a session checks of the server certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Check {
    Nothing,
    Chain,
    ChainAndName,
}

impl Ssl {
    fn check(&self) -> Check {
        match (self.mode, &self.roots) {
            (SslMode::Disable | SslMode::Allow | SslMode::Prefer, _) | (SslMode::Require, None) => Check::Nothing,
            (SslMode::Require | SslMode::VerifyCa, _) => Check::Chain,
            (SslMode::VerifyFull, _) => Check::ChainAndName,
        }
    }

    /// The `sslmode` tokio-postgres is told: whether to ask the server for TLS at all and whether
    /// to go on without it.
    pub(crate) fn transport_mode(&self) -> tokio_postgres::config::SslMode {
        use tokio_postgres::config::SslMode as T;
        match self.mode {
            SslMode::Disable => T::Disable,
            SslMode::Allow | SslMode::Prefer => T::Prefer,
            SslMode::Require | SslMode::VerifyCa | SslMode::VerifyFull => T::Require,
        }
    }
}

fn parse_mode(v: &str) -> Result<SslMode, String> {
    Ok(match v {
        "disable" => SslMode::Disable,
        "allow" => SslMode::Allow,
        "prefer" => SslMode::Prefer,
        "require" => SslMode::Require,
        "verify-ca" => SslMode::VerifyCa,
        "verify-full" => SslMode::VerifyFull,
        _ => return Err("sslmode is invalid".into()),
    })
}

/// The settings split out of a DSN, as written.
#[derive(Default)]
struct Found {
    mode: Option<String>,
    root: Option<String>,
    sni: Option<String>,
}

/// Records an `ssl*` setting; true when `key` was one (and so leaves the DSN).
fn take_ssl(key: &str, value: &str, found: &mut Found) -> Result<bool, String> {
    match key {
        "sslmode" => found.mode = Some(value.to_string()),
        "sslrootcert" => found.root = Some(value.to_string()),
        "sslsni" => found.sni = Some(value.to_string()),
        "sslcert" | "sslkey" | "sslpassword" | "sslcertmode" => {
            return Err(format!("{key} (client certificates) is not supported"));
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// The DSN without its TLS settings, and those settings with the `PGSSL*` variables filling in
/// what it leaves unset.
pub(crate) fn split_ssl(dsn: &str, env: &dyn Env) -> Result<(String, Ssl), String> {
    let mut found = Found::default();
    let rest = if dsn.contains("://") { split_url(dsn, &mut found)? } else { split_keywords(dsn, &mut found)? };
    let var = |k: &str| env.var(k).filter(|v| !v.is_empty());
    let mode = match found.mode.or_else(|| var("PGSSLMODE")) {
        Some(m) => parse_mode(&m)?,
        None => SslMode::Prefer,
    };
    let root = found.root.or_else(|| var("PGSSLROOTCERT"));
    // sslrootcert=system is verify-full on the OS store.
    let (mode, roots) = match root.as_deref() {
        Some("system") => (SslMode::VerifyFull, Some(Roots::System)),
        Some("") | None => (mode, None),
        Some(path) => (mode, Some(Roots::File(path.to_string()))),
    };
    let sni = found.sni.or_else(|| var("PGSSLSNI")).as_deref() != Some("0");
    Ok((rest, Ssl { mode, roots, sni }))
}

fn split_url(dsn: &str, found: &mut Found) -> Result<String, String> {
    let Some((base, query)) = dsn.split_once('?') else { return Ok(dsn.to_string()) };
    let mut kept = Vec::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let (Some(k), Some(v)) = (query_unescape(k), query_unescape(v)) else {
            kept.push(pair);
            continue;
        };
        if !take_ssl(&k, &v, found)? {
            kept.push(pair);
        }
    }
    Ok(if kept.is_empty() { base.to_string() } else { format!("{base}?{}", kept.join("&")) })
}

fn query_unescape(s: &str) -> Option<String> {
    unescape(&s.replace('+', " "))
}

fn split_keywords(dsn: &str, found: &mut Found) -> Result<String, String> {
    let mut kept = Vec::new();
    for t in scan_keywords(dsn) {
        match t.value {
            Some(v) if take_ssl(t.key, &unquote_keyword_value(v), found)? => {}
            Some(v) => kept.push(format!("{}={v}", t.key)),
            None => kept.push(t.key.to_string()),
        }
    }
    Ok(kept.join(" "))
}

/// The connector for `ssl`: a rustls client configuration on ring, plus how the server name is
/// treated.
pub(crate) fn connector(ssl: &Ssl) -> Result<PgTls, String> {
    let check = ssl.check();
    let mut config = match check {
        Check::Nothing => (*tls_config(Verify::Skip)?).clone(),
        Check::Chain | Check::ChainAndName => verified_config(ssl.roots.as_ref(), check)?,
    };
    config.enable_sni = ssl.sni;
    Ok(PgTls { config: Arc::new(config), strict_name: check == Check::ChainAndName })
}

// rustls 0.23.48 deprecates the ring provider for lacking post-quantum key exchange; aws-lc-rs,
// the provider that has it, is banned in deny.toml, so ring stays until that changes.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn verified_config(roots: Option<&Roots>, check: Check) -> Result<ClientConfig, String> {
    let verifier = verifier(roots, check)?;
    Ok(ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| format!("tls: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

/// A `verify-ca` verifier on the roots file at `path`.
#[cfg(test)]
pub(crate) fn verifier_for_tests(path: &str) -> Arc<dyn ServerCertVerifier> {
    verifier(Some(&Roots::File(path.to_string())), Check::Chain).expect("verifier")
}

/// The certificate verifier for `check` against `roots`.
fn verifier(roots: Option<&Roots>, check: Check) -> Result<Arc<dyn ServerCertVerifier>, String> {
    let verifier: Arc<dyn ServerCertVerifier> = match roots {
        None | Some(Roots::System) => Arc::new(
            rustls_platform_verifier::Verifier::new(provider()).map_err(|e| format!("unable to load system certificate pool: {e}"))?,
        ),
        Some(Roots::File(path)) => {
            let (store, ders) = read_roots(path)?;
            return roots_verifier(store, ders, check).map_err(|e| format!("unable to add CA to cert pool: {e}"));
        }
    };
    Ok(if check == Check::Chain { Arc::new(ChainOnly(verifier)) } else { verifier })
}

/// A verifier on `store` (whose certificates are `ders`) for `check`, accepting a server
/// certificate that is itself one of the roots as Go's `x509` does.
fn roots_verifier(store: RootCertStore, ders: Vec<Vec<u8>>, check: Check) -> Result<Arc<dyn ServerCertVerifier>, String> {
    let mut verifier: Arc<dyn ServerCertVerifier> =
        WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider()).build().map_err(|e| e.to_string())?;
    if check == Check::Chain {
        verifier = Arc::new(ChainOnly(verifier));
    }
    Ok(Arc::new(TrustedLeaf { roots: ders, check_name: check == Check::ChainAndName, inner: verifier }))
}

/// A chain-and-host-name verifier on the roots in `pem`, as a Go `tls.Config` with `RootCAs`
/// from `AppendCertsFromPEM` checks a server; `None` when `pem` holds no usable certificate.
/// Shared with the MongoDB client's `tlsCAFile`.
pub(crate) fn pem_roots_verifier(pem: &[u8]) -> Result<Option<Arc<dyn ServerCertVerifier>>, String> {
    match parse_roots(&String::from_utf8_lossy(pem)) {
        Some((store, ders)) => roots_verifier(store, ders, Check::ChainAndName).map(Some).map_err(|e| format!("tls: {e}")),
        None => Ok(None),
    }
}

/// Go's `os.ReadFile` plus `AppendCertsFromPEM`, with their error texts.
fn read_roots(path: &str) -> Result<(RootCertStore, Vec<Vec<u8>>), String> {
    let pem = OsFs.read(Path::new(path)).map(|b| String::from_utf8_lossy(&b).into_owned()).map_err(|e| {
        let why = match e.kind() {
            io::ErrorKind::NotFound => "no such file or directory".to_string(),
            io::ErrorKind::PermissionDenied => "permission denied".to_string(),
            _ => e.to_string(),
        };
        format!("unable to read CA file: open {path}: {why}")
    })?;
    parse_roots(&pem).ok_or_else(|| "unable to add CA to cert pool".to_string())
}

/// Go's `AppendCertsFromPEM`: a block it cannot parse is skipped, and `None` means none was added.
fn parse_roots(pem: &str) -> Option<(RootCertStore, Vec<Vec<u8>>)> {
    let mut store = RootCertStore::empty();
    let mut added = Vec::new();
    for der in pem_certificates(pem) {
        if store.add(CertificateDer::from(der.clone())).is_ok() {
            added.push(der);
        }
    }
    (!added.is_empty()).then_some((store, added))
}

/// The DER bodies of the `CERTIFICATE` blocks in `pem`.
fn pem_certificates(pem: &str) -> Vec<Vec<u8>> {
    use base64::Engine as _;
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let body = &rest[start + BEGIN.len()..];
        let Some(end) = body.find(END) else { break };
        let b64: String = body[..end].chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(b64) {
            out.push(der);
        }
        rest = &body[end + END.len()..];
    }
    out
}

/// `verify-ca`: whatever the inner verifier says, except that a certificate that chains to a
/// trusted root but is for another name is accepted (libpq and pgx skip the host name here).
#[derive(Debug)]
struct ChainOnly(Arc<dyn ServerCertVerifier>);

impl ServerCertVerifier for ChainOnly {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match self.0.verify_server_cert(end_entity, intermediates, server_name, ocsp, now) {
            Err(rustls::Error::InvalidCertificate(CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. })) => {
                Ok(ServerCertVerified::assertion())
            }
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

/// A server certificate that is itself one of the trusted roots (a self-signed `CA:TRUE`
/// certificate used as the server's, which `openssl req -x509` makes by default). webpki refuses
/// a CA as an end entity; Go's `x509` accepts a leaf found in the roots, checking its validity
/// period and, for `verify-full`, its name. Anything else goes to the inner verifier.
#[derive(Debug)]
struct TrustedLeaf {
    roots: Vec<Vec<u8>>,
    check_name: bool,
    inner: Arc<dyn ServerCertVerifier>,
}

impl ServerCertVerifier for TrustedLeaf {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !self.roots.iter().any(|r| r.as_slice() == end_entity.as_ref()) {
            return self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp, now);
        }
        let (not_before, not_after) =
            validity(end_entity.as_ref()).ok_or(rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        if now < not_before {
            return Err(rustls::Error::InvalidCertificate(CertificateError::NotValidYet));
        }
        if now > not_after {
            return Err(rustls::Error::InvalidCertificate(CertificateError::Expired));
        }
        // Go's checkChainForKeyUsage for the one-certificate chain: no extension allows any use.
        if server_auth_allowed(end_entity.as_ref()) == Some(false) {
            return Err(rustls::Error::InvalidCertificate(CertificateError::InvalidPurpose));
        }
        if self.check_name {
            let parsed = rustls::server::ParsedCertificate::try_from(end_entity)?;
            rustls::client::verify_server_name(&parsed, server_name)?;
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// One DER element: its tag, its content and what follows it.
fn der_element(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        let (digits, rest) = rest.split_at_checked(n)?;
        if n == 0 || n > 4 {
            return None;
        }
        (digits.iter().fold(0usize, |acc, d| (acc << 8) | usize::from(*d)), rest)
    };
    let (content, tail) = rest.split_at_checked(len)?;
    Some((tag, content, tail))
}

/// The `notBefore` and `notAfter` of a certificate as Unix seconds.
fn validity(cert: &[u8]) -> Option<(i64, i64)> {
    let (_, cert, _) = der_element(cert)?;
    let (_, tbs, _) = der_element(cert)?;
    let (tag, _, mut rest) = der_element(tbs)?;
    // The optional [0] version, then the serial number, the signature algorithm and the issuer.
    for _ in 0..if tag == 0xa0 { 3 } else { 2 } {
        rest = der_element(rest)?.2;
    }
    let (_, validity, _) = der_element(rest)?;
    let (t0, nb, rest) = der_element(validity)?;
    let (t1, na, _) = der_element(rest)?;
    Some((der_time(t0, nb)?, der_time(t1, na)?))
}

/// Whether the certificate's `ExtendedKeyUsage` permits server authentication: `serverAuth` or
/// `anyExtendedKeyUsage`, or no such extension. `None` when the DER doesn't parse.
fn server_auth_allowed(cert: &[u8]) -> Option<bool> {
    const SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    const ANY: &[u8] = &[0x55, 0x1d, 0x25, 0x00];
    let Some(value) = extension(cert, &[0x55, 0x1d, 0x25])? else { return Some(true) };
    let (_, mut usages, _) = der_element(value)?;
    // Go treats an empty sequence like no extension: nothing to cross out.
    if usages.is_empty() {
        return Some(true);
    }
    while !usages.is_empty() {
        let (_, usage, tail) = der_element(usages)?;
        usages = tail;
        if usage == SERVER_AUTH || usage == ANY {
            return Some(true);
        }
    }
    Some(false)
}

/// The DER of the extension `oid`'s value (the content of its OCTET STRING): `Some(None)` when the
/// certificate has no such extension, `None` when it doesn't parse.
fn extension<'a>(cert: &'a [u8], oid: &[u8]) -> Option<Option<&'a [u8]>> {
    let (_, cert, _) = der_element(cert)?;
    let (_, tbs, _) = der_element(cert)?;
    let (tag, _, mut rest) = der_element(tbs)?;
    // Serial, signature, issuer, validity, subject, then the public key (after the optional version).
    for _ in 0..if tag == 0xa0 { 5 } else { 4 } {
        rest = der_element(rest)?.2;
    }
    rest = der_element(rest)?.2;
    while !rest.is_empty() {
        let (tag, content, tail) = der_element(rest)?;
        rest = tail;
        if tag != 0xa3 {
            continue;
        }
        let (_, mut exts, _) = der_element(content)?;
        while !exts.is_empty() {
            let (_, ext, tail) = der_element(exts)?;
            exts = tail;
            let (_, id, fields) = der_element(ext)?;
            if id == oid {
                // An optional `critical` BOOLEAN precedes the OCTET STRING.
                let (tag, first, after) = der_element(fields)?;
                return Some(Some(if tag == 0x01 { der_element(after)?.1 } else { first }));
            }
        }
    }
    Some(None)
}

/// A `UTCTime` (`YYMMDDHHMMSSZ`) or `GeneralizedTime` (`YYYYMMDDHHMMSSZ`) as Unix seconds.
fn der_time(tag: u8, content: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(content).ok()?.strip_suffix('Z')?;
    let (year, rest) = match tag {
        0x17 => {
            let yy: i16 = text.get(..2)?.parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, text.get(2..)?)
        }
        0x18 => (text.get(..4)?.parse().ok()?, text.get(4..)?),
        _ => return None,
    };
    let part = |i: usize| rest.get(i..i + 2)?.parse::<i8>().ok();
    let dt = jiff::civil::DateTime::new(year, part(0)?, part(2)?, part(4)?, part(6)?, part(8).unwrap_or(0), 0).ok()?;
    Some(jiff::tz::Offset::UTC.to_timestamp(dt).ok()?.as_second())
}

/// tokio-postgres's `MakeTlsConnect` over tokio-rustls.
#[derive(Clone, Debug)]
pub(crate) struct PgTls {
    config: Arc<ClientConfig>,
    /// `verify-full` needs a name rustls accepts; the other modes never look at it.
    strict_name: bool,
}

impl<S> MakeTlsConnect<S> for PgTls
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = PgTlsStream<S>;
    type TlsConnect = PgTlsConnect;
    type Error = io::Error;

    fn make_tls_connect(&mut self, domain: &str) -> Result<PgTlsConnect, io::Error> {
        let name = match ServerName::try_from(domain.to_string()) {
            Ok(name) => name,
            Err(e) if self.strict_name => return Err(io::Error::other(format!("tls: {e}"))),
            Err(_) => ServerName::try_from("localhost".to_string()).map_err(io::Error::other)?,
        };
        Ok(PgTlsConnect { connector: tokio_rustls::TlsConnector::from(self.config.clone()), name })
    }
}

pub(crate) struct PgTlsConnect {
    connector: tokio_rustls::TlsConnector,
    name: ServerName<'static>,
}

impl<S> TlsConnect<S> for PgTlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = PgTlsStream<S>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<PgTlsStream<S>>> + Send>>;

    fn connect(self, stream: S) -> Self::Future {
        Box::pin(async move { Ok(PgTlsStream(self.connector.connect(self.name, stream).await?)) })
    }
}

pub(crate) struct PgTlsStream<S>(tokio_rustls::client::TlsStream<S>);

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for PgTlsStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for PgTlsStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream for PgTlsStream<S> {
    fn channel_binding(&self) -> ChannelBinding {
        ChannelBinding::none()
    }
}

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

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn verified_config(roots: Option<&Roots>, check: Check) -> Result<ClientConfig, String> {
    let inner: Arc<dyn ServerCertVerifier> = match roots {
        None | Some(Roots::System) => Arc::new(
            rustls_platform_verifier::Verifier::new(provider()).map_err(|e| format!("unable to load system certificate pool: {e}"))?,
        ),
        Some(Roots::File(path)) => {
            let store = read_roots(path)?;
            WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider())
                .build()
                .map_err(|e| format!("unable to add CA to cert pool: {e}"))?
        }
    };
    let verifier: Arc<dyn ServerCertVerifier> = if check == Check::Chain { Arc::new(ChainOnly(inner)) } else { inner };
    Ok(ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| format!("tls: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

/// Go's `os.ReadFile` plus `AppendCertsFromPEM`, with their error texts.
fn read_roots(path: &str) -> Result<RootCertStore, String> {
    let pem = OsFs.read(Path::new(path)).map(|b| String::from_utf8_lossy(&b).into_owned()).map_err(|e| {
        let why = match e.kind() {
            io::ErrorKind::NotFound => "no such file or directory".to_string(),
            io::ErrorKind::PermissionDenied => "permission denied".to_string(),
            _ => e.to_string(),
        };
        format!("unable to read CA file: open {path}: {why}")
    })?;
    let mut store = RootCertStore::empty();
    for der in pem_certificates(&pem) {
        // Go's pool skips a block it cannot parse, and fails only when none was added.
        let _ = store.add(CertificateDer::from(der));
    }
    if store.is_empty() {
        return Err("unable to add CA to cert pool".into());
    }
    Ok(store)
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

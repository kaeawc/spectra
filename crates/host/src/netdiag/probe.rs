//! The network side of the diagnosis behind one trait, so recorded cases replay offline:
//! TCP dials, TLS handshakes, and chain verification against a trust store.
//!
//! [`HostProbes`] dials with `std::net`, handshakes with rustls (ring provider; TLS 1.2 and
//! 1.3, as Go's `MinVersion: tls.VersionTLS12`), and verifies through Security.framework
//! (`rustls-platform-verifier`) on macOS; on Linux it loads the on-disk system roots as Go does
//! (`sysroots`) and builds the chain the way Go's `Certificate.Verify` does (`gochain`). Errors are mapped to Go's texts by hand where Go's are known; the rest keep rustls's
//! or the OS's wording. [`FixedProbes`] answers from a recording and verifies against recorded
//! roots the way Go's `Certificate.Verify` does (`gochain`).

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use jiff::Timestamp;
use jiff::tz::TimeZone;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{AlertDescription, DigitallySignedStruct, SignatureScheme};
use spectra_base::clock::Clock;
use spectra_base::env::SystemEnv;
use spectra_base::fs::OsFs;
use spectra_base::hostos::Kind;

use super::x509::Certificate;
use super::{sysroots, verify};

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

/// The network probes. Errors are Go's texts.
pub trait Probes: Send + Sync {
    /// Connects to `host:port` within `timeout` (resolution included, measured on `clock`) and
    /// closes the connection.
    fn dial(&self, host: &str, port: i64, timeout: Duration, clock: &dyn Clock) -> Result<(), String>;
    /// Handshakes with `host:port`, timing the connect with `clock`.
    fn handshake(&self, host: &str, port: i64, timeout: Duration, clock: &dyn Clock) -> Handshake;
    /// Verifies `chain` (leaf first) for `host` at `now` against the trust store, as Go's
    /// `Certificate.Verify` does on `os`; times in errors show in `tz`.
    fn verify(&self, os: Kind, chain: &[Certificate], host: &str, now: Timestamp, tz: &TimeZone) -> Result<(), String>;
}

/// Go's `net.JoinHostPort`.
pub fn join_host_port(host: &str, port: i64) -> String {
    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

/// A recording: dial errors by `host:port` (absent or empty means connected), handshakes by
/// `host:port`, and the roots chains verify against (DER), in Go's pure-Go order.
#[derive(Clone, Debug, Default)]
pub struct FixedProbes {
    pub dials: BTreeMap<String, String>,
    pub handshakes: BTreeMap<String, Handshake>,
    pub roots: Vec<Vec<u8>>,
}

impl Probes for FixedProbes {
    fn dial(&self, host: &str, port: i64, _timeout: Duration, _clock: &dyn Clock) -> Result<(), String> {
        match self.dials.get(&join_host_port(host, port)) {
            Some(e) if !e.is_empty() => Err(e.clone()),
            _ => Ok(()),
        }
    }

    fn handshake(&self, host: &str, port: i64, _timeout: Duration, _clock: &dyn Clock) -> Handshake {
        self.handshakes
            .get(&join_host_port(host, port))
            .cloned()
            .unwrap_or_else(|| Handshake { error: "no recorded handshake".into(), ..Handshake::default() })
    }

    fn verify(&self, _os: Kind, chain: &[Certificate], host: &str, now: Timestamp, tz: &TimeZone) -> Result<(), String> {
        super::gochain::verify(&self.roots, chain, host, now, tz)
    }
}

/// The real network and the OS trust store.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostProbes;

impl Probes for HostProbes {
    fn dial(&self, host: &str, port: i64, timeout: Duration, clock: &dyn Clock) -> Result<(), String> {
        connect(host, port, timeout, clock).map(drop)
    }

    fn handshake(&self, host: &str, port: i64, timeout: Duration, clock: &dyn Clock) -> Handshake {
        let start = clock.now();
        let conn = connect(host, port, timeout, clock);
        let duration_ms = clock.now().duration_since(start).as_millis() as i64;
        match conn {
            Ok(sock) => Handshake { duration_ms, ..tls_handshake(sock, host, timeout) },
            Err(error) => Handshake { duration_ms, error, ..Handshake::default() },
        }
    }

    fn verify(&self, os: Kind, chain: &[Certificate], host: &str, now: Timestamp, tz: &TimeZone) -> Result<(), String> {
        if os.resolve() != Kind::Darwin {
            // Go loads the system roots once per process.
            static SYSTEM_ROOTS: OnceLock<Result<Vec<Vec<u8>>, String>> = OnceLock::new();
            let roots = SYSTEM_ROOTS.get_or_init(|| sysroots::load(&OsFs, &SystemEnv));
            return verify_system(roots, chain, host, now, tz);
        }
        let verifier = match platform_verifier() {
            Ok(v) => v,
            Err(e) => return Err(format!("x509: failed to load system roots and no roots provided; {e}")),
        };
        let Some(leaf) = chain.first() else { return Err("x509: missing ASN.1 contents; use ParseCertificate".into()) };
        verify::verify_with(&verifier, chain, host, now).map_err(|e| verify::darwin_text(e, leaf, host))
    }
}

/// Go's `Certificate.Verify` with nil `Roots` off macOS: the system roots (`sysroots::load`'s
/// outcome), then Go's chain building over them.
pub(super) fn verify_system(
    roots: &Result<Vec<Vec<u8>>, String>,
    chain: &[Certificate],
    host: &str,
    now: Timestamp,
    tz: &TimeZone,
) -> Result<(), String> {
    if chain.is_empty() {
        return Err("x509: missing ASN.1 contents; use ParseCertificate".into());
    }
    match roots {
        Ok(roots) => super::gochain::verify(roots, chain, host, now, tz),
        Err(e) => Err(format!("x509: failed to load system roots and no roots provided; {e}")),
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn platform_verifier() -> Result<rustls_platform_verifier::Verifier, rustls::Error> {
    rustls_platform_verifier::Verifier::new(provider())
}

/// Go's `net.Dialer{Timeout}.DialContext("tcp", host:port)`, with Go's error texts. As in Go,
/// `timeout` bounds the whole dial: name resolution, then the addresses in turn, each given an
/// equal share of what remains (at least two seconds while that much remains, Go's
/// `partialDeadline`).
fn connect(host: &str, port: i64, timeout: Duration, clock: &dyn Clock) -> Result<TcpStream, String> {
    let Ok(port16) = u16::try_from(port) else {
        return Err(format!("dial tcp: address {port}: invalid port"));
    };
    let deadline = clock.now() + timeout;
    let remaining = || deadline.duration_since(clock.now()).try_into().unwrap_or(Duration::ZERO);
    let addrs = resolve(host, port16, timeout)?;
    let mut last = format!("dial tcp: lookup {host}: no such host");
    for (i, addr) in addrs.iter().enumerate() {
        let left = remaining();
        if left.is_zero() {
            return Err(format!("dial tcp {addr}: i/o timeout"));
        }
        let share = left / u32::try_from(addrs.len() - i).unwrap_or(u32::MAX);
        let per_addr = if share >= SANE_MINIMUM { share } else { left.min(SANE_MINIMUM) };
        match TcpStream::connect_timeout(addr, per_addr) {
            Ok(s) => return Ok(s),
            Err(e) => last = format!("dial tcp {addr}: {}", io_text(&e, "connect")),
        }
    }
    Err(last)
}

/// Go's `partialDeadline` floor per address.
const SANE_MINIMUM: Duration = Duration::from_secs(2);

/// Resolves `host` on a helper thread so a hung resolver cannot outlast `timeout` (the thread is
/// left to finish on its own).
fn resolve(host: &str, port: u16, timeout: Duration) -> Result<Vec<SocketAddr>, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    let name = host.to_string();
    std::thread::spawn(move || {
        let _ = tx.send((name.as_str(), port).to_socket_addrs().map(Iterator::collect::<Vec<_>>));
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(addrs)) => Ok(addrs),
        Ok(Err(_)) => Err(format!("dial tcp: lookup {host}: no such host")),
        Err(_) => Err(format!("dial tcp: lookup {host}: i/o timeout")),
    }
}

/// Go's wording for a socket error during `op`.
fn io_text(e: &std::io::Error, op: &str) -> String {
    match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => "i/o timeout".into(),
        ErrorKind::ConnectionRefused => format!("{op}: connection refused"),
        ErrorKind::ConnectionReset => format!("{op}: connection reset by peer"),
        ErrorKind::NetworkUnreachable => format!("{op}: network is unreachable"),
        ErrorKind::HostUnreachable => format!("{op}: no route to host"),
        _ => format!("{op}: {}", strip_os_error(&e.to_string())),
    }
}

/// `"Permission denied (os error 13)"` → `"permission denied"`, as Go's errno texts read.
pub(crate) fn strip_os_error(s: &str) -> String {
    let s = s.split(" (os error").next().unwrap_or(s);
    let mut c = s.chars();
    c.next().map_or_else(String::new, |f| f.to_lowercase().chain(c).collect())
}

/// Delegates to the platform verifier and keeps the presented chain, so a chain that fails
/// verification is still reported (Go's `CertificateVerificationError.UnverifiedCertificates`).
#[derive(Debug)]
struct Capture {
    inner: rustls_platform_verifier::Verifier,
    chain: Mutex<Vec<Vec<u8>>>,
}

impl ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.chain.lock().unwrap_or_else(PoisonError::into_inner) =
            std::iter::once(end_entity).chain(intermediates).map(|c| c.as_ref().to_vec()).collect();
        self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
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

/// Go's `tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})`
/// handshake. Go offers no ALPN protocols, so none is negotiated.
fn tls_handshake(mut sock: TcpStream, host: &str, timeout: Duration) -> Handshake {
    let fail = |error: String| Handshake { error, ..Handshake::default() };
    let inner = match platform_verifier() {
        Ok(v) => v,
        Err(e) => return fail(format!("tls: {e}")),
    };
    let capture = Arc::new(Capture { inner, chain: Mutex::new(Vec::new()) });
    let config = match rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    {
        Ok(b) => b.dangerous().with_custom_certificate_verifier(capture.clone()).with_no_client_auth(),
        Err(e) => return fail(format!("tls: {e}")),
    };
    let name = match ServerName::try_from(host.to_string()) {
        Ok(n) => n,
        Err(e) => return fail(format!("tls: {e}")),
    };
    let mut conn = match rustls::ClientConnection::new(Arc::new(config), name) {
        Ok(c) => c,
        Err(e) => return fail(format!("tls: {e}")),
    };
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut sock) {
            let chain = std::mem::take(&mut *capture.chain.lock().unwrap_or_else(PoisonError::into_inner));
            let tls_err = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>());
            if matches!(tls_err, Some(rustls::Error::InvalidCertificate(_))) && !chain.is_empty() {
                return parsed(Handshake { unverified: true, chain, ..Handshake::default() });
            }
            return fail(handshake_text(&e, tls_err, &sock));
        }
    }
    let chain = conn.peer_certificates().map(|cs| cs.iter().map(|c| c.as_ref().to_vec()).collect()).unwrap_or_default();
    let version = conn.protocol_version().map_or(0, u16::from);
    let alpn = conn.alpn_protocol().map(|p| String::from_utf8_lossy(p).into_owned()).unwrap_or_default();
    let _ = sock.shutdown(std::net::Shutdown::Both);
    parsed(Handshake { version, alpn, chain, ..Handshake::default() })
}

/// Go fails the handshake when a presented certificate does not parse.
fn parsed(h: Handshake) -> Handshake {
    match h.chain.iter().find_map(|c| Certificate::parse(c).err()) {
        None => h,
        Some(e) => Handshake { error: format!("tls: failed to parse certificate from server: {e}"), ..Handshake::default() },
    }
}

fn handshake_text(e: &std::io::Error, tls: Option<&rustls::Error>, sock: &TcpStream) -> String {
    match tls {
        Some(rustls::Error::AlertReceived(a)) => format!("remote error: tls: {}", alert_text(*a)),
        Some(rustls::Error::InvalidMessage(_)) => "tls: first record does not look like a TLS handshake".into(),
        Some(other) => format!("tls: {other}"),
        None if e.kind() == ErrorKind::UnexpectedEof => "EOF".into(),
        None => {
            let local = sock.local_addr().map(|a| a.to_string()).unwrap_or_default();
            let peer = sock.peer_addr().map(|a| a.to_string()).unwrap_or_default();
            format!("read tcp {local}->{peer}: {}", io_text(e, "read"))
        }
    }
}

/// Go's `alert.String` texts (`crypto/tls/alert.go`).
fn alert_text(a: AlertDescription) -> String {
    use AlertDescription as A;
    match a {
        A::CloseNotify => "close notify",
        A::UnexpectedMessage => "unexpected message",
        A::BadRecordMac => "bad record MAC",
        A::DecryptionFailed => "decryption failed",
        A::RecordOverflow => "record overflow",
        A::DecompressionFailure => "decompression failure",
        A::HandshakeFailure => "handshake failure",
        A::BadCertificate => "bad certificate",
        A::UnsupportedCertificate => "unsupported certificate",
        A::CertificateRevoked => "revoked certificate",
        A::CertificateExpired => "expired certificate",
        A::CertificateUnknown => "unknown certificate",
        A::IllegalParameter => "illegal parameter",
        A::UnknownCA => "unknown certificate authority",
        A::AccessDenied => "access denied",
        A::DecodeError => "error decoding message",
        A::DecryptError => "error decrypting message",
        A::ExportRestriction => "export restriction",
        A::ProtocolVersion => "protocol version not supported",
        A::InsufficientSecurity => "insufficient security level",
        A::InternalError => "internal error",
        A::InappropriateFallback => "inappropriate fallback",
        A::UserCanceled => "user canceled",
        A::NoRenegotiation => "no renegotiation",
        A::MissingExtension => "missing extension",
        A::UnsupportedExtension => "unsupported extension",
        A::UnrecognisedName => "unrecognized name",
        A::BadCertificateStatusResponse => "bad certificate status response",
        A::UnknownPSKIdentity => "unknown PSK identity",
        A::CertificateRequired => "certificate required",
        A::NoApplicationProtocol => "no application protocol",
        A::EncryptedClientHelloRequired => "encrypted client hello required",
        other => return format!("alert({})", u8::from(other)),
    }
    .into()
}

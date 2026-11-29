//! Spectra's own minimal, read-only wire clients for the engines `dbinspect` inspects without a
//! driver crate: MySQL/MariaDB ([`mysql`]), MongoDB ([`mongo`]) and Redis ([`redis`]). Each one
//! covers only what Go's narrow interfaces need (`Conn`, `MongoRunner`, `RedisRunner`): the
//! handshake and authentication, read-only session settings at connect, catalog and read
//! commands, and nothing that writes. TLS is rustls on ring. Credentials never reach an error
//! or report: every message names the DSN through [`crate::dbinspect::redact_dsn`].

pub mod bson;
pub mod mongo;
pub mod mysql;
pub mod redis;
mod rsa;
mod scram;

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};

/// A connection to a server: TCP, a Unix socket, or TLS over either.
pub enum Stream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
    Tls(Box<StreamOwned<ClientConnection, Stream>>),
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.read(buf),
            #[cfg(unix)]
            Stream::Unix(s) => s.read(buf),
            Stream::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.write(buf),
            #[cfg(unix)]
            Stream::Unix(s) => s.write(buf),
            Stream::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Stream::Tcp(s) => s.flush(),
            #[cfg(unix)]
            Stream::Unix(s) => s.flush(),
            Stream::Tls(s) => s.flush(),
        }
    }
}

/// How a TLS session checks the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verify {
    /// The OS trust store and the host name (Go's default `tls.Config`).
    Full,
    /// No certificate checks (Go's `InsecureSkipVerify`: `tls=skip-verify`/`preferred`,
    /// `tlsInsecure=true`).
    Skip,
}

/// Go's `net.Dialer{Timeout}` to `host:port`: each resolved address in turn, `timeout` per
/// attempt, and the read and write deadlines of every later I/O call set to `timeout`.
pub fn dial_tcp(host: &str, port: u16, timeout: Duration) -> io::Result<Stream> {
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    let mut last = io::Error::new(io::ErrorKind::NotFound, format!("lookup {host}: no such host"));
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                s.set_read_timeout(Some(timeout))?;
                s.set_write_timeout(Some(timeout))?;
                let _ = s.set_nodelay(true);
                return Ok(Stream::Tcp(s));
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// A Unix-socket connection with the same deadlines as [`dial_tcp`].
#[cfg(unix)]
pub fn dial_unix(path: &str, timeout: Duration) -> io::Result<Stream> {
    let s = UnixStream::connect(path)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    Ok(Stream::Unix(s))
}

/// A Unix-socket connection (none off Unix).
#[cfg(not(unix))]
pub fn dial_unix(_path: &str, _timeout: Duration) -> io::Result<Stream> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "unix sockets are not supported on this platform"))
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// The rustls client configuration for `verify`, TLS 1.2 and 1.3 on ring.
pub fn tls_config(verify: Verify) -> Result<Arc<ClientConfig>, String> {
    let builder = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| format!("tls: {e}"))?;
    let config = match verify {
        Verify::Full => {
            let v = rustls_platform_verifier::Verifier::new(provider()).map_err(|e| format!("tls: {e}"))?;
            builder.dangerous().with_custom_certificate_verifier(Arc::new(v)).with_no_client_auth()
        }
        Verify::Skip => builder.dangerous().with_custom_certificate_verifier(Arc::new(NoVerify(provider()))).with_no_client_auth(),
    };
    Ok(Arc::new(config))
}

/// Wraps `stream` in TLS to `host` and completes the handshake.
pub fn start_tls(stream: Stream, host: &str, verify: Verify) -> Result<Stream, String> {
    let config = tls_config(verify)?;
    let name = ServerName::try_from(host.to_string()).map_err(|e| format!("tls: {e}"))?;
    let conn = ClientConnection::new(config, name).map_err(|e| format!("tls: {e}"))?;
    let mut tls = StreamOwned::new(conn, stream);
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock).map_err(|e| format!("tls: {e}"))?;
    }
    Ok(Stream::Tls(Box::new(tls)))
}

/// Accepts any certificate: what Go's `InsecureSkipVerify` does. Signatures are still checked
/// so the handshake itself stays sound.
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Random bytes for nonces and scrambles.
pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| format!("random: {e}"))?;
    Ok(b)
}

/// Go's `net` error text for a failed dial or I/O call, close enough to read the same.
pub(crate) fn io_text(op: &str, addr: &str, e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => format!("{op} tcp {addr}: i/o timeout"),
        io::ErrorKind::ConnectionRefused => format!("{op} tcp {addr}: connect: connection refused"),
        io::ErrorKind::UnexpectedEof => "EOF".into(),
        _ => format!("{op} tcp {addr}: {e}"),
    }
}

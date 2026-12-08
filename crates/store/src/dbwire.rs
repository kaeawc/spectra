//! Spectra's own minimal, read-only wire clients for the engines `dbinspect` inspects without a
//! driver crate: MySQL/MariaDB ([`mysql`]), MongoDB ([`mongo`]) and Redis ([`redis`]). Each one
//! covers only what Go's narrow interfaces need (`Conn`, `MongoRunner`, `RedisRunner`): the
//! handshake and authentication, read-only session settings at connect, catalog and read
//! commands, and nothing that writes. TLS is rustls on ring. Credentials never reach an error
//! or report: every message names the DSN through [`crate::dbinspect::redact_dsn`].

pub mod bson;
pub mod dns;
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
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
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

/// A Unix-socket connection with the same deadlines as [`dial_tcp`], the connect included.
#[cfg(unix)]
pub fn dial_unix(path: &str, timeout: Duration) -> io::Result<Stream> {
    let path = path.to_string();
    let s = within(timeout, move || UnixStream::connect(path))?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    Ok(Stream::Unix(s))
}

/// Runs a blocking connect with a deadline, as Go's `net.Dialer{Timeout}` bounds it: std has no
/// `UnixStream::connect_timeout`, and a listener with a full backlog can stall `connect` for good.
/// On timeout the connect thread is left to finish on its own; what it returns is dropped.
#[cfg(unix)]
fn within<T: Send + 'static>(timeout: Duration, connect: impl FnOnce() -> io::Result<T> + Send + 'static) -> io::Result<T> {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new().name("dbwire-dial-unix".into()).spawn(move || {
        let _ = tx.send(connect());
    })?;
    match rx.recv_timeout(timeout) {
        Ok(r) => r,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout")),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::other("connect thread panicked")),
    }
}

/// A Unix-socket connection (none off Unix).
#[cfg(not(unix))]
pub fn dial_unix(_path: &str, _timeout: Duration) -> io::Result<Stream> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "unix sockets are not supported on this platform"))
}

// rustls 0.23.48 deprecates the ring provider for lacking post-quantum key exchange; aws-lc-rs,
// the provider that has it, is banned in deny.toml, so ring stays until that changes.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// The server-certificate verifier for `verify`: the OS trust store, or none.
pub(crate) fn server_verifier(verify: Verify) -> Result<Arc<dyn ServerCertVerifier>, String> {
    Ok(match verify {
        Verify::Full => Arc::new(rustls_platform_verifier::Verifier::new(provider()).map_err(|e| format!("tls: {e}"))?),
        Verify::Skip => Arc::new(NoVerify(provider())),
    })
}

/// The rustls client configuration for `verify`, TLS 1.2 and 1.3 on ring.
pub fn tls_config(verify: Verify) -> Result<Arc<ClientConfig>, String> {
    tls_config_with(server_verifier(verify)?, None)
}

/// A TLS client configuration that checks the server with `verifier` and, given `identity`,
/// presents that client certificate when the server asks for one.
pub(crate) fn tls_config_with(
    verifier: Arc<dyn ServerCertVerifier>,
    identity: Option<ClientIdentity>,
) -> Result<Arc<ClientConfig>, String> {
    let builder = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| format!("tls: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let config = match identity {
        None => builder.with_no_client_auth(),
        // Go's tls.X509KeyPair texts for a key it can't use.
        Some(id) => builder.with_client_auth_cert(id.chain, id.key).map_err(|e| match e {
            rustls::Error::InconsistentKeys(_) => "tls: private key does not match public key".to_string(),
            _ => "tls: failed to parse private key".to_string(),
        })?,
    };
    Ok(Arc::new(config))
}

/// A client certificate chain and its private key.
pub(crate) struct ClientIdentity {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

/// Go's `addClientCertFromBytes`: every `CERTIFICATE` block is the chain and the first
/// `PRIVATE KEY` block its key, with Go's texts for a file that lacks either. Encrypted keys are
/// not decrypted: `password` says whether one was given, which picks the error.
pub(crate) fn client_identity(pem: &[u8], has_passphrase: bool) -> Result<ClientIdentity, String> {
    use rustls::pki_types::pem::{PemObject as _, SectionKind};
    let mut chain = Vec::new();
    let mut key = None;
    for section in <(SectionKind, Vec<u8>)>::pem_slice_iter(pem) {
        // Like Go.s pem.Decode, a block that fails to decode is skipped and the next is read.
        let Ok((kind, der)) = section else { continue };
        match kind {
            SectionKind::Certificate => chain.push(CertificateDer::from(der)),
            SectionKind::PrivateKey if key.is_none() => key = Some(PrivateKeyDer::Pkcs8(der.into())),
            SectionKind::RsaPrivateKey if key.is_none() => key = Some(PrivateKeyDer::Pkcs1(der.into())),
            SectionKind::EcPrivateKey if key.is_none() => key = Some(PrivateKeyDer::Sec1(der.into())),
            _ => {}
        }
    }
    // pki-types skips the labels it doesn't know, which include `ENCRYPTED PRIVATE KEY`; a legacy
    // `Proc-Type: 4,ENCRYPTED` key is a header it doesn't read either.
    let text = String::from_utf8_lossy(pem);
    if text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") || text.contains("Proc-Type: 4,ENCRYPTED") {
        return Err(if has_passphrase {
            "encrypted private keys are not supported by this build yet".into()
        } else {
            "no password provided to decrypt private key".into()
        });
    }
    if chain.is_empty() {
        return Err("failed to find CERTIFICATE".into());
    }
    let key = key.ok_or("failed to find PRIVATE KEY")?;
    Ok(ClientIdentity { chain, key })
}

/// Wraps `stream` in TLS to `host` and completes the handshake.
pub fn start_tls(stream: Stream, host: &str, verify: Verify) -> Result<Stream, String> {
    start_tls_with(stream, host, tls_config(verify)?)
}

/// Wraps `stream` in TLS to `host` with `config` and completes the handshake.
pub(crate) fn start_tls_with(stream: Stream, host: &str, config: Arc<ClientConfig>) -> Result<Stream, String> {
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

#[cfg(all(test, unix))]
mod dial_tests {
    use std::io;
    use std::sync::mpsc;
    use std::time::Duration;

    use super::within;

    #[test]
    fn a_connect_that_never_returns_times_out_like_go() {
        let (hold_tx, hold_rx) = mpsc::channel::<()>();
        let e = within(Duration::from_millis(50), move || {
            let _ = hold_rx.recv(); // blocks until the test ends
            Ok(())
        })
        .expect_err("timed out");
        assert_eq!((e.kind(), e.to_string()), (io::ErrorKind::TimedOut, "i/o timeout".to_string()));
        drop(hold_tx);
    }

    #[test]
    fn a_prompt_connect_returns_its_own_result() {
        assert_eq!(within(Duration::from_secs(5), || Ok(7)).expect("connected"), 7);
        let e = within(Duration::from_secs(5), || Err::<(), _>(io::Error::from(io::ErrorKind::ConnectionRefused))).expect_err("refused");
        assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[test]
    fn dial_unix_still_reaches_a_listening_socket_and_reports_a_missing_one() {
        let dir = std::env::temp_dir().join(format!("dbwire-dial-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock = dir.join("s");
        let _ = std::fs::remove_file(&sock);
        let listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind");
        assert!(super::dial_unix(&sock.to_string_lossy(), Duration::from_secs(5)).is_ok());
        drop(listener);
        let _ = std::fs::remove_file(&sock);
        let e = super::dial_unix(&sock.to_string_lossy(), Duration::from_secs(5)).err().expect("no socket");
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        let _ = std::fs::remove_dir(&dir);
    }
}

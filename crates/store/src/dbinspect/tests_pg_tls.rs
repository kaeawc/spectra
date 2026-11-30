//! The Postgres connector's TLS modes against an in-process fake server (loopback, throwaway
//! certificates from `testdata/pgtls`), plus how a DSN's `ssl*` settings are read.
#![allow(clippy::disallowed_methods)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use spectra_base::env::MapEnv;

use super::Value;
use super::pg::connect;
use super::pg_tls::{Roots, Ssl, SslMode, split_ssl};

const CA: &str = include_str!("testdata/pgtls/ca.pem");
const SERVER: (&str, &str) = (include_str!("testdata/pgtls/server.pem"), include_str!("testdata/pgtls/server.key.pem"));
const OTHER: (&str, &str) = (include_str!("testdata/pgtls/other.pem"), include_str!("testdata/pgtls/other.key.pem"));
const SELF_SIGNED: (&str, &str) = (include_str!("testdata/pgtls/selfsigned.pem"), include_str!("testdata/pgtls/selfsigned.key.pem"));

fn env(vars: &[(&str, &str)]) -> MapEnv {
    MapEnv(vars.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect())
}

fn der(pem: &str) -> Vec<u8> {
    use base64::Engine as _;
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    base64::engine::general_purpose::STANDARD.decode(body).expect("pem")
}

fn tls_config((cert, key): (&str, &str)) -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der(key)));
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(der(cert))], key)
        .expect("cert");
    Arc::new(config)
}

/// A temp file holding the test CA, removed on drop.
struct CaFile(std::path::PathBuf);

impl CaFile {
    fn new(tag: &str) -> CaFile {
        let path = std::env::temp_dir().join(format!("spectra-pgtls-{}-{tag}.pem", std::process::id()));
        std::fs::write(&path, CA).expect("write ca");
        CaFile(path)
    }

    fn path(&self) -> &str {
        self.0.to_str().expect("utf-8 path")
    }
}

impl Drop for CaFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// How the fake server behaves.
#[derive(Clone, Default)]
struct Fake {
    /// The certificate it presents; `None` answers an SSL request with `N`.
    tls: Option<(&'static str, &'static str)>,
    /// Waits this long before accepting the startup message.
    startup_delay: Duration,
    /// Never answers a query.
    stall: bool,
    /// Answers the first SSL request with `S` and hangs up, so the TLS handshake fails; a second
    /// connection is served as configured.
    broken_tls_first: bool,
}

/// One connection's worth of the PostgreSQL protocol: SSLRequest, startup, then `SELECT 1`
/// through the extended protocol (one int4 column holding 1).
fn spawn(fake: Fake) -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let handle = std::thread::spawn(move || {
        let Ok((mut sock, _)) = listener.accept() else { return };
        if fake.broken_tls_first {
            let mut head = [0u8; 8];
            let _ = sock.read_exact(&mut head);
            let _ = sock.write_all(b"S");
            drop(sock);
            let Ok((s, _)) = listener.accept() else { return };
            sock = s;
        }
        let _ = serve(&mut sock, &fake);
    });
    (port, handle)
}

fn serve(sock: &mut TcpStream, fake: &Fake) -> std::io::Result<()> {
    let mut head = [0u8; 8];
    sock.read_exact(&mut head)?;
    let code = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
    if code == 80_877_103 {
        match fake.tls {
            Some(cert) => {
                sock.write_all(b"S")?;
                let conn = ServerConnection::new(tls_config(cert)).map_err(std::io::Error::other)?;
                let mut tls = StreamOwned::new(conn, sock.try_clone()?);
                let mut head = [0u8; 8];
                tls.read_exact(&mut head)?;
                return session(&mut tls, head, fake);
            }
            None => {
                sock.write_all(b"N")?;
                sock.read_exact(&mut head)?;
            }
        }
    }
    session(sock, head, fake)
}

fn session(s: &mut (impl Read + Write), head: [u8; 8], fake: &Fake) -> std::io::Result<()> {
    // The rest of the startup message.
    let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
    let mut rest = vec![0u8; len.saturating_sub(8)];
    s.read_exact(&mut rest)?;
    std::thread::sleep(fake.startup_delay);
    s.write_all(&message(b'R', &0u32.to_be_bytes()))?;
    s.write_all(&message(b'Z', b"I"))?;
    s.flush()?;
    if fake.stall {
        // Hold the session open until the client goes away.
        let mut buf = [0u8; 256];
        while s.read(&mut buf)? > 0 {}
        return Ok(());
    }
    loop {
        let mut tag = [0u8; 5];
        if s.read_exact(&mut tag).is_err() || tag[0] == b'X' {
            return Ok(());
        }
        let n = u32::from_be_bytes([tag[1], tag[2], tag[3], tag[4]]) as usize;
        s.read_exact(&mut vec![0u8; n - 4])?;
        match tag[0] {
            b'P' => s.write_all(&message(b'1', b""))?,
            b'D' => {
                s.write_all(&message(b't', &0u16.to_be_bytes()))?;
                let mut row = 1u16.to_be_bytes().to_vec();
                row.extend_from_slice(b"?column?\0");
                row.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // table oid, attribute number
                row.extend_from_slice(&23u32.to_be_bytes()); // int4
                row.extend_from_slice(&4i16.to_be_bytes());
                row.extend_from_slice(&(-1i32).to_be_bytes());
                row.extend_from_slice(&0u16.to_be_bytes());
                s.write_all(&message(b'T', &row))?;
            }
            b'B' => s.write_all(&message(b'2', b""))?,
            b'E' => {
                let mut row = 1u16.to_be_bytes().to_vec();
                row.extend_from_slice(&4u32.to_be_bytes());
                row.extend_from_slice(&1i32.to_be_bytes());
                s.write_all(&message(b'D', &row))?;
                s.write_all(&message(b'C', b"SELECT 1\0"))?;
            }
            b'S' => s.write_all(&message(b'Z', b"I"))?,
            _ => {}
        }
        s.flush()?;
    }
}

fn message(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&(body.len() as u32 + 4).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// Connects to `fake` with `params` appended to the DSN and runs `SELECT 1`.
fn select_one(fake: Fake, params: &str) -> Result<Vec<Vec<Value>>, String> {
    let (port, server) = spawn(fake);
    let dsn = format!("host=127.0.0.1 port={port} user=app dbname=orders {params}");
    let result = connect(&dsn, &env(&[]), Duration::from_secs(10))
        .map_err(|e| e.to_string())
        .and_then(|mut conn| conn.query("SELECT 1", &[]).map(|r| r.rows));
    // A client that never connected leaves the server waiting in accept; a throwaway connection
    // ends it (and is harmless when the server already has its one).
    let _ = TcpStream::connect(("127.0.0.1", port));
    let _ = server.join();
    result
}

fn tls(cert: (&'static str, &'static str)) -> Fake {
    Fake { tls: Some(cert), ..Fake::default() }
}

#[test]
fn require_encrypts_without_checking_the_certificate() {
    let rows = select_one(tls(SELF_SIGNED), "sslmode=require").expect("require connects");
    assert_eq!(rows, vec![vec![Value::Int(1)]]);
}

#[test]
fn prefer_is_the_default_and_takes_tls_when_offered() {
    assert_eq!(select_one(tls(SELF_SIGNED), "").expect("default connects").len(), 1);
}

#[test]
fn prefer_goes_on_without_tls_and_require_does_not() {
    assert_eq!(select_one(Fake::default(), "sslmode=prefer").expect("prefer connects").len(), 1);
    let e = select_one(Fake::default(), "sslmode=require").expect_err("require needs TLS");
    assert!(e.contains("server does not support TLS"), "{e}");
}

#[test]
fn prefer_falls_back_to_plain_when_the_handshake_fails_and_require_does_not() {
    let broken = Fake { broken_tls_first: true, ..Fake::default() };
    assert_eq!(select_one(broken.clone(), "sslmode=prefer").expect("prefer falls back").len(), 1);
    let e = select_one(broken, "sslmode=require").expect_err("require does not");
    assert!(e.contains("TLS handshake"), "{e}");
}

#[test]
fn disable_never_sends_an_ssl_request() {
    assert_eq!(select_one(Fake::default(), "sslmode=disable").expect("disable connects").len(), 1);
}

#[test]
fn verify_ca_accepts_a_trusted_chain_whatever_the_name() {
    let ca = CaFile::new("ca-name");
    // The certificate is for other.example; the connection is to 127.0.0.1.
    let rows = select_one(tls(OTHER), &format!("sslmode=verify-ca sslrootcert={}", ca.path())).expect("verify-ca ignores the name");
    assert_eq!(rows.len(), 1);
}

#[test]
fn verify_ca_rejects_an_untrusted_chain() {
    let ca = CaFile::new("ca-untrusted");
    let e = select_one(tls(SELF_SIGNED), &format!("sslmode=verify-ca sslrootcert={}", ca.path())).expect_err("untrusted");
    assert!(e.starts_with("dbinspect: connect host=127.0.0.1"), "{e}");
    assert!(e.contains("TLS handshake"), "{e}");
}

#[test]
fn verify_full_checks_the_name() {
    let ca = CaFile::new("full-name");
    let params = format!("sslmode=verify-full sslrootcert={}", ca.path());
    assert_eq!(select_one(tls(SERVER), &params).expect("name matches 127.0.0.1").len(), 1);
    let e = select_one(tls(OTHER), &params).expect_err("name mismatch");
    assert!(e.contains("TLS handshake") && e.contains("not valid for name"), "{e}");
}

#[test]
fn verify_full_over_the_system_store_rejects_a_private_ca() {
    // No sslrootcert: the OS trust store, which does not hold the test CA.
    let e = select_one(tls(SERVER), "sslmode=verify-full").expect_err("private CA");
    // The OS verifier words this differently per platform.
    assert!(e.contains("TLS handshake"), "{e}");
}

#[test]
fn require_with_a_root_cert_is_verify_ca() {
    let ca = CaFile::new("require-root");
    assert_eq!(select_one(tls(SERVER), &format!("sslmode=require sslrootcert={}", ca.path())).expect("trusted").len(), 1);
    let e = select_one(tls(SELF_SIGNED), &format!("sslmode=require sslrootcert={}", ca.path())).expect_err("untrusted");
    assert!(e.contains("TLS handshake"), "{e}");
}

#[test]
fn tls_settings_in_a_url_dsn_work_too() {
    let ca = CaFile::new("url");
    let (port, server) = spawn(tls(SERVER));
    let dsn = format!("postgres://app@127.0.0.1:{port}/orders?sslmode=verify-full&sslrootcert={}", ca.path());
    let mut conn = connect(&dsn, &env(&[]), Duration::from_secs(10)).expect("connect");
    assert_eq!(conn.query("SELECT 1", &[]).expect("query").rows.len(), 1);
    drop(conn);
    let _ = server.join();
}

#[test]
fn the_environment_supplies_sslmode_and_sslrootcert() {
    let ca = CaFile::new("env");
    let (port, server) = spawn(tls(SERVER));
    let dsn = format!("host=127.0.0.1 port={port} user=app dbname=orders");
    let vars = env(&[("PGSSLMODE", "verify-full"), ("PGSSLROOTCERT", ca.path())]);
    let mut conn = connect(&dsn, &vars, Duration::from_secs(10)).expect("connect");
    assert_eq!(conn.query("SELECT 1", &[]).expect("query").rows.len(), 1);
    drop(conn);
    let _ = server.join();
}

#[test]
fn a_bad_root_cert_file_is_a_configuration_error() {
    let missing = select_one(Fake::default(), "sslmode=verify-ca sslrootcert=/nonexistent/root.crt").expect_err("missing file");
    assert_eq!(
        missing,
        "dbinspect: parse dsn: failed to configure TLS (unable to read CA file: open /nonexistent/root.crt: no such file or directory)"
    );
    let empty = CaFile::new("empty");
    std::fs::write(&empty.0, "not a certificate").expect("write");
    let e = select_one(Fake::default(), &format!("sslmode=verify-ca sslrootcert={}", empty.path())).expect_err("no certificates");
    assert_eq!(e, "dbinspect: parse dsn: failed to configure TLS (unable to add CA to cert pool)");
}

#[test]
fn a_bad_sslmode_or_client_certificate_is_refused_before_connecting() {
    let e = connect("host=h sslmode=sometimes", &env(&[]), Duration::from_secs(1)).err().expect("bad mode").to_string();
    assert_eq!(e, "dbinspect: parse dsn: failed to configure TLS (sslmode is invalid)");
    let e = connect("host=h sslcert=/c.pem sslkey=/k.pem", &env(&[]), Duration::from_secs(1)).err().expect("client cert").to_string();
    assert_eq!(e, "dbinspect: parse dsn: failed to configure TLS (sslcert (client certificates) is not supported)");
}

#[test]
fn one_deadline_covers_the_connect_and_the_queries() {
    // The connect takes 500ms of an 800ms budget; the query then gets the other 300ms, not a
    // fresh 800ms.
    let fake = Fake { startup_delay: Duration::from_millis(500), stall: true, ..Fake::default() };
    let (port, server) = spawn(fake);
    let dsn = format!("host=127.0.0.1 port={port} user=app dbname=orders sslmode=disable");
    let started = Instant::now();
    let mut conn = connect(&dsn, &env(&[]), Duration::from_millis(800)).expect("connect");
    let e = conn.query("SELECT 1", &[]).expect_err("the server never answers");
    let total = started.elapsed();
    assert_eq!(e, "timeout: context deadline exceeded");
    assert!(total >= Duration::from_millis(750), "{total:?}");
    assert!(total < Duration::from_millis(1100), "per-step timeouts would take ~1300ms: {total:?}");
    drop(conn);
    let _ = server.join();
}

#[test]
fn a_tls_failure_names_the_redacted_dsn() {
    let e = select_one(tls(SELF_SIGNED), "password=s3cret sslmode=verify-full").expect_err("untrusted");
    assert!(!e.contains("s3cret"), "{e}");
    assert!(e.contains("password=[redacted]"), "{e}");
}

#[test]
fn split_ssl_reads_keyword_dsns() {
    let (rest, ssl) = split_ssl("host=h user=u sslmode=verify-ca sslrootcert='/etc/my ca.pem' sslsni=0", &env(&[])).expect("split");
    assert_eq!(rest, "host=h user=u");
    assert_eq!(ssl, Ssl { mode: SslMode::VerifyCa, roots: Some(Roots::File("/etc/my ca.pem".into())), sni: false });
}

#[test]
fn split_ssl_reads_url_dsns() {
    let (rest, ssl) =
        split_ssl("postgres://u@h/db?application_name=x&sslmode=verify-full&sslrootcert=%2Fca.pem", &env(&[])).expect("split");
    assert_eq!(rest, "postgres://u@h/db?application_name=x");
    assert_eq!(ssl, Ssl { mode: SslMode::VerifyFull, roots: Some(Roots::File("/ca.pem".into())), sni: true });
    let (rest, _) = split_ssl("postgres://u@h/db?sslmode=require", &env(&[])).expect("split");
    assert_eq!(rest, "postgres://u@h/db");
}

#[test]
fn split_ssl_defaults_and_fallbacks() {
    let (rest, ssl) = split_ssl("host=h", &env(&[])).expect("split");
    assert_eq!((rest.as_str(), ssl.mode, ssl.roots), ("host=h", SslMode::Prefer, None));
    // The DSN wins over the environment; sslrootcert=system is verify-full on the OS store.
    let vars = env(&[("PGSSLMODE", "require"), ("PGSSLROOTCERT", "/env.pem")]);
    let (_, ssl) = split_ssl("host=h sslmode=disable", &vars).expect("split");
    assert_eq!((ssl.mode, ssl.roots), (SslMode::Disable, Some(Roots::File("/env.pem".into()))));
    let (_, ssl) = split_ssl("host=h sslrootcert=system", &env(&[("PGSSLMODE", "require")])).expect("split");
    assert_eq!((ssl.mode, ssl.roots), (SslMode::VerifyFull, Some(Roots::System)));
}

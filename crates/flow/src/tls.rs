//! TLS ClientHello parsing: SNI, ALPN, Encrypted Client Hello, and the JA4 fingerprint.
//!
//! JA4 follows FoxIO's JA4 specification (BSD-3-Clause), `technical_details/JA4.md`. Only JA4
//! itself is implemented; JA4S, JA4H and the rest of JA4+ are under a different licence.

use std::fmt;
use std::fmt::Write as _;

use sha2::{Digest, Sha256};

use crate::bytes::{Reader, be16, u8_at, u16_list};

const CONTENT_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
/// The largest TLS record: 2^14 bytes of plaintext plus 256 of expansion, plus its header.
pub const MAX_RECORD: usize = 5 + (1 << 14) + 256;

pub const EXT_SERVER_NAME: u16 = 0x0000;
pub const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
pub const EXT_ALPN: u16 = 0x0010;
pub const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
/// Encrypted Client Hello (draft-ietf-tls-esni).
pub const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

/// Why bytes are not a parseable ClientHello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsError {
    /// Not a handshake record, or a handshake message other than ClientHello.
    NotClientHello,
    /// The input ends before the named part does.
    Truncated(&'static str),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotClientHello => f.write_str("not a TLS ClientHello"),
            Self::Truncated(what) => write!(f, "truncated TLS {what}"),
        }
    }
}

impl std::error::Error for TlsError {}

/// The transport a ClientHello arrived on: JA4's first character.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ja4Transport {
    Tcp,
    Quic,
    Dtls,
}

/// The fields of a ClientHello that naming and fingerprinting need. Lists keep wire order and
/// include GREASE values; JA4 drops them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientHello {
    pub legacy_version: u16,
    pub cipher_suites: Vec<u16>,
    /// Extension types in wire order.
    pub extensions: Vec<u16>,
    /// The first `host_name` in the server_name extension, lowercased.
    pub sni: Option<String>,
    /// ALPN protocol names in wire order, as raw bytes.
    pub alpn: Vec<Vec<u8>>,
    pub supported_versions: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
    /// The Encrypted Client Hello extension is present: `sni` is the outer (public) name.
    pub ech: bool,
}

/// Whether a payload starts like a TLS handshake record, and the record's full length.
pub fn handshake_record_len(payload: &[u8]) -> Option<usize> {
    if u8_at(payload, 0)? != CONTENT_HANDSHAKE || u8_at(payload, 1)? != 3 {
        return None;
    }
    Some(5 + usize::from(be16(payload, 3)?))
}

/// How far a byte stream of TLS records gets towards one whole handshake message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Records {
    /// The stream so far could still hold a handshake; it needs at least this many bytes.
    Partial(usize),
    /// The handshake message (type, 24-bit length, body), gathered from one or more records,
    /// and the stream bytes those records took.
    Complete(Vec<u8>, usize),
    /// The stream is not handshake records.
    NotHandshake,
}

/// Gathers the first handshake message from a stream of handshake records, which may split it
/// across records (RFC 8446 5.1). A record header cut short by the end of the stream is
/// `Partial`, not `NotHandshake`.
pub(crate) fn handshake_from_records(stream: &[u8]) -> Records {
    let mut handshake = Vec::new();
    let mut at = 0;
    while !handshake_complete(&handshake) {
        let rest = stream.get(at..).unwrap_or_default();
        if !may_start_record(rest) {
            return Records::NotHandshake;
        }
        let Some(len) = handshake_record_len(rest) else {
            return Records::Partial(at + 5);
        };
        let Some(body) = rest.get(5..len) else {
            return Records::Partial(at + len);
        };
        handshake.extend_from_slice(body);
        at += len;
    }
    Records::Complete(handshake, at)
}

fn may_start_record(rest: &[u8]) -> bool {
    rest.first().is_none_or(|&t| t == CONTENT_HANDSHAKE) && rest.get(1).is_none_or(|&v| v == 3)
}

fn handshake_complete(handshake: &[u8]) -> bool {
    let Some(len) = handshake.get(1..4) else { return false };
    let len = usize::from(len[0]) << 16 | usize::from(len[1]) << 8 | usize::from(len[2]);
    handshake.len() >= 4 + len
}

/// Parses a ClientHello from a TLS record (content type, version, length, then the handshake).
pub fn parse_client_hello_record(record: &[u8]) -> Result<ClientHello, TlsError> {
    let len = handshake_record_len(record).ok_or(TlsError::NotClientHello)?;
    let body = record.get(5..len).ok_or(TlsError::Truncated("record"))?;
    parse_client_hello(body)
}

/// Parses a ClientHello handshake message (type, 24-bit length, body): what a TLS record or a
/// QUIC CRYPTO frame carries.
pub fn parse_client_hello(handshake: &[u8]) -> Result<ClientHello, TlsError> {
    const T: TlsError = TlsError::Truncated("ClientHello");
    let mut r = Reader::new(handshake);
    if r.u8().ok_or(T)? != HANDSHAKE_CLIENT_HELLO {
        return Err(TlsError::NotClientHello);
    }
    let len = r.u24().ok_or(T)?;
    let mut r = Reader::new(r.take(len).ok_or(T)?);
    let mut hello = ClientHello { legacy_version: r.u16().ok_or(T)?, ..ClientHello::default() };
    r.take(32).ok_or(T)?;
    r.vec8().ok_or(T)?;
    hello.cipher_suites = u16_list(r.vec16().ok_or(TlsError::Truncated("cipher suites"))?);
    r.vec8().ok_or(TlsError::Truncated("compression methods"))?;
    if r.remaining() > 0 {
        let exts = r.vec16().ok_or(TlsError::Truncated("extensions"))?;
        read_extensions(exts, &mut hello)?;
    }
    Ok(hello)
}

fn read_extensions(exts: &[u8], hello: &mut ClientHello) -> Result<(), TlsError> {
    const T: TlsError = TlsError::Truncated("extension");
    let mut r = Reader::new(exts);
    while r.remaining() > 0 {
        let ty = r.u16().ok_or(T)?;
        let data = r.vec16().ok_or(T)?;
        hello.extensions.push(ty);
        read_extension(ty, data, hello);
    }
    Ok(())
}

/// Records what one extension says. A malformed body leaves its field empty rather than
/// rejecting the whole ClientHello: the extension type still counts for JA4.
fn read_extension(ty: u16, data: &[u8], hello: &mut ClientHello) {
    let mut r = Reader::new(data);
    match ty {
        EXT_SERVER_NAME => hello.sni = r.vec16().and_then(first_host_name),
        EXT_ALPN => hello.alpn = r.vec16().map(alpn_list).unwrap_or_default(),
        EXT_SUPPORTED_VERSIONS => hello.supported_versions = r.vec8().map(u16_list).unwrap_or_default(),
        EXT_SIGNATURE_ALGORITHMS => hello.signature_algorithms = r.vec16().map(u16_list).unwrap_or_default(),
        EXT_ENCRYPTED_CLIENT_HELLO => hello.ech = true,
        _ => {}
    }
}

fn first_host_name(list: &[u8]) -> Option<String> {
    let mut r = Reader::new(list);
    while r.remaining() > 0 {
        let kind = r.u8()?;
        let name = r.vec16()?;
        if kind == 0 {
            return Some(String::from_utf8_lossy(name).to_ascii_lowercase());
        }
    }
    None
}

fn alpn_list(list: &[u8]) -> Vec<Vec<u8>> {
    let mut r = Reader::new(list);
    let mut out = Vec::new();
    while let Some(p) = r.vec8() {
        out.push(p.to_vec());
    }
    out
}

/// A GREASE value (RFC 8701): `0x?a?a` with both bytes equal.
pub fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

/// The JA4 fingerprint of a ClientHello, e.g. `t13d1516h2_8daaf6152771_e5627efa2ab1`.
pub fn ja4(hello: &ClientHello, transport: Ja4Transport) -> String {
    let ciphers: Vec<u16> = hello.cipher_suites.iter().copied().filter(|&c| !is_grease(c)).collect();
    let exts: Vec<u16> = hello.extensions.iter().copied().filter(|&e| !is_grease(e)).collect();
    let sni = if exts.contains(&EXT_SERVER_NAME) { 'd' } else { 'i' };
    let mut out = String::with_capacity(36);
    out.push(match transport {
        Ja4Transport::Tcp => 't',
        Ja4Transport::Quic => 'q',
        Ja4Transport::Dtls => 'd',
    });
    out.push_str(version_code(hello));
    out.push(sni);
    let _ = write!(out, "{:02}{:02}", ciphers.len().min(99), exts.len().min(99));
    out.push_str(&alpn_code(hello.alpn.first().map(Vec::as_slice).unwrap_or_default()));
    out.push('_');
    out.push_str(&ja4_b(&ciphers));
    out.push('_');
    out.push_str(&ja4_c(&exts, &hello.signature_algorithms));
    out
}

fn version_code(hello: &ClientHello) -> &'static str {
    let highest = hello.supported_versions.iter().copied().filter(|&v| !is_grease(v)).max();
    match highest.unwrap_or(hello.legacy_version) {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xfeff => "d1",
        0xfefd => "d2",
        0xfefc => "d3",
        _ => "00",
    }
}

/// The first and last characters of the first ALPN value; its first and last hex digits when
/// either end is not ASCII alphanumeric; `00` when there is none.
fn alpn_code(alpn: &[u8]) -> String {
    let (Some(&first), Some(&last)) = (alpn.first(), alpn.last()) else {
        return "00".to_string();
    };
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        return [char::from(first), char::from(last)].iter().collect();
    }
    format!("{:x}{:x}", first >> 4, last & 0x0f)
}

fn ja4_b(ciphers: &[u16]) -> String {
    let mut sorted = ciphers.to_vec();
    sorted.sort_unstable();
    truncated_hash(&hex_list(&sorted))
}

fn ja4_c(exts: &[u16], sig_algs: &[u16]) -> String {
    let mut sorted: Vec<u16> = exts.iter().copied().filter(|&e| e != EXT_SERVER_NAME && e != EXT_ALPN).collect();
    if sorted.is_empty() {
        return "000000000000".to_string();
    }
    sorted.sort_unstable();
    let mut raw = hex_list(&sorted);
    let sigs: Vec<u16> = sig_algs.iter().copied().filter(|&s| !is_grease(s)).collect();
    if !sigs.is_empty() {
        raw.push('_');
        raw.push_str(&hex_list(&sigs));
    }
    truncated_hash(&raw)
}

fn hex_list(values: &[u16]) -> String {
    let mut s = String::with_capacity(values.len() * 5);
    for (i, v) in values.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(s, "{v:04x}");
    }
    s
}

/// The first 12 hex characters of the SHA-256 of `raw`; twelve zeros for an empty list.
fn truncated_hash(raw: &str) -> String {
    if raw.is_empty() {
        return "000000000000".to_string();
    }
    let digest = Sha256::digest(raw.as_bytes());
    let mut s = String::with_capacity(12);
    for b in digest.iter().take(6) {
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests;

/// Kani proofs (`scripts/kani.sh kae-spectra-flow`); compiled only under `cargo kani`.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// `handshake_record_len` never panics on any input of up to N = 8 bytes. No loops.
    #[kani::proof]
    fn handshake_record_len_never_panics() {
        const N: usize = 8;
        let bytes: [u8; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= N);
        let _ = handshake_record_len(&bytes[..len]);
    }

    /// Stand-in for `String::from_utf8_lossy`: a fixed empty string.
    fn from_utf8_lossy_stub(_v: &[u8]) -> std::borrow::Cow<'_, str> {
        std::borrow::Cow::Borrowed("")
    }

    /// Stand-in for `str::to_ascii_lowercase`: a fixed empty string.
    fn to_ascii_lowercase_stub(_s: &str) -> String {
        String::new()
    }

    /// `parse_client_hello` never panics on any input of up to N = 12 bytes. Stubs:
    /// `String::from_utf8_lossy`, `str::to_ascii_lowercase`.
    #[kani::proof]
    #[kani::unwind(3)]
    #[kani::stub(std::string::String::from_utf8_lossy, from_utf8_lossy_stub)]
    #[kani::stub(str::to_ascii_lowercase, to_ascii_lowercase_stub)]
    fn parse_client_hello_never_panics() {
        const N: usize = 12;
        let bytes: [u8; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= N);
        let _ = parse_client_hello(&bytes[..len]);
    }
}

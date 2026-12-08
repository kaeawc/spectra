//! DNS message parsing (RFC 1035): the question and answer sections, with name compression.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::bytes::{Reader, array, be16, u8_at};

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_AAAA: u16 = 28;

/// A wire name is at most 255 octets (RFC 1035 3.1).
const MAX_NAME_WIRE: usize = 255;
/// Compression pointers followed in one name. Pointers must also point backwards, so this is a
/// second fence, not the only one.
const MAX_POINTERS: usize = 64;

/// Why a DNS message could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsError {
    /// The message ends before the named part does.
    Truncated(&'static str),
    /// A compression pointer points forwards or at itself, or too many pointers.
    PointerLoop,
    /// A name longer than 255 octets.
    NameTooLong,
    /// A label type other than a plain label or a pointer (EDNS0 extended labels).
    BadLabel,
    /// A record's data does not fill exactly its RDLENGTH (a CNAME name shorter or longer).
    RdataLength,
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated(what) => write!(f, "truncated DNS {what}"),
            Self::PointerLoop => f.write_str("DNS compression pointer loop"),
            Self::NameTooLong => f.write_str("DNS name longer than 255 octets"),
            Self::BadLabel => f.write_str("unsupported DNS label type"),
            Self::RdataLength => f.write_str("DNS record data does not match its length"),
        }
    }
}

impl std::error::Error for DnsError {}

/// A question: the name asked for and its type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    /// Lowercased, dot-separated, without the trailing dot.
    pub name: String,
    pub qtype: u16,
}

/// An answer record's data, for the types flows care about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    /// Any other type, or an A/AAAA record with the wrong data length.
    Other,
}

/// An answer record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    pub name: String,
    pub rtype: u16,
    pub ttl: u32,
    pub data: DnsData,
}

/// A parsed DNS message. Authority and additional sections are not parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMessage {
    pub id: u16,
    pub is_response: bool,
    pub rcode: u8,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsRecord>,
}

/// Parses a DNS message (the UDP payload, or a TCP message without its length prefix).
pub fn parse_dns(msg: &[u8]) -> Result<DnsMessage, DnsError> {
    const T: DnsError = DnsError::Truncated("header");
    let id = be16(msg, 0).ok_or(T)?;
    let flags = be16(msg, 2).ok_or(T)?;
    let qdcount = be16(msg, 4).ok_or(T)?;
    let ancount = be16(msg, 6).ok_or(T)?;
    let mut pos = 12;
    if msg.len() < pos {
        return Err(T);
    }
    let mut questions = Vec::new();
    for _ in 0..qdcount {
        let (q, next) = question(msg, pos)?;
        questions.push(q);
        pos = next;
    }
    let mut answers = Vec::new();
    for _ in 0..ancount {
        let (a, next) = record(msg, pos)?;
        answers.push(a);
        pos = next;
    }
    Ok(DnsMessage { id, is_response: flags & 0x8000 != 0, rcode: (flags & 0x000f) as u8, questions, answers })
}

/// A DNS message over TCP: a two-byte length then the message, all in `payload`.
pub fn parse_dns_tcp(payload: &[u8]) -> Result<DnsMessage, DnsError> {
    let len = usize::from(be16(payload, 0).ok_or(DnsError::Truncated("TCP length"))?);
    let msg = payload.get(2..).filter(|m| m.len() == len).ok_or(DnsError::Truncated("TCP message"))?;
    parse_dns(msg)
}

fn question(msg: &[u8], pos: usize) -> Result<(DnsQuestion, usize), DnsError> {
    let (name, pos) = read_name(msg, pos)?;
    let qtype = be16(msg, pos).ok_or(DnsError::Truncated("question"))?;
    be16(msg, pos + 2).ok_or(DnsError::Truncated("question"))?;
    Ok((DnsQuestion { name, qtype }, pos + 4))
}

fn record(msg: &[u8], pos: usize) -> Result<(DnsRecord, usize), DnsError> {
    const T: DnsError = DnsError::Truncated("record");
    let (name, pos) = read_name(msg, pos)?;
    let mut r = Reader::new(msg.get(pos..).ok_or(T)?);
    let rtype = r.u16().ok_or(T)?;
    let _class = r.u16().ok_or(T)?;
    let ttl = (u32::from(r.u16().ok_or(T)?) << 16) | u32::from(r.u16().ok_or(T)?);
    let rdlen = usize::from(r.u16().ok_or(T)?);
    let rdata_at = pos + 10;
    r.take(rdlen).ok_or(T)?;
    let data = rdata(msg, rtype, rdata_at, rdlen)?;
    Ok((DnsRecord { name, rtype, ttl, data }, rdata_at + rdlen))
}

fn rdata(msg: &[u8], rtype: u16, at: usize, len: usize) -> Result<DnsData, DnsError> {
    Ok(match (rtype, len) {
        (TYPE_A, 4) => array::<4>(msg, at).map_or(DnsData::Other, |a| DnsData::A(a.into())),
        (TYPE_AAAA, 16) => array::<16>(msg, at).map_or(DnsData::Other, |a| DnsData::Aaaa(a.into())),
        (TYPE_CNAME, _) => DnsData::Cname(cname(msg, at, len)?),
        _ => DnsData::Other,
    })
}

/// A CNAME's target, which must end exactly at the end of its record data. Pointers may still
/// reach anywhere earlier in the message.
fn cname(msg: &[u8], at: usize, len: usize) -> Result<String, DnsError> {
    let (name, end) = read_name(msg, at)?;
    if end != at + len {
        return Err(DnsError::RdataLength);
    }
    Ok(name)
}

/// Reads a possibly compressed name at `pos`; returns it and the offset just past it in the
/// original position (not past any pointer target).
pub(crate) fn read_name(msg: &[u8], pos: usize) -> Result<(String, usize), DnsError> {
    let mut name = String::new();
    let mut cur = pos;
    // The lowest offset this name has read from: a pointer must go strictly below it.
    let mut floor = pos;
    let mut end = None;
    let mut wire = 0usize;
    let mut pointers = 0usize;
    loop {
        let len = u8_at(msg, cur).ok_or(DnsError::Truncated("name"))?;
        match len & 0xc0 {
            0x00 if len == 0 => break,
            0x00 => {
                cur = append_label(msg, cur, &mut name, &mut wire)?;
            }
            0xc0 => {
                let target = usize::from(be16(msg, cur).ok_or(DnsError::Truncated("name"))? & 0x3fff);
                pointers += 1;
                if target >= floor || pointers > MAX_POINTERS {
                    return Err(DnsError::PointerLoop);
                }
                end.get_or_insert(cur + 2);
                (cur, floor) = (target, target);
            }
            _ => return Err(DnsError::BadLabel),
        }
    }
    Ok((name, end.unwrap_or(cur + 1)))
}

fn append_label(msg: &[u8], at: usize, name: &mut String, wire: &mut usize) -> Result<usize, DnsError> {
    let mut r = Reader::new(msg.get(at..).ok_or(DnsError::Truncated("name"))?);
    let label = r.vec8().ok_or(DnsError::Truncated("label"))?;
    *wire += label.len() + 1;
    // One octet stays reserved for the root label that ends the name.
    if *wire >= MAX_NAME_WIRE {
        return Err(DnsError::NameTooLong);
    }
    if !name.is_empty() {
        name.push('.');
    }
    for &c in label {
        push_char(name, c);
    }
    Ok(at + 1 + label.len())
}

/// Presentation form: lowercase ASCII, with `.`, `\` and unprintable octets escaped as `\DDD`.
fn push_char(name: &mut String, c: u8) {
    if c.is_ascii_graphic() && c != b'.' && c != b'\\' {
        name.push(char::from(c.to_ascii_lowercase()));
    } else {
        name.push_str(&format!("\\{c:03}"));
    }
}

#[cfg(test)]
mod tests;

/// Kani proofs (`scripts/kani.sh kae-spectra-flow`); compiled only under `cargo kani`.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// Stand-in for `push_char` (its `format!` escape is out of scope for panic freedom): adds
    /// nothing to the name.
    fn push_char_stub(_name: &mut String, _c: u8) {}

    /// `read_name` never panics on any input of up to N = 11 bytes, from any `pos <= len`.
    /// Unwind 14 (a backward compression pointer re-reads labels, so up to 13 iterations).
    /// Stubs: `push_char`. N = 11: the largest that verifies well within the CI cap (about 80 to 110 s
    /// alone; N = 12 took 144 s); longer inputs are covered by `fuzz_dns`.
    #[kani::proof]
    #[kani::unwind(14)]
    #[kani::stub(push_char, push_char_stub)]
    fn read_name_never_panics() {
        const N: usize = 11;
        let bytes: [u8; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= N);
        let pos: usize = kani::any();
        kani::assume(pos <= len);
        let _ = read_name(&bytes[..len], pos);
    }
}

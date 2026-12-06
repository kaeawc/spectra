//! IPv4, IPv6, TCP and UDP decoding of a raw IP packet (what a tun or VPN interface yields).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::bytes::{array, be16, be32, slice, u8_at};

/// IANA protocol number for TCP.
pub const PROTO_TCP: u8 = 6;
/// IANA protocol number for UDP.
pub const PROTO_UDP: u8 = 17;

const IPV6_HOP_BY_HOP: u8 = 0;
const IPV6_ROUTING: u8 = 43;
const IPV6_FRAGMENT: u8 = 44;
const IPV6_AUTH: u8 = 51;
const IPV6_DEST_OPTS: u8 = 60;
/// The most IPv6 extension headers followed before giving up on a packet.
const MAX_EXTENSION_HEADERS: usize = 8;

/// Why a packet, segment or datagram could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// Empty input.
    Empty,
    /// The version nibble is neither 4 nor 6.
    UnknownVersion(u8),
    /// The input ends before the named header does.
    Truncated(&'static str),
    /// A length field is inconsistent with the header or the input (named).
    BadLength(&'static str),
    /// An IPv6 jumbogram (payload length 0), which a tun interface never yields.
    Jumbogram,
    /// More IPv6 extension headers than the decoder follows.
    TooManyExtensionHeaders,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty packet"),
            Self::UnknownVersion(v) => write!(f, "unknown IP version {v}"),
            Self::Truncated(what) => write!(f, "truncated {what}"),
            Self::BadLength(what) => write!(f, "bad {what} length"),
            Self::Jumbogram => f.write_str("IPv6 jumbogram not supported"),
            Self::TooManyExtensionHeaders => write!(f, "more than {MAX_EXTENSION_HEADERS} IPv6 extension headers"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// TCP control flags (the low eight bits of the flags field).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpFlags(pub u8);

impl TcpFlags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;

    pub fn fin(self) -> bool {
        self.0 & Self::FIN != 0
    }
    pub fn syn(self) -> bool {
        self.0 & Self::SYN != 0
    }
    pub fn rst(self) -> bool {
        self.0 & Self::RST != 0
    }
    pub fn ack(self) -> bool {
        self.0 & Self::ACK != 0
    }
}

/// A decoded TCP segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpSegment<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub flags: TcpFlags,
    pub payload: &'a [u8],
}

/// A decoded UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpDatagram<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

/// What an IP packet carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport<'a> {
    Tcp(TcpSegment<'a>),
    Udp(UdpDatagram<'a>),
    /// Another protocol (ICMP, ...), or TCP/UDP whose header could not be decoded.
    Other {
        protocol: u8,
        payload: &'a [u8],
    },
    /// A non-first fragment: counted, not parsed further.
    Fragment {
        protocol: u8,
    },
}

/// A decoded IP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// The IP packet's length from its own header (what flows count as bytes).
    pub ip_len: usize,
    pub transport: Transport<'a>,
}

/// Decodes a raw IPv4 or IPv6 packet. Trailing bytes past the header's length are ignored.
///
/// The whole packet must be present: a pcap record cut short by its snaplen fails with
/// [`DecodeError::Truncated`], so replay captures taken without a snaplen limit (`tcpdump -s 0`).
pub fn decode_ip(bytes: &[u8]) -> Result<Packet<'_>, DecodeError> {
    let first = u8_at(bytes, 0).ok_or(DecodeError::Empty)?;
    match first >> 4 {
        4 => decode_ipv4(bytes),
        6 => decode_ipv6(bytes),
        v => Err(DecodeError::UnknownVersion(v)),
    }
}

fn decode_ipv4(b: &[u8]) -> Result<Packet<'_>, DecodeError> {
    const T: DecodeError = DecodeError::Truncated("IPv4 header");
    let ihl = usize::from(u8_at(b, 0).ok_or(T)? & 0x0f) * 4;
    let total = usize::from(be16(b, 2).ok_or(T)?);
    let header = slice(b, 0, ihl.max(20)).ok_or(T)?;
    if ihl < 20 || total < ihl {
        return Err(DecodeError::BadLength("IPv4 header"));
    }
    let packet = slice(b, 0, total).ok_or(DecodeError::Truncated("IPv4 packet"))?;
    let frag = be16(header, 6).ok_or(T)?;
    let protocol = u8_at(header, 9).ok_or(T)?;
    let src = Ipv4Addr::from(array::<4>(header, 12).ok_or(T)?);
    let dst = Ipv4Addr::from(array::<4>(header, 16).ok_or(T)?);
    let payload = packet.get(ihl..).unwrap_or_default();
    let transport = if frag & 0x1fff != 0 { Transport::Fragment { protocol } } else { transport(protocol, payload) };
    Ok(Packet { src: src.into(), dst: dst.into(), ip_len: total, transport })
}

fn decode_ipv6(b: &[u8]) -> Result<Packet<'_>, DecodeError> {
    const T: DecodeError = DecodeError::Truncated("IPv6 header");
    let payload_len = usize::from(be16(b, 4).ok_or(T)?);
    let next = u8_at(b, 6).ok_or(T)?;
    let src = Ipv6Addr::from(array::<16>(b, 8).ok_or(T)?);
    let dst = Ipv6Addr::from(array::<16>(b, 24).ok_or(T)?);
    if payload_len == 0 && next == IPV6_HOP_BY_HOP {
        return Err(DecodeError::Jumbogram);
    }
    let payload = slice(b, 40, payload_len).ok_or(DecodeError::Truncated("IPv6 packet"))?;
    let transport = ipv6_chain(next, payload)?;
    Ok(Packet { src: src.into(), dst: dst.into(), ip_len: 40 + payload_len, transport })
}

/// Follows the extension-header chain to the upper-layer header.
fn ipv6_chain(mut next: u8, mut rest: &[u8]) -> Result<Transport<'_>, DecodeError> {
    // One pass per extension header, plus the pass that reaches the upper-layer header.
    for _ in 0..=MAX_EXTENSION_HEADERS {
        match next {
            IPV6_HOP_BY_HOP | IPV6_ROUTING | IPV6_DEST_OPTS | IPV6_AUTH => {
                (next, rest) = ipv6_skip(next, rest)?;
            }
            IPV6_FRAGMENT => {
                let (proto, offset, after) = ipv6_fragment(rest)?;
                if offset != 0 {
                    return Ok(Transport::Fragment { protocol: proto });
                }
                (next, rest) = (proto, after);
            }
            protocol => return Ok(transport(protocol, rest)),
        }
    }
    Err(DecodeError::TooManyExtensionHeaders)
}

fn ipv6_skip(kind: u8, b: &[u8]) -> Result<(u8, &[u8]), DecodeError> {
    const T: DecodeError = DecodeError::Truncated("IPv6 extension header");
    let next = u8_at(b, 0).ok_or(T)?;
    let units = usize::from(u8_at(b, 1).ok_or(T)?);
    // AH counts 4-byte units minus 2; the others 8-byte units not counting the first.
    let len = if kind == IPV6_AUTH { (units + 2) * 4 } else { (units + 1) * 8 };
    let rest = b.get(len..).ok_or(T)?;
    Ok((next, rest))
}

fn ipv6_fragment(b: &[u8]) -> Result<(u8, u16, &[u8]), DecodeError> {
    const T: DecodeError = DecodeError::Truncated("IPv6 fragment header");
    let next = u8_at(b, 0).ok_or(T)?;
    let offset = be16(b, 2).ok_or(T)? >> 3;
    let rest = b.get(8..).ok_or(T)?;
    Ok((next, offset, rest))
}

fn transport(protocol: u8, payload: &[u8]) -> Transport<'_> {
    let decoded = match protocol {
        PROTO_TCP => parse_tcp(payload).map(Transport::Tcp),
        PROTO_UDP => parse_udp(payload).map(Transport::Udp),
        _ => return Transport::Other { protocol, payload },
    };
    decoded.unwrap_or(Transport::Other { protocol, payload })
}

/// Decodes a TCP header and returns the segment with its payload.
pub fn parse_tcp(b: &[u8]) -> Result<TcpSegment<'_>, DecodeError> {
    const T: DecodeError = DecodeError::Truncated("TCP header");
    if b.len() < 20 {
        return Err(T);
    }
    let src_port = be16(b, 0).ok_or(T)?;
    let dst_port = be16(b, 2).ok_or(T)?;
    let seq = be32(b, 4).ok_or(T)?;
    let offset = usize::from(u8_at(b, 12).ok_or(T)? >> 4) * 4;
    let flags = TcpFlags(u8_at(b, 13).ok_or(T)?);
    if offset < 20 {
        return Err(DecodeError::BadLength("TCP header"));
    }
    let payload = b.get(offset..).ok_or(T)?;
    Ok(TcpSegment { src_port, dst_port, seq, flags, payload })
}

/// Decodes a UDP header and returns the datagram with its payload. A length field past the
/// input (a first fragment) keeps what is there.
pub fn parse_udp(b: &[u8]) -> Result<UdpDatagram<'_>, DecodeError> {
    const T: DecodeError = DecodeError::Truncated("UDP header");
    let src_port = be16(b, 0).ok_or(T)?;
    let dst_port = be16(b, 2).ok_or(T)?;
    let len = usize::from(be16(b, 4).ok_or(T)?);
    if len < 8 {
        return Err(DecodeError::BadLength("UDP"));
    }
    let end = len.min(b.len());
    let payload = b.get(8..end).ok_or(T)?;
    Ok(UdpDatagram { src_port, dst_port, payload })
}

#[cfg(test)]
mod tests;

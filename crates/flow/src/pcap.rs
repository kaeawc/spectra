//! A classic libpcap file reader over a byte slice (both byte orders, microsecond and
//! nanosecond timestamps), and link-layer stripping down to the IP packet.

use std::fmt;

use crate::bytes::{be16, slice};

const MAGIC_MICROS: u32 = 0xa1b2_c3d4;
const MAGIC_NANOS: u32 = 0xa1b2_3c4d;
const FILE_HEADER: usize = 24;
const RECORD_HEADER: usize = 16;
const LINK_TYPE_MASK: u32 = 0xffff;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88a8;

/// A pcap link type (the file header's `network` field).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkType {
    /// LINKTYPE_NULL (0): a 4-byte address family in the capturing host's byte order.
    Null,
    /// LINKTYPE_ETHERNET (1).
    Ethernet,
    /// LINKTYPE_RAW (101), LINKTYPE_IPV4 (228) or LINKTYPE_IPV6 (229): the IP packet itself.
    Raw,
    /// LINKTYPE_LOOP (108): a 4-byte address family in network byte order.
    Loop,
    Other(u32),
}

impl LinkType {
    pub fn from_code(code: u32) -> Self {
        match code {
            0 => Self::Null,
            1 => Self::Ethernet,
            101 | 228 | 229 => Self::Raw,
            108 => Self::Loop,
            other => Self::Other(other),
        }
    }
}

/// Why a capture or frame could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcapError {
    /// The file does not start with a classic pcap magic number (pcapng is not supported).
    BadMagic,
    /// The input ends inside the named header or record.
    Truncated(&'static str),
    /// A link type this reader does not strip.
    UnsupportedLinkType(u32),
    /// An Ethernet frame that does not carry IPv4 or IPv6.
    NotIp,
}

impl fmt::Display for PcapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic => f.write_str("not a classic pcap file"),
            Self::Truncated(what) => write!(f, "truncated pcap {what}"),
            Self::UnsupportedLinkType(t) => write!(f, "unsupported pcap link type {t}"),
            Self::NotIp => f.write_str("frame does not carry IP"),
        }
    }
}

impl std::error::Error for PcapError {}

/// One captured packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcapRecord<'a> {
    /// Microseconds since the Unix epoch.
    pub ts_micros: u64,
    /// The packet's length on the wire (may exceed `data` when the capture was truncated).
    pub orig_len: u32,
    /// The captured bytes, link-layer header included.
    pub data: &'a [u8],
}

/// Reads records from a classic pcap file held in memory.
#[derive(Debug, Clone)]
pub struct PcapReader<'a> {
    data: &'a [u8],
    pos: usize,
    big_endian: bool,
    nanos: bool,
    link_type: LinkType,
}

impl<'a> PcapReader<'a> {
    /// Reads the file header.
    pub fn new(data: &'a [u8]) -> Result<Self, PcapError> {
        let magic: [u8; 4] = slice(data, 0, 4).and_then(|s| s.try_into().ok()).ok_or(PcapError::Truncated("file header"))?;
        let (big_endian, nanos) = match (u32::from_be_bytes(magic), u32::from_le_bytes(magic)) {
            (MAGIC_MICROS, _) => (true, false),
            (MAGIC_NANOS, _) => (true, true),
            (_, MAGIC_MICROS) => (false, false),
            (_, MAGIC_NANOS) => (false, true),
            _ => return Err(PcapError::BadMagic),
        };
        let mut r = Self { data, pos: FILE_HEADER, big_endian, nanos, link_type: LinkType::Null };
        let code = r.u32_at(20).ok_or(PcapError::Truncated("file header"))?;
        // The low 16 bits are the link type; the bits above carry FCS information.
        r.link_type = LinkType::from_code(code & LINK_TYPE_MASK);
        Ok(r)
    }

    pub fn link_type(&self) -> LinkType {
        self.link_type
    }

    fn u32_at(&self, off: usize) -> Option<u32> {
        let b: [u8; 4] = slice(self.data, off, 4)?.try_into().ok()?;
        Some(if self.big_endian { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
    }

    fn read_record(&mut self) -> Result<PcapRecord<'a>, PcapError> {
        const T: PcapError = PcapError::Truncated("record header");
        let at = self.pos;
        let secs = u64::from(self.u32_at(at).ok_or(T)?);
        let frac = u64::from(self.u32_at(at + 4).ok_or(T)?);
        let incl = self.u32_at(at + 8).ok_or(T)?;
        let orig_len = self.u32_at(at + 12).ok_or(T)?;
        let len = usize::try_from(incl).map_err(|_| PcapError::Truncated("record"))?;
        let data = slice(self.data, at + RECORD_HEADER, len).ok_or(PcapError::Truncated("record"))?;
        self.pos = at + RECORD_HEADER + len;
        let frac_micros = if self.nanos { frac / 1000 } else { frac };
        let ts_micros = secs.saturating_mul(1_000_000).saturating_add(frac_micros);
        Ok(PcapRecord { ts_micros, orig_len, data })
    }
}

impl<'a> Iterator for PcapReader<'a> {
    type Item = Result<PcapRecord<'a>, PcapError>;

    /// The next record; `None` at the end. After an error the reader stops.
    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.data.len() {
            return None;
        }
        let rec = self.read_record();
        if rec.is_err() {
            self.pos = self.data.len();
        }
        Some(rec)
    }
}

/// Strips the link-layer header from a captured frame, leaving the IP packet.
pub fn ip_payload(link: LinkType, frame: &[u8]) -> Result<&[u8], PcapError> {
    match link {
        LinkType::Raw => Ok(frame),
        // The address family's byte order varies with the capturing host; the IP version nibble
        // says the same thing, so the family is skipped rather than decoded.
        LinkType::Null | LinkType::Loop => frame.get(4..).ok_or(PcapError::Truncated("loopback header")),
        LinkType::Ethernet => ethernet_payload(frame),
        LinkType::Other(code) => Err(PcapError::UnsupportedLinkType(code)),
    }
}

fn ethernet_payload(frame: &[u8]) -> Result<&[u8], PcapError> {
    const T: PcapError = PcapError::Truncated("Ethernet header");
    let mut at = 12;
    // At most two VLAN tags (802.1ad QinQ).
    for _ in 0..3 {
        match be16(frame, at).ok_or(T)? {
            ETHERTYPE_IPV4 | ETHERTYPE_IPV6 => return frame.get(at + 2..).ok_or(T),
            ETHERTYPE_VLAN | ETHERTYPE_QINQ => at += 4,
            _ => return Err(PcapError::NotIp),
        }
    }
    Err(PcapError::NotIp)
}

#[cfg(test)]
mod tests;

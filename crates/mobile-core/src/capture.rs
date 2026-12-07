//! The developer tier's packet capture: a ring of raw packets, bounded in bytes, exported as a
//! classic pcap. Packets carry payload, so none of this is compiled into store or direct builds.

use std::collections::VecDeque;

use crate::types::MobileError;

/// LINKTYPE_RAW: each record is an IP packet.
const LINKTYPE_RAW: u32 = 101;
const SNAPLEN: u32 = 65_535;

#[derive(Debug, Default)]
pub(crate) struct Capture {
    max_bytes: u64,
    held: u64,
    packets: VecDeque<(u64, Vec<u8>)>,
}

impl Capture {
    pub(crate) fn new(max_bytes: u64) -> Capture {
        Capture { max_bytes, ..Capture::default() }
    }

    /// Keeps `packet`, dropping the oldest ones past the byte bound. A packet larger than the
    /// whole ring is not kept.
    pub(crate) fn push(&mut self, ts_micros: u64, packet: &[u8]) {
        let len = packet.len() as u64;
        if len == 0 || len > self.max_bytes {
            return;
        }
        self.packets.push_back((ts_micros, packet.to_vec()));
        self.held += len;
        while self.held > self.max_bytes {
            match self.packets.pop_front() {
                Some((_, p)) => self.held -= p.len() as u64,
                None => break,
            }
        }
    }

    /// The ring as a little-endian, microsecond pcap with raw IP records, oldest first. Fails
    /// when a packet's timestamp is past what the format's 32-bit seconds hold (2106).
    pub(crate) fn pcap(&self) -> Result<Vec<u8>, MobileError> {
        let mut out = Vec::with_capacity(24 + self.packets.iter().map(|(_, p)| 16 + p.len()).sum::<usize>());
        out.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&0i32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&SNAPLEN.to_le_bytes());
        out.extend_from_slice(&LINKTYPE_RAW.to_le_bytes());
        for (ts, p) in &self.packets {
            let secs = u32::try_from(ts / 1_000_000)
                .map_err(|_| MobileError::InvalidTimestamp(format!("packet at {ts} µs is past pcap's 32-bit seconds")))?;
            let len = p.len().min(SNAPLEN as usize);
            out.extend_from_slice(&secs.to_le_bytes());
            out.extend_from_slice(&((ts % 1_000_000) as u32).to_le_bytes());
            out.extend_from_slice(&(len as u32).to_le_bytes());
            out.extend_from_slice(&(p.len() as u32).to_le_bytes());
            out.extend_from_slice(&p[..len]);
        }
        Ok(out)
    }
}

//! Raw IP packets to flows, with no I/O.
//!
//! The caller hands over each raw IP packet (what a tun or VPN interface yields, or a pcap
//! record with its link layer stripped) with a timestamp of its choosing; the crate never reads
//! a clock, a file or the network, so it fits inside an iOS network extension.
//!
//! - [`packet`]: IPv4 and IPv6 (hop-by-hop, routing, fragment, destination-options and AH
//!   extension headers), TCP and UDP. Non-first fragments are counted, not parsed.
//! - [`flow`]: a [`FlowTable`] of direction-independent 5-tuple flows with per-direction
//!   packets and bytes, first and last seen, the initiator, TCP flag hints, and a name. It is
//!   bounded ([`FlowConfig`]): a new flow past `max_flows` evicts the one idle longest, and
//!   [`FlowTable::expire`] removes flows idle past a timeout the caller passes.
//! - [`dns`]: questions and answers, with name compression; responses on port 53 (UDP, or TCP
//!   with the whole message in one segment) fill a bounded [`NameCache`] so a flow to an
//!   answered address is named after the name the client asked for.
//! - [`tls`]: the ClientHello's SNI, ALPN and [JA4](tls::ja4) fingerprint. A ClientHello split
//!   across TCP segments or TLS records is reassembled from in-order segments, up to
//!   [`FlowConfig::max_hello_bytes`]. A ClientHello carrying Encrypted Client Hello names the
//!   flow [`FlowName::EchIpOnly`] and keeps the outer SNI apart in [`TlsInfo::outer_sni`].
//! - [`quic`]: QUIC v1 and v2 client Initial packets on UDP flows, decrypted with the keys the
//!   Destination Connection ID gives; their CRYPTO frames, in any order and across several
//!   Initial packets up to [`FlowConfig::max_hello_bytes`], yield the ClientHello for [`tls`]
//!   (JA4 with the `q` prefix). Encrypted Client Hello marks the flow IP-only, as on TCP.
//!   Other packets and versions are skipped, never guessed at.
//! - [`pcap`]: a classic libpcap reader over a byte slice (either byte order, micro- or
//!   nanosecond timestamps; raw IP, Ethernet, null and loop link types).
//!
//! No parser panics on any input: every read is bounds-checked and failures are typed errors.
//!
//! ```
//! use spectra_flow::{FlowName, FlowTable, PcapReader, ip_payload};
//!
//! fn names(capture: &[u8]) -> Result<Vec<FlowName>, spectra_flow::PcapError> {
//!     let reader = PcapReader::new(capture)?;
//!     let link = reader.link_type();
//!     let mut table = FlowTable::default();
//!     let mut finished = Vec::new();
//!     for record in reader {
//!         let record = record?;
//!         // A packet that does not decode is counted in the table's stats and skipped.
//!         if let Ok(ingested) = table.ingest(ip_payload(link, record.data)?, record.ts_micros) {
//!             // A flow evicted to make room for a new one.
//!             finished.extend(ingested.evicted);
//!         }
//!         // Flows idle for 60 s leave the table.
//!         finished.extend(table.expire(record.ts_micros, 60_000_000));
//!     }
//!     finished.extend(table.drain());
//!     Ok(finished.into_iter().map(|f| f.name).collect())
//! }
//! ```

mod bytes;
pub mod dns;
pub mod flow;
pub mod names;
pub mod packet;
pub mod pcap;
pub mod quic;
pub mod tls;

/// The synthetic packet builder the integration tests use, shared with the unit tests.
#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod test_support;

pub use dns::{DnsData, DnsError, DnsMessage, DnsQuestion, DnsRecord, parse_dns, parse_dns_tcp};
pub use flow::{Counters, Endpoint, Flow, FlowConfig, FlowKey, FlowName, FlowTable, Ingested, TableStats, TcpHints, TlsInfo};
pub use names::NameCache;
pub use packet::{DecodeError, Packet, TcpFlags, TcpSegment, Transport, UdpDatagram, decode_ip, parse_tcp, parse_udp};
pub use pcap::{LinkType, PcapError, PcapReader, PcapRecord, ip_payload};
pub use quic::{CryptoFrame, Initial, InitialKeys, QuicError, crypto_frames, decrypt_initial, decrypt_initials};
pub use tls::{ClientHello, Ja4Transport, TlsError, ja4, parse_client_hello, parse_client_hello_record};

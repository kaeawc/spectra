//! Packet-capture plumbing (Go's `internal/netcap`): the classic pcap reader, IPv4/IPv6 TCP and
//! UDP decoding, a bounded metadata-only summary (DNS, TLS ClientHello, HTTP/1.x) of a capture,
//! and the validated `tcpdump` argv the privileged helper runs. Errors carry Go's texts.

mod packet;
mod tcpdump;

use std::collections::HashMap;
use std::net::IpAddr;

use serde::Serialize;
use spectra_base::gojson;

use crate::netproto::{self, DnsMessage, HttpMessage, TlsClientHello};

pub use packet::{FlowPacket, decode_flow_packet};
pub use tcpdump::{DEFAULT_DURATION, DEFAULT_SNAP_LEN, MAX_DURATION, Options, build_tcpdump_args};

/// The link types Spectra recognizes.
pub const LINK_TYPE_NULL: u32 = 0;
pub const LINK_TYPE_ETHERNET: u32 = 1;
pub const LINK_TYPE_RAW: u32 = 101;
pub const LINK_TYPE_LOOP: u32 = 108;
pub const LINK_TYPE_LINUX_SLL: u32 = 113;

/// The protocol events a summary keeps by default.
pub const DEFAULT_SUMMARY_EVENT_LIMIT: i64 = 100;

const PCAP_HEADER_LEN: usize = 24;
const MAX_TCP_REASSEMBLY_BYTES: usize = 256 * 1024;
const TCP_FLAG_SYN: u8 = 0x02;

#[derive(Clone, Copy)]
enum Order {
    Little,
    Big,
}

impl Order {
    fn u16(self, b: &[u8]) -> u16 {
        let a = [b[0], b[1]];
        match self {
            Order::Little => u16::from_le_bytes(a),
            Order::Big => u16::from_be_bytes(a),
        }
    }

    fn u32(self, b: &[u8]) -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        match self {
            Order::Little => u32::from_le_bytes(a),
            Order::Big => u32::from_be_bytes(a),
        }
    }
}

/// A classic pcap stream (not pcapng) over a byte buffer (Go's `PCAPReader`).
pub struct PcapReader<'a> {
    data: &'a [u8],
    pos: usize,
    order: Order,
    pub link_type: u32,
    pub snap_len: u32,
    pub nanosecond: bool,
}

/// One captured packet record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcapPacket<'a> {
    pub timestamp_sec: u32,
    pub timestamp_frac: u32,
    pub captured_len: u32,
    pub original_len: u32,
    pub data: &'a [u8],
}

/// `io.ReadFull`'s error: `EOF` when nothing was left, `unexpected EOF` when part was.
fn short_read(available: usize) -> &'static str {
    if available == 0 { "EOF" } else { "unexpected EOF" }
}

impl<'a> PcapReader<'a> {
    /// Go's `NewPCAPReader`: reads and validates the global header.
    pub fn new(data: &'a [u8]) -> Result<PcapReader<'a>, String> {
        if data.len() < PCAP_HEADER_LEN {
            return Err(format!("read pcap header: {}", short_read(data.len())));
        }
        let (order, nanosecond) = match &data[..4] {
            [0xd4, 0xc3, 0xb2, 0xa1] => (Order::Little, false),
            [0xa1, 0xb2, 0xc3, 0xd4] => (Order::Big, false),
            [0x4d, 0x3c, 0xb2, 0xa1] => (Order::Little, true),
            [0xa1, 0xb2, 0x3c, 0x4d] => (Order::Big, true),
            m => return Err(format!("unsupported pcap magic 0x{}", m.iter().map(|b| format!("{b:02x}")).collect::<String>())),
        };
        let major = order.u16(&data[4..6]);
        if major != 2 {
            return Err(format!("unsupported pcap version {major}.{}", order.u16(&data[6..8])));
        }
        Ok(PcapReader {
            data,
            pos: PCAP_HEADER_LEN,
            order,
            snap_len: order.u32(&data[16..20]),
            link_type: order.u32(&data[20..24]),
            nanosecond,
        })
    }

    /// Go's `Next`: the next packet, `Ok(None)` at a clean end of stream.
    pub fn next_packet(&mut self) -> Result<Option<PcapPacket<'a>>, String> {
        let rest = &self.data[self.pos..];
        if rest.is_empty() {
            return Ok(None);
        }
        if rest.len() < 16 {
            return Err("read packet header: unexpected EOF".into());
        }
        let incl = self.order.u32(&rest[8..12]);
        let orig = self.order.u32(&rest[12..16]);
        if self.snap_len > 0 && incl > self.snap_len {
            return Err(format!("packet length {incl} exceeds snaplen {}", self.snap_len));
        }
        if incl > DEFAULT_SNAP_LEN {
            return Err(format!("packet length {incl} exceeds max supported length {DEFAULT_SNAP_LEN}"));
        }
        let len = incl as usize;
        let body = &rest[16..];
        if body.len() < len {
            return Err(format!("read packet data: {}", short_read(body.len())));
        }
        self.pos += 16 + len;
        Ok(Some(PcapPacket {
            timestamp_sec: self.order.u32(&rest[..4]),
            timestamp_frac: self.order.u32(&rest[4..8]),
            captured_len: incl,
            original_len: orig,
            data: &body[..len],
        }))
    }
}

/// A bounded metadata-only summary of a classic pcap stream.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PcapSummary {
    pub link_type: u32,
    pub packets: i64,
    pub decoded_flows: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub decode_errors: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub dns: Vec<DnsFlowSummary>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub tls: Vec<TlsFlowSummary>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub http: Vec<HttpFlowSummary>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub events_dropped: i64,
}

/// The flow that carried a parsed protocol event.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct FlowSummary {
    pub network_proto: String,
    pub transport_proto: String,
    pub src_addr: String,
    pub src_port: u16,
    pub dst_addr: String,
    pub dst_port: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DnsFlowSummary {
    pub flow: FlowSummary,
    pub message: DnsMessage,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TlsFlowSummary {
    pub flow: FlowSummary,
    pub client_hello: TlsClientHello,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct HttpFlowSummary {
    pub flow: FlowSummary,
    pub message: HttpMessage,
}

/// Go's `SummarizePCAP`: DNS, TLS ClientHello and HTTP/1.x metadata, at most `event_limit`
/// events (the default when not positive). Payload bodies are never kept.
pub fn summarize_pcap(data: &[u8], event_limit: i64) -> Result<PcapSummary, String> {
    let mut reader = PcapReader::new(data)?;
    let limit = if event_limit <= 0 { DEFAULT_SUMMARY_EVENT_LIMIT } else { event_limit };
    let mut summary = PcapSummary { link_type: reader.link_type, ..PcapSummary::default() };
    let mut streams: HashMap<TcpFlowKey, TcpStream> = HashMap::new();
    while let Some(pkt) = reader.next_packet()? {
        summary.packets += 1;
        match decode_flow_packet(reader.link_type, pkt.data) {
            Ok(flow) => {
                summary.decoded_flows += 1;
                summarize_flow(&mut summary, &flow, limit, &mut streams);
            }
            Err(_) => summary.decode_errors += 1,
        }
    }
    Ok(summary)
}

fn summarize_flow(summary: &mut PcapSummary, flow: &FlowPacket<'_>, limit: i64, streams: &mut HashMap<TcpFlowKey, TcpStream>) {
    if flow.payload.is_empty() {
        return;
    }
    if flow.transport_proto == "udp" && (flow.src_port == 53 || flow.dst_port == 53) {
        if let Ok(msg) = netproto::parse_dns_message(flow.payload) {
            push_event(summary, limit, |s| s.dns.push(DnsFlowSummary { flow: flow_summary(flow), message: msg }));
        }
        return;
    }
    if flow.transport_proto != "tcp" {
        return;
    }
    let Some(stream) = add_tcp(streams, flow) else { return };
    if !stream.parsed_tls && is_tls_client_hello(&stream.data) {
        if let Ok(hello) = netproto::parse_tls_client_hello(&stream.data) {
            stream.parsed_tls = true;
            push_event(summary, limit, |s| s.tls.push(TlsFlowSummary { flow: flow_summary(flow), client_hello: hello }));
        }
        return;
    }
    if !stream.parsed_http
        && is_http1(&stream.data)
        && has_header_terminator(&stream.data)
        && let Ok(msg) = netproto::parse_http1_headers(&stream.data)
    {
        stream.parsed_http = true;
        push_event(summary, limit, |s| s.http.push(HttpFlowSummary { flow: flow_summary(flow), message: msg }));
    }
}

/// Go's `summaryHasRoom` and the append, or a dropped event.
fn push_event(summary: &mut PcapSummary, limit: i64, push: impl FnOnce(&mut PcapSummary)) {
    if ((summary.dns.len() + summary.tls.len() + summary.http.len()) as i64) < limit {
        push(summary);
    } else {
        summary.events_dropped += 1;
    }
}

fn is_tls_client_hello(p: &[u8]) -> bool {
    p.len() >= 6 && p[0] == 22 && p[5] == 1
}

fn is_http1(p: &[u8]) -> bool {
    if p.starts_with(b"HTTP/") {
        return true;
    }
    let Some(end) = p.iter().position(|&b| b == b' ').filter(|&i| i > 0) else { return false };
    let method = String::from_utf8_lossy(&p[..end]).to_uppercase();
    matches!(method.as_str(), "CONNECT" | "DELETE" | "GET" | "HEAD" | "OPTIONS" | "PATCH" | "POST" | "PUT" | "TRACE")
}

fn has_header_terminator(p: &[u8]) -> bool {
    p.windows(4).any(|w| w == b"\r\n\r\n") || p.windows(2).any(|w| w == b"\n\n")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct TcpFlowKey {
    src: IpAddr,
    dst: IpAddr,
    src_port: u16,
    dst_port: u16,
}

#[derive(Debug, Default)]
struct TcpStream {
    data: Vec<u8>,
    start_seq: u32,
    next_seq: u32,
    parsed_tls: bool,
    parsed_http: bool,
}

/// Go's `tcpSummaryStreams.add`: in-order reassembly of the stream's first 256 KiB, with
/// segments before the start prepended; `None` for a gap.
fn add_tcp<'s>(streams: &'s mut HashMap<TcpFlowKey, TcpStream>, flow: &FlowPacket<'_>) -> Option<&'s mut TcpStream> {
    let key = TcpFlowKey { src: flow.src_addr, dst: flow.dst_addr, src_port: flow.src_port, dst_port: flow.dst_port };
    let mut data_seq = flow.tcp_seq;
    if flow.tcp_flags & TCP_FLAG_SYN != 0 {
        data_seq = data_seq.wrapping_add(1);
    }
    let stream = streams.entry(key).or_insert_with(|| TcpStream { start_seq: data_seq, next_seq: data_seq, ..TcpStream::default() });
    let mut payload = flow.payload;
    if data_seq < stream.start_seq {
        return prepend(stream, data_seq, payload).then_some(stream);
    }
    if data_seq < stream.next_seq {
        let overlap = stream.next_seq - data_seq;
        if overlap as usize >= payload.len() {
            return Some(stream);
        }
        payload = &payload[overlap as usize..];
    } else if data_seq > stream.next_seq {
        return None;
    }
    if stream.data.len() >= MAX_TCP_REASSEMBLY_BYTES {
        return Some(stream);
    }
    let remaining = MAX_TCP_REASSEMBLY_BYTES - stream.data.len();
    if payload.len() > remaining {
        payload = &payload[..remaining];
    }
    stream.data.extend_from_slice(payload);
    stream.next_seq = stream.next_seq.wrapping_add(payload.len() as u32);
    Some(stream)
}

/// Go's `prependTCPPayload`; false for a segment that ends before the stream starts.
fn prepend(stream: &mut TcpStream, mut data_seq: u32, mut payload: &[u8]) -> bool {
    let end_seq = data_seq.wrapping_add(payload.len() as u32);
    if end_seq < stream.start_seq {
        return false;
    }
    if end_seq > stream.start_seq {
        let overlap = end_seq - stream.start_seq;
        if overlap as usize >= payload.len() {
            return true;
        }
        payload = &payload[..payload.len() - overlap as usize];
    }
    if stream.data.len() >= MAX_TCP_REASSEMBLY_BYTES {
        return true;
    }
    let remaining = MAX_TCP_REASSEMBLY_BYTES - stream.data.len();
    if payload.len() > remaining {
        payload = &payload[payload.len() - remaining..];
        data_seq = stream.start_seq.wrapping_sub(payload.len() as u32);
    }
    let mut next = Vec::with_capacity(payload.len() + stream.data.len());
    next.extend_from_slice(payload);
    next.extend_from_slice(&stream.data);
    stream.data = next;
    stream.start_seq = data_seq;
    true
}

fn flow_summary(flow: &FlowPacket<'_>) -> FlowSummary {
    FlowSummary {
        network_proto: flow.network_proto.to_string(),
        transport_proto: flow.transport_proto.to_string(),
        src_addr: flow.src_addr.to_string(),
        src_port: flow.src_port,
        dst_addr: flow.dst_addr.to_string(),
        dst_port: flow.dst_port,
    }
}

#[cfg(test)]
mod tests;

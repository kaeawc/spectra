//! Link, IP and transport decoding (Go's `netcap/packet.go`): Ethernet, raw IP, BSD loopback and
//! Linux cooked captures carrying IPv4 or IPv6 (with option extension headers) and TCP or UDP.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{LINK_TYPE_ETHERNET, LINK_TYPE_LINUX_SLL, LINK_TYPE_LOOP, LINK_TYPE_NULL, LINK_TYPE_RAW};

const ETHER_TYPE_IPV4: u16 = 0x0800;
const ETHER_TYPE_IPV6: u16 = 0x86dd;
const LOOP_FAMILY_IPV4: u32 = 2;
/// AF_INET6 in DLT_NULL/DLT_LOOP headers: macOS 30, FreeBSD 28, Linux 10.
const LOOP_FAMILIES_IPV6: [u32; 3] = [30, 28, 10];
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;
const IPV6_HEADER_LEN: usize = 40;
const IP_PROTO_IPV6_FRAG: u8 = 44;
const MAX_IPV6_EXT_HEADERS: usize = 8;
const IPV6_EXT_HOP_BY_HOP: u8 = 0;
const IPV6_EXT_ROUTING: u8 = 43;
const IPV6_EXT_DEST_OPTS: u8 = 60;

/// A decoded IPv4/IPv6 TCP/UDP packet and its transport payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowPacket<'a> {
    pub network_proto: &'static str,
    pub transport_proto: &'static str,
    pub src_addr: IpAddr,
    pub dst_addr: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_seq: u32,
    pub tcp_ack: u32,
    pub tcp_flags: u8,
    pub payload: &'a [u8],
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Go's `DecodeFlowPacket`.
pub fn decode_flow_packet(link_type: u32, data: &[u8]) -> Result<FlowPacket<'_>, String> {
    match link_type {
        LINK_TYPE_ETHERNET => {
            if data.len() < 14 {
                return Err("ethernet packet too short".into());
            }
            match be16(data, 12) {
                ETHER_TYPE_IPV4 => decode_ipv4(&data[14..]),
                ETHER_TYPE_IPV6 => decode_ipv6(&data[14..]),
                _ => Err("unsupported ethernet ethertype".into()),
            }
        }
        LINK_TYPE_RAW => decode_raw_ip(data),
        LINK_TYPE_NULL | LINK_TYPE_LOOP => decode_loopback(data),
        LINK_TYPE_LINUX_SLL => {
            if data.len() < 16 {
                return Err("linux sll packet too short".into());
            }
            match be16(data, 14) {
                ETHER_TYPE_IPV4 => decode_ipv4(&data[16..]),
                ETHER_TYPE_IPV6 => decode_ipv6(&data[16..]),
                _ => Err("unsupported linux sll protocol".into()),
            }
        }
        other => Err(format!("unsupported link type {other}")),
    }
}

fn decode_loopback(data: &[u8]) -> Result<FlowPacket<'_>, String> {
    if data.len() < 4 {
        return Err("loopback packet too short".into());
    }
    let be = be32(data, 0);
    let le = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if be == LOOP_FAMILY_IPV4 || le == LOOP_FAMILY_IPV4 {
        return decode_ipv4(&data[4..]);
    }
    if LOOP_FAMILIES_IPV6.contains(&be) || LOOP_FAMILIES_IPV6.contains(&le) {
        return decode_ipv6(&data[4..]);
    }
    Err("unsupported loopback family".into())
}

fn decode_raw_ip(data: &[u8]) -> Result<FlowPacket<'_>, String> {
    let Some(first) = data.first() else { return Err("empty ip packet".into()) };
    match first >> 4 {
        4 => decode_ipv4(data),
        6 => decode_ipv6(data),
        v => Err(format!("unsupported ip version {v}")),
    }
}

fn decode_ipv4(data: &[u8]) -> Result<FlowPacket<'_>, String> {
    if data.len() < 20 {
        return Err("ipv4 packet too short".into());
    }
    let version = data[0] >> 4;
    if version != 4 {
        return Err(format!("unsupported ip version {version}"));
    }
    let ihl = usize::from(data[0] & 0x0f) * 4;
    if ihl < 20 || data.len() < ihl {
        return Err("invalid ipv4 header length".into());
    }
    let total = usize::from(be16(data, 2));
    if total < ihl || total > data.len() {
        return Err("invalid ipv4 total length".into());
    }
    if be16(data, 6) & 0x3fff != 0 {
        return Err("fragmented ipv4 packet unsupported".into());
    }
    let src = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19]));
    let body = &data[ihl..total];
    match data[9] {
        IP_PROTO_TCP => decode_tcp("ipv4", src, dst, body),
        IP_PROTO_UDP => decode_udp("ipv4", src, dst, body),
        p => Err(format!("unsupported ip protocol {p}")),
    }
}

fn decode_ipv6(data: &[u8]) -> Result<FlowPacket<'_>, String> {
    if data.len() < IPV6_HEADER_LEN {
        return Err("ipv6 packet too short".into());
    }
    let version = data[0] >> 4;
    if version != 6 {
        return Err(format!("unsupported ip version {version}"));
    }
    // Payload length bounds the transport; a zero (jumbogram) or truncated capture falls back to
    // the captured length.
    let mut end = IPV6_HEADER_LEN + usize::from(be16(data, 4));
    if end <= IPV6_HEADER_LEN || end > data.len() {
        end = data.len();
    }
    let addr = |at: usize| {
        let mut b = [0u8; 16];
        b.copy_from_slice(&data[at..at + 16]);
        IpAddr::V6(Ipv6Addr::from(b))
    };
    let (src, dst) = (addr(8), addr(24));
    let mut next_header = data[6];
    let mut offset = IPV6_HEADER_LEN;
    for _ in 0..MAX_IPV6_EXT_HEADERS {
        match next_header {
            IP_PROTO_TCP => return decode_tcp("ipv6", src, dst, &data[offset..end]),
            IP_PROTO_UDP => return decode_udp("ipv6", src, dst, &data[offset..end]),
            IPV6_EXT_HOP_BY_HOP | IPV6_EXT_ROUTING | IPV6_EXT_DEST_OPTS => {
                if offset + 2 > end {
                    return Err("truncated ipv6 extension header".into());
                }
                next_header = data[offset];
                offset += (usize::from(data[offset + 1]) + 1) * 8;
                if offset > end {
                    return Err("invalid ipv6 extension header length".into());
                }
            }
            IP_PROTO_IPV6_FRAG => return Err("fragmented ipv6 packet unsupported".into()),
            other => return Err(format!("unsupported ipv6 next header {other}")),
        }
    }
    Err("too many ipv6 extension headers".into())
}

fn decode_tcp<'a>(net: &'static str, src: IpAddr, dst: IpAddr, data: &'a [u8]) -> Result<FlowPacket<'a>, String> {
    if data.len() < 20 {
        return Err("tcp segment too short".into());
    }
    let header_len = usize::from(data[12] >> 4) * 4;
    if header_len < 20 || data.len() < header_len {
        return Err("invalid tcp header length".into());
    }
    Ok(FlowPacket {
        network_proto: net,
        transport_proto: "tcp",
        src_addr: src,
        dst_addr: dst,
        src_port: be16(data, 0),
        dst_port: be16(data, 2),
        tcp_seq: be32(data, 4),
        tcp_ack: be32(data, 8),
        tcp_flags: data[13],
        payload: &data[header_len..],
    })
}

fn decode_udp<'a>(net: &'static str, src: IpAddr, dst: IpAddr, data: &'a [u8]) -> Result<FlowPacket<'a>, String> {
    if data.len() < 8 {
        return Err("udp datagram too short".into());
    }
    let udp_len = usize::from(be16(data, 4));
    if udp_len < 8 || udp_len > data.len() {
        return Err("invalid udp length".into());
    }
    Ok(FlowPacket {
        network_proto: net,
        transport_proto: "udp",
        src_addr: src,
        dst_addr: dst,
        src_port: be16(data, 0),
        dst_port: be16(data, 2),
        tcp_seq: 0,
        tcp_ack: 0,
        tcp_flags: 0,
        payload: &data[8..udp_len],
    })
}

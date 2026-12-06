use super::*;

use crate::test_support as support;

use support::{CLIENT, TLS_SERVER, V6_CLIENT, V6_SERVER};

#[test]
fn ipv4_tcp_decodes_ports_flags_and_payload() {
    let pkt = support::tcp4((CLIENT, 50000), (TLS_SERVER, 443), 7, 0, support::SYN | support::ACK, b"hi");
    let p = decode_ip(&pkt).expect("decode");
    assert_eq!(p.src, IpAddr::from(CLIENT));
    assert_eq!(p.dst, IpAddr::from(TLS_SERVER));
    assert_eq!(p.ip_len, pkt.len());
    let Transport::Tcp(t) = p.transport else { panic!("not tcp: {:?}", p.transport) };
    assert_eq!((t.src_port, t.dst_port, t.seq), (50000, 443, 7));
    assert!(t.flags.syn() && t.flags.ack() && !t.flags.fin() && !t.flags.rst());
    assert_eq!(t.payload, b"hi");
}

#[test]
fn ipv4_trailing_bytes_are_ignored() {
    let mut pkt = support::udp4((CLIENT, 1), (TLS_SERVER, 2), b"abc");
    let len = pkt.len();
    pkt.extend_from_slice(&[0xee; 6]);
    let p = decode_ip(&pkt).expect("decode");
    assert_eq!(p.ip_len, len);
    let Transport::Udp(u) = p.transport else { panic!("not udp") };
    assert_eq!(u.payload, b"abc");
}

#[test]
fn ipv4_non_first_fragment_is_not_parsed() {
    let pkt = support::ipv4(CLIENT, TLS_SERVER, 17, 9, 0x0003, &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(decode_ip(&pkt).expect("decode").transport, Transport::Fragment { protocol: 17 });
}

#[test]
fn ipv6_hop_by_hop_then_udp() {
    let mut rest = vec![17, 0, 1, 4, 0, 0, 0, 0];
    rest.extend_from_slice(&support::udp(V6_CLIENT.into(), V6_SERVER.into(), (1000, 53), b"q"));
    let pkt = support::ipv6(V6_CLIENT, V6_SERVER, 0, &rest);
    let p = decode_ip(&pkt).expect("decode");
    assert_eq!(p.src, IpAddr::from(V6_CLIENT));
    let Transport::Udp(u) = p.transport else { panic!("not udp") };
    assert_eq!((u.src_port, u.dst_port, u.payload), (1000, 53, &b"q"[..]));
}

#[test]
fn ipv6_non_first_fragment_and_ah() {
    let pkt = support::ipv6(V6_CLIENT, V6_SERVER, 44, &[6, 0, 0x00, 0x18, 0, 0, 0, 1, 9, 9]);
    assert_eq!(decode_ip(&pkt).expect("decode").transport, Transport::Fragment { protocol: 6 });
    // AH: payload length 1 means (1 + 2) * 4 = 12 bytes.
    let mut rest = vec![59, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    rest.extend_from_slice(b"x");
    let pkt = support::ipv6(V6_CLIENT, V6_SERVER, 51, &rest);
    assert_eq!(decode_ip(&pkt).expect("decode").transport, Transport::Other { protocol: 59, payload: b"x" });
}

#[test]
fn ipv6_extension_chain_is_bounded() {
    let rest: Vec<u8> = (0..10).flat_map(|_| [60u8, 0, 1, 4, 0, 0, 0, 0]).collect();
    let pkt = support::ipv6(V6_CLIENT, V6_SERVER, 60, &rest);
    assert_eq!(decode_ip(&pkt), Err(DecodeError::TooManyExtensionHeaders));
}

#[test]
fn ipv6_eight_extension_headers_are_followed() {
    let mut rest: Vec<u8> = (0..7).flat_map(|_| [60u8, 0, 1, 4, 0, 0, 0, 0]).collect();
    rest.extend_from_slice(&[59, 0, 1, 4, 0, 0, 0, 0]);
    rest.extend_from_slice(b"x");
    let pkt = support::ipv6(V6_CLIENT, V6_SERVER, 60, &rest);
    assert_eq!(decode_ip(&pkt).expect("decode").transport, Transport::Other { protocol: 59, payload: b"x" });
}

#[test]
fn errors_not_panics() {
    assert_eq!(decode_ip(&[]), Err(DecodeError::Empty));
    assert_eq!(decode_ip(&[0x50]), Err(DecodeError::UnknownVersion(5)));
    assert_eq!(decode_ip(&[0x45, 0, 0, 20]), Err(DecodeError::Truncated("IPv4 header")));
    let mut pkt = support::udp4((CLIENT, 1), (TLS_SERVER, 2), b"abc");
    pkt[0] = 0x44;
    assert_eq!(decode_ip(&pkt), Err(DecodeError::BadLength("IPv4 header")));
    let pkt = support::udp4((CLIENT, 1), (TLS_SERVER, 2), b"abc");
    assert_eq!(decode_ip(&pkt[..pkt.len() - 1]), Err(DecodeError::Truncated("IPv4 packet")));
    let jumbo = support::ipv6(V6_CLIENT, V6_SERVER, 0, &[]);
    assert_eq!(decode_ip(&jumbo), Err(DecodeError::Jumbogram));
    assert_eq!(parse_tcp(&[0; 19]), Err(DecodeError::Truncated("TCP header")));
    let mut bad_offset = [0u8; 20];
    bad_offset[12] = 0x40;
    assert_eq!(parse_tcp(&bad_offset), Err(DecodeError::BadLength("TCP header")));
    assert_eq!(parse_udp(&[0, 1, 0, 2, 0, 7, 0, 0]), Err(DecodeError::BadLength("UDP")));
}

#[test]
fn undecodable_transport_falls_back_to_other() {
    let pkt = support::ipv4(CLIENT, TLS_SERVER, 6, 1, 0, &[1, 2, 3]);
    assert_eq!(decode_ip(&pkt).expect("decode").transport, Transport::Other { protocol: 6, payload: &[1, 2, 3] });
}

#[test]
fn every_prefix_of_a_packet_is_safe() {
    let pkt = support::tcp4((CLIENT, 50000), (TLS_SERVER, 443), 1, 0, support::PSH, &[7; 30]);
    for n in 0..pkt.len() {
        assert!(decode_ip(&pkt[..n]).is_err(), "prefix {n} decoded");
    }
}

use super::*;

use crate::test_support as support;

use std::net::Ipv4Addr;
use support::{ACK, CLIENT, ECH_SERVER, FIN, PSH, RST, SYN, TLS_SERVER};

const SECOND: u64 = 1_000_000;

fn ep(addr: Ipv4Addr, port: u16) -> Endpoint {
    Endpoint { addr: addr.into(), port }
}

#[test]
fn key_is_direction_independent() {
    let a = ep(CLIENT, 1);
    let b = ep(TLS_SERVER, 2);
    assert_eq!(FlowKey::new(6, a, b), FlowKey::new(6, b, a));
    assert_ne!(FlowKey::new(6, a, b), FlowKey::new(17, a, b));
}

#[test]
fn counts_both_directions_and_tcp_hints() {
    let mut t = FlowTable::default();
    let pkts = support::tcp_conversation((CLIENT, 40000), (TLS_SERVER, 80), b"ping", None, b"pong!");
    for (i, p) in pkts.iter().enumerate() {
        t.ingest(p, 100 + i as u64).expect("ingest");
    }
    assert_eq!(t.len(), 1);
    let f = t.flows().next().expect("flow");
    assert_eq!(f.initiator, ep(CLIENT, 40000));
    assert_eq!(f.responder, ep(TLS_SERVER, 80));
    assert_eq!((f.first_seen, f.last_seen), (100, 100 + pkts.len() as u64 - 1));
    assert_eq!(f.from_initiator.packets, 5);
    assert_eq!(f.from_responder.packets, 3);
    assert_eq!(f.from_initiator.bytes, 4 * 40 + 44);
    assert_eq!(f.from_responder.bytes, 2 * 40 + 45);
    assert_eq!(f.tcp, TcpHints { syn: true, syn_ack: true, fin: true, rst: false });
    assert_eq!(f.name, FlowName::Unknown);
}

#[test]
fn syn_ack_first_points_at_the_initiator() {
    let mut t = FlowTable::default();
    t.ingest(&support::tcp4((TLS_SERVER, 443), (CLIENT, 40000), 1, 1, SYN | ACK, &[]), 1).expect("ingest");
    let f = t.flows().next().expect("flow");
    assert_eq!(f.initiator, ep(CLIENT, 40000));
}

#[test]
fn a_later_syn_takes_over_the_direction() {
    let mut t = FlowTable::default();
    // A stray RST from the server, then the client's SYN.
    t.ingest(&support::tcp4((TLS_SERVER, 443), (CLIENT, 40000), 1, 0, RST, &[]), 1).expect("ingest");
    t.ingest(&support::tcp4((CLIENT, 40000), (TLS_SERVER, 443), 9, 0, SYN, &[]), 2).expect("ingest");
    let f = t.flows().next().expect("flow");
    assert_eq!(f.initiator, ep(CLIENT, 40000));
    assert_eq!((f.from_initiator.packets, f.from_responder.packets), (1, 1));
    assert!(f.tcp.rst && f.tcp.syn);
}

#[test]
fn expiry_removes_idle_flows_only() {
    let mut t = FlowTable::default();
    t.ingest(&support::udp4((CLIENT, 1), (TLS_SERVER, 2), b"a"), 0).expect("ingest");
    t.ingest(&support::udp4((CLIENT, 3), (TLS_SERVER, 4), b"b"), 20 * SECOND).expect("ingest");
    assert!(t.expire(25 * SECOND, 30 * SECOND).is_empty());
    let gone = t.expire(30 * SECOND, 30 * SECOND);
    assert_eq!(gone.len(), 1);
    assert_eq!(gone[0].initiator.port, 1);
    assert_eq!(t.len(), 1);
    assert_eq!(t.stats().flows_expired, 1);
    assert_eq!(t.drain().len(), 1);
    assert!(t.is_empty());
}

#[test]
fn max_flows_evicts_the_longest_idle() {
    let mut t = FlowTable::new(FlowConfig { max_flows: 2, ..FlowConfig::default() });
    t.ingest(&support::udp4((CLIENT, 1), (TLS_SERVER, 9), b"a"), 10).expect("ingest");
    t.ingest(&support::udp4((CLIENT, 2), (TLS_SERVER, 9), b"b"), 20).expect("ingest");
    // Flow 1 is touched again, so flow 2 is now the idlest.
    t.ingest(&support::udp4((TLS_SERVER, 9), (CLIENT, 1), b"c"), 30).expect("ingest");
    let out = t.ingest(&support::udp4((CLIENT, 3), (TLS_SERVER, 9), b"d"), 40).expect("ingest");
    let evicted = out.evicted.expect("evicted");
    assert_eq!(evicted.initiator.port, 2);
    assert_eq!(t.len(), 2);
    assert_eq!(t.stats().flows_evicted, 1);
    let mut ports: Vec<u16> = t.flows().map(|f| f.initiator.port).collect();
    ports.sort_unstable();
    assert_eq!(ports, vec![1, 3]);
}

#[test]
fn zero_capacity_holds_nothing() {
    let mut t = FlowTable::new(FlowConfig { max_flows: 0, max_names: 0, max_hello_bytes: 0 });
    let out = t.ingest(&support::udp4((CLIENT, 1), (TLS_SERVER, 9), b"a"), 1).expect("ingest");
    assert!(out.key.is_some() && out.evicted.is_none());
    assert!(t.is_empty());
}

#[test]
fn dns_answer_names_a_later_flow() {
    let mut t = FlowTable::default();
    let answered = Ipv4Addr::new(198, 51, 100, 7);
    let resolver = Ipv4Addr::new(192, 0, 2, 53);
    let answer = support::dns_cname_answer(1, "www.example.com", "cdn.example.net", answered);
    t.ingest(&support::udp4((resolver, 53), (CLIENT, 5353), &answer), 1).expect("ingest");
    assert_eq!(t.names().get(&answered.into()), Some("www.example.com"));
    let out = t.ingest(&support::tcp4((CLIENT, 40000), (answered, 443), 1, 0, SYN, &[]), 2).expect("ingest");
    let f = t.get(&out.key.expect("key")).expect("flow");
    assert_eq!(f.dns_name.as_deref(), Some("www.example.com"));
    assert_eq!(f.name, FlowName::Dns("www.example.com".into()));
    assert_eq!(t.stats().dns_responses, 1);
}

#[test]
fn hello_in_one_segment_names_the_flow() {
    let mut t = FlowTable::default();
    let hello = support::chrome_hello("www.example.com", &["h2"], false);
    let out = t.ingest(&support::tcp4((CLIENT, 40000), (TLS_SERVER, 443), 1, 1, PSH | ACK, &hello), 1).expect("ingest");
    let f = t.get(&out.key.expect("key")).expect("flow");
    let tls = f.tls.as_ref().expect("tls");
    assert_eq!(tls.sni.as_deref(), Some("www.example.com"));
    assert_eq!(tls.alpn, vec!["h2".to_string()]);
    assert_eq!(f.name, FlowName::Sni("www.example.com".into()));
    assert_eq!(t.stats().tls_client_hellos, 1);
}

#[test]
fn hello_reassembly_survives_a_retransmission_and_is_bounded() {
    let hello = support::chrome_hello("www.example.com", &["h2"], false);
    let (a, b) = hello.split_at(100);
    let seg = |seq: u32, data: &[u8]| support::tcp4((CLIENT, 40000), (TLS_SERVER, 443), seq, 1, ACK, data);
    let mut t = FlowTable::default();
    t.ingest(&seg(1, a), 1).expect("ingest");
    t.ingest(&seg(1, a), 2).expect("ingest");
    t.ingest(&seg(101, b), 3).expect("ingest");
    assert!(t.flows().next().expect("flow").tls.is_some());

    let mut small = FlowTable::new(FlowConfig { max_hello_bytes: 64, ..FlowConfig::default() });
    small.ingest(&seg(1, a), 1).expect("ingest");
    small.ingest(&seg(101, b), 2).expect("ingest");
    assert!(small.flows().next().expect("flow").tls.is_none());
    assert_eq!(small.stats().tls_errors, 1);
}

#[test]
fn hello_reassembly_gives_up_after_a_gap() {
    let hello = support::chrome_hello("www.example.com", &["h2"], false);
    let seg = |seq: u32, data: &[u8]| support::tcp4((CLIENT, 40000), (TLS_SERVER, 443), seq, 1, ACK, data);
    let mut t = FlowTable::default();
    t.ingest(&seg(1, &hello[..100]), 0).expect("ingest");
    for i in 0..=u64::from(MAX_REASSEMBLY_MISSES) {
        t.ingest(&seg(5000, b"x"), i + 1).expect("ingest");
    }
    assert_eq!(t.stats().tls_errors, 1);
    assert!(t.flows().next().expect("flow").tls.is_none());
}

#[test]
fn ech_marks_the_flow_ip_only() {
    let mut t = FlowTable::default();
    let hello = support::chrome_hello("public.example.com", &["h2"], true);
    t.ingest(&support::tcp4((CLIENT, 40000), (TLS_SERVER, 443), 1, 1, PSH | ACK, &hello), 1).expect("ingest");
    let f = t.flows().next().expect("flow");
    let tls = f.tls.as_ref().expect("tls");
    assert!(tls.ech);
    assert_eq!(tls.sni, None);
    assert_eq!(tls.outer_sni.as_deref(), Some("public.example.com"));
    assert_eq!(f.name, FlowName::EchIpOnly);
}

#[test]
fn server_bytes_are_not_a_hello() {
    let mut t = FlowTable::default();
    t.ingest(&support::tcp4((CLIENT, 40000), (TLS_SERVER, 443), 1, 0, SYN, &[]), 1).expect("ingest");
    let hello = support::chrome_hello("www.example.com", &["h2"], false);
    t.ingest(&support::tcp4((TLS_SERVER, 443), (CLIENT, 40000), 1, 1, PSH | ACK, &hello), 2).expect("ingest");
    assert!(t.flows().next().expect("flow").tls.is_none());
    t.ingest(&support::tcp4((CLIENT, 40000), (TLS_SERVER, 443), 2, 1, FIN | ACK, &[]), 3).expect("ingest");
}

#[test]
fn decode_errors_and_fragments_are_counted() {
    let mut t = FlowTable::default();
    assert!(t.ingest(&[0x45, 0], 1).is_err());
    let frag = support::ipv4(CLIENT, TLS_SERVER, 17, 1, 0x0010, &[0; 8]);
    assert_eq!(t.ingest(&frag, 2).expect("ingest"), Ingested::default());
    let s = t.stats();
    assert_eq!((s.packets, s.decode_errors, s.fragments), (2, 1, 1));
}

fn client_seg(seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    support::tcp4((CLIENT, 40000), (TLS_SERVER, 443), seq, 1, flags, data)
}

#[test]
fn a_hello_on_a_syn_starts_one_sequence_number_later() {
    let hello = support::chrome_hello("www.example.com", &["h2"], false);
    let mut t = FlowTable::default();
    // TCP Fast Open: the first 100 bytes ride on the SYN at sequence 100.
    t.ingest(&client_seg(100, SYN, &hello[..100]), 1).expect("ingest");
    t.ingest(&client_seg(201, ACK, &hello[100..]), 2).expect("ingest");
    assert_eq!(t.flows().next().expect("flow").name, FlowName::Sni("www.example.com".into()));
}

#[test]
fn a_record_header_split_across_segments_is_buffered() {
    let hello = support::chrome_hello("www.example.com", &["h2"], false);
    let mut t = FlowTable::default();
    t.ingest(&client_seg(1, ACK, &hello[..2]), 1).expect("ingest");
    t.ingest(&client_seg(3, ACK, &hello[2..]), 2).expect("ingest");
    assert_eq!(t.flows().next().expect("flow").name, FlowName::Sni("www.example.com".into()));
    assert_eq!(t.stats().tls_client_hellos, 1);
}

#[test]
fn bytes_that_cannot_start_a_handshake_are_dropped_at_once() {
    let mut t = FlowTable::default();
    t.ingest(&client_seg(1, ACK, &[0x16, 0x02]), 1).expect("ingest");
    t.ingest(&client_seg(3, ACK, b"GET / HTTP/1.1\r\n"), 2).expect("ingest");
    assert!(t.flows().next().expect("flow").tls.is_none());
    assert_eq!(t.stats().tls_errors, 0);
}

/// Re-frames a one-record ClientHello as two handshake records split at `at` bytes of the
/// handshake message.
fn two_records(record: &[u8], at: usize) -> Vec<u8> {
    let (a, b) = record[5..].split_at(at);
    let mut out = Vec::new();
    for part in [a, b] {
        out.extend_from_slice(&[0x16, 0x03, 0x01]);
        out.extend_from_slice(&(part.len() as u16).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

#[test]
fn a_hello_split_across_records_is_reassembled() {
    let stream = two_records(&support::chrome_hello("www.example.com", &["h2"], false), 60);
    // Both records in one segment.
    let mut t = FlowTable::default();
    t.ingest(&client_seg(1, ACK, &stream), 1).expect("ingest");
    assert_eq!(t.flows().next().expect("flow").name, FlowName::Sni("www.example.com".into()));
    // And across segments, cut inside the second record's header.
    let mut t = FlowTable::default();
    t.ingest(&client_seg(1, ACK, &stream[..67]), 1).expect("ingest");
    t.ingest(&client_seg(68, ACK, &stream[67..]), 2).expect("ingest");
    assert_eq!(t.flows().next().expect("flow").name, FlowName::Sni("www.example.com".into()));
    // The byte budget still bounds the stream.
    let mut small = FlowTable::new(FlowConfig { max_hello_bytes: 100, ..FlowConfig::default() });
    small.ingest(&client_seg(1, ACK, &stream[..67]), 1).expect("ingest");
    small.ingest(&client_seg(68, ACK, &stream[67..]), 2).expect("ingest");
    assert!(small.flows().next().expect("flow").tls.is_none());
    assert_eq!(small.stats().tls_errors, 1);
}

#[test]
fn a_late_syn_resets_the_hello_state() {
    let mut t = FlowTable::default();
    // The server's bytes come first, so they are taken for the initiator's and rejected.
    t.ingest(&support::tcp4((TLS_SERVER, 443), (CLIENT, 40000), 1, 1, PSH | ACK, &[0x16, 0x03, 0x03, 0, 1, 2]), 1).expect("ingest");
    t.ingest(&client_seg(9, SYN, &[]), 2).expect("ingest");
    let hello = support::chrome_hello("www.example.com", &["h2"], false);
    t.ingest(&client_seg(10, PSH | ACK, &hello), 3).expect("ingest");
    assert_eq!(t.flows().next().expect("flow").name, FlowName::Sni("www.example.com".into()));
}

#[test]
fn a_late_syn_drops_the_old_responders_dns_name() {
    let mut t = FlowTable::default();
    let resolver = Ipv4Addr::new(192, 0, 2, 53);
    let answer = support::dns_cname_answer(1, "client.example.com", "host.example.net", CLIENT);
    t.ingest(&support::udp4((resolver, 53), (TLS_SERVER, 5353), &answer), 1).expect("ingest");
    // A stray RST from the server makes the client the responder, named from the cache.
    t.ingest(&support::tcp4((TLS_SERVER, 443), (CLIENT, 40000), 1, 0, RST, &[]), 2).expect("ingest");
    t.ingest(&client_seg(9, SYN, &[]), 3).expect("ingest");
    let f = t.flows().find(|f| f.key.protocol == PROTO_TCP).expect("flow");
    assert_eq!(f.responder, ep(TLS_SERVER, 443));
    assert_eq!(f.dns_name, None);
    assert_eq!(f.name, FlowName::Unknown);
}

fn quic_keys(version: u32) -> support::QuicKeys {
    let k = crate::quic::InitialKeys::client(version, &support::QUIC_DCID).expect("keys");
    support::QuicKeys { key: k.key, iv: k.iv, hp: k.hp }
}

/// A client Initial datagram to the server on UDP 443 carrying `data` at `offset` in the
/// crypto stream.
fn quic_datagram(src: Ipv4Addr, dst: Ipv4Addr, version: u32, pn: u32, offset: u64, data: &[u8]) -> Vec<u8> {
    quic_datagram_ports((src, 50000), (dst, 443), version, pn, offset, data)
}

fn quic_datagram_ports(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), version: u32, pn: u32, offset: u64, data: &[u8]) -> Vec<u8> {
    let frames = support::crypto_frame(offset, data);
    support::udp4(src, dst, &support::quic_initial(version, &support::QUIC_DCID, pn, &frames, &quic_keys(version)))
}

fn quic_hello(sni: &str, ech: bool) -> Vec<u8> {
    support::chrome_hello(sni, &["h3"], ech)[5..].to_vec()
}

#[test]
fn a_quic_initial_names_the_flow() {
    for version in [support::QUIC_V1, support::QUIC_V2] {
        let mut t = FlowTable::default();
        t.ingest(&quic_datagram(CLIENT, TLS_SERVER, version, 0, 0, &quic_hello("www.example.com", false)), 1).expect("ingest");
        let f = t.flows().next().expect("flow");
        let tls = f.tls.as_ref().expect("tls");
        assert_eq!(f.name, FlowName::Sni("www.example.com".into()));
        assert_eq!(f.display_name(), Some("www.example.com"));
        assert_eq!(tls.alpn, vec!["h3".to_string()]);
        // The JA4 specification's Chrome example, over QUIC and offering h3.
        assert_eq!(tls.ja4, support::CHROME_JA4.replacen('t', "q", 1).replacen("h2", "h3", 1));
        let s = t.stats();
        assert_eq!((s.quic_client_hellos, s.quic_errors, s.tls_client_hellos), (1, 0, 0));
    }
}

#[test]
fn a_quic_hello_split_across_initials_is_reassembled_and_bounded() {
    let hello = quic_hello("www.example.com", false);
    let (a, b) = hello.split_at(150);
    let mut t = FlowTable::default();
    t.ingest(&quic_datagram(CLIENT, TLS_SERVER, support::QUIC_V1, 0, 150, b), 1).expect("ingest");
    assert!(t.flows().next().expect("flow").tls.is_none());
    // An Initial from the server is not read for the client's hello.
    t.ingest(&quic_datagram_ports((TLS_SERVER, 443), (CLIENT, 50000), support::QUIC_V1, 0, 0, a), 2).expect("ingest");
    assert_eq!(t.flows().count(), 1);
    assert!(t.flows().next().expect("flow").tls.is_none());
    t.ingest(&quic_datagram(CLIENT, TLS_SERVER, support::QUIC_V1, 1, 0, a), 3).expect("ingest");
    assert_eq!(t.flows().count(), 1);
    assert_eq!(t.flows().next().expect("flow").name, FlowName::Sni("www.example.com".into()));

    let mut small = FlowTable::new(FlowConfig { max_hello_bytes: 100, ..FlowConfig::default() });
    small.ingest(&quic_datagram(CLIENT, TLS_SERVER, support::QUIC_V1, 0, 150, b), 1).expect("ingest");
    assert!(small.flows().next().expect("flow").tls.is_none());
    assert_eq!(small.stats().quic_errors, 1);
}

#[test]
fn quic_ech_is_ip_only_and_shows_the_dns_name_else_the_outer_sni() {
    let hello = quic_hello("public.example.com", true);
    let mut t = FlowTable::default();
    t.ingest(&quic_datagram(CLIENT, ECH_SERVER, support::QUIC_V1, 0, 0, &hello), 1).expect("ingest");
    let f = t.flows().next().expect("flow");
    let tls = f.tls.as_ref().expect("tls");
    assert!(tls.ech && tls.sni.is_none());
    assert_eq!(tls.outer_sni.as_deref(), Some("public.example.com"));
    assert_eq!(f.name, FlowName::EchIpOnly);
    assert_eq!(f.display_name(), Some("public.example.com"));

    let mut t = FlowTable::default();
    let answer = support::dns_cname_answer(1, "private.example.com", "cdn.example.net", ECH_SERVER);
    t.ingest(&support::udp4((support::RESOLVER, 53), (CLIENT, 5353), &answer), 1).expect("ingest");
    t.ingest(&quic_datagram(CLIENT, ECH_SERVER, support::QUIC_V1, 0, 0, &hello), 2).expect("ingest");
    let f = t.flows().find(|f| f.responder.port == 443).expect("flow");
    assert_eq!(f.name, FlowName::EchIpOnly);
    assert_eq!(f.display_name(), Some("private.example.com"));
}

#[test]
fn tcp_ech_shows_the_dns_name_else_the_outer_sni() {
    let hello = support::chrome_hello("public.example.com", &["h2"], true);
    let seg = support::tcp4((CLIENT, 40000), (ECH_SERVER, 443), 1, 1, PSH | ACK, &hello);
    let mut t = FlowTable::default();
    t.ingest(&seg, 1).expect("ingest");
    assert_eq!(t.flows().next().expect("flow").display_name(), Some("public.example.com"));

    let mut t = FlowTable::default();
    let answer = support::dns_cname_answer(1, "private.example.com", "cdn.example.net", ECH_SERVER);
    t.ingest(&support::udp4((support::RESOLVER, 53), (CLIENT, 5353), &answer), 1).expect("ingest");
    t.ingest(&seg, 2).expect("ingest");
    let f = t.flows().find(|f| f.key.protocol == PROTO_TCP).expect("flow");
    assert_eq!(f.name, FlowName::EchIpOnly);
    assert_eq!(f.display_name(), Some("private.example.com"));
}

#[test]
fn a_runt_long_header_neither_counts_nor_stops_the_quic_hello() {
    let mut t = FlowTable::default();
    t.ingest(&support::udp4((CLIENT, 50000), (TLS_SERVER, 443), &[0xc0]), 1).expect("ingest");
    t.ingest(&quic_datagram(CLIENT, TLS_SERVER, support::QUIC_V1, 0, 0, &quic_hello("www.example.com", false)), 2).expect("ingest");
    assert_eq!(t.flows().next().expect("flow").name, FlowName::Sni("www.example.com".into()));
    assert_eq!((t.stats().quic_client_hellos, t.stats().quic_errors), (1, 0));

    // Truncated after a supported version, it is a broken Initial.
    let mut t = FlowTable::default();
    t.ingest(&support::udp4((CLIENT, 50000), (TLS_SERVER, 443), &[0xc0, 0, 0, 0, 1]), 1).expect("ingest");
    assert_eq!(t.stats().quic_errors, 1);
}

#[test]
fn udp_that_is_not_a_quic_initial_names_nothing() {
    let mut payloads: Vec<Vec<u8>> = vec![
        b"\x40short header".to_vec(),
        vec![0xc0, 0, 0, 0, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0],
        vec![0xc0, 0xff, 0, 0, 29, 0],
        vec![0xc0, 0, 0, 0, 1],
        vec![0xff; 1200],
    ];
    let good = quic_datagram(CLIENT, TLS_SERVER, support::QUIC_V1, 0, 0, &quic_hello("www.example.com", false));
    // The UDP payload starts after the 20-byte IPv4 and 8-byte UDP headers.
    let initial = good[28..].to_vec();
    payloads.extend((0..initial.len()).step_by(37).map(|n| initial[..n].to_vec()));
    for (i, p) in payloads.iter().enumerate() {
        let mut t = FlowTable::default();
        t.ingest(&support::udp4((CLIENT, 50000), (TLS_SERVER, 443), p), i as u64).expect("ingest");
        let f = t.flows().next().expect("flow");
        assert!(f.tls.is_none() && f.name == FlowName::Unknown && f.display_name().is_none(), "payload {i}");
        assert_eq!(t.stats().quic_client_hellos, 0);
    }
}

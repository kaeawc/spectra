//! Replays the committed synthetic captures under `testdata/` through the pcap reader and a
//! flow table, as a caller would.

mod support;

use std::net::IpAddr;

use spectra_flow::{
    Endpoint, Flow, FlowConfig, FlowName, FlowTable, LinkType, PcapReader, TcpHints, Transport, decode_ip, ip_payload,
    parse_client_hello_record,
};

const TLS_TCP: &[u8] = include_bytes!("../testdata/tls_tcp_le.pcap");
const DNS_ETHERNET: &[u8] = include_bytes!("../testdata/dns_ethernet_be.pcap");
const IPV6_EXT: &[u8] = include_bytes!("../testdata/ipv6_ext_null_le.pcap");
const ECH_LOOP: &[u8] = include_bytes!("../testdata/ech_loop_be.pcap");

/// Every IP packet of a capture, with its timestamp.
fn packets(capture: &[u8]) -> (LinkType, Vec<(u64, &[u8])>) {
    let reader = PcapReader::new(capture).expect("pcap header");
    let link = reader.link_type();
    let out = reader.map(|r| r.expect("record")).map(|r| (r.ts_micros, ip_payload(link, r.data).expect("link layer"))).collect();
    (link, out)
}

fn replay(capture: &[u8]) -> (FlowTable, Vec<Flow>) {
    let mut table = FlowTable::default();
    for (ts, pkt) in packets(capture).1 {
        table.ingest(pkt, ts).expect("ingest");
    }
    let flows = table.clone().drain();
    (table, flows)
}

fn ep(addr: impl Into<IpAddr>, port: u16) -> Endpoint {
    Endpoint { addr: addr.into(), port }
}

#[test]
fn tls_handshake_with_split_client_hello() {
    let (link, pkts) = packets(TLS_TCP);
    assert_eq!(link, LinkType::Raw);
    assert_eq!(pkts.len(), 9);
    let (table, flows) = replay(TLS_TCP);
    assert_eq!(flows.len(), 1);
    let f = &flows[0];
    assert_eq!(f.initiator, ep(support::CLIENT, 50000));
    assert_eq!(f.responder, ep(support::TLS_SERVER, 443));
    assert_eq!((f.first_seen, f.last_seen), (support::T0, support::T0 + 8_000));
    assert_eq!((f.from_initiator.packets, f.from_responder.packets), (6, 3));
    assert_eq!(f.tcp, TcpHints { syn: true, syn_ack: true, fin: true, rst: false });
    let tls = f.tls.as_ref().expect("tls");
    assert_eq!(tls.sni.as_deref(), Some("www.example.com"));
    assert_eq!(tls.alpn, vec!["h2".to_string(), "http/1.1".to_string()]);
    assert_eq!(tls.ja4, support::CHROME_JA4);
    assert!(!tls.ech && tls.outer_sni.is_none());
    assert_eq!(f.name, FlowName::Sni("www.example.com".into()));
    assert_eq!(table.stats().tls_client_hellos, 1);
}

#[test]
fn dns_answer_names_the_flow_to_the_answered_address() {
    let (link, _) = packets(DNS_ETHERNET);
    assert_eq!(link, LinkType::Ethernet);
    let (table, flows) = replay(DNS_ETHERNET);
    assert_eq!(flows.len(), 2);
    assert_eq!(table.names().get(&support::ANSWERED.into()), Some("www.example.com"));
    let dns = &flows[0];
    assert_eq!(dns.key.protocol, 17);
    assert_eq!(dns.responder, ep(support::RESOLVER, 53));
    let http = &flows[1];
    assert_eq!(http.responder, ep(support::ANSWERED, 80));
    assert_eq!(http.dns_name.as_deref(), Some("www.example.com"));
    assert_eq!(http.name, FlowName::Dns("www.example.com".into()));
    assert!(http.tls.is_none());
    // Nanosecond timestamps come back as microseconds.
    assert_eq!(dns.first_seen, support::T0);
    assert_eq!(dns.last_seen, support::T0 + 2_000);
}

#[test]
fn ipv6_extension_headers_and_fragments() {
    let (link, pkts) = packets(IPV6_EXT);
    assert_eq!(link, LinkType::Null);
    let Transport::Udp(u) = decode_ip(pkts[0].1).expect("decode").transport else { panic!("hop-by-hop + dest-opts -> UDP") };
    assert_eq!(u.payload, b"hello over ipv6");
    assert!(matches!(decode_ip(pkts[1].1).expect("decode").transport, Transport::Udp(_)), "first fragment is parsed");
    assert_eq!(decode_ip(pkts[2].1).expect("decode").transport, Transport::Fragment { protocol: 17 });
    let Transport::Tcp(t) = decode_ip(pkts[3].1).expect("decode").transport else { panic!("routing -> TCP") };
    assert!(t.flags.syn());

    let (table, flows) = replay(IPV6_EXT);
    assert_eq!(flows.len(), 3);
    assert_eq!(table.stats().fragments, 1);
    assert!(flows.iter().all(|f| f.initiator.addr == IpAddr::from(support::V6_CLIENT)));
    assert_eq!(flows[2].initiator.port, 40002);
    assert!(flows[2].tcp.syn);
}

#[test]
fn encrypted_client_hello_is_ip_only() {
    let (link, _) = packets(ECH_LOOP);
    assert_eq!(link, LinkType::Loop);
    let (_, flows) = replay(ECH_LOOP);
    assert_eq!(flows.len(), 1);
    let f = &flows[0];
    let tls = f.tls.as_ref().expect("tls");
    assert!(tls.ech);
    assert_eq!(tls.sni, None);
    assert_eq!(tls.outer_sni.as_deref(), Some("public.example.com"));
    assert_eq!(f.name, FlowName::EchIpOnly);
}

#[test]
fn every_truncation_of_every_fixture_packet_is_an_error_not_a_panic() {
    for capture in [TLS_TCP, DNS_ETHERNET, IPV6_EXT, ECH_LOOP] {
        for (_, pkt) in packets(capture).1 {
            for n in 0..pkt.len() {
                assert!(decode_ip(&pkt[..n]).is_err());
            }
        }
        for n in 0..capture.len() {
            if let Ok(reader) = PcapReader::new(&capture[..n]) {
                for record in reader.flatten() {
                    let _ = ip_payload(LinkType::Ethernet, record.data);
                }
            }
        }
    }
    let hello = support::chrome_hello("www.example.com", &["h2"], true);
    for n in 0..hello.len() {
        assert!(parse_client_hello_record(&hello[..n]).is_err());
    }
}

/// A fixed pseudo-random stream (xorshift), so garbage inputs are reproducible.
fn garbage(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

#[test]
fn garbage_is_rejected_or_tolerated_without_panicking() {
    let mut table = FlowTable::default();
    for seed in 0..2_000u64 {
        let mut g = garbage(seed, (seed % 120) as usize);
        // Half the inputs claim to be IPv4 or IPv6 so they get past the version check.
        if let Some(b) = g.first_mut() {
            *b = if seed % 2 == 0 { 0x45 } else { 0x60 };
        }
        let _ = table.ingest(&g, seed);
        let _ = spectra_flow::parse_dns(&g);
        let _ = spectra_flow::parse_client_hello(&g);
        let _ = PcapReader::new(&g).map(|r| r.count());
    }
    assert_eq!(table.stats().packets, 2_000);
}

/// The crate documentation's example (doctests are off workspace-wide).
fn names(capture: &[u8]) -> Result<Vec<FlowName>, spectra_flow::PcapError> {
    let reader = PcapReader::new(capture)?;
    let link = reader.link_type();
    let mut table = FlowTable::default();
    let mut finished = Vec::new();
    for record in reader {
        let record = record?;
        // A packet that does not decode is counted in the table's stats and skipped.
        if let Ok(ingested) = table.ingest(ip_payload(link, record.data)?, record.ts_micros) {
            // A flow evicted to make room for a new one.
            finished.extend(ingested.evicted);
        }
        // Flows idle for 60 s leave the table.
        finished.extend(table.expire(record.ts_micros, 60_000_000));
    }
    finished.extend(table.drain());
    Ok(finished.into_iter().map(|f| f.name).collect())
}

#[test]
fn crate_doc_example() {
    assert_eq!(names(DNS_ETHERNET).expect("names"), vec![FlowName::Unknown, FlowName::Dns("www.example.com".into())]);
}

/// One flow more than the default table holds, all within a second: the evicted flow is still
/// in the example's result.
#[test]
fn crate_doc_example_keeps_evicted_flows() {
    let flows = FlowConfig::default().max_flows + 1;
    let mut p = support::Pcap::new(false, false, 101);
    for i in 0..flows {
        let port = 1024 + i as u16;
        p.record(i as u64, &support::udp4((support::CLIENT, port), (support::TLS_SERVER, 9), b"x"));
    }
    assert_eq!(names(&p.finish()).expect("names").len(), flows);
}

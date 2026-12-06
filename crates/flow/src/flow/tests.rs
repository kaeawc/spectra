use super::*;

use crate::test_support as support;

use std::net::Ipv4Addr;
use support::{ACK, CLIENT, FIN, PSH, RST, SYN, TLS_SERVER};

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

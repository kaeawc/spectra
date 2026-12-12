//! flow table: packet and byte counts are conserved, the table stays bounded and evicts the
//! idlest flow, expiry matches a plain filter, and a ClientHello split across segments names
//! the flow as the unsplit one does.

mod support;

use std::net::Ipv4Addr;

use spectra_flow::{Endpoint, Flow, FlowConfig, FlowKey, FlowTable, decode_ip};
use tear_pbt::prelude::*;

#[derive(Clone, Debug)]
struct Op {
    a: u8,
    b: u8,
    ports: (u8, u8),
    tcp: bool,
    len: usize,
    flags: u8,
    dt: u64,
    /// Bytes to cut off the packet's end (0 for a whole packet).
    cut: usize,
}

fn op() -> Gen<Op> {
    let hosts = gens::tuple((gens::u8_range(0..=3), gens::u8_range(0..=3), gens::u8_range(0..=2), gens::u8_range(0..=2)));
    let rest = gens::tuple((
        gens::bool(),
        gens::usize_range(0..=12),
        gens::constant_from([0x02u8, 0x12, 0x10, 0x18, 0x11, 0x04]),
        gens::u64_range(0..=5),
        gens::frequency([(6, gens::constant(0usize)), (1, gens::usize_range(1..=30))]),
    ));
    gens::tuple((hosts, rest)).map(|((a, b, pa, pb), (tcp, len, flags, dt, cut))| Op { a, b, ports: (pa, pb), tcp, len, flags, dt, cut })
}

fn host(i: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, 10 + i)
}

impl Op {
    fn packet(&self) -> Vec<u8> {
        let (src, dst) = ((host(self.a), 40_000 + u16::from(self.ports.0)), (host(self.b), 443 + u16::from(self.ports.1)));
        let body = vec![0xab; self.len];
        let mut p = if self.tcp { support::tcp4(src, dst, 1, 1, self.flags, &body) } else { support::udp4(src, dst, &body) };
        p.truncate(p.len().saturating_sub(self.cut));
        p
    }
}

fn ops() -> Gen<Vec<Op>> {
    gens::vec(op(), 0..=16)
}

fn config(max_flows: usize) -> FlowConfig {
    FlowConfig { max_flows, max_names: 8, max_hello_bytes: 512 }
}

#[tear_pbt::test]
fn packets_and_bytes_are_conserved_across_the_table() {
    property(ops(), |cx, ops| {
        let mut table = FlowTable::new(config(1000));
        let (mut now, mut accounted, mut bytes, mut errors) = (0u64, 0u64, 0u64, 0u64);
        for o in &ops {
            now += o.dt;
            let packet = o.packet();
            match decode_ip(&packet) {
                Ok(p) => {
                    accounted += 1;
                    bytes += p.ip_len as u64;
                }
                Err(_) => errors += 1,
            }
            prop_assert_eq!(table.ingest(&packet, now).is_ok(), decode_ip(&packet).is_ok());
        }
        cx.collect(if errors > 0 { "with-errors" } else { "clean" });
        let stats = table.stats();
        prop_assert_eq!((stats.packets, stats.decode_errors), (ops.len() as u64, errors));
        let flows = table.drain();
        prop_assert_eq!(stats.flows_created, flows.len() as u64);
        let total = |f: &Flow| f.from_initiator.packets + f.from_responder.packets;
        let sum_bytes = |f: &Flow| f.from_initiator.bytes + f.from_responder.bytes;
        prop_assert_eq!(flows.iter().map(total).sum::<u64>(), accounted);
        prop_assert_eq!(flows.iter().map(sum_bytes).sum::<u64>(), bytes);
        for f in &flows {
            prop_assert!(f.first_seen <= f.last_seen);
            prop_assert_eq!(f.key, FlowKey::new(f.key.protocol, f.initiator, f.responder));
        }
        prop_assert!(flows.windows(2).all(|w| (w[0].first_seen, w[0].key) <= (w[1].first_seen, w[1].key)), "drain order");
        prop_assert!(table.is_empty());
    })
    .check();
}

#[tear_pbt::test]
fn a_small_table_stays_bounded_and_evicts_the_idlest_flow() {
    property((gens::usize_range(0..=3), ops()), |cx, (max, ops)| {
        let mut table = FlowTable::new(config(max));
        let mut now = 0;
        let mut evictions = 0u64;
        for o in &ops {
            now += o.dt;
            let before: Vec<Flow> = table.flows().cloned().collect();
            let idlest = before.iter().min_by_key(|f| (f.last_seen, f.first_seen, f.key)).map(|f| f.key);
            let Ok(done) = table.ingest(&o.packet(), now) else { continue };
            prop_assert!(table.len() <= max, "{} flows past {max}", table.len());
            if let Some(gone) = done.evicted {
                cx.collect("evicted");
                evictions += 1;
                prop_assert_eq!(Some(gone.key), idlest);
                prop_assert!(table.get(&gone.key).is_none() || done.key == Some(gone.key));
            }
        }
        let s = table.stats();
        prop_assert_eq!(s.flows_evicted, evictions);
        prop_assert_eq!(s.flows_created, table.len() as u64 + s.flows_evicted);
    })
    .check();
}

#[tear_pbt::test]
fn expire_removes_exactly_the_idle_flows() {
    property((ops(), gens::u64_range(0..=30), gens::u64_range(0..=20)), |cx, (ops, extra, idle)| {
        let mut table = FlowTable::new(config(1000));
        let mut now = 0;
        for o in &ops {
            now += o.dt;
            let _ = table.ingest(&o.packet(), now);
        }
        let at = now + extra;
        let mut want: Vec<Flow> = table.flows().filter(|f| at - f.last_seen >= idle).cloned().collect();
        want.sort_by_key(|f| (f.first_seen, f.key));
        let kept = table.len() - want.len();
        let got = table.expire(at, idle);
        cx.collect(if got.is_empty() { "none" } else { "some" });
        prop_assert_eq!(got, want);
        prop_assert_eq!(table.len(), kept);
        prop_assert_eq!(table.stats().flows_expired, (table.stats().flows_created - kept as u64));
        if idle == 0 {
            prop_assert!(table.is_empty());
        }
        prop_assert!(table.flows().all(|f| at - f.last_seen < idle));
    })
    .check();
}

#[tear_pbt::test]
fn both_directions_of_a_conversation_share_one_flow() {
    property((gens::u8_range(0..=3), gens::u8_range(4..=7), gens::bool(), gens::usize_range(0..=8)), |_cx, (a, b, tcp, len)| {
        let mk = |s: (u8, u16), d: (u8, u16)| {
            let (s, d) = ((host(s.0), s.1), (host(d.0), d.1));
            if tcp { support::tcp4(s, d, 1, 1, 0x10, &vec![1; len]) } else { support::udp4(s, d, &vec![1; len]) }
        };
        let mut table = FlowTable::new(config(10));
        let k1 = table.ingest(&mk((a, 1000), (b, 2000)), 1).expect("ok").key;
        let k2 = table.ingest(&mk((b, 2000), (a, 1000)), 2).expect("ok").key;
        prop_assert_eq!(k1, k2);
        prop_assert_eq!(table.len(), 1);
        let f = table.flows().next().expect("one flow");
        prop_assert_eq!((f.from_initiator.packets, f.from_responder.packets), (1, 1));
        prop_assert_eq!(f.initiator, Endpoint { addr: host(a).into(), port: 1000 });
        let e = |i: u8, p: u16| Endpoint { addr: host(i).into(), port: p };
        prop_assert_eq!(FlowKey::new(6, e(a, 1), e(b, 2)), FlowKey::new(6, e(b, 2), e(a, 1)));
    })
    .check();
}

#[tear_pbt::test]
fn a_hello_split_across_segments_names_the_flow_as_unsplit() {
    let sni = gens::string_of(gens::char_range('a'..='z'), 1..=12);
    property((sni, gens::usize_range(0..=400), gens::bool()), |cx, (sni, split, dup)| {
        let hello = support::chrome_hello(&format!("{sni}.example"), &["h2"], false);
        let run = |split: Option<usize>, dup: bool| {
            let mut packets = support::tcp_conversation((support::CLIENT, 50000), (support::TLS_SERVER, 443), &hello, split, &[]);
            if dup {
                // A retransmission of the first data segment.
                packets.insert(4, packets[3].clone());
            }
            let mut table = FlowTable::new(config(8));
            for (i, p) in packets.iter().enumerate() {
                table.ingest(p, i as u64).expect("ingest");
            }
            let flows = table.drain();
            (flows[0].tls.clone(), flows[0].name.clone(), table.stats().tls_client_hellos, table.stats().tls_errors)
        };
        let whole = run(None, false);
        let at = split % (hello.len() + 1);
        cx.collect(if at == 0 || at == hello.len() { "edge" } else { "inside" });
        prop_assert_eq!(whole.2, 1);
        prop_assert_eq!(run(Some(at), dup), whole);
    })
    .check();
}

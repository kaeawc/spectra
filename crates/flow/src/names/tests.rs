use super::*;

use std::net::Ipv4Addr;

use crate::dns::{DnsQuestion, TYPE_A, TYPE_CNAME};

fn rr(name: &str, data: DnsData) -> DnsRecord {
    let rtype = if matches!(data, DnsData::Cname(_)) { TYPE_CNAME } else { TYPE_A };
    DnsRecord { name: name.into(), rtype, ttl: 60, data }
}

fn a(last: u8) -> DnsData {
    DnsData::A(Ipv4Addr::new(192, 0, 2, last))
}

fn response(asked: &str, answers: Vec<DnsRecord>) -> DnsMessage {
    DnsMessage { id: 1, is_response: true, rcode: 0, questions: vec![DnsQuestion { name: asked.into(), qtype: TYPE_A }], answers }
}

fn name_of(cache: &NameCache, last: u8) -> Option<&str> {
    cache.get(&IpAddr::from(Ipv4Addr::new(192, 0, 2, last)))
}

#[test]
fn only_the_question_and_its_cname_chain_are_recorded() {
    let mut cache = NameCache::new(16);
    // Out of order: the A for the chain's end comes before the CNAMEs that reach it.
    let msg = response(
        "www.example.com",
        vec![
            rr("edge.example.net", a(1)),
            rr("cdn.example.net", DnsData::Cname("edge.example.net".into())),
            rr("www.example.com", DnsData::Cname("cdn.example.net".into())),
            rr("www.example.com", a(2)),
            rr("api.example.com", a(3)),
        ],
    );
    assert_eq!(cache.record(&msg), 2);
    assert_eq!(name_of(&cache, 1), Some("www.example.com"));
    assert_eq!(name_of(&cache, 2), Some("www.example.com"));
    assert_eq!(name_of(&cache, 3), None);
}

#[test]
fn zone_transfer_records_for_other_names_are_skipped() {
    let mut cache = NameCache::new(16);
    let msg = response("example.com", vec![rr("www.example.com", a(1)), rr("api.example.com", a(2))]);
    assert_eq!(cache.record(&msg), 0);
    assert!(cache.is_empty());
}

#[test]
fn a_cname_loop_terminates() {
    let mut cache = NameCache::new(16);
    let msg = response(
        "a.example",
        vec![
            rr("a.example", DnsData::Cname("b.example".into())),
            rr("b.example", DnsData::Cname("a.example".into())),
            rr("b.example", a(1)),
        ],
    );
    assert_eq!(cache.record(&msg), 1);
}

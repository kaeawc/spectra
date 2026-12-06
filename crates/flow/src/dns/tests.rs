use super::*;

use crate::test_support as support;

#[test]
fn query_parses() {
    let m = parse_dns(&support::dns_query(7, "WWW.Example.com")).expect("parse");
    assert_eq!(m.id, 7);
    assert!(!m.is_response);
    assert_eq!(m.questions, vec![DnsQuestion { name: "www.example.com".into(), qtype: TYPE_A }]);
    assert!(m.answers.is_empty());
}

#[test]
fn compressed_cname_answer_parses() {
    let addr = Ipv4Addr::new(198, 51, 100, 7);
    let m = parse_dns(&support::dns_cname_answer(9, "www.example.com", "cdn.example.net", addr)).expect("parse");
    assert!(m.is_response);
    assert_eq!(m.rcode, 0);
    assert_eq!(m.answers.len(), 2);
    assert_eq!(m.answers[0].name, "www.example.com");
    assert_eq!(m.answers[0].data, DnsData::Cname("cdn.example.net".into()));
    assert_eq!(m.answers[0].ttl, 3600);
    assert_eq!(m.answers[1].name, "cdn.example.net");
    assert_eq!(m.answers[1].data, DnsData::A(addr));
}

#[test]
fn tcp_framing() {
    let q = support::dns_query(1, "example.com");
    let mut framed = (q.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&q);
    assert_eq!(parse_dns_tcp(&framed).expect("parse").questions[0].name, "example.com");
    assert_eq!(parse_dns_tcp(&framed[..framed.len() - 1]), Err(DnsError::Truncated("TCP message")));
}

fn header(qd: u16) -> Vec<u8> {
    let mut m = vec![0, 1, 0x81, 0x80];
    m.extend_from_slice(&qd.to_be_bytes());
    m.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    m
}

#[test]
fn pointer_loops_are_rejected() {
    // A pointer to itself.
    let mut m = header(1);
    m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
    assert_eq!(parse_dns(&m), Err(DnsError::PointerLoop));
    // Two pointers to each other: the second points forward.
    let mut m = header(1);
    m.extend_from_slice(&[1, b'a', 0xc0, 16, 0xc0, 12, 0, 1, 0, 1]);
    assert_eq!(parse_dns(&m), Err(DnsError::PointerLoop));
}

#[test]
fn long_names_and_bad_labels_are_rejected() {
    let mut m = header(1);
    for _ in 0..5 {
        m.push(63);
        m.extend_from_slice(&[b'a'; 63]);
    }
    m.push(0);
    assert_eq!(parse_dns(&m), Err(DnsError::NameTooLong));
    let mut m = header(1);
    m.extend_from_slice(&[0x41, 0]);
    assert_eq!(parse_dns(&m), Err(DnsError::BadLabel));
}

#[test]
fn escapes_unprintable_label_bytes() {
    let mut m = header(1);
    m.extend_from_slice(&[3, b'a', b'.', 0x07, 0, 0, 1, 0, 1]);
    assert_eq!(parse_dns(&m).expect("parse").questions[0].name, "a\\046\\007");
}

#[test]
fn every_prefix_is_safe() {
    let m = support::dns_cname_answer(9, "www.example.com", "cdn.example.net", Ipv4Addr::new(198, 51, 100, 7));
    for n in 0..m.len() {
        assert!(parse_dns(&m[..n]).is_err(), "prefix {n} parsed");
    }
}

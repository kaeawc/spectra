use std::net::UdpSocket;
use std::thread;

use super::*;

/// A response for the question in `q` (copied back), with `answers` already encoded.
fn response(q: &[u8], rcode: u8, tc: bool, answers: &[Vec<u8>]) -> Vec<u8> {
    let mut r = q[..2].to_vec();
    let flags: u16 = 0x8180 | u16::from(rcode) | if tc { 0x0200 } else { 0 };
    r.extend_from_slice(&flags.to_be_bytes());
    r.extend_from_slice(&[0, 1]);
    r.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    r.extend_from_slice(&[0; 4]);
    r.extend_from_slice(&q[12..]);
    for a in answers {
        r.extend_from_slice(a);
    }
    r
}

/// An answer record whose owner name is a pointer to the question at offset 12.
fn record(ty: u16, rdata: &[u8]) -> Vec<u8> {
    let mut a = vec![0xC0, 12];
    a.extend_from_slice(&ty.to_be_bytes());
    a.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
    a.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    a.extend_from_slice(rdata);
    a
}

fn srv_rdata(port: u16, labels: &[&str]) -> Vec<u8> {
    let mut d = vec![0, 0, 0, 0];
    d.extend_from_slice(&port.to_be_bytes());
    for l in labels {
        d.push(l.len() as u8);
        d.extend_from_slice(l.as_bytes());
    }
    d.push(0);
    d
}

#[test]
fn encodes_a_question() {
    let q = encode_query(0x1234, "_mongodb._tcp.c.example.net.", TYPE_SRV).expect("a value");
    assert_eq!(&q[..12], [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&q[12..21], b"\x08_mongodb");
    assert_eq!(&q[q.len() - 5..], [0, 0, 33, 0, 1]);
    assert!(encode_query(1, "a..b", TYPE_TXT).is_err());
    assert!(encode_query(1, &"x".repeat(64), TYPE_TXT).is_err());
}

#[test]
fn parses_srv_answers_with_compressed_targets() {
    let q = encode_query(7, "_mongodb._tcp.c.example.net", TYPE_SRV).expect("a value");
    let first = srv_rdata(27017, &["s0", "c", "example", "net"]);
    let a1 = record(TYPE_SRV, &first);
    let msg = response(&q, 0, false, &[a1.clone(), record(TYPE_SRV, &srv_rdata(27018, &["s1", "c", "example", "net"]))]);
    let a = parse_response(&msg, 7, TYPE_SRV).expect("a value");
    assert_eq!(a.srv, [Srv { target: "s0.c.example.net".into(), port: 27017 }, Srv { target: "s1.c.example.net".into(), port: 27018 }]);
    // A pointer into the question's own name ("c.example.net" at offset 12 + 1 + 8 + 1 + 4 = 26).
    let mut rd = srv_rdata(1, &[]);
    rd.pop();
    rd.extend_from_slice(&[2, b's', b'2', 0xC0, 26]);
    let msg = response(&q, 0, false, &[record(TYPE_SRV, &rd)]);
    assert_eq!(parse_response(&msg, 7, TYPE_SRV).expect("a value").srv[0].target, "s2.c.example.net");
}

#[test]
fn parses_txt_strings_and_rcodes() {
    let q = encode_query(9, "c.example.net", TYPE_TXT).expect("a value");
    let msg = response(&q, 0, false, &[record(TYPE_TXT, b"\x0eauthSource=adm\x02in")]);
    assert_eq!(parse_response(&msg, 9, TYPE_TXT).expect("a value").txt, ["authSource=admin"]);
    let nx = parse_response(&response(&q, RCODE_NXDOMAIN, false, &[]), 9, TYPE_TXT).expect("a value");
    assert_eq!((nx.rcode, nx.txt.len()), (3, 0));
    assert!(parse_response(&response(&q, 0, true, &[]), 9, TYPE_TXT).expect("a value").truncated);
    // A truncated reply returns before its (possibly cut-off) records are parsed.
    let cut = response(&q, 0, true, &[record(TYPE_TXT, b"\x7fcut")]);
    let a = parse_response(&cut, 9, TYPE_TXT).expect("a truncated reply is not an error");
    assert!(a.truncated && a.txt.is_empty());
}

#[test]
fn rejects_hostile_responses() {
    let q = encode_query(9, "c.example.net", TYPE_TXT).expect("a value");
    let good = response(&q, 0, false, &[record(TYPE_TXT, b"\x01a")]);
    assert!(parse_response(&good, 10, TYPE_TXT).is_err(), "id mismatch");
    for n in 0..good.len() {
        let _ = parse_response(&good[..n], 9, TYPE_TXT); // never panics
    }
    // A pointer to itself and a forward pointer.
    let mut loopy = response(&q, 0, false, &[]);
    loopy[5] = 1;
    loopy[7] = 1;
    loopy.truncate(12);
    loopy.extend_from_slice(&[0xC0, 12, 0, 16, 0, 1]);
    assert!(parse_response(&loopy, 9, TYPE_TXT).is_err());
    let mut not_resp = good.clone();
    not_resp[2] = 0;
    assert!(parse_response(&not_resp, 9, TYPE_TXT).is_err());
}

#[test]
fn reads_nameservers() {
    let got = nameservers("# c\nsearch x.y\nnameserver 10.0.0.2\nnameserver fe80::1%eth0\nnameserver bogus\noptions ndots:1\n");
    assert_eq!(got, ["10.0.0.2:53".parse().expect("a value")], "scoped link-local servers are skipped");
    assert_eq!(nameservers(""), ["127.0.0.1:53".parse().expect("a value")]);
}

/// A UDP socket and a TCP listener on the same loopback port. Another process can hold the TCP
/// side of the port UDP picked, so try a few ports rather than fail on the first.
fn udp_and_tcp_on_one_port() -> (UdpSocket, std::net::TcpListener) {
    for _ in 0..50 {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let addr = sock.local_addr().expect("addr");
        if let Ok(tcp) = std::net::TcpListener::bind(addr) {
            return (sock, tcp);
        }
    }
    panic!("no loopback port free for both UDP and TCP");
}

#[test]
fn queries_a_udp_server_and_falls_back_to_tcp_when_truncated() {
    let (sock, tcp) = udp_and_tcp_on_one_port();
    let addr = sock.local_addr().expect("addr");
    let h = thread::spawn(move || {
        let mut buf = [0u8; 512];
        // First question: answered over UDP.
        let (n, from) = sock.recv_from(&mut buf).expect("recv");
        let ans = record(TYPE_SRV, &srv_rdata(27017, &["s0", "c", "example", "net"]));
        sock.send_to(&response(&buf[..n], 0, false, &[ans]), from).expect("send");
        // Second: truncated over UDP, complete over TCP.
        let (n, from) = sock.recv_from(&mut buf).expect("recv");
        sock.send_to(&response(&buf[..n], 0, true, &[]), from).expect("send");
        let (mut s, _) = tcp.accept().expect("accept");
        let mut len = [0u8; 2];
        s.read_exact(&mut len).expect("len");
        let mut q = vec![0u8; usize::from(u16::from_be_bytes(len))];
        s.read_exact(&mut q).expect("query");
        let r = response(&q, 0, false, &[record(TYPE_TXT, b"\x0areplicaSet")]);
        s.write_all(&(r.len() as u16).to_be_bytes()).expect("write");
        s.write_all(&r).expect("write");
    });
    let r = SystemResolver { servers: vec![addr], timeout: Duration::from_secs(5) };
    assert_eq!(r.srv("_mongodb._tcp.c.example.net").expect("a value"), [Srv { target: "s0.c.example.net".into(), port: 27017 }]);
    assert_eq!(r.txt("c.example.net").expect("a value"), ["replicaSet"]);
    h.join().expect("a value");
}

#[test]
fn a_missing_srv_name_is_no_such_host_and_a_missing_txt_is_empty() {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind");
    let addr = sock.local_addr().expect("addr");
    let h = thread::spawn(move || {
        let mut buf = [0u8; 512];
        for _ in 0..2 {
            let (n, from) = sock.recv_from(&mut buf).expect("recv");
            sock.send_to(&response(&buf[..n], RCODE_NXDOMAIN, false, &[]), from).expect("send");
        }
    });
    let r = SystemResolver { servers: vec![addr], timeout: Duration::from_secs(5) };
    assert_eq!(r.srv("_mongodb._tcp.c.example.net").expect_err("an error"), "lookup _mongodb._tcp.c.example.net: no such host");
    assert!(r.txt("c.example.net").expect("a value").is_empty());
    h.join().expect("a value");
}

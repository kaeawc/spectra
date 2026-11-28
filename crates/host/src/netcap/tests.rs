//! Ported from `internal/netcap/{pcap,packet,packet_ipv6,summary}_test.go`.

use super::*;

#[derive(Clone, Copy)]
enum O {
    Le,
    Be,
}

fn put16(b: &mut Vec<u8>, o: O, n: u16) {
    b.extend_from_slice(&match o {
        O::Le => n.to_le_bytes(),
        O::Be => n.to_be_bytes(),
    });
}

fn put32(b: &mut Vec<u8>, o: O, n: u32) {
    b.extend_from_slice(&match o {
        O::Le => n.to_le_bytes(),
        O::Be => n.to_be_bytes(),
    });
}

fn pcap_header(o: O, nanos: bool, snap: u32, link: u32) -> Vec<u8> {
    let mut b = match (o, nanos) {
        (O::Le, true) => vec![0x4d, 0x3c, 0xb2, 0xa1],
        (O::Le, false) => vec![0xd4, 0xc3, 0xb2, 0xa1],
        (O::Be, true) => vec![0xa1, 0xb2, 0x3c, 0x4d],
        (O::Be, false) => vec![0xa1, 0xb2, 0xc3, 0xd4],
    };
    put16(&mut b, o, 2);
    put16(&mut b, o, 4);
    put32(&mut b, o, 0);
    put32(&mut b, o, 0);
    put32(&mut b, o, snap);
    put32(&mut b, o, link);
    b
}

fn pcap_packet(b: &mut Vec<u8>, o: O, sec: u32, frac: u32, data: &[u8], orig: u32) {
    put32(b, o, sec);
    put32(b, o, frac);
    put32(b, o, u32::try_from(data.len()).expect("len"));
    put32(b, o, orig);
    b.extend_from_slice(data);
}

fn ethernet(ip: &[u8]) -> Vec<u8> {
    let mut f = vec![0; 14];
    f[12] = 0x08;
    f.extend_from_slice(ip);
    f
}

fn ethernet_v6(ip: &[u8]) -> Vec<u8> {
    let mut f = vec![0; 14];
    f[12] = 0x86;
    f[13] = 0xdd;
    f.extend_from_slice(ip);
    f
}

fn loopback(o: O, ip: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    put32(&mut p, o, 2);
    p.extend_from_slice(ip);
    p
}

fn linux_sll(ip: &[u8]) -> Vec<u8> {
    let mut p = vec![0; 16];
    p[14] = 0x08;
    p.extend_from_slice(ip);
    p
}

fn ipv4(proto: u8, body: &[u8]) -> Vec<u8> {
    let mut p = vec![0; 20];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&u16::try_from(20 + body.len()).expect("len").to_be_bytes());
    p[8] = 64;
    p[9] = proto;
    p[12..16].copy_from_slice(&[192, 0, 2, 10]);
    p[16..20].copy_from_slice(&[198, 51, 100, 20]);
    p.extend_from_slice(body);
    p
}

fn ipv6(next: u8, body: &[u8]) -> Vec<u8> {
    let mut p = vec![0; 40];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&u16::try_from(body.len()).expect("len").to_be_bytes());
    p[6] = next;
    p[7] = 64;
    p[8..24].copy_from_slice(&"2001:db8::1".parse::<std::net::Ipv6Addr>().expect("v6").octets());
    p[24..40].copy_from_slice(&"2001:db8::2".parse::<std::net::Ipv6Addr>().expect("v6").octets());
    p.extend_from_slice(body);
    p
}

fn tcp(src: u16, dst: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut s = vec![0; 20];
    s[..2].copy_from_slice(&src.to_be_bytes());
    s[2..4].copy_from_slice(&dst.to_be_bytes());
    s[4..8].copy_from_slice(&seq.to_be_bytes());
    s[8..12].copy_from_slice(&ack.to_be_bytes());
    s[12] = 0x50;
    s[13] = flags;
    s.extend_from_slice(payload);
    s
}

fn udp(src: u16, dst: u16, payload: &[u8]) -> Vec<u8> {
    let mut d = vec![0; 8];
    d[..2].copy_from_slice(&src.to_be_bytes());
    d[2..4].copy_from_slice(&dst.to_be_bytes());
    d[4..6].copy_from_slice(&u16::try_from(8 + payload.len()).expect("len").to_be_bytes());
    d.extend_from_slice(payload);
    d
}

#[test]
fn pcap_reader_reads_packets() {
    let mut b = pcap_header(O::Le, false, 128, LINK_TYPE_ETHERNET);
    pcap_packet(&mut b, O::Le, 10, 25, &[1, 2, 3, 4], 60);
    let mut r = PcapReader::new(&b).expect("reader");
    assert_eq!((r.link_type, r.snap_len, r.nanosecond), (LINK_TYPE_ETHERNET, 128, false));
    let p = r.next_packet().expect("ok").expect("packet");
    assert_eq!((p.timestamp_sec, p.timestamp_frac, p.captured_len, p.original_len, p.data), (10, 25, 4, 60, &[1u8, 2, 3, 4][..]));
    assert_eq!(r.next_packet(), Ok(None));
    let b = pcap_header(O::Be, true, 96, LINK_TYPE_RAW);
    let r = PcapReader::new(&b).expect("reader");
    assert_eq!((r.nanosecond, r.link_type, r.snap_len), (true, LINK_TYPE_RAW, 96));
}

#[test]
fn pcap_reader_rejects_invalid_input() {
    assert_eq!(PcapReader::new(&[1, 2, 3]).err().as_deref(), Some("read pcap header: unexpected EOF"));
    assert_eq!(PcapReader::new(&[]).err().as_deref(), Some("read pcap header: EOF"));
    assert_eq!(PcapReader::new(&[0; 24]).err().as_deref(), Some("unsupported pcap magic 0x00000000"));
    let mut v = pcap_header(O::Le, false, 128, LINK_TYPE_ETHERNET);
    v[4] = 3;
    assert_eq!(PcapReader::new(&v).err().as_deref(), Some("unsupported pcap version 3.4"));
}

#[test]
fn pcap_reader_rejects_bad_packets() {
    let mut b = pcap_header(O::Le, false, 2, LINK_TYPE_ETHERNET);
    pcap_packet(&mut b, O::Le, 1, 2, &[1, 2, 3], 3);
    assert_eq!(PcapReader::new(&b).expect("r").next_packet().err().as_deref(), Some("packet length 3 exceeds snaplen 2"));
    let mut b = pcap_header(O::Le, false, 128, LINK_TYPE_ETHERNET);
    b.extend([1, 2, 3]);
    assert_eq!(PcapReader::new(&b).expect("r").next_packet().err().as_deref(), Some("read packet header: unexpected EOF"));
    let mut b = pcap_header(O::Le, false, 0, LINK_TYPE_ETHERNET);
    for n in [1, 2, DEFAULT_SNAP_LEN + 1, DEFAULT_SNAP_LEN + 1] {
        put32(&mut b, O::Le, n);
    }
    assert!(PcapReader::new(&b).expect("r").next_packet().expect_err("oversized").contains("exceeds max supported length"));
    let mut b = pcap_header(O::Le, false, 0, LINK_TYPE_ETHERNET);
    for n in [1, 2, 4, 4] {
        put32(&mut b, O::Le, n);
    }
    assert_eq!(PcapReader::new(&b).expect("r").next_packet().err().as_deref(), Some("read packet data: EOF"));
}

#[test]
fn decode_ethernet_ipv4_tcp() {
    let payload = b"GET / HTTP/1.1\r\n\r\n";
    let frame = ethernet(&ipv4(6, &tcp(53124, 80, 1000, 2000, 0x18, payload)));
    let p = decode_flow_packet(LINK_TYPE_ETHERNET, &frame).expect("flow");
    assert_eq!((p.network_proto, p.transport_proto), ("ipv4", "tcp"));
    assert_eq!((p.src_addr.to_string(), p.dst_addr.to_string()), ("192.0.2.10".into(), "198.51.100.20".into()));
    assert_eq!((p.src_port, p.dst_port, p.payload), (53124, 80, &payload[..]));
    assert_eq!((p.tcp_seq, p.tcp_ack, p.tcp_flags), (1000, 2000, 0x18));
}

#[test]
fn decode_other_links() {
    let d = ipv4(17, &udp(53000, 53, &[1, 2, 3]));
    let p = decode_flow_packet(LINK_TYPE_RAW, &d).expect("raw");
    assert_eq!((p.transport_proto, p.src_port, p.dst_port, p.payload), ("udp", 53000, 53, &[1u8, 2, 3][..]));
    let d = loopback(O::Le, &ipv4(6, &tcp(80, 53124, 0, 0, 0, b"HTTP/1.1 200 OK\r\n\r\n")));
    let p = decode_flow_packet(LINK_TYPE_NULL, &d).expect("null");
    assert_eq!((p.transport_proto, p.src_port, p.dst_port), ("tcp", 80, 53124));
    let d = loopback(O::Be, &ipv4(17, &udp(53, 53000, &[1, 2, 3])));
    let p = decode_flow_packet(LINK_TYPE_LOOP, &d).expect("loop");
    assert_eq!((p.transport_proto, p.src_port), ("udp", 53));
    let d = linux_sll(&ipv4(6, &tcp(53124, 8080, 0, 0, 0, b"GET /linux HTTP/1.1\r\n\r\n")));
    let p = decode_flow_packet(LINK_TYPE_LINUX_SLL, &d).expect("sll");
    assert_eq!((p.transport_proto, p.dst_port), ("tcp", 8080));
}

#[test]
fn decode_rejects_unsupported_packets() {
    let mut frag = ipv4(17, &udp(1, 2, &[]));
    frag[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    let mut sll_v6 = vec![0; 14];
    sll_v6.extend([0x86, 0xdd]);
    let mut eth_v6 = vec![0; 12];
    eth_v6.extend([0x86, 0xdd]);
    let cases: Vec<(u32, Vec<u8>)> = vec![
        (999, vec![1, 2, 3]),
        (LINK_TYPE_LINUX_SLL, vec![1, 2, 3]),
        (LINK_TYPE_LINUX_SLL, sll_v6),
        (LINK_TYPE_ETHERNET, vec![1, 2, 3]),
        (LINK_TYPE_ETHERNET, eth_v6),
        (LINK_TYPE_NULL, vec![1, 2, 3]),
        (LINK_TYPE_NULL, loopback(O::Le, &[0x60, 0])),
        (LINK_TYPE_RAW, vec![0x45, 0]),
        (LINK_TYPE_RAW, ipv4(1, &[1, 2, 3, 4])),
        (LINK_TYPE_RAW, frag),
        (LINK_TYPE_RAW, ipv4(6, &[1, 2, 3])),
        (LINK_TYPE_RAW, ipv4(17, &[1, 2, 3])),
    ];
    for (link, data) in &cases {
        assert!(decode_flow_packet(*link, data).is_err(), "{link} {data:?}");
    }
    assert_eq!(decode_flow_packet(999, &[]).expect_err("link"), "unsupported link type 999");
}

#[test]
fn decode_ipv6() {
    let d = ethernet_v6(&ipv6(6, &tcp(51000, 443, 0, 0, 0, b"hi")));
    let p = decode_flow_packet(LINK_TYPE_ETHERNET, &d).expect("v6");
    assert_eq!(
        (p.network_proto, p.transport_proto, p.src_addr.to_string(), p.dst_addr.to_string()),
        ("ipv6", "tcp", "2001:db8::1".into(), "2001:db8::2".into())
    );
    assert_eq!((p.src_port, p.dst_port, p.payload), (51000, 443, &b"hi"[..]));
    let ip = ipv6(17, &udp(5353, 53, b"q"));
    let mut lo = 30u32.to_le_bytes().to_vec();
    lo.extend(ip);
    let p = decode_flow_packet(LINK_TYPE_NULL, &lo).expect("lo6");
    assert_eq!((p.network_proto, p.transport_proto, p.dst_port), ("ipv6", "udp", 53));
    let mut body = vec![6, 0, 0, 0, 0, 0, 0, 0];
    body.extend(tcp(4000, 8080, 0, 0, 0, b"x"));
    let d = ethernet_v6(&ipv6(0, &body));
    let p = decode_flow_packet(LINK_TYPE_ETHERNET, &d).expect("hop");
    assert_eq!((p.transport_proto, p.dst_port), ("tcp", 8080));
    assert_eq!(
        decode_flow_packet(LINK_TYPE_ETHERNET, &ethernet_v6(&ipv6(44, &[0; 8]))).expect_err("frag"),
        "fragmented ipv6 packet unsupported"
    );
}

fn dns_query(name: &str) -> Vec<u8> {
    let mut b = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        b.push(u8::try_from(label.len()).expect("len"));
        b.extend_from_slice(label.as_bytes());
    }
    b.push(0);
    b.extend([0, 1, 0, 1]);
    b
}

fn tls_client_hello(sni: &str) -> Vec<u8> {
    let n = sni.len();
    let mut server_name = vec![0, (n >> 8) as u8, n as u8];
    server_name.extend_from_slice(sni.as_bytes());
    let mut list = vec![0, server_name.len() as u8];
    list.extend(server_name);
    let mut ext = vec![0, 0, 0, list.len() as u8];
    ext.extend(list);
    let alpn_list = [2, b'h', b'2', 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1'];
    let mut alpn = vec![0, alpn_list.len() as u8];
    alpn.extend(alpn_list);
    ext.extend([0, 16, 0, alpn.len() as u8]);
    ext.extend(alpn);
    let mut hello = vec![0x03, 0x03];
    hello.extend([1u8; 32]);
    hello.extend([0, 0, 2, 0x13, 0x01, 1, 0, (ext.len() >> 8) as u8, ext.len() as u8]);
    hello.extend(ext);
    let h = hello.len();
    let mut hs = vec![1, (h >> 16) as u8, (h >> 8) as u8, h as u8];
    hs.extend(hello);
    let mut record = vec![22, 0x03, 0x01, (hs.len() >> 8) as u8, hs.len() as u8];
    record.extend(hs);
    record
}

#[test]
fn summarize_extracts_protocol_metadata() {
    let mut b = pcap_header(O::Le, false, 2048, LINK_TYPE_ETHERNET);
    pcap_packet(&mut b, O::Le, 1, 0, &ethernet(&ipv4(17, &udp(53123, 53, &dns_query("example.com")))), 0);
    pcap_packet(&mut b, O::Le, 2, 0, &ethernet(&ipv4(6, &tcp(53124, 443, 0, 0, 0, &tls_client_hello("example.com")))), 0);
    let http = b"GET /chat HTTP/1.1\r\nHost: example.com\r\nAuthorization: secret\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nbody";
    pcap_packet(&mut b, O::Le, 3, 0, &ethernet(&ipv4(6, &tcp(53125, 80, 0, 0, 0, http))), 0);
    let s = summarize_pcap(&b, 10).expect("summary");
    assert_eq!((s.packets, s.decoded_flows, s.decode_errors), (3, 3, 0));
    let q = &s.dns[0].message.questions[0];
    assert_eq!((q.name.as_str(), q.r#type.as_str(), q.class.as_str()), ("example.com", "A", "IN"));
    assert_eq!((s.tls.len(), s.tls[0].client_hello.sni.as_str()), (1, "example.com"));
    let m = &s.http[0].message;
    assert!(m.is_request && m.web_socket);
    assert_eq!((m.method.as_str(), m.target.as_str()), ("GET", "/chat"));
    assert!(m.headers.iter().filter(|h| h.name == "Authorization").all(|h| h.redacted && h.value == "[redacted]"));
}

#[test]
fn summarize_bounds_events_and_counts_decode_errors() {
    let mut b = pcap_header(O::Le, false, 2048, LINK_TYPE_ETHERNET);
    pcap_packet(&mut b, O::Le, 1, 0, &ethernet(&ipv4(17, &udp(53123, 53, &dns_query("one.example")))), 0);
    pcap_packet(&mut b, O::Le, 2, 0, &ethernet(&ipv4(17, &udp(53124, 53, &dns_query("two.example")))), 0);
    pcap_packet(&mut b, O::Le, 3, 0, &[1, 2, 3], 0);
    let s = summarize_pcap(&b, 1).expect("summary");
    assert_eq!((s.packets, s.decoded_flows, s.decode_errors, s.dns.len(), s.events_dropped), (3, 2, 1, 1, 1));
}

#[test]
fn summarize_reassembles_split_and_out_of_order_headers() {
    let first = b"GET /split HTTP/1.1\r\nHost: ex";
    let second = b"ample.com\r\nAuthorization: secret\r\n\r\nbody";
    let mut b = pcap_header(O::Le, false, 2048, LINK_TYPE_ETHERNET);
    pcap_packet(&mut b, O::Le, 1, 0, &ethernet(&ipv4(6, &tcp(53125, 80, 1000, 0, 0x18, first))), 0);
    pcap_packet(&mut b, O::Le, 2, 0, &ethernet(&ipv4(6, &tcp(53125, 80, 1000 + first.len() as u32, 0, 0x18, second))), 0);
    let s = summarize_pcap(&b, 10).expect("summary");
    let m = &s.http[0].message;
    assert_eq!((m.method.as_str(), m.target.as_str(), m.truncated), ("GET", "/split", false));
    assert!(m.headers.iter().any(|h| h.name == "Host" && h.value == "example.com"));
    assert!(m.headers.iter().any(|h| h.name == "Authorization" && h.redacted));

    let first = b"GET /late HTTP/1.1\r\nHost: ex";
    let second = b"ample.com\r\n\r\n";
    let mut b = pcap_header(O::Le, false, 2048, LINK_TYPE_ETHERNET);
    pcap_packet(&mut b, O::Le, 1, 0, &ethernet(&ipv4(6, &tcp(53125, 80, 1000 + first.len() as u32, 0, 0x18, second))), 0);
    pcap_packet(&mut b, O::Le, 2, 0, &ethernet(&ipv4(6, &tcp(53125, 80, 1000, 0, 0x18, first))), 0);
    let s = summarize_pcap(&b, 10).expect("summary");
    assert_eq!((s.http.len(), s.http[0].message.target.as_str()), (1, "/late"));
}

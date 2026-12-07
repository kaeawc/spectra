//! Synthetic packet and capture builder for the fixtures under `testdata/`. Everything here is
//! made up: documentation addresses (192.0.2.0/24, 198.51.100.0/24, 2001:db8::/32) and
//! `example.com` names. No traffic is ever captured from a real machine.
//!
//! Shared by the integration tests and (through `#[path]`) the crate's unit tests.
#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
pub const TLS_SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);
pub const ECH_SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 30);
pub const RESOLVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
pub const ANSWERED: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
pub const V6_CLIENT: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
pub const V6_SERVER: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);

/// 2023-11-14T22:13:20Z in microseconds: an arbitrary, fixed capture start.
pub const T0: u64 = 1_700_000_000_000_000;

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;

// ---------------------------------------------------------------------------------------------
// IP, TCP, UDP
// ---------------------------------------------------------------------------------------------

fn sum16(data: &[u8], mut acc: u32) -> u32 {
    for c in data.chunks(2) {
        let hi = u32::from(c[0]) << 8;
        let lo = c.get(1).copied().map_or(0, u32::from);
        acc += hi | lo;
    }
    acc
}

fn fold(mut acc: u32) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

fn pseudo_sum(src: IpAddr, dst: IpAddr, proto: u8, len: usize) -> u32 {
    let mut acc = 0;
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            acc = sum16(&s.octets(), acc);
            acc = sum16(&d.octets(), acc);
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            acc = sum16(&s.octets(), acc);
            acc = sum16(&d.octets(), acc);
        }
        _ => panic!("mixed address families"),
    }
    acc + u32::from(proto) + len as u32
}

/// A TCP segment (20-byte header, no options) with its checksum.
pub fn tcp(src: IpAddr, dst: IpAddr, ports: (u16, u16), seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut s = Vec::with_capacity(20 + payload.len());
    s.extend_from_slice(&ports.0.to_be_bytes());
    s.extend_from_slice(&ports.1.to_be_bytes());
    s.extend_from_slice(&seq.to_be_bytes());
    s.extend_from_slice(&ack.to_be_bytes());
    s.extend_from_slice(&[0x50, flags]);
    s.extend_from_slice(&64240u16.to_be_bytes());
    s.extend_from_slice(&[0, 0, 0, 0]);
    s.extend_from_slice(payload);
    let ck = fold(sum16(&s, pseudo_sum(src, dst, 6, s.len())));
    s[16..18].copy_from_slice(&ck.to_be_bytes());
    s
}

/// A UDP datagram with its checksum.
pub fn udp(src: IpAddr, dst: IpAddr, ports: (u16, u16), payload: &[u8]) -> Vec<u8> {
    let len = 8 + payload.len();
    let mut d = Vec::with_capacity(len);
    d.extend_from_slice(&ports.0.to_be_bytes());
    d.extend_from_slice(&ports.1.to_be_bytes());
    d.extend_from_slice(&(len as u16).to_be_bytes());
    d.extend_from_slice(&[0, 0]);
    d.extend_from_slice(payload);
    let ck = fold(sum16(&d, pseudo_sum(src, dst, 17, len)));
    d[6..8].copy_from_slice(&ck.to_be_bytes());
    d
}

/// An IPv4 packet (no options) with its header checksum. `frag` is the flags+offset field.
pub fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, id: u16, frag: u16, payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut p = Vec::with_capacity(total);
    p.extend_from_slice(&[0x45, 0]);
    p.extend_from_slice(&(total as u16).to_be_bytes());
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&frag.to_be_bytes());
    p.extend_from_slice(&[64, proto, 0, 0]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    let ck = fold(sum16(&p, 0));
    p[10..12].copy_from_slice(&ck.to_be_bytes());
    p.extend_from_slice(payload);
    p
}

/// An IPv6 packet; `rest` is the extension headers (if any) and the upper-layer data.
pub fn ipv6(src: Ipv6Addr, dst: Ipv6Addr, next: u8, rest: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(40 + rest.len());
    p.extend_from_slice(&[0x60, 0, 0, 0]);
    p.extend_from_slice(&(rest.len() as u16).to_be_bytes());
    p.extend_from_slice(&[next, 64]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(rest);
    p
}

/// An IPv4 TCP packet.
pub fn tcp4(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let seg = tcp(src.0.into(), dst.0.into(), (src.1, dst.1), seq, ack, flags, payload);
    ipv4(src.0, dst.0, 6, 0, 0x4000, &seg)
}

/// An IPv4 UDP packet.
pub fn udp4(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), payload: &[u8]) -> Vec<u8> {
    let d = udp(src.0.into(), dst.0.into(), (src.1, dst.1), payload);
    ipv4(src.0, dst.0, 17, 0, 0x4000, &d)
}

// ---------------------------------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------------------------------

fn dns_name(out: &mut Vec<u8>, name: &str) {
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

/// A recursive A query for `name`.
pub fn dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    dns_name(&mut m, name);
    m.extend_from_slice(&[0, 1, 0, 1]);
    m
}

/// The answer to [`dns_query`]: `name` is a CNAME for `target`, which has the A record `addr`.
/// Both answers use compression pointers (to the question, then into the CNAME's data).
pub fn dns_cname_answer(id: u16, name: &str, target: &str, addr: Ipv4Addr) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0]);
    dns_name(&mut m, name);
    m.extend_from_slice(&[0, 1, 0, 1]);
    // CNAME: owner -> pointer to the question name at offset 12.
    m.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0x0e, 0x10]);
    let rdata_at = m.len() + 2;
    let mut rdata = Vec::new();
    dns_name(&mut rdata, target);
    m.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    m.extend_from_slice(&rdata);
    // A: owner -> pointer to the CNAME's target.
    m.extend_from_slice(&[0xc0, rdata_at as u8, 0, 1, 0, 1, 0, 0, 0x01, 0x2c, 0, 4]);
    m.extend_from_slice(&addr.octets());
    m
}

// ---------------------------------------------------------------------------------------------
// TLS ClientHello
// ---------------------------------------------------------------------------------------------

/// Chrome's cipher suites in wire order, after a leading GREASE value: the ClientHello behind
/// the JA4 specification's worked example (`JA4_ro` in FoxIO's `technical_details/JA4.md`).
pub const CHROME_CIPHERS: [u16; 16] =
    [0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035];

/// The example's signature algorithms, in wire order.
pub const CHROME_SIG_ALGS: [u16; 8] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];

/// JA4 of [`chrome_hello`] with ALPN h2: the specification's example fingerprint.
pub const CHROME_JA4: &str = "t13d1516h2_8daaf6152771_e5627efa2ab1";

fn ext(out: &mut Vec<u8>, ty: u16, data: &[u8]) {
    out.extend_from_slice(&ty.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn vec16(items: &[u8]) -> Vec<u8> {
    let mut v = (items.len() as u16).to_be_bytes().to_vec();
    v.extend_from_slice(items);
    v
}

fn u16s(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

fn sni_ext(name: &str) -> Vec<u8> {
    let mut entry = vec![0];
    entry.extend_from_slice(&vec16(name.as_bytes()));
    vec16(&entry)
}

fn alpn_ext(protocols: &[&str]) -> Vec<u8> {
    let mut list = Vec::new();
    for p in protocols {
        list.push(p.len() as u8);
        list.extend_from_slice(p.as_bytes());
    }
    vec16(&list)
}

fn key_share_ext() -> Vec<u8> {
    let mut shares = Vec::new();
    shares.extend_from_slice(&[0x5a, 0x5a, 0, 1, 0]);
    shares.extend_from_slice(&[0x00, 0x1d, 0, 32]);
    shares.extend_from_slice(&[0x11; 32]);
    vec16(&shares)
}

/// An Encrypted Client Hello outer extension: type outer, HKDF-SHA256 / AES-128-GCM, a config
/// id, a 32-byte encapsulated key and a placeholder payload.
fn ech_ext() -> Vec<u8> {
    let mut e = vec![0x00, 0x00, 0x01, 0x00, 0x01, 0x42];
    e.extend_from_slice(&vec16(&[0x22; 32]));
    e.extend_from_slice(&vec16(&[0x33; 144]));
    e
}

/// Chrome's extensions in the example's wire order, GREASE first and last. `ech` adds the
/// Encrypted Client Hello extension before padding.
fn chrome_extensions(sni: &str, alpn: &[&str], ech: bool) -> Vec<u8> {
    let mut e = Vec::new();
    ext(&mut e, 0x3a3a, &[]);
    ext(&mut e, 0x001b, &[2, 0x00, 0x02]);
    ext(&mut e, 0x0000, &sni_ext(sni));
    ext(&mut e, 0x0033, &key_share_ext());
    ext(&mut e, 0x0010, &alpn_ext(alpn));
    ext(&mut e, 0x4469, &[0, 3, 2, b'h', b'2']);
    ext(&mut e, 0x0017, &[]);
    ext(&mut e, 0x002d, &[1, 1]);
    ext(&mut e, 0x000d, &vec16(&u16s(&CHROME_SIG_ALGS)));
    ext(&mut e, 0x0005, &[1, 0, 0, 0, 0]);
    ext(&mut e, 0x0023, &[]);
    ext(&mut e, 0x0012, &[]);
    ext(&mut e, 0x002b, &[6, 0x7a, 0x7a, 0x03, 0x04, 0x03, 0x03]);
    ext(&mut e, 0xff01, &[0]);
    ext(&mut e, 0x000b, &[1, 0]);
    ext(&mut e, 0x000a, &vec16(&u16s(&[0x5a5a, 0x001d, 0x0017, 0x0018])));
    if ech {
        ext(&mut e, 0xfe0d, &ech_ext());
    }
    ext(&mut e, 0x0015, &[0; 40]);
    ext(&mut e, 0x1a1a, &[0]);
    e
}

/// A TLS record holding a Chrome-shaped ClientHello for `sni`.
pub fn chrome_hello(sni: &str, alpn: &[&str], ech: bool) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x5c; 32]);
    body.push(32);
    body.extend_from_slice(&[0x77; 32]);
    body.extend_from_slice(&vec16(&u16s(&CHROME_CIPHERS)));
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&vec16(&chrome_extensions(sni, alpn, ech)));
    let mut hs = vec![0x01];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

// ---------------------------------------------------------------------------------------------
// QUIC Initial packets
// ---------------------------------------------------------------------------------------------

pub const QUIC_V1: u32 = 0x0000_0001;
pub const QUIC_V2: u32 = 0x6b33_43cf;
/// A client-chosen Destination Connection ID (RFC 9001 Appendix A's).
pub const QUIC_DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

/// A QUIC variable-length integer in its shortest encoding.
pub fn varint(v: u64) -> Vec<u8> {
    match v {
        0..=0x3f => vec![v as u8],
        0x40..=0x3fff => ((v as u16) | 0x4000).to_be_bytes().to_vec(),
        0x4000..=0x3fff_ffff => ((v as u32) | 0x8000_0000).to_be_bytes().to_vec(),
        _ => (v | 0xc000_0000_0000_0000).to_be_bytes().to_vec(),
    }
}

/// A CRYPTO frame carrying `data` at `offset`.
pub fn crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
    let mut f = vec![0x06];
    f.extend_from_slice(&varint(offset));
    f.extend_from_slice(&varint(data.len() as u64));
    f.extend_from_slice(data);
    f
}

/// The keys protecting a client Initial packet, as `InitialKeys` gives them.
pub struct QuicKeys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

/// A protected client Initial packet (RFC 9001 5) of `version` to `dcid` with packet number
/// `pn` (sent in 4 bytes), carrying `frames` padded with PADDING frames to a 1200-byte
/// datagram.
pub fn quic_initial(version: u32, dcid: &[u8], pn: u32, frames: &[u8], keys: &QuicKeys) -> Vec<u8> {
    quic_initial_pn(version, dcid, u64::from(pn), 4, frames, keys)
}

/// [`quic_initial`] with packet number `pn` sent truncated to its low `pn_len` bytes (1 to 4);
/// the nonce still uses the whole number.
pub fn quic_initial_pn(version: u32, dcid: &[u8], pn: u64, pn_len: usize, frames: &[u8], keys: &QuicKeys) -> Vec<u8> {
    use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey, quic};
    assert!((1..=4).contains(&pn_len), "packet number length {pn_len}");
    let packet_type = if version == QUIC_V2 { 0b01 } else { 0b00 };
    let mut header = vec![0xc0 | packet_type << 4 | (pn_len as u8 - 1)];
    header.extend_from_slice(&version.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(dcid);
    header.extend_from_slice(&[4, 0x5c, 0x5c, 0x5c, 0x5c, 0]);
    let header_len = header.len() + 2 + pn_len;
    let mut payload = frames.to_vec();
    payload.resize(payload.len().max(1200 - header_len - 16), 0);
    header.extend_from_slice(&((pn_len + payload.len() + 16) as u16 | 0x4000).to_be_bytes());
    let pn_offset = header.len();
    header.extend_from_slice(&pn.to_be_bytes()[8 - pn_len..]);
    let mut nonce = keys.iv;
    for (n, p) in nonce.iter_mut().rev().zip(pn.to_le_bytes()) {
        *n ^= p;
    }
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &keys.key).expect("key"));
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(&header), &mut payload).expect("seal");
    let mut packet = header;
    packet.extend_from_slice(&payload);
    let hp = quic::HeaderProtectionKey::new(&quic::AES_128, &keys.hp).expect("hp");
    let mask = hp.new_mask(&packet[pn_offset + 4..pn_offset + 20]).expect("mask");
    packet[0] ^= mask[0] & 0x0f;
    for (b, m) in packet[pn_offset..pn_offset + pn_len].iter_mut().zip(&mask[1..]) {
        *b ^= m;
    }
    packet
}

// ---------------------------------------------------------------------------------------------
// pcap
// ---------------------------------------------------------------------------------------------

/// A classic pcap file being written.
pub struct Pcap {
    big_endian: bool,
    nanos: bool,
    bytes: Vec<u8>,
}

impl Pcap {
    pub fn new(big_endian: bool, nanos: bool, link_type: u32) -> Self {
        let mut p = Self { big_endian, nanos, bytes: Vec::new() };
        p.u32(if nanos { 0xa1b2_3c4d } else { 0xa1b2_c3d4 });
        p.u16(2);
        p.u16(4);
        p.u32(0);
        p.u32(0);
        p.u32(65535);
        p.u32(link_type);
        p
    }

    fn u16(&mut self, v: u16) {
        let b = if self.big_endian { v.to_be_bytes() } else { v.to_le_bytes() };
        self.bytes.extend_from_slice(&b);
    }

    fn u32(&mut self, v: u32) {
        let b = if self.big_endian { v.to_be_bytes() } else { v.to_le_bytes() };
        self.bytes.extend_from_slice(&b);
    }

    /// Appends a frame captured at `ts_micros`.
    pub fn record(&mut self, ts_micros: u64, frame: &[u8]) {
        let secs = (ts_micros / 1_000_000) as u32;
        let frac = (ts_micros % 1_000_000) as u32;
        self.u32(secs);
        self.u32(if self.nanos { frac * 1000 } else { frac });
        self.u32(frame.len() as u32);
        self.u32(frame.len() as u32);
        self.bytes.extend_from_slice(frame);
    }

    pub fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

/// An Ethernet II frame around an IP packet; `vlan` adds an 802.1Q tag.
pub fn ethernet(ip: &[u8], vlan: Option<u16>) -> Vec<u8> {
    let mut f = vec![0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01];
    if let Some(id) = vlan {
        f.extend_from_slice(&[0x81, 0x00]);
        f.extend_from_slice(&id.to_be_bytes());
    }
    let ethertype: u16 = if ip.first().is_some_and(|b| b >> 4 == 6) { 0x86dd } else { 0x0800 };
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(ip);
    f
}

/// A loopback frame: a 4-byte address family, in little-endian (`NULL` from a little-endian
/// host) or network order (`LOOP`).
pub fn loopback(ip: &[u8], family: u32, big_endian: bool) -> Vec<u8> {
    let mut f = if big_endian { family.to_be_bytes() } else { family.to_le_bytes() }.to_vec();
    f.extend_from_slice(ip);
    f
}

// ---------------------------------------------------------------------------------------------
// The committed fixtures
// ---------------------------------------------------------------------------------------------

/// Every fixture: its file name under `testdata/` and its bytes.
pub fn fixtures() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("tls_tcp_le.pcap", tls_tcp()),
        ("dns_ethernet_be.pcap", dns_ethernet()),
        ("ipv6_ext_null_le.pcap", ipv6_ext()),
        ("ech_loop_be.pcap", ech_loop()),
    ]
}

/// The packets of a TCP connection from `client` to `server` that sends `request` (split at
/// `split` bytes, when given) and gets `reply` back, then closes. Timestamps are 1 ms apart.
pub fn tcp_conversation(
    client: (Ipv4Addr, u16),
    server: (Ipv4Addr, u16),
    request: &[u8],
    split: Option<usize>,
    reply: &[u8],
) -> Vec<Vec<u8>> {
    let (c, s) = (1000u32, 5000u32);
    let req_end = c + 1 + request.len() as u32;
    let rep_end = s + 1 + reply.len() as u32;
    let mut out = vec![
        tcp4(client, server, c, 0, SYN, &[]),
        tcp4(server, client, s, c + 1, SYN | ACK, &[]),
        tcp4(client, server, c + 1, s + 1, ACK, &[]),
    ];
    let at = split.unwrap_or(request.len()).min(request.len());
    let (first, second) = request.split_at(at);
    out.push(tcp4(client, server, c + 1, s + 1, PSH | ACK, first));
    if !second.is_empty() {
        out.push(tcp4(client, server, c + 1 + first.len() as u32, s + 1, PSH | ACK, second));
    }
    out.push(tcp4(server, client, s + 1, req_end, PSH | ACK, reply));
    out.push(tcp4(client, server, req_end, rep_end, FIN | ACK, &[]));
    out.push(tcp4(server, client, rep_end, req_end + 1, FIN | ACK, &[]));
    out.push(tcp4(client, server, req_end + 1, rep_end + 1, ACK, &[]));
    out
}

/// A placeholder server reply: a handshake record header and filler.
fn server_reply() -> Vec<u8> {
    let mut r = vec![0x16, 0x03, 0x03, 0x00, 0x7b];
    r.extend_from_slice(&[0x44; 0x7b]);
    r
}

/// Raw IP, little-endian, microseconds: a TLS connection whose Chrome-shaped ClientHello for
/// www.example.com is split across two segments.
fn tls_tcp() -> Vec<u8> {
    let hello = chrome_hello("www.example.com", &["h2", "http/1.1"], false);
    let packets = tcp_conversation((CLIENT, 50000), (TLS_SERVER, 443), &hello, Some(200), &server_reply());
    let mut p = Pcap::new(false, false, 101);
    for (i, pkt) in packets.iter().enumerate() {
        p.record(T0 + i as u64 * 1000, pkt);
    }
    p.finish()
}

/// Ethernet (one frame VLAN-tagged), big-endian, nanoseconds: a DNS lookup of www.example.com
/// (a CNAME to cdn.example.net at 198.51.100.7), then an HTTP connection to that address.
fn dns_ethernet() -> Vec<u8> {
    let query = udp4((CLIENT, 53000), (RESOLVER, 53), &dns_query(0x1234, "www.example.com"));
    let answer = udp4((RESOLVER, 53), (CLIENT, 53000), &dns_cname_answer(0x1234, "www.example.com", "cdn.example.net", ANSWERED));
    let request = b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n";
    let reply = b"HTTP/1.1 204 No Content\r\n\r\n";
    let mut p = Pcap::new(true, true, 1);
    p.record(T0, &ethernet(&query, None));
    p.record(T0 + 2_000, &ethernet(&answer, Some(7)));
    for (i, pkt) in tcp_conversation((CLIENT, 50001), (ANSWERED, 80), request, None, reply).iter().enumerate() {
        p.record(T0 + 10_000 + i as u64 * 1000, &ethernet(pkt, None));
    }
    p.finish()
}

/// IPv6 behind hop-by-hop and destination-options headers, a fragmented UDP datagram (first and
/// non-first fragments), and a TCP SYN behind a routing header. NULL link type, little-endian.
fn ipv6_ext() -> Vec<u8> {
    let (c, s): (IpAddr, IpAddr) = (V6_CLIENT.into(), V6_SERVER.into());
    let mut p = Pcap::new(false, false, 0);
    let mut put = |ts: u64, pkt: Vec<u8>| p.record(ts, &loopback(&pkt, 30, false));

    // Hop-by-hop (PadN) -> destination options (PadN) -> UDP.
    let mut rest = vec![60, 0, 1, 4, 0, 0, 0, 0];
    rest.extend_from_slice(&[17, 0, 1, 4, 0, 0, 0, 0]);
    rest.extend_from_slice(&udp(c, s, (40000, 4433), b"hello over ipv6"));
    put(T0, ipv6(V6_CLIENT, V6_SERVER, 0, &rest));

    // A 64-byte datagram in two fragments: offset 0 (more fragments), then offset 24 bytes.
    let datagram = udp(c, s, (40001, 4433), &[0x5a; 56]);
    let (head, tail) = datagram.split_at(24);
    let mut first = vec![17, 0, 0x00, 0x01, 0, 0, 0, 9];
    first.extend_from_slice(head);
    put(T0 + 1_000, ipv6(V6_CLIENT, V6_SERVER, 44, &first));
    let mut second = vec![17, 0, 0x00, 0x18, 0, 0, 0, 9];
    second.extend_from_slice(tail);
    put(T0 + 2_000, ipv6(V6_CLIENT, V6_SERVER, 44, &second));

    // Segment routing header (type 4, segments left 0, one segment: the server) -> TCP SYN.
    let mut rest = vec![6, 2, 4, 0, 0, 0, 0, 0];
    rest.extend_from_slice(&V6_SERVER.octets());
    rest.extend_from_slice(&tcp(c, s, (40002, 443), 7, 0, SYN, &[]));
    put(T0 + 3_000, ipv6(V6_CLIENT, V6_SERVER, 43, &rest));
    p.finish()
}

/// LOOP link type, big-endian, microseconds: a TLS connection whose ClientHello carries
/// Encrypted Client Hello with the outer name public.example.com.
fn ech_loop() -> Vec<u8> {
    let hello = chrome_hello("public.example.com", &["h2"], true);
    let packets = tcp_conversation((CLIENT, 50002), (ECH_SERVER, 443), &hello, None, &server_reply());
    let mut p = Pcap::new(true, false, 108);
    for (i, pkt) in packets.iter().enumerate() {
        p.record(T0 + i as u64 * 1000, &loopback(pkt, 2, true));
    }
    p.finish()
}

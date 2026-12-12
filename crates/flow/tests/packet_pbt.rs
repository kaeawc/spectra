//! packet: IPv4 options, IPv6 extension-header chains and TCP/UDP headers decode to what was
//! built, ignore trailing bytes, and fail on every strict prefix.

mod support;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use spectra_flow::{DecodeError, Packet, Transport, decode_ip, parse_tcp, parse_udp};
use tear_pbt::prelude::*;

fn payload() -> Gen<Vec<u8>> {
    gens::vec(gens::u8_range(0..=255), 0..=16)
}

/// An IPv4 packet with `opts` option words after the 20-byte header (so IHL = 5 + opts).
fn ipv4_with_options(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, frag: u16, opts: &[u8], body: &[u8]) -> Vec<u8> {
    let ihl = 20 + opts.len();
    let mut p = vec![0x40 | u8::try_from(ihl / 4).expect("ihl")];
    p.push(0);
    p.extend_from_slice(&u16::try_from(ihl + body.len()).expect("small").to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(&frag.to_be_bytes());
    p.extend_from_slice(&[64, proto, 0, 0]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(opts);
    p.extend_from_slice(body);
    p
}

/// A TCP segment with `opts` option words (data offset 5 + opts).
fn tcp_with_options(ports: (u16, u16), seq: u32, flags: u8, opts: &[u8], body: &[u8]) -> Vec<u8> {
    let mut s = Vec::new();
    s.extend_from_slice(&ports.0.to_be_bytes());
    s.extend_from_slice(&ports.1.to_be_bytes());
    s.extend_from_slice(&seq.to_be_bytes());
    s.extend_from_slice(&[0, 0, 0, 0]);
    s.extend_from_slice(&[u8::try_from((20 + opts.len()) / 4).expect("offset") << 4, flags, 0, 0, 0, 0, 0, 0]);
    s.extend_from_slice(opts);
    s.extend_from_slice(body);
    s
}

fn options() -> Gen<Vec<u8>> {
    gens::usize_range(0..=10).flat_map(|words| gens::vec(gens::u8_range(0..=255), words * 4))
}

fn ip4() -> Gen<Ipv4Addr> {
    gens::tuple((gens::u8_range(0..=255), gens::u8_range(0..=255), gens::u8_range(0..=255), gens::u8_range(0..=255)))
        .map(|(a, b, c, d)| Ipv4Addr::new(a, b, c, d))
}

#[derive(Clone, Debug)]
struct V4Case {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ip_opts: Vec<u8>,
    tcp_opts: Vec<u8>,
    ports: (u16, u16),
    seq: u32,
    flags: u8,
    body: Vec<u8>,
    tcp: bool,
}

fn v4_case() -> Gen<V4Case> {
    let ports = gens::tuple((gens::u16_range(0..=u16::MAX), gens::u16_range(0..=u16::MAX)));
    let tcp_fields = gens::tuple((gens::u32_range(0..=u32::MAX), gens::u8_range(0..=255), gens::bool()));
    gens::tuple((gens::tuple((ip4(), ip4())), options(), options(), ports, tcp_fields, payload())).map(
        |((src, dst), ip_opts, tcp_opts, ports, (seq, flags, tcp), body)| V4Case {
            src,
            dst,
            ip_opts,
            tcp_opts,
            ports,
            seq,
            flags,
            body,
            tcp,
        },
    )
}

impl V4Case {
    fn packet(&self) -> Vec<u8> {
        if self.tcp {
            let seg = tcp_with_options(self.ports, self.seq, self.flags, &self.tcp_opts, &self.body);
            ipv4_with_options(self.src, self.dst, 6, 0x4000, &self.ip_opts, &seg)
        } else {
            let seg = support::udp(self.src.into(), self.dst.into(), self.ports, &self.body);
            ipv4_with_options(self.src, self.dst, 17, 0x4000, &self.ip_opts, &seg)
        }
    }

    fn check(&self, p: &Packet<'_>, len: usize) -> Result<(), String> {
        if (p.src, p.dst, p.ip_len) != (IpAddr::V4(self.src), IpAddr::V4(self.dst), len) {
            return Err(format!("addresses or length: {p:?}"));
        }
        match p.transport {
            Transport::Tcp(t) if self.tcp => {
                if (t.src_port, t.dst_port, t.seq, t.flags.0, t.payload)
                    != (self.ports.0, self.ports.1, self.seq, self.flags, &self.body[..])
                {
                    return Err(format!("tcp fields: {t:?}"));
                }
            }
            Transport::Udp(u) if !self.tcp => {
                if (u.src_port, u.dst_port, u.payload) != (self.ports.0, self.ports.1, &self.body[..]) {
                    return Err(format!("udp fields: {u:?}"));
                }
            }
            other => return Err(format!("wrong transport {other:?}")),
        }
        Ok(())
    }
}

#[tear_pbt::test]
fn ipv4_with_options_decodes_and_ignores_trailing_bytes() {
    property((v4_case(), payload()), |cx, (c, junk)| {
        cx.collect(if c.ip_opts.is_empty() { "no-ip-options" } else { "ip-options" });
        let packet = c.packet();
        let p = decode_ip(&packet).expect("a built packet decodes");
        prop_assert!(c.check(&p, packet.len()).is_ok(), "{:?}", c.check(&p, packet.len()));
        let mut padded = packet.clone();
        padded.extend_from_slice(&junk);
        prop_assert_eq!(decode_ip(&padded), Ok(p));
    })
    .check();
}

#[tear_pbt::test]
fn every_strict_prefix_of_a_packet_fails_to_decode() {
    property(v4_case(), |_cx, c| {
        let packet = c.packet();
        for cut in 0..packet.len() {
            prop_assert!(decode_ip(&packet[..cut]).is_err(), "prefix {cut} of {} decoded", packet.len());
        }
    })
    .check();
}

#[tear_pbt::test]
fn non_first_fragments_are_not_parsed_further() {
    property((v4_case(), gens::u16_range(1..=0x1fff), gens::bool()), |_cx, (c, offset, more)| {
        let seg = vec![0xde; 8];
        let frag = offset | if more { 0x2000 } else { 0 };
        let packet = ipv4_with_options(c.src, c.dst, 6, frag, &c.ip_opts, &seg);
        let p = decode_ip(&packet).expect("decodes");
        prop_assert_eq!(p.transport, Transport::Fragment { protocol: 6 });
    })
    .check();
}

#[tear_pbt::test]
fn ipv4_length_fields_are_validated() {
    property((gens::usize_range(0..=15), gens::u16_range(0..=80)), |_cx, (ihl, total)| {
        let mut p = vec![0u8; 80];
        p[0] = 0x40 | u8::try_from(ihl).expect("nibble");
        p[2..4].copy_from_slice(&total.to_be_bytes());
        let got = decode_ip(&p);
        if ihl < 5 || usize::from(total) < ihl * 4 {
            prop_assert_eq!(got, Err(DecodeError::BadLength("IPv4 header")));
        } else {
            prop_assert!(!matches!(got, Err(DecodeError::BadLength(_))), "{got:?}");
        }
    })
    .check();
}

/// One IPv6 extension header kind and the bytes of a well-formed header of it, `next` chained on.
fn ext_header(kind: u8, units: usize, next: u8) -> Vec<u8> {
    let len = if kind == 51 { (units + 2) * 4 } else { (units + 1) * 8 };
    let mut h = vec![0u8; len];
    h[0] = next;
    // AH counts 4-byte units less 2; the others 8-byte units less 1.
    h[1] = u8::try_from(units).expect("small");
    h
}

fn chain() -> Gen<Vec<(u8, usize)>> {
    gens::vec(gens::tuple((gens::constant_from([0u8, 43, 60, 51]), gens::usize_range(0..=3))), 0..=10)
}

fn v6_packet(chain: &[(u8, usize)], upper: u8, body: &[u8]) -> Vec<u8> {
    let mut rest = Vec::new();
    for (i, &(kind, units)) in chain.iter().enumerate() {
        let next = chain.get(i + 1).map_or(upper, |c| c.0);
        rest.extend_from_slice(&ext_header(kind, units, next));
    }
    rest.extend_from_slice(body);
    let first = chain.first().map_or(upper, |c| c.0);
    support::ipv6(Ipv6Addr::LOCALHOST, Ipv6Addr::UNSPECIFIED, first, &rest)
}

#[tear_pbt::test]
fn ipv6_extension_chain_is_followed_up_to_eight_headers() {
    property((chain(), payload(), gens::bool()), |cx, (chain, body, tcp)| {
        let (proto, seg) = if tcp {
            (6, tcp_with_options((1, 2), 3, 0x10, &[], &body))
        } else {
            (17, support::udp(Ipv6Addr::LOCALHOST.into(), Ipv6Addr::UNSPECIFIED.into(), (1, 2), &body))
        };
        let packet = v6_packet(&chain, proto, &seg);
        let got = decode_ip(&packet);
        // A hop-by-hop header with an empty payload is a jumbogram; not reachable here (payload > 0).
        if chain.len() <= 8 {
            cx.collect("within");
            let p = got.expect("a chain of at most 8 headers decodes");
            let inner = match p.transport {
                Transport::Tcp(t) if tcp => t.payload,
                Transport::Udp(u) if !tcp => u.payload,
                other => panic!("wrong transport {other:?}"),
            };
            prop_assert_eq!(inner, &body[..]);
            prop_assert_eq!(p.ip_len, packet.len());
        } else {
            cx.collect("over");
            prop_assert_eq!(got, Err(DecodeError::TooManyExtensionHeaders));
        }
    })
    .check();
}

#[tear_pbt::test]
fn ipv6_prefixes_fail_and_fragment_offsets_decide() {
    property(
        (
            chain().map(|mut c| {
                c.truncate(3);
                c
            }),
            gens::u16_range(0..=0x1fff),
            payload(),
        ),
        |cx, (chain, offset, body)| {
            let seg = support::udp(Ipv6Addr::LOCALHOST.into(), Ipv6Addr::UNSPECIFIED.into(), (1, 2), &body);
            let mut frag = vec![17, 0];
            frag.extend_from_slice(&(offset << 3).to_be_bytes());
            frag.extend_from_slice(&[0; 4]);
            frag.extend_from_slice(&seg);
            let mut chain = chain;
            chain.retain(|c| c.0 != 44);
            let packet = v6_packet(&chain, 44, &frag);
            let p = decode_ip(&packet).expect("decodes");
            if offset == 0 {
                cx.collect("first");
                prop_assert!(matches!(p.transport, Transport::Udp(u) if u.payload == &body[..]), "{:?}", p.transport);
            } else {
                cx.collect("later");
                prop_assert_eq!(p.transport, Transport::Fragment { protocol: 17 });
            }
            for cut in 0..packet.len() {
                prop_assert!(decode_ip(&packet[..cut]).is_err(), "prefix {cut} decoded");
            }
        },
    )
    .check();
}

#[tear_pbt::test]
fn tcp_header_options_are_skipped_and_bad_offsets_rejected() {
    property((options(), payload(), gens::usize_range(0..=15)), |_cx, (opts, body, offset)| {
        let seg = tcp_with_options((80, 443), 9, 0x12, &opts, &body);
        let t = parse_tcp(&seg).expect("a built segment parses");
        prop_assert_eq!(t.payload, &body[..]);
        let mut bad = seg.clone();
        bad[12] = u8::try_from(offset).expect("nibble") << 4;
        match parse_tcp(&bad) {
            Err(e) if offset < 5 => prop_assert_eq!(e, DecodeError::BadLength("TCP header")),
            Err(e) => prop_assert!(offset * 4 > bad.len(), "offset {offset} rejected: {e}"),
            Ok(t) => prop_assert_eq!(t.payload, &bad[offset * 4..]),
        }
        for cut in 0..20 {
            prop_assert!(parse_tcp(&seg[..cut]).is_err());
        }
    })
    .check();
}

#[tear_pbt::test]
fn udp_length_field_bounds_the_payload() {
    property((payload(), gens::u16_range(0..=40), payload()), |_cx, (body, claimed, junk)| {
        let mut d = support::udp(Ipv4Addr::LOCALHOST.into(), Ipv4Addr::LOCALHOST.into(), (5, 6), &body);
        d[4..6].copy_from_slice(&claimed.to_be_bytes());
        d.extend_from_slice(&junk);
        let all = [&body[..], &junk[..]].concat();
        match parse_udp(&d) {
            Err(e) if claimed < 8 => prop_assert_eq!(e, DecodeError::BadLength("UDP")),
            Err(e) => prop_assert!(false, "length {claimed} rejected: {e}"),
            Ok(u) => {
                let want = usize::from(claimed).saturating_sub(8).min(all.len());
                prop_assert_eq!(u.payload, &all[..want]);
            }
        }
    })
    .check();
}

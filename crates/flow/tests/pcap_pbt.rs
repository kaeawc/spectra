//! pcap: damaged captures yield a prefix of the records then one error, byte order does not
//! change what is read, and link-layer stripping returns the IP packet for every framing.

mod support;

use spectra_flow::{LinkType, PcapError, PcapReader, ip_payload};
use tear_pbt::prelude::*;

type Frames = Vec<(u64, Vec<u8>)>;

fn frames() -> Gen<Frames> {
    gens::vec(gens::tuple((gens::u64_range(0..=4_000_000_000_000_000), gens::vec(gens::u8_range(0..=255), 0..=24))), 0..=6)
}

fn file(big_endian: bool, nanos: bool, link: u32, frames: &Frames) -> Vec<u8> {
    let mut f = support::Pcap::new(big_endian, nanos, link);
    for (ts, data) in frames {
        f.record(*ts, data);
    }
    f.finish()
}

fn read(bytes: &[u8]) -> Vec<Result<(u64, Vec<u8>), PcapError>> {
    PcapReader::new(bytes).expect("header").map(|r| r.map(|r| (r.ts_micros, r.data.to_vec()))).collect()
}

#[tear_pbt::test]
fn a_cut_capture_reads_a_prefix_of_its_records_then_one_error() {
    property((frames(), gens::bool(), gens::bool(), gens::usize_range(0..=400)), |cx, (fr, be, nanos, cut)| {
        let bytes = file(be, nanos, 1, &fr);
        let cut = 24 + cut % (bytes.len() - 24 + 1);
        let got = read(&bytes[..cut]);
        let full: Vec<_> = read(&bytes).into_iter().map(|r| r.expect("whole file reads")).collect();
        let (oks, errs): (Vec<_>, Vec<_>) = got.into_iter().partition(Result::is_ok);
        cx.collect(if errs.is_empty() { "clean" } else { "errored" });
        let oks: Vec<_> = oks.into_iter().map(|r| r.expect("ok")).collect();
        prop_assert!(errs.len() <= 1, "{} errors", errs.len());
        prop_assert_eq!(&oks[..], &full[..oks.len()]);
        // A cut inside a record is the error; a cut between records is a clean shorter capture.
        prop_assert_eq!(
            errs.is_empty(),
            cut == bytes.len() || cut == 24 + full.iter().take(oks.len()).map(|r| 16 + r.1.len()).sum::<usize>()
        );
    })
    .check();
}

#[tear_pbt::test]
fn byte_order_and_timestamp_unit_do_not_change_the_records() {
    property(frames(), |_cx, fr| {
        // Whole microseconds survive the nanosecond encoding.
        let reads: Vec<_> =
            [(false, false), (true, false), (false, true), (true, true)].iter().map(|&(be, ns)| read(&file(be, ns, 1, &fr))).collect();
        prop_assert!(reads.windows(2).all(|w| w[0] == w[1]));
        let want: Vec<_> = fr.iter().map(|(ts, d)| Ok((*ts, d.clone()))).collect();
        prop_assert_eq!(&reads[0], &want);
    })
    .check();
}

#[tear_pbt::test]
fn link_type_ignores_the_fcs_bits_and_unknown_codes_are_kept() {
    property((gens::u32_range(0..=300), gens::u32_range(0..=0xffff)), |_cx, (code, fcs)| {
        let bytes = file(false, false, code | (fcs << 16), &Vec::new());
        let r = PcapReader::new(&bytes).expect("header");
        prop_assert_eq!(r.link_type(), LinkType::from_code(code));
        if !matches!(code, 0 | 1 | 101 | 108 | 228 | 229) {
            prop_assert_eq!(r.link_type(), LinkType::Other(code));
        }
    })
    .check();
}

#[tear_pbt::test]
fn a_header_that_is_not_a_classic_pcap_is_rejected() {
    property(gens::vec(gens::u8_range(0..=255), 0..=30), |cx, bytes| {
        let good = [[0xd4, 0xc3, 0xb2, 0xa1], [0xa1, 0xb2, 0xc3, 0xd4], [0x4d, 0x3c, 0xb2, 0xa1], [0xa1, 0xb2, 0x3c, 0x4d]];
        let magic = bytes.first_chunk::<4>().copied();
        let got = PcapReader::new(&bytes);
        match magic {
            Some(m) if good.contains(&m) && bytes.len() >= 24 => {
                cx.collect("valid");
                prop_assert!(got.is_ok());
            }
            Some(m) if good.contains(&m) => prop_assert!(matches!(got, Err(PcapError::Truncated(_))), "{:?}", got.err()),
            Some(_) => prop_assert!(matches!(got, Err(PcapError::BadMagic)), "{:?}", got.err()),
            None => prop_assert!(matches!(got, Err(PcapError::Truncated(_)))),
        }
    })
    .check();
}

fn ip_packet(v6: bool, body: &[u8]) -> Vec<u8> {
    let mut p = vec![if v6 { 0x60 } else { 0x45 }];
    p.extend_from_slice(body);
    p
}

/// An Ethernet frame with `tags` VLAN tags (0x8100 first, then 0x88a8 like QinQ outer-first).
fn tagged(ip: &[u8], tags: usize) -> Vec<u8> {
    let mut f = vec![0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01];
    for _ in 0..tags {
        f.extend_from_slice(&[0x81, 0x00, 0x00, 0x05]);
    }
    f.extend_from_slice(&if ip[0] >> 4 == 6 { [0x86, 0xdd] } else { [0x08, 0x00] });
    f.extend_from_slice(ip);
    f
}

#[tear_pbt::test]
fn link_layer_stripping_returns_the_ip_packet() {
    property(
        (gens::bool(), gens::vec(gens::u8_range(0..=255), 0..=20), gens::usize_range(0..=3), gens::u32_range(0..=u32::MAX)),
        |cx, (v6, body, tags, family)| {
            let ip = ip_packet(v6, &body);
            let eth = tagged(&ip, tags);
            if tags <= 2 {
                cx.collect("in-range");
                prop_assert_eq!(ip_payload(LinkType::Ethernet, &eth), Ok(&ip[..]));
            } else {
                prop_assert_eq!(ip_payload(LinkType::Ethernet, &eth), Err(PcapError::NotIp));
            }
            prop_assert_eq!(ip_payload(LinkType::Raw, &ip), Ok(&ip[..]));
            for (link, be) in [(LinkType::Null, false), (LinkType::Loop, true)] {
                let framed = support::loopback(&ip, family, be);
                prop_assert_eq!(ip_payload(link, &framed), Ok(&ip[..]));
            }
            prop_assert_eq!(ip_payload(LinkType::Other(147), &ip), Err(PcapError::UnsupportedLinkType(147)));
        },
    )
    .check();
}

#[tear_pbt::test]
fn short_or_non_ip_frames_are_errors_not_panics() {
    property(gens::vec(gens::u8_range(0..=255), 0..=20), |_cx, frame| {
        for link in [LinkType::Null, LinkType::Loop, LinkType::Ethernet, LinkType::Raw] {
            if let Ok(ip) = ip_payload(link, &frame) {
                prop_assert!(ip.len() <= frame.len());
                prop_assert!(frame.ends_with(ip), "{link:?} returned something that is not a tail");
            }
        }
        if frame.len() < 14 {
            prop_assert!(ip_payload(LinkType::Ethernet, &frame).is_err());
        }
    })
    .check();
}

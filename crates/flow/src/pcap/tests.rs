use super::*;

use crate::test_support as support;

fn capture(big_endian: bool, nanos: bool, link: u32) -> Vec<u8> {
    let mut p = support::Pcap::new(big_endian, nanos, link);
    p.record(1_000_002, &[0x45, 1, 2]);
    p.record(2_500_000, &[0x60]);
    p.finish()
}

#[test]
fn both_byte_orders_and_precisions_read_the_same() {
    for (be, nanos) in [(false, false), (true, false), (false, true), (true, true)] {
        let bytes = capture(be, nanos, 101);
        let r = PcapReader::new(&bytes).expect("header");
        assert_eq!(r.link_type(), LinkType::Raw);
        let recs: Vec<_> = r.map(|r| r.expect("record")).collect();
        assert_eq!(recs.len(), 2, "be={be} nanos={nanos}");
        assert_eq!((recs[0].ts_micros, recs[0].orig_len, recs[0].data), (1_000_002, 3, &[0x45, 1, 2][..]));
        assert_eq!(recs[1].ts_micros, 2_500_000);
    }
}

#[test]
fn bad_magic_and_truncation() {
    assert_eq!(PcapReader::new(&[0; 24]).err(), Some(PcapError::BadMagic));
    assert_eq!(PcapReader::new(&[0xd4, 0xc3]).err(), Some(PcapError::Truncated("file header")));
    let bytes = capture(false, false, 1);
    let mut r = PcapReader::new(&bytes[..bytes.len() - 1]).expect("header");
    assert!(r.next().expect("first").is_ok());
    assert_eq!(r.next(), Some(Err(PcapError::Truncated("record"))));
    assert_eq!(r.next(), None);
}

#[test]
fn link_layers() {
    let ip = [0x45, 0, 0, 20];
    assert_eq!(ip_payload(LinkType::Raw, &ip), Ok(&ip[..]));
    assert_eq!(ip_payload(LinkType::Ethernet, &support::ethernet(&ip, None)), Ok(&ip[..]));
    assert_eq!(ip_payload(LinkType::Ethernet, &support::ethernet(&ip, Some(5))), Ok(&ip[..]));
    assert_eq!(ip_payload(LinkType::Null, &support::loopback(&ip, 2, false)), Ok(&ip[..]));
    assert_eq!(ip_payload(LinkType::Loop, &support::loopback(&ip, 2, true)), Ok(&ip[..]));
    assert_eq!(ip_payload(LinkType::Other(105), &ip), Err(PcapError::UnsupportedLinkType(105)));
    let mut arp = support::ethernet(&ip, None);
    arp[12..14].copy_from_slice(&[0x08, 0x06]);
    assert_eq!(ip_payload(LinkType::Ethernet, &arp), Err(PcapError::NotIp));
    assert_eq!(ip_payload(LinkType::Ethernet, &[0; 13]), Err(PcapError::Truncated("Ethernet header")));
    assert_eq!(ip_payload(LinkType::Null, &[2, 0]), Err(PcapError::Truncated("loopback header")));
}

#[test]
fn fcs_bits_do_not_hide_the_link_type() {
    // 0x24000001: Ethernet with the FCS-present flag and a four-byte FCS length.
    let bytes = capture(false, false, 0x2400_0001);
    assert_eq!(PcapReader::new(&bytes).expect("header").link_type(), LinkType::Ethernet);
    let bytes = capture(true, false, 0x2400_0001);
    assert_eq!(PcapReader::new(&bytes).expect("header").link_type(), LinkType::Ethernet);
}

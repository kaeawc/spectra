use super::*;

use crate::test_support as support;
use crate::tls::{Ja4Transport, ja4, parse_client_hello};

use support::{QUIC_DCID, QUIC_V1, QUIC_V2, QuicKeys};

const RFC9001_INITIAL: &str = include_str!("../../testdata/quic_v1_client_initial.hex");
const RFC9369_INITIAL: &str = include_str!("../../testdata/quic_v2_client_initial.hex");

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.lines().filter(|l| !l.starts_with('#')).flat_map(|l| l.trim().bytes()).collect();
    digits.chunks(2).map(|p| u8::from_str_radix(std::str::from_utf8(p).expect("ascii"), 16).expect("hex")).collect()
}

fn keys(version: u32, dcid: &[u8]) -> QuicKeys {
    let k = InitialKeys::client(version, dcid).expect("keys");
    QuicKeys { key: k.key, iv: k.iv, hp: k.hp }
}

/// The ClientHello handshake message of a Chrome-shaped hello (the TLS record without its
/// header).
fn hello(sni: &str, ech: bool) -> Vec<u8> {
    support::chrome_hello(sni, &["h3"], ech)[5..].to_vec()
}

#[test]
fn rfc9001_client_keys() {
    assert_eq!(
        unhex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"),
        client_initial_secret(Version::V1, &QUIC_DCID).expect("secret")
    );
    let k = InitialKeys::client(QUIC_V1, &QUIC_DCID).expect("keys");
    assert_eq!(k.key.to_vec(), unhex("1f369613dd76d5467730efcbe3b1a22d"));
    assert_eq!(k.iv.to_vec(), unhex("fa044b2f42a3fd3b46fb255c"));
    assert_eq!(k.hp.to_vec(), unhex("9f50449e04a0e810283a1e9933adedd2"));
}

#[test]
fn rfc9369_client_keys() {
    assert_eq!(
        unhex("14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b"),
        client_initial_secret(Version::V2, &QUIC_DCID).expect("secret")
    );
    let k = InitialKeys::client(QUIC_V2, &QUIC_DCID).expect("keys");
    assert_eq!(k.key.to_vec(), unhex("8b1a0bc121284290a29e0971b5cd045d"));
    assert_eq!(k.iv.to_vec(), unhex("91f73e2351d8fa91660e909f"));
    assert_eq!(k.hp.to_vec(), unhex("45b95e15235d6f45a6b19cbcb0294ba9"));
}

fn assert_rfc_hello(initial: &Initial, version: u32) {
    assert_eq!(initial.version, version);
    assert_eq!(initial.dcid, QUIC_DCID);
    assert_eq!(initial.packet_number, 2);
    assert_eq!(initial.len, 1200);
    assert_eq!(initial.crypto.len(), 1);
    assert_eq!(initial.crypto[0].offset, 0);
    assert_eq!(initial.crypto[0].data.len(), 241);
    let h = parse_client_hello(&initial.crypto[0].data).expect("ClientHello");
    assert_eq!(h.sni.as_deref(), Some("example.com"));
    assert_eq!(h.alpn, vec![b"alpn".to_vec()]);
    // Two cipher suites, eleven extensions, ALPN "alpn".
    assert_eq!(&ja4(&h, Ja4Transport::Quic)[..10], "q13d0211an");
}

#[test]
fn rfc9001_client_initial_decrypts() {
    assert_rfc_hello(&decrypt_initial(&unhex(RFC9001_INITIAL), None).expect("decrypt"), QUIC_V1);
}

#[test]
fn rfc9369_client_initial_decrypts() {
    assert_rfc_hello(&decrypt_initial(&unhex(RFC9369_INITIAL), None).expect("decrypt"), QUIC_V2);
}

#[test]
fn the_builder_round_trips_through_decryption() {
    for version in [QUIC_V1, QUIC_V2] {
        let frames = support::crypto_frame(0, &hello("www.example.com", false));
        let packet = support::quic_initial(version, &QUIC_DCID, 0, &frames, &keys(version, &QUIC_DCID));
        let initial = decrypt_initial(&packet, None).expect("decrypt");
        assert_eq!(initial.crypto, vec![CryptoFrame { offset: 0, data: hello("www.example.com", false) }]);
    }
}

#[test]
fn keys_from_another_connection_id_do_not_decrypt() {
    let packet = unhex(RFC9001_INITIAL);
    assert_eq!(decrypt_initial(&packet, Some(&[1, 2, 3, 4])), Err(QuicError::Decrypt));
    let mut flipped = packet.clone();
    *flipped.last_mut().expect("byte") ^= 1;
    assert_eq!(decrypt_initial(&flipped, None), Err(QuicError::Decrypt));
}

#[test]
fn other_packets_are_typed_errors() {
    let packet = unhex(RFC9001_INITIAL);
    let mut short = packet.clone();
    short[0] = 0x40;
    assert_eq!(decrypt_initial(&short, None), Err(QuicError::NotLongHeader));
    assert_eq!(decrypt_initial(&[], None), Err(QuicError::NotLongHeader));
    let mut negotiation = packet.clone();
    negotiation[1..5].copy_from_slice(&[0; 4]);
    assert_eq!(decrypt_initial(&negotiation, None), Err(QuicError::UnsupportedVersion(0)));
    let mut draft = packet.clone();
    draft[1..5].copy_from_slice(&[0xff, 0, 0, 29]);
    assert_eq!(decrypt_initial(&draft, None), Err(QuicError::UnsupportedVersion(0xff00_001d)));
    // v1 Retry (type 3) and Handshake (type 2).
    for first in [0xf0, 0xe0] {
        let mut other = packet.clone();
        other[0] = first;
        assert_eq!(decrypt_initial(&other, None), Err(QuicError::NotInitial));
    }
    // A v1 Initial's type bits mean 0-RTT under v2.
    let mut v2 = packet.clone();
    v2[1..5].copy_from_slice(&QUIC_V2.to_be_bytes());
    assert_eq!(decrypt_initial(&v2, None), Err(QuicError::NotInitial));
    let mut long_cid = packet;
    long_cid[5] = 21;
    assert_eq!(decrypt_initial(&long_cid, None), Err(QuicError::Malformed("connection ID")));
}

#[test]
fn every_truncation_fails_without_panicking() {
    let packet = unhex(RFC9001_INITIAL);
    for n in 0..packet.len() {
        assert!(decrypt_initial(&packet[..n], None).is_err(), "prefix {n} decrypted");
    }
}

#[test]
fn coalesced_initials_are_all_read() {
    let k = keys(QUIC_V1, &QUIC_DCID);
    let hs = hello("www.example.com", false);
    let mut datagram = support::quic_initial(QUIC_V1, &QUIC_DCID, 0, &support::crypto_frame(0, &hs[..100]), &k);
    datagram.extend(support::quic_initial(QUIC_V1, &QUIC_DCID, 1, &support::crypto_frame(100, &hs[100..]), &k));
    // Junk after the packets is not a packet.
    datagram.extend_from_slice(&[0; 7]);
    let initials = decrypt_initials(&datagram, None).expect("decrypt");
    assert_eq!(initials.iter().map(|i| i.packet_number).collect::<Vec<_>>(), vec![0, 1]);
}

#[test]
fn coalesced_initials_derive_their_keys_once() {
    let k = keys(QUIC_V1, &QUIC_DCID);
    let datagram: Vec<u8> = (0..8).flat_map(|pn| support::quic_initial(QUIC_V1, &QUIC_DCID, pn, &[0x01], &k)).collect();
    let mut cache = KeyCache::default();
    let initials = decrypt_all_cached(&datagram, None, None, &mut cache).expect("decrypt");
    assert_eq!(initials.len(), 8);
    assert_eq!(cache.derived, 1);
    // Another datagram on the same connection reuses them; a new version or connection ID does not.
    decrypt_all_cached(&datagram, Some(&QUIC_DCID), Some(7), &mut cache).expect("decrypt");
    assert_eq!(cache.derived, 1);
    let v2 = support::quic_initial(QUIC_V2, &QUIC_DCID, 0, &[0x01], &keys(QUIC_V2, &QUIC_DCID));
    decrypt_all_cached(&v2, None, None, &mut cache).expect("decrypt");
    assert_eq!(cache.derived, 2);
    let other = [7u8; 8];
    let rekeyed = support::quic_initial(QUIC_V2, &other, 0, &[0x01], &keys(QUIC_V2, &other));
    decrypt_all_cached(&rekeyed, None, None, &mut cache).expect("decrypt");
    assert_eq!(cache.derived, 3);
}

#[test]
fn frames_initials_may_carry_are_skipped() {
    let mut payload = vec![0x00, 0x00, 0x01];
    // ACK: largest 5, delay 0, one extra range, first range 1, gap 0, length 1.
    payload.extend_from_slice(&[0x02, 5, 0, 1, 1, 0, 1]);
    // ACK with ECN counts.
    payload.extend_from_slice(&[0x03, 5, 0, 0, 1, 1, 2, 3]);
    payload.extend(support::crypto_frame(64, b"abc"));
    payload.extend_from_slice(&[0x1c, 0x0a, 0x06, 0]);
    payload.extend(support::crypto_frame(0, b"ignored after the close"));
    assert_eq!(crypto_frames(&payload), Ok(vec![CryptoFrame { offset: 64, data: b"abc".to_vec() }]));
    // A STREAM frame does not belong in an Initial; nor does a truncated CRYPTO frame.
    assert_eq!(crypto_frames(&[0x08, 0, 0]), Err(QuicError::Frame));
    assert_eq!(crypto_frames(&[0x06, 0, 5, 1]), Err(QuicError::Frame));
    assert_eq!(crypto_frames(&[0x02, 0, 0, 0x3f, 0]), Err(QuicError::Frame));
}

#[test]
fn crypto_stream_reassembles_out_of_order_and_overlapping_frames() {
    let hs = hello("www.example.com", false);
    let mut s = CryptoStream::default();
    let frame = |at: usize, end: usize| CryptoFrame { offset: at as u64, data: hs[at..end].to_vec() };
    s.add(&frame(300, hs.len()), 8192).expect("add");
    s.add(&frame(100, 320), 8192).expect("add");
    assert_eq!(s.handshake(8192), Ok(None));
    s.add(&frame(0, 150), 8192).expect("add");
    assert_eq!(s.handshake(8192), Ok(Some(hs.as_slice())));
    // Past the bound, by a frame or by the declared length.
    assert!(CryptoStream::default().add(&frame(0, 100), 99).is_none());
    let mut s = CryptoStream::default();
    s.add(&frame(0, 4), 64).expect("add");
    assert_eq!(s.handshake(64), Err(()));
    // Too many pieces.
    let mut s = CryptoStream::default();
    let pieces: Vec<Option<()>> = (0..=MAX_RANGES).map(|i| s.add(&CryptoFrame { offset: 2 * i as u64 + 1, data: vec![0] }, 8192)).collect();
    assert_eq!(pieces.last(), Some(&None));
}

#[test]
fn assembly_reads_a_hello_split_across_initials() {
    let k = keys(QUIC_V1, &QUIC_DCID);
    let hs = hello("www.example.com", false);
    // Chrome-style: the second half first, in a separate datagram.
    let first = support::quic_initial(QUIC_V1, &QUIC_DCID, 0, &support::crypto_frame(200, &hs[200..]), &k);
    let second = support::quic_initial(QUIC_V1, &QUIC_DCID, 1, &support::crypto_frame(0, &hs[..200]), &k);
    let mut a = Assembly::default();
    assert_eq!(a.step(&first, 8192), Outcome::Pending);
    assert_eq!(a.step(&second, 8192), Outcome::Hello(hs));
    assert_eq!(a, Assembly::Done);
}

#[test]
fn assembly_keeps_the_first_connection_ids_keys() {
    let k = keys(QUIC_V1, &QUIC_DCID);
    let hs = hello("www.example.com", false);
    let first = support::quic_initial(QUIC_V1, &QUIC_DCID, 0, &support::crypto_frame(0, &hs[..200]), &k);
    // After the server's Initial the client addresses the server's connection ID, still under
    // the original keys.
    let second = support::quic_initial(QUIC_V1, &[9; 4], 1, &support::crypto_frame(200, &hs[200..]), &k);
    let mut a = Assembly::default();
    assert_eq!(a.step(&first, 8192), Outcome::Pending);
    assert_eq!(a.step(&second, 8192), Outcome::Hello(hs));
}

#[test]
fn assembly_follows_a_retry_to_the_new_connection_ids_keys() {
    let hs = hello("www.example.com", false);
    let (a, b, c) = (QUIC_DCID.to_vec(), vec![0xb0; 8], vec![0xc0; 4]);
    let first = support::quic_initial(QUIC_V1, &a, 0, &support::crypto_frame(0, &hs[..100]), &keys(QUIC_V1, &a));
    // After a Retry the client addresses the Retry's connection ID and derives keys from it.
    let second = support::quic_initial(QUIC_V1, &b, 1, &support::crypto_frame(100, &hs[100..200]), &keys(QUIC_V1, &b));
    // After the server's Initial it addresses the server's connection ID, still under keys B.
    let third = support::quic_initial(QUIC_V1, &c, 2, &support::crypto_frame(200, &hs[200..]), &keys(QUIC_V1, &b));
    let mut asm = Assembly::default();
    assert_eq!(asm.step(&first, 8192), Outcome::Pending);
    assert_eq!(asm.step(&second, 8192), Outcome::Pending);
    assert!(matches!(&asm, Assembly::Buffering { key_dcid, .. } if *key_dcid == b));
    assert_eq!(asm.step(&third, 8192), Outcome::Hello(hs));
}

#[test]
fn packet_numbers_are_expanded_next_to_the_largest_seen() {
    // RFC 9000 A.3's example.
    assert_eq!(decode_packet_number(Some(0xa82f_30ea), 0x9b32, 2), 0xa82f_9b32);
    assert_eq!(decode_packet_number(None, 0xff, 1), 0xff);
    assert_eq!(decode_packet_number(Some(255), 0x00, 1), 256);
    assert_eq!(decode_packet_number(Some(256), 0xff, 1), 255);
    // Past the packet-number space it neither overflows nor panics.
    assert_eq!(decode_packet_number(Some(u64::MAX), 0x01, 1), !0xff_u64 | 1);

    let k = keys(QUIC_V1, &QUIC_DCID);
    let hs = hello("www.example.com", false);
    let first = support::quic_initial_pn(QUIC_V1, &QUIC_DCID, 255, 1, &support::crypto_frame(0, &hs[..200]), &k);
    let second = support::quic_initial_pn(QUIC_V1, &QUIC_DCID, 256, 1, &support::crypto_frame(200, &hs[200..]), &k);
    // Across datagrams.
    let mut a = Assembly::default();
    assert_eq!(a.step(&first, 8192), Outcome::Pending);
    assert_eq!(a.step(&second, 8192), Outcome::Hello(hs));
    // Across packets coalesced in one datagram.
    let mut datagram = first;
    datagram.extend(second);
    let initials = decrypt_initials(&datagram, None).expect("decrypt");
    assert_eq!(initials.iter().map(|i| i.packet_number).collect::<Vec<_>>(), vec![255, 256]);
}

#[test]
fn a_long_header_too_short_for_a_version_is_not_quic() {
    for runt in [&[0xc0][..], &[0xc0, 0], &[0xff, 0, 0, 0]] {
        assert_eq!(decrypt_initial(runt, None), Err(QuicError::Truncated("version")));
        let mut a = Assembly::default();
        assert_eq!(a.step(runt, 8192), Outcome::Pending);
        assert_eq!(a, Assembly::Waiting(1));
        assert!(matches!(a.step(&unhex(RFC9001_INITIAL), 8192), Outcome::Hello(_)));
    }
    // Cut off after a supported version, it is a broken Initial.
    let mut a = Assembly::default();
    assert_eq!(a.step(&[0xc0, 0, 0, 0, 1], 8192), Outcome::Failed);
    assert_eq!(a, Assembly::Done);
}

#[test]
fn assembly_waits_out_version_negotiation_and_ignores_non_quic() {
    let mut unknown = unhex(RFC9001_INITIAL);
    unknown[1..5].copy_from_slice(&[0x1a, 0x2a, 0x3a, 0x4a]);
    let mut a = Assembly::default();
    assert_eq!(a.step(&unknown, 8192), Outcome::Pending);
    assert!(matches!(a.step(&unhex(RFC9001_INITIAL), 8192), Outcome::Hello(_)));

    let mut a = Assembly::default();
    assert_eq!(a.step(b"\x40short header", 8192), Outcome::Pending);
    assert_eq!(a, Assembly::Done);
    let mut a = Assembly::default();
    for _ in 0..=MAX_MISSES {
        assert_eq!(a.step(&unknown, 8192), Outcome::Pending);
    }
    assert_eq!(a, Assembly::Done);
}

#[test]
fn assembly_fails_on_an_undecryptable_initial_and_past_the_bound() {
    let mut corrupt = unhex(RFC9001_INITIAL);
    corrupt[100] ^= 1;
    assert_eq!(Assembly::default().step(&corrupt, 8192), Outcome::Failed);
    assert_eq!(Assembly::default().step(&unhex(RFC9001_INITIAL), 100), Outcome::Failed);
}

#[test]
fn ech_inside_quic_is_flagged() {
    let packet = support::quic_initial(
        QUIC_V2,
        &QUIC_DCID,
        0,
        &support::crypto_frame(0, &hello("public.example.com", true)),
        &keys(QUIC_V2, &QUIC_DCID),
    );
    let initial = decrypt_initial(&packet, None).expect("decrypt");
    let h = parse_client_hello(&initial.crypto[0].data).expect("ClientHello");
    assert!(h.ech);
    assert_eq!(h.sni.as_deref(), Some("public.example.com"));
}

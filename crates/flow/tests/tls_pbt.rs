//! tls: ClientHello parsing under truncation and damage, and the JA4 fingerprint's invariants
//! (GREASE and ordering insensitivity, shape, the 99 cap) checked against a small model.

mod support;

use sha2::{Digest, Sha256};
use spectra_flow::tls::is_grease;
use spectra_flow::{ClientHello, Ja4Transport, ja4, parse_client_hello, parse_client_hello_record};
use tear_pbt::prelude::*;

const GREASE: [u16; 4] = [0x0a0a, 0x2a2a, 0x7a7a, 0xfafa];

fn u16s() -> Gen<u16> {
    gens::frequency([
        (3, gens::constant_from([0x1301u16, 0xc02b, 0x002f, 0x0000, 0x0010, 0x000d, 0x002b, 0x0403, 0x0304])),
        (1, gens::u16_range(0..=u16::MAX)),
    ])
}

fn hello() -> Gen<ClientHello> {
    gens::tuple((
        gens::constant_from([0x0303u16, 0x0301, 0x0300, 0x0002, 0xfeff, 0x1234]),
        gens::vec(u16s(), 0..=12),
        gens::vec(u16s(), 0..=12),
        gens::vec(gens::vec(gens::u8_range(0..=255), 0..=4), 0..=3),
        gens::vec(gens::constant_from([0x0304u16, 0x0303, 0x0302, 0x0a0a, 0x0100]), 0..=3),
        gens::vec(u16s(), 0..=6),
    ))
    .map(|(legacy_version, cipher_suites, extensions, alpn, supported_versions, signature_algorithms)| ClientHello {
        legacy_version,
        cipher_suites,
        extensions,
        sni: None,
        alpn,
        supported_versions,
        signature_algorithms,
        ech: false,
    })
}

/// `values` with GREASE entries inserted at `at` positions (modulo the new length).
fn with_grease(values: &[u16], inserts: &[(usize, usize)]) -> Vec<u16> {
    let mut out = values.to_vec();
    for &(at, g) in inserts {
        out.insert(at % (out.len() + 1), GREASE[g % GREASE.len()]);
    }
    out
}

fn rotated(values: &[u16], by: usize) -> Vec<u16> {
    let mut v = values.to_vec();
    if !v.is_empty() {
        let n = by % v.len();
        v.rotate_left(n);
    }
    v
}

#[tear_pbt::test]
fn ja4_has_a_fixed_shape() {
    property(hello(), |_cx, h| {
        for t in [Ja4Transport::Tcp, Ja4Transport::Quic, Ja4Transport::Dtls] {
            let fp = ja4(&h, t);
            prop_assert_eq!(fp.len(), 36, "{}", fp);
            let parts: Vec<&str> = fp.split('_').collect();
            prop_assert_eq!(parts.len(), 3);
            prop_assert_eq!((parts[0].len(), parts[1].len(), parts[2].len()), (10, 12, 12));
            prop_assert!(parts[1].bytes().chain(parts[2].bytes()).all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            let first = parts[0].as_bytes()[0];
            prop_assert_eq!(
                first,
                match t {
                    Ja4Transport::Tcp => b't',
                    Ja4Transport::Quic => b'q',
                    Ja4Transport::Dtls => b'd',
                }
            );
        }
    })
    .check();
}

#[tear_pbt::test]
fn ja4_ignores_grease_and_the_order_of_ciphers_and_extensions() {
    let inserts = || gens::vec(gens::tuple((gens::usize_range(0..=40), gens::usize_range(0..=3))), 0..=4);
    property(
        (hello(), inserts(), inserts(), inserts(), gens::usize_range(0..=40), gens::usize_range(0..=40)),
        |_cx, (h, gc, ge, gs, rc, re)| {
            let mut other = h.clone();
            other.cipher_suites = rotated(&with_grease(&h.cipher_suites, &gc), rc);
            other.extensions = rotated(&with_grease(&h.extensions, &ge), re);
            other.signature_algorithms = with_grease(&h.signature_algorithms, &gs);
            other.supported_versions = with_grease(&h.supported_versions, &gs);
            prop_assert_eq!(ja4(&h, Ja4Transport::Tcp), ja4(&other, Ja4Transport::Tcp));
        },
    )
    .check();
}

#[tear_pbt::test]
fn ja4_a_part_counts_what_it_says() {
    property(hello(), |_cx, h| {
        let fp = ja4(&h, Ja4Transport::Quic);
        let ciphers = h.cipher_suites.iter().filter(|&&c| !is_grease(c)).count();
        let exts = h.extensions.iter().filter(|&&e| !is_grease(e)).count();
        prop_assert_eq!(&fp[4..8], format!("{:02}{:02}", ciphers.min(99), exts.min(99)));
        let sni = if h.extensions.contains(&0) { 'd' } else { 'i' };
        prop_assert_eq!(fp.as_bytes()[3], sni as u8);
    })
    .check();
}

#[tear_pbt::test]
fn ja4_counts_saturate_at_99() {
    property(gens::usize_range(95..=104), |_cx, n| {
        let h =
            ClientHello { cipher_suites: (1..=n as u16).collect(), extensions: (100..100 + n as u16).collect(), ..ClientHello::default() };
        let fp = ja4(&h, Ja4Transport::Tcp);
        let want = format!("{:02}{:02}", n.min(99), n.min(99));
        prop_assert_eq!(&fp[4..8], want);
    })
    .check();
}

/// An independent model of the cipher hash: sorted, comma-joined 4-digit hex, SHA-256 prefix.
fn model_b(ciphers: &[u16]) -> String {
    let mut c: Vec<u16> = ciphers.iter().copied().filter(|&c| !is_grease(c)).collect();
    c.sort_unstable();
    if c.is_empty() {
        return "000000000000".to_owned();
    }
    let raw = c.iter().map(|v| format!("{v:04x}")).collect::<Vec<_>>().join(",");
    Sha256::digest(raw.as_bytes()).iter().take(6).map(|b| format!("{b:02x}")).collect()
}

#[tear_pbt::test]
fn ja4_b_matches_the_model() {
    property(hello(), |_cx, h| {
        let fp = ja4(&h, Ja4Transport::Tcp);
        prop_assert_eq!(&fp[11..23], model_b(&h.cipher_suites));
    })
    .check();
}

fn chrome(sni: &str) -> Vec<u8> {
    support::chrome_hello(sni, &["h2", "http/1.1"], false)
}

#[tear_pbt::test]
fn truncated_client_hello_is_an_error_not_a_panic() {
    property(gens::usize_range(0..=400), |cx, cut| {
        let record = chrome("www.example.com");
        let cut = cut % (record.len() + 1);
        let whole = cut == record.len();
        cx.collect(if whole { "whole" } else { "cut" });
        let by_record = parse_client_hello_record(&record[..cut]);
        let by_handshake = parse_client_hello(&record[5.min(cut)..cut]);
        prop_assert_eq!(by_record.is_ok(), whole);
        prop_assert_eq!(by_handshake.is_ok(), whole);
    })
    .check();
}

#[tear_pbt::test]
fn damaged_client_hello_keeps_its_invariants() {
    let flips = gens::vec(gens::tuple((gens::usize_range(0..=4096), gens::u8_range(1..=255))), 1..=4);
    property((gens::string_of(gens::char_range('A'..='z'), 1..=12), flips), |cx, (sni, flips)| {
        let mut record = chrome(&sni);
        for (at, x) in flips {
            let i = at % record.len();
            record[i] ^= x;
        }
        let Ok(h) = parse_client_hello_record(&record) else {
            cx.collect("err");
            return;
        };
        cx.collect("ok");
        if let Some(name) = &h.sni {
            prop_assert_eq!(name.clone(), name.to_ascii_lowercase());
        }
        prop_assert_eq!(ja4(&h, Ja4Transport::Tcp).len(), 36);
        // The record's handshake is the same message.
        prop_assert_eq!(parse_client_hello(&record[5..]), Ok(h));
    })
    .check();
}

#[tear_pbt::test]
fn sni_comes_back_lowercased() {
    property(gens::string_of(gens::char_range('A'..='z'), 1..=20), |_cx, sni| {
        let h = parse_client_hello_record(&chrome(&sni)).expect("a built hello parses");
        prop_assert_eq!(h.sni, Some(sni.to_ascii_lowercase()));
    })
    .check();
}

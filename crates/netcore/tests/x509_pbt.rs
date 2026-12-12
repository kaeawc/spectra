//! x509: PEM extraction, the certificate reader under damage, signature checks against ring
//! (the ECDSA verifier is a hand-written big-integer port), and the address and time texts.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

use base64::Engine as _;
use jiff::Timestamp;
use jiff::tz::{Offset, TimeZone};
use ring::signature::{ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, UnparsedPublicKey, VerificationAlgorithm};
use spectra_base::fs::{Fs as _, OsFs};
use spectra_netcore::verify::{host_candidate, rfc3339};
use spectra_netcore::x509::{Certificate, PublicKey, check_signature, ip_string, pem_certificates, pem_pool_certificates};
use tear_pbt::prelude::*;

/// The recorded certificates by name: DER bytes.
fn fixtures() -> &'static Vec<(String, Vec<u8>)> {
    static CERTS: OnceLock<Vec<(String, Vec<u8>)>> = OnceLock::new();
    CERTS.get_or_init(|| {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contract/cases/network-diagnose/json-sweep/case.json");
        let raw = OsFs.read(&path).expect("json-sweep case.json");
        let v: serde_json::Value = serde_json::from_slice(&raw).expect("case.json");
        v["certs"]
            .as_object()
            .expect("certs")
            .iter()
            .filter_map(|(k, pem)| Some((k.clone(), pem_certificates(pem.as_str()?.as_bytes()).into_iter().next()?)))
            .collect()
    })
}

fn der(name: &str) -> &'static [u8] {
    &fixtures().iter().find(|(n, _)| n == name).unwrap_or_else(|| panic!("no fixture {name}")).1
}

// --- PEM ---------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Block {
    kind: &'static str,
    body: Vec<u8>,
    headers: bool,
    bad_base64: bool,
}

fn block() -> Gen<Block> {
    let body = gens::vec(gens::u8_range(0..=255), 0..=40);
    gens::tuple((
        gens::frequency([(4, gens::constant("CERTIFICATE")), (1, gens::constant("PRIVATE KEY"))]),
        body,
        gens::bool(),
        gens::bool(),
    ))
    .map(|(kind, body, headers, bad_base64)| Block { kind, body, headers, bad_base64 })
}

fn encode(b: &Block, width: usize, eol: &str) -> String {
    let b64 = if b.bad_base64 { "!!!!".to_owned() } else { base64::engine::general_purpose::STANDARD.encode(&b.body) };
    let mut s = format!("-----BEGIN {}-----{eol}", b.kind);
    if b.headers {
        s.push_str(&format!("Proc-Type: 4,ENCRYPTED{eol}{eol}"));
    }
    for chunk in b64.as_bytes().chunks(width) {
        s.push_str(std::str::from_utf8(chunk).expect("ascii"));
        s.push_str(eol);
    }
    s.push_str(&format!("-----END {}-----{eol}", b.kind));
    s
}

#[tear_pbt::test]
fn pem_certificates_come_back_in_order_whatever_surrounds_them() {
    let layout = gens::tuple((
        gens::constant_from([16usize, 64, 76]),
        gens::constant_from(["\n", "\r\n"]),
        gens::constant_from(["", "note: ok\n", "\n\n"]),
    ));
    property((gens::vec(block(), 0..=4), layout), |cx, (blocks, (width, eol, between))| {
        let text: String = blocks.iter().map(|b| format!("{between}{}", encode(b, width, eol))).collect();
        let want: Vec<Vec<u8>> = blocks.iter().filter(|b| b.kind == "CERTIFICATE" && !b.bad_base64).map(|b| b.body.clone()).collect();
        let pool: Vec<Vec<u8>> =
            blocks.iter().filter(|b| b.kind == "CERTIFICATE" && !b.bad_base64 && !b.headers).map(|b| b.body.clone()).collect();
        cx.collect(if want.is_empty() { "none" } else { "some" });
        // A block with a `Proc-Type:` header line carries no certificate for the pool, but the
        // plain extractor keeps it.
        prop_assert_eq!(pem_pool_certificates(text.as_bytes()), pool);
        let plain = pem_certificates(text.as_bytes());
        prop_assert_eq!(plain.len(), want.len());
    })
    .check();
}

#[tear_pbt::test]
fn pem_extraction_never_panics_on_marker_soup() {
    let word = gens::constant_from([
        "-----BEGIN CERTIFICATE-----",
        "-----END CERTIFICATE-----",
        "-----",
        "BEGIN ",
        "END ",
        "AAAA",
        "Zm9v",
        "\n",
        "\r\n",
        ":",
        "x",
    ]);
    property(gens::vec(word, 0..=12), |_cx, words| {
        let text = words.concat();
        let all = pem_certificates(text.as_bytes());
        let pool = pem_pool_certificates(text.as_bytes());
        prop_assert!(pool.len() <= all.len());
    })
    .check();
}

// --- The certificate reader ----------------------------------------------------------------

fn name() -> Gen<&'static str> {
    gens::constant_from(["root", "selfsigned", "api", "soon", "old", "ss-p224", "ss-p521", "issuing", "zscaler-root", "nc-ca"])
}

#[tear_pbt::test]
fn a_cut_or_extended_certificate_does_not_parse() {
    property((name(), gens::usize_range(0..=2000), gens::vec(gens::u8_range(0..=255), 0..=4)), |cx, (n, cut, junk)| {
        let whole = der(n);
        if junk.is_empty() {
            cx.collect("cut");
            let cut = cut % whole.len();
            prop_assert!(Certificate::parse(&whole[..cut]).is_err(), "{n}: prefix {cut} of {} parsed", whole.len());
        } else {
            cx.collect("extended");
            let mut longer = whole.to_vec();
            longer.extend_from_slice(&junk);
            prop_assert!(Certificate::parse(&longer).is_err(), "{n}: trailing bytes accepted");
        }
    })
    .check();
}

#[tear_pbt::test]
fn a_damaged_certificate_that_parses_still_reads_consistently() {
    let flips = gens::vec(gens::tuple((gens::usize_range(0..=2000), gens::u8_range(1..=255))), 1..=3);
    property((name(), flips), |cx, (n, flips)| {
        let mut bytes = der(n).to_vec();
        for (at, x) in flips {
            let i = at % bytes.len();
            bytes[i] ^= x;
        }
        let Ok(c) = Certificate::parse(&bytes) else {
            cx.collect("err");
            return;
        };
        cx.collect("ok");
        prop_assert_eq!(c.raw.clone(), bytes);
        prop_assert!((1..=3).contains(&c.version), "version {}", c.version);
        prop_assert!(c.max_path_len >= -1);
        prop_assert!(c.serial.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        let _ = (c.is_self_signed(), c.key_detail(), c.subject.to_string());
        let _ = check_signature(c.signature_algorithm, &c.raw_tbs, &c.signature, &c.public_key, true);
    })
    .check();
}

// --- Signatures: the hand-written ECDSA against ring --------------------------------------------

/// Self-signed certificates: the signature, the signed bytes and the key that made them.
const SELF_SIGNED: [&str; 7] = ["selfsigned", "root", "ss-p224", "ss-p521", "ss-sha512", "old-root", "issuing-fake-ec"];

fn signed(name: &str) -> &'static Certificate {
    static PARSED: OnceLock<Vec<(&'static str, Certificate)>> = OnceLock::new();
    let all = PARSED.get_or_init(|| SELF_SIGNED.iter().map(|n| (*n, Certificate::parse(der(n)).expect("fixture parses"))).collect());
    &all.iter().find(|(n, _)| *n == name).expect("a self-signed fixture").1
}

fn ring_alg(c: &Certificate) -> Option<&'static dyn VerificationAlgorithm> {
    match (c.signature_algorithm.go_string(), c.key_detail().1) {
        ("ECDSA-SHA256", 256) => Some(&ECDSA_P256_SHA256_ASN1),
        ("ECDSA-SHA384", 384) => Some(&ECDSA_P384_SHA384_ASN1),
        _ => None,
    }
}

/// Seven fixed inputs, so a plain test: a property over them would only repeat the same checks.
#[test]
fn untouched_self_signatures_verify() {
    for n in SELF_SIGNED {
        let s = signed(n);
        let got = check_signature(s.signature_algorithm, &s.raw_tbs, &s.signature, &s.public_key, true);
        assert!(got.is_ok(), "{n}: {got:?}");
    }
}

/// What to damage: the signed bytes, the signature, or the key's point.
#[derive(Clone, Copy, Debug)]
enum Target {
    Signed,
    Signature,
    Point,
}

#[tear_pbt::test]
fn ecdsa_agrees_with_ring_on_damaged_inputs() {
    let target = gens::constant_from([Target::Signed, Target::Signature, Target::Point]);
    let flips = gens::vec(gens::tuple((gens::usize_range(0..=600), gens::u8_range(1..=255))), 0..=2);
    property((gens::constant_from(SELF_SIGNED), target, flips, gens::option(gens::usize_range(0..=600))), |cx, (n, target, flips, cut)| {
        let c = signed(n);
        let (mut tbs, mut sig) = (c.raw_tbs.clone(), c.signature.clone());
        let mut key = c.public_key.clone();
        let PublicKey::Ecdsa { point, .. } = &mut key else { panic!("{n} has an ECDSA key") };
        let victim = match target {
            Target::Signed => &mut tbs,
            Target::Signature => &mut sig,
            Target::Point => point,
        };
        for (at, x) in flips {
            let i = at % victim.len();
            victim[i] ^= x;
        }
        if let Some(cut) = cut {
            let len = victim.len();
            victim.truncate(cut % len);
        }
        let ours = check_signature(c.signature_algorithm, &tbs, &sig, &key, true).is_ok();
        let PublicKey::Ecdsa { point, .. } = &key else { unreachable!() };
        let Some(alg) = ring_alg(c) else {
            // P-224 and P-521 have no ring counterpart: all that is checked is that damage is caught.
            cx.collect("no-ring");
            let PublicKey::Ecdsa { point: original, .. } = &c.public_key else { unreachable!() };
            if tbs != c.raw_tbs || sig != c.signature || point != original {
                prop_assert!(!ours, "{n}: damaged input verified");
            }
            return;
        };
        cx.collect(if ours { "accepted" } else { "rejected" });
        let theirs = UnparsedPublicKey::new(alg, point).verify(&tbs, &sig).is_ok();
        prop_assert_eq!(ours, theirs, "{n} {target:?}");
    })
    .check();
}

// --- Text helpers ---------------------------------------------------------------------------

#[tear_pbt::test]
fn ip_string_prints_mapped_addresses_as_ipv4() {
    property(
        (gens::u8_range(0..=255), gens::u8_range(0..=255), gens::u8_range(0..=255), gens::u8_range(0..=255), gens::bool()),
        |_cx, (a, b, c, d, mapped)| {
            let v4 = Ipv4Addr::new(a, b, c, d);
            prop_assert_eq!(ip_string(&IpAddr::V4(v4)), v4.to_string());
            if mapped {
                prop_assert_eq!(ip_string(&IpAddr::V6(v4.to_ipv6_mapped())), v4.to_string());
            } else {
                let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, u16::from(a), u16::from(b), u16::from(c), u16::from(d));
                prop_assert_eq!(ip_string(&IpAddr::V6(v6)), v6.to_string());
            }
        },
    )
    .check();
}

#[tear_pbt::test]
fn host_candidate_strips_one_pair_of_brackets() {
    let host = gens::string_of(gens::constant_from(['[', ']', 'a', ':', '1', '.']), 0..=6);
    property(host, |_cx, h| {
        let got = host_candidate(&h);
        if h.len() >= 3 && h.starts_with('[') && h.ends_with(']') {
            prop_assert_eq!(got, &h[1..h.len() - 1]);
        } else {
            prop_assert_eq!(got, h.as_str());
        }
    })
    .check();
}

#[tear_pbt::test]
fn rfc3339_parses_back_to_the_same_second() {
    property(
        (gens::i64_range(0..=253_402_100_000), gens::i32_range(0..=999_999_999), gens::i32_range(-23 * 60 - 59..=23 * 60 + 59)),
        |cx, (secs, nanos, offset_min)| {
            let t = Timestamp::new(secs, nanos).expect("in range");
            let tz = TimeZone::fixed(Offset::from_seconds(offset_min * 60).expect("offset"));
            let text = rfc3339(t, &tz);
            cx.collect(if offset_min == 0 { "utc" } else { "offset" });
            let back: Timestamp = text.parse().expect("an RFC 3339 text parses");
            prop_assert_eq!(back.as_second(), secs, "{text}");
            prop_assert!(text.len() == 20 || text.len() == 25, "{text}");
        },
    )
    .check();
}

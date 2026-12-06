use super::*;

use crate::test_support as support;

#[test]
fn chrome_hello_fields() {
    let h = parse_client_hello_record(&support::chrome_hello("www.example.com", &["h2", "http/1.1"], false)).expect("parse");
    assert_eq!(h.sni.as_deref(), Some("www.example.com"));
    assert_eq!(h.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    assert_eq!(h.cipher_suites, support::CHROME_CIPHERS);
    assert_eq!(h.signature_algorithms, support::CHROME_SIG_ALGS);
    assert_eq!(h.supported_versions, vec![0x7a7a, 0x0304, 0x0303]);
    assert_eq!(h.extensions.len(), 18);
    assert!(!h.ech);
}

/// The JA4 specification's worked example (FoxIO `technical_details/JA4.md`) gives, for one
/// Chrome ClientHello, `JA4_ro` (ciphers and extensions in wire order) and the fingerprint
/// `t13d1516h2_8daaf6152771_e5627efa2ab1`. The support builder reproduces that ClientHello's
/// cipher, extension and signature-algorithm lists in that order, plus GREASE values JA4 must
/// drop. The hash halves were checked independently with `shasum -a 256` over the spec's
/// `JA4_r` strings, and `JA4_ro`'s original-order strings hash to its `JA4_o` halves
/// (`acb858a92679`, `18f69afefd3d`), so the lists are the example's. (Earlier revisions of the
/// spec printed `b186095e22b6` for the last part; the current one prints `e5627efa2ab1`.)
#[test]
fn ja4_matches_the_specification_example() {
    let h = parse_client_hello_record(&support::chrome_hello("www.example.com", &["h2", "http/1.1"], false)).expect("parse");
    assert_eq!(ja4(&h, Ja4Transport::Tcp), support::CHROME_JA4);
    assert_eq!(
        ja4_b(&[0x002f, 0x0035, 0x009c, 0x009d, 0x1301, 0x1302, 0x1303, 0xc013, 0xc014, 0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca8, 0xcca9]),
        "8daaf6152771"
    );
}

#[test]
fn ja4_prefix_rules() {
    let mut h = ClientHello { legacy_version: 0x0303, ..ClientHello::default() };
    assert_eq!(ja4(&h, Ja4Transport::Quic), "q12i000000_000000000000_000000000000");
    h.supported_versions = vec![0x0a0a, 0x0303, 0x0304];
    h.extensions = vec![0x0000, 0x0a0a];
    h.alpn = vec![b"h".to_vec()];
    assert_eq!(&ja4(&h, Ja4Transport::Dtls)[..10], "d13d0001hh");
    h.alpn = vec![vec![0x20, 0x61]];
    assert_eq!(&ja4(&h, Ja4Transport::Tcp)[..10], "t13d000121");
    h.supported_versions = vec![0x9999];
    assert_eq!(&ja4(&h, Ja4Transport::Tcp)[..3], "t00");
}

#[test]
fn ja4_c_without_signature_algorithms_has_no_underscore() {
    assert_eq!(ja4_c(&[0x0017, 0x000a], &[]), truncated_hash("000a,0017"));
    assert_eq!(ja4_c(&[0x0000, 0x0010], &[0x0403]), "000000000000");
}

#[test]
fn grease() {
    assert!(is_grease(0x0a0a) && is_grease(0xfafa));
    assert!(!is_grease(0x0a1a) && !is_grease(0x1301));
}

#[test]
fn ech_is_flagged() {
    let h = parse_client_hello_record(&support::chrome_hello("public.example.com", &["h2"], true)).expect("parse");
    assert!(h.ech);
    assert_eq!(h.sni.as_deref(), Some("public.example.com"));
}

#[test]
fn rejects_non_hello_and_truncation() {
    assert_eq!(parse_client_hello_record(&[0x17, 3, 3, 0, 1, 0]), Err(TlsError::NotClientHello));
    assert_eq!(parse_client_hello(&[0x02, 0, 0, 0]), Err(TlsError::NotClientHello));
    let rec = support::chrome_hello("www.example.com", &["h2"], false);
    for n in 0..rec.len() {
        assert!(parse_client_hello_record(&rec[..n]).is_err(), "prefix {n} parsed");
    }
}

#[test]
fn hello_without_extensions() {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0; 32]);
    body.extend_from_slice(&[0, 0, 2, 0x00, 0x2f, 1, 0]);
    let mut hs = vec![1, 0, 0, body.len() as u8];
    hs.extend_from_slice(&body);
    let h = parse_client_hello(&hs).expect("parse");
    assert_eq!(h.cipher_suites, vec![0x002f]);
    assert_eq!(&ja4(&h, Ja4Transport::Tcp)[..10], "t12i010000");
}

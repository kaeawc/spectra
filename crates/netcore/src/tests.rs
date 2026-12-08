// Go: internal/netdiag/{chain,affectedca}_test.go, plus the certificate fields, signature
// checks and given-roots verification. The certificates come from the recorded contract cases
// (minted by Go's encoder).

use std::collections::BTreeMap;

use jiff::Timestamp;
use jiff::tz::{Offset, TimeZone};
use spectra_base::fs::Fs as _;

use crate::chain::{AffectedCa, Handshake, affected_cas, days_until, probe_from_handshake, sha256_hex, spki_pin};
use crate::verify::{self, hostname_error, webpki_text};
use crate::x509::{self, Certificate, pem_certificates};

/// The PEM certificates the recorded cases carry, by name.
fn certs() -> BTreeMap<String, String> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contract/cases/network-diagnose/json-sweep/case.json");
    let raw = spectra_base::fs::OsFs.read(&dir).expect("json-sweep case.json");
    let v: serde_json::Value = serde_json::from_slice(&raw).expect("case.json");
    v["certs"].as_object().expect("certs").iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string())).collect()
}

fn cert(name: &str) -> Certificate {
    let pem = certs().remove(name).unwrap_or_else(|| panic!("no certificate {name}"));
    Certificate::parse(&pem_certificates(pem.as_bytes())[0]).expect("parse")
}

fn now() -> Timestamp {
    "2026-11-23T10:00:00Z".parse().expect("now")
}

#[test]
fn name_strings_are_rfc4514() {
    // Escaping, multi-valued RDNs, reverse encoding order and a non-ASCII locality.
    assert_eq!(
        cert("api").subject.to_string(),
        "SERIALNUMBER=SN-42,CN=api.example.test,OU=\\#Edge,O=Second\\+Org+O=Example\\, Inc.,POSTALCODE=12345,STREET=\\ Main St\\ ,L=Zürich,ST=Ohio,C=US"
    );
    // Every attribute prints in place, emailAddress by its short name.
    assert_eq!(cert("soon").subject.to_string(), "O=Soon Org,EMAIL=ops@example.test,CN=soon.example.test");
    assert_eq!(cert("soon").subject.common_name, "soon.example.test");
    assert_eq!(cert("issuing").subject.to_string(), "OU=Issuing,O=Spectra Test");
    assert!(cert("issuing").subject.common_name.is_empty());
}

#[test]
fn keys_algorithms_and_self_signatures() {
    let api = cert("api");
    assert_eq!((api.key_detail(), api.signature_algorithm.go_string()), (("ECDSA", 256), "SHA256-RSA"));
    assert_eq!(cert("soon").key_detail(), ("RSA", 2048));
    assert_eq!(cert("old").key_detail(), ("Ed25519", 256));
    assert_eq!(cert("root").key_detail(), ("ECDSA", 384));
    assert_eq!(cert("root").signature_algorithm.go_string(), "ECDSA-SHA384");
    assert!(cert("selfsigned").is_self_signed());
    assert!(cert("root").is_self_signed());
    assert!(cert("zscaler-root").is_self_signed());
    assert!(!api.is_self_signed());
    assert_eq!(api.dns_names, ["api.example.test", "*.cdn.example.test"]);
    assert_eq!(api.ip_addresses.iter().map(x509::ip_string).collect::<Vec<_>>(), ["192.0.2.10", "2001:db8::10"]);
    assert!(cert("issuing").is_ca && !api.is_ca);
    assert!(!cert("cn-only").has_san);
}

#[test]
fn hostname_errors_follow_go_texts() {
    // The macOS platform verifier's name failures still read as Go's `HostnameError`.
    let api = cert("api");
    assert_eq!(hostname_error(&api, "x.test"), "x509: certificate is valid for api.example.test, *.cdn.example.test, not x.test");
    assert_eq!(hostname_error(&api, "10.0.0.1"), "x509: certificate is valid for 192.0.2.10, 2001:db8::10, not 10.0.0.1");
    assert_eq!(
        hostname_error(&cert("cn-only"), "cn-only.example.test"),
        "x509: certificate relies on legacy Common Name field, use SANs instead"
    );
    assert_eq!(
        hostname_error(&cert("old"), "10.0.0.1"),
        "x509: cannot validate certificate for 10.0.0.1 because it doesn't contain any IP SANs"
    );
}

/// Verifies the named chain with rustls-webpki at the contract cases' clock and zone, against the
/// roots the sweep trusts.
fn webpki_chain(chain: &[&str], host: &str) -> Result<(), String> {
    webpki_chain_under(&["root", "edge-root", "old-root"], chain, host)
}

fn webpki_chain_under(roots: &[&str], chain: &[&str], host: &str) -> Result<(), String> {
    let roots: Vec<Vec<u8>> = roots.iter().map(|n| cert(n).raw).collect();
    let tz = TimeZone::fixed(Offset::from_seconds(-21600).expect("offset"));
    let chain: Vec<Certificate> = chain.iter().map(|n| cert(n)).collect();
    verify::webpki_verify(&roots, &chain, host, now(), &tz)
}

#[test]
fn webpki_verdicts_and_texts() {
    let expired = |bound: &str| Err(format!("x509: certificate has expired: current time 2026-11-23T04:00:00-06:00 is after {bound}"));
    assert_eq!(webpki_chain(&["api", "issuing"], "api.example.test"), Ok(()));
    assert_eq!(webpki_chain(&["api", "issuing"], "API.Example.Test."), Ok(()));
    assert_eq!(webpki_chain(&["api", "issuing"], "[2001:db8::10]"), Ok(()));
    assert_eq!(webpki_chain(&["api", "issuing", "root"], "edge.cdn.example.test"), Ok(()));
    assert_eq!(webpki_chain(&["api"], "api.example.test"), Err("x509: certificate signed by unknown authority".into()));
    assert_eq!(webpki_chain(&["old", "issuing"], "old.example.test"), expired("2026-10-01T12:00:00Z"));
    assert_eq!(
        webpki_chain(&["future", "issuing"], "future.example.test"),
        Err("x509: certificate is not yet valid: current time 2026-11-23T04:00:00-06:00 is before 2027-01-01T12:00:00Z".into())
    );
    // The leaf is fine; its issuer expired.
    assert_eq!(webpki_chain(&["legacy", "old-issuing"], "legacy.example.test"), expired("2026-06-01T12:00:00Z"));
    // The path is checked before the name.
    assert_eq!(webpki_chain(&["old", "issuing"], "wrong.test"), expired("2026-10-01T12:00:00Z"));
    assert_eq!(
        webpki_chain(&["api", "issuing"], "x.test"),
        Err("x509: certificate is valid for api.example.test, *.cdn.example.test, 192.0.2.10, 2001:db8::10, not x.test".into())
    );
    assert_eq!(webpki_chain(&[], "x.test"), Err("x509: no certificates to verify".into()));
}

/// A time before 1970 cannot be given to webpki; it is refused rather than checked at the epoch.
#[test]
fn webpki_refuses_pre_epoch_time() {
    let roots: Vec<Vec<u8>> = ["root"].iter().map(|n| cert(n).raw).collect();
    let chain: Vec<Certificate> = ["api", "issuing"].iter().map(|n| cert(n)).collect();
    let before: Timestamp = "1969-12-31T23:59:59Z".parse().expect("time");
    let got = verify::webpki_verify(&roots, &chain, "api.example.test", before, &TimeZone::UTC);
    assert_eq!(got, Err("x509: cannot verify at 1969-12-31T23:59:59Z: before the Unix epoch".into()));
}

/// Where webpki's verdict differs from Go's `Certificate.Verify` (the edge-case certificates
/// minted for #885).
#[test]
fn webpki_differs_from_go_on_edge_chains() {
    // Trust anchors carry no validity period, so a leaf under an expired root verifies.
    assert_eq!(webpki_chain(&["old-leaf"], "oldroot.example.test"), Ok(()));
    // A CA certificate is never the leaf, even a trusted root presented on its own.
    assert_eq!(webpki_chain(&["caleaf"], "caleaf.example.test"), Err("x509: a CA certificate is used as the leaf".into()));
    assert_eq!(webpki_chain(&["root"], ""), Err("x509: a CA certificate is used as the leaf".into()));
    // A candidate issuer with the right name and the wrong key is not named.
    assert_eq!(
        webpki_chain(&["wrongkey", "edge-ca-fake"], "wrongkey.example.test"),
        Err("x509: certificate signed by unknown authority (its signature does not verify with the issuer's key)".into())
    );
    assert_eq!(webpki_chain(&["api", "issuing-fake"], "x.cdn.example.test"), Err("x509: certificate signed by unknown authority".into()));
    assert_eq!(
        webpki_chain(&["api", "issuing-fake-ec"], "x.cdn.example.test"),
        Err("x509: certificate signed by unknown authority".into())
    );
}

/// webpki rejects a CA leaf or a leaf without serverAuth before it looks for an anchor; when the
/// chain reaches no trusted root it is still an unknown authority, so interception is flagged.
#[test]
fn untrusted_leaf_failures_read_as_unknown_authority() {
    let unknown = || Err("x509: certificate signed by unknown authority".into());
    // A self-signed CA:TRUE leaf (`openssl req -x509`) nobody trusts.
    assert_eq!(webpki_chain(&["zscaler-root"], "intercept.example.test"), unknown());
    assert_eq!(webpki_chain_under(&["root"], &["caleaf"], "caleaf.example.test"), unknown());
    // A leaf without serverAuth under an untrusted issuer.
    assert_eq!(webpki_chain_under(&["root", "old-root"], &["eku-leaf", "eku-ca"], "eku.example.test"), unknown());
    // Reaching a trusted root keeps webpki's own reason.
    assert_eq!(webpki_chain(&["caleaf"], "caleaf.example.test"), Err("x509: a CA certificate is used as the leaf".into()));
    assert_eq!(
        webpki_chain(&["eku-leaf", "eku-ca"], "eku.example.test"),
        Err("x509: certificate specifies an incompatible key usage".into())
    );
    let roots: Vec<Vec<u8>> = ["root", "edge-root", "old-root"].iter().map(|n| cert(n).raw).collect();
    assert!(verify::reaches_root(&[cert("caleaf")], &roots));
    assert!(verify::reaches_root(&[cert("root")], &roots));
    // An issuer name alone is not enough: the signature has to verify under the root's key.
    let mut forged = cert("caleaf");
    *forged.signature.last_mut().expect("signature") ^= 1;
    assert!(!verify::reaches_root(&[forged], &roots));
}

#[test]
fn name_mismatch_lists_the_leafs_own_sans() {
    let mut leaf = cert("api");
    leaf.ip_addresses = vec!["2001:db8:0:0:1:0:0:1".parse().expect("ip"), "2001:db8::".parse().expect("ip"), "::1".parse().expect("ip")];
    leaf.email_addresses = vec!["ops@example.test".into()];
    assert_eq!(
        verify::name_mismatch(&leaf, "x.test"),
        "x509: certificate is valid for api.example.test, *.cdn.example.test, 2001:db8::1:0:0:1, 2001:db8::, ::1, not x.test"
    );
    leaf.dns_names.clear();
    leaf.ip_addresses.clear();
    assert_eq!(verify::name_mismatch(&leaf, "[::1]"), "x509: certificate is not valid for any names, but wanted to match ::1");
}

/// Name constraints, the path length limit and extended key usage nesting.
#[test]
fn constraints_and_usages() {
    let not_authorized = || Err("x509: a root or intermediate certificate is not authorized to sign for this name".into());
    assert_eq!(webpki_chain(&["nc-fine", "nc-ca"], "fine.ok.example.test"), Ok(()));
    assert_eq!(webpki_chain(&["nc-elsewhere", "nc-ca"], "elsewhere.example.test"), not_authorized());
    assert_eq!(webpki_chain(&["nc-blocked", "nc-ca"], "blocked.ok.example.test"), not_authorized());
    assert_eq!(
        webpki_chain(&["pl-leaf", "pl-sub", "pl-ca"], "pathlen.example.test"),
        Err("x509: too many intermediates for path length constraint".into())
    );
    assert_eq!(webpki_chain(&["eku-ok-leaf", "eku-ok-ca"], "ekuok.example.test"), Ok(()));
    assert_eq!(
        webpki_chain(&["eku-leaf", "eku-ca"], "eku.example.test"),
        Err("x509: certificate specifies an incompatible key usage".into())
    );
}

#[test]
fn webpki_errors_without_text_of_their_own_read_as_words() {
    let tz = TimeZone::UTC;
    assert_eq!(webpki_text(&webpki::Error::MalformedExtensions, "", now(), &tz), "x509: malformed extensions");
    assert_eq!(webpki_text(&webpki::Error::TrailingData(webpki::DerTypeId::Certificate), "", now(), &tz), "x509: trailing data");
}

/// ring has no P-224, P-521 or ECDSA-SHA512 verification; the curve code does, so a self-signed
/// certificate of any of them counts as self-signed.
#[test]
fn self_signatures_of_every_curve_and_digest_verify() {
    for name in ["ss-p521", "ss-p224", "ss-sha512", "selfsigned", "root", "edge-root"] {
        assert!(cert(name).is_self_signed(), "{name}");
    }
    let mut forged = cert("ss-p521");
    *forged.signature.last_mut().expect("signature") ^= 1;
    assert!(!forged.is_self_signed());
    let mut tampered = cert("ss-p224");
    tampered.raw_tbs[40] ^= 1;
    assert!(!tampered.is_self_signed());
    assert_eq!(cert("ss-p521").signature_algorithm.go_string(), "ECDSA-SHA512");
    assert_eq!(cert("ss-p521").key_detail(), ("ECDSA", 521));
    assert_eq!(cert("ss-p224").key_detail(), ("ECDSA", 224));
}

#[test]
fn signature_checks_refuse_what_go_refuses() {
    use x509::{PublicKey, SignatureAlgorithm as A, check_signature};
    let ecdsa = cert("edge-root").public_key;
    let rsa = cert("issuing").public_key;
    let (msg, sig) = (b"tbs".as_slice(), b"sig".as_slice());
    let err = |algo, key: &PublicKey, sha1| check_signature(algo, msg, sig, key, sha1).expect_err("refused");
    assert_eq!(err(A::Md5Rsa, &rsa, true), "x509: cannot verify signature: insecure algorithm MD5-RSA");
    assert_eq!(err(A::Sha1Rsa, &rsa, false), "x509: cannot verify signature: insecure algorithm SHA1-RSA");
    assert_eq!(err(A::EcdsaSha1, &ecdsa, false), "x509: cannot verify signature: insecure algorithm ECDSA-SHA1");
    // SHA-1 is allowed for a self-signature, then fails as a signature does.
    assert_eq!(err(A::EcdsaSha1, &ecdsa, true), "x509: ECDSA verification failure");
    assert_eq!(err(A::Unknown, &rsa, false), "x509: cannot verify signature: algorithm unimplemented");
    assert_eq!(err(A::Md2Rsa, &rsa, false), "x509: cannot verify signature: algorithm unimplemented");
    assert_eq!(err(A::DsaSha1, &PublicKey::Dsa, true), "x509: cannot verify signature: algorithm unimplemented");
    assert_eq!(
        err(A::EcdsaSha256, &rsa, false),
        "x509: signature algorithm specifies an ECDSA public key, but have public key of type *rsa.PublicKey"
    );
    assert_eq!(
        err(A::Sha256Rsa, &ecdsa, false),
        "x509: signature algorithm specifies an RSA public key, but have public key of type *ecdsa.PublicKey"
    );
    assert_eq!(err(A::Sha256Rsa, &rsa, false), "crypto/rsa: verification error");
    assert_eq!(err(A::Ed25519, &cert("old").public_key, false), "x509: Ed25519 verification failure");
}

#[test]
fn days_until_truncates_toward_zero() {
    let t = |s: &str| s.parse::<Timestamp>().expect("ts");
    assert_eq!(days_until(t("2026-12-03T12:00:00Z"), now()), 10);
    assert_eq!(days_until(t("2026-11-23T09:00:00Z"), now()), 0);
    assert_eq!(days_until(t("2026-10-01T12:00:00Z"), now()), -52);
}

#[test]
fn affected_table_flags_chains() {
    assert!(!affected_cas().is_empty());

    let issuing = cert("issuing");
    let table = vec![AffectedCa {
        name: "Spectra Issuing".into(),
        spki_pin: spki_pin(&issuing),
        role: "intermediate".into(),
        source: "test".into(),
        as_of: "2026-11-01".into(),
        ..AffectedCa::default()
    }];
    let h = Handshake { version: 0x0304, chain: vec![cert("api").raw, issuing.raw.clone()], ..Handshake::default() };
    let probe = probe_from_handshake("api.example.test", &h, &|_| Ok(()), now(), &table);
    assert!(probe.compromised_ca && probe.chain[1].compromised_ca && !probe.chain[0].compromised_ca);
    assert_eq!(
        probe.compromised_ca_detail,
        "presented chain includes affected CA: Spectra Issuing (intermediate, as of 2026-11-01, source test)"
    );
    assert_eq!(probe.version, "TLS 1.3");

    let by_fp = vec![AffectedCa { name: "fp".into(), cert_sha256: sha256_hex(&issuing.raw).to_uppercase(), ..AffectedCa::default() }];
    assert!(probe_from_handshake("api.example.test", &h, &|_| Ok(()), now(), &by_fp).chain[1].compromised_ca);
}

#[test]
fn handshake_errors_and_unverified_chains() {
    let failed =
        probe_from_handshake("x", &Handshake { duration_ms: 3, error: "EOF".into(), ..Handshake::default() }, &|_| Ok(()), now(), &[]);
    assert_eq!((failed.ok, failed.error.as_str(), failed.duration_ms), (false, "EOF", 3));
    let h = Handshake { unverified: true, version: 0x0303, chain: vec![cert("selfsigned").raw], ..Handshake::default() };
    let p =
        probe_from_handshake("selfsigned.example.test", &h, &|_| Err("x509: certificate signed by unknown authority".into()), now(), &[]);
    assert!(p.ok && p.version.is_empty() && !p.trust_valid);
    assert_eq!(p.interception_reason, "leaf certificate is self-signed");
    let bad = Handshake { chain: vec![vec![0x30, 0x00]], ..Handshake::default() };
    assert!(probe_from_handshake("x", &bad, &|_| Ok(()), now(), &[]).error.contains("failed to parse certificate"));
}

#[test]
fn pem_skips_blocks_that_are_not_base64() {
    // Go's pem.Decode resumes after a block whose body does not decode.
    let root = certs().remove("root").expect("root");
    let bundle = format!("-----BEGIN CERTIFICATE-----\n!!!not base64!!!\n-----END CERTIFICATE-----\n{root}");
    assert_eq!(pem_certificates(bundle.as_bytes()), vec![cert("root").raw]);
}

/// DER length header for `n` content octets.
fn der_len(n: usize) -> Vec<u8> {
    match n {
        0..=127 => vec![n as u8],
        128..=255 => vec![0x81, n as u8],
        _ => vec![0x82, (n >> 8) as u8, n as u8],
    }
}

/// One TLV at the start of `b`: (header length, content length).
fn tlv(b: &[u8]) -> (usize, usize) {
    match b[1] {
        n if n < 0x80 => (2, n as usize),
        0x81 => (3, b[2] as usize),
        _ => (4, (usize::from(b[2]) << 8) | usize::from(b[3])),
    }
}

fn wrap(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(der_len(body.len()));
    out.extend_from_slice(body);
    out
}

/// `der` with its serial number replaced by `serial` octets, outer lengths fixed up.
fn with_serial(der: &[u8], serial: &[u8]) -> Vec<u8> {
    let (ch, cl) = tlv(der);
    let cert_body = &der[ch..ch + cl];
    let (th, tl) = tlv(cert_body);
    let tbs = &cert_body[th..th + tl];
    let mut off = 0;
    if tbs[0] == 0xa0 {
        let (h, l) = tlv(tbs);
        off = h + l;
    }
    let (sh, sl) = tlv(&tbs[off..]);
    let mut new_tbs = tbs[..off].to_vec();
    new_tbs.extend(wrap(0x02, serial));
    new_tbs.extend_from_slice(&tbs[off + sh + sl..]);
    let mut body = wrap(0x30, &new_tbs);
    body.extend_from_slice(&cert_body[th + tl..]);
    wrap(0x30, &body)
}

#[test]
fn serial_length_is_capped() {
    let name = certs().keys().next().cloned().expect("a cert");
    let pem = certs().remove(&name).expect("pem");
    let der = pem_certificates(pem.as_bytes()).remove(0);

    // RFC 5280's 20 octets, plus the sign octet a 20-octet magnitude with its top bit set needs.
    let mut ok = vec![0x00];
    ok.extend(std::iter::repeat_n(0xff, 20));
    let parsed = Certificate::parse(&with_serial(&der, &ok)).expect("21-octet serial parses");
    assert_eq!(parsed.serial, format!("00{}", "ff".repeat(20)));

    let mut big = vec![0x7f];
    big.extend(std::iter::repeat_n(0xff, 21));
    let err = Certificate::parse(&with_serial(&der, &big)).expect_err("22-octet serial is refused");
    assert_eq!(err, "x509: malformed INTEGER");
}

/// A DER `Name` of one single-valued RDN per `(oid_der, tag, value)`.
fn der_name(attrs: &[(&[u8], u8, &[u8])]) -> x509_cert::name::Name {
    use x509_cert::der::Decode as _;
    let tlv = |tag: u8, body: &[u8]| [&[tag, body.len() as u8][..], body].concat();
    let rdns: Vec<u8> =
        attrs.iter().flat_map(|(oid, tag, val)| tlv(0x31, &tlv(0x30, &[tlv(0x06, oid), tlv(*tag, val)].concat()))).collect();
    x509_cert::name::Name::from_der(&tlv(0x30, &rdns)).expect("name")
}

const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_O: &[u8] = &[0x55, 0x04, 0x0a];

fn bmp(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

#[test]
fn bmp_string_names_are_decoded_for_matching() {
    let n = x509::Name::new(&der_name(&[(OID_O, 0x1e, &bmp("Zscaler Inc.")), (OID_CN, 0x1e, &bmp("Zscaler Root CA"))]));
    assert!(!n.text.to_lowercase().contains("zscaler"), "RFC 4514 text hex-escapes BMPString: {}", n.text);
    assert!(n.decoded.to_lowercase().contains("zscaler"));
    assert_eq!(n.common_name, "Zscaler Root CA");
}

#[test]
fn undecodable_last_common_name_is_not_replaced_by_an_earlier_one() {
    // NumericString (tag 0x12) is not decoded.
    let n = x509::Name::new(&der_name(&[(OID_CN, 0x0c, b"first"), (OID_CN, 0x12, b"123")]));
    assert!(n.common_name.is_empty());
}

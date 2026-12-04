// Go: internal/netdiag/{netdiag,chain,affectedca,truststore}_test.go, plus the hand-written
// certificate reader and Go's x509 texts. The certificates come from the recorded contract
// cases (minted by Go), so the parser is checked against Go's own encoder.

use std::net::TcpListener;
use std::time::Duration;

use jiff::Timestamp;
use jiff::tz::{Offset, TimeZone};
use spectra_base::clock::FakeClock;
use spectra_base::fs::Fs as _;
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, Output, match_exact};

use super::chain::days_until;
use super::x509::{Certificate, pem_certificates};
use super::*;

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
fn name_strings_match_go_pkix() {
    // Escaping, multi-valued RDNs, field order and a non-ASCII locality.
    assert_eq!(
        cert("api").subject.go_string(),
        "SERIALNUMBER=SN-42,CN=api.example.test,OU=\\#Edge,O=Second\\+Org+O=Example\\, Inc.,POSTALCODE=12345,STREET=\\ Main St\\ ,L=Zürich,ST=Ohio,C=US"
    );
    // An attribute without a named field prints last, as #hex of its DER (UTF8String: `@`).
    assert_eq!(
        cert("soon").subject.go_string(),
        "CN=soon.example.test,O=Soon Org,1.2.840.113549.1.9.1=#0c106f7073406578616d706c652e74657374"
    );
    assert_eq!(cert("issuing").subject.go_string(), "OU=Issuing,O=Spectra Test");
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
fn hostnames_follow_go_rules() {
    let api = cert("api");
    for ok in ["api.example.test", "API.Example.Test", "api.example.test.", "edge.cdn.example.test", "192.0.2.10", "[2001:db8::10]"] {
        assert!(verify_hostname(&api, ok), "{ok}");
    }
    for bad in ["cdn.example.test", "a.b.cdn.example.test", "192.0.2.11", "example.test"] {
        assert!(!verify_hostname(&api, bad), "{bad}");
    }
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

#[test]
fn verification_follows_go_order_and_texts() {
    let roots = vec![cert("root").raw];
    let tz = TimeZone::fixed(Offset::from_seconds(-21600).expect("offset"));
    let check = |chain: &[&str], host: &str| {
        let chain: Vec<Certificate> = chain.iter().map(|n| cert(n)).collect();
        go_verify(&chain, host, now(), &tz, &|c, h, t| webpki_chain(&roots, c, h, t))
    };
    assert_eq!(check(&["api", "issuing"], "api.example.test"), Ok(()));
    assert_eq!(check(&["api", "issuing", "root"], "edge.cdn.example.test"), Ok(()));
    assert_eq!(check(&["api"], "api.example.test"), Err("x509: certificate signed by unknown authority".into()));
    assert_eq!(
        check(&["old", "issuing"], "old.example.test"),
        Err("x509: certificate has expired or is not yet valid: current time 2026-11-23T04:00:00-06:00 is after 2026-10-01T12:00:00Z"
            .into())
    );
    assert_eq!(
        check(&["future", "issuing"], "future.example.test"),
        Err("x509: certificate has expired or is not yet valid: current time 2026-11-23T04:00:00-06:00 is before 2027-01-01T12:00:00Z"
            .into())
    );
    // The leaf is fine; its issuer expired.
    assert_eq!(
        check(&["legacy", "old-issuing"], "legacy.example.test"),
        Err("x509: certificate has expired or is not yet valid: current time 2026-11-23T04:00:00-06:00 is after 2026-06-01T12:00:00Z"
            .into())
    );
    // The validity period is checked before the hostname, as Go does.
    assert!(check(&["old", "issuing"], "wrong.test").is_err_and(|e| e.contains("expired")));
    // A trusted root presented as the leaf is trusted.
    assert_eq!(go_verify(&[cert("root")], "", now(), &tz, &|c, h, t| webpki_chain(&roots, c, h, t)), Ok(()));
}

/// Verifies the named chain with Go's chain building at the contract cases' clock and zone, against
/// the roots the sweep trusts.
fn go_chain(chain: &[&str], host: &str) -> Result<(), String> {
    let roots: Vec<Vec<u8>> = ["root", "edge-root", "old-root"].iter().map(|n| cert(n).raw).collect();
    let tz = TimeZone::fixed(Offset::from_seconds(-21600).expect("offset"));
    let probes = FixedProbes { roots, ..FixedProbes::default() };
    let chain: Vec<Certificate> = chain.iter().map(|n| cert(n)).collect();
    probes.verify(Kind::Linux, &chain, host, now(), &tz)
}

/// Where Go's chain building and WebPKI disagree on the verdict or the text; every expected text is
/// what `Certificate.Verify` returned for the same chain, roots and clock (the edge-case
/// certificates minted for #885).
#[test]
fn chain_building_matches_go_where_webpki_disagrees() {
    let unknown = |hint: &str, cert: &str| {
        Err(format!(
            "x509: certificate signed by unknown authority (possibly because of \"{hint}\" while trying to verify candidate authority certificate \"{cert}\")"
        ))
    };
    // WebPKI trust anchors carry no validity period; Go's roots do.
    assert_eq!(
        go_chain(&["old-leaf"], "oldroot.example.test"),
        Err("x509: certificate has expired or is not yet valid: current time 2026-11-23T04:00:00-06:00 is after 2025-06-01T12:00:00Z"
            .into())
    );
    // A CA certificate may be the leaf.
    assert_eq!(go_chain(&["caleaf"], "caleaf.example.test"), Ok(()));
    // The candidate issuer with the right name and the wrong key is named.
    assert_eq!(
        go_chain(&["wrongkey", "edge-ca-fake"], "wrongkey.example.test"),
        unknown("x509: ECDSA verification failure", "Spectra Edge CA")
    );
    assert_eq!(go_chain(&["api", "issuing-fake"], "x.cdn.example.test"), unknown("crypto/rsa: verification error", "Spectra Test"));
    assert_eq!(
        go_chain(&["api", "issuing-fake-ec"], "x.cdn.example.test"),
        unknown("x509: signature algorithm specifies an RSA public key, but have public key of type *ecdsa.PublicKey", "Spectra Test")
    );
    // Chains Go builds the same way WebPKI does.
    assert_eq!(go_chain(&["api", "issuing"], "api.example.test"), Ok(()));
    assert_eq!(go_chain(&["api"], "api.example.test"), Err("x509: certificate signed by unknown authority".into()));
    // A trusted root presented as the leaf, and an empty chain.
    assert_eq!(go_chain(&["root"], ""), Ok(()));
    assert_eq!(go_chain(&[], "x.test"), Err("x509: missing ASN.1 contents; use ParseCertificate".into()));
}

/// Name constraints, the path length limit and extended key usage nesting, which WebPKI maps to
/// other texts.
#[test]
fn constraints_and_usages_match_go() {
    let not_authorized =
        |why: &str| Err(format!("x509: a root or intermediate certificate is not authorized to sign for this name: {why}"));
    assert_eq!(go_chain(&["nc-fine", "nc-ca"], "fine.ok.example.test"), Ok(()));
    assert_eq!(
        go_chain(&["nc-elsewhere", "nc-ca"], "elsewhere.example.test"),
        not_authorized("DNS name \"elsewhere.example.test\" is not permitted by any constraint")
    );
    assert_eq!(
        go_chain(&["nc-blocked", "nc-ca"], "blocked.ok.example.test"),
        not_authorized("DNS name \"blocked.ok.example.test\" is excluded by constraint \"blocked.ok.example.test\"")
    );
    assert_eq!(
        go_chain(&["pl-leaf", "pl-sub", "pl-ca"], "pathlen.example.test"),
        Err("x509: too many intermediates for path length constraint".into())
    );
    assert_eq!(go_chain(&["eku-ok-leaf", "eku-ok-ca"], "ekuok.example.test"), Ok(()));
    assert_eq!(go_chain(&["eku-leaf", "eku-ca"], "eku.example.test"), Err("x509: certificate specifies an incompatible key usage".into()));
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

#[test]
fn dig_and_traceroute_parsing() {
    let dig = b";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; ANSWER SECTION:\nexample.test. 300 IN A 192.0.2.1\nexample.test. 300 IN AAAA 2001:db8::1\n;; Query time: 812 msec\n;; SERVER: 192.168.1.1#53(192.168.1.1)\n";
    let p = parse_dig(dig);
    assert_eq!((p.status.as_str(), p.query_ms, p.server.as_str()), ("NOERROR", 812, "192.168.1.1#53(192.168.1.1)"));
    assert_eq!(p.addresses, ["192.0.2.1", "2001:db8::1"]);
    let hops = parse_traceroute(b"traceroute to x (1.2.3.4), 12 hops max\n 1  192.168.1.1  1.2 ms  1.1 ms\n 2  * * *\n");
    assert_eq!(hops.len(), 2);
    // Go keeps the last field ending in "ms", which is the unit itself.
    assert_eq!((hops[0].hosts.clone(), hops[0].latency.as_str(), hops[1].timeout), (vec!["192.168.1.1".to_string()], "ms", true));
}

#[test]
fn targets_and_ports_split_like_go() {
    assert_eq!(split_host_port_loose("[2606:4700::1111]:443"), ("2606:4700::1111".into(), 443));
    assert_eq!(split_host_port_loose("example.test"), ("example.test".into(), 0));
    assert_eq!(split_host_port_loose("example.test:http"), ("example.test".into(), 0));
    assert_eq!(split_host_port_loose("fe80::1:22"), ("fe80::1".into(), 22));
    assert_eq!(parse_port_list(" 443, 8443,abc,-1,0,"), [443, 8443]);
    let explicit = ["b.test:80".to_string(), "a.test".to_string(), "*".to_string()];
    let t = endpoint_targets(&explicit, &[], &[]);
    assert_eq!(t, [Target { host: "a.test".into(), ports: vec![443] }, Target { host: "b.test".into(), ports: vec![80] }]);
}

#[test]
fn trust_store_backends_and_findings() {
    let runner = FakeRunner::new();
    let root_args = ["find-certificate", "-a", "-Z", DARWIN_SYSTEM_ROOTS];
    let emsign = "SHA-256 hash: 86A1ECBA089C4A8D3BBE2734C612BA341D813E043CF9E8A862CD5C57A36BBE6B\n";
    runner.on(match_exact("security", &root_args), Output { stdout: emsign.into(), stderr: Vec::new(), exit_code: 0 });
    runner.on(match_exact("security", &["find-certificate", "-a", "-Z"]), Output { stdout: Vec::new(), stderr: Vec::new(), exit_code: 1 });
    let fs = crate::testfs::MapFs::new([]);
    let res = check_trust_store(Kind::Darwin, &fs, &runner, &affected_cas()).expect("darwin");
    assert_eq!(res.skipped, ["default keychain search list"]);
    let f = trust_store_findings(&res);
    assert_eq!((f[0].severity.as_str(), f[1].title.as_str()), ("medium", "host trust store check was partial"));
    assert_eq!(
        check_trust_store(Kind::Linux, &fs, &runner, &[]),
        Err(TrustStoreError::Failed(format!("no CA bundle found among {}", LINUX_CA_BUNDLES.join(", "))))
    );
    assert!(host_trust_findings(Err(TrustStoreError::Unsupported)).is_empty());
}

#[test]
fn host_probes_dial_and_handshake_on_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = i64::from(listener.local_addr().expect("addr").port());
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((conn, _)) = listener.accept() {
                drop(conn);
            }
        }
    });
    let clock = FakeClock::new(now());
    assert_eq!(HostProbes.dial("127.0.0.1", port, Duration::from_secs(2), &clock), Ok(()));
    let h = HostProbes.handshake("127.0.0.1", port, Duration::from_secs(2), &clock);
    assert!(!h.error.is_empty() && h.chain.is_empty(), "{h:?}");
    let _ = server.join();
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

    let mut ok = vec![0x7f];
    ok.extend(std::iter::repeat_n(0xff, 255));
    let parsed = Certificate::parse(&with_serial(&der, &ok)).expect("256-octet serial parses");
    assert!(parsed.serial.starts_with("1"), "{}", parsed.serial);

    let mut big = vec![0x7f];
    big.extend(std::iter::repeat_n(0xff, 60_000));
    let err = Certificate::parse(&with_serial(&der, &big)).expect_err("60 KB serial is refused");
    assert_eq!(err, "x509: serial number too long");
}

/// A filesystem where `denied` cannot be opened (`EACCES`) and the rest reads from `files`.
struct DeniedFs {
    files: crate::testfs::MapFs,
    denied: &'static str,
}

impl spectra_base::fs::Fs for DeniedFs {
    fn read(&self, path: &std::path::Path) -> std::io::Result<Vec<u8>> {
        if path == std::path::Path::new(self.denied) {
            return Err(std::io::Error::from_raw_os_error(13));
        }
        self.files.read(path)
    }
    fn read_dir(&self, path: &std::path::Path) -> std::io::Result<Vec<spectra_base::fs::DirEntry>> {
        self.files.read_dir(path)
    }
    fn metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        self.files.metadata(path)
    }
    fn symlink_metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        self.files.symlink_metadata(path)
    }
    fn read_link(&self, path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
        self.files.read_link(path)
    }
}

fn pem(name: &str) -> String {
    certs().remove(name).unwrap_or_else(|| panic!("no certificate {name}"))
}

/// Go's `loadOnDiskRoots`: the first bundle that reads, then every file of every default
/// directory, in that order (a bundle inside a directory is read again; the pool dedupes).
#[test]
fn system_roots_take_the_first_bundle_then_the_directories() {
    let (root, edge, old) = (pem("root"), pem("edge-root"), pem("old-root"));
    let both = format!("{root}{edge}");
    let fs = crate::testfs::MapFs::new([
        ("/etc/pki/tls/certs/ca-bundle.crt", both.as_str()),
        ("/etc/ssl/cert.pem", old.as_str()),
        ("/etc/ssl/certs/a.pem", old.as_str()),
        ("/etc/ssl/certs/notes.txt", "not a certificate"),
    ]);
    let env = spectra_base::env::MapEnv::default();
    let want: Vec<Vec<u8>> = ["root", "edge-root", "old-root", "root", "edge-root"].iter().map(|n| cert(n).raw).collect();
    assert_eq!(sysroots::load(&fs, &env), Ok(want));
    // Nothing on disk is an empty pool, not an error, as in Go.
    assert_eq!(sysroots::load(&crate::testfs::MapFs::new([]), &env), Ok(Vec::new()));
}

#[test]
fn system_roots_skip_pem_blocks_with_headers() {
    // Go's AppendCertsFromPEM ignores a CERTIFICATE block that carries headers.
    let headered = pem("old-root").replacen("-----\n", "-----\nProc-Type: 4,ENCRYPTED\n\n", 1);
    let bundle = format!("{headered}{}", pem("root"));
    let fs = crate::testfs::MapFs::new([("/etc/ssl/cert.pem", bundle.as_str())]);
    assert_eq!(sysroots::load(&fs, &spectra_base::env::MapEnv::default()), Ok(vec![cert("root").raw]));
}

#[test]
fn system_roots_follow_ssl_cert_file_and_dir() {
    let (root, edge, old) = (pem("root"), pem("edge-root"), pem("old-root"));
    let fs = crate::testfs::MapFs::new([
        ("/etc/ssl/certs/ca-certificates.crt", root.as_str()),
        ("/custom/bundle.pem", edge.as_str()),
        ("/certs-a/x.pem", old.as_str()),
        ("/certs-b/y.pem", root.as_str()),
    ]);
    let env = spectra_base::env::MapEnv::new([("SSL_CERT_FILE", "/custom/bundle.pem"), ("SSL_CERT_DIR", "/certs-a::/certs-b")]);
    let want: Vec<Vec<u8>> = ["edge-root", "old-root", "root"].iter().map(|n| cert(n).raw).collect();
    assert_eq!(sysroots::load(&fs, &env), Ok(want));
    // SSL_CERT_FILE names the only bundle tried; the default directories still count.
    let env = spectra_base::env::MapEnv::new([("SSL_CERT_FILE", "/missing.pem")]);
    assert_eq!(sysroots::load(&fs, &env), Ok(vec![cert("root").raw]));
}

/// Go's `isSameDirSymlink`: a hashed link to a file in the same directory is not read twice; a
/// link elsewhere is followed.
#[test]
fn system_roots_skip_same_directory_symlinks() {
    struct FollowFs(crate::testfs::MapFs);
    impl spectra_base::fs::Fs for FollowFs {
        fn read(&self, path: &std::path::Path) -> std::io::Result<Vec<u8>> {
            match self.0.read_link(path) {
                Ok(t) => self.0.read(&path.parent().expect("parent").join(t)),
                Err(_) => self.0.read(path),
            }
        }
        fn read_dir(&self, path: &std::path::Path) -> std::io::Result<Vec<spectra_base::fs::DirEntry>> {
            self.0.read_dir(path)
        }
        fn metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
            self.0.metadata(path)
        }
        fn symlink_metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
            self.0.symlink_metadata(path)
        }
        fn read_link(&self, path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
            self.0.read_link(path)
        }
    }
    let (root, edge) = (pem("root"), pem("edge-root"));
    let files = crate::testfs::MapFs::new([("/certs/a.pem", root.as_str()), ("/elsewhere/edge.pem", edge.as_str())])
        .with_links([("/certs/h.0", "a.pem"), ("/certs/x.0", "/elsewhere/edge.pem")]);
    let env = spectra_base::env::MapEnv::new([("SSL_CERT_FILE", "/missing.pem"), ("SSL_CERT_DIR", "/certs")]);
    assert_eq!(sysroots::load(&FollowFs(files), &env), Ok(vec![cert("root").raw, cert("edge-root").raw]));
}

/// Go's `os.ReadDir` on a file opens it and fails listing it: `readdirent`, not `open`.
#[test]
#[allow(clippy::disallowed_methods)] // a real file, so the OS reports ENOTDIR
fn system_roots_name_readdirent_for_a_cert_dir_that_is_a_file() {
    let file = std::env::temp_dir().join(format!("spectra-sysroots-{}", std::process::id()));
    std::fs::write(&file, "not a directory").expect("write");
    let path = file.to_string_lossy().into_owned();
    let env = spectra_base::env::MapEnv::new([("SSL_CERT_FILE", "/nonexistent/bundle.pem"), ("SSL_CERT_DIR", path.as_str())]);
    let got = sysroots::load(&spectra_base::fs::OsFs, &env);
    let _ = std::fs::remove_file(&file);
    assert_eq!(got, Err(format!("readdirent {path}: not a directory")));
}

/// The load fails only when nothing loaded and a path failed for a reason other than absence.
#[test]
fn system_roots_fail_with_the_first_real_error() {
    let env = spectra_base::env::MapEnv::default();
    let denied = DeniedFs { files: crate::testfs::MapFs::new([]), denied: sysroots::CERT_FILES[0] };
    let err = "open /etc/ssl/certs/ca-certificates.crt: permission denied".to_string();
    assert_eq!(sysroots::load(&denied, &env), Err(err.clone()));
    let tz = TimeZone::fixed(Offset::from_seconds(-21600).expect("offset"));
    assert_eq!(
        probe::verify_system(&sysroots::load(&denied, &env), &[cert("api")], "api.example.test", now(), &tz),
        Err(format!("x509: failed to load system roots and no roots provided; {err}"))
    );
    let root = pem("root");
    let files = crate::testfs::MapFs::new([("/etc/pki/tls/certs/extra.pem", root.as_str())]);
    let partial = DeniedFs { files, denied: sysroots::CERT_FILES[0] };
    assert_eq!(sysroots::load(&partial, &env), Ok(vec![cert("root").raw]));
}

/// Live verification off macOS runs Go's chain building over the on-disk roots, so an expired
/// root is rejected (WebPKI trust anchors carry no validity period) and a CA leaf is accepted.
#[test]
fn live_linux_verification_uses_go_chain_building_over_system_roots() {
    let bundle: String = ["root", "edge-root", "old-root"].iter().map(|n| pem(n)).collect();
    let fs = crate::testfs::MapFs::new([("/etc/ssl/cert.pem", bundle.as_str())]);
    let roots = sysroots::load(&fs, &spectra_base::env::MapEnv::default());
    let tz = TimeZone::fixed(Offset::from_seconds(-21600).expect("offset"));
    let check = |chain: &[&str], host: &str| {
        let chain: Vec<Certificate> = chain.iter().map(|n| cert(n)).collect();
        probe::verify_system(&roots, &chain, host, now(), &tz)
    };
    assert_eq!(
        check(&["old-leaf"], "oldroot.example.test"),
        Err("x509: certificate has expired or is not yet valid: current time 2026-11-23T04:00:00-06:00 is after 2025-06-01T12:00:00Z"
            .into())
    );
    assert_eq!(check(&["caleaf"], "caleaf.example.test"), Ok(()));
    assert_eq!(check(&["api", "issuing"], "api.example.test"), Ok(()));
    assert_eq!(check(&[], "x.test"), Err("x509: missing ASN.1 contents; use ParseCertificate".into()));
    let empty = sysroots::load(&crate::testfs::MapFs::new([]), &spectra_base::env::MapEnv::default());
    let chain = [cert("api"), cert("issuing")];
    assert_eq!(
        probe::verify_system(&empty, &chain, "api.example.test", now(), &tz),
        Err("x509: certificate signed by unknown authority".into())
    );
}

/// macOS keeps Security.framework: an expired leaf reads as Go's `systemVerify` texts there
/// (no expiry detail), never `gochain`'s.
#[cfg(target_os = "macos")]
#[test]
fn live_darwin_verification_stays_on_the_platform_verifier() {
    let tz = TimeZone::fixed(Offset::from_seconds(-21600).expect("offset"));
    let got = HostProbes.verify(Kind::Darwin, &[cert("old"), cert("issuing")], "old.example.test", now(), &tz);
    assert!(got.as_ref().is_err_and(|e| !e.contains("current time")), "{got:?}");
}

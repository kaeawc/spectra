//! Go's `x509.ParseCertificate` over the `x509-parse` contract cases (cmd/spectra/
//! contract_x509parse_test.go): each case is a DER certificate assembled so one part is broken,
//! and the recording is what Go accepted (with the fields it read) or the text it rejected with.

use std::fmt::Write as _;

use serde::Deserialize;
use spectra_host::netdiag::x509::{Certificate, ExtKeyUsage, IpNet, PublicKey, ip_string};

#[derive(Deserialize)]
struct Input {
    der: String,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex")).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// Go's numbering of `x509.ExtKeyUsage`.
fn eku_number(u: ExtKeyUsage) -> u8 {
    match u {
        ExtKeyUsage::Any => 0,
        ExtKeyUsage::ServerAuth => 1,
        ExtKeyUsage::ClientAuth => 2,
        ExtKeyUsage::CodeSigning => 3,
        ExtKeyUsage::EmailProtection => 4,
        ExtKeyUsage::IpsecEndSystem => 5,
        ExtKeyUsage::IpsecTunnel => 6,
        ExtKeyUsage::IpsecUser => 7,
        ExtKeyUsage::TimeStamping => 8,
        ExtKeyUsage::OcspSigning => 9,
        ExtKeyUsage::MicrosoftServerGatedCrypto => 10,
        ExtKeyUsage::NetscapeServerGatedCrypto => 11,
        ExtKeyUsage::MicrosoftCommercialCodeSigning => 12,
        ExtKeyUsage::MicrosoftKernelCodeSigning => 13,
    }
}

/// What `ctX509Describe` records.
fn describe(c: &Certificate) -> String {
    let mut out = String::new();
    let mut line = |k: &str, v: String| writeln!(out, "{k}: {v}").expect("write");
    line("version", c.version.to_string());
    line("serial", c.serial.clone());
    line("signature_algorithm", c.signature_algorithm.go_string().to_string());
    line("issuer", c.issuer.go_string());
    line("subject", c.subject.go_string());
    line("not_before", c.not_before_written.rfc3339());
    line("not_after", c.not_after_written.rfc3339());
    line(
        "public_key",
        match &c.public_key {
            PublicKey::Unknown => "none".to_string(),
            PublicKey::Dsa => "*dsa.PublicKey 0".to_string(),
            _ => {
                let (kind, bits) = c.key_detail();
                format!("{kind} {bits}")
            }
        },
    );
    line("basic_constraints", format!("valid={} ca={} max_path_len={}", c.basic_constraints_valid, c.is_ca, c.max_path_len));
    line("key_usage", c.key_usage.to_string());
    line("ext_key_usage", c.ext_key_usage.iter().map(|u| eku_number(*u).to_string()).collect::<Vec<_>>().join(","));
    line("unknown_ext_key_usage", c.unknown_ext_key_usage.to_string());
    line("subject_key_id", hex(&c.subject_key_id));
    line("authority_key_id", hex(&c.authority_key_id));
    line("dns_names", c.dns_names.join(","));
    line("ip_addresses", c.ip_addresses.iter().map(ip_string).collect::<Vec<_>>().join(","));
    line("has_san", c.has_san.to_string());
    line("has_name_constraints", c.has_name_constraints.to_string());
    line("unhandled_critical", c.unhandled_critical.to_string());
    let nets = |v: &[IpNet]| v.iter().map(IpNet::go_string).collect::<Vec<_>>().join(",");
    line("permitted_dns", c.permitted_dns_domains.join(","));
    line("excluded_dns", c.excluded_dns_domains.join(","));
    line("permitted_ips", nets(&c.permitted_ip_ranges));
    line("excluded_ips", nets(&c.excluded_ip_ranges));
    out
}

/// Every certificate Go accepted parses to the fields it read, and every one it rejected fails
/// with its text.
#[test]
fn parse_accepts_and_rejects_what_go_does() {
    let cases = spectra_contract::cases("x509-parse");
    assert_eq!(cases.len(), 154, "x509-parse cases");
    let mut failed = Vec::new();
    for case in &cases {
        let input: Input = case.input();
        let (out, code) = match Certificate::parse(&unhex(&input.der)) {
            Ok(c) => (describe(&c), 0),
            Err(e) => (format!("error: {e}\n"), 1),
        };
        if let Err(e) = case
            .check(spectra_contract::Layer::Stdout, out.as_bytes())
            .and_then(|()| case.check(spectra_contract::Layer::Exit, code.to_string().as_bytes()))
        {
            failed.push(e);
        }
    }
    assert!(failed.is_empty(), "{} of {} x509-parse cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

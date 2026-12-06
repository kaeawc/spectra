//! Chain verification (rustls-webpki) over the `x509-verify-names` contract cases (first
//! minted by scripts/record_x509verify_names.go): a root, an intermediate with email and URI name
//! constraints and a leaf with email and URI SANs, verified for server auth at a fixed time with
//! no host name; the recording is "ok" or the text the chain is rejected with. webpki does not
//! evaluate email or URI constraints: a SAN of a constrained form fails closed.

use jiff::Timestamp;
use jiff::tz::TimeZone;
use serde::Deserialize;
use spectra_base::hostos::Kind;
use spectra_host::netdiag::x509::Certificate;
use spectra_host::netdiag::{FixedProbes, Probes};

#[derive(Deserialize)]
struct Input {
    roots: Vec<String>,
    chain: Vec<String>,
    now: String,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex")).collect()
}

/// Every chain verifies, or fails with the recorded text.
#[test]
fn email_and_uri_constraints_verify_as_recorded() {
    let cases = spectra_contract::cases("x509-verify-names");
    assert_eq!(cases.len(), 22, "x509-verify-names cases");
    let mut failed = Vec::new();
    for case in &cases {
        let input: Input = case.input();
        let probes = FixedProbes { roots: input.roots.iter().map(|r| unhex(r)).collect(), ..FixedProbes::default() };
        let chain: Vec<Certificate> = input.chain.iter().map(|c| Certificate::parse(&unhex(c)).expect("certificate")).collect();
        let now: Timestamp = input.now.parse().expect("time");
        let (out, code) = match probes.verify(Kind::Linux, &chain, "", now, &TimeZone::UTC) {
            Ok(()) => ("ok\n".to_string(), 0),
            Err(e) => (format!("error: {e}\n"), 1),
        };
        if let Err(e) = case
            .check(spectra_contract::Layer::Stdout, out.as_bytes())
            .and_then(|()| case.check(spectra_contract::Layer::Exit, code.to_string().as_bytes()))
        {
            failed.push(e);
        }
    }
    assert!(
        failed.is_empty(),
        "{} of {} x509-verify-names cases differ from the recording:\n{}",
        failed.len(),
        cases.len(),
        failed.join("\n")
    );
}

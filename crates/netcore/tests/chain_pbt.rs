//! chain: what a presented chain says, over the recorded certificates and generated clocks,
//! affected-CA tables and verifier outcomes.

use std::sync::OnceLock;

use base64::Engine as _;
use jiff::Timestamp;
use spectra_base::fs::{Fs as _, OsFs};
use spectra_netcore::chain::{AffectedCa, Handshake, TlsProbe, probe_from_handshake, sha256_hex, spki_pin};
use spectra_netcore::x509::{Certificate, pem_certificates};
use tear_pbt::prelude::*;

const NAMES: [&str; 6] = ["api", "soon", "nc-fine", "issuing", "root", "old"];

fn ders() -> &'static Vec<(String, Vec<u8>)> {
    static CERTS: OnceLock<Vec<(String, Vec<u8>)>> = OnceLock::new();
    CERTS.get_or_init(|| {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contract/cases/network-diagnose/json-sweep/case.json");
        let v: serde_json::Value = serde_json::from_slice(&OsFs.read(&path).expect("case.json")).expect("json");
        v["certs"]
            .as_object()
            .expect("certs")
            .iter()
            .filter_map(|(k, pem)| Some((k.clone(), pem_certificates(pem.as_str()?.as_bytes()).into_iter().next()?)))
            .collect()
    })
}

fn der(name: &str) -> Vec<u8> {
    ders().iter().find(|(n, _)| n == name).expect("fixture").1.clone()
}

fn chain_of(names: &[&str]) -> Handshake {
    Handshake { version: 0x0304, alpn: "h2".into(), chain: names.iter().map(|n| der(n)).collect(), ..Handshake::default() }
}

fn chain_names() -> Gen<Vec<&'static str>> {
    gens::vec(gens::constant_from(NAMES), 1..=4)
}

fn at(secs: i64) -> Timestamp {
    Timestamp::from_second(secs).expect("in range")
}

fn ok(_: &[Certificate]) -> Result<(), String> {
    Ok(())
}

fn probe(names: &[&str], now: Timestamp, table: &[AffectedCa]) -> TlsProbe {
    probe_from_handshake("host.example", &chain_of(names), &ok, now, table)
}

#[tear_pbt::test]
fn days_to_expiry_never_grows_as_the_clock_moves_on() {
    property((chain_names(), gens::i64_range(0..=4_000_000_000), gens::i64_range(0..=4_000_000_000)), |cx, (names, a, b)| {
        let (early, late) = (probe(&names, at(a.min(b)), &[]), probe(&names, at(a.max(b)), &[]));
        prop_assert_eq!(early.chain.len(), names.len());
        for (e, l) in early.chain.iter().zip(&late.chain) {
            prop_assert!(l.days_to_expiry <= e.days_to_expiry, "{} then {}", e.days_to_expiry, l.days_to_expiry);
        }
        cx.collect(if early.expiring_soon { "soon" } else { "later" });
        for p in [&early, &late] {
            prop_assert_eq!(p.leaf_expires_in_days, p.chain[0].days_to_expiry);
            prop_assert_eq!(p.expiring_soon, p.leaf_expires_in_days <= 21);
        }
    })
    .check();
}

#[tear_pbt::test]
fn the_clock_may_be_anywhere_in_the_timestamp_range() {
    property((chain_names(), gens::i128_range(Timestamp::MIN.as_nanosecond()..=Timestamp::MAX.as_nanosecond())), |_cx, (names, nanos)| {
        let now = Timestamp::from_nanosecond(nanos).expect("in range");
        let p = probe(&names, now, &[]);
        prop_assert!(p.ok);
        prop_assert_eq!(p.expiring_soon, p.leaf_expires_in_days <= 21);
        // Go counts hours in floating point, so a day boundary may fall one off the exact quotient.
        for (info, name) in p.chain.iter().zip(&names) {
            let end = Certificate::parse(&der(name)).expect("parses").not_after.as_nanosecond();
            let ns = (end - nanos).clamp(i128::from(i64::MIN), i128::from(i64::MAX));
            let exact = ns / 86_400_000_000_000;
            prop_assert!((i128::from(info.days_to_expiry) - exact).abs() <= 1, "{} vs {exact}", info.days_to_expiry);
        }
    })
    .check();
}

#[tear_pbt::test]
fn pins_and_fingerprints_are_the_sha256_of_what_they_name() {
    property(gens::constant_from(NAMES), |_cx, n| {
        let c = Certificate::parse(&der(n)).expect("parses");
        let pin = spki_pin(&c);
        prop_assert_eq!(base64::engine::general_purpose::STANDARD.decode(&pin).expect("base64").len(), 32);
        let fp = sha256_hex(&c.raw);
        prop_assert!(fp.len() == 64 && fp.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        let p = probe(&[n], at(1_700_000_000), &[]);
        prop_assert_eq!((p.leaf_spki_pin, p.chain[0].spki_pin.clone()), (pin.clone(), pin));
    })
    .check();
}

#[tear_pbt::test]
fn sha256_hex_separates_inputs() {
    property((gens::bytes_len(0..=16), gens::bytes_len(0..=16)), |_cx, (a, b)| {
        prop_assert_eq!(sha256_hex(&a), sha256_hex(&a));
        prop_assert_eq!(sha256_hex(&a) == sha256_hex(&b), a == b);
    })
    .check();
}

/// An affected-CA row naming `target` by fingerprint (any letter case), pin, or both, plus
/// optionally a decoy that must match nothing.
#[derive(Clone, Debug)]
struct Row {
    target: usize,
    by_fp: bool,
    upper: bool,
    by_pin: bool,
    decoy: bool,
}

fn rows() -> Gen<Vec<Row>> {
    gens::vec(
        gens::tuple((gens::usize_range(0..=3), gens::bool(), gens::bool(), gens::bool(), gens::bool()))
            .map(|(target, by_fp, upper, by_pin, decoy)| Row { target, by_fp, upper, by_pin, decoy }),
        0..=3,
    )
}

fn table_for(names: &[&str], rows: &[Row]) -> (Vec<AffectedCa>, Vec<bool>) {
    let certs: Vec<Certificate> = names.iter().map(|n| Certificate::parse(&der(n)).expect("parses")).collect();
    let mut flagged = vec![false; names.len()];
    let mut table = Vec::new();
    for (i, r) in rows.iter().enumerate() {
        let t = r.target % certs.len();
        let fp = sha256_hex(&certs[t].raw);
        let mut e = AffectedCa {
            name: format!("row {i}"),
            role: "root".into(),
            source: "test".into(),
            as_of: "2026-01-01".into(),
            ..AffectedCa::default()
        };
        if r.by_fp {
            e.cert_sha256 = if r.upper { fp.to_uppercase() } else { fp };
        }
        if r.by_pin {
            e.spki_pin = spki_pin(&certs[t]);
        }
        if r.decoy {
            // A fingerprint and a pin that name nothing presented.
            e.cert_sha256 = "0".repeat(64);
            e.spki_pin = "x".repeat(44);
        }
        let matches = !r.decoy && (r.by_fp || r.by_pin);
        // Every presented certificate with this fingerprint or pin is flagged by the first row to name it.
        for (j, c) in certs.iter().enumerate() {
            let same = (r.by_fp && sha256_hex(&c.raw) == sha256_hex(&certs[t].raw)) || (r.by_pin && spki_pin(c) == spki_pin(&certs[t]));
            flagged[j] |= matches && same;
        }
        table.push(e);
    }
    (table, flagged)
}

#[tear_pbt::test]
fn affected_cas_are_flagged_by_fingerprint_or_pin() {
    property((chain_names(), rows()), |cx, (names, rows)| {
        let (table, flagged) = table_for(&names, &rows);
        let p = probe(&names, at(1_700_000_000), &table);
        cx.collect(if flagged.iter().any(|f| *f) { "flagged" } else { "clean" });
        let got: Vec<bool> = p.chain.iter().map(|c| c.compromised_ca).collect();
        prop_assert_eq!(got, flagged.clone());
        prop_assert_eq!(p.compromised_ca, flagged.iter().any(|f| *f));
        prop_assert_eq!(p.compromised_ca_detail.is_empty(), !p.compromised_ca);
    })
    .check();
}

#[tear_pbt::test]
fn an_empty_table_row_matches_nothing() {
    property(chain_names(), |_cx, names| {
        let blank = AffectedCa { name: "blank".into(), ..AffectedCa::default() };
        let p = probe(&names, at(1_700_000_000), &[blank]);
        prop_assert!(!p.compromised_ca && p.chain.iter().all(|c| !c.compromised_ca));
    })
    .check();
}

#[tear_pbt::test]
fn unknown_authority_text_marks_interception_in_any_case() {
    let text = gens::tuple((
        gens::constant_from([
            "x509: certificate signed by unknown authority",
            "unknown authority",
            "Unknown Authority",
            "UNKNOWN AUTHORITY?",
            "expired",
            "",
        ]),
        gens::bool(),
    ));
    property((gens::constant_from(["api", "soon", "nc-fine"]), text), |cx, (leaf, (err, valid))| {
        let verify = |_: &[Certificate]| if valid { Ok(()) } else { Err(err.to_owned()) };
        let p = probe_from_handshake("h", &chain_of(&[leaf]), &verify, at(1_700_000_000), &[]);
        let want = !valid && err.to_lowercase().contains("unknown authority");
        cx.collect(if want { "intercepted" } else { "clean" });
        prop_assert_eq!(p.trust_valid, valid);
        prop_assert_eq!(p.trust_error.clone(), if valid { String::new() } else { err.to_owned() });
        prop_assert_eq!(p.intercepted, want);
        prop_assert_eq!(p.interception_reason.is_empty(), !want);
    })
    .check();
}

#[tear_pbt::test]
fn a_failed_handshake_or_a_bad_certificate_gives_an_error_probe() {
    let flips = gens::vec(gens::tuple((gens::usize_range(0..=600), gens::u8_range(1..=255))), 0..=2);
    property((gens::constant_from(NAMES), gens::string_of(gens::constant_from(['a', ' ', ':']), 0..=4), flips), |cx, (n, error, flips)| {
        let mut h = chain_of(&[n]);
        for (at_, x) in flips {
            let i = at_ % h.chain[0].len();
            h.chain[0][i] ^= x;
        }
        h.error = error.clone();
        let p = probe_from_handshake("h", &h, &ok, at(1_700_000_000), &[]);
        if !error.is_empty() {
            cx.collect("dial-error");
            prop_assert_eq!((p.ok, p.error), (false, error));
            prop_assert!(p.chain.is_empty());
        } else if p.ok {
            cx.collect("ok");
            prop_assert_eq!(p.chain.len(), 1);
            prop_assert_eq!(p.version, "TLS 1.3");
        } else {
            cx.collect("parse-error");
            prop_assert!(p.error.starts_with("tls: failed to parse certificate from server: "), "{}", p.error);
        }
    })
    .check();
}

//! electronfuse: a wire built from a model decodes back to it, the first sentinel wins, every
//! truncation of the wire is an error, and the audit follows the fuse states.

use spectra_macos::electronfuse::{self, Error, SENTINEL, Status};
use tear_pbt::prelude::*;

fn wire() -> Gen<(Vec<u8>, u8, Vec<u8>)> {
    gens::tuple((gens::bytes().max_len(6), gens::u8_range(0..=3), gens::vec(gens::constant_from([b'0', b'1', b'2', 0, b'x']), 0..=12)))
}

fn build(prefix: &[u8], version: u8, fuses: &[u8]) -> Vec<u8> {
    let mut d = prefix.to_vec();
    d.extend_from_slice(SENTINEL);
    d.push(version);
    d.push(fuses.len() as u8);
    d.extend_from_slice(fuses);
    d
}

fn contains_sentinel(b: &[u8]) -> bool {
    b.windows(SENTINEL.len()).any(|w| w == SENTINEL)
}

#[tear_pbt::test]
fn wire_round_trips() {
    property(wire(), |cx, (prefix, version, fuses)| {
        if contains_sentinel(&prefix) {
            return;
        }
        let c = electronfuse::parse(&build(&prefix, version, &fuses)).expect("valid wire");
        prop_assert_eq!(c.version, i64::from(version));
        prop_assert_eq!(c.fuses.len(), fuses.len());
        for (i, (f, b)) in c.fuses.iter().zip(&fuses).enumerate() {
            prop_assert_eq!(f.index, i as i64);
            prop_assert_eq!(f.status, electronfuse::status_from_byte(*b));
            prop_assert_eq!(
                f.status,
                match b {
                    b'0' => Status::Disabled,
                    b'1' => Status::Enabled,
                    _ => Status::Removed,
                }
            );
            prop_assert!(f.name.starts_with("Fuse") == (i >= 8), "{}", f.name);
        }
        cx.collect(if fuses.len() > 8 { "beyond v1" } else { "v1" });
    })
    .check();
}

#[tear_pbt::test]
fn truncated_wires_are_errors_and_no_sentinel_is_reported() {
    property(wire(), |_cx, (prefix, version, fuses)| {
        if contains_sentinel(&prefix) {
            return;
        }
        let full = build(&prefix, version, &fuses);
        let wire_start = prefix.len() + SENTINEL.len();
        for k in 0..full.len() {
            let r = electronfuse::parse(&full[..k]);
            if k < wire_start {
                prop_assert_eq!(r, Err(Error::NoSentinel), "k={k}");
            } else if k < wire_start + 2 {
                prop_assert_eq!(r, Err(Error::Truncated), "k={k}");
            } else {
                prop_assert_eq!(r, Err(Error::CountExceedsData(fuses.len())), "k={k}");
            }
        }
    })
    .check();
}

#[tear_pbt::test]
fn first_sentinel_wins() {
    property((wire(), wire()), |_cx, ((p1, v1, f1), (p2, v2, f2))| {
        if contains_sentinel(&p1) || contains_sentinel(&p2) {
            return;
        }
        let mut data = build(&p1, v1, &f1);
        data.extend(build(&p2, v2, &f2));
        let c = electronfuse::parse(&data).expect("first wire is complete");
        prop_assert_eq!(c.version, i64::from(v1));
        prop_assert_eq!(c.fuses.len(), f1.len());
    })
    .check();
}

#[tear_pbt::test]
fn audit_findings_follow_the_states() {
    property(gens::vec(gens::constant_from(*b"012"), 0..=10), |_cx, fuses| {
        let c = electronfuse::parse(&build(&[], 1, &fuses)).expect("valid");
        let findings = c.audit();
        let at = |i: usize| fuses.get(i).copied();
        let name_findings = |n: &str| findings.iter().filter(|f| f.fuse == n).count();
        prop_assert_eq!(name_findings("RunAsNode"), usize::from(at(0) == Some(b'1')));
        prop_assert_eq!(name_findings("EnableNodeOptionsEnvironmentVariable"), usize::from(at(2) == Some(b'1')));
        prop_assert_eq!(name_findings("EnableNodeCliInspectArguments"), usize::from(at(3) == Some(b'1')));
        prop_assert_eq!(name_findings("EnableEmbeddedAsarIntegrityValidation"), usize::from(at(4) == Some(b'0')));
        prop_assert_eq!(name_findings("OnlyLoadAppFromAsar"), usize::from(at(5) == Some(b'0')));
        prop_assert!(findings.iter().all(|f| matches!(f.severity.as_str(), "critical" | "warn" | "info")));
    })
    .check();
}

#[tear_pbt::test]
fn arbitrary_bytes_never_panic() {
    property(gens::bytes().max_len(40), |_cx, b| {
        let _ = electronfuse::parse(&b);
    })
    .check();
}

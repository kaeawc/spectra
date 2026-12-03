//! - `pressure/`: `spectra pressure` on Linux PSI and cgroup v2 trees, its errors, and the
//!   refusal on macOS.

use serde::Deserialize;

use super::{assert_case, ctx, kind_of, run};

#[derive(Deserialize)]
struct PressureInput {
    args: Vec<String>,
    os: String,
}

/// `spectra pressure`, JSON and text, on Linux fixture trees (served from the case's `root/` at
/// `/proc` and `/sys/fs/cgroup`), its errors, and the macOS refusal.
#[test]
fn pressure_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("pressure");
    let names: Vec<&str> = cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "flag-invalid-pid",
            "json-darwin",
            "json-linux-healthy",
            "json-linux-hex-psi",
            "json-linux-nopsi",
            "json-linux-pid",
            "linux-bad-psi",
            "text-darwin",
            "text-linux-healthy",
            "text-linux-hex-psi",
            "text-linux-nopsi",
            "text-linux-pid",
        ]
    );
    for case in &cases {
        let input: PressureInput = case.input();
        assert!(case.expected_stderr().is_some(), "{}: no expected.stderr", case.name);
        let (code, out, err) = run(&ctx(case, kind_of(&input.os), "test"), &input.args);
        assert_case(case, code, &out, &err);
    }
}

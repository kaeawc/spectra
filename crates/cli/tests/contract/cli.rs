//! - `cli/`: `spectra help`, `spectra version` with the version injected, and a bare `spectra`.

use serde::Deserialize;
use spectra_base::hostos::Kind;

use super::{assert_case, ctx, run};

#[derive(Deserialize)]
struct CliInput {
    args: Vec<String>,
    #[serde(default)]
    version: Option<String>,
}

#[test]
fn help_version_and_no_args_match_go() {
    let cases = spectra_contract::cases("cli");
    let names: Vec<&str> = cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["help", "no-args", "version"]);
    for case in &cases {
        let input: CliInput = case.input();
        // Help and version print the same on every OS.
        for os in [Kind::Linux, Kind::Darwin] {
            let ctx = ctx(case, os, input.version.as_deref().unwrap_or("not-the-injected-version"));
            let (code, out, err) = run(&ctx, &input.args);
            assert_case(case, code, &out, &err);
        }
    }
}

#[test]
fn version_prints_the_injected_version() {
    let case = spectra_contract::cases("cli").into_iter().find(|c| c.name == "version").expect("cli/version");
    let input: CliInput = case.input();
    let version = input.version.expect("the case injects a version");
    let (code, out, _) = run(&ctx(&case, Kind::Linux, &version), &input.args);
    assert_eq!((code, String::from_utf8(out).expect("utf8")), (0, format!("{version}\n")));
    let (_, out, _) = run(&ctx(&case, Kind::Linux, "v9.9.9"), &input.args);
    assert_eq!(out, b"v9.9.9\n", "version comes from the Ctx, not the case");
}

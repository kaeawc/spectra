//! The built `spectra` binary: `--version`, `-version` and `-V` print what `spectra version`
//! prints and exit 0 (#1001).

#![allow(clippy::disallowed_methods)] // these tests spawn the real binary

use std::process::Command;

fn spectra(args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_spectra")).args(args).output().expect("run spectra");
    (out.status.code(), String::from_utf8(out.stdout).expect("utf8"), String::from_utf8(out.stderr).expect("utf8"))
}

#[test]
fn version_flags_match_the_version_subcommand() {
    let want = spectra(&["version"]);
    assert_eq!(want.0, Some(0));
    assert!(want.1.ends_with('\n') && want.1.trim().len() > 1, "{:?}", want.1);
    assert_eq!(want.2, "");
    for flag in ["--version", "-version", "-V"] {
        assert_eq!(spectra(&[flag]), want, "{flag}");
    }
}

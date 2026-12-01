//! `spectra-shape-diff [--ignore-path <path>]... <go-bin> <rust-bin> -- <args>...`: runs both builds with the same
//! arguments and compares the shape of their JSON output (see `spectra_contract::shape`).
//! `--ignore-path` (repeatable, before the `--`) skips a path and its subtree on both sides.
//! Exit 0 when the shapes match, 1 with a path-by-path diff when they differ, 2 when the
//! comparison could not run.

use std::io::Write;
use std::process::ExitCode;

use spectra_base::proc::OsRunner;
use spectra_contract::shape::{self, Outcome};

const USAGE: &str = "usage: spectra-shape-diff [--ignore-path <path>]... <go-bin> <rust-bin> -- <args>...";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let parsed = match shape::parse_args(&args) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "spectra-shape-diff: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    // The one real-process entry point: tests drive `shape::run` with a FakeRunner.
    let outcome = shape::run(&OsRunner, &parsed.go, &parsed.rust, &parsed.rest, &parsed.ignore);
    let code = outcome.exit_code();
    match &outcome {
        Outcome::Match(m) => print!("{m}"),
        Outcome::Differ(m) | Outcome::Error(m) => {
            let _ = write!(std::io::stderr(), "{m}");
            if matches!(outcome, Outcome::Error(_)) {
                let _ = writeln!(std::io::stderr());
            }
        }
    }
    ExitCode::from(code as u8)
}

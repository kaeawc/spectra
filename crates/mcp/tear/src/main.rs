//! The MCP server's tear model tests (#1289): a test host binary that `tear test` runs. It serves
//! `mcp-jobs` ([`jobs`]); see docs/development/testing.md for how to run it, plant its bug and
//! replay a failure.

// A test host runs the job workers on real threads and waits on wall time for them to go idle;
// the seams the library crates take do not reach a process boundary.
#![allow(clippy::disallowed_methods)]

mod jobs;

fn main() {
    if let Err(err) = tear_host::serve_tests(vec![Box::new(jobs::JobsTest)]) {
        eprintln!("spectra-mcp-tear: {err}");
        std::process::exit(1);
    }
}

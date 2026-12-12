//! The daemon's tear model tests (#1289): a test host binary that `tear test` runs. It serves
//! two tests, `daemon-rpc` ([`rpc`]) and `hostwatch-alerts` ([`hostwatch`]); see
//! docs/development/testing.md for how to run them, plant their bugs and replay a failure.

// A test host drives a real socket server on real threads and waits on wall time for it; the
// seams the library crates take do not reach a process boundary.
#![allow(clippy::disallowed_methods)]

mod hostwatch;
mod rpc;

fn main() {
    if let Err(err) = tear_host::serve_tests(vec![Box::new(rpc::RpcTest), Box::new(hostwatch::HostwatchTest)]) {
        eprintln!("spectra-daemon-tear: {err}");
        std::process::exit(1);
    }
}

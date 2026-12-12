//! tear model tests of the daemon (#1289), served to `tear test` (`make tear`): seeded action
//! sequences against a real host, shrunk to the fewest steps and replayed from a token.
//!
//! - `daemon-rpc` ([`rpc`]): the JSON-RPC server over its Unix socket, two actions per step.
//! - `hostwatch-alerts` ([`alerts`]): the host-watch alert state on a fake clock.
//!
//! Each test plants one bug (`tear test --plant-bug`) so the model is known to catch it. See
//! docs/development/testing.md.

mod alerts;
mod rpc;
mod wait;

fn main() {
    let tests: Vec<Box<dyn tear_host::ErasedTest>> = vec![Box::new(rpc::RpcTest), Box::new(alerts::AlertsTest)];
    if let Err(err) = tear_host::serve_tests(tests) {
        eprintln!("spectra-daemon-tear: {err}");
        std::process::exit(1);
    }
}

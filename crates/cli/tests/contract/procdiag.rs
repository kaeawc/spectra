//! - `procdiag/`: `spectra procdiag` on Linux `/proc` trees sampled twice (`before/`, then
//!   `root/`), its errors, and the refusal on macOS.

use std::sync::Arc;

use serde::Deserialize;
use spectra_base::clock::FakeClock;
use spectra_cli::Ctx;

use super::{ProcdiagFs, ProcdiagSleeper, assert_case, ctx, kind_of, run};

#[derive(Deserialize)]
struct ProcdiagInput {
    args: Vec<String>,
    os: String,
    arch: String,
    now: String,
}

/// `spectra procdiag`, JSON and text, on Linux trees sampled twice, its errors, and the macOS
/// refusal: stdout, stderr and exit code, byte for byte.
#[test]
fn procdiag_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("procdiag");
    let names: Vec<&str> = cases.iter().map(|c| c.name.as_str()).collect();
    let mut want = vec![
        "darwin-json",
        "darwin-text",
        "flag-help",
        "flag-unknown",
        "interval-invalid",
        "interval-zero",
        "invalid-pid",
        "invalid-pid-zero",
    ];
    let scenarios = [
        "blocked-connect",
        "blocked-read",
        "cgroup-context",
        "cpu-spin",
        "fd-exhaustion",
        "fd-growth",
        "idle",
        "lock-wait",
        "many-threads",
        "memory-growth",
        "missing-files",
        "stopped",
        "uninterruptible",
        "zombie",
    ];
    let json: Vec<String> = scenarios.iter().map(|s| format!("json-{s}")).collect();
    let text: Vec<String> = scenarios.iter().map(|s| format!("text-{s}")).collect();
    want.extend(json.iter().map(String::as_str));
    want.push("no-such-process");
    want.extend(text.iter().map(String::as_str));
    want.extend(["usage-no-pid", "usage-two-pids"]);
    assert_eq!(names, want);
    for case in &cases {
        let input: ProcdiagInput = case.input();
        assert!(case.expected_stderr().is_some(), "{}: no expected.stderr", case.name);
        let slept = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let clock = Arc::new(FakeClock::new(input.now.parse().expect("now")));
        let fs = ProcdiagFs {
            before: spectra_base::fs::RootedFs::new(case.dir.join("before")),
            after: spectra_base::fs::RootedFs::new(case.dir.join("root")),
            slept: Arc::clone(&slept),
        };
        let ctx = Ctx {
            arch: input.arch.clone(),
            fs: Arc::new(fs),
            clock: Arc::clone(&clock) as Arc<dyn spectra_base::clock::Clock>,
            sleeper: Arc::new(ProcdiagSleeper { slept, clock }),
            ..ctx(case, kind_of(&input.os), "test")
        };
        let (code, out, err) = run(&ctx, &input.args);
        assert_case(case, code, &out, &err);
    }
}

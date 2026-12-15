//! - `load/`: `spectra load` on recorded macOS `ps`, `sysctl`, `vm_stat`, `lsof`, `df` and `mdutil`
//!   answers and Linux `/proc` trees (sampled twice for the CPU window): verdicts, worktree
//!   attribution under `--root`, devices, CI runners, Spotlight state, cgroup limits, and its
//!   flag errors.

use super::{LoadInput, assert_case, load_ctx, run};

/// `spectra load`, JSON and text: verdicts and exit codes, worktree attribution under `--root`
/// (typed, relative, symlinked), simulators and emulators, CI runners, Spotlight state, cgroup v1
/// and v2 limits, the Linux CPU window, memory that cannot be read, and every flag error:
/// stdout, stderr and exit code, byte for byte.
#[test]
fn load_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("load");
    let mut want: Vec<String> = [
        "flag-backoff-negative",
        "flag-boot-window-zero",
        "flag-disk-without-path",
        "flag-help",
        "flag-json-bad-bool",
        "flag-max-load-zero",
        "flag-min-free-negative",
        "flag-positional",
        "flag-root-missing-arg",
        "flag-sample-bad",
        "flag-sample-negative",
        "flag-top-bad",
        "flag-top-zero",
        "flag-unknown",
    ]
    .map(String::from)
    .to_vec();
    let scenarios = [
        "darwin-admit",
        "darwin-backoff",
        "darwin-ci-runner",
        "darwin-disk-backoff",
        "darwin-disk-hold",
        "darwin-disk-unreadable",
        "darwin-flags",
        "darwin-hold-load",
        "darwin-hold-memory",
        "darwin-idle",
        "darwin-indexing",
        "darwin-indexing-disabled",
        "darwin-indexing-noindex-dir",
        "darwin-indexing-volume-error",
        "darwin-loadavg-error",
        "darwin-memory-unreadable",
        "darwin-relative-root",
        "darwin-roots",
        "darwin-sample",
        "darwin-roots-two",
        "linux-admit",
        "linux-backoff",
        "linux-cgroup-v1",
        "linux-cgroup-v2",
        "linux-cgroup-v2-pressure",
        "linux-cgroup-v2-throttled",
        "linux-ci-runner-hosted",
        "linux-ci-runner-hosted-exe",
        "linux-ci-runner-hosted-no-cwd",
        "linux-ci-runner-hosted-no-root",
        "linux-hold-load",
        "linux-hold-memory",
        "linux-host-cpu",
        "linux-lifetime",
        "linux-memory-unreadable",
        "linux-spotlight-unsupported",
        "linux-window",
        "linux-window-long",
    ];
    for mode in ["json", "text"] {
        want.extend(scenarios.iter().map(|s| format!("{mode}-{s}")));
    }
    want.sort();
    let names: Vec<String> = cases.iter().map(|c| c.name.clone()).collect();
    assert_eq!(names, want);
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let input: LoadInput = case.input();
            assert!(case.expected_stderr().is_some(), "{}: no expected.stderr", case.name);
            let (code, out, err) = run(&load_ctx(case, &input), &input.args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} load cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

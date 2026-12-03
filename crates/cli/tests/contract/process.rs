//! - `process/` and `lineage/`: `spectra process` and `spectra lineage` on recorded process tables and Linux `/proc` trees.

use super::{ProcessInput, assert_case, process_ctx, run};

fn replay_process_kind(kind: &str, want: &[&str]) {
    let cases = spectra_contract::cases(kind);
    let names: Vec<&str> = cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, want);
    // Every case runs, so one report names every difference.
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let input: ProcessInput = case.input();
            assert!(case.expected_stderr().is_some(), "{}: no expected.stderr", case.name);
            let (code, out, err) = run(&process_ctx(case, &input), &input.args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} {kind} cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// `spectra process`: rows, trees, families, `--deep`, `--fd-breakdown`, every sort key, filters
/// and `--classify`, JSON and text, on macOS `ps` listings and Linux `/proc` trees, and its flag
/// errors: stdout, stderr and exit code, byte for byte.
#[test]
fn process_matches_go_through_dispatch() {
    replay_process_kind(
        "process",
        &[
            "flag-group-by-bogus",
            "flag-group-by-conflict",
            "flag-help",
            "flag-min-elapsed",
            "flag-min-rss",
            "flag-min-vsz-negative",
            "flag-top",
            "flag-unknown",
            "json-darwin",
            "json-darwin-classify",
            "json-darwin-deep",
            "json-darwin-family",
            "json-darwin-filters",
            "json-darwin-top-cpu",
            "json-darwin-tree",
            "json-linux",
            "json-linux-classify",
            "json-linux-comm-non-utf8",
            "json-linux-elf-classify",
            "json-linux-tree",
            "text-darwin",
            "text-darwin-bad-sort",
            "text-darwin-classify",
            "text-darwin-classify-tree",
            "text-darwin-deep",
            "text-darwin-family",
            "text-darwin-family-top",
            "text-darwin-fd-breakdown",
            "text-darwin-min-elapsed",
            "text-darwin-min-rss",
            "text-darwin-min-vsz",
            "text-darwin-no-match",
            "text-darwin-ppid",
            "text-darwin-ppid-tree",
            "text-darwin-ps-error",
            "text-darwin-sort-cmd",
            "text-darwin-sort-cpu",
            "text-darwin-sort-elapsed",
            "text-darwin-sort-mem",
            "text-darwin-sort-pid",
            "text-darwin-sort-rss",
            "text-darwin-sort-startedat",
            "text-darwin-sort-vsz",
            "text-darwin-top-cpu",
            "text-darwin-tree",
            "text-linux",
            "text-linux-classify",
            "text-linux-comm-non-utf8",
            "text-linux-elf-classify",
            "text-linux-tree",
        ],
    );
}

/// `spectra lineage <pid>`: ancestors, the descendant subtree, zombie and reparented flags, JSON
/// and text, on macOS and Linux, and its usage and lookup errors.
#[test]
fn lineage_matches_go_through_dispatch() {
    replay_process_kind(
        "lineage",
        &[
            "flag-bad-pid",
            "flag-help",
            "flag-no-pid",
            "flag-two-pids",
            "flag-unknown",
            "flag-zero-pid",
            "json-darwin",
            "json-darwin-reparented",
            "json-linux",
            "no-such-pid",
            "text-darwin",
            "text-darwin-reparented",
            "text-linux",
        ],
    );
}

/// `spectra system limits`: limits against usage, saturated hosts (exit 1), partial failures,
/// `--top` attribution from a deep process table, JSON and text, on macOS and on a Linux host
/// (where Go still asks the macOS tools), and its usage and flag errors.
#[test]
fn system_matches_go_through_dispatch() {
    replay_process_kind(
        "system",
        &[
            "flag-bad-bool",
            "flag-help",
            "flag-top-bad-value",
            "flag-unknown",
            "json-darwin",
            "json-darwin-lsof-exit1",
            "json-darwin-partial",
            "json-darwin-saturated",
            "json-darwin-top",
            "json-darwin-top-healthy",
            "json-linux",
            "json-linux-top",
            "text-darwin",
            "text-darwin-lsof-exit1",
            "text-darwin-partial",
            "text-darwin-positional-stops-flags",
            "text-darwin-saturated",
            "text-darwin-top",
            "text-darwin-top-healthy",
            "text-linux",
            "text-linux-top",
            "usage-flag-first",
            "usage-none",
            "usage-unknown",
        ],
    );
}

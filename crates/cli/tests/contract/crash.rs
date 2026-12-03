//! - `crash-list/`, `crash-signatures/`, `crash-oom/`, `crash-inspect/`, `crash-readiness/`,
//!   `core/` and `symbolicate/`: `spectra crash` over a synthetic DiagnosticReports tree, `.ips`
//!   reports and Mach-O fixtures (`tree.json` over `root/`) with recorded `atos`, `mdfind`,
//!   `sysctl` and `defaults` answers and an RLIMIT_CORE, `spectra core` over synthetic cores
//!   with recorded `jhsdb` runs, and `spectra symbolicate` over recorded `atos` answers and stdin.

use std::sync::Arc;

use serde::Deserialize;
use spectra_base::fs::Fs;
use spectra_cli::Ctx;
use spectra_contract::Case;

use super::{CrashLimitInput, inspect_ctx, replay_cases};

/// What a crash, core or symbolicate case recorded beyond `inspect`'s inputs.
#[derive(Deserialize)]
struct CrashInput {
    #[serde(default)]
    core_limit: Option<CrashLimitInput>,
    #[serde(default)]
    executables: Vec<String>,
    #[serde(default)]
    stdin: String,
}

/// A case's tree with the files Go treated as executable (`executables` in `case.json`; the
/// tree has no modes) reporting an executable mode.
struct ModeFs {
    inner: Box<dyn Fs>,
    exec: std::collections::HashSet<std::path::PathBuf>,
}

impl Fs for ModeFs {
    fn read(&self, path: &std::path::Path) -> std::io::Result<Vec<u8>> {
        self.inner.read(path)
    }
    fn read_dir(&self, path: &std::path::Path) -> std::io::Result<Vec<spectra_base::fs::DirEntry>> {
        self.inner.read_dir(path)
    }
    fn metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        let mut fi = self.inner.metadata(path)?;
        if self.exec.contains(path) {
            fi.mode = 0o755;
        }
        Ok(fi)
    }
    fn symlink_metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        self.inner.symlink_metadata(path)
    }
    fn read_link(&self, path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
        self.inner.read_link(path)
    }
}

/// `inspect`'s inputs (tree, calls, env, clock, zone) plus the recorded RLIMIT_CORE, the
/// executables and stdin.
fn crash_ctx(case: &Case) -> (Ctx, Vec<String>) {
    let (base, args) = inspect_ctx(case);
    let input: CrashInput = case.input();
    let limit = input.core_limit.map_or(Ok((0, 0)), |l| if l.error.is_empty() { Ok((l.soft, l.hard)) } else { Err(l.error) });
    let fs = ModeFs { inner: Box::new(case.tree_fs()), exec: input.executables.iter().map(std::path::PathBuf::from).collect() };
    let ctx = Ctx {
        fs: Arc::new(fs),
        core_limit: Arc::new(spectra_macos::crashready::FixedCoreLimit(limit)),
        stdin: Arc::new(spectra_cli::api::FixedStdin(input.stdin.into_bytes())),
        ..base
    };
    (ctx, args)
}

/// `spectra crash list`, JSON and text, over a DiagnosticReports tree (repeats, resource kills,
/// jetsam, hangs, `Retired/`, dotfiles, Unicode names, unparseable times, legacy, broken and
/// dangling reports, an unreadable directory): limits, `--dir`, empty and missing directories,
/// no home, flag errors and Linux.
#[test]
fn crash_list_matches_go_through_dispatch() {
    replay_cases("crash-list", 20, &crash_ctx);
}

/// `spectra crash signatures` over the same tree: grouping, ranking and samples.
#[test]
fn crash_signatures_matches_go_through_dispatch() {
    replay_cases("crash-signatures", 20, &crash_ctx);
}

/// `spectra crash oom` over the same tree: memory and jetsam kills (`null` when none, as Go).
#[test]
fn crash_oom_matches_go_through_dispatch() {
    replay_cases("crash-oom", 20, &crash_ctx);
}

/// `spectra crash inspect` and `resource`, JSON and text: every image-on-disk verdict over
/// Mach-O fixtures, `--all`, `--source-lines` through recorded `atos` and `mdfind` (and its
/// refusal on Linux), resource kills, legacy, missing, broken and mistyped reports, flag errors.
#[test]
fn crash_inspect_matches_go_through_dispatch() {
    replay_cases("crash-inspect", 66, &crash_ctx);
}

/// `spectra crash readiness`, JSON and text, over recorded `sysctl` and `defaults` answers, an
/// RLIMIT_CORE and `/cores`: cores disabled and enabled, failing reads, apps of each signing shape
/// (inspected as `spectra inspect` does), an uninspectable path, flag errors and Linux.
#[test]
fn crash_readiness_matches_go_through_dispatch() {
    replay_cases("crash-readiness", 26, &crash_ctx);
}

/// `spectra core inspect` and `core run`, JSON and text, over synthetic cores: every format,
/// auto-resolved, explicit and missing executables, recorded `jhsdb` output and failures,
/// unsupported actions, usage and flag errors, macOS and Linux.
#[test]
fn core_matches_go_through_dispatch() {
    replay_cases("core", 44, &crash_ctx);
}

/// `spectra symbolicate`, JSON and text, over recorded `atos` answers: arguments and stdin,
/// architectures, unresolved and blank lines, failures, bad load addresses, missing flags and
/// addresses, flag errors and the Linux refusal.
#[test]
fn symbolicate_matches_go_through_dispatch() {
    replay_cases("symbolicate", 18, &crash_ctx);
}

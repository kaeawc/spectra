//! Ports of `internal/rules/*_test.go`, and the replay of the Go cross-check recordings
//! (`internal/rules/crosscheck_contract_test.go`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use spectra_base::clock::FakeClock;
use spectra_base::fs::{Fs, OsFs, RootedFs};
use spectra_store::snapshot::Snapshot;

use super::{Finding, Rule, Seams};

mod crosscheck;
mod engine_rules;
mod facts;
mod jvm;
mod jvm_more;
mod misc;
mod templates;
mod yaml_rules;

/// A snapshot from Go-shaped JSON (the field names Go writes).
pub(crate) fn snap(v: serde_json::Value) -> Snapshot {
    serde_json::from_value(v).expect("snapshot json")
}

/// The fixed time the tests' clocks read: the day the cross-check was recorded.
pub(crate) fn test_now() -> jiff::Timestamp {
    "2026-11-28T00:00:00Z".parse().expect("timestamp")
}

/// Seams over a filesystem, with the placeholder home and the fixed clock.
pub(crate) fn seams_with(fs: Arc<dyn Fs>) -> Seams {
    Seams { fs, home: "/Users/placeholder".into(), clock: Arc::new(FakeClock::new(test_now())) }
}

/// Seams that see nothing on disk.
pub(crate) fn empty_seams() -> Seams {
    seams_with(Arc::new(RootedFs::new(fixture_dir().join("empty-root-does-not-exist"))))
}

pub(crate) fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/crosscheck")
}

pub(crate) fn read_fixture(rel: &str) -> String {
    OsFs.read_to_string(&fixture_dir().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// The built-in rule with `id`.
pub(crate) fn builtin(id: &str) -> Rule {
    super::builtins(&empty_seams()).into_iter().find(|r| r.id == id).unwrap_or_else(|| panic!("no built-in {id}"))
}

/// The built-in rule `id` run on `s`.
pub(crate) fn run(id: &str, s: &Snapshot) -> Vec<Finding> {
    builtin(id).matches(s)
}

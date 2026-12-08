//! Spectra's recommendations engine (Go's `internal/rules`): the built-in rule catalog, CEL/YAML
//! rule files, project overrides (`spectra.yml`) and JVM app profiles, and the cross-host rollups
//! over them (Go's `internal/fleet`), persisted issues (Go's `internal/issues`) and diagnostic
//! playbooks (Go's `internal/playbook`).

#[cfg(feature = "rules")]
pub mod fleet;
#[cfg(feature = "rules")]
pub mod issues;
pub mod playbook;
#[cfg(feature = "rules")]
pub mod rules;
pub mod whatswrong;

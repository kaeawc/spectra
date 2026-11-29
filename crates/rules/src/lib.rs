//! Spectra's recommendations engine (Go's `internal/rules`): the built-in rule catalog, CEL/YAML
//! rule files, project overrides (`spectra.yml`) and JVM app profiles, and the cross-host rollups
//! over them (Go's `internal/fleet`).

pub mod fleet;
pub mod rules;

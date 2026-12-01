//! Evaluation (Go's `engine.go`).

use spectra_store::snapshot::Snapshot;

use super::overrides::{Overrides, apply_overrides};
use super::types::{Finding, Rule};

/// Runs every rule against `snap` (Go's `Evaluate`): findings sorted by severity (high first),
/// then rule ID, then subject, keeping catalog order among equals.
pub fn evaluate(snap: &Snapshot, catalog: &[Rule]) -> Vec<Finding> {
    let mut all: Vec<Finding> = catalog.iter().flat_map(|r| r.matches(snap)).collect();
    all.sort_by(|a, b| {
        a.severity.order().cmp(&b.severity.order()).then_with(|| a.rule_id.cmp(&b.rule_id)).then_with(|| a.subject.cmp(&b.subject))
    });
    all
}

/// A loaded catalog: the built-ins and rule files, with project overrides applied.
#[derive(Clone, Debug, Default)]
pub struct Engine {
    pub catalog: Vec<Rule>,
}

impl Engine {
    pub fn new(catalog: Vec<Rule>) -> Engine {
        Engine { catalog }
    }

    /// Drops disabled rules and applies severity overrides (Go's `ApplyOverrides`).
    pub fn with_overrides(self, overrides: &Overrides) -> Engine {
        Engine { catalog: apply_overrides(self.catalog, overrides) }
    }

    pub fn evaluate(&self, snap: &Snapshot) -> Vec<Finding> {
        evaluate(snap, &self.catalog)
    }
}

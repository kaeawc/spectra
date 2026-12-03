//! Diagnostic playbooks (Go's `internal/playbook`): problem-first workflows over Spectra's
//! collectors, and the fseventsd backup-leak analysis ([`analyze_fseventsd_leak`]).
//!
//! The built-in catalog is `playbook/catalog.json`, written from the Go definitions by
//! `internal/playbook`'s `TestCrosscheckDefaultCatalog` (which fails when the two drift).

mod fseventsd;

pub use fseventsd::{
    FSEVENTSD_LEAK_REMEDIATION, FSEVENTSD_LEAK_RULE_ID, FseventsdLeakReport, FseventsdLeakSignals, FseventsdLeakStep,
    analyze_fseventsd_leak, format_backupd_error_rate, format_bytes,
};

use serde::{Deserialize, Serialize};

#[cfg(test)]
mod tests;

/// A problem-first diagnostic workflow (Go's `Playbook`, which has no JSON tags).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Playbook {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Title")]
    pub title: String,
    #[serde(rename = "Symptom")]
    pub symptom: String,
    #[serde(rename = "Description")]
    pub description: String,
    /// `None` is Go's nil slice.
    #[serde(rename = "Steps")]
    pub steps: Option<Vec<Step>>,
    #[serde(rename = "References")]
    pub references: Option<Vec<Reference>>,
}

/// One diagnostic action (Go's `Step`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Step {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Title")]
    pub title: String,
    #[serde(rename = "Purpose")]
    pub purpose: String,
    #[serde(rename = "Commands")]
    pub commands: Option<Vec<Command>>,
    #[serde(rename = "Signals")]
    pub signals: Option<Vec<Signal>>,
}

/// A Spectra command template; `args` leaves out the leading `spectra` (Go's `Command`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Command {
    #[serde(rename = "Args")]
    pub args: Option<Vec<String>>,
    #[serde(rename = "Description")]
    pub description: String,
    #[serde(rename = "Destructive")]
    pub destructive: bool,
}

/// How to read a step's result (Go's `Signal`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Signal {
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Meaning")]
    pub meaning: String,
}

/// A link back to collector documentation (Go's `Reference`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Reference {
    #[serde(rename = "Title")]
    pub title: String,
    #[serde(rename = "Path")]
    pub path: String,
}

impl Playbook {
    pub fn steps(&self) -> &[Step] {
        self.steps.as_deref().unwrap_or_default()
    }

    pub fn references(&self) -> &[Reference] {
        self.references.as_deref().unwrap_or_default()
    }
}

impl Step {
    pub fn commands(&self) -> &[Command] {
        self.commands.as_deref().unwrap_or_default()
    }

    pub fn signals(&self) -> &[Signal] {
        self.signals.as_deref().unwrap_or_default()
    }
}

impl Command {
    pub fn args(&self) -> &[String] {
        self.args.as_deref().unwrap_or_default()
    }
}

/// Named playbooks (Go's `Catalog`).
pub trait Catalog {
    /// Sorted by ID.
    fn list(&self) -> Vec<Playbook>;
    fn get(&self, id: &str) -> Option<Playbook>;
}

/// An in-memory catalog (Go's `StaticCatalog`).
#[derive(Clone, Debug, Default)]
pub struct StaticCatalog {
    list: Vec<Playbook>,
}

impl StaticCatalog {
    /// Go's `NewStaticCatalog`: every playbook validated, IDs unique, listed by ID.
    pub fn new(playbooks: Vec<Playbook>) -> Result<StaticCatalog, String> {
        let mut seen = std::collections::HashSet::new();
        for pb in &playbooks {
            validate(pb)?;
            if !seen.insert(pb.id.clone()) {
                return Err(format!("duplicate playbook id {}", quote(&pb.id)));
            }
        }
        let mut list = playbooks;
        list.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(StaticCatalog { list })
    }
}

impl Catalog for StaticCatalog {
    fn list(&self) -> Vec<Playbook> {
        self.list.clone()
    }

    fn get(&self, id: &str) -> Option<Playbook> {
        self.list.iter().find(|pb| pb.id == id).cloned()
    }
}

fn quote(s: &str) -> String {
    spectra_host::goerr::quote(s)
}

/// Go's `Validate`: the fields renderers and callers rely on.
pub fn validate(pb: &Playbook) -> Result<(), String> {
    let id = quote(&pb.id);
    if pb.id.trim().is_empty() {
        return Err("playbook id is required".into());
    }
    if pb.title.trim().is_empty() {
        return Err(format!("playbook {id} title is required"));
    }
    if pb.symptom.trim().is_empty() {
        return Err(format!("playbook {id} symptom is required"));
    }
    if pb.steps().is_empty() {
        return Err(format!("playbook {id} must have at least one step"));
    }
    let mut step_ids = std::collections::HashSet::new();
    for step in pb.steps() {
        if step.id.trim().is_empty() {
            return Err(format!("playbook {id} has a step without an id"));
        }
        if !step_ids.insert(step.id.as_str()) {
            return Err(format!("playbook {id} has duplicate step id {}", quote(&step.id)));
        }
        if step.title.trim().is_empty() {
            return Err(format!("playbook {id} step {} title is required", quote(&step.id)));
        }
        if step.commands().iter().any(|c| c.args().is_empty()) {
            return Err(format!("playbook {id} step {} has an empty command", quote(&step.id)));
        }
    }
    Ok(())
}

const CATALOG_JSON: &str = include_str!("playbook/catalog.json");

/// The playbooks that diagnose a macOS-only subsystem (fseventsd, Time Machine, backupd), which
/// a Linux host's list leaves out.
pub const MACOS_ONLY: &[&str] = &["fseventsd-leak"];

/// `list` without the playbooks that cannot apply on an `os` host.
pub fn for_os(list: Vec<Playbook>, os: spectra_base::hostos::Kind) -> Vec<Playbook> {
    if os.resolve() == spectra_base::hostos::Kind::Darwin {
        return list;
    }
    list.into_iter().filter(|pb| !MACOS_ONLY.contains(&pb.id.as_str())).collect()
}

/// Go's `MustDefaultCatalog`.
///
/// # Panics
///
/// When the embedded catalog does not decode or validate, as Go's does on invalid definitions.
pub fn default_catalog() -> StaticCatalog {
    let playbooks: Vec<Playbook> = serde_json::from_str(CATALOG_JSON).expect("playbook: embedded catalog decodes");
    StaticCatalog::new(playbooks).expect("playbook: embedded catalog validates")
}

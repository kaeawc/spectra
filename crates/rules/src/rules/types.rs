//! The engine's values (Go's `types.go` and `RuleDiagnostic`).

use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use spectra_store::snapshot::Snapshot;

/// How urgent a finding is (Go's `Severity`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
    Low,
    #[default]
    Info,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        }
    }

    /// Go's `parseSeverity`: one of the four names, exactly.
    pub fn parse(raw: &str) -> Result<Severity, String> {
        match raw {
            "high" => Ok(Severity::High),
            "medium" => Ok(Severity::Medium),
            "low" => Ok(Severity::Low),
            "info" => Ok(Severity::Info),
            _ => Err(format!("invalid severity {}", spectra_host::goerr::quote(raw))),
        }
    }

    /// The sort key: high first.
    pub(crate) fn order(self) -> u8 {
        match self {
            Severity::High => 0,
            Severity::Medium => 1,
            Severity::Low => 2,
            Severity::Info => 3,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One instance of a rule firing against a snapshot (Go's `Finding`). One rule can emit several
/// (one per JDK, say).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub message: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub fix: String,
    /// What the finding is about ("JDK 11 at /path"); empty for host-level findings.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub subject: String,
}

/// The matcher a [`Rule`] runs.
pub type MatchFn = Arc<dyn Fn(&Snapshot) -> Vec<Finding> + Send + Sync>;

/// One declarative check (Go's `Rule`). Zero findings means it did not fire.
#[derive(Clone)]
pub struct Rule {
    pub id: String,
    pub severity: Severity,
    /// Where the rule came from: empty for a built-in, the file path for a YAML rule.
    pub source: String,
    /// Catalog metadata for inspection commands.
    pub message: String,
    pub fix: String,
    matcher: MatchFn,
}

impl Rule {
    pub fn new(id: &str, severity: Severity, matcher: impl Fn(&Snapshot) -> Vec<Finding> + Send + Sync + 'static) -> Rule {
        Rule { id: id.to_string(), severity, source: String::new(), message: String::new(), fix: String::new(), matcher: Arc::new(matcher) }
    }

    /// Sets the catalog metadata.
    pub fn with_meta(mut self, message: &str, fix: &str) -> Rule {
        self.message = message.to_string();
        self.fix = fix.to_string();
        self
    }

    pub fn with_source(mut self, source: &str) -> Rule {
        self.source = source.to_string();
        self
    }

    /// Runs the rule (Go's `r.MatchFn(s)`).
    pub fn matches(&self, snap: &Snapshot) -> Vec<Finding> {
        (self.matcher)(snap)
    }

    pub(crate) fn matcher(&self) -> MatchFn {
        self.matcher.clone()
    }

    pub(crate) fn with_matcher(mut self, matcher: MatchFn) -> Rule {
        self.matcher = matcher;
        self
    }
}

impl fmt::Debug for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rule").field("id", &self.id).field("severity", &self.severity).field("source", &self.source).finish()
    }
}

/// A catalog validation problem with source context (Go's `RuleDiagnostic`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleDiagnostic {
    pub source: String,
    pub line: usize,
    pub id: String,
    pub err: String,
}

impl fmt::Display for RuleDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let loc = match (self.source.is_empty(), self.line) {
            (false, line) if line > 0 => format!("{}:{line}", self.source),
            (false, _) => self.source.clone(),
            _ => "rule".to_string(),
        };
        if self.id.is_empty() { write!(f, "{loc}: {}", self.err) } else { write!(f, "{loc}: {}: {}", self.id, self.err) }
    }
}

/// An error loading rules, profiles or overrides. Its text is Go's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleError {
    Diagnostic(RuleDiagnostic),
    Other(String),
}

impl RuleError {
    pub(crate) fn other(msg: impl Into<String>) -> RuleError {
        RuleError::Other(msg.into())
    }

    pub(crate) fn diag(source: &str, line: usize, id: &str, err: impl Into<String>) -> RuleError {
        RuleError::Diagnostic(RuleDiagnostic { source: source.to_string(), line, id: id.to_string(), err: err.into() })
    }
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuleError::Diagnostic(d) => d.fmt(f),
            RuleError::Other(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for RuleError {}

/// Go's `os.ReadFile` error text: `open <path>: no such file or directory`.
pub(crate) fn read_error(path: &str, err: &std::io::Error) -> RuleError {
    RuleError::other(format!("open {path}: {}", go_errno_text(err)))
}

/// The lower-case errno text Go prints (`no such file or directory`), not Rust's `(os error 2)`.
fn go_errno_text(err: &std::io::Error) -> String {
    match err.kind() {
        std::io::ErrorKind::NotFound => "no such file or directory".into(),
        std::io::ErrorKind::PermissionDenied => "permission denied".into(),
        std::io::ErrorKind::IsADirectory => "is a directory".into(),
        _ => {
            let text = err.to_string();
            let text = text.split(" (os error").next().unwrap_or(&text).to_string();
            let mut chars = text.chars();
            match chars.next() {
                Some(c) => c.to_lowercase().chain(chars).collect(),
                None => text,
            }
        }
    }
}

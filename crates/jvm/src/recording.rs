//! Analysis contracts for diagnostic recordings captured from applications and their runtimes
//! (Go's `internal/recording`).

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;
use spectra_base::gojson;

/// A recording, without assuming a runtime (Go's `Artifact`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Artifact {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub kind: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub runtime: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub architecture: String,
}

/// Analyzer-independent knobs for choosing event views (Go's `Options`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Options {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub views: Vec<String>,
}

/// Go's `Analysis.Summary` is `any`; an analysis without one uses this, which never prints.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct NoSummary;

/// Runtime metadata, parsed event views and findings for one recording (Go's `Analysis`).
/// `summary` is the analyzer's own value; `None` is Go's nil, which `omitempty` drops.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Analysis<S = NoSummary> {
    pub artifact: Artifact,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<S>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub views: Vec<View>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub narrative: Vec<Finding>,
}

/// One named perspective over a recording's events (Go's `View`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct View {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub path: String,
    pub view: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub tables: Vec<Table>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub raw: String,
}

/// One tabular section from an analyzer backend (Go's `Table`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Table {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub title: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub columns: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub rows: Vec<Row>,
}

/// One event-view row (Go's `Row`, a `map[string]string`, written with sorted keys).
pub type Row = BTreeMap<String, String>;

/// A human-oriented observation from a recording (Go's `Finding`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub area: String,
    pub severity: String,
    pub summary: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub detail: String,
}

/// Turns one recording into views and findings (Go's `Analyzer`). `Err` is Go's error text.
pub trait Analyzer<S = NoSummary>: Send + Sync {
    fn analyze_recording(&self, path: &str, opts: &Options) -> Result<Analysis<S>, String>;
}

/// A function as an [`Analyzer`] (Go's `AnalyzerFunc`).
pub struct AnalyzerFn<F>(pub F);

impl<S, F> Analyzer<S> for AnalyzerFn<F>
where
    F: Fn(&str, &Options) -> Result<Analysis<S>, String> + Send + Sync,
{
    fn analyze_recording(&self, path: &str, opts: &Options) -> Result<Analysis<S>, String> {
        (self.0)(path, opts)
    }
}

/// Dispatches analysis by recording kind (Go's `Registry`).
pub struct Registry<S = NoSummary> {
    analyzers: HashMap<String, Box<dyn Analyzer<S>>>,
}

impl<S> Default for Registry<S> {
    fn default() -> Self {
        Registry { analyzers: HashMap::new() }
    }
}

impl<S> Registry<S> {
    /// Go's `NewRegistry`.
    pub fn new() -> Self {
        Registry::default()
    }

    /// Binds `analyzer` to `kind`, replacing an earlier one.
    pub fn register(&mut self, kind: &str, analyzer: Box<dyn Analyzer<S>>) {
        self.analyzers.insert(kind.to_string(), analyzer);
    }

    /// Runs the analyzer registered for `kind`.
    pub fn analyze(&self, kind: &str, path: &str, opts: &Options) -> Result<Analysis<S>, String> {
        let Some(analyzer) = self.analyzers.get(kind) else {
            return Err(format!("no recording analyzer registered for {}", spectra_host::goerr::quote(kind)));
        };
        analyzer.analyze_recording(path, opts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_dispatches_analyzer_by_kind() {
        let mut registry: Registry = Registry::new();
        registry.register(
            "sample",
            Box::new(AnalyzerFn(|path: &str, opts: &Options| {
                Ok(Analysis {
                    artifact: Artifact { path: path.into(), kind: "sample".into(), runtime: "native".into(), ..Artifact::default() },
                    views: vec![View { view: opts.views[0].clone(), ..View::default() }],
                    ..Analysis::default()
                })
            })),
        );
        let got = registry.analyze("sample", "/tmp/app.trace", &Options { views: vec!["latency".into()] }).expect("analyze");
        assert_eq!(got.artifact.kind, "sample");
        assert_eq!(got.artifact.runtime, "native");
        assert_eq!(got.views.len(), 1);
        assert_eq!(got.views[0].view, "latency");
    }

    #[test]
    fn registry_reports_missing_analyzer() {
        let registry: Registry = Registry::new();
        let err = registry.analyze("missing", "/tmp/app.trace", &Options::default()).expect_err("missing");
        assert_eq!(err, "no recording analyzer registered for \"missing\"");
    }

    #[test]
    fn analysis_omits_empty_fields_as_go_does() {
        let a: Analysis = Analysis { artifact: Artifact { kind: "jfr".into(), ..Artifact::default() }, ..Analysis::default() };
        assert_eq!(String::from_utf8(gojson::to_vec(&a).expect("json")).expect("utf8"), r#"{"artifact":{"kind":"jfr"}}"#);
    }
}

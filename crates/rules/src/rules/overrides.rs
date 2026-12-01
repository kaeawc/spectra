//! Project-local adjustments from `spectra.yml` (Go's `overrides.go`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use spectra_base::fs::Fs;
use spectra_store::snapshot::Snapshot;

use super::types::{Rule, RuleError, Severity, read_error};

/// Go's `Overrides`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Overrides {
    pub disabled: BTreeSet<String>,
    pub severity: BTreeMap<String, Severity>,
}

impl Overrides {
    /// Go's `Empty`.
    pub fn is_empty(&self) -> bool {
        self.disabled.is_empty() && self.severity.is_empty()
    }
}

/// Go's `LoadOverrides`.
pub fn load_overrides(fs: &dyn Fs, path: &str) -> Result<Overrides, RuleError> {
    let data = fs.read(Path::new(path)).map_err(|e| read_error(path, &e))?;
    parse_overrides(&data)
}

/// Go's `ParseOverrides`: the `rules:` subset of spectra.yml,
///
/// ```yaml
/// rules:
///   disabled:
///     - app-unsigned
///   severity:
///     jvm-eol-version: high
/// ```
pub fn parse_overrides(data: &[u8]) -> Result<Overrides, RuleError> {
    let mut out = Overrides::default();
    let (mut section, mut mode) = (String::new(), String::new());
    let text = String::from_utf8_lossy(data);
    // bufio.Scanner's lines: split on \n, a trailing \r dropped, no final empty line.
    let mut lines: Vec<&str> = text.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    for (i, raw) in lines.iter().enumerate() {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        let line_no = i + 1;
        let line = raw.split('#').next().unwrap_or("");
        if line.trim().is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        let trimmed = line.trim();
        if indent == 0 {
            section = trimmed.strip_suffix(':').unwrap_or("").to_string();
            mode.clear();
            continue;
        }
        if section != "rules" {
            continue;
        }
        if indent == 2 {
            mode = match trimmed {
                "disabled:" => "disabled".into(),
                "severity:" => "severity".into(),
                _ => {
                    return Err(RuleError::other(format!("line {line_no}: unsupported rules key {}", super::gofmt::quote(trimmed))));
                }
            };
            continue;
        }
        parse_value(trimmed, line_no, &mode, &mut out)?;
    }
    Ok(out)
}

fn parse_value(trimmed: &str, line_no: usize, mode: &str, out: &mut Overrides) -> Result<(), RuleError> {
    match mode {
        "disabled" => {
            let id = trimmed.strip_prefix("- ").map(str::trim).filter(|id| !id.is_empty());
            let Some(id) = id else {
                return Err(RuleError::other(format!("line {line_no}: disabled rule must be '- <rule-id>'")));
            };
            out.disabled.insert(id.to_string());
        }
        "severity" => {
            let parsed =
                trimmed.split_once(':').map(|(id, sev)| (id.trim(), sev.trim())).filter(|(id, sev)| !id.is_empty() && !sev.is_empty());
            let Some((id, sev)) = parsed else {
                return Err(RuleError::other(format!("line {line_no}: severity override must be '<rule-id>: <severity>'")));
            };
            let severity = Severity::parse(sev).map_err(|e| RuleError::other(format!("line {line_no}: {e}")))?;
            out.severity.insert(id.to_string(), severity);
        }
        _ => return Err(RuleError::other(format!("line {line_no}: unsupported rules override syntax"))),
    }
    Ok(())
}

/// Go's `ApplyOverrides`: disabled rules dropped, severity overrides applied to the rule and to
/// every finding it emits.
pub fn apply_overrides(catalog: Vec<Rule>, overrides: &Overrides) -> Vec<Rule> {
    if overrides.is_empty() {
        return catalog;
    }
    catalog
        .into_iter()
        .filter(|r| !overrides.disabled.contains(&r.id))
        .map(|rule| match overrides.severity.get(&rule.id) {
            Some(&severity) => {
                let inner = rule.matcher();
                let mut rule = rule.with_matcher(Arc::new(move |s: &Snapshot| {
                    let mut findings = inner(s);
                    for f in &mut findings {
                        f.severity = severity;
                    }
                    findings
                }));
                rule.severity = severity;
                rule
            }
            None => rule,
        })
        .collect()
}

/// Go's `OverrideWarnings`: one sorted warning per override ID no rule has.
pub fn override_warnings(overrides: &Overrides, catalog: &[Rule]) -> Vec<String> {
    let known: BTreeSet<&str> = catalog.iter().map(|r| r.id.as_str()).collect();
    let ids: BTreeSet<&String> = overrides.disabled.iter().chain(overrides.severity.keys()).collect();
    ids.into_iter()
        .filter(|id| !known.contains(id.as_str()))
        .map(|id| format!("rules override references unknown rule {}", super::gofmt::quote(id)))
        .collect()
}

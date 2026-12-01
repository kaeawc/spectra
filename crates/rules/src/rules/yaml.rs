//! CEL/YAML rule files (Go's `yaml.go`): YAML carries the metadata and templates, CEL the
//! side-effect-free predicate in `match`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use spectra_base::fs::Fs;
use spectra_store::snapshot::Snapshot;

use super::cel_env::{self, Activation, Match};
use super::data::Data;
use super::projection::snapshot_activation;
use super::template::{Template, data_with_item};
use super::types::{Finding, Rule, RuleError, Severity, read_error};
use super::yamlnode::{self, Kind, Node, duplicate_keys, unmarshal_errors};

/// One external rule (Go's `YAMLRuleSpec`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct YamlRuleSpec {
    pub id: String,
    /// The raw severity text; [`load_yaml_rule_specs`] has checked it.
    pub severity: String,
    pub for_each: String,
    #[allow(clippy::struct_field_names)]
    pub r#match: String,
    pub subject: String,
    pub message: String,
    pub fix: String,
    pub tags: Vec<String>,
    pub source: String,
    pub line: usize,
}

const RULE_FIELDS: [&str; 8] = ["id", "severity", "for_each", "match", "subject", "message", "fix", "tags"];

/// Go's `LoadYAMLRules`: every file's rules, compiled, refusing a rule ID defined twice.
pub fn load_files(fs: &dyn Fs, paths: &[String]) -> Result<Vec<Rule>, RuleError> {
    let mut out = Vec::new();
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for path in paths {
        for spec in load_yaml_rule_specs(fs, path)? {
            if let Some(prev) = seen.get(&spec.id) {
                return Err(RuleError::diag(&spec.source, spec.line, &spec.id, format!("duplicate rule ID, already defined in {prev}")));
            }
            let rule = compile_yaml_rule(&spec)?;
            seen.insert(spec.id.clone(), spec.source.clone());
            out.push(rule);
        }
    }
    Ok(out)
}

/// Go's `LoadYAMLRuleSpecs`: a list of rules, or an object with a `rules` list.
pub fn load_yaml_rule_specs(fs: &dyn Fs, path: &str) -> Result<Vec<YamlRuleSpec>, RuleError> {
    let data = fs.read(Path::new(path)).map_err(|e| read_error(path, &e))?;
    let text = String::from_utf8_lossy(&data);
    let root = yamlnode::parse(&text).map_err(|e| RuleError::other(format!("{path}: parse YAML: {e}")))?;
    let Some(root) = root else { return Ok(Vec::new()) };
    let list = top_level_list(&root, "rules", "rule").map_err(|e| RuleError::diag(path, root.line, "", e))?;
    let mut specs = Vec::new();
    for child in list {
        if !child.is_map() {
            return Err(RuleError::diag(path, child.line, "", "rule must be a mapping"));
        }
        for (k, _) in child.pairs() {
            let key = k.scalar().unwrap_or("");
            if !RULE_FIELDS.contains(&key) {
                return Err(RuleError::diag(path, child.line, "", format!("unknown rule field {}", super::gofmt::quote(key))));
            }
        }
        let mut spec = decode_rule(child).map_err(|e| RuleError::diag(path, child.line, "", e))?;
        spec.source = path.to_string();
        spec.line = child.line;
        validate(&spec).map_err(|e| RuleError::diag(path, child.line, &spec.id, e))?;
        specs.push(spec);
    }
    Ok(specs)
}

/// Go's `yamlRulesNode` / `profilesListNode`.
pub(crate) fn top_level_list<'a>(root: &'a Node, key: &str, what: &str) -> Result<&'a [Node], String> {
    match &root.kind {
        Kind::Seq(items) => Ok(items),
        Kind::Map(pairs) => match pairs.iter().find(|(k, _)| k.scalar() == Some(key)) {
            Some((_, v)) => match &v.kind {
                Kind::Seq(items) => Ok(items),
                _ => Err(format!("{key} must be a list")),
            },
            None => Err(format!("top-level mapping must contain {key}")),
        },
        Kind::Scalar(..) => Err(format!("top-level YAML must be a {what} list or {{{key}: [...]}}")),
    }
}

/// yaml.v3's struct decode of a rule mapping: field types, and each field set once.
fn decode_rule(node: &Node) -> Result<YamlRuleSpec, String> {
    let mut spec = YamlRuleSpec::default();
    let mut errs = Vec::new();
    let dups = duplicate_keys(node);
    if !dups.is_empty() {
        return Err(unmarshal_errors(&dups));
    }
    for (k, v) in node.pairs() {
        let key = k.scalar().unwrap_or("");
        match key {
            "id" => spec.id = v.decode_string(&mut errs),
            "severity" => spec.severity = v.decode_string(&mut errs),
            "for_each" => spec.for_each = v.decode_string(&mut errs),
            "match" => spec.r#match = v.decode_string(&mut errs),
            "subject" => spec.subject = v.decode_string(&mut errs),
            "message" => spec.message = v.decode_string(&mut errs),
            "fix" => spec.fix = v.decode_string(&mut errs),
            "tags" => spec.tags = v.decode_strings(&mut errs),
            _ => {}
        }
    }
    if errs.is_empty() { Ok(spec) } else { Err(unmarshal_errors(&errs)) }
}

fn validate(spec: &YamlRuleSpec) -> Result<(), String> {
    if spec.id.trim().is_empty() {
        return Err("id is required".into());
    }
    if spec.r#match.trim().is_empty() {
        return Err("match is required".into());
    }
    if spec.message.trim().is_empty() {
        return Err("message is required".into());
    }
    Severity::parse(&spec.severity)?;
    if !spec.for_each.is_empty() && !matches!(spec.for_each.as_str(), "apps" | "processes" | "jvms" | "toolchains.jdks") {
        return Err(format!("unsupported for_each {}", super::gofmt::quote(&spec.for_each)));
    }
    Ok(())
}

struct Compiled {
    spec: YamlRuleSpec,
    severity: Severity,
    matcher: Match,
    message: Option<Template>,
    fix: Option<Template>,
    subject: Option<Template>,
}

/// Go's `CompileYAMLRule`: the CEL match and the three templates, as one [`Rule`].
pub fn compile_yaml_rule(spec: &YamlRuleSpec) -> Result<Rule, RuleError> {
    let diag = |err: String| RuleError::diag(&spec.source, spec.line, &spec.id, err);
    let severity = Severity::parse(&spec.severity).map_err(diag)?;
    let matcher = cel_env::compile(&spec.r#match).map_err(diag)?;
    let template = |field: &str, raw: &str| -> Result<Option<Template>, RuleError> {
        if raw.is_empty() {
            return Ok(None);
        }
        Template::parse(field, raw).map(Some).map_err(|e| diag(format!("{field} template: {e}")))
    };
    let compiled = Arc::new(Compiled {
        message: template("message", &spec.message)?,
        fix: template("fix", &spec.fix)?,
        subject: template("subject", &spec.subject)?,
        spec: spec.clone(),
        severity,
        matcher,
    });
    let c = compiled.clone();
    Ok(Rule::new(&spec.id, severity, move |s: &Snapshot| eval_rule(s, &c)).with_meta(&spec.message, &spec.fix).with_source(&spec.source))
}

/// Go's `collectionItems`.
fn collection_items(activation: &BTreeMap<String, Data>, path: &str) -> Vec<Data> {
    let mut parts = path.split('.');
    let mut value = parts.next().and_then(|p| activation.get(p)).cloned();
    for part in parts {
        value = match value {
            Some(Data::Map(mut m, _)) => m.remove(part),
            _ => None,
        };
    }
    match value {
        Some(Data::List(items, _)) => items,
        _ => Vec::new(),
    }
}

/// Go's `evalYAMLRule`.
fn eval_rule(s: &Snapshot, c: &Compiled) -> Vec<Finding> {
    let activation = snapshot_activation(s);
    let act = Activation::new(&activation);
    let items: Vec<Option<Data>> = if c.spec.for_each.is_empty() {
        vec![None]
    } else {
        collection_items(&activation, &c.spec.for_each).into_iter().map(Some).collect()
    };
    let mut out = Vec::new();
    for item in &items {
        if cel_env::eval_bool(&c.matcher, &act, item.as_ref()) != Some(true) {
            continue;
        }
        let data = data_with_item(&activation, item.as_ref());
        out.push(Finding {
            rule_id: c.spec.id.clone(),
            severity: c.severity,
            message: render(c.message.as_ref(), &data),
            fix: render(c.fix.as_ref(), &data),
            subject: render(c.subject.as_ref(), &data),
        });
    }
    out
}

/// Go's `renderRuleTemplate`: "" for no template or an execution error, else trimmed.
fn render(t: Option<&Template>, data: &Data) -> String {
    t.and_then(|t| t.execute(data)).map(|s| s.trim().to_string()).unwrap_or_default()
}

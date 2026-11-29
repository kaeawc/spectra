//! The replay of the Go cross-check recordings under `tests/fixtures/crosscheck/` (written by
//! `internal/rules/crosscheck_contract_test.go` with `-contract-update`): every built-in rule and
//! every rule file against the same snapshots, cel-go's compile errors and result types, and the
//! load errors of invalid rule files.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use serde::Deserialize;
use spectra_base::fs::{Fs, OsFs, RootedFs};
use spectra_store::snapshot::Snapshot;

use super::{fixture_dir, read_fixture, seams_with};
use crate::rules::cel_check;
use crate::rules::cel_env;
use crate::rules::data::Data;
use crate::rules::projection::snapshot_activation;
use crate::rules::{Finding, Rule, builtins, evaluate, load_files};

#[derive(Deserialize)]
struct SnapshotRef {
    label: String,
    #[serde(default)]
    file: String,
    #[serde(default)]
    case: String,
    #[serde(default)]
    id: String,
    findings: BTreeMap<String, Vec<Finding>>,
}

#[derive(Deserialize)]
struct Findings {
    rule_files: Vec<String>,
    snapshots: Vec<SnapshotRef>,
    fired: Vec<String>,
}

fn cases_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contract/cases")
}

fn load_snapshot(r: &SnapshotRef) -> Snapshot {
    let raw = if r.file.is_empty() {
        let text = OsFs.read_to_string(&cases_dir().join(&r.case).join("case.json")).expect("case.json");
        let doc: serde_json::Value = serde_json::from_str(&text).expect("case json");
        let rows = doc.pointer("/seed/snapshots").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        rows.iter()
            .find(|row| row.get("id").and_then(|v| v.as_str()) == Some(r.id.as_str()))
            .and_then(|row| row.get("snapshot_json").and_then(|v| v.as_str()).map(str::to_string))
            .unwrap_or_else(|| panic!("{}: no seeded snapshot", r.label))
    } else {
        read_fixture(&r.file)
    };
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{}: {e}", r.label))
}

fn crosscheck_builtins() -> Vec<Rule> {
    let fs: Arc<dyn Fs> = Arc::new(RootedFs::new(fixture_dir().join("tree")));
    builtins(&seams_with(fs))
}

#[test]
fn findings_match_the_go_build() {
    let recorded: Findings = serde_json::from_str(&read_fixture("findings.json")).expect("findings.json");
    let mut catalogs: BTreeMap<String, Vec<Rule>> = BTreeMap::new();
    catalogs.insert("built-in".into(), crosscheck_builtins());
    for rel in &recorded.rule_files {
        let path = fixture_dir().join(rel).display().to_string();
        let rules = load_files(&OsFs, &[path]).unwrap_or_else(|e| panic!("{rel}: {e}"));
        catalogs.insert(rel.clone(), rules);
    }
    assert!(recorded.snapshots.len() >= 6, "only {} snapshots recorded", recorded.snapshots.len());
    let mut mismatches = Vec::new();
    let mut fired = std::collections::BTreeSet::new();
    for r in &recorded.snapshots {
        let snap = load_snapshot(r);
        for (name, want) in &r.findings {
            let got = evaluate(&snap, &catalogs[name]);
            if name == "built-in" {
                fired.extend(got.iter().map(|f| f.rule_id.clone()));
            }
            if &got != want {
                mismatches.push(format!("{} / {name}:\n  want {want:#?}\n  got  {got:#?}", r.label));
            }
        }
    }
    assert!(mismatches.is_empty(), "{} mismatches:\n{}", mismatches.len(), mismatches.join("\n"));
    assert_eq!(fired.into_iter().collect::<Vec<_>>(), recorded.fired);
    assert_eq!(recorded.fired.len(), 42, "every built-in rule fires in the cross-check");
}

#[derive(Deserialize)]
struct CelCase {
    expr: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    r#type: String,
    #[serde(default)]
    eval: String,
}

/// Parse errors where cel-rust's ANTLR runtime recovers differently from cel-go's: both refuse
/// the expression, with different texts.
const KNOWN_PARSE_GAPS: [&str; 1] = ["1 ? 2"];

#[test]
fn cel_compile_errors_and_types_match_cel_go() {
    let cases: Vec<CelCase> = serde_json::from_str(&read_fixture("cel_cases.json")).expect("cel_cases.json");
    let mut bad = Vec::new();
    for c in &cases {
        match cel_check::compile(&c.expr) {
            Ok(checked) if c.error.is_empty() => {
                if checked.output_type != c.r#type {
                    bad.push(format!("{:?}: type {} want {}", c.expr, checked.output_type, c.r#type));
                }
            }
            Ok(checked) => bad.push(format!("{:?}: compiled (type {}), want error\n{}", c.expr, checked.output_type, c.error)),
            Err(e) if c.error.is_empty() => bad.push(format!("{:?}: error, want type {}\n{e}", c.expr, c.r#type)),
            Err(e) => {
                if e != c.error && !KNOWN_PARSE_GAPS.contains(&c.expr.as_str()) {
                    bad.push(format!("{:?}:\n  want {:?}\n  got  {:?}", c.expr, c.error, e));
                }
            }
        }
    }
    assert!(cases.len() > 150, "only {} cases", cases.len());
    assert!(bad.is_empty(), "{} of {} cases differ:\n{}", bad.len(), cases.len(), bad.join("\n"));
}

#[test]
fn cel_evaluation_matches_cel_go() {
    let cases: Vec<CelCase> = serde_json::from_str(&read_fixture("cel_cases.json")).expect("cel_cases.json");
    let snap: Snapshot = serde_json::from_str(&read_fixture("snapshots/jvm-rules.json")).expect("snapshot");
    let activation = snapshot_activation(&snap);
    let item = match activation.get("jvms") {
        Some(Data::List(items, _)) => items.first().cloned(),
        _ => None,
    };
    let act = cel_env::Activation::new(&activation);
    let mut bad = Vec::new();
    let mut checked = 0;
    for c in cases.iter().filter(|c| !c.eval.is_empty()) {
        let m = match cel_env::compile(&c.expr) {
            Ok(m) => m,
            // Timestamps and durations are refused at load time in this build.
            Err(e) if e.contains("is not supported by this build") => continue,
            Err(e) => {
                bad.push(format!("{:?}: {e}", c.expr));
                continue;
            }
        };
        checked += 1;
        let got = match cel_env::eval_bool(&m, &act, item.as_ref()) {
            Some(true) => "true",
            Some(false) => "false",
            None => "none",
        };
        if got != c.eval {
            bad.push(format!("{:?}: {got}, want {}", c.expr, c.eval));
        }
    }
    assert!(checked > 50, "only {checked} evaluated");
    assert!(bad.is_empty(), "{} differ:\n{}", bad.len(), bad.join("\n"));
}

#[derive(Deserialize)]
struct Invalid {
    file: String,
    error: String,
}

#[test]
fn invalid_rule_files_fail_like_go() {
    let cases: Vec<Invalid> = serde_json::from_str(&read_fixture("invalid_rule_files.json")).expect("invalid_rule_files.json");
    let dir = format!("{}/", fixture_dir().display());
    let mut bad = Vec::new();
    for c in &cases {
        let path = fixture_dir().join(&c.file).display().to_string();
        match load_files(&OsFs, &[path]) {
            Ok(_) => bad.push(format!("{}: loaded", c.file)),
            Err(e) => {
                let got = e.to_string().replace(&dir, "");
                if got != c.error {
                    bad.push(format!("{}:\n  want {:?}\n  got  {:?}", c.file, c.error, got));
                }
            }
        }
    }
    assert!(cases.len() >= 15);
    assert!(bad.is_empty(), "{} differ:\n{}", bad.len(), bad.join("\n"));
}

#[test]
fn cel_stdlib_is_the_recorded_one() {
    // The checker declares exactly what the Go build declares (the recording is embedded).
    let raw: serde_json::Value = serde_json::from_str(include_str!("../cel_stdlib.json")).expect("cel_stdlib.json");
    let names: Vec<&str> = raw["functions"].as_array().expect("functions").iter().filter_map(|f| f["name"].as_str()).collect();
    for f in ["percent", "bytesGB", "semverCompare", "size", "matches", "_+_"] {
        assert!(names.contains(&f), "{f} missing");
    }
}

#[test]
fn electron_table_is_the_go_one() {
    let go = OsFs.read_to_string(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../internal/rules/electron_releases.json"));
    if let Ok(go) = go {
        assert_eq!(
            go,
            crate::rules::electron_eol::ELECTRON_RELEASES_JSON,
            "crates/rules/src/rules/electron_releases.json drifted from Go's"
        );
    }
}

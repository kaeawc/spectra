//! Rule files: YAML built from a rule model loads back in order with its metadata; diagnostics
//! carry the line of the offending rule; semi-structured YAML and CEL never panic; overrides and
//! evaluation order follow their models.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::json;
use spectra_base::fs::{DirEntry, FileInfo, Fs};
use spectra_rules::rules::{self, Overrides, Rule, RuleError, Severity};
use spectra_store::snapshot::Snapshot;
use tear_pbt::prelude::*;

struct MemFs(BTreeMap<PathBuf, Vec<u8>>);

impl MemFs {
    fn with(files: &[(&str, &str)]) -> MemFs {
        MemFs(files.iter().map(|(p, b)| (PathBuf::from(p), b.as_bytes().to_vec())).collect())
    }
}

impl Fs for MemFs {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.0.get(path).cloned().ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }
    fn read_dir(&self, _: &Path) -> io::Result<Vec<DirEntry>> {
        Err(io::Error::from(io::ErrorKind::NotFound))
    }
    fn metadata(&self, _: &Path) -> io::Result<FileInfo> {
        Err(io::Error::from(io::ErrorKind::NotFound))
    }
    fn symlink_metadata(&self, _: &Path) -> io::Result<FileInfo> {
        Err(io::Error::from(io::ErrorKind::NotFound))
    }
    fn read_link(&self, _: &Path) -> io::Result<PathBuf> {
        Err(io::Error::from(io::ErrorKind::NotFound))
    }
}

fn load(body: &str) -> Result<Vec<Rule>, RuleError> {
    rules::load_files(&MemFs::with(&[("/r.yml", body)]), &["/r.yml".to_string()])
}

#[derive(Clone, Debug)]
struct R {
    id: String,
    sev: &'static str,
    tags: Vec<&'static str>,
    bad: bool,
}

fn rule() -> Gen<R> {
    gens::tuple((
        gens::constant_from(["a", "b", "c", "d"]).map(String::from),
        gens::constant_from(["high", "medium", "low", "info"]),
        gens::vec(gens::constant_from(["x", "y"]), 0..=2),
        gens::frequency([(5, gens::constant(false)), (1, gens::constant(true))]),
    ))
    .map(|(id, sev, tags, bad)| R { id, sev, tags, bad })
}

/// Rules with distinct ids (`a`..`d` plus the index) in a body and the 1-based line of each item.
fn render(rs: &[R], wrapped: bool) -> (String, Vec<usize>) {
    let mut out = String::new();
    let mut lines = Vec::new();
    let mut line = 1;
    if wrapped {
        out.push_str(if rs.is_empty() { "rules: []\n" } else { "rules:\n" });
        line += 1;
    }
    let ind = if wrapped { "  " } else { "" };
    for (i, r) in rs.iter().enumerate() {
        lines.push(line);
        let sev = if r.bad { "urgent" } else { r.sev };
        let mut item = format!(
            "{ind}- id: {}{i}\n{ind}  severity: {sev}\n{ind}  match: apps.size() >= 0\n{ind}  message: \"m {{{{ .host }}}}\"\n",
            r.id
        );
        if !r.tags.is_empty() {
            item.push_str(&format!("{ind}  tags: [{}]\n", r.tags.join(", ")));
        }
        line += item.matches('\n').count();
        out.push_str(&item);
    }
    (out, lines)
}

#[tear_pbt::test]
fn rule_files_load_in_order_or_report_the_bad_rules_line() {
    property((gens::vec(rule(), 0..=5), gens::bool()), |cx, (rs, wrapped)| {
        let (text, lines) = render(&rs, wrapped);
        let first_bad = rs.iter().position(|r| r.bad);
        cx.collect(if first_bad.is_some() { "bad rule" } else { "all valid" });
        match (load(&text), first_bad) {
            (Ok(loaded), None) => {
                let ids: Vec<_> = loaded.iter().map(|r| r.id.clone()).collect();
                prop_assert_eq!(ids, rs.iter().enumerate().map(|(i, r)| format!("{}{i}", r.id)).collect::<Vec<_>>());
                prop_assert!(
                    loaded.iter().zip(&rs).all(|(l, r)| l.severity == Severity::parse(r.sev).expect("valid") && l.source == "/r.yml")
                );
            }
            (Err(RuleError::Diagnostic(d)), Some(i)) => {
                prop_assert_eq!(d.line, lines[i], "{d}\n{text}");
                prop_assert_eq!(d.source.as_str(), "/r.yml");
                prop_assert!(d.err.contains("invalid severity"), "{d}");
            }
            (other, bad) => prop_assert!(false, "bad rule {bad:?} gave {other:?}\n{text}"),
        }
    })
    .check();
}

#[tear_pbt::test]
fn list_and_rules_mapping_forms_agree() {
    property(gens::vec(rule().map(|r| R { bad: false, ..r }), 0..=4), |_cx, rs| {
        let ids = |text: &str| load(text).map(|v| v.into_iter().map(|r| (r.id, r.severity)).collect::<Vec<_>>());
        let (flat, _) = render(&rs, false);
        let (wrapped, _) = render(&rs, true);
        if rs.is_empty() {
            return;
        }
        prop_assert_eq!(ids(&flat), ids(&wrapped));
    })
    .check();
}

fn item(id: &str) -> String {
    format!("- id: {id}\n  severity: low\n  match: \"true\"\n  message: m\n")
}

#[tear_pbt::test]
fn a_repeated_id_is_refused_at_the_second_definition() {
    property((gens::usize_range(1..=5), gens::usize_range(0..=4)), |_cx, (n, pick)| {
        let k = pick % n;
        let mut text: String = (0..n).map(|i| item(&format!("u{i}"))).collect();
        let at = text.matches('\n').count() + 1;
        text.push_str(&item(&format!("u{k}")));
        match load(&text) {
            Err(RuleError::Diagnostic(d)) => {
                prop_assert_eq!(d.err.as_str(), "duplicate rule ID, already defined in /r.yml");
                prop_assert_eq!(d.id, format!("u{k}"));
                prop_assert_eq!(d.line, at);
            }
            other => prop_assert!(false, "{other:?}"),
        }
    })
    .check();
}

fn yaml_soup() -> Gen<String> {
    let toks = [
        "rules:",
        "- ",
        "id: x",
        "severity: high",
        "severity: nope",
        "match: true",
        "match: \"apps.size() > 0\"",
        "match: \"((\"",
        "message: hi",
        "message: \"{{ .nope }}\"",
        "for_each: apps",
        "for_each: bogus",
        "tags: [a, b]",
        "tags: x",
        "  ",
        "    ",
        "\t",
        "\n",
        "\n",
        "&a ",
        "*a ",
        "*zz",
        "[",
        "]",
        "{",
        "}",
        ": ",
        "# c",
        "---",
        "|",
        ">",
        "!!str ",
        "!!int ",
        "fix: \"{{ if }}\"",
        "subject: s",
        "\u{e9}",
        "\"",
        "'",
    ];
    gens::vec(gens::constant_from(toks), 0..=16).map(|t| t.concat())
}

#[tear_pbt::test]
fn semi_structured_yaml_never_panics_and_diagnostics_stay_in_the_file() {
    property(yaml_soup(), |cx, text| {
        let r = load(&text);
        cx.collect(if r.is_ok() { "loaded" } else { "rejected" });
        if let Err(RuleError::Diagnostic(d)) = r {
            let lines = text.matches('\n').count() + 1;
            prop_assert!(d.line <= lines + 1, "line {} in a {lines}-line file: {d}", d.line);
            prop_assert_eq!(d.source.as_str(), "/r.yml");
        }
    })
    .check();
}

#[tear_pbt::test]
fn match_expressions_never_panic_the_compiler_or_the_engine() {
    let toks = [
        "true",
        "false",
        "apps",
        ".size()",
        "> 0",
        "&&",
        "||",
        "!",
        "(",
        ")",
        "item.path",
        "has(",
        "x",
        "\"s\"",
        ".matches(",
        "\".*\"",
        "1",
        "/ 0",
        "[",
        "]",
        "+",
        " ",
        "in ",
        "version_compare(",
        ",",
        "'",
        "$",
        "\n",
    ];
    property(gens::vec(gens::constant_from(toks), 0..=10).map(|t| t.concat()), |cx, expr| {
        let body =
            format!("- id: x\n  severity: low\n  for_each: apps\n  match: {}\n  message: m\n", serde_json::to_string(&expr).expect("json"));
        let snap: Snapshot = serde_json::from_value(json!({"apps": [{"path": "/A.app"}, {"path": "/B.app"}]})).expect("snapshot");
        if let Ok(rs) = load(&body) {
            cx.collect("compiled");
            let a = rules::evaluate(&snap, &rs);
            prop_assert_eq!(a.clone(), rules::evaluate(&snap, &rs), "evaluation is deterministic");
            prop_assert!(a.len() <= 2);
        }
    })
    .check();
}

fn sev_name() -> Gen<&'static str> {
    gens::constant_from(["high", "medium", "low", "info", "bogus", ""])
}

#[tear_pbt::test]
fn overrides_round_trip_through_the_text_form() {
    property(
        (
            gens::btree_set(gens::constant_from(["a", "b", "c", "d-e"]), 0..=4),
            gens::btree_map(gens::constant_from(["a", "b", "c", "x"]), sev_name(), 0..=4),
        ),
        |cx, (disabled, severity)| {
            let mut text = String::from("name: x\nrules:\n  disabled:\n");
            disabled.iter().for_each(|d| text.push_str(&format!("    - {d}\n")));
            text.push_str("  severity:\n");
            severity.iter().for_each(|(k, v)| text.push_str(&format!("    {k}: {v}\n")));
            text.push_str("other:\n  anything: goes\n");
            let bad = severity.values().any(|v| Severity::parse(v).is_err());
            cx.collect(if bad { "invalid severity" } else { "valid" });
            match rules::parse_overrides(text.as_bytes()) {
                Ok(o) => {
                    prop_assert!(!bad);
                    prop_assert_eq!(
                        o.disabled.into_iter().collect::<Vec<_>>(),
                        disabled.iter().map(|s| (*s).to_string()).collect::<Vec<_>>()
                    );
                    let want: BTreeMap<String, Severity> =
                        severity.iter().map(|(k, v)| ((*k).to_string(), Severity::parse(v).expect("valid"))).collect();
                    prop_assert_eq!(o.severity, want);
                }
                Err(e) => {
                    prop_assert!(bad, "{e}");
                    prop_assert!(e.to_string().starts_with("line "), "{e}");
                }
            }
        },
    )
    .check();
}

#[tear_pbt::test]
fn overrides_text_never_panics() {
    let toks = [
        "rules:",
        "  disabled:",
        "  severity:",
        "    - a",
        "    a: high",
        "    a:",
        "    - ",
        "  other:",
        "\t",
        "# c",
        "\r\n",
        "\n",
        " ",
        "x",
        "-",
        ":",
        "\u{e9}",
    ];
    property(gens::vec(gens::constant_from(toks), 0..=14).map(|t| t.concat()), |_cx, text| {
        if let Err(e) = rules::parse_overrides(text.as_bytes()) {
            let lines = text.split('\n').count();
            let n: usize = e.to_string().strip_prefix("line ").and_then(|r| r.split(':').next()).and_then(|n| n.parse().ok()).unwrap_or(1);
            prop_assert!((1..=lines).contains(&n), "{e} in {lines} lines");
        }
    })
    .check();
}

fn fixed_rule(id: &str, sev: Severity, subjects: &'static [&'static str]) -> Rule {
    let id_owned = id.to_string();
    Rule::new(id, sev, move |_s: &Snapshot| {
        subjects
            .iter()
            .map(|s| rules::Finding {
                rule_id: id_owned.clone(),
                severity: sev,
                message: "m".into(),
                fix: String::new(),
                subject: (*s).into(),
            })
            .collect()
    })
}

fn catalog() -> Gen<Vec<(usize, Severity, usize)>> {
    gens::vec(
        gens::tuple((
            gens::usize_range(0..=3),
            gens::constant_from([Severity::High, Severity::Medium, Severity::Low, Severity::Info]),
            gens::usize_range(0..=2),
        )),
        0..=5,
    )
}

const SUBJECTS: [&[&str]; 3] = [&[], &["z", "a"], &["", "m", "a"]];

fn build(spec: &[(usize, Severity, usize)]) -> Vec<Rule> {
    spec.iter().enumerate().map(|(i, (id, sev, subj))| fixed_rule(&format!("r{id}-{i}"), *sev, SUBJECTS[*subj])).collect()
}

#[tear_pbt::test]
fn evaluate_orders_findings_by_severity_rule_and_subject() {
    property(catalog(), |_cx, spec| {
        let snap = Snapshot::default();
        let cat = build(&spec);
        let out = rules::evaluate(&snap, &cat);
        let key = |f: &rules::Finding| (f.severity, f.rule_id.clone(), f.subject.clone());
        prop_assert!(out.windows(2).all(|w| key(&w[0]) <= key(&w[1])), "{out:?}");
        prop_assert_eq!(out.len(), spec.iter().map(|s| SUBJECTS[s.2].len()).sum::<usize>());
        let mut reversed = cat.clone();
        reversed.reverse();
        // Rules with distinct ids give the same findings whatever the catalog order.
        prop_assert_eq!(rules::evaluate(&snap, &reversed), out);
    })
    .check();
}

#[tear_pbt::test]
fn applying_overrides_drops_and_re_severities_exactly_the_named_rules() {
    property(
        (
            catalog(),
            gens::btree_set(gens::usize_range(0..=4), 0..=3),
            gens::btree_map(gens::usize_range(0..=4), gens::constant_from([Severity::High, Severity::Low]), 0..=3),
        ),
        |_cx, (spec, dis, sev)| {
            let cat = build(&spec);
            let name = |i: usize| cat.get(i).map_or_else(|| format!("missing{i}"), |r| r.id.clone());
            let o =
                Overrides { disabled: dis.iter().map(|&i| name(i)).collect(), severity: sev.iter().map(|(&i, &s)| (name(i), s)).collect() };
            let applied = rules::apply_overrides(cat.clone(), &o);
            let kept: Vec<&Rule> = cat.iter().filter(|r| !o.disabled.contains(&r.id)).collect();
            prop_assert_eq!(
                applied.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
                kept.iter().map(|r| r.id.as_str()).collect::<Vec<_>>()
            );
            let snap = Snapshot::default();
            for r in &applied {
                let want = o.severity.get(&r.id).copied().unwrap_or_else(|| cat.iter().find(|c| c.id == r.id).expect("kept").severity);
                prop_assert_eq!(r.severity, want);
                prop_assert!(r.matches(&snap).iter().all(|f| f.severity == want && f.rule_id == r.id));
            }
            let w = rules::override_warnings(&o, &cat);
            let missing = o
                .disabled
                .iter()
                .chain(o.severity.keys())
                .filter(|id| !cat.iter().any(|r| &r.id == *id))
                .collect::<std::collections::BTreeSet<_>>()
                .len();
            prop_assert_eq!(w.len(), missing);
            prop_assert!(w.windows(2).all(|p| p[0] <= p[1]));
        },
    )
    .check();
}

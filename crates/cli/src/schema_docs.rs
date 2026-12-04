//! Checks the field lists in `docs/reference/command-schemas.md` against the Rust result types
//! (Go's `TestCommandResultSchemasMatchDocs`). Each local result schema a command descriptor
//! advertises must have a sample in [`samples::records`] and a `<!-- fields: NAME vN -->` block
//! in the doc listing exactly the JSON paths and types a fully filled sample serializes to.
//!
//! After adding a field, regenerate the lists:
//! `UPDATE_COMMAND_SCHEMAS=1 cargo test -p kae-spectra --lib schema_docs`. Removing or renaming
//! a field, or changing its JSON type, also needs a version bump in the command's descriptor.

mod samples;
mod shape;

use std::collections::BTreeMap;

use spectra_protocol::supported_result_schema_version;

use crate::command::COMMANDS;

const DOC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/reference/command-schemas.md");
const UPDATE_ENV: &str = "UPDATE_COMMAND_SCHEMAS";

/// Every local (not protocol-owned) result schema the descriptors advertise, with its version.
fn local_schemas() -> BTreeMap<&'static str, i64> {
    let mut out = BTreeMap::new();
    for s in COMMANDS.iter().flat_map(|c| c.interfaces).filter_map(|i| i.schema) {
        if supported_result_schema_version(s.name).is_some() {
            continue;
        }
        let prev = out.insert(s.name, s.version);
        assert!(prev.is_none_or(|v| v == s.version), "{} is declared at two versions", s.name);
    }
    out
}

/// One `<!-- fields: NAME vN -->` block: its version, its lines, and where it sits in the doc.
struct Block {
    version: i64,
    lines: Vec<String>,
    start: usize,
    end: usize,
}

const MARKER: &str = "<!-- fields: ";
const FENCE_CLOSE: &str = "```";

fn parse_blocks(doc: &str) -> Result<BTreeMap<String, Block>, String> {
    let mut out = BTreeMap::new();
    let mut start = 0;
    while start < doc.len() {
        let line_end = doc[start..].find('\n').map_or(doc.len(), |j| start + j);
        // A block's marker starts a line; the marker quoted in prose is not one.
        let Some(head) = doc[start..line_end].strip_prefix(MARKER) else {
            start = line_end + 1;
            continue;
        };
        let head = head.strip_suffix(" -->").filter(|_| doc[line_end..].starts_with("\n```text\n"));
        let head = head.ok_or_else(|| format!("field block at byte {start} is not `{MARKER}NAME vN -->` followed by a ```text fence"))?;
        let (name, version) = head.rsplit_once(" v").ok_or_else(|| format!("bad field block marker {head:?}"))?;
        let version: i64 = version.parse().map_err(|_| format!("bad version in field block marker {head:?}"))?;
        let body = line_end + "\n```text\n".len();
        let end = doc[body..]
            .find(FENCE_CLOSE)
            .map(|j| body + j + FENCE_CLOSE.len())
            .ok_or_else(|| format!("unclosed field block for {name}"))?;
        let lines = doc[body..end - FENCE_CLOSE.len()].lines().map(str::to_string).collect();
        if out.insert(name.to_string(), Block { version, lines, start, end }).is_some() {
            return Err(format!("duplicate field block for {name}"));
        }
        start = end;
    }
    Ok(out)
}

fn render_block(name: &str, version: i64, lines: &[String]) -> String {
    format!("{MARKER}{name} v{version} -->\n```text\n{}\n{FENCE_CLOSE}", lines.join("\n"))
}

/// The field list for `schema`, or why it cannot be derived.
fn derive_lines(schema: &str) -> Result<Vec<String>, String> {
    let records = samples::records(schema).ok_or_else(|| format!("schema {schema} has no sample in schema_docs::samples::records"))?;
    let mut out = Vec::new();
    for rec in records {
        let mut shape = shape::Shape::default();
        for sample in &rec.samples {
            shape.add(sample);
        }
        for flat in &rec.flattened {
            let mut shape = shape::Shape::default();
            shape.add(flat);
            shape.lines("", rec.recursive).map_err(|unfilled| {
                format!(
                    "a flattened struct in the {schema} sample leaves these paths empty, so they would vanish from the list; fill them in schema_docs::samples: {unfilled:?}"
                )
            })?;
        }
        let lines = shape.lines(rec.prefix, rec.recursive).map_err(|unfilled| {
            format!(
                "the {schema} sample leaves these paths empty, so their shape is unknown; fill them in schema_docs::samples: {unfilled:?}"
            )
        })?;
        out.extend(lines);
    }
    Ok(out)
}

fn line_diff(documented: &[String], derived: &[String]) -> String {
    let mut out = String::new();
    for l in documented.iter().filter(|l| !derived.contains(l)) {
        out.push_str(&format!("  - {l} (documented, no longer emitted)\n"));
    }
    for l in derived.iter().filter(|l| !documented.contains(l)) {
        out.push_str(&format!("  + {l} (emitted, not documented)\n"));
    }
    if out.is_empty() && documented != derived {
        out.push_str("  (same lines, different order: the list is sorted)\n");
    }
    out
}

/// Fails when a command's JSON shape drifts from `docs/reference/command-schemas.md`; with
/// `UPDATE_COMMAND_SCHEMAS=1` it rewrites the doc's field lists instead.
#[test]
#[allow(clippy::disallowed_methods)] // reason: the checked-in doc and the update switch, read in a test
fn command_result_schemas_match_docs() {
    let update = std::env::var(UPDATE_ENV).is_ok_and(|v| !v.is_empty() && v != "0");
    let doc = std::fs::read_to_string(DOC).unwrap_or_else(|e| panic!("read {DOC}: {e}"));
    let blocks = parse_blocks(&doc).unwrap_or_else(|e| panic!("{DOC}: {e}"));
    let schemas = local_schemas();
    let mut errors = Vec::new();
    for name in blocks.keys().filter(|n| !schemas.contains_key(n.as_str())) {
        errors.push(format!("the doc has a field block for {name}, which no command descriptor advertises"));
    }
    let mut replacements = Vec::new();
    for (&name, &version) in &schemas {
        let derived = match derive_lines(name) {
            Ok(l) => l,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        let Some(block) = blocks.get(name) else {
            errors.push(format!("the doc has no `{MARKER}{name} v{version} -->` block; add one with an empty text fence"));
            continue;
        };
        if update {
            replacements.push((block.start, block.end, render_block(name, version, &derived)));
            continue;
        }
        if block.version != version {
            errors.push(format!("the doc lists {name} v{}, its descriptor declares v{version}", block.version));
        }
        let diff = line_diff(&block.lines, &derived);
        if !diff.is_empty() {
            errors
                .push(format!("{name} v{version} drifted from the doc (rerun with {UPDATE_ENV}=1 after any needed version bump):\n{diff}"));
        }
    }
    assert!(errors.is_empty(), "{DOC}:\n{}", errors.join("\n"));
    if update {
        let mut out = doc.clone();
        replacements.sort_by_key(|r| std::cmp::Reverse(r.0));
        for (start, end, text) in replacements {
            out.replace_range(start..end, &text);
        }
        if out != doc {
            spectra_base::fsutil::write_file_atomic(std::path::Path::new(DOC), out.as_bytes(), 0o644)
                .unwrap_or_else(|e| panic!("write {DOC}: {e}"));
        }
    }
}

#[test]
fn shape_lists_paths_and_types() {
    #[derive(serde::Serialize)]
    struct Inner {
        n: i64,
    }
    #[derive(serde::Serialize)]
    struct Sample {
        a: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        b: Option<f64>,
        c: Vec<Inner>,
        m: BTreeMap<String, Inner>,
        #[serde(skip)]
        _hidden: bool,
        #[serde(flatten)]
        inner: Inner,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        tags: Vec<String>,
    }
    let filled = Sample {
        a: "x".into(),
        b: Some(1.5),
        c: vec![Inner { n: 1 }],
        m: BTreeMap::from([(shape::MAP_KEY.to_string(), Inner { n: 1 })]),
        _hidden: true,
        inner: Inner { n: 1 },
        tags: vec!["x".into()],
    };
    let mut s = shape::Shape::default();
    s.add(&shape::to_value(&filled));
    let want = [
        "a string",
        "b number",
        "c array",
        "c[] object",
        "c[].n number",
        "m object",
        "m.* object",
        "m.*.n number",
        "n number",
        "tags array",
        "tags[] string",
    ];
    assert_eq!(s.lines("", &[]), Ok(want.map(String::from).to_vec()));
    assert_eq!(s.lines("p: ", &[]).map(|l| l[0].clone()), Ok("p: a string".to_string()));
}

#[test]
fn shape_rejects_unfilled_paths() {
    #[derive(serde::Serialize)]
    struct Sample {
        #[serde(skip_serializing_if = "Option::is_none")]
        b: Option<f64>,
        c: Vec<i64>,
        d: Option<String>,
    }
    let mut s = shape::Shape::default();
    s.add(&shape::to_value(&Sample { b: None, c: Vec::new(), d: None }));
    assert_eq!(s.lines("", &[]), Err(vec!["b".to_string(), "c".to_string(), "d".to_string()]));
    assert!(s.lines("", &["b", "c", "d"]).is_ok());
    // Another sample can fill what one leaves out.
    s.add(&shape::to_value(&Sample { b: Some(1.0), c: vec![1], d: Some("x".into()) }));
    assert_eq!(s.lines("", &[]), Ok(["b number", "c array", "c[] number", "d string"].map(String::from).to_vec()));
}

#[test]
fn update_rewrites_blocks_in_place() {
    let doc = format!("intro `<!-- fields: NAME vN -->`\n{}\ntail\n", render_block("spectra.x", 1, &["old string".to_string()]));
    let blocks = parse_blocks(&doc).unwrap_or_else(|e| panic!("{e}"));
    let b = &blocks["spectra.x"];
    assert_eq!((b.version, b.lines.clone()), (1, vec!["old string".to_string()]));
    let mut out = doc.clone();
    out.replace_range(b.start..b.end, &render_block("spectra.x", 2, &["a number".to_string(), "b bool".to_string()]));
    assert_eq!(blocks.len(), 1);
    assert_eq!(out, "intro `<!-- fields: NAME vN -->`\n<!-- fields: spectra.x v2 -->\n```text\na number\nb bool\n```\ntail\n");
}

/// serde's flatten path drops a skipped field without calling `skip_field`, which is why
/// [`samples::Record::flattened`] serializes flattened structs on their own.
#[test]
fn a_flattened_struct_hides_its_skipped_fields_unless_checked_alone() {
    #[derive(serde::Serialize)]
    struct Inner {
        #[serde(skip_serializing_if = "String::is_empty")]
        note: String,
    }
    #[derive(serde::Serialize)]
    struct Outer<'a> {
        #[serde(flatten)]
        inner: &'a Inner,
    }
    let inner = Inner { note: String::new() };
    let mut outer = shape::Shape::default();
    outer.add(&shape::to_value(&Outer { inner: &inner }));
    assert_eq!(outer.lines("", &[]), Ok(Vec::new()), "the empty field vanished without a trace");
    let mut alone = shape::Shape::default();
    alone.add(&shape::to_value(&inner));
    assert_eq!(alone.lines("", &[]), Err(vec!["note".to_string()]));
}

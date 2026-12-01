//! Parity layer 2: the shape of a command's JSON, compared between the Go and Rust builds on a
//! live host (`spectra-shape-diff`). Layer 1 is the recorded cases ([`crate::Case`]), which pin
//! bytes for fixed inputs; this layer needs no recording and so covers commands whose output
//! depends on the machine. It compares structure, never values:
//!
//! - every key path, so an added or removed key is a difference;
//! - the JSON type at each path (`null`, `bool`, `number`, `string`, `array`, `object`), so
//!   `null` versus an absent key, and `1` versus `"1"`, are differences;
//! - not values, and not integer versus float (both are `number`).
//!
//! **Arrays** are compared by the union of their elements' shapes: every element contributes to
//! one path `p[]`, whose type set is the types seen and whose children are the union of the
//! elements' keys. Element order and count are ignored, which suits lists whose contents differ
//! between runs (processes, interfaces). The consequence is that a key present in only some
//! elements still counts as present.
//!
//! A path under an array `a[]` is reported as **unchecked** (not a difference) only when one
//! side has no element paths under `a[]` at all, meaning `a` is an array that is empty in every
//! instance on that side, while the other side has elements: the two builds simply saw different
//! data. As soon as both sides have at least one non-empty instance of `a`, the element paths
//! are compared normally, so an empty instance elsewhere never hides a renamed field.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde_json::Value;
use spectra_base::proc::{Cmd, Runner};

/// The JSON types, named as in the diff output.
fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// A document's shape: the set of types seen at each path.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Shape {
    types: BTreeMap<String, BTreeSet<&'static str>>,
}

impl Shape {
    pub fn of(v: &Value) -> Shape {
        let mut shape = Shape::default();
        shape.visit("$", v);
        shape
    }

    fn visit(&mut self, path: &str, v: &Value) {
        self.types.entry(path.to_string()).or_default().insert(type_name(v));
        match v {
            Value::Object(map) => {
                for (k, child) in map {
                    self.visit(&format!("{path}.{k}"), child);
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.visit(&format!("{path}[]"), item);
                }
            }
            _ => {}
        }
    }
}

/// One difference between two shapes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Difference {
    /// Present in the Rust output only.
    Added { path: String, types: String },
    /// Present in the Go output only.
    Removed { path: String, types: String },
    /// Present in both with different types.
    TypeChanged { path: String, go: String, rust: String },
}

impl std::fmt::Display for Difference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Difference::Added { path, types } => write!(f, "+ {path}: only in rust ({types})"),
            Difference::Removed { path, types } => write!(f, "- {path}: only in go ({types})"),
            Difference::TypeChanged { path, go, rust } => write!(f, "~ {path}: go {go}, rust {rust}"),
        }
    }
}

/// The outcome of comparing two shapes.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub differences: Vec<Difference>,
    /// Element paths under an array that one build printed empty and the other did not: not
    /// compared, because the two builds saw different data.
    pub unchecked: Vec<String>,
    /// Requested ignore paths that exist on at least one side: skipped, never a difference.
    pub ignored: Vec<String>,
}

/// Normalizes a user-supplied `--ignore-path` to the notation used in the output (`$.a[].b`).
/// A leading `.` or `[` is shorthand for the root `$`; anything else is rejected.
pub fn normalize_ignore_path(raw: &str) -> Result<String, String> {
    let bad = || format!("invalid --ignore-path {raw:?}: expected a path like .cause or $.top_cpu[].cwd");
    let path = if raw == "$" || raw.starts_with("$.") || raw.starts_with("$[") {
        raw.to_string()
    } else if raw.starts_with('.') || raw.starts_with('[') {
        format!("${raw}")
    } else {
        return Err(bad());
    };
    if path == "$" || path.ends_with('.') {
        return Err(bad());
    }
    Ok(path)
}

/// Whether `path` is `ignore` or lies beneath it.
fn is_ignored(path: &str, ignore: &[String]) -> bool {
    ignore
        .iter()
        .any(|i| path.strip_prefix(i.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with('.') || rest.starts_with("[]")))
}

fn join(types: &BTreeSet<&'static str>) -> String {
    types.iter().copied().collect::<Vec<_>>().join("|")
}

/// Whether `path` lies under (or at) an element of an array that `side` has, as an array, but
/// never with any element: every instance of it there is empty.
fn under_empty_array(path: &str, side: &Shape) -> bool {
    path.match_indices("[]").any(|(i, _)| {
        let array = &path[..i];
        side.types.get(array).is_some_and(|t| t.contains("array")) && !side.types.contains_key(&format!("{array}[]"))
    })
}

/// Compares `go` (the reference) with `rust`.
pub fn compare(go: &Shape, rust: &Shape) -> Report {
    compare_ignoring(go, rust, &[])
}

/// Like [`compare`], skipping each path in `ignore` (normalized, see [`normalize_ignore_path`])
/// and everything under it on both sides.
pub fn compare_ignoring(go: &Shape, rust: &Shape, ignore: &[String]) -> Report {
    let ignored = ignore
        .iter()
        .filter(|i| go.types.contains_key(i.as_str()) || rust.types.contains_key(i.as_str()))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut report = Report { ignored, ..Report::default() };
    let mut unchecked = BTreeSet::new();
    let paths: BTreeSet<&String> = go.types.keys().chain(rust.types.keys()).collect();
    for path in paths {
        if is_ignored(path, ignore) {
            continue;
        }
        let (g, r) = (go.types.get(path), rust.types.get(path));
        // An array empty in every instance on the side missing this path hides the other side's
        // element shape: not a difference.
        let hidden = (g.is_none() && under_empty_array(path, go)) || (r.is_none() && under_empty_array(path, rust));
        if hidden {
            unchecked.insert(path.clone());
            continue;
        }
        match (g, r) {
            (Some(g), Some(r)) if g != r => {
                report.differences.push(Difference::TypeChanged { path: path.clone(), go: join(g), rust: join(r) });
            }
            (Some(g), None) => report.differences.push(Difference::Removed { path: path.clone(), types: join(g) }),
            (None, Some(r)) => report.differences.push(Difference::Added { path: path.clone(), types: join(r) }),
            _ => {}
        }
    }
    report.unchecked = unchecked.into_iter().collect();
    report
}

/// Compares two JSON documents' shapes.
pub fn compare_json(go: &[u8], rust: &[u8], ignore: &[String]) -> Result<Report, String> {
    let parse = |who: &str, raw: &[u8]| -> Result<Shape, String> {
        serde_json::from_slice::<Value>(raw).map(|v| Shape::of(&v)).map_err(|e| format!("{who} stdout is not JSON: {e}"))
    };
    Ok(compare_ignoring(&parse("go", go)?, &parse("rust", rust)?, ignore))
}

/// What a `spectra-shape-diff` run decided.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Shapes match (exit 0).
    Match(String),
    /// Shapes differ (exit 1), with the readable diff.
    Differ(String),
    /// Could not compare (exit 2).
    Error(String),
}

impl Outcome {
    pub fn exit_code(&self) -> i32 {
        match self {
            Outcome::Match(_) => 0,
            Outcome::Differ(_) => 1,
            Outcome::Error(_) => 2,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Outcome::Match(m) | Outcome::Differ(m) | Outcome::Error(m) => m,
        }
    }
}

/// The parsed command line of `spectra-shape-diff`.
#[derive(Debug, PartialEq, Eq)]
pub struct Args {
    pub go: String,
    pub rust: String,
    pub ignore: Vec<String>,
    /// Passed verbatim to both binaries; never parsed here.
    pub rest: Vec<String>,
}

/// Parses `[--ignore-path <path>]... <go-bin> <rust-bin> -- <args>...`. Options come before the
/// `--`; everything after it belongs to the binaries.
pub fn parse_args(args: &[String]) -> Result<Args, String> {
    let sep = args.iter().position(|a| a == "--").ok_or("missing `--` before the command arguments")?;
    let (head, rest) = (&args[..sep], &args[sep + 1..]);
    let (mut ignore, mut positional) = (Vec::new(), Vec::new());
    let mut it = head.iter();
    while let Some(a) = it.next() {
        if a == "--ignore-path" {
            let v = it.next().ok_or("--ignore-path needs a value")?;
            ignore.push(normalize_ignore_path(v)?);
        } else if a.starts_with("--") {
            return Err(format!("unknown option {a}"));
        } else {
            positional.push(a.clone());
        }
    }
    let [go, rust] = <[String; 2]>::try_from(positional).map_err(|_| "expected <go-bin> <rust-bin> before `--`".to_string())?;
    Ok(Args { go, rust, ignore, rest: rest.to_vec() })
}

/// Runs `go_bin` and `rust_bin` with `args` through `runner` and compares the shape of their
/// stdout JSON. The binaries' exit codes must also agree: a command that fails in one build
/// only is a difference even when both print JSON.
pub fn run(runner: &dyn Runner, go_bin: &str, rust_bin: &str, args: &[String], ignore: &[String]) -> Outcome {
    let exec = |bin: &str| runner.run(&Cmd::new(bin, args.to_vec())).map_err(|e| format!("run {bin}: {e}"));
    let (go, rust) = match (exec(go_bin), exec(rust_bin)) {
        (Ok(g), Ok(r)) => (g, r),
        (Err(e), _) | (_, Err(e)) => return Outcome::Error(e),
    };
    let report = match compare_json(&go.stdout, &rust.stdout, ignore) {
        Ok(r) => r,
        Err(e) => return Outcome::Error(e),
    };
    let mut out = String::new();
    if go.exit_code != rust.exit_code {
        let _ = writeln!(out, "! exit code: go {}, rust {}", go.exit_code, rust.exit_code);
    }
    for d in &report.differences {
        let _ = writeln!(out, "{d}");
    }
    for p in &report.unchecked {
        let _ = writeln!(out, "? {p}: not compared (an empty array on one side)");
    }
    for p in &report.ignored {
        let _ = writeln!(out, "~ {p} (ignored)");
    }
    if report.differences.is_empty() && go.exit_code == rust.exit_code {
        let _ = writeln!(out, "shapes match");
        return Outcome::Match(out);
    }
    Outcome::Differ(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectra_base::proc::{FakeRunner, Output, match_exact};

    fn diff(go: &str, rust: &str) -> Report {
        compare_json(go.as_bytes(), rust.as_bytes(), &[]).expect("both parse")
    }

    fn lines(r: &Report) -> Vec<String> {
        r.differences.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn values_are_ignored() {
        assert_eq!(diff(r#"{"a":1,"b":"x","c":[1,2],"d":{"e":true}}"#, r#"{"a":2.5,"b":"y","c":[9],"d":{"e":false}}"#), Report::default());
    }

    #[test]
    fn added_key() {
        let r = diff(r#"{"a":1}"#, r#"{"a":1,"b":"x"}"#);
        assert_eq!(lines(&r), ["+ $.b: only in rust (string)"]);
    }

    #[test]
    fn removed_key() {
        let r = diff(r#"{"a":1,"b":{"c":null}}"#, r#"{"a":1}"#);
        assert_eq!(lines(&r), ["- $.b: only in go (object)", "- $.b.c: only in go (null)"]);
    }

    #[test]
    fn type_change() {
        let r = diff(r#"{"a":1,"b":[1]}"#, r#"{"a":"1","b":{"x":1}}"#);
        assert_eq!(
            lines(&r),
            [
                "~ $.a: go number, rust string",
                "~ $.b: go array, rust object",
                "+ $.b.x: only in rust (number)",
                "- $.b[]: only in go (number)"
            ]
        );
    }

    #[test]
    fn null_versus_absent() {
        // Go printing null where Rust omits the key (or the reverse) is a difference, and so is
        // null against a real value.
        assert_eq!(lines(&diff(r#"{"a":null}"#, "{}")), ["- $.a: only in go (null)"]);
        assert_eq!(lines(&diff("{}", r#"{"a":null}"#)), ["+ $.a: only in rust (null)"]);
        assert_eq!(lines(&diff(r#"{"a":null}"#, r#"{"a":[]}"#)), ["~ $.a: go null, rust array"]);
    }

    #[test]
    fn nested_arrays_compare_by_union_of_element_shapes() {
        let go = r#"{"rows":[{"id":1},{"id":2,"extra":true}],"grid":[[1,2],[3]]}"#;
        // Order, count and which element carries a key do not matter.
        let rust = r#"{"rows":[{"id":1,"extra":false}],"grid":[[7]]}"#;
        assert_eq!(diff(go, rust), Report::default());
        // A key no element has is missing; a type no element has changes the set.
        let rust = r#"{"rows":[{"id":"1"}],"grid":[["a"]]}"#;
        assert_eq!(
            lines(&diff(go, rust)),
            ["~ $.grid[][]: go number, rust string", "- $.rows[].extra: only in go (bool)", "~ $.rows[].id: go number, rust string"]
        );
        // Mixed element types are one set.
        assert_eq!(lines(&diff(r#"{"a":[1,"x"]}"#, r#"{"a":[1]}"#)), ["~ $.a[]: go number|string, rust number"]);
    }

    #[test]
    fn empty_array_hides_element_shape() {
        let r = diff(r#"{"a":[{"x":1}]}"#, r#"{"a":[]}"#);
        assert!(r.differences.is_empty(), "{r:?}");
        assert_eq!(r.unchecked, ["$.a[]", "$.a[].x"]);
        // The array itself still has to be an array.
        assert_eq!(
            lines(&diff(r#"{"a":[{"x":1}]}"#, r#"{"a":null}"#)),
            ["~ $.a: go array, rust null", "- $.a[]: only in go (object)", "- $.a[].x: only in go (number)"]
        );
    }

    #[test]
    fn mixed_empty_instances_do_not_hide_a_renamed_field() {
        let go = r#"{"procs":[{"children":[]},{"children":[{"name":1}]}]}"#;
        let rust = r#"{"procs":[{"children":[]},{"children":[{"nm":1}]}]}"#;
        let r = diff(go, rust);
        assert_eq!(lines(&r), ["- $.procs[].children[].name: only in go (number)", "+ $.procs[].children[].nm: only in rust (number)"]);
        assert!(r.unchecked.is_empty(), "{r:?}");
    }

    #[test]
    fn always_empty_on_one_side_is_unchecked() {
        let go = r#"{"procs":[{"children":[]},{"children":[]}]}"#;
        let rust = r#"{"procs":[{"children":[{"nm":1}]},{"children":[]}]}"#;
        for (g, r) in [(go, rust), (rust, go)] {
            let r = diff(g, r);
            assert!(r.differences.is_empty(), "{r:?}");
            assert_eq!(r.unchecked, ["$.procs[].children[]", "$.procs[].children[].nm"]);
        }
    }

    #[test]
    fn both_sides_mixed_with_same_keys_match() {
        let go = r#"{"procs":[{"children":[]},{"children":[{"name":1}]}]}"#;
        let rust = r#"{"procs":[{"children":[{"name":"x"}]},{"children":[]}]}"#;
        let r = diff(go, rust);
        assert_eq!(lines(&r), ["~ $.procs[].children[].name: go number, rust string"]);
        let rust = r#"{"procs":[{"children":[{"name":2}]},{"children":[]}]}"#;
        assert_eq!(diff(go, rust), Report::default());
    }

    #[test]
    fn non_json_is_an_error() {
        assert_eq!(compare_json(b"{}", b"nope", &[]).expect_err("bad"), "rust stdout is not JSON: expected ident at line 1 column 2");
    }

    fn ig(paths: &[&str]) -> Vec<String> {
        paths.iter().map(|p| normalize_ignore_path(p).expect("valid")).collect()
    }

    fn diff_ignoring(go: &str, rust: &str, paths: &[&str]) -> Report {
        compare_json(go.as_bytes(), rust.as_bytes(), &ig(paths)).expect("both parse")
    }

    #[test]
    fn ignored_subtree_with_a_rename_matches_and_is_noted() {
        let go = r#"{"a":1,"cause":{"worktree":"x","pid":1}}"#;
        let rust = r#"{"a":1,"cause":{"tree":"x","pid":1}}"#;
        assert!(!diff(go, rust).differences.is_empty());
        let r = diff_ignoring(go, rust, &[".cause"]);
        assert!(r.differences.is_empty(), "{r:?}");
        assert_eq!(r.ignored, ["$.cause"]);
        // Also when the subtree is absent on one side.
        assert!(diff_ignoring(go, r#"{"a":1}"#, &["$.cause"]).differences.is_empty());
    }

    #[test]
    fn rename_outside_the_ignored_subtree_is_still_reported() {
        let r = diff_ignoring(r#"{"a":1,"cause":{"x":1}}"#, r#"{"b":1,"cause":{"y":1}}"#, &[".cause"]);
        assert_eq!(lines(&r), ["- $.a: only in go (number)", "+ $.b: only in rust (number)"]);
        // A sibling that merely shares the prefix is not under the ignored path.
        let r = diff_ignoring(r#"{"cause":1,"causes":1}"#, r#"{"cause":1}"#, &[".cause"]);
        assert_eq!(lines(&r), ["- $.causes: only in go (number)"]);
    }

    #[test]
    fn ignoring_an_absent_path_does_nothing() {
        let r = diff_ignoring(r#"{"a":1}"#, r#"{"b":1}"#, &[".nope", ".top[].cwd"]);
        assert_eq!(lines(&r), ["- $.a: only in go (number)", "+ $.b: only in rust (number)"]);
        assert!(r.ignored.is_empty());
        assert_eq!(diff_ignoring(r#"{"a":1}"#, r#"{"a":2}"#, &[".nope"]), Report::default());
    }

    #[test]
    fn ignoring_under_an_array_element() {
        let go = r#"{"top":[{"pid":1,"cwd":"/a"}]}"#;
        let rust = r#"{"top":[{"pid":1,"cwd":null,"dir":"/b"}]}"#;
        let r = diff_ignoring(go, rust, &[".top[].cwd"]);
        assert_eq!(lines(&r), ["+ $.top[].dir: only in rust (string)"]);
        assert_eq!(r.ignored, ["$.top[].cwd"]);
    }

    #[test]
    fn ignore_notation() {
        assert_eq!(normalize_ignore_path(".cause").as_deref(), Ok("$.cause"));
        assert_eq!(normalize_ignore_path("$.top_cpu[].cwd").as_deref(), Ok("$.top_cpu[].cwd"));
        assert_eq!(normalize_ignore_path("[].a").as_deref(), Ok("$[].a"));
        for bad in ["cause", "", "$", "$.", "."] {
            assert!(normalize_ignore_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn run_reports_ignored_paths() {
        let args = vec!["capabilities".to_string(), "--json".to_string()];
        let ok = run(&fake(r#"{"c":{"a":1}}"#, r#"{"c":{"b":1}}"#, 0), "go-bin", "rust-bin", &args, &ig(&[".c", ".gone"]));
        assert_eq!((ok.exit_code(), ok.message()), (0, "~ $.c (ignored)\nshapes match\n"));
    }

    fn argv(a: &[&str]) -> Vec<String> {
        a.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn parse_args_accepts_repeated_ignore_path() {
        let a = parse_args(&argv(&["--ignore-path", ".a", "go", "--ignore-path", "$.b[].c", "rust", "--", "load", "--json"])).expect("ok");
        assert_eq!(a, Args { go: "go".into(), rust: "rust".into(), ignore: argv(&["$.a", "$.b[].c"]), rest: argv(&["load", "--json"]) });
        assert_eq!(parse_args(&argv(&["go", "rust", "--"])).expect("ok").rest, Vec::<String>::new());
    }

    #[test]
    fn parse_args_rejects_bad_usage() {
        assert!(parse_args(&argv(&["go", "rust", "--ignore-path"])).is_err_and(|e| e.contains("--")));
        assert!(parse_args(&argv(&["go", "--ignore-path"])).is_err());
        assert!(parse_args(&argv(&["go", "rust", "--ignore-path", "--", "x"])).is_err());
        assert!(parse_args(&argv(&["go", "rust", "load"])).is_err());
        assert!(parse_args(&argv(&["go", "--", "load"])).is_err());
        assert!(parse_args(&argv(&["--ignore-path", "cause", "go", "rust", "--", "x"])).is_err());
        assert!(parse_args(&argv(&["--bogus", "go", "rust", "--", "x"])).is_err());
    }

    #[test]
    fn options_after_the_separator_belong_to_the_binaries() {
        let a = parse_args(&argv(&["go", "rust", "--", "load", "--ignore-path", ".x"])).expect("ok");
        assert!(a.ignore.is_empty());
        assert_eq!(a.rest, argv(&["load", "--ignore-path", ".x"]));
    }

    fn fake(go: &str, rust: &str, rust_exit: i32) -> FakeRunner {
        let f = FakeRunner::new();
        f.on_stdout(match_exact("go-bin", &["capabilities", "--json"]), go);
        f.on(
            match_exact("rust-bin", &["capabilities", "--json"]),
            Output { stdout: rust.as_bytes().to_vec(), exit_code: rust_exit, ..Output::default() },
        );
        f
    }

    #[test]
    fn run_goes_through_the_runner() {
        let args = vec!["capabilities".to_string(), "--json".to_string()];
        let ok = run(&fake(r#"{"a":1}"#, r#"{"a":2}"#, 0), "go-bin", "rust-bin", &args, &[]);
        assert_eq!((ok.exit_code(), ok.message()), (0, "shapes match\n"));
        let bad = run(&fake(r#"{"a":1}"#, r#"{"b":2}"#, 0), "go-bin", "rust-bin", &args, &[]);
        assert_eq!((bad.exit_code(), bad.message()), (1, "- $.a: only in go (number)\n+ $.b: only in rust (number)\n"));
        let exit = run(&fake("{}", "{}", 3), "go-bin", "rust-bin", &args, &[]);
        assert_eq!((exit.exit_code(), exit.message()), (1, "! exit code: go 0, rust 3\n"));
        let missing = run(&FakeRunner::new(), "go-bin", "rust-bin", &args, &[]);
        assert_eq!(missing.exit_code(), 2);
    }
}

//! The known-divergence list, `contract/known-divergences.json` (docs/design/cutover-gate.md,
//! section 3).
//!
//! Once Go is deleted its recordings are frozen, and a Rust replay that still differs from one
//! must be listed here with the issue that tracks it. Every replay compares through
//! [`crate::Case::check`], which asks [`verdict`]:
//!
//! | Listed for this layer? | Equal to Go's recording? | Result |
//! | --- | --- | --- |
//! | no | yes | pass |
//! | no | no | fail |
//! | yes | no | pass, with a note |
//! | yes | yes | fail: remove the entry, the divergence is fixed |
//!
//! [`validate`] checks the list itself: every entry names an existing case, has an issue and a
//! one-line reason, and the list is sorted with one entry per case.

use std::fmt;
use std::path::Path;

use serde::Deserialize;
use spectra_base::fs::{FileType, Fs};

/// One of the three comparisons a replay makes against a Go recording.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Layer {
    Stdout,
    Stderr,
    Exit,
}

impl fmt::Display for Layer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Layer::Stdout => "stdout",
            Layer::Stderr => "stderr",
            Layer::Exit => "exit code",
        })
    }
}

/// One listed case: `case` is `<kind>/<name>` under `contract/cases`, and `layers` the
/// comparisons allowed to differ.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Divergence {
    pub case: String,
    pub layers: Vec<Layer>,
    pub issue: u32,
    pub reason: String,
}

/// What one comparison of a replay concluded.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict<'a> {
    /// Equal to Go, and not listed.
    Match,
    /// Differs, and not listed: a parity failure.
    Differs,
    /// Differs, and listed for this layer: passes with a note.
    Known(&'a Divergence),
    /// Equal to Go although listed: fails until the entry is removed.
    Fixed(&'a Divergence),
}

/// Decodes the list.
pub fn parse(raw: &[u8]) -> Result<Vec<Divergence>, serde_json::Error> {
    serde_json::from_slice(raw)
}

/// Applies `list` to one comparison of the case `key`.
pub fn verdict<'a>(list: &'a [Divergence], key: &str, layer: Layer, want: &[u8], got: &[u8]) -> Verdict<'a> {
    let listed = list.iter().find(|d| d.case == key && d.layers.contains(&layer));
    match (listed, want == got) {
        (None, true) => Verdict::Match,
        (None, false) => Verdict::Differs,
        (Some(d), false) => Verdict::Known(d),
        (Some(d), true) => Verdict::Fixed(d),
    }
}

/// Every problem with `list` as a list of cases under `cases_dir`; empty when it is sound.
pub fn validate(list: &[Divergence], cases_dir: &Path, fs: &dyn Fs) -> Vec<String> {
    let mut problems = Vec::new();
    for d in list {
        let exists = fs.metadata(&cases_dir.join(&d.case)).is_ok_and(|m| m.file_type == FileType::Dir);
        let parts: Vec<&str> = d.case.split('/').collect();
        let named = parts.len() == 2 && parts.iter().all(|p| !p.is_empty() && *p != "." && *p != "..");
        if !named || !exists {
            problems.push(format!("{}: no such case under contract/cases", d.case));
        }
        if d.issue == 0 {
            problems.push(format!("{}: issue is 0", d.case));
        }
        if d.reason.trim().is_empty() || d.reason.contains('\n') {
            problems.push(format!("{}: reason must be one non-empty line", d.case));
        }
        if d.layers.is_empty() {
            problems.push(format!("{}: no layers", d.case));
        }
        let mut layers = d.layers.clone();
        layers.sort_by_key(|l| *l as u8);
        layers.dedup();
        if layers.len() != d.layers.len() {
            problems.push(format!("{}: a layer is listed twice", d.case));
        }
    }
    for pair in list.windows(2) {
        match pair[0].case.cmp(&pair[1].case) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => problems.push(format!("{}: listed twice", pair[0].case)),
            std::cmp::Ordering::Greater => problems.push(format!("{}: not sorted by case (after {})", pair[1].case, pair[0].case)),
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectra_base::fs::OsFs;

    fn entry(case: &str, layers: &[Layer]) -> Divergence {
        Divergence { case: case.into(), layers: layers.to_vec(), issue: 881, reason: "fixed in Rust only".into() }
    }

    #[test]
    fn an_unlisted_case_passes_when_equal_and_fails_when_not() {
        let list = [entry("timeline/other", &[Layer::Stdout])];
        assert_eq!(verdict(&list, "timeline/a", Layer::Stdout, b"x\n", b"x\n"), Verdict::Match);
        assert_eq!(verdict(&list, "timeline/a", Layer::Stdout, b"x\n", b"y\n"), Verdict::Differs);
    }

    #[test]
    fn a_listed_case_that_still_differs_passes_with_its_entry() {
        let list = [entry("timeline/a", &[Layer::Stdout])];
        assert_eq!(verdict(&list, "timeline/a", Layer::Stdout, b"x\n", b"y\n"), Verdict::Known(&list[0]));
    }

    #[test]
    fn a_listed_case_that_now_matches_fails() {
        let list = [entry("timeline/a", &[Layer::Stdout])];
        assert_eq!(verdict(&list, "timeline/a", Layer::Stdout, b"x\n", b"x\n"), Verdict::Fixed(&list[0]));
    }

    #[test]
    fn an_entry_covers_only_its_layers() {
        let list = [entry("timeline/a", &[Layer::Stdout])];
        assert_eq!(verdict(&list, "timeline/a", Layer::Exit, b"0", b"1"), Verdict::Differs);
        assert_eq!(verdict(&list, "timeline/a", Layer::Stderr, b"", b""), Verdict::Match);
    }

    #[test]
    fn parse_rejects_unknown_fields_and_layers() {
        let ok = br#"[{"case":"k/n","layers":["stdout","stderr","exit"],"issue":1,"reason":"r"}]"#;
        assert_eq!(parse(ok).expect("parse")[0].layers, [Layer::Stdout, Layer::Stderr, Layer::Exit]);
        assert!(parse(br#"[{"case":"k/n","layers":["stdout"],"issue":1,"reason":"r","extra":1}]"#).is_err());
        assert!(parse(br#"[{"case":"k/n","layers":["json"],"issue":1,"reason":"r"}]"#).is_err());
        assert_eq!(parse(b"[]").expect("empty"), []);
    }

    fn cases_tree(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("spectra-divergence-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("timeline/a")).expect("mkdir");
        std::fs::create_dir_all(dir.join("timeline/b")).expect("mkdir");
        dir
    }

    #[test]
    fn validate_fails_an_entry_naming_a_missing_case() {
        let dir = cases_tree("missing");
        let fs = OsFs;
        let list = [entry("timeline/a", &[Layer::Stdout]), entry("timeline/gone", &[Layer::Stdout])];
        let problems = validate(&list, &dir, &fs);
        assert_eq!(problems, ["timeline/gone: no such case under contract/cases"]);
        assert_eq!(validate(&[entry("timeline", &[Layer::Exit])], &dir, &fs), ["timeline: no such case under contract/cases"]);
        for unnamed in ["timeline/", "./timeline", "timeline/.", "../timeline"] {
            assert_eq!(validate(&[entry(unnamed, &[Layer::Exit])], &dir, &fs), [format!("{unnamed}: no such case under contract/cases")]);
        }
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn validate_fails_bad_fields_duplicates_and_order() {
        let dir = cases_tree("fields");
        let fs = OsFs;
        let mut bad = entry("timeline/a", &[]);
        bad.issue = 0;
        bad.reason = "two\nlines".into();
        let problems = validate(&[bad], &dir, &fs);
        assert_eq!(problems.len(), 3, "{problems:?}");
        let twice = [entry("timeline/a", &[Layer::Exit, Layer::Exit]), entry("timeline/a", &[Layer::Stdout])];
        assert_eq!(validate(&twice, &dir, &fs), ["timeline/a: a layer is listed twice", "timeline/a: listed twice"]);
        let unsorted = [entry("timeline/b", &[Layer::Stdout]), entry("timeline/a", &[Layer::Stdout])];
        assert_eq!(validate(&unsorted, &dir, &fs), ["timeline/a: not sorted by case (after timeline/b)"]);
        assert!(validate(&[entry("timeline/a", &[Layer::Stdout]), entry("timeline/b", &[Layer::Exit])], &dir, &fs).is_empty());
        std::fs::remove_dir_all(dir).expect("cleanup");
    }
}

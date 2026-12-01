//! Interpreting codesign's diagnostic output (Go's `internal/codesignout`).

/// codesign `--strict`'s rejection of extended attributes or resource forks on files in the
/// signed code.
pub const DETRITUS_COMPLAINT: &str = "resource fork, Finder information, or similar detritus not allowed";

/// The evidence line for a signature that `--strict` rejected only for Finder metadata and a
/// plain verify accepted (owner decision 2026-11-20: trust the plain verify, with this note).
pub const FINDER_METADATA_EVIDENCE: &str = "has Finder metadata (codesign --strict rejects it); code signature verified without --strict";

/// Whether the detritus rejection is the only complaint codesign printed, including in nested
/// `In subcomponent:` sections.
pub fn only_detritus(out: &str) -> bool {
    let mut found = false;
    for line in out.trim_matches(go_space).split('\n') {
        let line = line.trim_matches(go_space);
        if line.is_empty() || line.starts_with("In subcomponent:") || line.starts_with("In architecture:") {
            continue;
        }
        if !line.ends_with(DETRITUS_COMPLAINT) {
            return false;
        }
        found = true;
    }
    found
}

/// Go's `unicode.IsSpace`, which `strings.TrimSpace` trims.
pub(crate) fn go_space(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\u{0b}' | '\u{0c}' | '\r' | ' ' | '\u{85}' | '\u{a0}') || (c > '\u{ff}' && c.is_whitespace())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Go: TestOnlyDetritus.
    #[test]
    fn only_detritus_table() {
        let d = DETRITUS_COMPLAINT;
        let cases = [
            (format!("/a: {d}\n"), true),
            (format!("/a: {d}\nIn subcomponent: /a/b\n"), true),
            (format!("/a: {d}\n/a: a sealed resource is missing\n"), false),
            ("/a: invalid signature (code or signature have been modified)\n".to_string(), false),
            (format!("/a: {d}\nIn subcomponent: /a/b\n/a/b: invalid signature\n"), false),
            ("In subcomponent: /a/b\n".to_string(), false),
            (String::new(), false),
        ];
        for (out, want) in cases {
            assert_eq!(only_detritus(&out), want, "{out:?}");
        }
    }
}

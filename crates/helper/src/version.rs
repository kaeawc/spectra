//! The version `spectra-helper` reports (Go's `internal/buildversion`).

/// The placeholder version of a build without a stamped version.
pub const DEV: &str = "dev";

/// How many characters of the commit hash a source build reports.
const SHORT_REVISION: usize = 12;

/// Go's `buildversion.Resolve`: `stamped` unchanged when it is a real version, otherwise `dev`,
/// `dev+<rev>` or `dev+<rev>.dirty` from the checkout's revision and whether it had changes.
pub fn resolve(stamped: Option<&str>, revision: Option<&str>, dirty: bool) -> String {
    if let Some(v) = stamped.filter(|v| !v.is_empty() && *v != DEV) {
        return v.to_string();
    }
    let Some(rev) = revision.filter(|r| !r.is_empty()) else { return DEV.to_string() };
    let short = rev.get(..SHORT_REVISION).unwrap_or(rev);
    if dirty { format!("{DEV}+{short}.dirty") } else { format!("{DEV}+{short}") }
}

#[cfg(test)]
mod tests {
    use super::resolve;

    // Go: TestResolve (internal/buildversion).
    #[test]
    fn resolves_like_go() {
        let rev = Some("0123456789abcdef0123");
        assert_eq!(resolve(Some("v1.2.3"), rev, true), "v1.2.3");
        assert_eq!(resolve(None, rev, false), "dev+0123456789ab");
        assert_eq!(resolve(Some("dev"), rev, true), "dev+0123456789ab.dirty");
        assert_eq!(resolve(Some(""), Some("abc"), false), "dev+abc");
        assert_eq!(resolve(None, None, true), "dev");
        assert_eq!(resolve(None, Some(""), false), "dev");
    }
}

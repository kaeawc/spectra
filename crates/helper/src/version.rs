//! The version `spectra-helper` reports (Go's `internal/buildversion`).

/// The placeholder version of a build without a stamped version.
pub const DEV: &str = "dev";

/// How many characters of the commit hash a source build reports.
const SHORT_REVISION: usize = 12;

/// Go's `buildversion.Resolve`: `stamped` unchanged when it is a real version, otherwise
/// `dev+<rev>` or `dev+<rev>.dirty` from the checkout's revision and whether it had changes, and
/// without a revision the package version (`v<crate version>`, as Go reports the module version
/// `go install module@vX.Y.Z` embeds), or `dev` when there is none.
pub fn resolve(stamped: Option<&str>, revision: Option<&str>, dirty: bool, package: Option<&str>) -> String {
    if let Some(v) = stamped.filter(|v| !v.is_empty() && *v != DEV) {
        return v.to_string();
    }
    let Some(rev) = revision.filter(|r| !r.is_empty()) else {
        return package.filter(|p| !p.is_empty()).map_or_else(|| DEV.to_string(), |p| format!("v{p}"));
    };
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
        let pkg = Some("0.3.0");
        assert_eq!(resolve(Some("v1.2.3"), rev, true, pkg), "v1.2.3");
        assert_eq!(resolve(None, rev, false, pkg), "dev+0123456789ab");
        assert_eq!(resolve(Some("dev"), rev, true, pkg), "dev+0123456789ab.dirty");
        assert_eq!(resolve(Some(""), Some("abc"), false, None), "dev+abc");
        assert_eq!(resolve(None, None, true, pkg), "v0.3.0");
        assert_eq!(resolve(None, Some(""), false, None), "dev");
    }
}

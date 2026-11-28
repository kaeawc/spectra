//! The version a Spectra binary reports (Go's `internal/buildversion`).
//!
//! Release builds stamp the tag (Go: `-ldflags -X main.version=vX.Y.Z`; Rust: `SPECTRA_VERSION`
//! at compile time). Source builds keep the [`DEV`] default, and [`resolve`] appends the VCS
//! revision the build recorded, so a report from a source build still names its commit.

/// The placeholder version of a build without a stamped version.
pub const DEV: &str = "dev";

/// The commit-hash prefix length reported for source builds.
const SHORT_REVISION: usize = 12;

/// Whether `v` is a source-build version: `dev`, `dev+<rev>` or `dev+<rev>.dirty`. Such builds
/// have no release identity to compare.
pub fn is_dev(v: &str) -> bool {
    v == DEV || v.starts_with("dev+")
}

/// What the build recorded about itself (Go's `debug.BuildInfo`): the main module's version and
/// the `vcs.*` settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BuildInfo {
    pub main_version: String,
    pub settings: Vec<(String, String)>,
}

/// `stamped` unchanged when it carries a real version; otherwise the module version an install
/// recorded, or `dev`, `dev+<rev>` or `dev+<rev>.dirty` from `info` (`None`: no build info).
pub fn resolve(stamped: &str, info: Option<&BuildInfo>) -> String {
    if !stamped.is_empty() && stamped != DEV {
        return stamped.to_string();
    }
    let Some(info) = info else { return DEV.to_string() };
    let mut revision = "";
    let mut modified = false;
    for (k, v) in &info.settings {
        match k.as_str() {
            "vcs.revision" => revision = v,
            "vcs.modified" => modified = v == "true",
            _ => {}
        }
    }
    if revision.is_empty() {
        // An install of a tagged module records its version and no VCS data. Builds inside a
        // checkout get a pseudo-version there too, so it is trusted only without a revision.
        if !info.main_version.is_empty() && info.main_version != "(devel)" {
            return info.main_version.clone();
        }
        return DEV.to_string();
    }
    let short = revision.get(..SHORT_REVISION).unwrap_or(revision);
    let mut v = format!("{DEV}+{short}");
    if modified {
        v.push_str(".dirty");
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(settings: &[(&str, &str)]) -> BuildInfo {
        BuildInfo { main_version: String::new(), settings: settings.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect() }
    }

    // Go: TestResolve.
    #[test]
    fn resolve_table() {
        let rev = ("vcs.revision", "65cc800aa1b2c3d4e5f60718293a4b5c6d7e8f90");
        let clean = ("vcs.modified", "false");
        let dirty = ("vcs.modified", "true");
        let module = |v: &str| BuildInfo { main_version: v.to_string(), settings: vec![] };
        let pseudo = BuildInfo { main_version: "v0.1.1-0.20261101-abc+dirty".into(), settings: info(&[rev]).settings };
        let cases: Vec<(&str, &str, Option<BuildInfo>, &str)> = vec![
            ("ldflags tag wins", "v0.1.0", Some(info(&[rev, dirty])), "v0.1.0"),
            ("prerelease tag wins", "v0.1.0-rc.1", Some(info(&[rev])), "v0.1.0-rc.1"),
            ("dev with revision", DEV, Some(info(&[rev, clean])), "dev+65cc800aa1b2"),
            ("empty stamp with revision", "", Some(info(&[rev])), "dev+65cc800aa1b2"),
            ("dirty tree", DEV, Some(info(&[rev, dirty])), "dev+65cc800aa1b2.dirty"),
            ("short revision kept whole", DEV, Some(info(&[("vcs.revision", "abc123")])), "dev+abc123"),
            ("no vcs info", DEV, Some(info(&[])), DEV),
            ("go install module version", DEV, Some(module("v0.1.0")), "v0.1.0"),
            ("devel main version", DEV, Some(module("(devel)")), DEV),
            ("vcs revision beats checkout pseudo-version", DEV, Some(pseudo), "dev+65cc800aa1b2"),
            ("no build info", DEV, None, DEV),
        ];
        for (name, stamped, info, want) in cases {
            assert_eq!(resolve(stamped, info.as_ref()), want, "{name}");
        }
    }

    // Go: TestIsDev.
    #[test]
    fn is_dev_table() {
        for (v, want) in [
            ("dev", true),
            ("dev+abc", true),
            ("dev+abc.dirty", true),
            ("", false),
            ("v0.1.0", false),
            ("devel", false),
            ("v0.1.0-dev", false),
        ] {
            assert_eq!(is_dev(v), want, "{v}");
        }
    }
}

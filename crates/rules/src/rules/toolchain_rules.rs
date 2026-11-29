//! Toolchain rules (Go's `catalog.go` JDK, brew and PATH rules).

use std::collections::BTreeMap;

use spectra_host::toolchain::{JdkInstall, RuntimeInstall};
use spectra_store::snapshot::Snapshot;

use super::gofmt::quote;
use super::jvm_rules::finding;
use super::types::{Rule, Severity};

/// Go's `ruleJDKMajorVersionDrift`: several installs sharing one major version.
pub(crate) fn jdk_major_version_drift() -> Rule {
    Rule::new("jdk-major-version-drift", Severity::Low, |s: &Snapshot| {
        let mut by_major: BTreeMap<i64, Vec<&JdkInstall>> = BTreeMap::new();
        for j in &s.toolchains.jdks {
            by_major.entry(j.version_major).or_default().push(j);
        }
        by_major
            .into_iter()
            .filter(|(_, group)| group.len() > 1)
            .map(|(m, group)| {
                let paths: Vec<String> = group.iter().map(|j| format!("{} {}", j.vendor, j.release_string)).collect();
                finding(
                    "jdk-major-version-drift",
                    Severity::Low,
                    format!("JDK {m} ({} installs)", group.len()),
                    format!("{} JDK {m} installs found: {}", group.len(), paths.join("; ")),
                    "Remove duplicate JDK installations to avoid version-resolution surprises.".into(),
                )
            })
            .collect()
    })
}

/// Go's `ruleJavaHomeMismatch`: `JAVA_HOME` outside every discovered JDK.
pub(crate) fn java_home_mismatch() -> Rule {
    Rule::new("java-home-mismatch", Severity::Medium, |s: &Snapshot| {
        let java_home = &s.toolchains.env.java_home;
        if java_home.is_empty() {
            return Vec::new();
        }
        if s.toolchains.jdks.iter().any(|j| j.path.starts_with(java_home.as_str()) || java_home.starts_with(j.path.as_str())) {
            return Vec::new();
        }
        vec![finding(
            "java-home-mismatch",
            Severity::Medium,
            java_home.clone(),
            format!("JAVA_HOME={} does not match any discovered JDK installation.", quote(java_home)),
            "Run `spectra jvm` to see discovered JDKs and update JAVA_HOME in your shell profile.".into(),
        )]
    })
}

/// Go's `rulePathShadowsActiveRuntime`: a version manager installed but a system or brew binary
/// active.
pub(crate) fn path_shadows_active_runtime() -> Rule {
    const MANAGERS: &[&str] = &["nvm", "fnm", "volta", "pyenv", "uv", "goenv", "rbenv", "asdf", "mise"];
    Rule::new("path-shadows-active-runtime", Severity::Low, |s: &Snapshot| {
        let tc = &s.toolchains;
        let groups: [(&str, &[RuntimeInstall]); 4] = [("node", &tc.node), ("python", &tc.python), ("go", &tc.go), ("ruby", &tc.ruby)];
        let mut out = Vec::new();
        for (lang, runtimes) in groups {
            if runtimes.is_empty() {
                continue;
            }
            let has_manager = runtimes.iter().any(|r| MANAGERS.contains(&r.source.as_str()));
            let active_source = runtimes.iter().rev().find(|r| r.active).map_or("", |r| r.source.as_str());
            if has_manager && (active_source == "system" || active_source == "brew") {
                out.push(finding(
                    "path-shadows-active-runtime",
                    Severity::Low,
                    lang.to_string(),
                    format!("A version manager is installed for {lang} but the active binary resolves to a {active_source} install \u{2014} PATH is not configured to use the version manager."),
                    format!("Add the version manager's shim directory to the front of $PATH in your shell profile, or use `{active_source}` to manage the active version."),
                ));
            }
        }
        out
    })
}

pub(crate) fn brew_deprecated_formula() -> Rule {
    Rule::new("brew-deprecated-formula", Severity::Low, |s: &Snapshot| {
        s.toolchains
            .brew
            .formulae
            .iter()
            .filter(|f| f.deprecated)
            .map(|f| {
                finding(
                    "brew-deprecated-formula",
                    Severity::Low,
                    f.name.clone(),
                    format!("Homebrew formula {} is deprecated \u{2014} the tap maintainer has marked it for removal.", quote(&f.name)),
                    format!("Run `brew info {}` to see the recommended replacement, then uninstall this formula.", f.name),
                )
            })
            .collect()
    })
}

pub(crate) fn brew_stale_pinned() -> Rule {
    Rule::new("brew-stale-pinned", Severity::Low, |s: &Snapshot| {
        s.toolchains
            .brew
            .formulae
            .iter()
            .filter(|f| f.pinned)
            .map(|f| {
                finding(
                    "brew-stale-pinned",
                    Severity::Low,
                    f.name.clone(),
                    format!(
                        "Homebrew formula {} is pinned at version {} \u{2014} security and bug-fix updates will not be applied.",
                        quote(&f.name),
                        f.version
                    ),
                    format!("Run `brew unpin {}` to allow updates, or verify the pin is still intentional.", f.name),
                )
            })
            .collect()
    })
}

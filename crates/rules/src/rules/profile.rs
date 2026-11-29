//! Known-application profiles for running JVMs (Go's `profile.go`).

use spectra_jvm::jvm::Info;

use super::tags;

/// Go's `AppProfile`: optional matchers (empty ones are skipped, the rest must all pass) and the
/// tags rules recalibrate on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppProfile {
    pub id: String,
    pub name: String,
    /// `MainClass` must contain this, ignoring case.
    pub main_class_contains: String,
    /// `JavaHome` must contain this, ignoring case.
    pub java_home_contains: String,
    /// Every entry must appear in `VMArgs`.
    pub vm_args_has: Vec<String>,
    pub tags: Vec<String>,
}

fn profile(id: &str, name: &str, main_class: &str, java_home: &str, profile_tags: &[&str]) -> AppProfile {
    AppProfile {
        id: id.into(),
        name: name.into(),
        main_class_contains: main_class.into(),
        java_home_contains: java_home.into(),
        vm_args_has: Vec::new(),
        tags: profile_tags.iter().map(|t| (*t).to_string()).collect(),
    }
}

/// Go's `BuiltinProfiles`.
pub fn builtin_profiles() -> Vec<AppProfile> {
    vec![
        profile("jetbrains-toolbox", "JetBrains Toolbox", "", "jetbrains toolbox.app", &[tags::LAUNCHER, tags::TIGHT_HEAP_EXPECTED]),
        profile("intellij-idea", "IntelliJ IDEA", "com.intellij.idea.main", "", &[tags::IDE, tags::LARGE_HEAP_EXPECTED]),
        profile(
            "android-studio",
            "Android Studio",
            "com.intellij.idea.main",
            "android studio.app",
            &[tags::IDE, tags::LARGE_HEAP_EXPECTED],
        ),
        profile("gradle-daemon", "Gradle Daemon", "org.gradle.launcher.daemon", "", &[tags::BUILD_TOOL_DAEMON, tags::TIGHT_HEAP_EXPECTED]),
        profile("bazel-server", "Bazel Server", "com.google.devtools.build.lib.bazel.bazelserver", "", &[tags::BUILD_TOOL_DAEMON]),
    ]
}

/// Go's `MatchProfile`: the first matching profile.
pub fn match_profile<'a>(j: &Info, catalog: &'a [AppProfile]) -> Option<&'a AppProfile> {
    catalog.iter().find(|p| matches_profile(j, p))
}

fn matches_profile(j: &Info, p: &AppProfile) -> bool {
    if p.main_class_contains.is_empty() && p.java_home_contains.is_empty() && p.vm_args_has.is_empty() {
        return false;
    }
    if !p.main_class_contains.is_empty() && !contains_fold(&j.main_class, &p.main_class_contains) {
        return false;
    }
    if !p.java_home_contains.is_empty() && !contains_fold(&j.java_home, &p.java_home_contains) {
        return false;
    }
    p.vm_args_has.iter().all(|needle| j.vm_args.contains(needle.as_str()))
}

/// Go's `HasTag`: `None` has no tags.
pub fn has_tag(p: Option<&AppProfile>, tag: &str) -> bool {
    p.is_some_and(|p| p.tags.iter().any(|t| t == tag))
}

fn contains_fold(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

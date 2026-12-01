//! The class path a `java` command line asks for, and the class a thread-dump frame names (Go's
//! `classpath.go`).

use std::sync::LazyLock;

use regex::Regex;

/// A launch class path, entries as written: possibly relative, possibly `dir/*` wildcards (Go's
/// `LaunchClassPath`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LaunchClassPath {
    /// The `-jar` argument; when set the JVM ignores `-cp` and uses the jar plus its manifest's
    /// `Class-Path`.
    pub jar: String,
    pub class_path: Vec<String>,
    /// False when the command line names no class path ($CLASSPATH or `.` then).
    pub explicit: bool,
    /// The class path cannot be read from argv: an `@argfile`, or `-jar` without a value.
    pub unknown: bool,
}

impl LaunchClassPath {
    /// Go's `NeedsCwd`: whether resolving needs the process's working directory.
    pub fn needs_cwd(&self) -> bool {
        if !self.jar.is_empty() {
            return !self.jar.starts_with('/');
        }
        if !self.explicit {
            return true;
        }
        self.class_path.iter().any(|e| !e.starts_with('/'))
    }

    fn unknown() -> LaunchClassPath {
        LaunchClassPath { unknown: true, ..LaunchClassPath::default() }
    }
}

/// Launcher options whose value is the next argument, so it is not taken for the main class.
pub(crate) const OPTS_WITH_VALUE: &[&str] = &[
    "-cp",
    "-classpath",
    "--class-path",
    "-p",
    "--module-path",
    "--upgrade-module-path",
    "--add-modules",
    "--limit-modules",
    "--add-reads",
    "--add-exports",
    "--add-opens",
    "--patch-module",
    "--enable-native-access",
    "--source",
];

/// Go's `ParseLaunchArgs`: parsing stops at the main class, `-jar`, `-m`/`--module` or an
/// `@argfile` (not read, so the class path is unknown). A native launcher that names no class
/// path (an IDE's own binary) sets it through JNI, so it is unknown too rather than `.`.
pub fn parse_launch_args(argv: &[String]) -> LaunchClassPath {
    if argv.is_empty() {
        return LaunchClassPath::unknown();
    }
    let mut lcp = parse_args(argv);
    if !lcp.explicit && !lcp.unknown && !is_java_launcher(&argv[0]) {
        lcp.unknown = true;
    }
    lcp
}

fn is_java_launcher(arg0: &str) -> bool {
    let base = arg0.trim_end_matches('/').rsplit('/').next().unwrap_or_default().to_lowercase();
    matches!(base.as_str(), "java" | "javaw" | "java.exe" | "javaw.exe")
}

fn parse_args(argv: &[String]) -> LaunchClassPath {
    let mut lcp = LaunchClassPath::default();
    let mut i = 1;
    while i < argv.len() {
        let a = argv[i].as_str();
        if a == "-jar" {
            return match argv.get(i + 1) {
                Some(jar) => LaunchClassPath { jar: jar.clone(), explicit: true, ..LaunchClassPath::default() },
                None => LaunchClassPath::unknown(),
            };
        } else if a == "-cp" || a == "-classpath" || a == "--class-path" {
            if let Some(v) = argv.get(i + 1) {
                lcp.class_path = split_class_path(v);
                lcp.explicit = true;
            }
            i += 1;
        } else if let Some(v) = a.strip_prefix("--class-path=") {
            lcp.class_path = split_class_path(v);
            lcp.explicit = true;
        } else if a.starts_with('@') {
            return LaunchClassPath::unknown();
        } else if a == "-m" || a == "--module" || a.starts_with("--module=") {
            return lcp;
        } else if OPTS_WITH_VALUE.contains(&a) {
            i += 1;
        } else if !a.starts_with('-') {
            return lcp;
        }
        i += 1;
    }
    lcp
}

/// Go's `filepath.SplitList` (on `:`) with blank entries dropped.
fn split_class_path(v: &str) -> Vec<String> {
    if v.is_empty() {
        return Vec::new();
    }
    v.split(':').map(str::trim).filter(|e| !e.is_empty()).map(str::to_string).collect()
}

/// The qualified method of an `at ...` frame, after any `loader/module@version/` prefix.
static FRAME_CLASS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^at[\t\n\f\r ]+([^\t\n\f\r ]+?)\.[^.(]+\(").unwrap_or_else(|e| panic!("frame pattern: {e}")));

/// Go's `FrameClass`: the binary class name of a frame such as
/// `at app//com.example.Foo$Bar.run(Foo.java:12)`. Hidden classes (lambdas, generated proxies)
/// never live in a jar or directory and give `None`.
pub fn frame_class(frame: &str) -> Option<String> {
    let caps = FRAME_CLASS.captures(frame.trim())?;
    let mut qualified = caps.get(1).map_or("", |m| m.as_str());
    if qualified.contains("$$Lambda") || qualified.contains("/0x") {
        return None;
    }
    if let Some(i) = qualified.rfind('/') {
        qualified = &qualified[i + 1..];
    }
    if qualified.is_empty() || qualified.starts_with('.') {
        return None;
    }
    Some(qualified.to_string())
}

/// Go's `classResource`: the class file's path inside a jar or class directory.
pub fn class_resource(class: &str) -> String {
    format!("{}.class", class.replace('.', "/"))
}

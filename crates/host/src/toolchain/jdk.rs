//! Installed JDKs (Go's `jdk.go`), found by their `release` files rather than by running
//! `java -version` (faster, and it works for a broken JDK).

use std::path::Path;

use spectra_base::fs::FileType;
use spectra_base::hostos::Kind;

use super::runtime::{resolve_links, under};
use super::{JdkInstall, Resolved};
use crate::goerr;
use crate::pressure::gopath;

/// One place JDKs are installed: its directory, the source it reports, and the JDK home inside
/// each entry.
struct SearchRoot {
    dir: String,
    source: &'static str,
    sub: &'static str,
}

/// Go's `discoverJDKs`: every well-known install location, in a fixed order, each home once.
pub(super) fn discover(r: &Resolved<'_>) -> Vec<JdkInstall> {
    let java_home = r.getenv("JAVA_HOME");
    let home = r.home.as_str();
    let mut roots = vec![
        SearchRoot { dir: r.system_jvm_root.clone(), source: "system", sub: "Contents/Home" },
        SearchRoot { dir: r.user_jvm_root.clone(), source: "manual", sub: "Contents/Home" },
        SearchRoot { dir: gopath::join(&[home, ".sdkman", "candidates", "java"]), source: "sdkman", sub: "" },
        SearchRoot { dir: gopath::join(&[home, ".asdf", "installs", "java"]), source: "asdf", sub: "" },
        SearchRoot { dir: gopath::join(&[home, ".local", "share", "mise", "installs", "java"]), source: "mise", sub: "" },
        SearchRoot { dir: gopath::join(&[home, "Library", "Caches", "Coursier", "jvm"]), source: "coursier", sub: "" },
    ];
    // Homebrew links openjdk@* into <prefix>/opt.
    for cellar in &r.brew_cellars {
        roots.push(SearchRoot { dir: gopath::join(&[&gopath::dir(cellar), "opt"]), source: "brew", sub: "" });
    }
    let toolbox = gopath::join(&[home, "Library", "Application Support", "JetBrains", "Toolbox", "apps"]);
    roots.push(SearchRoot { dir: toolbox, source: "jbr-toolbox", sub: "jbr/Contents/Home" });

    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for root in &roots {
        let Ok(entries) = r.fs.read_dir(Path::new(&root.dir)) else { continue };
        for e in entries {
            if root.source == "brew" && !e.name.starts_with("openjdk") {
                continue;
            }
            let candidate = gopath::join(&[&root.dir, &e.name]);
            let jdk_home = if root.sub.is_empty() { candidate } else { gopath::join(&[&candidate, root.sub]) };
            // Darwin keeps Go's literal-home dedupe; only Linux resolves symlinks.
            let identity = if r.os == Kind::Linux { resolve_links(r.fs, &jdk_home) } else { jdk_home.clone() };
            if seen.contains(&identity) {
                continue;
            }
            let Ok(data) = r.fs.read(Path::new(&gopath::join(&[&jdk_home, "release"]))) else { continue };
            let Some(mut jdk) = parse_jdk_release(&data, root.source) else { continue };
            jdk.is_active_java_home = is_active(r, &java_home, &identity);
            jdk.install_id =
                format!("{}-{}-{}.{}.{}", jdk.source, sanitize(&jdk.vendor), jdk.version_major, jdk.version_minor, jdk.version_patch);
            jdk.path = jdk_home.clone();
            seen.insert(identity);
            out.push(jdk);
        }
    }
    path_java(r, &mut seen, &mut out);
    out
}

/// Linux only: a `java` on `PATH` whose JDK home (the symlinks resolved, two levels above the
/// binary) holds a `release` file that no search root already listed.
fn path_java(r: &Resolved<'_>, seen: &mut std::collections::HashSet<String>, out: &mut Vec<JdkInstall>) {
    if r.os != Kind::Linux {
        return;
    }
    let java_home = r.getenv("JAVA_HOME");
    for dir in r.getenv("PATH").split(':').filter(|d| d.starts_with('/')) {
        let bin = resolve_links(r.fs, &gopath::join(&[dir, "java"]));
        let executable = matches!(r.fs.metadata(Path::new(&bin)), Ok(i) if i.file_type != FileType::Dir && i.mode & 0o111 != 0);
        if !executable {
            continue;
        }
        let jdk_home = resolve_links(r.fs, &gopath::dir(&gopath::dir(&bin)));
        if seen.contains(&jdk_home) {
            continue;
        }
        let Ok(data) = r.fs.read(Path::new(&gopath::join(&[&jdk_home, "release"]))) else { continue };
        let Some(mut jdk) = parse_jdk_release(&data, "system") else { continue };
        jdk.is_active_java_home = is_active(r, &java_home, &jdk_home);
        jdk.install_id =
            format!("{}-{}-{}.{}.{}", jdk.source, sanitize(&jdk.vendor), jdk.version_major, jdk.version_minor, jdk.version_patch);
        jdk.path = jdk_home.clone();
        seen.insert(jdk_home);
        out.push(jdk);
    }
}

/// `JAVA_HOME` names this JDK home, or a directory holding it. Linux compares whole path
/// components after links resolve (`/opt/jdk` does not cover `/opt/jdk-extra`).
fn is_active(r: &Resolved<'_>, java_home: &str, identity: &str) -> bool {
    if java_home.is_empty() {
        return false;
    }
    if r.os != Kind::Linux {
        // Go's string-prefix match, kept as recorded for Darwin.
        return identity.starts_with(java_home);
    }
    under(identity, &resolve_links(r.fs, java_home))
}

/// Go's `strconv.Atoi` with its error ignored: 0 for bad syntax, the clamped limit when out of
/// range.
fn atoi(s: &str) -> i64 {
    goerr::parse_int(s).unwrap_or_else(|e| e.value)
}

/// Go's `parseJDKHome` on the bytes of a `release` file: `KEY="value"` lines; the version from
/// `JAVA_VERSION` (else `JAVA_RUNTIME_VERSION`), as in "21.0.6", "1.8.0_392" or "21.0.6+7-LTS".
/// `None` when there is no version.
pub fn parse_jdk_release(data: &[u8], source: &str) -> Option<JdkInstall> {
    let text = String::from_utf8_lossy(data);
    let mut props = std::collections::HashMap::new();
    for line in text.split('\n') {
        // bufio.ScanLines drops a trailing \r.
        let line = line.strip_suffix('\r').unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else { continue };
        props.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
    }
    let prop = |k: &str| props.get(k).cloned().unwrap_or_default();
    let mut raw = prop("JAVA_VERSION");
    if raw.is_empty() {
        raw = prop("JAVA_RUNTIME_VERSION");
    }
    if raw.is_empty() {
        return None;
    }
    let mut jdk = JdkInstall {
        source: source.to_string(),
        release_string: prop("JAVA_RUNTIME_VERSION"),
        vendor: prop("IMPLEMENTOR"),
        ..JdkInstall::default()
    };
    let first = raw.split(['+', '-']).find(|f| !f.is_empty())?;
    let parts: Vec<&str> = first.split('.').collect();
    let mut major = atoi(parts[0]);
    // Old JDKs are "1.8.0_N": the major is the second part.
    if major == 1 && parts.len() >= 2 {
        major = atoi(parts[1]);
    }
    jdk.version_major = major;
    if parts.len() >= 2 {
        jdk.version_minor = atoi(parts[1]);
    }
    if parts.len() >= 3
        && let Some(patch) = parts[2].split('_').find(|f| !f.is_empty())
    {
        jdk.version_patch = atoi(patch);
    }
    Some(jdk)
}

/// Go's `sanitize`: every rune but an ASCII letter or digit becomes `-`.
pub fn sanitize(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect()
}

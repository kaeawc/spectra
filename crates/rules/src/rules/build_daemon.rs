//! Gradle and Kotlin daemon rules (Go's `build_daemon_jdk.go` and `build_daemon_toolchain.go`).

use std::path::Path;
use std::sync::{Arc, OnceLock};

use regex::bytes::Regex;
use spectra_base::fs::{FileType, Fs};
use spectra_host::pressure::gopath;
use spectra_jvm::jvm::Info;
use spectra_jvm::jvm::jdk_gone::build_daemon_kind;
use spectra_store::snapshot::Snapshot;

use super::gofmt::quote;
use super::jvm_rules::finding;
use super::types::{Finding, Rule, Severity};

/// Go's `ruleBuildDaemonJDKGone`: a running build daemon whose JDK no longer exists on disk.
pub(crate) fn build_daemon_jdk_gone() -> Rule {
    Rule::new("build-daemon-jdk-gone", Severity::High, |s: &Snapshot| {
        let mut out = Vec::new();
        for j in &s.jvms {
            let kind = build_daemon_kind(&j.main_class);
            if kind.is_empty() || (!j.java_home_missing && !j.executable_deleted) {
                continue;
            }
            out.push(finding(
                "build-daemon-jdk-gone",
                Severity::High,
                format!("PID {} ({})", j.pid, j.main_class),
                format!(
                    "{kind} runs on a JDK that no longer exists on disk (java.home={}); builds reusing it can fail starting JDK tools such as jlink.",
                    quote(&j.java_home)
                ),
                format!(
                    "Let it idle out or stop just this daemon with `kill {}`. Do not run `gradle --stop`: it stops every compatible daemon on the host. See `spectra jvm explain {}`.",
                    j.pid, j.pid
                ),
            ));
        }
        out
    })
}

const MAX_DEPTH: usize = 12;
const MAX_FILE_SIZE: usize = 256 << 10;
const MAX_SUBDIRS: usize = 50;
const MAX_PLUGINS: usize = 40;
const PLUGIN_DEPTH: usize = 4;

/// One place that says which JDK the project wants (Go's `expectation`).
#[derive(Clone, Debug)]
struct Expectation {
    file: String,
    line: usize,
    text: String,
    /// 0 when only a path is given.
    major: i64,
    /// An `org.gradle.java.home` value.
    path: String,
}

impl Expectation {
    fn evidence(&self) -> String {
        format!("{}:{}: {}", self.file, self.line, self.text.trim())
    }
}

/// Go's `ruleBuildDaemonJDKMismatch`: a build daemon on a JDK the project does not configure.
/// `fs` reads project files; `home` stands in for the daemon's `user.home` when it has none.
pub(crate) fn build_daemon_jdk_mismatch(fs: Arc<dyn Fs>, home: &str) -> Rule {
    let home = home.to_string();
    Rule::new("build-daemon-jdk-mismatch", Severity::Medium, move |s: &Snapshot| {
        s.jvms
            .iter()
            .filter_map(|j| {
                let kind = build_daemon_kind(&j.main_class);
                if kind.is_empty() { None } else { daemon_toolchain_finding(fs.as_ref(), &home, j, kind) }
            })
            .collect()
    })
}

fn daemon_toolchain_finding(fs: &dyn Fs, home: &str, j: &Info, kind: &str) -> Option<Finding> {
    let cwd = j.sys_props.get("user.dir").filter(|c| !c.is_empty())?;
    let home = j.sys_props.get("user.home").filter(|h| !h.is_empty()).map_or(home, |h| h.as_str());
    let have = daemon_major(fs, j);
    if have == 0 {
        return None;
    }
    let (pins, toolchain) = scan_project(fs, home, cwd);
    let fix = format!(
        "Stop just this daemon with `kill {}` (or let it idle out) so the next build starts one on the expected JDK. Do not run `gradle --stop`: it stops every compatible daemon on the host. See `spectra jvm explain {}`.",
        j.pid, j.pid
    );
    let mk = |sev: Severity, msg: String, ev: &[Expectation]| -> Finding {
        let parts: Vec<String> = ev.iter().map(Expectation::evidence).collect();
        finding(
            "build-daemon-jdk-mismatch",
            sev,
            format!("PID {} ({})", j.pid, j.main_class),
            format!("{msg} Evidence: {}", parts.join("; ")),
            fix.clone(),
        )
    };
    if let Some(p) = pins.first() {
        if pin_matches(fs, p, j, have) {
            return None;
        }
        let want = if p.major == 0 { format!("java.home {}", quote(&p.path)) } else { format!("JDK {}", p.major) };
        let msg = format!("{kind} runs on JDK {have} (java.home={}) but the project pins {want}.", quote(&j.java_home));
        return Some(mk(Severity::Medium, msg, std::slice::from_ref(p)));
    }
    if toolchain.is_empty() || toolchain.iter().any(|t| t.major == have) {
        return None;
    }
    let msg = format!(
        "{kind} runs on JDK {have}, which differs from the compile toolchain (usually fine: toolchains compile on a separate JDK)."
    );
    Some(mk(Severity::Low, msg, &toolchain))
}

fn pin_matches(fs: &dyn Fs, p: &Expectation, j: &Info, have: i64) -> bool {
    if p.major != 0 {
        return p.major == have;
    }
    if gopath::clean(&p.path) == gopath::clean(&j.java_home) {
        return true;
    }
    let m = release_major(fs, &p.path);
    m != 0 && m == have
}

fn daemon_major(fs: &dyn Fs, j: &Info) -> i64 {
    let m = parse_java_major(j.jdk_version.as_bytes());
    if m != 0 {
        return m;
    }
    if j.java_home.is_empty() { 0 } else { release_major(fs, &j.java_home) }
}

/// A literal pattern, compiled once; `None` (never, for these literals) matches nothing.
fn regex(cell: &'static OnceLock<Option<Regex>>, pattern: &str) -> Option<&'static Regex> {
    cell.get_or_init(|| Regex::new(pattern).ok()).as_ref()
}

macro_rules! pattern {
    ($name:ident, $re:expr) => {
        fn $name() -> Option<&'static Regex> {
            static RE: OnceLock<Option<Regex>> = OnceLock::new();
            regex(&RE, $re)
        }
    };
}

pattern!(release_re, r#"(?m-u)^JAVA_VERSION="?([^"\r\n]+)"?"#);
pattern!(version_re, r"(?-u)([0-9]+)(?:\.([0-9]+))?");
pattern!(
    lang_version_re,
    r"(?-u)languageVersion[\t\n\f\r ]*(?:=|\.set\()[\t\n\f\r ]*JavaLanguageVersion\.of\([\t\n\f\r ]*([0-9]+)[\t\n\f\r ]*\)"
);
pattern!(jvm_toolchain_re, r"(?-u)jvmToolchain[\t\n\f\r ]*\([\t\n\f\r ]*([0-9]+)[\t\n\f\r ]*\)");
pattern!(java_version_re, r"(?-u)JavaVersion\.VERSION_([0-9]+(?:_[0-9]+)?)");
pattern!(toolchain_open_re, r"(?-u)\btoolchain\b[^{]*\{");

/// The first capture group of `re` in `hay`.
fn group1<'h>(re: Option<&Regex>, hay: &'h [u8]) -> Option<&'h [u8]> {
    re?.captures(hay)?.get(1).map(|g| g.as_bytes())
}

fn read_limited(fs: &dyn Fs, path: &str) -> Option<Vec<u8>> {
    let b = fs.read(Path::new(path)).ok()?;
    (b.len() <= MAX_FILE_SIZE).then_some(b)
}

fn release_major(fs: &dyn Fs, java_home: &str) -> i64 {
    let Some(b) = read_limited(fs, &gopath::join(&[java_home, "release"])) else { return 0 };
    group1(release_re(), &b).map_or(0, parse_java_major)
}

/// Go's `parseJavaMajor`: the major of `17.0.9`, `1.8.0_392`, `temurin-21.0.2` or `17.0.9-tem`;
/// 0 when unparseable.
fn parse_java_major(v: &[u8]) -> i64 {
    let Some(m) = version_re().and_then(|re| re.captures(v)) else { return 0 };
    let num = |i: usize| -> Option<i64> {
        let g = m.get(i)?;
        let s = std::str::from_utf8(g.as_bytes()).ok()?;
        // Go's Atoi saturates on overflow; any such value is out of range below.
        Some(s.parse::<i64>().unwrap_or(i64::MAX))
    };
    let mut n = num(1).unwrap_or(0);
    if n == 1
        && let Some(minor) = num(2)
    {
        n = minor;
    }
    if (1..=99).contains(&n) { n } else { 0 }
}

/// Go's `scanProject`: from `cwd` up to the first directory with settings.gradle(.kts), the pins
/// in precedence order and (only under a project root) the toolchain requests.
fn scan_project(fs: &dyn Fs, home: &str, cwd: &str) -> (Vec<Expectation>, Vec<Expectation>) {
    let mut pins = Vec::new();
    if !home.is_empty() {
        let f = gopath::join(&[home, ".gradle", "gradle.properties"]);
        if let Some(x) = read_limited(fs, &f).and_then(|b| java_home_prop(&f, &b)) {
            pins.push(x);
        }
    }
    let mut dirs = Vec::new();
    let mut root = String::new();
    let mut dir = gopath::clean(cwd);
    for _ in 0..MAX_DEPTH {
        dirs.push(dir.clone());
        if has_settings(fs, &dir) {
            root = dir;
            break;
        }
        let parent = gopath::dir(&dir);
        if parent == dir {
            break;
        }
        dir = parent;
    }
    let (mut props, mut java, mut tool, mut sdk) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for d in &dirs {
        let f = gopath::join(&[d, "gradle.properties"]);
        if let Some(x) = read_limited(fs, &f).and_then(|b| java_home_prop(&f, &b)) {
            props.push(x);
        }
        java.extend(version_file(fs, &gopath::join(&[d, ".java-version"]), ""));
        tool.extend(version_file(fs, &gopath::join(&[d, ".tool-versions"]), "java"));
        sdk.extend(version_file(fs, &gopath::join(&[d, ".sdkmanrc"]), "java="));
    }
    pins.extend(props);
    pins.extend(java);
    pins.extend(tool);
    pins.extend(sdk);
    let toolchain = if root.is_empty() { Vec::new() } else { scan_toolchain_blocks(fs, &root) };
    (pins, toolchain)
}

fn has_settings(fs: &dyn Fs, dir: &str) -> bool {
    fs.read_dir(Path::new(dir)).is_ok_and(|ents| {
        ents.iter().any(|e| e.file_type != FileType::Dir && (e.name == "settings.gradle" || e.name == "settings.gradle.kts"))
    })
}

/// Go's `splitLines`: `strings.Split(s, "\n")`.
fn split_lines(b: &[u8]) -> Vec<&[u8]> {
    b.split(|c| *c == b'\n').collect()
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Go's `strings.TrimSpace` on bytes (ASCII and Unicode spaces).
fn trim(b: &[u8]) -> &[u8] {
    match std::str::from_utf8(b) {
        Ok(s) => s.trim().as_bytes(),
        Err(_) => b.trim_ascii(),
    }
}

fn java_home_prop(file: &str, b: &[u8]) -> Option<Expectation> {
    for (i, l) in split_lines(b).into_iter().enumerate() {
        let t = trim(l);
        if t.starts_with(b"#") || t.starts_with(b"!") {
            continue;
        }
        let Some(eq) = t.iter().position(|c| *c == b'=') else { continue };
        if trim(&t[..eq]) != b"org.gradle.java.home" {
            continue;
        }
        let v = trim(&t[eq + 1..]);
        if !v.is_empty() {
            return Some(Expectation { file: file.to_string(), line: i + 1, text: lossy(t), major: 0, path: lossy(v) });
        }
    }
    None
}

/// Go's `versionFileExpectation`: `.java-version` (key ""), `.tool-versions` (key "java",
/// whitespace separated) and `.sdkmanrc` (key "java=").
fn version_file_expectation(file: &str, b: &[u8], key: &str) -> Vec<Expectation> {
    for (i, l) in split_lines(b).into_iter().enumerate() {
        let t = trim(l);
        if t.is_empty() || t.starts_with(b"#") {
            continue;
        }
        let val: Vec<u8> = match key {
            "java" => {
                let text = lossy(t);
                let fields: Vec<&str> = text.split_whitespace().collect();
                if fields.len() < 2 || fields[0] != "java" {
                    continue;
                }
                fields[1].as_bytes().to_vec()
            }
            "java=" => {
                let Some(eq) = t.iter().position(|c| *c == b'=') else { continue };
                if trim(&t[..eq]) != b"java" {
                    continue;
                }
                trim(&t[eq + 1..]).to_vec()
            }
            _ => t.to_vec(),
        };
        let m = parse_java_major(&val);
        if m != 0 {
            return vec![Expectation { file: file.to_string(), line: i + 1, text: lossy(t), major: m, path: String::new() }];
        }
        if key.is_empty() {
            return Vec::new();
        }
    }
    Vec::new()
}

fn version_file(fs: &dyn Fs, f: &str, key: &str) -> Vec<Expectation> {
    read_limited(fs, f).map(|b| version_file_expectation(f, &b, key)).unwrap_or_default()
}

fn sorted_entries(fs: &dyn Fs, dir: &str) -> Option<Vec<spectra_base::fs::DirEntry>> {
    let mut ents = fs.read_dir(Path::new(dir)).ok()?;
    ents.sort_by(|a, b| a.name.cmp(&b.name));
    Some(ents)
}

fn scan_toolchain_blocks(fs: &dyn Fs, root: &str) -> Vec<Expectation> {
    let mut files: Vec<String> =
        ["build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"].iter().map(|n| gopath::join(&[root, n])).collect();
    if let Some(ents) = sorted_entries(fs, root) {
        let mut n = 0;
        for e in ents {
            if e.file_type != FileType::Dir
                || e.name.starts_with('.')
                || matches!(e.name.as_str(), "build" | "node_modules" | "buildSrc" | "build-logic")
            {
                continue;
            }
            n += 1;
            if n > MAX_SUBDIRS {
                break;
            }
            files.push(gopath::join(&[root, &e.name, "build.gradle"]));
            files.push(gopath::join(&[root, &e.name, "build.gradle.kts"]));
        }
    }
    for d in ["buildSrc", "build-logic"] {
        let mut count = 0;
        collect_plugin_files(fs, &gopath::join(&[root, d]), 0, &mut count, &mut files);
    }
    files.iter().filter_map(|f| read_limited(fs, f).map(|b| toolchain_matches(f, &b))).flatten().collect()
}

fn collect_plugin_files(fs: &dyn Fs, dir: &str, depth: usize, count: &mut usize, out: &mut Vec<String>) {
    if depth > PLUGIN_DEPTH || *count >= MAX_PLUGINS {
        return;
    }
    let Some(ents) = sorted_entries(fs, dir) else { return };
    for e in ents {
        if *count >= MAX_PLUGINS {
            return;
        }
        let p = gopath::join(&[dir, &e.name]);
        if e.file_type == FileType::Dir {
            if e.name != "build" && !e.name.starts_with('.') {
                collect_plugin_files(fs, &p, depth + 1, count, out);
            }
            continue;
        }
        if e.name.ends_with(".gradle") || e.name.ends_with(".gradle.kts") || e.name.ends_with(".kt") {
            *count += 1;
            out.push(p);
        }
    }
}

/// Go's `toolchainMatches`: toolchain version requests in one build file.
/// `JavaVersion.VERSION_N` counts only inside a `toolchain { ... }` block.
fn toolchain_matches(file: &str, b: &[u8]) -> Vec<Expectation> {
    let mut out = Vec::new();
    let mut depth: i64 = 0;
    for (i, line) in split_lines(b).into_iter().enumerate() {
        let mut add = |n: &[u8]| {
            let dotted: Vec<u8> = n.iter().map(|c| if *c == b'_' { b'.' } else { *c }).collect();
            let m = parse_java_major(&dotted);
            if m != 0 {
                out.push(Expectation { file: file.to_string(), line: i + 1, text: lossy(line), major: m, path: String::new() });
            }
        };
        if let Some(g) = group1(lang_version_re(), line) {
            add(g);
        } else if let Some(g) = group1(jvm_toolchain_re(), line) {
            add(g);
        } else if let Some(g) = group1(java_version_re(), line)
            && depth > 0
        {
            add(g);
        }
        let mut l = line;
        if depth == 0 {
            let Some(loc) = toolchain_open_re().and_then(|re| re.find(l)) else { continue };
            depth = 1;
            l = &l[loc.end()..];
        }
        let opens = l.iter().filter(|c| **c == b'{').count() as i64;
        let closes = l.iter().filter(|c| **c == b'}').count() as i64;
        depth = (depth + opens - closes).max(0);
    }
    out
}

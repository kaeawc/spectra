//! Where a class's bytecode lives on disk: an entry in a jar, or a `.class` file under a class
//! directory (Go's `codesource.go`). Only jar central directories are read and files stat'ed;
//! the JVM is never contacted.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;
use spectra_base::clock::Clock;
use spectra_base::fs::{FileType, Fs};
use spectra_base::gojson;
use spectra_host::pressure::gopath;

use super::classpath::{LaunchClassPath, class_resource, frame_class};
use super::zip::Archive;
use crate::threadinspect::Snapshot;

/// A class's code source; paths are absolute (Go's `CodeSource`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CodeSource {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub jar: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub jar_entry: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub class_dir: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub class_file: String,
}

/// Bounds on one resolve call (Go's `CodeSourceLimits`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Distinct classes looked up.
    pub max_classes: usize,
    /// Class path entries after wildcard expansion.
    pub max_entries: usize,
    /// A jar with more entries is skipped.
    pub max_jar_entries: usize,
    /// A larger jar is skipped.
    pub max_jar_bytes: u64,
    /// Bytes of `META-INF/MANIFEST.MF` read.
    pub max_manifest: u64,
    /// Wall time for the whole call.
    pub budget: Duration,
    /// Jar indexes kept across calls.
    pub max_cached_jars: usize,
    /// Jars opened in one call.
    pub max_indexed_jars: usize,
}

/// Go's `DefaultCodeSourceLimits`: well under a second on a typical application class path.
pub const DEFAULT_LIMITS: Limits = Limits {
    max_classes: 4096,
    max_entries: 2048,
    max_jar_entries: 200_000,
    max_jar_bytes: 512 << 20,
    max_manifest: 1 << 20,
    budget: Duration::from_secs(2),
    max_cached_jars: 256,
    max_indexed_jars: 512,
};

/// Repackaged applications (Spring Boot, WAR layouts) keep their own classes under these.
const FAT_JAR_CLASS_ROOTS: &[&str] = &["BOOT-INF/classes/", "WEB-INF/classes/"];

#[derive(Clone, Debug, Default)]
struct JarIndex {
    size: u64,
    modified: Option<(i64, u32)>,
    /// Class resource (`com/x/Foo.class`) → entry name.
    entries: HashMap<String, String>,
}

/// Maps class names to jars or class directories (Go's `CodeSourceResolver`). Jar indexes are
/// cached by path, size and modification time, so a long-lived holder (the daemon, the desktop)
/// reuses them.
#[derive(Debug)]
pub struct Resolver {
    pub limits: Limits,
    cache: Mutex<HashMap<String, JarIndex>>,
}

impl Default for Resolver {
    fn default() -> Self {
        Resolver { limits: DEFAULT_LIMITS, cache: Mutex::new(HashMap::new()) }
    }
}

/// What a resolve call reads: files through `fs`, the time budget on `clock`.
#[derive(Clone, Copy)]
pub struct Seams<'a> {
    pub fs: &'a dyn Fs,
    pub clock: &'a dyn Clock,
}

impl Resolver {
    /// Go's `NewCodeSourceResolver`.
    pub fn new() -> Resolver {
        Resolver::default()
    }

    pub fn with_limits(limits: Limits) -> Resolver {
        Resolver { limits, ..Resolver::default() }
    }

    /// Go's `Resolve`: each class's code source, searching `cp` in order as the JVM does,
    /// relative entries against `cwd`. Classes not placed within the limits are left out;
    /// `None` when none were.
    pub fn resolve(&self, s: &Seams<'_>, cp: &LaunchClassPath, cwd: &str, classes: &[String]) -> Option<BTreeMap<String, CodeSource>> {
        if classes.is_empty() {
            return None;
        }
        let deadline = s.clock.now().checked_add(self.limits.budget).ok();
        let entries = self.expand(s.fs, cp, cwd);
        let mut out = BTreeMap::new();
        let mut opened = 0usize;
        for (i, class) in classes.iter().enumerate() {
            if i >= self.limits.max_classes || deadline.is_some_and(|d| s.clock.now() > d) {
                break;
            }
            if out.contains_key(class) {
                continue;
            }
            if let Some(src) = self.find(s.fs, class, &entries, &mut opened) {
                out.insert(class.clone(), src);
            }
        }
        (!out.is_empty()).then_some(out)
    }

    /// Go's `CodeSourcesForDump`: the classes the dump's frames name, in first-seen order.
    pub fn code_sources_for_dump(
        &self,
        s: &Seams<'_>,
        dump: &Snapshot,
        cp: &LaunchClassPath,
        cwd: &str,
    ) -> Option<BTreeMap<String, CodeSource>> {
        let mut seen = HashSet::new();
        let mut classes = Vec::new();
        for t in dump.threads() {
            for frame in &t.stack {
                if let Some(c) = frame_class(frame)
                    && seen.insert(c.clone())
                {
                    classes.push(c);
                }
            }
        }
        self.resolve(s, cp, cwd, &classes)
    }

    fn find(&self, fs: &dyn Fs, class: &str, entries: &[String], opened: &mut usize) -> Option<CodeSource> {
        let res = class_resource(class);
        for e in entries {
            if is_jar(e) {
                let Some(idx) = self.index(fs, e, opened) else { continue };
                if let Some(name) = idx.entries.get(&res) {
                    return Some(CodeSource { jar: e.clone(), jar_entry: name.clone(), ..CodeSource::default() });
                }
                continue;
            }
            let file = gopath::join(&[e, &res]);
            if fs.metadata(Path::new(&file)).is_ok_and(|m| m.file_type == FileType::File) {
                return Some(CodeSource { class_dir: e.clone(), class_file: file, ..CodeSource::default() });
            }
        }
        None
    }

    /// Go's `expand`: `-jar` plus its manifest `Class-Path`, wildcards listed, relative entries
    /// joined to `cwd`, duplicates dropped.
    fn expand(&self, fs: &dyn Fs, cp: &LaunchClassPath, cwd: &str) -> Vec<String> {
        let raw: Vec<String> = if !cp.jar.is_empty() {
            let jar = abs_path(&cp.jar, cwd);
            let mut v = vec![jar.clone()];
            v.extend(self.manifest_class_path(fs, &jar));
            v
        } else if !cp.explicit {
            vec![".".to_string()]
        } else {
            cp.class_path.clone()
        };
        let mut out: Vec<String> = Vec::new();
        let mut seen = HashSet::new();
        let mut add = |p: String, out: &mut Vec<String>| {
            if !p.is_empty() && out.len() < self.limits.max_entries && seen.insert(p.clone()) {
                out.push(p);
            }
        };
        for e in raw {
            let p = abs_path(&e, cwd);
            if p.is_empty() {
                continue;
            }
            if gopath::base(&p) == "*" {
                for jar in wildcard_jars(fs, &gopath::dir(&p)) {
                    add(jar, &mut out);
                }
                continue;
            }
            add(p, &mut out);
        }
        out
    }

    /// The cached or freshly built index of `jar`; `None` when it is missing, too large or past
    /// the per-call budget of opened jars.
    fn index(&self, fs: &dyn Fs, jar: &str, opened: &mut usize) -> Option<JarIndex> {
        let fi = fs.metadata(Path::new(jar)).ok()?;
        if fi.file_type != FileType::File || fi.len > self.limits.max_jar_bytes {
            return None;
        }
        let mut cache = self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(idx) = cache.get(jar)
            && idx.size == fi.len
            && idx.modified == fi.modified
        {
            return Some(idx.clone());
        }
        if *opened >= self.limits.max_indexed_jars {
            return None;
        }
        *opened += 1;
        let idx = self.build_index(fs, jar, fi.len).unwrap_or_default();
        let idx = JarIndex { size: fi.len, modified: fi.modified, ..idx };
        if cache.len() >= self.limits.max_cached_jars {
            cache.clear();
        }
        cache.insert(jar.to_string(), idx.clone());
        Some(idx)
    }

    fn build_index(&self, fs: &dyn Fs, jar: &str, size: u64) -> Result<JarIndex, String> {
        let zr = Archive::open(fs, Path::new(jar), size)?;
        if zr.entries.len() > self.limits.max_jar_entries {
            return Err("jar has too many entries".into());
        }
        let mut entries = HashMap::new();
        for e in &zr.entries {
            if !e.name.ends_with(".class") {
                continue;
            }
            let key = FAT_JAR_CLASS_ROOTS.iter().find_map(|root| e.name.strip_prefix(root)).unwrap_or(&e.name);
            entries.entry(key.to_string()).or_insert_with(|| e.name.clone());
        }
        Ok(JarIndex { entries, ..JarIndex::default() })
    }

    /// Go's `manifestClassPath`: the jar manifest's `Class-Path` entries as paths relative to the
    /// jar's directory.
    fn manifest_class_path(&self, fs: &dyn Fs, jar: &str) -> Vec<String> {
        let Ok(fi) = fs.metadata(Path::new(jar)) else { return Vec::new() };
        if fi.len > self.limits.max_jar_bytes {
            return Vec::new();
        }
        let Ok(zr) = Archive::open(fs, Path::new(jar), fi.len) else { return Vec::new() };
        let Ok(mf) = zr.read_entry("META-INF/MANIFEST.MF", self.limits.max_manifest) else { return Vec::new() };
        let value = manifest_attr(&String::from_utf8_lossy(&mf), "Class-Path");
        let dir = gopath::dir(jar);
        value.split_whitespace().filter_map(|r| manifest_ref(r, &dir)).collect()
    }
}

/// Go's `absPath`: absolute entries cleaned, relative ones joined to `cwd`; "" without a `cwd`.
fn abs_path(p: &str, cwd: &str) -> String {
    if p.starts_with('/') {
        return gopath::clean(p);
    }
    if cwd.is_empty() {
        return String::new();
    }
    gopath::join(&[cwd, p])
}

fn wildcard_jars(fs: &dyn Fs, dir: &str) -> Vec<String> {
    let Ok(entries) = fs.read_dir(Path::new(dir)) else { return Vec::new() };
    entries.iter().filter(|e| e.file_type != FileType::Dir && is_jar(&e.name)).map(|e| gopath::join(&[dir, &e.name])).collect()
}

/// Go's `filepath.Ext` of `p`, lowercased, is `.jar` or `.zip`.
fn is_jar(p: &str) -> bool {
    let base = p.rsplit('/').next().unwrap_or(p);
    let ext = base.rfind('.').map_or("", |i| &base[i..]).to_lowercase();
    ext == ".jar" || ext == ".zip"
}

/// Go's `manifestRef`: one `Class-Path` URL as a filesystem path, relative ones under `dir`.
fn manifest_ref(r: &str, dir: &str) -> Option<String> {
    let path = url_path(r)?;
    if path.is_empty() {
        return None;
    }
    if path.starts_with('/') {
        return Some(path);
    }
    Some(gopath::join(&[dir, &path]))
}

/// The path of a URL as Go's `url.Parse` reads it (`None` on a parse error or a scheme other
/// than `file`): fragment and query cut, percent-escapes decoded.
fn url_path(raw: &str) -> Option<String> {
    let raw = raw.split_once('#').map_or(raw, |(r, _)| r);
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let (scheme, rest) = split_scheme(raw)?;
    if !scheme.is_empty() && !scheme.eq_ignore_ascii_case("file") {
        return None;
    }
    let rest = rest.split_once('?').map_or(rest, |(r, _)| r);
    if !rest.starts_with('/') {
        if !scheme.is_empty() {
            return Some(String::new()); // opaque (`file:lib/x.jar`): no path
        }
        if rest.split('/').next().is_some_and(|seg| seg.contains(':')) {
            return None; // "first path segment in URL cannot contain colon"
        }
    }
    let path = match rest.strip_prefix("//") {
        Some(after) if !scheme.is_empty() || !rest.starts_with("///") => after.find('/').map_or("", |i| &after[i..]),
        _ => rest,
    };
    unescape(path)
}

/// Go's `getScheme`: a leading `[A-Za-z][A-Za-z0-9+.-]*:`; `None` for `:` first.
fn split_scheme(raw: &str) -> Option<(&str, &str)> {
    for (i, c) in raw.char_indices() {
        match c {
            'a'..='z' | 'A'..='Z' => {}
            '0'..='9' | '+' | '-' | '.' if i > 0 => {}
            ':' if i == 0 => return None,
            ':' => return Some((&raw[..i], &raw[i + 1..])),
            _ => return Some(("", raw)),
        }
    }
    Some(("", raw))
}

fn unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// Go's `manifestAttr`: one main-section attribute, its 72-byte continuation lines (a leading
/// space) joined.
fn manifest_attr(text: &str, name: &str) -> String {
    let mut value = String::new();
    let mut found = false;
    for line in text.split('\n') {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break; // the end of the main section
        }
        if let Some(cont) = line.strip_prefix(' ') {
            if found {
                value.push_str(cont);
            }
            continue;
        }
        if found {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name)
        {
            found = true;
            value.push_str(v.strip_prefix(' ').unwrap_or(v));
        }
    }
    value
}

#[cfg(test)]
mod tests;

//! Python embedded in or launched by a bundle (Go's `python_app.go` and
//! `python_app_markers.go`): packaging (py2app, PyInstaller, Briefcase, Nuitka, a custom
//! launcher), the runtime and its version, module roots, installed packages, compiled
//! extensions and risk hints.
//!
//! Every pass reads the bundle through one [`Scan`]: each walk root is walked once and each file
//! is opened at most once (marker hits and version files are memoized by path), as in Go.

use crate::gostrings::go_to_lower;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use spectra_base::fs::{FileType, Fs};

use super::walk::{self, Entry, Flow, Visit};
use super::{Detector, PythonApp, PythonNativeExtension, PythonPackage, gopath, markers};
use crate::codesignout::go_space;

/// What the scan runs: `otool -L` on a compiled extension, `None` when it failed.
pub trait PythonCommands {
    fn otool_l(&self, path: &str) -> Option<Vec<String>>;
}

impl PythonCommands for Detector<'_> {
    fn otool_l(&self, path: &str) -> Option<Vec<String>> {
        self.output("otool", &["-L", path]).map(|out| python_otool_libraries(&out))
    }
}

/// Go's `pythonAppScanner.otoolL` parse: every line after the first, trimmed, first field.
fn python_otool_libraries(out: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(out)
        .split('\n')
        .skip(1)
        .map(|l| l.trim_matches(go_space))
        .filter(|l| !l.is_empty())
        .filter_map(|l| l.split_ascii_whitespace().next())
        .map(str::to_string)
        .collect()
}

impl Detector<'_> {
    pub(crate) fn scan_python_app(&self, app_path: &str) -> Option<PythonApp> {
        scan(self.fs(), self, app_path)
    }
}

/// One `WalkDir` callback, including the error ones (Go's `pythonWalkEntry`).
#[derive(Clone, Debug)]
struct Raw {
    path: String,
    entry: Option<Entry>,
    err: bool,
}

/// What one launcher or extension file holds (Go's `pythonFileMarkers`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileMarkers {
    /// Mentions python, Python.framework or libpython.
    pub launcher_python: bool,
    /// Sets PYTHONPATH, PYTHONUSERBASE, DYLD_LIBRARY_PATH or DYLD_INSERT_LIBRARIES.
    pub env_sensitive: bool,
    /// Lowercased, contains "nuitka".
    pub nuitka: bool,
    /// The first external interpreter path.
    pub interpreter: String,
}

struct Scan<'a> {
    fs: &'a dyn Fs,
    cmds: &'a dyn PythonCommands,
    contents: String,
    macos: String,
    walks: HashMap<String, Vec<Raw>>,
    markers: HashMap<String, FileMarkers>,
    versions: HashMap<String, String>,
}

/// Scans the bundle at `app_path`; `None` when nothing Python-shaped is there.
pub fn scan(fs: &dyn Fs, cmds: &dyn PythonCommands, app_path: &str) -> Option<PythonApp> {
    let contents = gopath::join(&[app_path, "Contents"]);
    let macos = gopath::join(&[&contents, "MacOS"]);
    let mut s = Scan { fs, cmds, contents, macos, walks: HashMap::new(), markers: HashMap::new(), versions: HashMap::new() };
    let resources = gopath::join(&[&s.contents.clone(), "Resources"]);
    let mut app = PythonApp { packaging: s.detect_packaging(&resources), ..PythonApp::default() };
    (app.runtime_source, app.runtime_path) = s.resolve_runtime(app_path);
    app.version = s.detect_version(app_path, &app.runtime_path);
    app.module_roots = s.module_roots(app_path);
    (app.packages, app.native_extensions) = s.packages_and_extensions(app_path);
    app.risk_hints = s.risk_hints(app_path, &app);
    let empty = app.packaging == "unknown"
        && app.runtime_path.is_empty()
        && app.module_roots.is_empty()
        && app.packages.is_empty()
        && app.native_extensions.is_empty();
    if empty { None } else { Some(app) }
}

/// The entries of `root` in `entries`: the contiguous pre-order block under it.
fn subtree(all: &[Raw], root: &str) -> Vec<Raw> {
    let prefix = format!("{root}/");
    let in_root = |e: &Raw| e.path == root || e.path.starts_with(&prefix);
    let Some(start) = all.iter().position(in_root) else { return Vec::new() };
    let end = all[start..].iter().position(|e| !in_root(e)).map_or(all.len(), |n| start + n);
    all[start..end].to_vec()
}

/// The entries up to (not including) the first error, which would have ended a per-root walk.
fn truncate_at_error(entries: Vec<Raw>) -> Vec<(String, Entry)> {
    entries.into_iter().take_while(|e| !e.err).filter_map(|e| e.entry.map(|d| (e.path, d))).collect()
}

impl Scan<'_> {
    /// Every `WalkDir` callback under `root`, memoized.
    fn walk(&mut self, root: &str) -> Vec<Raw> {
        if let Some(w) = self.walks.get(root) {
            return w.clone();
        }
        let mut w = Vec::new();
        walk::walk_dir(self.fs, root, &mut |v: Visit<'_>| {
            w.push(Raw { path: v.path.to_string(), entry: v.entry.cloned(), err: v.err.is_some() });
            Flow::Continue
        });
        self.walks.insert(root.to_string(), w.clone());
        w
    }

    /// What `WalkDir(root)` would visit before its first error. Inside `Contents`, the
    /// `Contents` walk's block for `root` stands in for walking `root` again.
    fn entries(&mut self, root: &str) -> Vec<(String, Entry)> {
        if root != self.contents {
            let contents = self.contents.clone();
            let all = self.walk(&contents);
            let first_ok = all.first().is_some_and(|e| !e.err && e.entry.as_ref().is_some_and(Entry::is_dir));
            let listed = all.len() < 2 || !all[1].err || all[1].path != contents;
            if first_ok && listed {
                return truncate_at_error(subtree(&all, root));
            }
        }
        let w = self.walk(root);
        truncate_at_error(w)
    }

    fn exists(&self, path: &str) -> bool {
        self.fs.metadata(Path::new(path)).is_ok()
    }

    fn detect_packaging(&mut self, resources: &str) -> String {
        let at = |s: &Self, name: &str| s.exists(&gopath::join(&[resources, name]));
        let contents = self.contents.clone();
        if at(self, "__boot__.py") || at(self, "python-libraries.zip") {
            "py2app"
        } else if at(self, "base_library.zip") || at(self, "lib-dynload") || !self.first_matching_file(resources, "PYZ-*").is_empty() {
            "pyinstaller"
        } else if at(self, "app_packages") && at(self, "app") {
            "briefcase"
        } else if self.has_nuitka_marker(&contents) {
            "nuitka"
        } else if self.any_launcher(|m| m.launcher_python) {
            "custom"
        } else {
            "unknown"
        }
        .into()
    }

    fn resolve_runtime(&mut self, app_path: &str) -> (String, String) {
        let candidates = [
            ("bundled-framework", gopath::join(&[app_path, "Contents", "Frameworks", "Python.framework"])),
            ("bundled-executable", gopath::join(&[app_path, "Contents", "Resources", "python", "bin", "python3"])),
            ("bundled-executable", gopath::join(&[app_path, "Contents", "MacOS", "python3"])),
            ("bundled-executable", gopath::join(&[app_path, "Contents", "MacOS", "python"])),
        ];
        for (source, path) in candidates {
            if self.exists(&path) {
                return (source.into(), rel_to_app(app_path, &path));
            }
        }
        let p = self.first_matching_file(&gopath::join(&[app_path, "Contents", "Frameworks"]), "libpython*.dylib");
        if !p.is_empty() {
            return ("bundled-dylib".into(), rel_to_app(app_path, &p));
        }
        let p = self.external_interpreter_from_launchers();
        if !p.is_empty() {
            return (runtime_source_for_path(&p).into(), p);
        }
        ("unknown".into(), String::new())
    }

    fn detect_version(&mut self, app_path: &str, runtime_path: &str) -> String {
        if runtime_path.is_empty() || gopath::is_abs(runtime_path) {
            return self.version_from_layout();
        }
        let abs = gopath::join(&[app_path, runtime_path]);
        for path in [
            gopath::join(&[&abs, "Resources", "Info.plist"]),
            gopath::join(&[&abs, "Versions", "Current", "Resources", "Info.plist"]),
            gopath::join(&[&gopath::dir(&gopath::dir(&abs)), "pyvenv.cfg"]),
        ] {
            let v = self.version_from_file(&path);
            if !v.is_empty() {
                return v;
            }
        }
        self.version_from_layout()
    }

    fn module_roots(&self, app_path: &str) -> Vec<String> {
        let mut roots: Vec<String> = [
            gopath::join(&[app_path, "Contents", "Resources", "app"]),
            gopath::join(&[app_path, "Contents", "Resources", "app_packages"]),
            gopath::join(&[app_path, "Contents", "Resources", "lib", "python"]),
            gopath::join(&[app_path, "Contents", "Resources", "python"]),
        ]
        .iter()
        .filter(|p| self.exists(p))
        .map(|p| rel_to_app(app_path, p))
        .collect();
        if self.exists(&gopath::join(&[app_path, "Contents", "Resources", "site.py"])) {
            roots.push("Contents/Resources".into());
        }
        dedupe(roots)
    }

    /// Installed packages (`*.dist-info/METADATA`, `*.egg-info/PKG-INFO`) and compiled `.so`
    /// extensions from the `Contents` walk.
    fn packages_and_extensions(&mut self, app_path: &str) -> (Vec<PythonPackage>, Vec<PythonNativeExtension>) {
        let mut packages = Vec::new();
        let mut exts = Vec::new();
        let contents = self.contents.clone();
        for (path, e) in self.entries(&contents) {
            if e.is_dir() {
                continue;
            }
            if e.name == "METADATA" || e.name == "PKG-INFO" {
                let parent = gopath::base(&gopath::dir(&path));
                if !parent.ends_with(".dist-info") && !parent.ends_with(".egg-info") {
                    continue;
                }
                if let Ok(data) = self.fs.read(Path::new(&path)) {
                    let mut pkg = parse_package_metadata(&data);
                    if !pkg.name.is_empty() {
                        pkg.path = rel_to_app(app_path, &path);
                        packages.push(pkg);
                    }
                }
            } else if e.name.ends_with(".so") {
                let mut ext =
                    PythonNativeExtension { name: e.name.clone(), path: rel_to_app(app_path, &path), ..PythonNativeExtension::default() };
                if let Some(libs) = self.cmds.otool_l(&path) {
                    ext.hints = native_extension_hints(&libs);
                    ext.risk_hints = native_extension_risk_hints(&libs, &e.name);
                    ext.linked_libs = libs;
                }
                exts.push(ext);
            }
        }
        packages.sort_by(
            |a: &PythonPackage, b: &PythonPackage| {
                if a.name == b.name { a.path.cmp(&b.path) } else { go_to_lower(&a.name).cmp(&go_to_lower(&b.name)) }
            },
        );
        exts.sort_by(|a, b| a.path.cmp(&b.path));
        (packages, exts)
    }

    fn risk_hints(&mut self, app_path: &str, app: &PythonApp) -> Vec<String> {
        let mut hints = Vec::new();
        if gopath::is_abs(&app.runtime_path) {
            hints.push("external interpreter path".to_string());
        }
        for root in &app.module_roots {
            if root.contains("../") {
                hints.push("module root outside app bundle".into());
                continue;
            }
            let abs = gopath::join(&[app_path, root]);
            if self.fs.metadata(Path::new(&abs)).is_ok_and(|i| i.mode & 0o022 != 0) {
                hints.push(format!("writable module root: {root}"));
            }
        }
        if self.any_launcher(|m| m.env_sensitive) {
            hints.push("environment-sensitive launcher".into());
        }
        dedupe(hints)
    }

    /// The first non-directory under `root` whose name matches `pattern` (a `*` glob), or "".
    fn first_matching_file(&mut self, root: &str, pattern: &str) -> String {
        self.entries(root).into_iter().find(|(_, e)| !e.is_dir() && glob_match(pattern, &e.name)).map(|(p, _)| p).unwrap_or_default()
    }

    fn has_nuitka_marker(&mut self, root: &str) -> bool {
        for (path, e) in self.entries(root) {
            if e.is_dir() {
                continue;
            }
            let name = go_to_lower(&e.name);
            if name.contains("nuitka") || (name.ends_with(".so") && self.file_markers(&path, &e).nuitka) {
                return true;
            }
        }
        false
    }

    fn any_launcher(&mut self, hit: impl Fn(&FileMarkers) -> bool) -> bool {
        let macos = self.macos.clone();
        for (path, e) in self.entries(&macos) {
            if !e.is_dir() && hit(&self.file_markers(&path, &e)) {
                return true;
            }
        }
        false
    }

    fn external_interpreter_from_launchers(&mut self) -> String {
        let macos = self.macos.clone();
        for (path, e) in self.entries(&macos) {
            if e.is_dir() {
                continue;
            }
            let p = self.file_markers(&path, &e).interpreter;
            if !p.is_empty() {
                return p;
            }
        }
        String::new()
    }

    fn version_from_layout(&mut self) -> String {
        let contents = self.contents.clone();
        for (path, e) in self.entries(&contents) {
            if let Some(v) = layout_version(&e.name) {
                return v;
            }
            if e.name == "pyvenv.cfg" {
                let v = self.version_from_file(&path);
                if !v.is_empty() {
                    return v;
                }
            }
        }
        String::new()
    }

    fn version_from_file(&mut self, path: &str) -> String {
        if let Some(v) = self.versions.get(path) {
            return v.clone();
        }
        let v = self.fs.read(Path::new(path)).map(|d| version_file(&d)).unwrap_or_default();
        self.versions.insert(path.to_string(), v.clone());
        v
    }

    fn file_markers(&mut self, path: &str, e: &Entry) -> FileMarkers {
        if let Some(m) = self.markers.get(path) {
            return m.clone();
        }
        let m = self.scan_file_markers(path, e);
        self.markers.insert(path.to_string(), m.clone());
        m
    }

    fn scan_file_markers(&self, path: &str, e: &Entry) -> FileMarkers {
        let launcher = path == self.macos || path.starts_with(&format!("{}/", self.macos));
        let so = go_to_lower(&e.name).ends_with(".so");
        if !launcher && !so {
            return FileMarkers::default();
        }
        if e.file_type == FileType::File && self.fs.symlink_metadata(Path::new(path)).is_ok_and(|i| i.len < MIN_MARKER_LEN) {
            return FileMarkers::default();
        }
        search_markers(self.fs, path, launcher, so).unwrap_or_default()
    }
}

/// The shortest marker any pass looks for ("python", "nuitka"); smaller regular files are not
/// opened.
const MIN_MARKER_LEN: u64 = 6;
const SCAN_CHUNK: usize = 64 << 10;
/// `len("DYLD_INSERT_LIBRARIES=") - 1`, the longest needle; it also covers the 9-byte raw forms
/// of "nuitka" that lower to it.
const CHUNK_OVERLAP: usize = 21;

const LAUNCHER_NEEDLES: [&[u8]; 3] = [b"python", b"Python.framework", b"libpython"];
const ENV_NEEDLES: [&[u8]; 4] = [b"PYTHONPATH=", b"PYTHONUSERBASE=", b"DYLD_LIBRARY_PATH=", b"DYLD_INSERT_LIBRARIES="];

/// Go's `bytes.ToLower(win)` as far as finding "nuitka" is concerned: ASCII lowered, and the two
/// non-ASCII runes that lower into ASCII (U+0130 to 'i', U+212A KELVIN SIGN to 'k').
fn lower_for_nuitka(win: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(win.len());
    let mut i = 0;
    while i < win.len() {
        if win[i..].starts_with("\u{130}".as_bytes()) {
            out.push(b'i');
            i += 2;
        } else if win[i..].starts_with("\u{212a}".as_bytes()) {
            out.push(b'k');
            i += 3;
        } else {
            out.push(win[i].to_ascii_lowercase());
            i += 1;
        }
    }
    out
}

/// Streams one file for the launcher and extension markers.
fn search_markers(fs: &dyn Fs, path: &str, launcher: bool, so: bool) -> Option<FileMarkers> {
    search_markers_chunked(fs, path, launcher, so, SCAN_CHUNK)
}

fn search_markers_chunked(fs: &dyn Fs, path: &str, launcher: bool, so: bool, chunk: usize) -> Option<FileMarkers> {
    let mut m = FileMarkers::default();
    let mut interp = Interpreter::default();
    let mut carry: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; chunk];
    let mut offset = 0u64;
    loop {
        let n = fs.read_at(Path::new(path), offset, &mut buf).ok()?;
        let chunk = &buf[..n];
        let mut region = std::mem::take(&mut carry);
        region.extend_from_slice(chunk);
        if so && !m.nuitka {
            m.nuitka = markers::contains(&lower_for_nuitka(&region), b"nuitka");
        }
        if launcher {
            m.launcher_python |= LAUNCHER_NEEDLES.iter().any(|nd| markers::contains(&region, nd));
            m.env_sensitive |= ENV_NEEDLES.iter().any(|nd| markers::contains(&region, nd));
            if interp.found.is_none() {
                interp.feed(chunk, offset, n == 0);
            }
        }
        if n == 0 {
            break;
        }
        offset += n as u64;
        carry = region[region.len().saturating_sub(CHUNK_OVERLAP)..].to_vec();
    }
    if let Some((start, end)) = interp.found {
        let mut out = vec![0u8; usize::try_from(end - start).ok()?];
        let got = fs.read_at(Path::new(path), start, &mut out).ok()?;
        out.truncate(got);
        m.interpreter = String::from_utf8_lossy(&out).into_owned();
    }
    Some(m)
}

/// The bytes no `externalPythonInterpreterRE` match can span (`[[:space:]"']`).
fn token_delim(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r' | b'"' | b'\'')
}

const PREFIXES: [&[u8]; 3] = [b"/usr/", b"/opt/homebrew/", b"/Users/"];

/// The first match of `(/(?:opt/homebrew|usr/local|usr|Users/[^[:space:]"']+)/[^[:space:]"']*python[0-9.]*)`,
/// found one byte at a time. A match lies inside one token (a run without delimiters) and starts
/// at the token's first interpreter prefix; it ends after the token's last "python" (and the
/// digits and dots that follow) if that "python" starts past the prefix's last required slash.
#[derive(Default)]
struct Interpreter {
    /// The current token's last bytes, enough to recognise a prefix or "python".
    recent: Vec<u8>,
    cand: Option<u64>,
    users: bool,
    threshold: Option<u64>,
    last_py: Option<u64>,
    digit_end: u64,
    digits_open: bool,
    found: Option<(u64, u64)>,
}

impl Interpreter {
    fn feed(&mut self, chunk: &[u8], offset: u64, eof: bool) {
        for (i, &c) in chunk.iter().enumerate() {
            let at = offset + i as u64;
            if token_delim(c) {
                self.end_token();
            } else {
                self.byte(c, at);
            }
            if self.found.is_some() {
                return;
            }
        }
        if eof {
            self.end_token();
        }
    }

    fn byte(&mut self, c: u8, at: u64) {
        if self.digits_open {
            if at == self.digit_end && (c.is_ascii_digit() || c == b'.') {
                self.digit_end += 1;
            } else {
                self.digits_open = false;
            }
        }
        self.recent.push(c);
        if self.recent.len() > 14 {
            self.recent.remove(0);
        }
        match self.cand {
            None => {
                if let Some(p) = PREFIXES.iter().find(|p| self.recent.ends_with(p)) {
                    let start = at + 1 - p.len() as u64;
                    self.cand = Some(start);
                    self.users = p.starts_with(b"/U");
                    self.threshold = (!self.users).then_some(at + 1);
                }
            }
            Some(cand) => {
                if self.users && self.threshold.is_none() && c == b'/' && at >= cand + 8 {
                    self.threshold = Some(at + 1);
                }
            }
        }
        if let Some(cand) = self.cand
            && self.recent.ends_with(b"python")
            && at >= cand + 5
        {
            self.last_py = Some(at - 5);
            self.digit_end = at + 1;
            self.digits_open = true;
        }
    }

    fn end_token(&mut self) {
        if let (Some(cand), Some(th), Some(py)) = (self.cand, self.threshold, self.last_py)
            && py >= th
        {
            self.found = Some((cand, self.digit_end));
        }
        *self = Interpreter { found: self.found, ..Interpreter::default() };
    }
}

/// The external interpreter in `data` (Go's regexp over the whole file), for tests.
#[cfg(test)]
pub fn interpreter_in(data: &[u8]) -> String {
    let mut interp = Interpreter::default();
    interp.feed(data, 0, true);
    interp.found.map(|(s, e)| String::from_utf8_lossy(&data[s as usize..e as usize]).into_owned()).unwrap_or_default()
}

/// `python([0-9]+\.[0-9]+)` in a file name.
fn layout_version(name: &str) -> Option<String> {
    let b = name.as_bytes();
    let mut from = 0;
    while let Some(i) = markers::find(&b[from..], b"python") {
        let start = from + i + 6;
        if let Some(end) = dotted(b, start, false) {
            return Some(name[start..end].to_string());
        }
        from += i + 1;
    }
    None
}

/// The end of `[0-9]+\.[0-9]+` (with `(?:\.[0-9]+)?` when `third`) starting exactly at `start`.
fn dotted(b: &[u8], start: usize, third: bool) -> Option<usize> {
    let digits = |from: usize| b.get(from..).map_or(0, |s| s.iter().take_while(|c| c.is_ascii_digit()).count());
    let major = digits(start);
    if major == 0 || b.get(start + major) != Some(&b'.') {
        return None;
    }
    let minor = digits(start + major + 1);
    if minor == 0 {
        return None;
    }
    let mut end = start + major + 1 + minor;
    if third && b.get(end) == Some(&b'.') {
        let patch = digits(end + 1);
        if patch > 0 {
            end += 1 + patch;
        }
    }
    Some(end)
}

/// A version file's `version = ...` or `CFBundleShortVersionString = ...` value, else its first
/// dotted version number.
fn version_file(data: &[u8]) -> String {
    let text = String::from_utf8_lossy(data);
    for line in text.split('\n') {
        let line = line.trim_matches(go_space);
        let lower = go_to_lower(line);
        if (lower.starts_with("version") || lower.starts_with("cfbundleshortversionstring"))
            && let Some(idx) = line.find('=')
        {
            return line[idx + 1..].trim_matches(go_space).trim_matches(['"', '\'']).to_string();
        }
    }
    let b = text.as_bytes();
    (0..b.len()).find_map(|p| dotted(b, p, true).map(|end| text[p..end].to_string())).unwrap_or_default()
}

/// `Name:` and `Version:` from package metadata.
fn parse_package_metadata(data: &[u8]) -> PythonPackage {
    let mut pkg = PythonPackage::default();
    for line in String::from_utf8_lossy(data).split('\n') {
        let line = line.trim_matches(go_space);
        if let Some(v) = line.strip_prefix("Name:") {
            pkg.name = v.trim_matches(go_space).to_string();
        } else if let Some(v) = line.strip_prefix("Version:") {
            pkg.version = v.trim_matches(go_space).to_string();
        }
    }
    pkg
}

/// Where an external interpreter comes from.
pub fn runtime_source_for_path(path: &str) -> &'static str {
    if path.starts_with("/usr/bin/") {
        "system"
    } else if path.starts_with("/opt/homebrew/") || path.starts_with("/usr/local/") {
        "brew"
    } else if path.contains("/.pyenv/") {
        "pyenv"
    } else if path.contains("/.local/share/uv/") {
        "uv"
    } else if path.contains("/.local/share/mise/") {
        "mise"
    } else if path.contains("/.asdf/") {
        "asdf"
    } else {
        "unknown"
    }
}

fn native_extension_hints(libs: &[String]) -> Vec<String> {
    let mut hints = Vec::new();
    for lib in libs {
        for fw in ["AVFoundation", "CoreAudio", "CoreBluetooth", "CoreLocation", "Metal", "Quartz", "ScreenCaptureKit", "Security"] {
            if lib.contains(&format!("/{fw}.framework/")) {
                hints.push(format!("uses {fw}"));
            }
        }
        for (needle, hint) in [("libswift", "links Swift runtime"), ("libc++", "links libc++"), ("libpython", "links CPython runtime")] {
            if lib.contains(needle) {
                hints.push(hint.to_string());
            }
        }
    }
    dedupe(hints)
}

fn native_extension_risk_hints(libs: &[String], name: &str) -> Vec<String> {
    let mut hints = Vec::new();
    let lower = go_to_lower(name);
    if lower.contains("keychain") || lower.contains("security") {
        hints.push("credential or security API access".to_string());
    }
    for lib in libs {
        let hint = if lib.contains("/ScreenCaptureKit.framework/") {
            "screen capture capability"
        } else if lib.contains("/CoreLocation.framework/") {
            "location capability"
        } else if lib.contains("/CoreBluetooth.framework/") {
            "Bluetooth device access"
        } else if lib.contains("/Security.framework/") {
            "credential or security API access"
        } else {
            continue;
        };
        hints.push(hint.to_string());
    }
    dedupe(hints)
}

/// `path` relative to the app, slash-separated.
fn rel_to_app(app_path: &str, path: &str) -> String {
    gopath::rel(app_path, path).unwrap_or_else(|| path.to_string())
}

/// Non-empty, unique, sorted (Go's `dedupePythonStrings`).
fn dedupe(values: Vec<String>) -> Vec<String> {
    values.into_iter().filter(|v| !v.is_empty()).collect::<BTreeSet<_>>().into_iter().collect()
}

/// `filepath.Match` for the `*` patterns the scan uses (`PYZ-*`, `libpython*.dylib`).
fn glob_match(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((pre, post)) => name.len() >= pre.len() + post.len() && name.starts_with(pre) && name.ends_with(post) && !name.contains('/'),
    }
}

#[cfg(test)]
mod tests;

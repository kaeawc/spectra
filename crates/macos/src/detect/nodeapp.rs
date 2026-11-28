//! Electron payloads (Go's `nodeAppInspector`): native add-ons under `app.asar.unpacked` and
//! `app`, embedded npm packages and frameworks, and URL hosts in the binary and `app.asar`.

use crate::gostrings::go_to_lower;
use std::collections::{BTreeSet, HashSet};
use std::path::Path;

use spectra_base::fs::FileType;

use super::walk::{self, Flow, Visit};
use super::{Dependencies, Detector, NativeModule, gopath, markers};

/// What an npm package declares about the native add-ons it ships.
const CAPABILITY_HINTS: &[(&str, &str)] = &[
    ("@serialport/bindings-cpp", "uses serial devices"),
    ("better-sqlite3", "uses local SQLite native binding"),
    ("fsevents", "watches filesystem events"),
    ("iohook", "can observe global input events"),
    ("keytar", "uses macOS Keychain"),
    ("node-hid", "uses HID devices"),
    ("node-keytar", "uses macOS Keychain"),
    ("node-mac-notifier", "uses Notification Center"),
    ("node-pty", "uses pseudoterminals"),
    ("robotjs", "can synthesize keyboard/mouse input"),
    ("sqlite3", "uses local SQLite native binding"),
    ("uiohook-napi", "can observe global input events"),
    ("usb", "uses USB devices"),
];

/// Security-sensitive capabilities worth a review.
const RISK_HINTS: &[(&str, &str)] = &[
    ("@serialport/bindings-cpp", "external device access"),
    ("fsevents", "filesystem activity monitoring"),
    ("iohook", "global input monitoring"),
    ("keytar", "credential store access"),
    ("node-hid", "external device access"),
    ("node-keytar", "credential store access"),
    ("node-mac-permissions", "privacy permission probing"),
    ("node-pty", "shell or terminal process control"),
    ("robotjs", "synthetic input control"),
    ("uiohook-napi", "global input monitoring"),
    ("usb", "external device access"),
];

fn hints_for(table: &[(&str, &str)], package: &str) -> Vec<String> {
    let key = go_to_lower(package);
    table.iter().filter(|(p, _)| *p == key).map(|(_, h)| h.to_string()).collect()
}

/// What a native module's language detection reads (Go's `nodeAppCommands` plus the file
/// reads), so it can be tested without a bundle.
pub trait NodeSources {
    fn otool_l(&self, path: &str) -> Vec<String>;
    fn read(&self, path: &str) -> Option<Vec<u8>>;
    fn exists(&self, path: &str) -> bool;
    fn rust_hits(&self, path: &str) -> i64;
}

impl NodeSources for Detector<'_> {
    fn otool_l(&self, path: &str) -> Vec<String> {
        Detector::otool_l(self, path)
    }

    fn read(&self, path: &str) -> Option<Vec<u8>> {
        self.fs().read(Path::new(path)).ok()
    }

    fn exists(&self, path: &str) -> bool {
        Detector::exists(self, path)
    }

    fn rust_hits(&self, path: &str) -> i64 {
        markers::scan_binary_markers(self.fs(), path).rust_hits
    }
}

impl Detector<'_> {
    /// `Contents/Resources/app.asar.unpacked` and `Contents/Resources/app`, where they are
    /// directories.
    pub(crate) fn native_module_roots(&self, app_path: &str) -> Vec<String> {
        let resources = gopath::join(&[app_path, "Contents", "Resources"]);
        [gopath::join(&[&resources, "app.asar.unpacked"]), gopath::join(&[&resources, "app"])]
            .into_iter()
            .filter(|r| self.is_dir(r))
            .collect()
    }

    /// Every `*.node` add-on under the payload roots (debug-symbol bundles skipped), classified
    /// by language and sorted by path.
    pub(crate) fn scan_native_modules(&self, app_path: &str) -> Vec<NativeModule> {
        let mut found: Vec<(String, String)> = Vec::new();
        let mut seen = HashSet::new();
        for root in self.native_module_roots(app_path) {
            walk::walk_dir(self.fs(), &root, &mut |v: Visit<'_>| {
                let Some(e) = v.entry else { return Flow::Continue };
                if e.is_dir() || v.path.contains(".dSYM/") || !e.name.ends_with(".node") {
                    return Flow::Continue;
                }
                let rel = gopath::rel(app_path, v.path).unwrap_or_default();
                if seen.insert(rel.clone()) {
                    found.push((v.path.to_string(), rel));
                }
                Flow::Continue
            });
        }
        let mut mods: Vec<NativeModule> = found.iter().map(|(abs, rel)| classify_native_module(self, abs, rel)).collect();
        mods.sort_by(|a, b| a.path.cmp(&b.path));
        mods
    }

    /// Third-party frameworks (not Electron's own), npm packages and the `.jar` count; `None`
    /// when there are none (Go's `scanDependencies`).
    pub(crate) fn scan_dependencies(&self, app_path: &str, jars: i64) -> Option<Dependencies> {
        let mut d = Dependencies { java_jars: jars, ..Dependencies::default() };
        let frameworks = gopath::join(&[app_path, "Contents", "Frameworks"]);
        if let Ok(entries) = self.fs().read_dir(Path::new(&frameworks)) {
            d.third_party_frameworks = entries
                .iter()
                .filter_map(|e| e.name.strip_suffix(".framework"))
                .filter(|base| *base != "Electron Framework")
                .map(str::to_string)
                .collect();
            d.third_party_frameworks.sort();
        }
        d.npm_packages = self.npm_packages(app_path);
        if d.third_party_frameworks.is_empty() && d.npm_packages.is_empty() && d.java_jars == 0 {
            return None;
        }
        Some(d)
    }

    /// The package directories under each payload root's `node_modules`, scoped packages as
    /// `@scope/pkg`, unique and sorted.
    fn npm_packages(&self, app_path: &str) -> Vec<String> {
        let mut packages = BTreeSet::new();
        for root in self.native_module_roots(app_path) {
            let nm = gopath::join(&[&root, "node_modules"]);
            let Ok(entries) = self.fs().read_dir(Path::new(&nm)) else { continue };
            for e in entries.iter().filter(|e| e.file_type == FileType::Dir) {
                if !e.name.starts_with('@') {
                    packages.insert(e.name.clone());
                    continue;
                }
                if let Ok(subs) = self.fs().read_dir(Path::new(&gopath::join(&[&nm, &e.name]))) {
                    packages.extend(subs.iter().filter(|s| s.file_type == FileType::Dir).map(|s| format!("{}/{}", e.name, s.name)));
                }
            }
        }
        packages.into_iter().collect()
    }

    /// Hosts of URL literals in the main executable and `app.asar`, without schema hosts.
    pub(crate) fn scan_network_endpoints(&self, app_path: &str, exe: &str) -> Vec<String> {
        let mut hosts = BTreeSet::new();
        if !exe.is_empty() {
            markers::add_url_hosts(self.fs(), exe, &mut hosts);
        }
        let asar = gopath::join(&[app_path, "Contents", "Resources", "app.asar"]);
        if self.exists(&asar) {
            markers::add_url_hosts(self.fs(), &asar, &mut hosts);
        }
        markers::without_junk(hosts)
    }
}

/// Infers a native module's language: Cargo target paths in the link map mean Rust, Swift
/// libraries or a Swift-named sidecar mean Swift, then 50+ Rust panic strings in the module or
/// its sidecars mean Rust; anything else is a C/C++ N-API binding.
pub fn classify_native_module(src: &dyn NodeSources, abs_path: &str, rel_path: &str) -> NativeModule {
    let mut m = NativeModule { name: gopath::base(abs_path), path: rel_path.into(), language: "C++".into(), ..NativeModule::default() };
    read_native_module_package(src, abs_path, &mut m);
    if !m.package_name.is_empty() {
        m.hints.extend(hints_for(CAPABILITY_HINTS, &m.package_name));
        m.risk_hints.extend(hints_for(RISK_HINTS, &m.package_name));
    }
    let libs = src.otool_l(abs_path);
    let joined = libs.join("\n");
    // @rpath references to sibling dylibs (the real implementation, e.g. libClaudeSwift.dylib).
    let sidecars: Vec<String> = libs
        .iter()
        .filter_map(|lib| lib.strip_prefix("@rpath/"))
        .map(|rest| gopath::join(&[&gopath::dir(abs_path), rest]))
        .filter(|sib| src.exists(sib))
        .collect();
    for s in &sidecars {
        m.hints.push(format!("rpath sibling: {}", gopath::base(s)));
    }
    if joined.contains("/target/") && (joined.contains("-apple-darwin/release/") || joined.contains("-apple-darwin/debug/")) {
        m.language = "Rust".into();
        m.hints.push("cargo target path in link map".into());
        return m;
    }
    let swift = joined.contains("/libswift")
        || joined.contains("/Swift.framework/")
        || sidecars.iter().any(|s| go_to_lower(&gopath::base(s)).contains("swift"));
    if swift {
        m.language = "Swift".into();
        m.hints.push("links Swift runtime / Swift sidecar dylib".into());
        for fw in ["ScreenCaptureKit", "AVFAudio", "Combine", "Metal", "AppKit"] {
            if joined.contains(&format!("/{fw}.framework/")) {
                m.hints.push(format!("uses {fw}"));
            }
        }
        return m;
    }
    let rust: i64 = src.rust_hits(abs_path) + sidecars.iter().map(|s| src.rust_hits(s)).sum::<i64>();
    if rust >= 50 {
        m.language = "Rust".into();
        m.hints.push(format!("{rust} Rust panic-site strings"));
        return m;
    }
    if joined.contains("libc++") {
        m.hints.push("links libc++".into());
    }
    m
}

/// The `package.json` of the npm package holding the module: its name and version.
fn read_native_module_package(src: &dyn NodeSources, abs_path: &str, m: &mut NativeModule) {
    let root = native_module_package_root(abs_path);
    if root.is_empty() {
        return;
    }
    let Some(data) = src.read(&gopath::join(&[&root, "package.json"])) else { return };
    let Some((name, version)) = package_name_version(&data) else { return };
    m.package_name = name;
    m.package_version = version;
}

/// `encoding/json` into `struct{Name, Version string}`: keys match case-insensitively, `null`
/// leaves a field empty, and any other non-string value fails the whole decode.
fn package_name_version(data: &[u8]) -> Option<(String, String)> {
    let serde_json::Value::Object(obj) = serde_json::from_slice(data).ok()? else { return None };
    let field = |want: &str| -> Option<String> {
        let mut out = String::new();
        for (k, v) in &obj {
            if !k.eq_ignore_ascii_case(want) {
                continue;
            }
            match v {
                serde_json::Value::String(s) => out = s.clone(),
                serde_json::Value::Null => {}
                _ => return None,
            }
        }
        Some(out)
    };
    Some((field("name")?, field("version")?))
}

/// The npm package directory above `abs_path`: the last `node_modules/<pkg>` (or
/// `node_modules/@scope/pkg`) on the path, or "".
pub fn native_module_package_root(abs_path: &str) -> String {
    let cleaned = gopath::clean(abs_path);
    let parts: Vec<&str> = cleaned.split('/').collect();
    for i in (0..parts.len()).rev() {
        if parts[i] != "node_modules" || i + 1 >= parts.len() {
            continue;
        }
        let mut end = i + 2;
        if parts[i + 1].starts_with('@') {
            if i + 2 >= parts.len() {
                return String::new();
            }
            end = i + 3;
        }
        let root = gopath::join(&parts[..end]);
        if gopath::is_abs(abs_path) && !gopath::is_abs(&root) {
            return format!("/{root}");
        }
        return root;
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[derive(Default)]
    struct Fake {
        libs: HashMap<String, Vec<String>>,
        files: HashMap<String, Vec<u8>>,
    }

    impl NodeSources for Fake {
        fn otool_l(&self, path: &str) -> Vec<String> {
            self.libs.get(path).cloned().unwrap_or_default()
        }
        fn read(&self, path: &str) -> Option<Vec<u8>> {
            self.files.get(path).cloned()
        }
        fn exists(&self, path: &str) -> bool {
            self.files.contains_key(path)
        }
        fn rust_hits(&self, path: &str) -> i64 {
            self.files.get(path).map_or(0, |b| markers::count(b, b"core::panicking"))
        }
    }

    // Go: TestNodeAppInspectorNativeModuleWithFakes.
    #[test]
    fn native_module_with_fakes() {
        let app = "/Apps/Fake.app";
        let module = format!("{app}/Contents/Resources/app.asar.unpacked/node_modules/keytar/build/Release/keytar.node");
        let sidecar = format!("{}/libKeytarSwift.dylib", gopath::dir(&module));
        let mut src = Fake::default();
        src.files.insert(
            format!("{app}/Contents/Resources/app.asar.unpacked/node_modules/keytar/package.json"),
            br#"{"name":"keytar","version":"7.9.0"}"#.to_vec(),
        );
        src.files.insert(module.clone(), b"native addon".to_vec());
        src.files.insert(sidecar, b"sidecar".to_vec());
        src.libs.insert(
            module.clone(),
            vec!["@rpath/libKeytarSwift.dylib".into(), "/System/Library/Frameworks/AppKit.framework/AppKit".into()],
        );
        let m = classify_native_module(&src, &module, "rel");
        assert_eq!(m.language, "Swift", "{:?}", m.hints);
        assert_eq!((m.package_name.as_str(), m.package_version.as_str()), ("keytar", "7.9.0"));
        assert!(m.hints.contains(&"uses macOS Keychain".to_string()) && m.risk_hints.contains(&"credential store access".to_string()));
        assert!(m.hints.contains(&"rpath sibling: libKeytarSwift.dylib".to_string()));
        assert!(m.hints.contains(&"uses AppKit".to_string()));
    }

    #[test]
    fn native_module_languages() {
        let mut src = Fake::default();
        src.libs.insert("/a/cargo.node".into(), vec!["/Users/user/proj/target/aarch64-apple-darwin/release/deps/libx.dylib".into()]);
        assert_eq!(classify_native_module(&src, "/a/cargo.node", "x").hints, ["cargo target path in link map"]);
        src.files.insert("/a/rust.node".into(), b"core::panicking ".repeat(50));
        let m = classify_native_module(&src, "/a/rust.node", "x");
        assert_eq!((m.language.as_str(), m.hints.as_slice()), ("Rust", ["50 Rust panic-site strings".to_string()].as_slice()));
        src.libs.insert("/a/cpp.node".into(), vec!["/usr/lib/libc++.1.dylib".into()]);
        let m = classify_native_module(&src, "/a/cpp.node", "x");
        assert_eq!((m.language.as_str(), m.hints.as_slice()), ("C++", ["links libc++".to_string()].as_slice()));
        assert!(m.risk_hints.is_empty() && m.package_name.is_empty());
    }

    // Go: TestNativeModulePackageRootHandlesScopedPackages.
    #[test]
    fn package_root_handles_scoped_packages() {
        let cases = [
            (
                "/App/Contents/Resources/app.asar.unpacked/node_modules/keytar/build/Release/keytar.node",
                "/App/Contents/Resources/app.asar.unpacked/node_modules/keytar",
            ),
            ("/App/node_modules/@serialport/bindings-cpp/build/Release/bindings.node", "/App/node_modules/@serialport/bindings-cpp"),
            ("/App/node_modules/a/node_modules/b/b.node", "/App/node_modules/a/node_modules/b"),
            ("/App/node_modules/@scope", ""),
            ("/App/lib/x.node", ""),
            ("rel/node_modules/p/x.node", "rel/node_modules/p"),
        ];
        for (path, want) in cases {
            assert_eq!(native_module_package_root(path), want, "{path}");
        }
    }

    // Go: TestNativeModuleCapabilityHintsFromPackageName and TestNativeModuleRiskHintsFromPackageName.
    #[test]
    fn hints_from_package_name() {
        assert_eq!(hints_for(CAPABILITY_HINTS, "Node-PTY"), ["uses pseudoterminals"]);
        assert_eq!(hints_for(RISK_HINTS, "robotjs"), ["synthetic input control"]);
        assert_eq!(hints_for(RISK_HINTS, "node-mac-permissions"), ["privacy permission probing"]);
        assert!(hints_for(CAPABILITY_HINTS, "node-mac-permissions").is_empty());
        assert!(hints_for(RISK_HINTS, "lodash").is_empty());
    }

    #[test]
    fn package_json_decodes_like_encoding_json() {
        assert_eq!(package_name_version(br#"{"Name":"x","version":null}"#), Some(("x".into(), String::new())));
        assert_eq!(package_name_version(br#"{"name":1}"#), None);
        assert_eq!(package_name_version(b"[]"), None);
        assert_eq!(package_name_version(b"{bad"), None);
    }
}

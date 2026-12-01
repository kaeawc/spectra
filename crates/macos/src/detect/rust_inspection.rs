//! Where Rust lives in a bundle and how to read that architecture (Go's `rust_inspection.go`):
//! a native Rust app, a Tauri app, or Rust native modules (and sidecar dylibs) in Electron.

use super::markers::BinaryMarkers;
use super::{Detector, NativeModule, Result, RustInspection, dedupe_strings, gopath, rel_to_bundle};

/// What the inspector reads (Go's `rustMarkerScanner`, `rustLinker`, `rustSidecarResolver`).
pub trait RustSources {
    fn scan_markers(&self, path: &str) -> BinaryMarkers;
    fn linked_libs(&self, path: &str) -> Vec<String>;
    fn sidecars(&self, path: &str, libs: &[String]) -> Vec<String>;
}

/// The detector with a marker cache shared with the classifier.
pub struct DetectorSources<'a, 'b> {
    pub det: &'a Detector<'b>,
    pub markers: &'a super::markers::MarkerCache<'b>,
}

impl RustSources for DetectorSources<'_, '_> {
    fn scan_markers(&self, path: &str) -> BinaryMarkers {
        self.markers.scan(path)
    }

    fn linked_libs(&self, path: &str) -> Vec<String> {
        self.det.otool_l(path)
    }

    fn sidecars(&self, path: &str, libs: &[String]) -> Vec<String> {
        libs.iter()
            .filter_map(|lib| lib.strip_prefix("@rpath/"))
            .map(|rest| gopath::join(&[&gopath::dir(path), rest]))
            .filter(|sib| self.det.exists(sib))
            .collect()
    }
}

impl Detector<'_> {
    pub(crate) fn inspect_rust(
        &self,
        app_path: &str,
        exe: &str,
        r: &Result,
        markers: &super::markers::MarkerCache<'_>,
    ) -> Option<RustInspection> {
        inspect(app_path, exe, r, &DetectorSources { det: self, markers })
    }
}

/// Go's `rustInspector.inspect`, with kind "none" reported as `None`.
pub fn inspect(app_path: &str, exe: &str, r: &Result, src: &dyn RustSources) -> Option<RustInspection> {
    let mut ins = RustInspection { kind: "none".into(), ..RustInspection::default() };
    if !exe.is_empty() && (r.runtime == "Rust" || r.ui == "Tauri") {
        ins.kind = rust_inspection_kind(r).into();
        ins.primary_binary = rel_to_bundle(app_path, exe);
        ins.panic_string_hits = src.scan_markers(exe).rust_hits;
        ins.linked_frameworks = notable_rust_frameworks(&src.linked_libs(exe));
    }
    for m in r.native_modules.iter().filter(|m| m.language == "Rust") {
        ins.native_modules.push(m.path.clone());
        if ins.kind == "none" {
            ins.kind = "electron-native-module".into();
        }
    }
    for path in rust_module_paths(app_path, &r.native_modules) {
        let libs = src.linked_libs(&path);
        for sidecar in src.sidecars(&path, &libs) {
            if src.scan_markers(&sidecar).rust_hits >= 50 {
                ins.sidecars.push(rel_to_bundle(app_path, &sidecar));
            }
        }
    }
    dedupe_strings(&mut ins.linked_frameworks);
    dedupe_strings(&mut ins.native_modules);
    dedupe_strings(&mut ins.sidecars);
    ins.follow_ups = rust_follow_ups(&ins.kind).iter().map(|s| s.to_string()).collect();
    if ins.kind == "none" { None } else { Some(ins) }
}

fn rust_inspection_kind(r: &Result) -> &'static str {
    match r.ui.as_str() {
        "Tauri" => "tauri",
        "Electron" => "electron-native-module",
        _ => "native",
    }
}

fn notable_rust_frameworks(libs: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for lib in libs {
        for fw in ["AppKit", "WebKit", "Metal", "CoreGraphics", "Security", "Network"] {
            if lib.contains(&format!("/{fw}.framework/")) {
                out.push(fw.to_string());
            }
        }
    }
    out
}

fn rust_module_paths(app_path: &str, mods: &[NativeModule]) -> Vec<String> {
    mods.iter().filter(|m| m.language == "Rust" && !m.path.is_empty()).map(|m| gopath::join(&[app_path, &m.path])).collect()
}

fn rust_follow_ups(kind: &str) -> &'static [&'static str] {
    match kind {
        "tauri" => &["inspect WebKit usage", "inspect custom protocols", "inspect local resources", "inspect network endpoints"],
        "electron-native-module" => &["inspect native modules", "inspect sidecar dylibs", "inspect linked Apple frameworks"],
        "native" => &["inspect code signing", "inspect entitlements", "inspect helpers", "inspect storage", "inspect network endpoints"],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[derive(Default)]
    struct Fake {
        markers: HashMap<String, i64>,
        libs: HashMap<String, Vec<String>>,
        sidecars: HashMap<String, Vec<String>>,
    }

    impl RustSources for Fake {
        fn scan_markers(&self, path: &str) -> BinaryMarkers {
            BinaryMarkers { rust_hits: self.markers.get(path).copied().unwrap_or(0), ..BinaryMarkers::default() }
        }
        fn linked_libs(&self, path: &str) -> Vec<String> {
            self.libs.get(path).cloned().unwrap_or_default()
        }
        fn sidecars(&self, path: &str, _: &[String]) -> Vec<String> {
            self.sidecars.get(path).cloned().unwrap_or_default()
        }
    }

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    const APP: &str = "/Applications/Fake.app";
    const EXE: &str = "/Applications/Fake.app/Contents/MacOS/Fake";

    // Go: TestRustInspectorNativeApp.
    #[test]
    fn native_app() {
        let src = Fake {
            markers: HashMap::from([(EXE.to_string(), 240)]),
            libs: HashMap::from([(
                EXE.to_string(),
                strs(&[
                    "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",
                    "/System/Library/Frameworks/Metal.framework/Versions/A/Metal",
                    "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",
                ]),
            )]),
            ..Fake::default()
        };
        let r = Result { ui: "Native (Rust)".into(), runtime: "Rust".into(), ..Result::default() };
        let got = inspect(APP, EXE, &r, &src).expect("rust");
        assert_eq!(got.kind, "native");
        assert_eq!(got.primary_binary, "Contents/MacOS/Fake");
        assert_eq!(got.panic_string_hits, 240);
        assert_eq!(got.linked_frameworks, strs(&["AppKit", "Metal"]));
        assert!(got.follow_ups.contains(&"inspect entitlements".to_string()));
    }

    // Go: TestRustInspectorTauriApp.
    #[test]
    fn tauri_app() {
        let src = Fake {
            libs: HashMap::from([(EXE.to_string(), strs(&["/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit"]))]),
            ..Fake::default()
        };
        let r = Result { ui: "Tauri".into(), runtime: "Rust".into(), ..Result::default() };
        let got = inspect(APP, EXE, &r, &src).expect("rust");
        assert_eq!(got.kind, "tauri");
        assert_eq!(got.linked_frameworks, strs(&["WebKit"]));
        assert_eq!(got.follow_ups[0], "inspect WebKit usage");
    }

    // Go: TestRustInspectorElectronNativeModulesAndSidecars.
    #[test]
    fn electron_native_modules_and_sidecars() {
        let module = "Contents/Resources/app.asar.unpacked/node_modules/x/x.node";
        let abs = format!("{APP}/{module}");
        let sidecar = format!("{APP}/Contents/Resources/app.asar.unpacked/node_modules/x/libx.dylib");
        let weak = format!("{APP}/Contents/Resources/app.asar.unpacked/node_modules/x/libweak.dylib");
        let src = Fake {
            markers: HashMap::from([(sidecar.clone(), 75), (weak.clone(), 10)]),
            sidecars: HashMap::from([(abs, vec![sidecar, weak])]),
            ..Fake::default()
        };
        let r = Result {
            ui: "Electron".into(),
            runtime: "Node+Chromium".into(),
            native_modules: vec![
                NativeModule { path: module.into(), language: "Rust".into(), ..NativeModule::default() },
                NativeModule { path: module.into(), language: "Rust".into(), ..NativeModule::default() },
                NativeModule { path: "other.node".into(), language: "C++".into(), ..NativeModule::default() },
            ],
            ..Result::default()
        };
        let got = inspect(APP, EXE, &r, &src).expect("rust");
        assert_eq!(got.kind, "electron-native-module");
        assert_eq!(got.primary_binary, "");
        assert_eq!(got.native_modules, strs(&[module]));
        assert_eq!(got.sidecars, strs(&["Contents/Resources/app.asar.unpacked/node_modules/x/libx.dylib"]));
    }

    // Go: TestRustInspectorIgnoresNonRustApp.
    #[test]
    fn ignores_non_rust_app() {
        let r = Result { ui: "SwiftUI".into(), runtime: "Swift".into(), ..Result::default() };
        assert_eq!(inspect(APP, EXE, &r, &Fake::default()), None);
        assert_eq!(rel_to_bundle(APP, "/elsewhere/bin"), "/elsewhere/bin");
    }
}

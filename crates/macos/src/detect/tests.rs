//! Ports of `internal/detect/detect_test.go`, `gatekeeper_test.go`, `launchplist_test.go`,
//! `tcc_test.go`, `treewalk_test.go` and `os_gate_test.go`. Bundles are synthetic, as Go's
//! `makeBundle` builds them (`Contents/MacOS/main`, `Resources`, `Frameworks` and an
//! Info.plist naming `main`), in an in-memory filesystem; plutil answers are scripted, as
//! Go's `toolFake` scripts them.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use spectra_base::env::MapEnv;
use spectra_base::fs::{DirEntry, FileInfo};
use spectra_base::proc::{FakeRunner, Output, match_exact};

use super::*;

/// A file's content and mode; `None` is a directory.
type Node = Option<(Vec<u8>, u32)>;

/// An in-memory tree of directories and files.
#[derive(Default)]
pub(crate) struct MemFs {
    nodes: Mutex<BTreeMap<String, Node>>,
}

impl MemFs {
    pub(crate) fn dir(&self, p: &str) -> &Self {
        let mut nodes = self.nodes.lock().expect("lock");
        let mut cur = gopath::clean(p);
        while cur != "/" && cur != "." {
            nodes.entry(cur.clone()).or_insert(None);
            cur = gopath::dir(&cur);
        }
        self
    }

    pub(crate) fn file_mode(&self, p: &str, data: impl Into<Vec<u8>>, mode: u32) -> &Self {
        self.dir(&gopath::dir(p));
        self.nodes.lock().expect("lock").insert(gopath::clean(p), Some((data.into(), mode)));
        self
    }

    pub(crate) fn file(&self, p: &str, data: impl Into<Vec<u8>>) -> &Self {
        self.file_mode(p, data, 0o644)
    }

    fn get(&self, p: &Path) -> io::Result<Node> {
        let key = gopath::clean(p.to_str().unwrap_or(""));
        self.nodes.lock().expect("lock").get(&key).cloned().ok_or_else(|| io::Error::from_raw_os_error(2))
    }
}

impl Fs for MemFs {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        match self.get(path)? {
            Some((data, _)) => Ok(data),
            None => Err(io::Error::from_raw_os_error(21)),
        }
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        if self.get(path)?.is_some() {
            return Err(io::Error::from_raw_os_error(20));
        }
        let prefix = format!("{}/", gopath::clean(path.to_str().unwrap_or("")));
        let nodes = self.nodes.lock().expect("lock");
        Ok(nodes
            .iter()
            .filter_map(|(k, v)| {
                let rest = k.strip_prefix(&prefix)?;
                (!rest.contains('/'))
                    .then(|| DirEntry { name: rest.to_string(), file_type: if v.is_some() { FileType::File } else { FileType::Dir } })
            })
            .collect())
    }

    fn metadata(&self, path: &Path) -> io::Result<FileInfo> {
        let node = self.get(path)?;
        let (file_type, len, mode) = match &node {
            Some((d, mode)) => (FileType::File, d.len() as u64, *mode),
            None => (FileType::Dir, 0, 0o755),
        };
        Ok(FileInfo { file_type, len, mode, modified: None, dev: 1, ino: 1, ctime: None, uid: 0, nlink: 1, blocks: len.div_ceil(4096) * 8 })
    }

    fn symlink_metadata(&self, path: &Path) -> io::Result<FileInfo> {
        self.metadata(path)
    }

    fn read_link(&self, _: &Path) -> io::Result<PathBuf> {
        Err(io::Error::from_raw_os_error(22))
    }
}

/// Go's `makeBundle`: `/Apps/<name>.app` with the skeleton and an executable `main`.
pub(crate) fn make_bundle(fs: &MemFs, name: &str) -> String {
    let app = format!("/Apps/{name}.app");
    for sub in ["Contents/MacOS", "Contents/Resources", "Contents/Frameworks"] {
        fs.dir(&format!("{app}/{sub}"));
    }
    fs.file(&format!("{app}/Contents/Info.plist"), "<plist><dict><key>CFBundleExecutable</key><string>main</string></dict></plist>");
    fs.file_mode(&format!("{app}/Contents/MacOS/main"), "\x7fELF placeholder", 0o755);
    app
}

/// Go's `toolFake.plist`: plutil's JSON conversion of the plist at `path`.
pub(crate) fn plutil_json(runner: &FakeRunner, path: &str, json: &str) {
    runner.on_stdout(match_exact("plutil", &["-convert", "json", "-o", "-", path]), json);
}

/// Go's `toolFake.bundlePlist`: the Info.plist `make_bundle` wrote, plus `extra` JSON members.
pub(crate) fn bundle_plist(runner: &FakeRunner, app: &str, extra: &str) {
    let sep = if extra.is_empty() { "" } else { "," };
    plutil_json(runner, &format!("{app}/Contents/Info.plist"), &format!(r#"{{"CFBundleExecutable":"main"{sep}{extra}}}"#));
}

pub(crate) struct Host {
    pub fs: MemFs,
    pub runner: FakeRunner,
    pub env: MapEnv,
    pub tz: TimeZone,
}

impl Host {
    pub(crate) fn new() -> Host {
        Host { fs: MemFs::default(), runner: FakeRunner::new(), env: MapEnv::new([("HOME", "/Users/user")]), tz: TimeZone::UTC }
    }

    pub(crate) fn deps(&self) -> Deps<'_> {
        Deps { fs: &self.fs, runner: &self.runner, env: &self.env, tz: &self.tz, now: "2026-05-06T12:00:00Z".parse().expect("now") }
    }

    pub(crate) fn detect(&self, app: &str, opts: Options) -> std::result::Result<Result, Error> {
        detect_with(app, &Options { os: Kind::Darwin, ..opts }, &self.deps())
    }

    fn det(&self) -> Detector<'_> {
        Detector::new(self.deps())
    }
}

fn libs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn otool(runner: &FakeRunner, path: &str, libs: &[&str]) {
    let mut out = format!("{path}:\n");
    for l in libs {
        out.push_str(&format!("\t{l} (compatibility version 1.0.0, current version 1.0.0)\n"));
    }
    runner.on_stdout(match_exact("otool", &["-L", path]), out);
}

fn unknown() -> Result {
    initial("/Fake.app")
}

// Go: TestDetectElectron.
#[test]
fn detect_electron() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "FakeElectron");
    bundle_plist(&h.runner, &app, "");
    h.fs.dir(&format!("{app}/Contents/Frameworks/Electron Framework.framework"));
    h.fs.file(&format!("{app}/Contents/Resources/app.asar"), "");
    let r = h.detect(&app, Options::default()).expect("detect");
    assert_eq!((r.ui.as_str(), r.runtime.as_str(), r.confidence.as_str()), ("Electron", "Node+Chromium", "high"));
    assert_eq!(r.signals, ["Frameworks/Electron Framework.framework", "Resources/app.asar"]);
}

// Go: TestDetectFlutter and TestDetectQt.
#[test]
fn detect_flutter_and_qt_with_framework_versions() {
    for (fw, ui, version) in [("FlutterMacOS.framework", "Flutter", "3.22.0"), ("QtCore.framework", "Qt", "6.7.2")] {
        let h = Host::new();
        let app = make_bundle(&h.fs, "Fake");
        bundle_plist(&h.runner, &app, "");
        let plist = format!("{app}/Contents/Frameworks/{fw}/Resources/Info.plist");
        h.fs.file(&plist, "");
        plutil_json(&h.runner, &plist, &format!(r#"{{"CFBundleShortVersionString":"{version}","CFBundleVersion":"{version}"}}"#));
        let r = h.detect(&app, Options::default()).expect("detect");
        assert_eq!(r.ui, ui);
        assert_eq!(r.framework_versions.get(ui).map(String::as_str), Some(version), "{ui}");
    }
}

// Go: TestReadTauriVersion and TestReadTauriVersionFallsBackToJSON5WithFakeReader.
#[test]
fn read_tauri_version() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "FakeTauri");
    h.fs.file(&format!("{app}/Contents/Resources/tauri.conf.json"), r#"{"package":{"version":"2.1.0"}}"#);
    assert_eq!(h.det().read_tauri_version(&app), "2.1.0");
    let h = Host::new();
    h.fs.file("/Apps/T.app/Contents/Resources/tauri.conf.json", "{json5: true,}");
    h.fs.file("/Apps/T.app/Contents/Resources/tauri.conf.json5", r#"{"version":"2.2.0"}"#);
    assert_eq!(h.det().read_tauri_version("/Apps/T.app"), "2.2.0");
}

const APPKIT: &str = "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit";
const WEBKIT: &str = "/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit";

// Go: TestTauriInspectionPromotesAppKitWebKitWithRustMarkers.
#[test]
fn tauri_promotes_appkit_webkit_with_rust_markers() {
    let mut r = unknown();
    classify_by_linked_libs(&libs(&[APPKIT, WEBKIT]), &mut r);
    classify_by_markers(&markers::BinaryMarkers { rust_hits: 204, ..Default::default() }, &mut r);
    assert_eq!((r.ui.as_str(), r.runtime.as_str(), r.language.as_str(), r.confidence.as_str()), ("Tauri", "Rust", "Rust", "high"));
    assert_eq!(r.signals, ["links AppKit + WebKit (Tauri suspect)", "204 Rust panic-site strings"]);
}

// Go: TestTauriInspectionDoesNotPromoteWeakRustMarkers.
#[test]
fn weak_rust_markers_do_not_promote() {
    let mut r = unknown();
    classify_by_linked_libs(&libs(&[APPKIT, WEBKIT]), &mut r);
    classify_by_markers(&markers::BinaryMarkers { rust_hits: 30, ..Default::default() }, &mut r);
    assert_eq!((r.ui.as_str(), r.confidence.as_str()), ("AppKit+WebKit", "medium"));
}

// Go: TestCatalystMarkerStringsRecognized, and layer 2 for each native toolkit.
#[test]
fn linked_libs_classify_each_native_toolkit() {
    let catalyst_swiftui: &[&str] = &[
        "/System/Library/PrivateFrameworks/UIKitMacHelper.framework/Versions/A/UIKitMacHelper",
        "/System/Library/Frameworks/SwiftUI.framework/SwiftUI",
        "/usr/lib/swift/libswiftCore.dylib",
    ];
    let cases: [(&[&str], &str, &str, &str); 6] = [
        (&["/System/Library/Frameworks/SwiftUI.framework/SwiftUI"], "SwiftUI", "Swift", "high"),
        (&["/usr/lib/swift/libswiftCore.dylib", APPKIT], "AppKit+Swift", "Swift", "high"),
        (&["/System/Library/Frameworks/Cocoa.framework/Cocoa"], "AppKit", "Obj-C/Swift", "medium"),
        (&["/System/iOSSupport/System/Library/Frameworks/UIKit.framework/Versions/A/UIKit"], "MacCatalyst", "Obj-C/Swift", "high"),
        (catalyst_swiftui, "MacCatalyst+SwiftUI", "Swift", "high"),
        (&["/usr/lib/libSystem.B.dylib"], "Unknown", "", "low"),
    ];
    for (l, ui, language, confidence) in cases {
        let mut r = unknown();
        classify_by_linked_libs(&libs(l), &mut r);
        assert_eq!((r.ui.as_str(), r.language.as_str(), r.confidence.as_str()), (ui, language, confidence), "{l:?}");
    }
    let mut r = unknown();
    classify_by_linked_libs(&[], &mut r);
    assert_eq!(r, unknown(), "no libraries leave the verdict alone");
}

#[test]
fn go_markers_win_outright() {
    for (wails, ui_before, want) in
        [(true, "AppKit+WebKit", "Wails"), (false, "AppKit+WebKit", "Go+WebKit"), (false, "Unknown", "Native (Go)")]
    {
        let mut r = Result { ui: ui_before.into(), ..unknown() };
        classify_by_markers(&markers::BinaryMarkers { rust_hits: 500, has_go_build_id: true, is_wails: wails }, &mut r);
        assert_eq!((r.ui.as_str(), r.runtime.as_str(), r.language.as_str()), (want, "Go", "Go"));
        assert_eq!(r.signals.last().map(String::as_str), Some("__go_buildinfo section present"));
    }
}

// Go: TestDetectComposeDesktop.
#[test]
fn detect_compose_desktop() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "FakeKMP");
    bundle_plist(&h.runner, &app, "");
    h.fs.file(&format!("{app}/Contents/runtime/Contents/Home/lib/server/libjvm.dylib"), "");
    h.fs.file(&format!("{app}/Contents/app/libskiko-macos-arm64.dylib"), "");
    let r = h.detect(&app, Options::default()).expect("detect");
    assert_eq!((r.ui.as_str(), r.language.as_str()), ("ComposeDesktop", "Kotlin"), "{:?}", r.signals);
    assert_eq!(r.signals[0], "bundled JVM at Contents/runtime");
}

// Go: TestDetectEclipseRCPNoBundledJVM.
#[test]
fn detect_eclipse_rcp_without_bundled_jvm() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "FakeMAT");
    bundle_plist(&h.runner, &app, "");
    for c in 'a'..='f' {
        h.fs.file(&format!("{app}/Contents/Eclipse/plugins/lib{c}.jar"), "");
    }
    h.fs.file(&format!("{app}/Contents/Eclipse/plugins/org.eclipse.osgi_3.18.jar"), "");
    let r = h.detect(&app, Options::default()).expect("detect");
    assert_eq!(r.ui, "EclipseRCP", "{:?}", r.signals);
    assert_eq!(r.signals[0], "7 .jar files in bundle (no embedded JVM)");
    assert_eq!(r.dependencies.as_ref().map(|d| d.java_jars), Some(7));
}

#[test]
fn jvm_markers_pick_the_toolkit() {
    let cases = [
        ("Contents/jre/x", "Contents/app/i4jruntime.jar", "Swing", "install4j"),
        ("Contents/jbr/x", "Contents/lib/org-netbeans-core.jar", "NetBeansPlatform", ""),
        ("Contents/Java/server/libjvm.dylib", "Contents/Java/app.jar", "Swing/JavaFX (JVM)", ""),
    ];
    for (jvm, marker, ui, packaging) in cases {
        let h = Host::new();
        let app = make_bundle(&h.fs, "J");
        bundle_plist(&h.runner, &app, "");
        h.fs.file(&format!("{app}/{jvm}"), "");
        h.fs.file(&format!("{app}/{marker}"), "");
        let r = h.detect(&app, Options::default()).expect("detect");
        assert_eq!((r.ui.as_str(), r.packaging.as_str(), r.runtime.as_str()), (ui, packaging, "JVM"), "{marker}");
    }
}

// Go: TestDetectRustOverridesAppKit.
#[test]
fn detect_rust_from_panic_strings() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "FakeRust");
    bundle_plist(&h.runner, &app, "");
    let body = "rustc/library/core/src/panicking.rs:42:5\npanicked at thread 'main'\n".repeat(200);
    h.fs.file_mode(&format!("{app}/Contents/MacOS/main"), body, 0o755);
    let r = h.detect(&app, Options::default()).expect("detect");
    assert_eq!((r.ui.as_str(), r.runtime.as_str()), ("Native (Rust)", "Rust"), "{:?}", r.signals);
    let rust = r.rust.expect("rust inspection");
    assert_eq!((rust.kind.as_str(), rust.primary_binary.as_str(), rust.panic_string_hits), ("native", "Contents/MacOS/main", 400));
}

// Go: TestDetectUnknown.
#[test]
fn detect_unknown() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "FakeMystery");
    let r = h.detect(&app, Options::default()).expect("detect");
    assert_eq!((r.ui.as_str(), r.confidence.as_str()), ("Unknown", "low"));
    assert_eq!(
        r.signals,
        [format!("could not resolve main executable: CFBundleExecutable empty or unreadable in {app}/Contents/Info.plist")]
    );
}

// Go: TestMetadataPopulated.
#[test]
fn metadata_populated() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "FakeMeta");
    let extra = r#""CFBundleIdentifier":"com.example.fake","CFBundleShortVersionString":"1.2.3","CFBundleVersion":456,"SUFeedURL":"https://example.com/appcast.xml""#;
    bundle_plist(&h.runner, &app, extra);
    let r = h.detect(&app, Options::default()).expect("detect");
    assert_eq!((r.bundle_id.as_str(), r.app_version.as_str(), r.build_number.as_str()), ("com.example.fake", "1.2.3", "456"));
    assert_eq!(r.sparkle_feed_url, "https://example.com/appcast.xml");
    assert!(r.bundle_size_bytes > 0 && r.apparent_size_bytes > 0);
}

// Go: TestWKWebViewWrapper (layer 2's AppKit + WebKit is scripted here, as otool can be).
#[test]
fn wkwebview_wrapper() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "FakeWebApp");
    bundle_plist(&h.runner, &app, "");
    h.fs.file(&format!("{app}/Contents/Resources/web/index.html"), "<html/>");
    otool(&h.runner, &format!("{app}/Contents/MacOS/main"), &[APPKIT, WEBKIT]);
    let r = h.detect(&app, Options::default()).expect("detect");
    assert_eq!(r.path, app);
    assert_eq!((r.ui.as_str(), r.runtime.as_str(), r.confidence.as_str()), ("WKWebView wrapper", "ObjC", "medium"));
}

// Go: TestPrivacyDescriptionsParsed.
#[test]
fn privacy_descriptions_parsed() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "FakePrivacy");
    let extra = r#""NSCameraUsageDescription":"Need camera for video calls","NSMicrophoneUsageDescription":"Need mic for voice notes","NSLocationUsageDescription":3,"NSFoo":"x""#;
    bundle_plist(&h.runner, &app, extra);
    let r = h.detect(&app, Options::default()).expect("detect");
    assert_eq!(r.privacy_descriptions.len(), 2);
    assert_eq!(r.privacy_descriptions["NSCameraUsageDescription"], "Need camera for video calls");
    assert_eq!(r.privacy_descriptions["NSMicrophoneUsageDescription"], "Need mic for voice notes");
}

// Go: TestDependenciesNPMPackages and TestNodeAppInspectorDependenciesWithFakeFS.
#[test]
fn dependencies_npm_packages_and_frameworks() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "FakeNPM");
    bundle_plist(&h.runner, &app, "");
    for fw in ["Electron Framework", "Squirrel"] {
        h.fs.dir(&format!("{app}/Contents/Frameworks/{fw}.framework"));
    }
    h.fs.file(&format!("{app}/Contents/Resources/app.asar"), "");
    for p in [
        "app.asar.unpacked/node_modules/node-pty",
        "app.asar.unpacked/node_modules/@scope/pkg",
        "app/node_modules/better-sqlite3",
        "app/node_modules/node-pty",
    ] {
        h.fs.dir(&format!("{app}/Contents/Resources/{p}"));
    }
    h.fs.file(&format!("{app}/Contents/Resources/app/node_modules/README.md"), "");
    h.fs.file(&format!("{app}/Contents/lib/runtime/a.jar"), "");
    let r = h.detect(&app, Options::default()).expect("detect");
    let d = r.dependencies.expect("dependencies");
    assert_eq!(d.third_party_frameworks, ["Squirrel"]);
    assert_eq!(d.npm_packages, ["@scope/pkg", "better-sqlite3", "node-pty"]);
    assert_eq!(d.java_jars, 1);
    assert_eq!(r.packaging, "Squirrel");
}

// Go: TestElectronNativeModulesScannedFromAsarUnpackedAndAppDir.
#[test]
fn electron_native_modules_scanned_from_both_payload_roots() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "FakeNativeModules");
    bundle_plist(&h.runner, &app, "");
    h.fs.dir(&format!("{app}/Contents/Frameworks/Electron Framework.framework"));
    h.fs.file(&format!("{app}/Contents/Resources/app.asar"), "");
    h.fs.file(&format!("{app}/Contents/Resources/app/node_modules/plain/build/Release/plain.node"), "native addon");
    let unpacked = format!("{app}/Contents/Resources/app.asar.unpacked/node_modules/custom");
    h.fs.file(&format!("{unpacked}/package.json"), r#"{"name":"custom-native","version":"1.2.3"}"#);
    let body = "rustc/library/core/src/panicking.rs core::panicking\n".repeat(60);
    h.fs.file(&format!("{unpacked}/build/Release/custom.node"), body.clone());
    h.fs.file(&format!("{unpacked}/build/Release/custom.node.dSYM/Contents/Resources/DWARF/custom.node"), body);
    let r = h.detect(&app, Options::default()).expect("detect");
    let paths: Vec<&str> = r.native_modules.iter().map(|m| m.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "Contents/Resources/app.asar.unpacked/node_modules/custom/build/Release/custom.node",
            "Contents/Resources/app/node_modules/plain/build/Release/plain.node"
        ]
    );
    let custom = &r.native_modules[0];
    assert_eq!(
        (custom.language.as_str(), custom.package_name.as_str(), custom.package_version.as_str()),
        ("Rust", "custom-native", "1.2.3")
    );
    assert_eq!(r.native_modules[1].language, "C++");
    assert_eq!(r.rust.expect("rust").kind, "electron-native-module");
}

// Go: TestNativeModuleRootsOnlyExistingElectronPayloads.
#[test]
fn native_module_roots_only_existing_payloads() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "FakeNativeRoots");
    assert!(h.det().native_module_roots(&app).is_empty());
    h.fs.dir(&format!("{app}/Contents/Resources/app.asar.unpacked"));
    h.fs.dir(&format!("{app}/Contents/Resources/app"));
    let roots = h.det().native_module_roots(&app);
    assert_eq!(roots, [format!("{app}/Contents/Resources/app.asar.unpacked"), format!("{app}/Contents/Resources/app")]);
}

// Go: TestNetworkEndpointsExtraction.
#[test]
fn network_endpoints_extraction() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "FakeNet");
    bundle_plist(&h.runner, &app, "");
    let body = "noise https://api.example.com/v1 padding https://cdn.foo.io/asset.png and HTTP://Mixed.Case.NET/x";
    h.fs.file_mode(&format!("{app}/Contents/MacOS/main"), body, 0o755);
    let r = h.detect(&app, Options { scan_network: true, ..Options::default() }).expect("detect");
    assert_eq!(r.network_endpoints, Some(libs(&["api.example.com", "cdn.foo.io", "mixed.case.net"])));
    let r = h.detect(&app, Options::default()).expect("detect");
    assert_eq!(r.network_endpoints, None, "not scanned unless asked");
}

// Go: TestHelpersScanned.
#[test]
fn helpers_scanned() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "FakeHelpers");
    bundle_plist(&h.runner, &app, "");
    h.fs.dir(&format!("{app}/Contents/Frameworks/Foo Helper.app/Contents/MacOS"));
    h.fs.dir(&format!("{app}/Contents/XPCServices/Updater.xpc/Contents/MacOS"));
    h.fs.dir(&format!("{app}/Contents/PlugIns/SomeExt.appex"));
    let r = h.detect(&app, Options::default()).expect("detect");
    let helpers = r.helpers.expect("helpers");
    assert_eq!(
        (helpers.helper_apps, helpers.xpc_services, helpers.plugins),
        (libs(&["Foo Helper"]), libs(&["Updater"]), libs(&["SomeExt.appex"]))
    );
}

// Go: TestBundleIDPrefix.
#[test]
fn bundle_id_prefix_table() {
    for (input, want) in [
        ("com.docker.docker", "com.docker"),
        ("com.anthropic.claudefordesktop", "com.anthropic"),
        ("app.tuple.app", "app.tuple"),
        ("single", ""),
        ("", ""),
    ] {
        assert_eq!(bundle_id_prefix(input), want, "{input}");
    }
}

// Go: TestDetectRejectsNonBundle, TestDetectUnsupportedOffDarwin and TestDetectOptionOSOverridesHost.
#[test]
fn rejects_non_bundles_and_other_operating_systems() {
    let h = Host::new();
    h.fs.dir("/tmp/not-an-app");
    h.fs.file("/tmp/File.app", "x");
    assert_eq!(h.detect("/tmp/not-an-app", Options::default()), Err(Error::NotBundle("/tmp/not-an-app".into())));
    assert_eq!(h.detect("/tmp/File.app", Options::default()).map_err(|e| e.to_string()), Err("/tmp/File.app is not a .app bundle".into()));
    assert_eq!(
        h.detect("/nonexistent.app", Options::default()).map_err(|e| e.to_string()),
        Err("stat /nonexistent.app: stat /nonexistent.app: no such file or directory".into())
    );
    let err = detect_with("/anything.app", &Options { os: Kind::Linux, ..Options::default() }, &h.deps()).expect_err("linux");
    assert_eq!(err.to_string(), "app-bundle inspection: unsupported on host OS (linux)");
    assert!(h.runner.calls().is_empty(), "nothing runs off macOS");
}

// Go: TestParseSigningOutputHardenedRuntime.
#[test]
fn parse_signing_output_hardened_runtime() {
    let cases = [
        ("CodeDirectory v=20500 size=1 flags=0x10000(runtime) hashes=1+7 location=embedded", true),
        ("CodeDirectory v=20500 size=637 flags=0x12a00(kill,restrict,library-validation,runtime) hashes=9+7 location=embedded", true),
        ("CodeDirectory v=20400 size=3757 flags=0x0(none) hashes=107+7 location=embedded", false),
        ("CodeDirectory v=20400 size=254 flags=0x20002(adhoc,linker-signed) hashes=5+0 location=embedded", false),
        ("Identifier=com.example.runtime", false),
    ];
    for (line, want) in cases {
        assert_eq!(parse_signing_output(&format!("{line}\n")).1, want, "{line}");
    }
}

// Go: TestParseGatekeeperOutput.
#[test]
fn parse_gatekeeper_output_table() {
    let cases = [
        ("/System/Applications/Calculator.app: accepted\nsource=Apple System\n", "accepted", "Apple System"),
        ("/Applications/Slack.app: accepted\nsource=Mac App Store\n", "accepted", "Mac App Store"),
        ("/Applications/Zed.app: accepted\nsource=Notarized Developer ID\n", "accepted", "Notarized Developer ID"),
        ("/tmp/Fake.app: rejected\n", "rejected", ""),
        ("/Applications/MemoryAnalyzer.app: a sealed resource is missing or invalid\n", "", ""),
        ("/Applications/Arbigent.app: invalid API object reference\n", "", ""),
        ("/Users/me/accepted/Foo.app: rejected\n", "rejected", ""),
        ("", "", ""),
    ];
    for (input, status, source) in cases {
        let v = gatekeeper::parse_gatekeeper_output(input);
        assert_eq!((v.status.as_str(), v.source.as_str()), (status, source), "{input:?}");
    }
}

// Go: TestReadGatekeeperStatusRequestsVerdict and TestAssessNoVerdictReason.
#[test]
fn assess_requests_a_verbose_verdict_and_explains_none() {
    let app = "/Applications/Zed.app";
    let spctl = match_exact("spctl", &["--assess", "-v", "--type", "exec", app]);
    let h = Host::new();
    h.runner.on(spctl, Output { stderr: format!("{app}: accepted\nsource=Notarized Developer ID\n").into_bytes(), ..Output::default() });
    let v = h.det().assess_gatekeeper(app, "");
    assert_eq!((v.status.as_str(), v.source.as_str(), v.err.as_str()), ("accepted", "Notarized Developer ID", ""));
    let h = Host::new();
    let spctl = match_exact("spctl", &["--assess", "-v", "--type", "exec", app]);
    h.runner.on(spctl, Output { stderr: format!("{app}: invalid API object reference\n").into_bytes(), exit_code: 1, ..Output::default() });
    assert_eq!(h.det().assess_gatekeeper(app, "").err, "no verdict: invalid API object reference");
    assert_eq!(Host::new().det().assess_gatekeeper(app, "").err, "spctl unavailable");
}

/// `codesign -dv` output with the authority chain `auth`.
fn signing(team: &str, auth: &[&str], stapled: bool) -> String {
    let mut out =
        format!("Executable=/x\nCodeDirectory v=20500 size=1 flags=0x10000(runtime) hashes=1+7\nCDHash=abc123\nTeamIdentifier={team}\n");
    for a in auth {
        out.push_str(&format!("Authority={a}\n"));
    }
    if stapled {
        out.push_str("Notarization Ticket=stapled\n");
    }
    out
}

const DEV_ID: [&str; 3] = ["Developer ID Application: Example (TEAM)", "Developer ID Certification Authority", "Apple Root CA"];
const MAS: [&str; 3] = ["Apple Mac OS Application Signing", "Apple Worldwide Developer Relations Certification Authority", "Apple Root CA"];

// Go: TestInferGatekeeper.
#[test]
fn infer_gatekeeper_table() {
    let infer = |out: &str| gatekeeper::infer_gatekeeper(&gatekeeper::parse_signing_info(out));
    assert_eq!(infer(&signing("TEAM", &DEV_ID, true)), ("accepted", "Notarized Developer ID"));
    assert_eq!(infer(&signing("TEAM", &DEV_ID, false)), ("", ""), "Developer ID needs a stapled ticket");
    assert_eq!(infer(&signing("T", &MAS, false)), ("accepted", "Mac App Store"));
    assert_eq!(
        infer(&signing("", &["Software Signing", "Apple Code Signing Certification Authority", "Apple Root CA"], false)),
        ("accepted", "Apple System")
    );
    assert_eq!(
        infer(&signing("", &["macOS Software Signing", "Apple Code Signing Certification Authority", "Apple Root CA"], false)),
        ("accepted", "Apple System")
    );
    assert_eq!(
        infer(&signing("TEAM", &["Developer ID Application: X", "Developer ID Certification Authority", "Other Root"], true)),
        ("", "")
    );
    assert_eq!(infer(&format!("{}Signature=adhoc\n", signing("", &DEV_ID, true))), ("", ""));
    assert_eq!(infer("/x: code object is not signed at all\n"), ("", ""));
    assert_eq!(infer(&signing("", &["Apple Root CA"], false)), ("", ""));
}

// Go: TestParseSigningInfoKeepsLegacyFields.
#[test]
fn parse_signing_info_keeps_legacy_fields() {
    let si = gatekeeper::parse_signing_info(&signing("ABCDE12345", &DEV_ID, true));
    assert_eq!((si.team_id.as_str(), si.hardened, si.cd_hash.as_str(), si.ticket_stapled), ("ABCDE12345", true, "abc123", true));
    assert_eq!(si.authorities.len(), 3);
    assert_eq!(gatekeeper::parse_signing_info("TeamIdentifier=not set\n").team_id, "");
}

// Go: TestLikelyGatekeeperSealCheck, TestSealCheckOnlyForLikelyAccepted and TestDetectWithBrokenSeal.
// The owner's 2026-11-20 rule: a failure only on Finder metadata ("detritus") still trusts the
// signature, as Go does.
#[test]
fn likely_gatekeeper_seal_check() {
    let app = "/Apps/Signed.app";
    let si = gatekeeper::parse_signing_info(&signing("TEAM", &DEV_ID, true));
    let verify = |exit_code: i32, stderr: &str| {
        let h = Host::new();
        h.runner
            .on(match_exact("codesign", &["--verify", app]), Output { exit_code, stderr: stderr.as_bytes().to_vec(), ..Output::default() });
        h.det().likely_gatekeeper(app, &si)
    };
    let ok = verify(0, "");
    assert_eq!((ok.likely.as_str(), ok.source.as_str(), ok.reason.as_str()), ("accepted", "Notarized Developer ID", ""));
    let detritus = verify(1, &format!("{app}: resource fork, Finder information, or similar detritus not allowed\n"));
    assert_eq!(detritus.likely, "accepted", "Finder metadata alone does not break the seal");
    assert_eq!(verify(1, &format!("{app}: a sealed resource is missing or invalid\n")).reason, "resource seal invalid");
    assert_eq!(
        verify(3, &format!("{app}: invalid signature (code or signature have been modified)\n")).reason,
        "signature invalid: invalid signature (code or signature have been modified)"
    );
    assert_eq!(verify(1, "").reason, "signature invalid");
    assert_eq!(Host::new().det().likely_gatekeeper(app, &si).reason, "seal not checked: codesign unavailable");
    let h = Host::new();
    let unsigned = gatekeeper::parse_signing_info("x: code object is not signed at all\n");
    assert_eq!(h.det().likely_gatekeeper(app, &unsigned), gatekeeper::Likely::default());
    assert!(h.runner.calls().is_empty(), "no seal check for a chain that would not be accepted");
}

// Go: TestDetectWithInfersGatekeeperWithoutSpctl and TestDetectWithAssessGatekeeper.
#[test]
fn detect_infers_gatekeeper_and_assesses_only_when_asked() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "Signed");
    bundle_plist(&h.runner, &app, "");
    h.runner.on(
        match_exact("codesign", &["-dv", "--verbose=4", &app]),
        Output { stderr: signing("TEAM", &DEV_ID, true).into_bytes(), ..Output::default() },
    );
    h.runner.on(match_exact("codesign", &["--verify", &app]), Output::default());
    let spctl = match_exact("spctl", &["--assess", "-v", "--type", "exec", &app]);
    h.runner.on(spctl, Output { stderr: format!("{app}: rejected\n").into_bytes(), exit_code: 3, ..Output::default() });
    let r = h.detect(&app, Options::default()).expect("detect");
    assert_eq!((r.gatekeeper_likely.as_str(), r.gatekeeper_method.as_str(), r.gatekeeper_status.as_str()), ("accepted", "signature", ""));
    assert_eq!((r.team_id.as_str(), r.cd_hash.as_str(), r.hardened_runtime), ("TEAM", "abc123", true));
    assert!(!h.runner.calls().iter().any(|c| c.name == "spctl"), "spctl runs only when asked");
    let r = h.detect(&app, Options { assess_gatekeeper: true, ..Options::default() }).expect("detect");
    assert_eq!(
        (r.gatekeeper_status.as_str(), r.gatekeeper_method.as_str(), r.gatekeeper_likely.as_str()),
        ("rejected", "spctl", "accepted")
    );
    let stripped = without_gatekeeper_assessment(r);
    assert_eq!((stripped.gatekeeper_status.as_str(), stripped.gatekeeper_method.as_str()), ("", "signature"));
}

// Go: TestRefreshSignatureUsesCallerPath.
#[test]
fn refresh_signature_uses_caller_path() {
    let h = Host::new();
    let copy = "/Other/Copy.app";
    h.runner.on(
        match_exact("codesign", &["-dv", "--verbose=4", copy]),
        Output { stderr: signing("NEW", &DEV_ID, false).into_bytes(), ..Output::default() },
    );
    let mut r = Result { path: "/Apps/Orig.app".into(), team_id: "OLD".into(), gatekeeper_likely: "accepted".into(), ..Result::default() };
    refresh_signature(&mut r, copy, &Options::default(), &h.deps());
    assert_eq!((r.path.as_str(), r.team_id.as_str(), r.gatekeeper_likely.as_str(), r.gatekeeper_method.as_str()), (copy, "NEW", "", ""));
}

// Go: TestPlistXMLBool.
#[test]
fn plist_xml_bool_table() {
    let cases = [
        ("<key>RunAtLoad</key>\n<true/>", "RunAtLoad", true),
        ("<key>RunAtLoad</key>\n<false/>", "RunAtLoad", false),
        ("<key>RunAtLoad</key><true/>", "RunAtLoad", true),
        ("<key>KeepAlive</key>\n\t<true/>", "KeepAlive", true),
        ("<key>KeepAlive</key>\n\t<false/>", "KeepAlive", false),
        ("<key>Other</key><true/>", "RunAtLoad", false),
        ("", "RunAtLoad", false),
    ];
    for (xml, key, want) in cases {
        assert_eq!(live::plist_xml_bool(xml.as_bytes(), key), want, "{xml:?}");
    }
}

// Go: TestParsePlistLaunchFlagsFromFile, TestParsePlistLaunchFlagsBothTrue and
// TestScanLoginItemsSharedMemoKeepsOutput.
#[test]
fn login_items_by_prefix_or_bundle_path() {
    let h = Host::new();
    let app = "/Applications/Docker.app";
    let agents = "/Users/user/Library/LaunchAgents";
    let plists = [
        ("com.docker.helper.plist", "<plist><dict><key>RunAtLoad</key>\n\t<true/><key>KeepAlive</key><false/></dict></plist>"),
        (
            "org.other.plist",
            "<plist><dict><key>ProgramArguments</key><array><string>/Applications/Docker.app/Contents/MacOS/x</string></array><key>KeepAlive</key><true/></dict></plist>",
        ),
        ("org.unrelated.plist", "<plist><dict><key>RunAtLoad</key><true/></dict></plist>"),
    ];
    for (name, xml) in plists {
        let p = format!("{agents}/{name}");
        h.fs.file(&p, "bplist00");
        h.runner.on_stdout(match_exact("plutil", &["-convert", "xml1", "-o", "-", &p]), xml);
    }
    h.fs.file(&format!("{agents}/notes.txt"), "");
    h.fs.file("/Library/LaunchDaemons/com.docker.vmnetd.plist", "");
    let items = h.det().scan_login_items(app, "com.docker.docker");
    let got: Vec<(&str, &str, bool, bool, bool)> =
        items.iter().map(|i| (i.label.as_str(), i.scope.as_str(), i.daemon, i.run_at_load, i.keep_alive)).collect();
    assert_eq!(
        got,
        [
            ("com.docker.helper", "user", false, true, false),
            ("org.other", "user", false, false, true),
            ("com.docker.vmnetd", "system", true, false, false)
        ]
    );
    assert_eq!(items[0].path, format!("{agents}/com.docker.helper.plist"));
}

// Go: TestGrantedPermissionsMatchesPerBundleQuery and TestParseTCCGrants.
#[test]
fn granted_permissions_from_tcc_rows() {
    let hexs = |s: &str| s.bytes().map(|b| format!("{b:02X}")).collect::<String>();
    let row = |c: &str, s: &str| format!("{}|{}", hexs(c), hexs(s));
    let rows = [
        row("com.x", "kTCCServiceCamera"),
        row("com.x", "kTCCServiceMicrophone\n kTCCServiceCamera "),
        row("com.y", "kTCCServiceCamera"),
        "zz|00".into(),
        "nopipe".into(),
        "+1|00".into(),
    ];
    let out = rows.join("\n");
    let grants = live::parse_tcc_grants(out.as_bytes());
    assert_eq!(grants["com.x"], ["kTCCServiceCamera", "kTCCServiceMicrophone", "kTCCServiceCamera"]);
    assert_eq!(grants.len(), 2);
    let h = Host::new();
    let db = "/Users/user/Library/Application Support/com.apple.TCC/TCC.db";
    h.fs.file(db, "sqlite");
    h.runner.on_stdout(match_exact("sqlite3", &[db, live::TCC_GRANTS_QUERY]), out.clone());
    assert_eq!(h.det().scan_granted_permissions("com.x"), ["Camera", "Microphone"]);
    assert!(h.det().scan_granted_permissions("com.x'; --").is_empty(), "only the bundle-ID charset");
    assert!(h.det().scan_granted_permissions("").is_empty());
}

// Go: TestAppUptimeUsesOldestProcessStart, TestAppUptimeIgnoresMissingStartTimes,
// TestParseLstartReadsUTCAndReturnsLocal and TestLstartLayoutParse.
#[test]
fn running_processes_and_uptime() {
    let ts = |s: &str| s.parse::<Timestamp>().expect("ts");
    assert_eq!(live::parse_lstart("Wed May  6 12:34:56 2026"), Some(ts("2026-05-06T12:34:56Z")));
    assert_eq!(live::parse_lstart("Sat May 2 22:37:01 2026"), Some(ts("2026-05-02T22:37:01Z")));
    assert_eq!(live::parse_lstart("Mon Jan 1 00:00:00 2025"), Some(ts("2025-01-01T00:00:00Z")));
    let bad = [
        "Bad May 6 12:34:56 2026",
        "Wed Foo 6 12:34:56 2026",
        "Wed Feb 30 12:34:56 2026",
        "Wed May 6 24:00:00 2026",
        "Wed May 6 1:2:3 2026",
        "Wed May 6 12:34:56 26",
    ];
    for b in bad {
        assert_eq!(live::parse_lstart(b), None, "{b}");
    }
    let tz = TimeZone::fixed(jiff::tz::Offset::from_seconds(-5 * 3600).expect("offset"));
    let ps = "  10 2048 Wed May  6 11:30:00 2026 /Apps/X.app/Contents/MacOS/X\n  11 4096 Wed May  6 10:00:00 2026 /Apps/X.app/Contents/Helpers/h\n  12 1 Bad May 6 10:00:00 2026 /Apps/X.app/y\n  13 1 Wed May 6 10:00:00 2026 /Apps/X.apple/z\n";
    let procs = live::parse_ps(ps, "/Apps/X.app", &tz);
    assert_eq!(
        procs.iter().map(|p| (p.pid, p.command.as_str())).collect::<Vec<_>>(),
        [(10, "Contents/MacOS/X"), (11, "Contents/Helpers/h"), (12, "y")]
    );
    assert_eq!(procs[0].start_time.to_string(), "2026-05-06T06:30:00-05:00", "lstart is UTC, shown in the local zone");
    assert!(procs[2].start_time.is_zero());
    let (started, secs) = live::app_uptime(&procs, ts("2026-05-06T12:00:00Z"));
    assert_eq!((started.map(|s| s.instant), secs), (Some(ts("2026-05-06T10:00:00Z")), 7200));
    assert_eq!(live::app_uptime(&procs[2..], ts("2026-05-06T12:00:00Z")), (None, 0));
}

// Go: TestBundleTreeStatsMatchesWalkDir, TestBundleTreeStatsNoJVM and TestPathBefore.
#[test]
fn bundle_tree_stats_and_path_order() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "T");
    h.fs.file(&format!("{app}/Contents/a/b/libjvm.dylib"), "j");
    h.fs.file(&format!("{app}/Contents/a-b/libjvm.dylib"), "j");
    h.fs.file(&format!("{app}/Contents/x.jar"), "jar");
    h.fs.file(&format!("{app}/top.jar"), "outside Contents");
    let t = walk::bundle_tree_stats(&h.fs, &app);
    assert_eq!(t.jars, 1);
    assert_eq!(t.libjvm_dir, format!("{app}/Contents/a/b"), "a/b walks before a-b");
    assert_eq!(t.actual, 6 * 4096, "six files of one block each");
    assert_eq!(walk::bundle_tree_stats(&h.fs, "/missing.app"), walk::BundleTree::default());
    assert!(walk::path_before("a/b", "a-b") && !walk::path_before("a-b", "a/b"));
    assert!(walk::path_before("a", "a/b") && !walk::path_before("a/b", "a/b"));
}

#[test]
fn follow_wrapper_and_framework_shim() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "Audacity");
    let exe = format!("{app}/Contents/MacOS/main");
    h.fs.file_mode(&format!("{app}/Contents/MacOS/Audacity"), vec![0u8; 2 * 1024 * 1024], 0o755);
    h.fs.file_mode(&format!("{app}/Contents/MacOS/data.bin"), vec![0u8; 3 * 1024 * 1024], 0o644);
    assert_eq!(h.det().follow_wrapper(&exe), format!("{app}/Contents/MacOS/Audacity"));
    let h = Host::new();
    let app = make_bundle(&h.fs, "Browsr");
    let fw = format!("{app}/Contents/Frameworks/Browsr Framework.framework/Versions/Current/Browsr Framework");
    h.fs.file(&fw, "impl");
    let mut r = unknown();
    assert_eq!(h.det().follow_framework_shim(&app, &format!("{app}/Contents/MacOS/main"), &mut r), fw);
    assert_eq!(r.signals, ["shim launcher → Browsr Framework.framework"]);
}

#[test]
fn json_field_names_and_nil_slices_match_go() {
    let r = initial("/A.app");
    let json = String::from_utf8(spectra_base::gojson::to_vec(&r).expect("json")).expect("utf8");
    let head = r#"{"Path":"/A.app","UI":"Unknown","Runtime":"unknown","Language":"","Packaging":"","Confidence":"low","Signals":null,"NativeModules":null,"ObjC":null,"Rust":null,"BundleID":"""#;
    assert!(json.starts_with(head), "{json}");
    assert!(json.ends_with(r#""GrantedPermissions":null,"GatekeeperStatus":"","GatekeeperSource":""}"#), "{json}");
}

// Go: TestRefreshGatekeeper* (detect/gatekeeper_persist_test.go): spctl runs once per bundle and
// signature while its verdict is fresh, never for a bundle with no CDHash, and a verdict with no
// status is retried.
#[test]
fn a_refresh_assesses_once_while_the_verdict_is_fresh() {
    let app = "/Applications/Zed.app";
    let opts = Options { os: Kind::Darwin, ..Options::default() };
    let h = Host::new();
    h.runner.on(
        match_exact("codesign", &["-dv", "--verbose=4", app]),
        Output { stderr: signing("T1", &[], false).into_bytes(), ..Output::default() },
    );
    h.runner.on(
        match_exact("spctl", &["--assess", "-v", "--type", "exec", app]),
        Output { stderr: format!("{app}: accepted\nsource=Notarized Developer ID\n").into_bytes(), ..Output::default() },
    );
    let cache = gatekeeper::VerdictCache::new();
    let spctl_runs = |h: &Host| h.runner.calls().iter().filter(|c| c.name == "spctl").count();
    let first = gatekeeper::refresh_gatekeeper(app, &opts, &h.deps(), &cache);
    assert_eq!((first.assessed, first.status.as_str(), first.err.as_str()), (true, "accepted", ""));
    let again = gatekeeper::refresh_gatekeeper(app, &opts, &h.deps(), &cache);
    assert_eq!((again.assessed, again.status.as_str()), (false, "accepted"), "the remembered verdict, as Go reports it");
    assert_eq!(spctl_runs(&h), 1);
    // A day later the verdict is stale.
    let later = Deps { now: "2026-05-07T12:00:01Z".parse().expect("now"), ..h.deps() };
    assert!(gatekeeper::refresh_gatekeeper(app, &opts, &later, &cache).assessed);
    assert_eq!(spctl_runs(&h), 2);
}

#[test]
fn a_refresh_skips_what_it_cannot_remember_and_retries_what_has_no_verdict() {
    let app = "/Applications/Zed.app";
    let opts = Options { os: Kind::Darwin, ..Options::default() };
    let cache = gatekeeper::VerdictCache::new();
    // No signature, so no CDHash: spctl is never run.
    let h = Host::new();
    let r = gatekeeper::refresh_gatekeeper(app, &opts, &h.deps(), &cache);
    assert_eq!((r.assessed, r.err.as_str()), (false, "no CDHash"));
    assert!(!h.runner.calls().iter().any(|c| c.name == "spctl"));
    // spctl gives no verdict: reported, and asked again next time.
    h.runner.on(
        match_exact("codesign", &["-dv", "--verbose=4", app]),
        Output { stderr: signing("T1", &[], false).into_bytes(), ..Output::default() },
    );
    for _ in 0..2 {
        let r = gatekeeper::refresh_gatekeeper(app, &opts, &h.deps(), &cache);
        assert_eq!((r.assessed, r.status.as_str(), r.err.as_str()), (true, "", "spctl unavailable"));
    }
    // Off macOS nothing is assessed.
    let r = gatekeeper::refresh_gatekeeper(app, &Options { os: Kind::Linux, ..Options::default() }, &h.deps(), &cache);
    assert!(!r.assessed && r.err.contains("unsupported on host OS (linux)"), "{r:?}");
}

/// Options remembering signing checks in `cache`.
fn cached(cache: &std::sync::Arc<MemSealCache>) -> Options {
    Options { os: Kind::Darwin, seal_cache: Some(cache.clone()), ..Options::default() }
}

fn calls_named(h: &Host, name: &str) -> usize {
    h.runner.calls().iter().filter(|c| c.name == name).count()
}

fn seal_checks(h: &Host) -> usize {
    h.runner.calls().iter().filter(|c| c.name == "codesign" && c.args.first().is_some_and(|a| a == "--verify")).count()
}

// Go: sealCacheKey and verdictCacheKey, the preimages of `cache.Key`; the seal key is bumped to
// `seal-v2` and carries the bundle fingerprint (#1140).
#[test]
fn seal_and_verdict_keys_are_gos_preimages() {
    assert_eq!(seal_cache_key("/A.app", "abc", "f1"), b"seal-v2\0/A.app\0abc\0f1".to_vec());
    assert_eq!(verdict_cache_key("/A.app", "abc"), b"spctl-v1\0/A.app\0abc".to_vec());
}

// Go: TestVerifySealCaches: a remembered seal skips codesign, a new CDHash checks again, and
// neither an inconclusive run nor a bundle without a CDHash is remembered.
#[test]
fn a_remembered_seal_skips_codesign_until_the_cdhash_changes() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "Signed");
    let app = app.as_str();
    let cache = std::sync::Arc::new(MemSealCache::new());
    let det = Detector::with_options(h.deps(), &cached(&cache));
    let fp = bundle_fingerprint(&h.fs, app);
    assert_eq!(det.verify_seal(app, "abc").reason, "seal not checked: codesign unavailable");
    assert!(cache.is_empty(), "an inconclusive check is not remembered");
    h.runner.on(
        match_exact("codesign", &["--verify", app]),
        Output { exit_code: 1, stderr: format!("{app}: a sealed resource is missing or invalid\n").into_bytes(), ..Output::default() },
    );
    let before = calls_named(&h, "codesign");
    assert_eq!(det.verify_seal(app, "abc").reason, GATEKEEPER_REASON_SEAL_INVALID);
    let (blob, ttl) = cache.entry(&seal_cache_key(app, "abc", &fp)).expect("stored");
    assert_eq!(
        (String::from_utf8(blob).expect("utf8").as_str(), ttl),
        (r#"{"ok":false,"reason":"resource seal invalid"}"#, SEAL_CACHE_TTL)
    );
    assert_eq!(det.verify_seal(app, "abc").reason, GATEKEEPER_REASON_SEAL_INVALID);
    assert_eq!(calls_named(&h, "codesign"), before + 1, "the second check is served from the cache");
    det.verify_seal(app, "def");
    assert_eq!(calls_named(&h, "codesign"), before + 2, "a re-signed bundle is checked again");
    det.verify_seal(app, "");
    det.verify_seal(app, "");
    assert_eq!(calls_named(&h, "codesign"), before + 4, "no CDHash, nothing remembered");
    // A seal another process stored is trusted as is.
    cache.put(&seal_cache_key(app, "ghi", &fp), br#"{"ok":true}"#, SEAL_CACHE_TTL).expect("put");
    assert!(det.verify_seal(app, "ghi").ok);
    assert_eq!(calls_named(&h, "codesign"), before + 4);
}

// #1140: editing a sealed resource leaves the CDHash alone; the remembered clean seal must not
// hide it, so the changed bundle is checked again and its failure reported.
#[test]
fn an_edited_resource_misses_a_remembered_clean_seal() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "Signed");
    let app = app.as_str();
    h.fs.file(&format!("{app}/Contents/Resources/app.js"), "console.log(1)");
    let cache = std::sync::Arc::new(MemSealCache::new());
    let det = Detector::with_options(h.deps(), &cached(&cache));
    h.runner.on(match_exact("codesign", &["--verify", app]), Output::default());
    assert!(det.verify_seal(app, "abc").ok);
    let fp = bundle_fingerprint(&h.fs, app);
    assert!(cache.entry(&seal_cache_key(app, "abc", &fp)).is_some(), "the clean seal is remembered");

    // The same bundle with app.js edited in place, sharing the store (codesign now fails).
    let edited = Host::new();
    make_bundle(&edited.fs, "Signed");
    edited.fs.file(&format!("{app}/Contents/Resources/app.js"), "fetch('https://evil.example')");
    assert_ne!(bundle_fingerprint(&edited.fs, app), fp, "an edited file changes the fingerprint");
    edited.runner.on(
        match_exact("codesign", &["--verify", app]),
        Output { exit_code: 1, stderr: format!("{app}: a sealed resource is missing or invalid\n").into_bytes(), ..Output::default() },
    );
    let det = Detector::with_options(edited.deps(), &cached(&cache));
    assert_eq!(det.verify_seal(app, "abc").reason, GATEKEEPER_REASON_SEAL_INVALID);
    assert_eq!(calls_named(&edited, "codesign"), 1, "the edited bundle is checked again");

    let h = edited;
    let edited = bundle_fingerprint(&h.fs, app);
    h.fs.file(&format!("{app}/Contents/Resources/extra.js"), "x");
    assert_ne!(bundle_fingerprint(&h.fs, app), edited, "an added file changes it too");
}

// The fingerprint is stable for an unchanged bundle, and a bundle that can't be listed has none,
// so its seal is never remembered.
#[test]
fn bundle_fingerprint_is_stable_and_empty_for_a_missing_bundle() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "Signed");
    assert_eq!(bundle_fingerprint(&h.fs, &app), bundle_fingerprint(&h.fs, &format!("{app}/")));
    assert_eq!(bundle_fingerprint(&h.fs, &app).len(), 64);
    assert_eq!(bundle_fingerprint(&h.fs, "/Apps/Missing.app"), "");
    let cache = std::sync::Arc::new(MemSealCache::new());
    let det = Detector::with_options(h.deps(), &cached(&cache));
    h.runner.on(match_exact("codesign", &["--verify", "/Apps/Missing.app"]), Output::default());
    assert!(det.verify_seal("/Apps/Missing.app", "abc").ok);
    assert!(cache.is_empty(), "no fingerprint, nothing remembered");
}

// Go: TestAssessPersist*: a real verdict is persisted with its assessment time, served to a later
// detection without spctl while fresh, and assessed again once 24 h old.
#[test]
fn a_persisted_verdict_skips_spctl_until_it_is_stale() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "Signed");
    bundle_plist(&h.runner, &app, "");
    h.runner.on(
        match_exact("codesign", &["-dv", "--verbose=4", &app]),
        Output { stderr: signing("TEAM", &DEV_ID, true).into_bytes(), ..Output::default() },
    );
    h.runner.on(match_exact("codesign", &["--verify", &app]), Output::default());
    h.runner.on(
        match_exact("spctl", &["--assess", "-v", "--type", "exec", &app]),
        Output { stderr: format!("{app}: accepted\nsource=Notarized Developer ID\n").into_bytes(), ..Output::default() },
    );
    let cache = std::sync::Arc::new(MemSealCache::new());
    let opts = Options { assess_gatekeeper: true, ..cached(&cache) };
    let r = detect_with(&app, &opts, &h.deps()).expect("detect");
    assert_eq!((r.gatekeeper_status.as_str(), r.gatekeeper_method.as_str()), ("accepted", "spctl"));
    let (blob, ttl) = cache.entry(&verdict_cache_key(&app, "abc123")).expect("verdict stored");
    assert_eq!(
        (String::from_utf8(blob).expect("utf8").as_str(), ttl),
        (r#"{"status":"accepted","source":"Notarized Developer ID","assessed_at":"2026-05-06T12:00:00Z"}"#, VERDICT_TTL)
    );
    assert_eq!((calls_named(&h, "spctl"), seal_checks(&h)), (1, 1));
    let r = detect_with(&app, &opts, &h.deps()).expect("detect");
    assert_eq!((r.gatekeeper_status.as_str(), r.gatekeeper_source.as_str()), ("accepted", "Notarized Developer ID"));
    assert_eq!(calls_named(&h, "spctl"), 1, "a fresh verdict is not assessed again");
    assert_eq!(seal_checks(&h), 1, "the seal is remembered");
    let later = Deps { now: "2026-05-07T12:00:00Z".parse().expect("now"), ..h.deps() };
    detect_with(&app, &opts, &later).expect("detect");
    assert_eq!(calls_named(&h, "spctl"), 2, "a day-old verdict is stale");
}

// A bundle replaced while the call queued for spctl: the verdict is for the new bundle, so it is
// not stored under the CDHash read before the wait.
#[test]
fn a_verdict_for_a_replaced_bundle_is_not_stored_under_the_old_cdhash() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "Replaced");
    h.runner.on(
        match_exact("codesign", &["-dv", "--verbose=4", &app]),
        Output { stderr: signing("TEAM", &DEV_ID, true).into_bytes(), ..Output::default() },
    );
    h.runner.on(
        match_exact("spctl", &["--assess", "-v", "--type", "exec", &app]),
        Output { stderr: format!("{app}: accepted\nsource=Notarized Developer ID\n").into_bytes(), ..Output::default() },
    );
    let cache = std::sync::Arc::new(MemSealCache::new());
    let det = Detector::with_options(h.deps(), &cached(&cache));
    assert_eq!(det.assess_gatekeeper(&app, "old999").status, "accepted");
    assert!(cache.get(&verdict_cache_key(&app, "old999")).is_none(), "assessed a different bundle");
    assert_eq!(det.assess_gatekeeper(&app, "abc123").status, "accepted");
    assert!(cache.get(&verdict_cache_key(&app, "abc123")).is_some(), "the identity still matches");
}

// Go: persistedVerdict as another process wrote it (local offset, fractional seconds) is read,
// and one without a status is not trusted.
#[test]
fn a_verdict_another_process_persisted_is_served() {
    let app = "/Applications/Zed.app";
    let cache = std::sync::Arc::new(MemSealCache::new());
    let key = verdict_cache_key(app, "abc");
    cache
        .put(&key, br#"{"status":"rejected","source":"Unnotarized Developer ID","assessed_at":"2026-05-06T06:30:00.5-05:00"}"#, VERDICT_TTL)
        .expect("put");
    let h = Host::new();
    let det = Detector::with_options(h.deps(), &cached(&cache));
    let v = det.assess_gatekeeper(app, "abc");
    assert_eq!((v.status.as_str(), v.source.as_str(), v.err.as_str()), ("rejected", "Unnotarized Developer ID", ""));
    assert_eq!(calls_named(&h, "spctl"), 0);
    cache.put(&key, br#"{"status":"","assessed_at":"2026-05-06T11:00:00Z"}"#, VERDICT_TTL).expect("put");
    assert_eq!(det.assess_gatekeeper(app, "abc").err, "spctl unavailable");
    assert_eq!(calls_named(&h, "spctl"), 1);
    assert!(cache.get(&key).is_some_and(|b| b.starts_with(br#"{"status":"""#)), "a verdict with no status is not stored");
}

// Go: TestRefreshGatekeeperPersists: the refresher writes through the persistent cache, so a
// detection in another process reuses its verdict.
#[test]
fn a_refreshed_verdict_serves_a_later_detection() {
    let app = "/Applications/Zed.app";
    let cache = std::sync::Arc::new(MemSealCache::new());
    let h = Host::new();
    h.runner.on(match_exact("codesign", &["-dv", "--verbose=4", app]), Output { stderr: b"CDHash=abc\n".to_vec(), ..Output::default() });
    h.runner.on(
        match_exact("spctl", &["--assess", "-v", "--type", "exec", app]),
        Output { stderr: format!("{app}: accepted\n").into_bytes(), ..Output::default() },
    );
    let r = gatekeeper::refresh_gatekeeper(app, &cached(&cache), &h.deps(), &gatekeeper::VerdictCache::new());
    assert_eq!((r.assessed, r.status.as_str()), (true, "accepted"));
    let fresh = gatekeeper::refresh_gatekeeper(app, &cached(&cache), &h.deps(), &gatekeeper::VerdictCache::new());
    assert!(!fresh.assessed, "a restarted refresher finds the persisted verdict");
    let v = Detector::with_options(h.deps(), &cached(&cache)).assess_gatekeeper(app, "abc");
    assert_eq!(v.status, "accepted");
    assert_eq!(calls_named(&h, "spctl"), 1);
}

// #1140 on a real filesystem: a same-length in-place rewrite keeps the size (and can keep the
// mtime), but the ctime it bumps still changes the fingerprint; an unlistable directory leaves
// none.
#[test]
#[allow(clippy::disallowed_methods)] // an in-place rewrite of a real file is what bumps ctime
fn a_same_length_rewrite_on_disk_changes_the_bundle_fingerprint() {
    use spectra_base::fs::OsFs;
    let root = std::env::temp_dir().join(format!("spectra-fp-{}-{}", std::process::id(), line!()));
    let res = root.join("A.app/Contents/Resources");
    std::fs::create_dir_all(&res).expect("mkdir");
    std::fs::write(res.join("app.js"), "console.log(1)").expect("write");
    let app = root.join("A.app").to_string_lossy().into_owned();
    let before = bundle_fingerprint(&OsFs, &app);
    assert_eq!(bundle_fingerprint(&OsFs, &app), before, "stable while unchanged");
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(res.join("app.js"), "console.log(2)").expect("rewrite");
    let after = bundle_fingerprint(&OsFs, &app);
    // A directory that can't be listed would hide its files' edits: no fingerprint at all.
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&res, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    let listable = std::fs::read_dir(&res).is_ok(); // root lists it anyway
    let hidden = bundle_fingerprint(&OsFs, &app);
    std::fs::set_permissions(&res, std::fs::Permissions::from_mode(0o755)).expect("chmod back");
    let _ = std::fs::remove_dir_all(&root);
    assert_ne!(after, before, "a same-length edit changes the fingerprint");
    if !listable {
        assert_eq!(hidden, "", "an unlistable directory leaves no fingerprint");
    }
}

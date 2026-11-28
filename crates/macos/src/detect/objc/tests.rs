use super::*;

#[derive(Default)]
struct Fake {
    libs: Option<Vec<String>>,
    plist: Option<Vec<u8>>,
    entitlements: Option<Vec<String>>,
}

impl ObjCSources for Fake {
    fn linked_libraries(&self, _: &str) -> Option<Vec<String>> {
        self.libs.clone()
    }
    fn plist_xml(&self, _: &str) -> Option<Vec<u8>> {
        self.plist.clone()
    }
    fn entitlements(&self, _: &str) -> Option<Vec<String>> {
        self.entitlements.clone()
    }
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn appkit(packaging: &str) -> Result {
    Result { ui: "AppKit".into(), runtime: "ObjC".into(), packaging: packaging.into(), ..Result::default() }
}

const APP: &str = "/Applications/FakeObjC.app";

// Go: TestInspectObjCAppBuildsProfileFromInjectedSources.
#[test]
fn builds_profile_from_injected_sources() {
    let plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>NSPrincipalClass</key><string>NSApplication</string>
<key>NSMainNibFile</key><string>MainMenu</string>
<key>CFBundleDocumentTypes</key><array>
  <dict>
    <key>CFBundleTypeName</key><string>Spectra Trace</string>
    <key>CFBundleTypeRole</key><string>Editor</string>
    <key>CFBundleTypeExtensions</key><array><string>trace</string><string>sptrace</string><string>trace</string></array>
  </dict>
</array>
<key>CFBundleURLTypes</key><array>
  <dict><key>CFBundleURLSchemes</key><array><string>spectra</string><string>spectra-debug</string></array></dict>
</array>
<key>NSServices</key><array>
  <dict><key>NSPortName</key><string>SpectraService</string></dict>
</array>
</dict></plist>"#;
    let src = Fake {
        libs: Some(strs(&[
            "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",
            "/System/Library/Frameworks/Security.framework/Versions/A/Security",
            "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",
        ])),
        plist: Some(plist.to_vec()),
        entitlements: Some(strs(&["com.apple.security.network.client", "com.apple.security.automation.apple-events"])),
    };
    let got = inspect_objc_app(APP, "/x", &appkit("Sparkle"), &src, &|_| false).expect("profile");
    assert_eq!(got.linked_frameworks, Some(strs(&["AppKit", "Security"])));
    assert_eq!((got.principal_class.as_str(), got.main_nib_file.as_str()), ("NSApplication", "MainMenu"));
    assert_eq!(
        got.document_types,
        Some(vec![ObjCDocumentType { name: "Spectra Trace".into(), role: "Editor".into(), extensions: strs(&["sptrace", "trace"]) }])
    );
    assert_eq!(got.url_schemes, Some(strs(&["spectra", "spectra-debug"])));
    assert_eq!(got.services, Some(strs(&["SpectraService"])));
    assert_eq!(got.automation_entitlements, strs(&["com.apple.security.automation.apple-events"]));
    assert_eq!(got.update_mechanism, "Sparkle");
}

// Go: TestInspectObjCAppIgnoresMissingOptionalSources.
#[test]
fn ignores_missing_optional_sources() {
    assert_eq!(inspect_objc_app(APP, "/x", &appkit(""), &Fake::default(), &|_| false), None);
}

// Go: TestScanObjCInspectionOnlyRunsForPlainAppKitObjC.
#[test]
fn only_plain_appkit_objc_gets_a_profile() {
    let fs = spectra_base::fs::RootedFs::new("/nonexistent-objc-root");
    let runner = spectra_base::proc::FakeRunner::new();
    let env = spectra_base::env::MapEnv::default();
    let tz = jiff::tz::TimeZone::UTC;
    let det = Detector::new(crate::detect::Deps { fs: &fs, runner: &runner, env: &env, tz: &tz, now: jiff::Timestamp::UNIX_EPOCH });
    let swift = Result { ui: "AppKit+Swift".into(), runtime: "Swift".into(), ..Result::default() };
    assert_eq!(det.scan_objc_inspection(APP, "/x", &swift), None);
    assert!(runner.calls().is_empty(), "no tool runs for a Swift app");
}

// Go: TestObjCUpdateMechanismFallsBackToBundleMarkers.
#[test]
fn update_mechanism_falls_back_to_bundle_markers() {
    let src = Fake {
        plist: Some(
            br#"<?xml version="1.0"?><plist version="1.0"><dict><key>NSPrincipalClass</key><string>NSApplication</string></dict></plist>"#
                .to_vec(),
        ),
        ..Fake::default()
    };
    let sparkle = format!("{APP}/Contents/Frameworks/Sparkle.framework");
    let got = inspect_objc_app(APP, "/x", &appkit(""), &src, &|p| p == sparkle).expect("profile");
    assert_eq!(got.update_mechanism, "Sparkle");
    let mas = format!("{APP}/Contents/_MASReceipt");
    assert_eq!(inspect_objc_app(APP, "/x", &appkit(""), &src, &|p| p == mas).expect("profile").update_mechanism, "MAS");
}

// Go: TestParseEntitlementKeys.
#[test]
fn parse_entitlement_keys_keeps_true_booleans() {
    let xml = br#"<?xml version="1.0"?><plist version="1.0"><dict>
<key>com.apple.security.app-sandbox</key><true/>
<key>com.apple.security.network.client</key><false/>
<key>com.apple.security.automation.apple-events</key><true/>
</dict></plist>"#;
    assert_eq!(parse_entitlement_keys(xml), strs(&["com.apple.security.app-sandbox", "com.apple.security.automation.apple-events"]));
    assert!(parse_entitlement_keys(b"").is_empty());
}

#[test]
fn services_fall_back_through_port_message_and_menu_item() {
    let xml = br#"<plist><dict><key>NSServices</key><array>
<dict><key>NSMessage</key><string>doIt</string></dict>
<dict><key>NSMenuItem</key><string>Menu</string></dict>
<dict><key>Other</key><string>x</string></dict>
</array></dict></plist>"#;
    assert_eq!(parse_objc_plist(xml).expect("plist").services, strs(&["Menu", "doIt"]));
    assert_eq!(objc_framework_names(&strs(&["/usr/lib/libobjc.A.dylib", "@rpath/X.framework/X", ".framework/Y"])), strs(&["X"]));
}

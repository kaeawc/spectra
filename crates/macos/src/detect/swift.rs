//! Swift runtime, Apple framework and app-group signals (Go's `swift.go`).

use std::collections::BTreeSet;

use super::{SwiftInspection, gopath};
use crate::codesignout::go_space;

/// The Swift profile of a bundle from the libraries its executable links and its app groups;
/// `None` without a Swift runtime, SwiftUI or app groups.
pub fn inspect_swift_app(libs: &[String], app_groups: Vec<String>) -> Option<SwiftInspection> {
    if libs.is_empty() {
        return None;
    }
    let mut s = SwiftInspection {
        runtime_libraries: swift_runtime_libraries(libs),
        apple_frameworks: apple_frameworks(libs),
        app_groups,
        ..SwiftInspection::default()
    };
    let has = |name: &str| s.apple_frameworks.binary_search_by(|f| f.as_str().cmp(name)).is_ok();
    let (ui, intents, capture) = (has("SwiftUI.framework"), has("AppIntents.framework"), has("ScreenCaptureKit.framework"));
    s.uses_swift_ui = ui;
    s.uses_app_intents = intents;
    s.uses_screen_capture = capture;
    if s.runtime_libraries.is_empty() && !s.uses_swift_ui && s.app_groups.is_empty() {
        return None;
    }
    Some(s)
}

/// `libswift*.dylib` basenames, sorted and unique.
pub fn swift_runtime_libraries(libs: &[String]) -> Vec<String> {
    let seen: BTreeSet<String> =
        libs.iter().map(|l| gopath::base(l)).filter(|b| b.starts_with("libswift") && b.ends_with(".dylib")).collect();
    seen.into_iter().collect()
}

/// The `<Name>.framework` of every Apple framework path, sorted and unique.
pub fn apple_frameworks(libs: &[String]) -> Vec<String> {
    let seen: BTreeSet<String> = libs
        .iter()
        .filter(|l| is_apple_framework_path(l))
        .filter_map(|l| l.split('/').find(|p| p.ends_with(".framework")).map(str::to_string))
        .collect();
    seen.into_iter().collect()
}

fn is_apple_framework_path(lib: &str) -> bool {
    lib.starts_with("/System/Library/Frameworks/")
        || lib.starts_with("/System/iOSSupport/System/Library/Frameworks/")
        || lib.starts_with("/System/Library/PrivateFrameworks/")
}

/// RE2's `\s`.
fn re_space(c: u8) -> bool {
    matches!(c, b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')
}

const GROUPS_KEY: &str = "<key>com.apple.security.application-groups</key>";

/// The `com.apple.security.application-groups` strings of an entitlements plist, sorted and
/// unique: Go's `(?s)<key>...application-groups</key>\s*<array>(.*?)</array>` and then
/// `<string>\s*([^<]+?)\s*</string>` over the block, trimmed.
pub fn application_groups(xml: &str) -> Vec<String> {
    let Some(block) = groups_block(xml) else { return Vec::new() };
    let mut seen = BTreeSet::new();
    let mut rest = block;
    while let Some(i) = rest.find("<string>") {
        let after = &rest[i + "<string>".len()..];
        let content_len = after.find('<').unwrap_or(after.len());
        let (content, tail) = after.split_at(content_len);
        if !content.is_empty() && tail.starts_with("</string>") {
            let group = content.trim_matches(go_space);
            if !group.is_empty() {
                seen.insert(group.to_string());
            }
            rest = &tail["</string>".len()..];
        } else {
            rest = after;
        }
    }
    seen.into_iter().collect()
}

/// The text between `<array>` and the first `</array>` after the first groups key followed only
/// by whitespace and `<array>`.
fn groups_block(xml: &str) -> Option<&str> {
    let mut from = 0;
    while let Some(i) = xml[from..].find(GROUPS_KEY) {
        let after = &xml[from + i + GROUPS_KEY.len()..];
        let skipped = after.bytes().take_while(|c| re_space(*c)).count();
        if let Some(body) = after[skipped..].strip_prefix("<array>")
            && let Some(end) = body.find("</array>")
        {
            return Some(&body[..end]);
        }
        from += i + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::parse_otool_libraries;

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    // Go: TestInspectSwiftAppCollectsRuntimeFrameworksAndAppGroups.
    #[test]
    fn collects_runtime_frameworks_and_app_groups() {
        let libs = strs(&[
            "/usr/lib/libobjc.A.dylib",
            "/usr/lib/swift/libswiftCore.dylib",
            "/usr/lib/swift/libswiftDispatch.dylib",
            "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",
            "/System/Library/Frameworks/AppIntents.framework/Versions/A/AppIntents",
            "/System/Library/Frameworks/ScreenCaptureKit.framework/Versions/A/ScreenCaptureKit",
            "/System/Library/Frameworks/SwiftUI.framework/Versions/A/SwiftUI",
            "/System/Library/PrivateFrameworks/WorkflowKit.framework/Versions/A/WorkflowKit",
            "@rpath/PrivateVendor.framework/PrivateVendor",
        ]);
        let got = inspect_swift_app(&libs, strs(&["group.com.example.fake", "group.com.example.shared"])).expect("swift");
        assert_eq!(got.runtime_libraries, strs(&["libswiftCore.dylib", "libswiftDispatch.dylib"]));
        assert_eq!(
            got.apple_frameworks,
            strs(&["AppIntents.framework", "AppKit.framework", "ScreenCaptureKit.framework", "SwiftUI.framework", "WorkflowKit.framework"])
        );
        assert!(got.uses_swift_ui && got.uses_app_intents && got.uses_screen_capture);
        assert_eq!(got.app_groups, strs(&["group.com.example.fake", "group.com.example.shared"]));
    }

    // Go: TestInspectSwiftAppDetectsAppKitSwiftWithoutSwiftUI.
    #[test]
    fn appkit_swift_without_swiftui() {
        let libs = strs(&[
            "/usr/lib/swift/libswiftCore.dylib",
            "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",
            "/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit",
        ]);
        let got = inspect_swift_app(&libs, Vec::new()).expect("swift");
        assert!(!got.uses_swift_ui);
        assert_eq!(got.runtime_libraries, strs(&["libswiftCore.dylib"]));
        assert_eq!(got.apple_frameworks, strs(&["AppKit.framework", "WebKit.framework"]));
    }

    // Go: TestInspectSwiftAppReturnsNilWithoutSwiftSignals.
    #[test]
    fn none_without_swift_signals() {
        assert_eq!(inspect_swift_app(&strs(&["/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit"]), Vec::new()), None);
        assert_eq!(inspect_swift_app(&[], strs(&["group.x"])), None, "no libraries, no inspection");
    }

    // Go: TestParseOtoolLibraries.
    #[test]
    fn parse_otool_libraries_skips_header() {
        let out = b"/Applications/App.app/Contents/MacOS/App:\n\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)\n\t@rpath/libswiftCore.dylib (compatibility version 1.0.0)\n";
        assert_eq!(parse_otool_libraries(out), strs(&["/usr/lib/libSystem.B.dylib", "@rpath/libswiftCore.dylib"]));
        assert!(parse_otool_libraries(b"").is_empty());
    }

    // Go: TestApplicationGroupsParsesEntitlementsXML.
    #[test]
    fn application_groups_parse_entitlements_xml() {
        let xml = r#"<plist><dict>
<key>com.apple.security.app-sandbox</key><true/>
<key>com.apple.security.application-groups</key>
<array>
    <string>group.com.example.shared</string>
    <string> TEAMID.com.example </string>
    <string></string>
    <string>group.com.example.shared</string>
</array>
<array><string>outside</string></array>
</dict></plist>"#;
        assert_eq!(application_groups(xml), strs(&["TEAMID.com.example", "group.com.example.shared"]));
        assert!(application_groups("<key>com.apple.security.application-groups</key><string>x</string>").is_empty());
    }
}

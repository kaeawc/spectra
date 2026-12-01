//! An app's bundle as `spectra --json <App.app>` describes it: what it's built with, how it's
//! signed, what it may do and has been allowed to do, what it installs and what it stores.

use std::time::Duration;

use serde::{Deserialize, Deserializer};

/// Spectra writes `null` for an empty list or map; read it as empty.
pub(crate) fn nullable<'de, D: Deserializer<'de>, T: Default + Deserialize<'de>>(
    d: D,
) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// An app's bundle, as the command layer's `inspect` reads it.
pub type Bundle = spectra_macos::detect::Result;

/// What the app keeps in the usual places.
pub type Storage = spectra_macos::detect::StorageFootprint;

/// The bundles inside it.
pub type Helpers = spectra_macos::detect::Helpers;

/// A size the page shows: a negative one, which nothing measures, as none.
fn bytes(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

static NO_STORAGE: Storage = Storage {
    application_support: 0,
    caches: 0,
    containers: 0,
    group_containers: 0,
    http_storages: 0,
    web_kit: 0,
    logs: 0,
    preferences: 0,
    total: 0,
    paths: Vec::new(),
};

static NO_HELPERS: Helpers = Helpers {
    helper_apps: Vec::new(),
    xpc_services: Vec::new(),
    plugins: Vec::new(),
};

/// The figures the page shows from what it keeps on disk.
pub trait StorageFigures {
    fn total_bytes(&self) -> u64;
    /// The places it keeps data, largest first, the empty ones left out.
    fn parts(&self) -> Vec<(&'static str, u64)>;
}

impl StorageFigures for Storage {
    fn total_bytes(&self) -> u64 {
        bytes(self.total)
    }

    fn parts(&self) -> Vec<(&'static str, u64)> {
        let mut v: Vec<(&'static str, u64)> = [
            ("Containers", self.containers),
            ("Group containers", self.group_containers),
            ("Application Support", self.application_support),
            ("Caches", self.caches),
            ("HTTP storage", self.http_storages),
            ("WebKit", self.web_kit),
            ("Logs", self.logs),
            ("Preferences", self.preferences),
        ]
        .into_iter()
        .map(|(n, b)| (n, bytes(b)))
        .filter(|(_, b)| *b > 0)
        .collect();
        v.sort_by_key(|p| std::cmp::Reverse(p.1));
        v
    }
}

/// Whether it carries any bundles of its own.
pub trait HelperFigures {
    fn is_empty(&self) -> bool;
}

impl HelperFigures for Helpers {
    fn is_empty(&self) -> bool {
        self.helper_apps.is_empty() && self.xpc_services.is_empty() && self.plugins.is_empty()
    }
}

/// The figures the page shows from a [`Bundle`].
pub trait BundleFigures {
    /// What it's built with: `Electron · Node+Chromium · TypeScript/JS`, repeats left out.
    fn built_with(&self) -> String;
    fn version(&self) -> String;
    fn size_bytes(&self) -> u64;
    /// What it keeps on disk; nothing when none was found.
    fn footprint(&self) -> &Storage;
    /// The bundles it carries; none when it has none.
    fn sub_bundles(&self) -> &Helpers;
}

impl BundleFigures for Bundle {
    fn built_with(&self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        for p in [
            self.ui.as_str(),
            self.runtime.as_str(),
            self.language.as_str(),
        ] {
            if !p.is_empty() && !parts.contains(&p) {
                parts.push(p);
            }
        }
        if parts.is_empty() {
            "Unknown".into()
        } else {
            parts.join(" · ")
        }
    }

    fn version(&self) -> String {
        match (self.app_version.is_empty(), self.build_number.is_empty()) {
            (true, _) => "Unknown".into(),
            (false, true) => self.app_version.clone(),
            (false, false) if self.build_number == self.app_version => self.app_version.clone(),
            (false, false) => format!("{} (build {})", self.app_version, self.build_number),
        }
    }

    fn size_bytes(&self) -> u64 {
        bytes(self.bundle_size_bytes)
    }

    fn footprint(&self) -> &Storage {
        self.storage.as_ref().unwrap_or(&NO_STORAGE)
    }

    fn sub_bundles(&self) -> &Helpers {
        self.helpers.as_ref().unwrap_or(&NO_HELPERS)
    }
}

/// A privacy permission's name, said plainly: `ScreenCapture` as "Screen recording".
pub fn permission_label(raw: &str) -> String {
    let known = match raw {
        "ScreenCapture" => "Screen recording",
        "Camera" => "Camera",
        "Microphone" => "Microphone",
        "Accessibility" => "Accessibility",
        "ListenEvent" => "Input monitoring",
        "PostEvent" => "Controlling the computer",
        "SystemPolicyAllFiles" => "Full Disk Access",
        "SystemPolicyDownloadsFolder" => "Downloads folder",
        "SystemPolicyDocumentsFolder" => "Documents folder",
        "SystemPolicyDesktopFolder" => "Desktop folder",
        "AddressBook" => "Contacts",
        "Calendar" => "Calendars",
        "Reminders" => "Reminders",
        "Photos" => "Photos",
        "AppleEvents" => "Automation",
        "BluetoothAlways" => "Bluetooth",
        "Location" => "Location",
        _ => return raw.to_owned(),
    };
    known.to_owned()
}

/// How long reading a bundle may take; a big one with a lot stored takes a few seconds.
pub const DEADLINE: Duration = Duration::from_secs(60);

/// What the command layer is asked for: the one bundle at `path`, signature-based Gatekeeper
/// only and no network scan, as `spectra --json <path>` reads it.
pub fn options(path: &str) -> spectra_cli::inspect::Options {
    spectra_cli::inspect::Options {
        paths: vec![path.to_owned()],
        ..spectra_cli::inspect::Options::default()
    }
}

/// The bundle an inspection of one path found, or why it found none: the failure as `spectra`
/// printed it, `<path>: <why>`.
pub fn found(report: spectra_cli::inspect::Report) -> Result<Bundle, String> {
    if let Some(f) = report.failures.into_iter().next() {
        return Err(format!("{}: {}", f.path, f.error));
    }
    report
        .results
        .into_iter()
        .next()
        .ok_or_else(|| "Spectra described no bundle.".to_owned())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use spectra_macos::detect::LoginItem;
    use std::collections::BTreeMap;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    /// Shaped like what the command layer reads from an Electron app, with names changed.
    pub fn chat() -> Bundle {
        Bundle {
            path: "/Applications/Chat.app".into(),
            ui: "Electron".into(),
            runtime: "Node+Chromium".into(),
            language: "TypeScript/JS".into(),
            confidence: "high".into(),
            signals: strings(&["Electron Framework.framework present"]),
            bundle_id: "com.example.chat".into(),
            app_version: "4.47.72".into(),
            build_number: "447000072".into(),
            electron_version: "39.2.7".into(),
            framework_versions: BTreeMap::from([("Electron".to_owned(), "39.2.7".to_owned())]),
            architectures: strings(&["arm64"]),
            bundle_size_bytes: 247_373_824,
            apparent_size_bytes: 520_711_104,
            team_id: "ABCDE12345".into(),
            mas_receipt: true,
            hardened_runtime: true,
            sandboxed: true,
            entitlements: strings(&["app-sandbox", "network.client", "device.camera"]),
            storage: Some(Storage {
                caches: 1024,
                containers: 1_448_222_720,
                total: 1_448_223_744,
                paths: strings(&["/Users/someone/Library/Containers/com.example.chat"]),
                ..Storage::default()
            }),
            privacy_descriptions: BTreeMap::from([(
                "NSCameraUsageDescription".to_owned(),
                "For video calls.".to_owned(),
            )]),
            helpers: Some(Helpers {
                helper_apps: strings(&["Chat Helper", "Chat Helper (GPU)"]),
                ..Helpers::default()
            }),
            login_items: vec![LoginItem {
                path: "/Library/LaunchAgents/com.example.chat.updater.plist".into(),
                label: "com.example.chat.updater".into(),
                scope: "system".into(),
                run_at_load: true,
                ..LoginItem::default()
            }],
            granted_permissions: strings(&["Camera", "ScreenCapture"]),
            gatekeeper_status: "accepted".into(),
            gatekeeper_source: "Mac App Store".into(),
            ..Bundle::default()
        }
    }

    /// Shaped like Calculator's: nothing where there's nothing.
    fn sparse() -> Bundle {
        Bundle {
            path: "/System/Applications/Calc.app".into(),
            ui: "SwiftUI".into(),
            runtime: "Swift".into(),
            language: "Swift".into(),
            bundle_id: "com.example.calc".into(),
            app_version: "12.0".into(),
            build_number: "225".into(),
            architectures: strings(&["arm64", "x86_64"]),
            gatekeeper_status: "accepted".into(),
            gatekeeper_source: "Apple System".into(),
            ..Bundle::default()
        }
    }

    #[test]
    fn shows_an_apps_bundle() {
        let b = chat();
        assert_eq!(b.built_with(), "Electron · Node+Chromium · TypeScript/JS");
        assert_eq!(b.version(), "4.47.72 (build 447000072)");
        assert_eq!(b.size_bytes(), 247_373_824);
        assert_eq!(b.sub_bundles().helper_apps.len(), 2);
        assert!(!b.sub_bundles().is_empty());
        assert_eq!(
            b.footprint().parts(),
            [("Containers", 1_448_222_720), ("Caches", 1024)]
        );
        assert_eq!(b.footprint().total_bytes(), 1_448_223_744);
        let granted: Vec<String> = b
            .granted_permissions
            .iter()
            .map(|p| permission_label(p))
            .collect();
        assert_eq!(granted, ["Camera", "Screen recording"]);
    }

    #[test]
    fn nothing_found_reads_as_empty() {
        let b = sparse();
        assert_eq!(
            b.built_with(),
            "SwiftUI · Swift",
            "the language repeats the runtime"
        );
        assert!(b.sub_bundles().is_empty());
        assert_eq!(b.footprint().total_bytes(), 0);
        assert!(b.footprint().parts().is_empty());
        let odd = Bundle {
            bundle_size_bytes: -1,
            app_version: "3".into(),
            build_number: "3".into(),
            ..Bundle::default()
        };
        assert_eq!(odd.size_bytes(), 0, "a size below zero reads as none");
        assert_eq!(
            odd.version(),
            "3",
            "a build number like the version isn't repeated"
        );
        assert_eq!(Bundle::default().built_with(), "Unknown");
    }

    #[test]
    fn reads_the_one_bundle_it_is_given_with_the_cli_defaults() {
        let o = options("/Applications/Chat.app");
        assert_eq!(o.paths, ["/Applications/Chat.app"]);
        assert!(!o.all && !o.scan_network && !o.assess_gatekeeper);
    }

    #[test]
    fn a_failed_inspection_says_which_bundle_and_why() {
        use spectra_cli::inspect::{Failure, Report};
        let failed = Report {
            failures: vec![Failure {
                path: "/Applications/Gone.app".into(),
                error: "stat /Applications/Gone.app: no such file or directory".into(),
            }],
            ..Report::default()
        };
        assert_eq!(
            found(failed).unwrap_err(),
            "/Applications/Gone.app: stat /Applications/Gone.app: no such file or directory"
        );
        assert!(found(Report::default()).is_err());
        let one = Report {
            results: vec![chat()],
            ..Report::default()
        };
        assert_eq!(found(one).unwrap().bundle_id, "com.example.chat");
    }

    /// The page's real reader, in-process on fixed sources: a bundle in a folder of the test's
    /// own and a scripted `plutil`. Nothing on this Mac is read or run.
    #[test]
    fn the_page_reads_a_bundle_in_process() {
        use crate::direct::fixed;
        use crate::inspect::{Direct, Failure, Host};
        use spectra_base::proc::match_exact;
        use std::sync::atomic::AtomicBool;

        let root = fixed::root("bundle");
        fixed::file(
            &root,
            "/Applications/Chat.app/Contents/Info.plist",
            b"<plist/>",
        );
        fixed::file(
            &root,
            "/Applications/Chat.app/Contents/MacOS/Chat",
            b"\xcf\xfa\xed\xfe",
        );
        let runner = fixed::runner();
        runner.on_stdout(
            match_exact(
                "plutil",
                &[
                    "-convert",
                    "json",
                    "-o",
                    "-",
                    "/Applications/Chat.app/Contents/Info.plist",
                ],
            ),
            r#"{"CFBundleExecutable":"Chat","CFBundleIdentifier":"com.example.chat","CFBundleShortVersionString":"4.47.72","CFBundleVersion":"447000072"}"#,
        );
        let host = Direct(fixed::ctx(&root, runner.clone()));
        let never = AtomicBool::new(false);
        let b = host
            .bundle("/Applications/Chat.app", DEADLINE, &never)
            .expect("the bundle reads");
        assert_eq!(b.path, "/Applications/Chat.app");
        assert_eq!(b.bundle_id, "com.example.chat");
        assert_eq!(b.version(), "4.47.72 (build 447000072)");
        assert!(
            runner.calls().iter().all(|c| c.name != "spctl"),
            "Gatekeeper is predicted from the signature, never assessed"
        );
        match host.bundle("/Applications/Gone.app", DEADLINE, &never) {
            Err(Failure::Failed(why)) => assert!(
                why.starts_with("/Applications/Gone.app: stat /Applications/Gone.app"),
                "{why}"
            ),
            other => panic!("{other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}

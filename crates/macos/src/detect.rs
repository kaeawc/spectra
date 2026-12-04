//! The UI framework and runtime that built a macOS `.app` bundle (Go's `internal/detect`).
//! Detection runs in three layers, strongest first:
//!
//! 1. Bundle markers: named frameworks and files ([`classify_by_bundle_markers`]).
//! 2. Libraries `otool -L` reports for the main executable ([`classify_by_linked_libs`]).
//! 3. Strings inside the main executable, as a tiebreaker ([`classify_by_strings`]).
//!
//! Layer 1 alone classifies most apps; layers 2 and 3 tell native toolkits (SwiftUI, AppKit,
//! Catalyst) apart and find Rust and Go under an AppKit shell. Sub-detections then fill the rest
//! of a [`Result`]: metadata, signing and the Gatekeeper prediction, entitlements, native
//! modules, Swift, Objective-C, Python and Rust profiles, helpers, login items, running
//! processes, TCC grants and the `~/Library` footprint.

mod bundle;
mod gatekeeper;
pub use spectra_base::gopath;
pub mod govalue;
mod live;
pub mod markers;
mod nodeapp;
mod objc;
mod python;
mod rust_inspection;
mod swift;
pub mod walk;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::Path;
use std::sync::Mutex;

use jiff::Timestamp;
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize, Serializer};
use spectra_base::env::Env;
use spectra_base::fs::{FileType, Fs};
use spectra_base::gojson::{self, GoTime};
use spectra_base::hostos::{Kind, Unsupported};
use spectra_base::proc::{Cmd, Output, Runner};

pub use gatekeeper::{
    GATEKEEPER_ERROR_CANCELED, GATEKEEPER_ERROR_TIMEOUT, GATEKEEPER_METHOD_SIGNATURE, GATEKEEPER_METHOD_SPCTL,
    GATEKEEPER_REASON_SEAL_INVALID, GATEKEEPER_REASON_SEAL_UNCHECKED, MemSealCache, Refresh as GatekeeperRefresh, SEAL_CACHE_TTL,
    SealCache, VERDICT_TTL, VerdictCache, bundle_fingerprint, parse_signing_output, refresh_gatekeeper, refresh_signature, seal_cache_key,
    verdict_cache_key, without_gatekeeper_assessment,
};
use markers::MarkerCache;
use walk::{Flow, Visit};

/// Serializes an empty `Vec` or map as Go's nil slice or map: `null`.
fn nil_if_empty<S: Serializer, T: Serialize + gojson::GoEmpty>(v: &T, s: S) -> std::result::Result<S::Ok, S::Error> {
    if gojson::is_empty(v) { s.serialize_none() } else { v.serialize(s) }
}

/// The diagnosis of one `.app` bundle. Field names and order are the JSON contract
/// (docs/reference/result-schema.md).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
#[serde(rename_all = "PascalCase")]
pub struct Result {
    pub path: String,
    /// Electron, SwiftUI, AppKit, Tauri, Flutter, Qt, ComposeDesktop, Swing, ... or Unknown.
    #[serde(rename = "UI")]
    pub ui: String,
    /// Node+Chromium, Swift, ObjC, Rust, Dart, JVM, Go, C++, ... or unknown.
    pub runtime: String,
    pub language: String,
    /// Squirrel, Sparkle, install4j, or "".
    pub packaging: String,
    /// high, medium or low.
    pub confidence: String,
    /// Why this verdict, in words.
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub signals: Vec<String>,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub native_modules: Vec<NativeModule>,
    #[serde(rename = "ObjC")]
    pub objc: Option<ObjCInspection>,
    pub rust: Option<RustInspection>,
    #[serde(rename = "BundleID")]
    pub bundle_id: String,
    pub app_version: String,
    pub build_number: String,
    pub electron_version: String,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub framework_versions: BTreeMap<String, String>,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub architectures: Vec<String>,
    /// Allocated bytes of the bundle's regular files (sparse-aware: blocks × 512).
    pub bundle_size_bytes: i64,
    /// Their logical size.
    pub apparent_size_bytes: i64,
    #[serde(rename = "TeamID")]
    pub team_id: String,
    #[serde(rename = "SparkleFeedURL")]
    pub sparkle_feed_url: String,
    #[serde(rename = "MASReceipt")]
    pub mas_receipt: bool,
    pub hardened_runtime: bool,
    pub sandboxed: bool,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub entitlements: Vec<String>,
    pub storage: Option<StorageFootprint>,
    /// Hosts of URL literals in the binary and `app.asar`; `None` unless asked for.
    pub network_endpoints: Option<Vec<String>>,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub privacy_descriptions: BTreeMap<String, String>,
    pub dependencies: Option<Dependencies>,
    pub swift: Option<SwiftInspection>,
    pub python_app: Option<PythonApp>,
    pub helpers: Option<Helpers>,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub login_items: Vec<LoginItem>,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub running_processes: Vec<ProcessInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_started_at: Option<GoTime>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub app_uptime_seconds: i64,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub granted_permissions: Vec<String>,
    pub gatekeeper_status: String,
    pub gatekeeper_source: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub gatekeeper_likely: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub gatekeeper_likely_source: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub gatekeeper_likely_reason: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub gatekeeper_method: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub gatekeeper_error: String,
    #[serde(rename = "CDHash", skip_serializing_if = "gojson::is_empty")]
    pub cd_hash: String,
}

/// Sub-bundles found inside the `.app`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[serde(rename_all = "PascalCase")]
pub struct Helpers {
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub helper_apps: Vec<String>,
    #[serde(rename = "XPCServices", serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub xpc_services: Vec<String>,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub plugins: Vec<String>,
}

/// One launchd plist installed for this bundle.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[serde(rename_all = "PascalCase")]
pub struct LoginItem {
    pub path: String,
    pub label: String,
    /// user or system.
    pub scope: String,
    pub daemon: bool,
    pub run_at_load: bool,
    pub keep_alive: bool,
}

/// One running process belonging to this bundle.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[serde(rename_all = "PascalCase")]
pub struct ProcessInfo {
    #[serde(rename = "PID")]
    pub pid: i64,
    #[serde(rename = "RSSKiB")]
    pub rss_kib: i64,
    /// The executable path relative to the bundle.
    pub command: String,
    pub start_time: GoTime,
}

/// Third-party libraries the app embeds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[serde(rename_all = "PascalCase")]
pub struct Dependencies {
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub third_party_frameworks: Vec<String>,
    #[serde(rename = "NPMPackages", serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub npm_packages: Vec<String>,
    pub java_jars: i64,
}

/// Swift runtime, Apple framework and app-group signals.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[serde(rename_all = "PascalCase")]
pub struct SwiftInspection {
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub runtime_libraries: Vec<String>,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub apple_frameworks: Vec<String>,
    #[serde(rename = "UsesSwiftUI")]
    pub uses_swift_ui: bool,
    pub uses_app_intents: bool,
    pub uses_screen_capture: bool,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub app_groups: Vec<String>,
}

/// AppKit/Objective-C bundle structure, once the classifier lands on plain AppKit.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[serde(rename_all = "PascalCase")]
pub struct ObjCInspection {
    pub linked_frameworks: Option<Vec<String>>,
    pub principal_class: String,
    pub main_nib_file: String,
    pub main_storyboard_file: String,
    pub document_types: Option<Vec<ObjCDocumentType>>,
    #[serde(rename = "URLSchemes")]
    pub url_schemes: Option<Vec<String>>,
    pub services: Option<Vec<String>>,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub automation_entitlements: Vec<String>,
    pub update_mechanism: String,
}

/// One `CFBundleDocumentTypes` entry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[serde(rename_all = "PascalCase")]
pub struct ObjCDocumentType {
    pub name: String,
    pub role: String,
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub extensions: Vec<String>,
}

/// A Python runtime embedded in or launched by this bundle.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[serde(rename_all = "PascalCase")]
pub struct PythonApp {
    pub packaging: String,
    pub runtime_source: String,
    pub runtime_path: String,
    pub version: String,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub module_roots: Vec<String>,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub packages: Vec<PythonPackage>,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub native_extensions: Vec<PythonNativeExtension>,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub risk_hints: Vec<String>,
}

/// One installed Python distribution.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[serde(rename_all = "PascalCase")]
pub struct PythonPackage {
    pub name: String,
    pub version: String,
    /// Bundle-relative metadata path.
    pub path: String,
}

/// A compiled Python extension module.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[serde(rename_all = "PascalCase")]
pub struct PythonNativeExtension {
    pub name: String,
    pub path: String,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub linked_libs: Vec<String>,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub hints: Vec<String>,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub risk_hints: Vec<String>,
}

/// Bytes on disk of each well-known user-data location of this bundle.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[serde(rename_all = "PascalCase")]
pub struct StorageFootprint {
    pub application_support: i64,
    pub caches: i64,
    pub containers: i64,
    pub group_containers: i64,
    #[serde(rename = "HTTPStorages")]
    pub http_storages: i64,
    pub web_kit: i64,
    pub logs: i64,
    /// The size of the preferences plist.
    pub preferences: i64,
    pub total: i64,
    /// The locations found.
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub paths: Vec<String>,
}

/// A native add-on inside an Electron bundle's payload.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[serde(rename_all = "PascalCase")]
pub struct NativeModule {
    pub name: String,
    /// Bundle-relative.
    pub path: String,
    pub package_name: String,
    pub package_version: String,
    /// Rust, Swift or C++.
    pub language: String,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub hints: Vec<String>,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub risk_hints: Vec<String>,
}

/// Where Rust was found inside a bundle.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[serde(rename_all = "PascalCase")]
pub struct RustInspection {
    /// native, tauri, electron-native-module (or none, which is reported as no inspection).
    pub kind: String,
    pub primary_binary: String,
    pub panic_string_hits: i64,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub linked_frameworks: Vec<String>,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub native_modules: Vec<String>,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub sidecars: Vec<String>,
    #[serde(serialize_with = "nil_if_empty")]
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub follow_ups: Vec<String>,
}

/// The optional, more expensive sub-detections, the OS to behave as, and the persistent cache
/// signing checks are remembered in.
#[derive(Clone, Default)]
pub struct Options {
    /// Scan the binary and `app.asar` for embedded URL hosts.
    pub scan_network: bool,
    /// Run the real `spctl --assess` (serialized, 15 s per bundle). Off by default: the
    /// signature-based prediction stands in for it.
    pub assess_gatekeeper: bool,
    /// [`Kind::Unknown`] means the host. Bundle inspection is macOS-only.
    pub os: Kind,
    /// Where `codesign --verify` outcomes and real `spctl` verdicts persist across processes (Go's
    /// `SealCache`), so a verdict the daemon's refresher computed serves a later `inspect`;
    /// `None` checks again every time.
    pub seal_cache: Option<std::sync::Arc<dyn SealCache>>,
}

impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Options")
            .field("scan_network", &self.scan_network)
            .field("assess_gatekeeper", &self.assess_gatekeeper)
            .field("os", &self.os)
            .field("seal_cache", &self.seal_cache.is_some())
            .finish()
    }
}

/// What detection reads: files, tools, the environment (`HOME`, and what `ps` inherits), the
/// zone process start times are shown in, and the time uptime is measured to.
#[derive(Clone, Copy)]
pub struct Deps<'a> {
    pub fs: &'a dyn Fs,
    pub runner: &'a dyn Runner,
    pub env: &'a dyn Env,
    pub tz: &'a TimeZone,
    pub now: Timestamp,
}

/// Why a bundle could not be inspected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported(Unsupported),
    /// The path could not be `stat`ed: Go's `stat <path>: <os.PathError>`.
    Stat(String),
    /// Not a directory whose name ends in `.app`.
    NotBundle(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Unsupported(u) => write!(f, "{u}"),
            Error::Stat(msg) => f.write_str(msg),
            Error::NotBundle(path) => write!(f, "{path} is not a .app bundle"),
        }
    }
}

impl std::error::Error for Error {}

type PlistDict = serde_json::Map<String, serde_json::Value>;

/// One detection's tools and memos (Go's `detector`).
pub(crate) struct Detector<'a> {
    pub(crate) d: Deps<'a>,
    /// Parsed plists by path, so `Info.plist` is converted once.
    plists: Mutex<HashMap<String, Option<PlistDict>>>,
    /// Successful `plutil -convert xml1` conversions of launchd plists.
    launch: Mutex<HashMap<String, Vec<u8>>>,
    /// [`Options::seal_cache`].
    seal_cache: Option<std::sync::Arc<dyn SealCache>>,
}

impl<'a> Detector<'a> {
    pub(crate) fn new(d: Deps<'a>) -> Self {
        Detector { d, plists: Mutex::new(HashMap::new()), launch: Mutex::new(HashMap::new()), seal_cache: None }
    }

    /// The detector remembering signing checks in `opts.seal_cache`.
    pub(crate) fn with_options(d: Deps<'a>, opts: &Options) -> Self {
        Detector { seal_cache: opts.seal_cache.clone(), ..Detector::new(d) }
    }

    pub(crate) fn fs(&self) -> &'a dyn Fs {
        self.d.fs
    }

    /// Runs a tool, bounded (Go's `proc.DefaultTimeout`).
    pub(crate) fn run(&self, name: &str, args: &[&str]) -> Option<Output> {
        self.d.runner.run(&Cmd::new(name, args.iter().copied()).bounded()).ok()
    }

    /// A tool's stdout, or `None` when it failed to run or exited non-zero (Go's `output`).
    pub(crate) fn output(&self, name: &str, args: &[&str]) -> Option<Vec<u8>> {
        self.run(name, args).filter(|o| o.exit_code == 0).map(|o| o.stdout)
    }

    /// What a tool that reports on stderr regardless of exit status printed there (`codesign -dv`),
    /// or "" when it could not run.
    pub(crate) fn stderr_of(&self, name: &str, args: &[&str]) -> String {
        self.run(name, args).map(|o| String::from_utf8_lossy(&o.stderr).into_owned()).unwrap_or_default()
    }

    /// Go's `otoolL`: the libraries `otool -L` lists, without the header line.
    pub(crate) fn otool_l(&self, path: &str) -> Vec<String> {
        self.output("otool", &["-L", path]).map(|out| parse_otool_libraries(&out)).unwrap_or_default()
    }

    pub(crate) fn exists(&self, p: &str) -> bool {
        self.d.fs.metadata(Path::new(p)).is_ok()
    }

    pub(crate) fn is_dir(&self, p: &str) -> bool {
        self.d.fs.metadata(Path::new(p)).is_ok_and(|i| i.file_type == FileType::Dir)
    }

    /// `HOME`, or "" (Go's `os.UserHomeDir` failing).
    pub(crate) fn home(&self) -> String {
        self.d.env.var("HOME").unwrap_or_default()
    }

    /// The plist at `path` as `plutil -convert json` decodes it, memoized; `None` when it is
    /// missing or unparseable.
    pub(crate) fn plist_dict(&self, path: &str) -> Option<PlistDict> {
        let mut cache = self.plists.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cached) = cache.get(path) {
            return cached.clone();
        }
        let dict = self
            .output("plutil", &["-convert", "json", "-o", "-", path])
            .and_then(|out| serde_json::from_slice::<serde_json::Value>(&out).ok())
            .and_then(|v| match v {
                serde_json::Value::Object(m) => Some(m),
                _ => None,
            });
        cache.insert(path.to_string(), dict.clone());
        dict
    }

    pub(crate) fn read_plist_string(&self, plist: &str, key: &str) -> String {
        govalue::plist_scalar(self.plist_dict(plist).as_ref(), key)
    }

    fn first_plist_string(&self, plist: &str, keys: &[&str]) -> String {
        keys.iter().map(|k| self.read_plist_string(plist, k)).find(|v| !v.is_empty()).unwrap_or_default()
    }

    /// The `plutil -convert xml1` form of a launchd plist; successes are memoized.
    pub(crate) fn launch_plist_xml(&self, path: &str) -> Option<Vec<u8>> {
        if let Some(xml) = self.launch.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(path) {
            return Some(xml.clone());
        }
        let xml = self.output("plutil", &["-convert", "xml1", "-o", "-", path])?;
        self.launch.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(path.to_string(), xml.clone());
        Some(xml)
    }
}

/// Inspects the bundle at `app_path` (Go's `DetectWith`). An unclassifiable bundle is not an
/// error: it comes back as `Unknown` with low confidence.
pub fn detect_with(app_path: &str, opts: &Options, deps: &Deps<'_>) -> std::result::Result<Result, Error> {
    let r = initial(app_path);
    // Bundle inspection reads .app layout, Mach-O binaries, code signatures, Info.plist and the
    // TCC database, none of which exists elsewhere.
    let os = opts.os.resolve();
    if os != Kind::Darwin {
        return Err(Error::Unsupported(Unsupported::new("app-bundle inspection", os)));
    }
    let info =
        deps.fs.metadata(Path::new(app_path)).map_err(|e| Error::Stat(format!("stat {app_path}: {}", path_error("stat", app_path, &e))))?;
    if info.file_type != FileType::Dir || !app_path.ends_with(".app") {
        return Err(Error::NotBundle(app_path.to_string()));
    }
    let det = Detector::with_options(*deps, opts);
    Ok(det.detect(app_path, opts, r))
}

fn initial(app_path: &str) -> Result {
    Result { path: app_path.to_string(), ui: "Unknown".into(), runtime: "unknown".into(), confidence: "low".into(), ..Result::default() }
}

pub(crate) use spectra_host::goerr::{errno_text, path_error};

impl Detector<'_> {
    fn detect(&self, app_path: &str, opts: &Options, mut r: Result) -> Result {
        let exe = match self.main_executable(app_path) {
            Ok(exe) => exe,
            Err(e) => {
                r.signals.push(format!("could not resolve main executable: {e}"));
                String::new()
            }
        };
        let mut exe = self.follow_wrapper(&exe);
        // One walk for sizes and the .jar count, shared by classification and dependencies.
        let tree = walk::bundle_tree_stats(self.fs(), app_path);
        r.bundle_size_bytes = tree.actual;
        r.apparent_size_bytes = tree.apparent;
        let markers = MarkerCache::new(self.fs());

        if !self.classify_by_bundle_markers(app_path, tree.jars, &tree.libjvm_dir, &mut r) {
            // Browser-style shims (Chrome, Edge, Brave) keep the real binary in a framework.
            exe = self.follow_framework_shim(app_path, &exe, &mut r);
            classify_by_linked_libs(&self.otool_l_or_none(&exe), &mut r);
            // Rust and Go markers can override an AppKit guess (Warp, Zed, Ollama).
            self.classify_by_strings(&exe, &mut r, &markers);
        }
        self.enrich_from_exe(&exe, &mut r);
        if r.ui == "Electron" {
            r.native_modules = self.scan_native_modules(app_path);
        }
        r.rust = self.inspect_rust(app_path, &exe, &r, &markers);
        let si = self.populate_metadata(app_path, &exe, &mut r);
        self.sub_detections(app_path, &exe, opts, tree.jars, &si, &mut r);
        r
    }

    /// The independent sub-detections, run concurrently (each spends its time in tools and file
    /// reads), then committed to `r`.
    fn sub_detections(&self, app_path: &str, exe: &str, opts: &Options, jars: i64, si: &gatekeeper::SigningInfo, r: &mut Result) {
        let (bundle_id, cd_hash, objc_input) = (r.bundle_id.clone(), r.cd_hash.clone(), r.clone());
        std::thread::scope(|s| {
            let privacy = s.spawn(|| self.read_privacy_descriptions(app_path));
            let deps = s.spawn(|| self.scan_dependencies(app_path, jars));
            let py = s.spawn(|| self.scan_python_app(app_path));
            let helpers = s.spawn(|| self.scan_helpers(app_path));
            let objc = s.spawn(|| self.scan_objc_inspection(app_path, exe, &objc_input));
            let live = s.spawn(|| self.collect_live(app_path, &bundle_id));
            let likely = s.spawn(|| self.likely_gatekeeper(app_path, si));
            let verdict = opts.assess_gatekeeper.then(|| s.spawn(|| self.assess_gatekeeper(app_path, &cd_hash)));
            let endpoints = opts.scan_network.then(|| s.spawn(|| self.scan_network_endpoints(app_path, exe)));
            r.privacy_descriptions = privacy.join().unwrap_or_default();
            r.dependencies = deps.join().unwrap_or_default();
            r.python_app = py.join().unwrap_or_default();
            r.helpers = helpers.join().unwrap_or_default();
            r.objc = objc.join().unwrap_or_default();
            live.join().unwrap_or_default().apply(r, self.d.now);
            gatekeeper::apply_likely(r, &likely.join().unwrap_or_default());
            let v = verdict.and_then(|h| h.join().ok()).unwrap_or_default();
            gatekeeper::apply_verdict(r, &v);
            r.network_endpoints = endpoints.and_then(|h| h.join().ok());
        });
    }

    /// The main executable, from `CFBundleExecutable` (Go's `mainExecutable`).
    fn main_executable(&self, app_path: &str) -> std::result::Result<String, String> {
        let plist = gopath::join(&[app_path, "Contents", "Info.plist"]);
        let name = self.read_plist_string(&plist, "CFBundleExecutable");
        if name.is_empty() {
            return Err(format!("CFBundleExecutable empty or unreadable in {plist}"));
        }
        let exe = gopath::join(&[app_path, "Contents", "MacOS", &name]);
        if !self.exists(&exe) {
            return Err(format!("executable {exe} not found"));
        }
        Ok(exe)
    }

    fn otool_l_or_none(&self, exe: &str) -> Vec<String> {
        if exe.is_empty() { Vec::new() } else { self.otool_l(exe) }
    }

    /// Go's `followWrapper`: a tiny launcher (Audacity's "Wrapper") that starts a sibling binary
    /// over 1 MB is replaced by that sibling.
    fn follow_wrapper(&self, exe: &str) -> String {
        if exe.is_empty() {
            return String::new();
        }
        match self.fs().metadata(Path::new(exe)) {
            Ok(info) if info.len <= 256 * 1024 => {}
            _ => return exe.to_string(),
        }
        let dir = gopath::dir(exe);
        let Ok(entries) = self.fs().read_dir(Path::new(&dir)) else { return exe.to_string() };
        let (mut best, mut best_size) = (String::new(), 0u64);
        for e in entries {
            let p = gopath::join(&[&dir, &e.name]);
            if e.file_type == FileType::Dir || p == exe {
                continue;
            }
            let Ok(fi) = self.fs().symlink_metadata(Path::new(&p)) else { continue };
            if fi.mode & 0o111 == 0 {
                continue;
            }
            if fi.len > best_size {
                best = p;
                best_size = fi.len;
            }
        }
        if best_size > 1024 * 1024 { best } else { exe.to_string() }
    }

    /// Go's `followFrameworkShim`: a small main executable next to a `<Name> Framework.framework`
    /// is a launcher; the framework's binary is the implementation.
    fn follow_framework_shim(&self, app_path: &str, exe: &str, r: &mut Result) -> String {
        if exe.is_empty() {
            return String::new();
        }
        match self.fs().metadata(Path::new(exe)) {
            Ok(info) if info.len <= 512 * 1024 => {}
            _ => return exe.to_string(),
        }
        let frameworks = gopath::join(&[app_path, "Contents", "Frameworks"]);
        let Ok(entries) = self.fs().read_dir(Path::new(&frameworks)) else { return exe.to_string() };
        for e in entries {
            let Some(fw_base) = e.name.strip_suffix(".framework").filter(|_| e.name.ends_with(" Framework.framework")) else { continue };
            let candidates =
                [gopath::join(&[&frameworks, &e.name, "Versions", "Current", fw_base]), gopath::join(&[&frameworks, &e.name, fw_base])];
            if let Some(c) = candidates.into_iter().find(|c| self.exists(c)) {
                r.signals.push(format!("shim launcher → {}", e.name));
                return c;
            }
        }
        exe.to_string()
    }

    /// Go's `enrichFromExe`: Sparkle or Squirrel beside the executable sets the packaging.
    fn enrich_from_exe(&self, exe: &str, r: &mut Result) {
        let frameworks = gopath::join(&[&gopath::dir(&gopath::dir(exe)), "Frameworks"]);
        if !r.packaging.is_empty() {
            return;
        }
        if self.exists(&gopath::join(&[&frameworks, "Sparkle.framework"])) {
            r.packaging = "Sparkle".into();
        } else if self.exists(&gopath::join(&[&frameworks, "Squirrel.framework"])) {
            r.packaging = "Squirrel".into();
        }
    }

    // --- Layer 1 ---------------------------------------------------------------------------

    /// Layer 1: framework and file markers. Decisive for most apps.
    pub(crate) fn classify_by_bundle_markers(&self, app_path: &str, jars: i64, libjvm_dir: &str, r: &mut Result) -> bool {
        let frameworks = gopath::join(&[app_path, "Contents", "Frameworks"]);
        let resources = gopath::join(&[app_path, "Contents", "Resources"]);
        let contents = gopath::join(&[app_path, "Contents"]);
        let at = |dir: &str, name: &str| self.exists(&gopath::join(&[dir, name]));
        if self.classify_electron(&frameworks, &resources, r) {
            return true;
        }
        if at(&frameworks, "FlutterMacOS.framework") {
            set_high_confidence(r, "Flutter", "Dart", "Dart", "Frameworks/FlutterMacOS.framework");
            return true;
        }
        if at(&frameworks, "QtCore.framework") || at(&resources, "qt.conf") {
            set_high_confidence(r, "Qt", "C++", "C++", "QtCore.framework or qt.conf");
            return true;
        }
        if at(&frameworks, "React.framework") || at(&frameworks, "hermes.framework") {
            set_high_confidence(r, "ReactNative", "Hermes/JSC", "TypeScript/JS", "React.framework or hermes.framework");
            return true;
        }
        // JVM apps: a bundled JRE, or a jar-heavy bundle.
        let jvm_root = self.find_jvm_root(&contents, libjvm_dir);
        if !jvm_root.is_empty() || jars >= 5 {
            self.classify_jvm_markers(app_path, &contents, &jvm_root, jars, r);
            return true;
        }
        false
    }

    /// Electron: the Electron framework plus `Resources/app.asar` or `Resources/app/`.
    fn classify_electron(&self, frameworks: &str, resources: &str, r: &mut Result) -> bool {
        if !self.exists(&gopath::join(&[frameworks, "Electron Framework.framework"])) {
            return false;
        }
        let has_asar = self.exists(&gopath::join(&[resources, "app.asar"]));
        if !has_asar && !self.is_dir(&gopath::join(&[resources, "app"])) {
            return false;
        }
        set_high_confidence(r, "Electron", "Node+Chromium", "TypeScript/JS", "Frameworks/Electron Framework.framework");
        r.signals.push(if has_asar { "Resources/app.asar" } else { "Resources/app/" }.into());
        true
    }

    /// Go's `findJVMRoot`: `Contents/runtime`, `jbr`, `jre` or `PlugIns/jdk`, else the directory
    /// holding `libjvm.dylib`.
    fn find_jvm_root(&self, contents: &str, libjvm_dir: &str) -> String {
        ["runtime", "jbr", "jre", "PlugIns/jdk"]
            .iter()
            .map(|name| gopath::join(&[contents, name]))
            .find(|p| self.is_dir(p))
            .unwrap_or_else(|| libjvm_dir.to_string())
    }

    fn classify_jvm_markers(&self, app_path: &str, contents: &str, jvm_root: &str, jars: i64, r: &mut Result) {
        if jvm_root.is_empty() {
            r.signals.push(format!("{jars} .jar files in bundle (no embedded JVM)"));
        } else {
            r.signals.push(format!("bundled JVM at {}", gopath::rel(app_path, jvm_root).unwrap_or_else(|| jvm_root.to_string())));
        }
        r.runtime = "JVM".into();
        r.language = "Java".into();
        r.confidence = "high".into();
        let like = |sub: &str| self.has_file_like(contents, sub);
        if like("libskiko-macos") {
            r.ui = "ComposeDesktop".into();
            r.language = "Kotlin".into();
            r.signals.push("libskiko-macos-*.dylib".into());
        } else if like("org.eclipse.osgi") {
            r.ui = "EclipseRCP".into();
            r.signals.push("org.eclipse.osgi plugin".into());
        } else if like("i4jruntime.jar") || like(".install4j") {
            r.ui = "Swing".into();
            r.packaging = "install4j".into();
            r.signals.push("install4j launcher".into());
        } else if like("org-netbeans") {
            r.ui = "NetBeansPlatform".into();
            r.signals.push("org-netbeans-* jar".into());
        } else {
            r.ui = "Swing/JavaFX (JVM)".into();
            r.confidence = "medium".into();
        }
    }

    /// Whether any non-directory under `root` has `sub` in its name.
    fn has_file_like(&self, root: &str, sub: &str) -> bool {
        let mut hit = false;
        walk::walk_dir(self.fs(), root, &mut |v: Visit<'_>| match v.entry {
            Some(e) if !e.is_dir() && e.name.contains(sub) => {
                hit = true;
                Flow::Stop
            }
            _ => Flow::Continue,
        });
        hit
    }

    // --- Layer 3 ---------------------------------------------------------------------------

    /// Layer 3: binary strings. Go's build-info magic only appears in Go binaries; 100+ Rust
    /// panic-site markers are well above what one bundled Rust dylib leaves (< 30); an AppKit +
    /// WebKit shell with bundled web assets is a WKWebView wrapper.
    pub(crate) fn classify_by_strings(&self, exe: &str, r: &mut Result, markers: &MarkerCache<'_>) {
        if exe.is_empty() {
            return;
        }
        classify_by_markers(&markers.scan(exe), r);
        if r.ui == "AppKit+WebKit" {
            let app = bundle_root_from_exe(exe);
            if !app.is_empty() && self.has_bundled_web_app(&app) {
                r.ui = "WKWebView wrapper".into();
                r.runtime = "ObjC".into();
                r.confidence = "medium".into();
                r.signals.push("bundled web assets (index.html) under Resources/".into());
            }
        }
    }

    /// Whether the bundle ships an `index.html` anywhere under `Contents/Resources`.
    fn has_bundled_web_app(&self, app_path: &str) -> bool {
        let res = gopath::join(&[app_path, "Contents", "Resources"]);
        let mut hit = false;
        walk::walk_dir(self.fs(), &res, &mut |v: Visit<'_>| match v.entry {
            Some(e) if !e.is_dir() && e.name == "index.html" => {
                hit = true;
                Flow::Stop
            }
            _ => Flow::Continue,
        });
        hit
    }
}

fn set_high_confidence(r: &mut Result, ui: &str, runtime: &str, language: &str, signal: &str) {
    r.ui = ui.into();
    r.runtime = runtime.into();
    r.language = language.into();
    r.confidence = "high".into();
    r.signals.push(signal.into());
}

// --- Layer 2 -------------------------------------------------------------------------------

/// What the linked libraries say (Go's `classifyByLinkedLibs`).
struct LinkedLibs {
    swift_ui: bool,
    swift_rt: bool,
    app_kit: bool,
    web_kit: bool,
    /// UIKit from `/System/iOSSupport` or the `UIKitMacHelper` shim: never in plain AppKit or
    /// SwiftUI apps.
    catalyst: bool,
}

impl LinkedLibs {
    fn of(libs: &[String]) -> LinkedLibs {
        let joined = libs.join("\n");
        LinkedLibs {
            swift_ui: joined.contains("/SwiftUI.framework/"),
            swift_rt: joined.contains("/libswift"),
            app_kit: joined.contains("/AppKit.framework/") || joined.contains("/Cocoa.framework/"),
            web_kit: joined.contains("/WebKit.framework/"),
            catalyst: joined.contains("/iOSSupport/") || joined.contains("/UIKitMacHelper.framework/"),
        }
    }
}

/// Layer 2: the libraries the main executable links set a tentative UI.
pub fn classify_by_linked_libs(libs: &[String], r: &mut Result) {
    if libs.is_empty() {
        return;
    }
    let l = LinkedLibs::of(libs);
    if l.catalyst {
        classify_catalyst(&l, r);
        return;
    }
    let (ui, runtime, language, confidence, signal) = match () {
        _ if l.swift_ui => ("SwiftUI", "Swift", "Swift", "high", "links SwiftUI.framework"),
        _ if l.swift_rt => ("AppKit+Swift", "Swift", "Swift", "high", "links libswift*.dylib (no SwiftUI)"),
        _ if l.app_kit && l.web_kit => ("AppKit+WebKit", "ObjC", "Obj-C/Swift", "medium", "links AppKit + WebKit (Tauri suspect)"),
        _ if l.app_kit => ("AppKit", "ObjC", "Obj-C/Swift", "medium", "links AppKit/Cocoa, no Swift dylibs"),
        _ => return,
    };
    r.ui = ui.into();
    r.runtime = runtime.into();
    r.language = language.into();
    r.confidence = confidence.into();
    r.signals.push(signal.into());
}

fn classify_catalyst(l: &LinkedLibs, r: &mut Result) {
    r.ui = if l.swift_ui { "MacCatalyst+SwiftUI" } else { "MacCatalyst" }.into();
    r.runtime = "Swift".into();
    r.language = if l.swift_rt { "Swift" } else { "Obj-C/Swift" }.into();
    r.confidence = "high".into();
    r.signals.push("links UIKit from /System/iOSSupport (Catalyst)".into());
}

/// Layer 3's marker verdict: Go wins outright, then 100+ Rust panic sites.
pub fn classify_by_markers(m: &markers::BinaryMarkers, r: &mut Result) {
    if m.has_go_build_id {
        r.ui = if m.is_wails {
            r.signals.push("wailsapp/wails import in binary".into());
            "Wails"
        } else if r.ui == "AppKit+WebKit" {
            // A Go binary drawing through a system WebView without Wails (a custom bridge).
            "Go+WebKit"
        } else {
            "Native (Go)"
        }
        .into();
        r.runtime = "Go".into();
        r.language = "Go".into();
        r.confidence = "high".into();
        r.signals.push("__go_buildinfo section present".into());
        return;
    }
    if m.rust_hits >= 100 {
        r.ui = if r.ui == "AppKit+WebKit" { "Tauri" } else { "Native (Rust)" }.into();
        r.runtime = "Rust".into();
        r.language = "Rust".into();
        r.confidence = "high".into();
        r.signals.push(format!("{} Rust panic-site strings", m.rust_hits));
    }
}

/// Walks back from `Contents/MacOS/<exe>` to the `.app` root, or "".
fn bundle_root_from_exe(exe: &str) -> String {
    if exe.is_empty() {
        return String::new();
    }
    let contents = gopath::dir(&gopath::dir(exe));
    if gopath::base(&contents) != "Contents" {
        return String::new();
    }
    gopath::dir(&contents)
}

/// Go's `parseOtoolLibraries`: the first field of every line after the header.
pub fn parse_otool_libraries(out: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(out);
    text.trim_matches(crate::codesignout::go_space)
        .split('\n')
        .skip(1)
        .filter_map(|line| line.split_ascii_whitespace().next())
        .map(str::to_string)
        .collect()
}

/// Go's `bundleIDPrefix`: the first two reverse-DNS segments (`com.docker`), or "".
pub fn bundle_id_prefix(bundle_id: &str) -> String {
    let mut parts = bundle_id.splitn(3, '.');
    match (parts.next(), parts.next()) {
        (Some(a), Some(b)) => format!("{a}.{b}"),
        _ => String::new(),
    }
}

/// Go's `relToBundle`: `path` relative to the bundle, or `path` itself outside it.
pub(crate) fn rel_to_bundle(app_path: &str, path: &str) -> String {
    match gopath::rel(app_path, path) {
        Some(rel) if rel != ".." && !rel.starts_with("../") => rel,
        _ => path.to_string(),
    }
}

/// Sorts and removes duplicates (Go's `dedupeStrings`).
pub(crate) fn dedupe_strings(values: &mut Vec<String>) {
    values.sort();
    values.dedup();
}

/// Recollects the live fields of `r` (running processes and uptime, login items, TCC grants)
/// for the bundle at `app_path` (Go's `RefreshLive`), for callers that cache everything else.
pub fn refresh_live(r: &mut Result, app_path: &str, deps: &Deps<'_>) {
    let det = Detector::new(*deps);
    det.collect_live(app_path, &r.bundle_id.clone()).apply(r, deps.now);
}

/// Re-measures the `~/Library` footprint (Go's `RefreshStorage`).
pub fn refresh_storage(r: &mut Result, app_path: &str, deps: &Deps<'_>) {
    r.storage = Detector::new(*deps).scan_storage(app_path, &r.bundle_id.clone());
}

/// Re-measures the bundle size fields with one walk (Go's `RefreshBundleSize`).
pub fn refresh_bundle_size(r: &mut Result, app_path: &str, deps: &Deps<'_>) {
    let t = walk::bundle_tree_stats(deps.fs, app_path);
    r.bundle_size_bytes = t.actual;
    r.apparent_size_bytes = t.apparent;
}

//! Bundle metadata (Go's `populateMetadata` and friends): Info.plist identity, framework
//! versions, architectures, signing and entitlements, the `~/Library` footprint, privacy
//! descriptions and sub-bundles. Each piece is best effort: decoration, not the verdict.

use std::collections::BTreeMap;
use std::path::Path;

use spectra_base::fs::FileType;

use super::gatekeeper::SigningInfo;
use super::{Detector, Helpers, Result, StorageFootprint, gopath, swift, walk};

impl Detector<'_> {
    /// Fills the metadata fields and returns the parsed signature for the Gatekeeper prediction.
    pub(crate) fn populate_metadata(&self, app_path: &str, exe: &str, r: &mut Result) -> SigningInfo {
        let plist = gopath::join(&[app_path, "Contents", "Info.plist"]);
        r.bundle_id = self.read_plist_string(&plist, "CFBundleIdentifier");
        r.app_version = self.read_plist_string(&plist, "CFBundleShortVersionString");
        r.build_number = self.read_plist_string(&plist, "CFBundleVersion");
        r.sparkle_feed_url = self.read_plist_string(&plist, "SUFeedURL");
        if r.ui == "Electron" {
            let efw = gopath::join(&[app_path, "Contents", "Frameworks", "Electron Framework.framework", "Resources", "Info.plist"]);
            r.electron_version = self.read_plist_string(&efw, "CFBundleVersion");
        }
        r.framework_versions = self.framework_versions(app_path, &r.electron_version);
        if !exe.is_empty() {
            r.architectures = self.read_architectures(exe);
        }
        let si = self.read_signing(app_path);
        r.team_id = si.team_id.clone();
        r.hardened_runtime = si.hardened;
        r.cd_hash = si.cd_hash.clone();
        let (sandboxed, entitlements, app_groups) = self.read_entitlements_detail(app_path);
        r.sandboxed = sandboxed;
        r.entitlements = entitlements;
        r.mas_receipt = self.exists(&gopath::join(&[app_path, "Contents", "_MASReceipt"]));
        r.storage = self.scan_storage(app_path, &r.bundle_id);
        r.swift = if exe.is_empty() { None } else { swift::inspect_swift_app(&self.otool_l(exe), app_groups) };
        si
    }

    fn framework_versions(&self, app_path: &str, electron: &str) -> BTreeMap<String, String> {
        let mut versions = BTreeMap::new();
        if !electron.is_empty() {
            versions.insert("Electron".to_string(), electron.to_string());
        }
        let keys = ["CFBundleShortVersionString", "CFBundleVersion"];
        for (name, fw) in [("Flutter", "FlutterMacOS.framework"), ("Qt", "QtCore.framework")] {
            let plist = gopath::join(&[app_path, "Contents", "Frameworks", fw, "Resources", "Info.plist"]);
            let v = self.first_plist_string(&plist, &keys);
            if !v.is_empty() {
                versions.insert(name.to_string(), v);
            }
        }
        let tauri = self.read_tauri_version(app_path);
        if !tauri.is_empty() {
            versions.insert("Tauri".to_string(), tauri);
        }
        versions
    }

    /// The version in `tauri.conf.json` (or a `.json5` that happens to be plain JSON):
    /// `package.version`, else `version`.
    pub(crate) fn read_tauri_version(&self, app_path: &str) -> String {
        for name in ["tauri.conf.json", "tauri.conf.json5"] {
            let Ok(data) = self.fs().read(Path::new(&gopath::join(&[app_path, "Contents", "Resources", name]))) else { continue };
            let Ok(serde_json::Value::Object(m)) = serde_json::from_slice::<serde_json::Value>(&data) else { continue };
            let nested = m.get("package").and_then(|p| p.get("version")).and_then(|v| v.as_str()).filter(|v| !v.is_empty());
            if let Some(v) = nested {
                return v.to_string();
            }
            if let Some(v) = m.get("version").and_then(|v| v.as_str()).filter(|v| !v.is_empty()) {
                return v.to_string();
            }
        }
        String::new()
    }

    /// The architectures `file` reports for the executable (universal binaries report both).
    fn read_architectures(&self, exe: &str) -> Vec<String> {
        let Some(out) = self.output("file", &[exe]) else { return Vec::new() };
        ["arm64", "x86_64"].iter().filter(|a| super::markers::contains(&out, a.as_bytes())).map(|a| a.to_string()).collect()
    }

    /// The user data this bundle keeps under `~/Library`, under its bundle ID and its display
    /// name; `None` when there is none.
    pub(crate) fn scan_storage(&self, app_path: &str, bundle_id: &str) -> Option<StorageFootprint> {
        let home = self.home();
        if home.is_empty() {
            return None;
        }
        let base = gopath::base(app_path);
        let display = base.strip_suffix(".app").unwrap_or(&base);
        let mut keys: Vec<&str> = Vec::new();
        if !bundle_id.is_empty() {
            keys.push(bundle_id);
        }
        if !display.is_empty() && display != bundle_id {
            keys.push(display);
        }
        let mut s = StorageFootprint::default();
        let probe = |parent: &str, s: &mut StorageFootprint| -> i64 {
            let mut total = 0;
            for k in &keys {
                let p = gopath::join(&[&home, "Library", parent, k]);
                if !self.exists(&p) {
                    continue;
                }
                let n = walk::tree_bytes(self.fs(), &p);
                if n == 0 {
                    continue;
                }
                total += n;
                s.paths.push(p);
            }
            total
        };
        s.application_support = probe("Application Support", &mut s);
        s.caches = probe("Caches", &mut s);
        s.containers = probe("Containers", &mut s);
        s.group_containers = probe("Group Containers", &mut s);
        s.http_storages = probe("HTTPStorages", &mut s);
        s.web_kit = probe("WebKit", &mut s);
        s.logs = probe("Logs", &mut s);
        for k in &keys {
            let p = gopath::join(&[&home, "Library", "Preferences", &format!("{k}.plist")]);
            if let Ok(fi) = self.fs().metadata(Path::new(&p))
                && fi.file_type != FileType::Dir
            {
                s.preferences += i64::try_from(fi.len).unwrap_or(i64::MAX);
                s.paths.push(p);
            }
        }
        s.total =
            s.application_support + s.caches + s.containers + s.group_containers + s.http_storages + s.web_kit + s.logs + s.preferences;
        if s.total == 0 { None } else { Some(s) }
    }

    /// The `NS*UsageDescription` strings Info.plist declares: what the app is willing to ask
    /// for, whatever the user granted.
    pub(crate) fn read_privacy_descriptions(&self, app_path: &str) -> BTreeMap<String, String> {
        let plist = gopath::join(&[app_path, "Contents", "Info.plist"]);
        let Some(dict) = self.plist_dict(&plist) else { return BTreeMap::new() };
        dict.iter()
            .filter(|(k, _)| k.starts_with("NS") && k.ends_with("UsageDescription"))
            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
            .collect()
    }

    /// Helper apps under `Frameworks`, XPC services and plug-ins; `None` when there are none.
    pub(crate) fn scan_helpers(&self, app_path: &str) -> Option<Helpers> {
        let names = |sub: &str| -> Vec<String> {
            self.fs()
                .read_dir(Path::new(&gopath::join(&[app_path, "Contents", sub])))
                .map(|es| es.into_iter().map(|e| e.name).collect())
                .unwrap_or_default()
        };
        let strip = |names: Vec<String>, suffix: &str| -> Vec<String> {
            let mut out: Vec<String> = names.iter().filter_map(|n| n.strip_suffix(suffix)).map(str::to_string).collect();
            out.sort();
            out
        };
        let mut h = Helpers {
            helper_apps: strip(names("Frameworks"), ".app"),
            xpc_services: strip(names("XPCServices"), ".xpc"),
            plugins: names("PlugIns"),
        };
        h.plugins.sort();
        if h.helper_apps.is_empty() && h.xpc_services.is_empty() && h.plugins.is_empty() {
            return None;
        }
        Some(h)
    }
}

//! The AppKit/Objective-C bundle profile (Go's `objc.go`): linked frameworks, the principal
//! class and main nib or storyboard, document types, URL schemes, services, automation
//! entitlements and the update mechanism. Plists come from `plutil -convert xml1` and decode
//! through [`spectra_base::plist`].

use std::collections::{BTreeMap, BTreeSet};

use spectra_base::plist::{self, Value};

use super::{Detector, ObjCDocumentType, ObjCInspection, Result, gopath};
use crate::codesignout::go_space;

/// What the injected tools answer (Go's `objcSources`). `None` is a tool that failed to run;
/// a tool that ran and exited non-zero answers with nothing.
pub trait ObjCSources {
    fn linked_libraries(&self, exe: &str) -> Option<Vec<String>>;
    fn plist_xml(&self, path: &str) -> Option<Vec<u8>>;
    fn entitlements(&self, app_path: &str) -> Option<Vec<String>>;
}

impl ObjCSources for Detector<'_> {
    fn linked_libraries(&self, exe: &str) -> Option<Vec<String>> {
        if exe.is_empty() {
            return Some(Vec::new());
        }
        let res = self.run("otool", &["-L", exe])?;
        Some(if res.exit_code == 0 { super::parse_otool_libraries(&res.stdout) } else { Vec::new() })
    }

    fn plist_xml(&self, path: &str) -> Option<Vec<u8>> {
        let res = self.run("plutil", &["-convert", "xml1", "-o", "-", path])?;
        Some(if res.exit_code == 0 { res.stdout } else { Vec::new() })
    }

    fn entitlements(&self, app_path: &str) -> Option<Vec<String>> {
        let res = self.run("codesign", &["-d", "--entitlements", ":-", app_path])?;
        Some(if res.exit_code == 0 { parse_entitlement_keys(&res.stdout) } else { Vec::new() })
    }
}

impl Detector<'_> {
    /// Only plain AppKit/Objective-C apps get the profile.
    pub(crate) fn scan_objc_inspection(&self, app_path: &str, exe: &str, r: &Result) -> Option<ObjCInspection> {
        if r.ui != "AppKit" || r.runtime != "ObjC" {
            return None;
        }
        inspect_objc_app(app_path, exe, r, self, &|p| self.exists(p))
    }
}

/// Go's `inspectObjCApp`; `exists` checks the update-mechanism markers.
pub fn inspect_objc_app(
    app_path: &str,
    exe: &str,
    r: &Result,
    src: &dyn ObjCSources,
    exists: &dyn Fn(&str) -> bool,
) -> Option<ObjCInspection> {
    let plist_path = gopath::join(&[app_path, "Contents", "Info.plist"]);
    let mut inspect = ObjCInspection { update_mechanism: r.packaging.clone(), ..ObjCInspection::default() };
    if let Some(libs) = src.linked_libraries(exe) {
        inspect.linked_frameworks = Some(objc_framework_names(&libs));
    }
    if let Some(p) = src.plist_xml(&plist_path).and_then(|xml| parse_objc_plist(&xml)) {
        inspect.principal_class = p.principal_class;
        inspect.main_nib_file = p.main_nib_file;
        inspect.main_storyboard_file = p.main_storyboard_file;
        inspect.document_types = Some(p.document_types);
        inspect.url_schemes = Some(p.url_schemes);
        inspect.services = Some(p.services);
    }
    if let Some(ents) = src.entitlements(app_path) {
        inspect.automation_entitlements = objc_automation_entitlements(&ents);
    }
    if inspect.update_mechanism.is_empty() {
        inspect.update_mechanism = objc_update_mechanism(app_path, exists);
    }
    if is_empty(&inspect) { None } else { Some(inspect) }
}

fn is_empty(i: &ObjCInspection) -> bool {
    let none_or_empty = |v: &Option<Vec<String>>| v.as_ref().is_none_or(Vec::is_empty);
    none_or_empty(&i.linked_frameworks)
        && i.principal_class.is_empty()
        && i.main_nib_file.is_empty()
        && i.main_storyboard_file.is_empty()
        && i.document_types.as_ref().is_none_or(Vec::is_empty)
        && none_or_empty(&i.url_schemes)
        && none_or_empty(&i.services)
        && i.automation_entitlements.is_empty()
        && i.update_mechanism.is_empty()
}

/// The framework names (`AppKit` from `.../AppKit.framework/...`), sorted and unique.
pub fn objc_framework_names(libs: &[String]) -> Vec<String> {
    let seen: BTreeSet<&str> = libs.iter().filter_map(|l| framework_name(l)).collect();
    seen.into_iter().map(str::to_string).collect()
}

fn framework_name(lib: &str) -> Option<&str> {
    let idx = lib.find(".framework/")?;
    let before = &lib[..idx];
    let slash = before.rfind('/')?;
    (slash != before.len() - 1).then(|| &before[slash + 1..])
}

/// The Info.plist fields the profile reads (Go's `objcPlist`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjCPlist {
    pub principal_class: String,
    pub main_nib_file: String,
    pub main_storyboard_file: String,
    pub document_types: Vec<ObjCDocumentType>,
    pub url_schemes: Vec<String>,
    pub services: Vec<String>,
}

type Dict = BTreeMap<String, Value>;

/// The top-level dictionary of an XML plist, or `None` when it does not decode.
fn root_dict(data: &[u8]) -> Option<Dict> {
    if data.is_empty() {
        return None;
    }
    match plist::decode(data).ok()? {
        Value::Dict(d) => Some(d),
        _ => Some(Dict::new()),
    }
}

pub fn parse_objc_plist(data: &[u8]) -> Option<ObjCPlist> {
    let d = root_dict(data)?;
    Some(ObjCPlist {
        principal_class: string_value(&d, "NSPrincipalClass"),
        main_nib_file: string_value(&d, "NSMainNibFile"),
        main_storyboard_file: string_value(&d, "NSMainStoryboardFile"),
        document_types: document_types(&d),
        url_schemes: unique_sorted(&url_schemes(&d)),
        services: unique_sorted(&services(&d)),
    })
}

fn string_value(d: &Dict, key: &str) -> String {
    match d.get(key) {
        Some(Value::String(s)) => s.trim_matches(go_space).to_string(),
        _ => String::new(),
    }
}

/// An array's direct string and dictionary elements.
fn array_value<'a>(d: &'a Dict, key: &str) -> (Vec<&'a str>, Vec<&'a Dict>) {
    let Some(Value::Array(items)) = d.get(key) else { return (Vec::new(), Vec::new()) };
    let strings = items.iter().filter_map(|v| if let Value::String(s) = v { Some(s.as_str()) } else { None }).collect();
    let dicts = items.iter().filter_map(|v| if let Value::Dict(d) = v { Some(d) } else { None }).collect();
    (strings, dicts)
}

fn document_types(d: &Dict) -> Vec<ObjCDocumentType> {
    array_value(d, "CFBundleDocumentTypes")
        .1
        .into_iter()
        .map(|doc| ObjCDocumentType {
            name: string_value(doc, "CFBundleTypeName"),
            role: string_value(doc, "CFBundleTypeRole"),
            extensions: unique_sorted(&array_value(doc, "CFBundleTypeExtensions").0),
        })
        .filter(|t| !t.name.is_empty() || !t.role.is_empty() || !t.extensions.is_empty())
        .collect()
}

fn url_schemes(d: &Dict) -> Vec<&str> {
    array_value(d, "CFBundleURLTypes").1.into_iter().flat_map(|t| array_value(t, "CFBundleURLSchemes").0).collect()
}

fn services(d: &Dict) -> Vec<String> {
    array_value(d, "NSServices")
        .1
        .into_iter()
        .filter_map(|s| ["NSPortName", "NSMessage", "NSMenuItem"].iter().map(|k| string_value(s, k)).find(|n| !n.is_empty()))
        .collect()
}

/// Trimmed, non-empty, unique and sorted (always a list, as Go's `make`).
fn unique_sorted<S: AsRef<str>>(items: &[S]) -> Vec<String> {
    let seen: BTreeSet<&str> = items.iter().map(|s| s.as_ref().trim_matches(go_space)).filter(|s| !s.is_empty()).collect();
    seen.into_iter().map(str::to_string).collect()
}

/// The Apple-events entitlements among `ents`, sorted.
pub fn objc_automation_entitlements(ents: &[String]) -> Vec<String> {
    let mut out: Vec<String> = ents
        .iter()
        .filter(|e| {
            matches!(e.as_str(), "com.apple.security.automation.apple-events" | "com.apple.security.temporary-exception.apple-events")
        })
        .cloned()
        .collect();
    out.sort();
    out
}

/// The keys of an entitlements plist set to `<true/>`, sorted.
pub fn parse_entitlement_keys(xml: &[u8]) -> Vec<String> {
    let Some(d) = root_dict(xml) else { return Vec::new() };
    d.into_iter().filter(|(_, v)| *v == Value::Bool(true)).map(|(k, _)| k).collect()
}

fn objc_update_mechanism(app_path: &str, exists: &dyn Fn(&str) -> bool) -> String {
    if exists(&gopath::join(&[app_path, "Contents", "Frameworks", "Sparkle.framework"])) {
        "Sparkle".into()
    } else if exists(&gopath::join(&[app_path, "Contents", "_MASReceipt"])) {
        "MAS".into()
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests;

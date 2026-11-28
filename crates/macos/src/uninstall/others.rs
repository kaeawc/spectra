//! Every other installed app (Go's `others.go`): the app roots and the system app roots, plus
//! Spotlight hits once asked, used to mark names, ids and app groups this app does not own
//! alone. Comparisons ignore case, as the default APFS volume does.

use std::collections::BTreeMap;
use std::time::Duration;

use spectra_base::proc::Cmd;
use spectra_host::pressure::gopath;

use super::Resolved;
use super::fs::{self as ufs};
use super::guard::valid_id;
use super::identity::{extends_id, inside_fold, installed_apps, owns_id, read_app_groups, read_bundle_info, unique_sorted};
use crate::gostrings::{go_equal_fold, go_to_lower};

/// Bounds the mdfind lookup for other copies of the app.
const SPOTLIGHT_WAIT: Duration = Duration::from_secs(5);

/// A bundle id every macOS install has. mdfind with indexing off exits 0 with no hits, so
/// Spotlight counts as having answered only when the canary is among the hits.
const SPOTLIGHT_CANARY: &str = "com.apple.finder";

/// The lazily loaded view of the other installed apps.
pub(crate) struct OtherApps<'o, 'a> {
    o: &'o Resolved<'a>,
    this: String,
    apps: Option<Vec<String>>,
    names: Option<BTreeMap<String, bool>>,
    groups: Option<BTreeMap<String, bool>>,
    ids: Option<BTreeMap<String, String>>,
    spotlight_ran: bool,
    /// Whether mdfind was asked and answered.
    pub spotlight_ok: bool,
}

impl<'o, 'a> OtherApps<'o, 'a> {
    pub fn new(o: &'o Resolved<'a>, this: &str) -> Self {
        OtherApps { o, this: this.to_string(), apps: None, names: None, groups: None, ids: None, spotlight_ran: false, spotlight_ok: false }
    }

    /// Whether `p` is the planned bundle: the same path ignoring case, or a symbolic link
    /// (anywhere on the path) that resolves to it.
    fn is_self(&self, p: &str) -> bool {
        if self.this.is_empty() {
            return false;
        }
        if go_equal_fold(&gopath::clean(p), &gopath::clean(&self.this)) {
            return true;
        }
        match (ufs::eval_symlinks(self.o.fs, p), ufs::eval_symlinks(self.o.fs, &self.this)) {
            (Ok(rp), Ok(rs)) => go_equal_fold(&rp, &rs),
            _ => false,
        }
    }

    /// Whether `p` is the planned bundle or inside it, ignoring case and resolving links.
    fn is_self_or_inside(&self, p: &str) -> bool {
        if self.this.is_empty() {
            return false;
        }
        if inside_fold(p, &self.this) {
            return true;
        }
        match (ufs::eval_symlinks(self.o.fs, p), ufs::eval_symlinks(self.o.fs, &self.this)) {
            (Ok(rp), Ok(rs)) => inside_fold(&rp, &rs),
            _ => false,
        }
    }

    fn list(&mut self) -> Vec<String> {
        if self.apps.is_none() {
            let mut roots = self.o.app_roots.clone();
            roots.extend(self.o.system_app_roots.iter().cloned());
            let apps = installed_apps(self.o.fs, &roots).into_iter().filter(|p| !self.is_self(p)).collect();
            self.apps = Some(apps);
        }
        self.apps.clone().unwrap_or_default()
    }

    /// Whether another installed app uses `name` as its bundle name, display name or file name,
    /// compared whole.
    pub fn claims_name(&mut self, name: &str) -> bool {
        if self.names.is_none() {
            let mut names = BTreeMap::new();
            for p in self.list() {
                let base = gopath::base(&p);
                names.insert(go_to_lower(base.strip_suffix(".app").unwrap_or(&base)), true);
                if let Ok(bi) = read_bundle_info(self.o.fs, &p) {
                    names.insert(go_to_lower(&bi.name), true);
                    names.insert(go_to_lower(&bi.display_name), true);
                }
            }
            self.names = Some(names);
        }
        self.names.as_ref().is_some_and(|n| n.contains_key(&go_to_lower(name)))
    }

    fn id_map(&mut self) -> &mut BTreeMap<String, String> {
        if self.ids.is_none() {
            self.ids = Some(BTreeMap::new());
            for p in self.list() {
                self.add_bundle(&p);
            }
        }
        self.ids.get_or_insert_with(BTreeMap::new)
    }

    /// Records the bundle id of the bundle at `p`; reports whether it could read one.
    fn add_bundle(&mut self, p: &str) -> bool {
        let Ok(bi) = read_bundle_info(self.o.fs, p) else { return false };
        if bi.id.is_empty() {
            return false;
        }
        self.ids.get_or_insert_with(BTreeMap::new).entry(go_to_lower(&bi.id)).or_insert_with(|| p.to_string());
        true
    }

    /// The path of another installed app whose bundle id equals `id` ignoring case.
    pub fn same_id(&mut self, id: &str) -> Option<String> {
        self.id_map().get(&go_to_lower(id)).cloned()
    }

    /// The id and path of another installed app whose bundle id has `main_id` as a dotted prefix
    /// (`com.google.Chrome` for `com.google`).
    pub fn under(&mut self, main_id: &str) -> Option<(String, String)> {
        // The map's keys are sorted, so the first match is Go's sorted first.
        self.id_map().iter().find(|(id, _)| extends_id(id, main_id)).map(|(id, p)| (id.clone(), p.clone()))
    }

    /// Asks mdfind, once and read-only, for bundles whose id is `main_id`, is under it, or is one
    /// of `ids`, and records every hit outside the planned bundle and the Trash as installed. It
    /// also asks for the canary: Spotlight counts as having answered only when mdfind exits 0 and
    /// the canary is among the hits. On no answer nothing is added.
    pub fn spotlight(&mut self, main_id: &str, ids: &[String]) -> bool {
        if self.spotlight_ran {
            return self.spotlight_ok;
        }
        self.spotlight_ran = true;
        self.id_map();
        let term = |id: &str| format!("kMDItemCFBundleIdentifier == '{id}'cd");
        let mut terms = vec![term(main_id), term(&format!("{main_id}.*")), term(SPOTLIGHT_CANARY)];
        terms.extend(ids.iter().filter(|id| valid_id(id) && !owns_id(main_id, id)).map(|id| term(id)));
        let query = unique_sorted(terms).join(" || ");
        let res = match self.o.runner.run(&Cmd::new("mdfind", [query]).timeout(SPOTLIGHT_WAIT)) {
            Ok(r) if r.exit_code == 0 => r,
            _ => return false,
        };
        let mut hits = Vec::new();
        let mut canary = false;
        for line in String::from_utf8_lossy(&res.stdout).split('\n') {
            let p = line.trim();
            if !p.starts_with('/') {
                continue;
            }
            let p = gopath::clean(p);
            if read_bundle_info(self.o.fs, &p).is_ok_and(|bi| go_equal_fold(&bi.id, SPOTLIGHT_CANARY)) {
                canary = true;
            }
            hits.push(p);
        }
        if !canary {
            return false;
        }
        self.spotlight_ok = true;
        for p in hits {
            self.add_hit(main_id, &p);
        }
        true
    }

    /// Records one Spotlight hit, unless it is the planned bundle (or inside it) or in the Trash.
    fn add_hit(&mut self, main_id: &str, p: &str) {
        if self.is_self_or_inside(p) || inside_fold(p, &self.o.trash) {
            return;
        }
        if !self.add_bundle(p) {
            // A hit whose Info.plist cannot be read matched one of the ids; count it against the
            // main id.
            self.ids.get_or_insert_with(BTreeMap::new).entry(go_to_lower(main_id)).or_insert_with(|| p.to_string());
        }
    }

    /// Whether another installed app's entitlements list `g`.
    pub fn lists_group(&mut self, g: &str) -> bool {
        if self.groups.is_none() {
            let mut groups = BTreeMap::new();
            for p in self.list() {
                for other in read_app_groups(self.o.runner, &p) {
                    groups.insert(go_to_lower(&other), true);
                }
            }
            self.groups = Some(groups);
        }
        self.groups.as_ref().is_some_and(|m| m.contains_key(&go_to_lower(g)))
    }
}

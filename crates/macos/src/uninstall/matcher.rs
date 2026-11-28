//! Ties paths to the app (Go's `match.go`): exact bundle-id and helper-id locations, ByHost
//! preferences, app-group containers, low-confidence name matches, then the shared marking, the
//! structural guard and each item's ownership, size, action and command.

use std::collections::BTreeMap;

use spectra_host::pressure::gopath;

use super::fs::{self as ufs};
use super::guard::{check_item_path, check_resolved_parent, id_path};
use super::identity::{extends_id, has_fold_prefix, id_segments, inside, is_apple_id, unique_sorted};
use super::others::OtherApps;
use super::{App, CONFIDENCE_HIGH, CONFIDENCE_LOW, Item, Resolved, action, kind, reason};
use crate::gostrings::{go_equal_fold, go_to_lower};

/// A per-bundle-id location: `<dir>/<id><suffix>`.
pub(crate) struct IdLocation {
    pub dir: String,
    pub suffix: &'static str,
    pub kind: &'static str,
}

fn loc(lib: &str, sub: &str, suffix: &'static str, kind: &'static str) -> IdLocation {
    IdLocation { dir: gopath::join(&[lib, sub]), suffix, kind }
}

pub(crate) fn user_id_locations(lib: &str) -> Vec<IdLocation> {
    vec![
        loc(lib, "Application Support", "", kind::SUPPORT),
        loc(lib, "Caches", "", kind::CACHE),
        loc(lib, "Preferences", ".plist", kind::PREFERENCES),
        loc(lib, "Containers", "", kind::CONTAINER),
        loc(lib, "Saved Application State", ".savedState", kind::SAVED_STATE),
        loc(lib, "HTTPStorages", "", kind::HTTP_STORAGE),
        loc(lib, "HTTPStorages", ".binarycookies", kind::HTTP_STORAGE),
        loc(lib, "WebKit", "", kind::WEBKIT),
        loc(lib, "Logs", "", kind::LOGS),
        loc(lib, "Cookies", ".binarycookies", kind::COOKIES),
        loc(lib, "Application Scripts", "", kind::OTHER),
    ]
}

pub(crate) fn system_id_locations(lib: &str) -> Vec<IdLocation> {
    vec![
        loc(lib, "Application Support", "", kind::SUPPORT),
        loc(lib, "Caches", "", kind::CACHE),
        loc(lib, "Preferences", ".plist", kind::PREFERENCES),
        loc(lib, "Logs", "", kind::LOGS),
    ]
}

/// Display names too common to tie a folder to one app, even at low confidence.
const GENERIC_NAMES: &[&str] = &[
    "google",
    "microsoft",
    "apple",
    "adobe",
    "jetbrains",
    "mozilla",
    "oracle",
    "utilities",
    "helper",
    "update",
    "updater",
    "installer",
    "launcher",
    "agent",
    "shared",
    "common",
    "support",
    "data",
];

/// Accumulates items keyed by path; the first, strongest match wins.
pub(crate) struct Matcher<'o, 'a> {
    /// Items the structural guard dropped, with the reason.
    pub refused: Vec<String>,
    pub o: &'o Resolved<'a>,
    pub app: App,
    pub items: BTreeMap<String, Item>,
    pub labels: Vec<String>,
    pub others: OtherApps<'o, 'a>,
}

impl<'o, 'a> Matcher<'o, 'a> {
    pub fn new(o: &'o Resolved<'a>, app: &App) -> Self {
        Matcher {
            refused: Vec::new(),
            o,
            app: app.clone(),
            items: BTreeMap::new(),
            labels: Vec::new(),
            others: OtherApps::new(o, &app.path),
        }
    }

    /// Adds `path` when it exists and is not already an item; returns the item at `path`.
    pub fn add(&mut self, path: &str, kind: &str, reason: &str, detail: &str) -> Option<&mut Item> {
        let path = gopath::clean(path);
        if self.items.contains_key(&path) {
            return self.items.get_mut(&path);
        }
        if !ufs::exists(self.o.fs, &path) {
            return None;
        }
        let it = Item {
            path: path.clone(),
            kind: kind.into(),
            reason: reason.into(),
            detail: detail.into(),
            confidence: CONFIDENCE_HIGH.into(),
            ..Item::default()
        };
        Some(self.items.entry(path).or_insert(it))
    }

    /// Adds a path that is reported but never acted on. An existing item matched by a stronger
    /// rule is left as it is.
    pub fn add_shared(&mut self, path: &str, kind: &str, reason: &str, detail: &str, note: &str) {
        if self.items.contains_key(&gopath::clean(path)) {
            return;
        }
        if let Some(it) = self.add(path, kind, reason, detail) {
            it.shared = true;
            it.note = note.into();
        }
    }

    /// Adds `<loc.dir>/<id><suffix>` for each location.
    fn match_id_at(&mut self, locs: &[IdLocation], id: &str, reason: &str) {
        for l in locs {
            if let Some(p) = id_path(&l.dir, &format!("{id}{}", l.suffix)) {
                self.add(&p, l.kind, reason, id);
            }
        }
    }

    fn id_locations(&self) -> Vec<IdLocation> {
        let mut locs = user_id_locations(&self.o.user_library);
        locs.extend(system_id_locations(&self.o.system_library));
        locs
    }

    /// Every location named exactly after the bundle id or a declared helper id.
    fn match_ids(&mut self) {
        let locs = self.id_locations();
        let main = self.app.bundle_id.clone();
        self.match_id_at(&locs, &main, reason::BUNDLE_ID);
        self.match_by_host(&main, reason::BUNDLE_ID);
        for h in self.app.helper_ids.clone() {
            if !extends_id(&h, &main) {
                continue;
            }
            self.match_id_at(&locs, &h, reason::HELPER_OF_BUNDLE);
            self.match_by_host(&h, reason::HELPER_OF_BUNDLE);
        }
    }

    /// `ByHost/<id>.<host-uuid>.plist`. The middle part must be a host identifier so
    /// `com.foo.app` never claims `com.foo.app.helper.<uuid>`.
    fn match_by_host(&mut self, id: &str, reason: &str) {
        let dir = gopath::join(&[&self.o.user_library, "Preferences", "ByHost"]);
        let Ok(entries) = ufs::read_dir(self.o.fs, &dir) else { return };
        let prefix = format!("{id}.");
        for e in entries {
            if !has_fold_prefix(&e.name, &prefix) {
                continue;
            }
            let host = e.name[prefix.len()..].strip_suffix(".plist");
            if let (Some(host), Some(p)) = (host, id_path(&dir, &e.name))
                && is_host_id(host)
            {
                self.add(&p, kind::PREFERENCES, reason, id);
            }
        }
    }

    /// Application-group containers. A group the entitlements list is owned only when it is
    /// `group.<bundle id>[.*]` or `<team id>.*` for the verified team, and no other installed app
    /// lists it; any other listed group, and any unlisted group carrying the team id, is shared.
    fn match_groups(&mut self) {
        let dir = gopath::join(&[&self.o.user_library, "Group Containers"]);
        let mut listed = std::collections::BTreeSet::new();
        for g in self.app.app_groups.clone() {
            listed.insert(go_to_lower(&g));
            let Some(p) = id_path(&dir, &g) else { continue };
            let reason = if !self.app.team_id.is_empty() && has_fold_prefix(&g, &format!("{}.", self.app.team_id)) {
                reason::TEAM_ID
            } else {
                reason::ENTITLEMENT_GROUP
            };
            if self.add(&p, kind::GROUP_CONTAINER, reason, &g).is_none() {
                continue;
            }
            let note = if !self.app.owns_group(&g) {
                Some("the entitlements list this group, but it is not group.<bundle id> or <verified team id>.*")
            } else if self.others.lists_group(&g) {
                Some("another installed app lists this app group")
            } else {
                None
            };
            if let (Some(note), Some(it)) = (note, self.items.get_mut(&gopath::clean(&p))) {
                it.shared = true;
                it.note = note.into();
            }
        }
        if self.app.team_id.is_empty() {
            return;
        }
        let Ok(entries) = ufs::read_dir(self.o.fs, &dir) else { return };
        let team = format!("{}.", self.app.team_id);
        for e in entries {
            if listed.contains(&go_to_lower(&e.name)) || !has_fold_prefix(&e.name, &team) {
                continue;
            }
            if let Some(p) = id_path(&dir, &e.name) {
                self.add_shared(
                    &p,
                    kind::GROUP_CONTAINER,
                    reason::TEAM_ID,
                    &e.name,
                    "same team id, but this app's entitlements do not list the group",
                );
            }
        }
    }

    /// Application Support, Caches and Logs folders named exactly after the app, at low
    /// confidence, when the name is not generic, no other installed app uses it and no id match
    /// already covers them.
    fn match_names(&mut self) {
        for n in self.app.display_names.clone() {
            if GENERIC_NAMES.contains(&go_to_lower(n.trim()).as_str()) || self.others.claims_name(&n) {
                continue;
            }
            for (sub, kind) in [("Application Support", kind::SUPPORT), ("Caches", kind::CACHE), ("Logs", kind::LOGS)] {
                let Some(p) = id_path(&gopath::join(&[&self.o.user_library, sub]), &n) else { continue };
                if !ufs::is_dir(self.o.fs, &p) {
                    continue;
                }
                if let Some(it) = self.add(&p, kind, reason::NAME, &n)
                    && it.reason == reason::NAME
                {
                    it.confidence = CONFIDENCE_LOW.into();
                    it.note = "matched by folder name only".into();
                }
            }
        }
    }

    /// Why none of the app's id-derived items may be acted on, or "".
    fn whole_app_shared_note(&mut self) -> String {
        let id = self.app.bundle_id.clone();
        if let Some(dup) = self.others.same_id(&id) {
            return format!("another installed app has the same bundle id (ignoring case): {dup}");
        }
        if let Some((other, p)) = self.others.under(&id) {
            return format!("another installed app's bundle id {other} is under this app's id: {p}");
        }
        if is_apple_id(&id) && !self.app.apple_signed {
            return APPLE_NOTE.into();
        }
        if is_apple_id(&id) && !self.others.spotlight_ok {
            return APPLE_NO_SPOTLIGHT_NOTE.into();
        }
        if id_segments(&id) < 3 && self.app.team_id.is_empty() {
            return "the bundle id has fewer than three segments and the app has no verified team id".into();
        }
        String::new()
    }

    /// Why one id-derived item may not be acted on: its id is Apple's, or another installed
    /// app's bundle id.
    fn item_shared_note(&mut self, detail: &str) -> String {
        if detail.is_empty() {
            return String::new();
        }
        if is_apple_id(detail) && !self.app.apple_signed {
            return APPLE_NOTE.into();
        }
        if go_equal_fold(detail, &self.app.bundle_id) {
            return String::new();
        }
        match self.others.same_id(detail) {
            Some(p) => format!("another installed app has the bundle id {detail}: {p}"),
            None => String::new(),
        }
    }

    /// Reports id-derived items as shared when the ids they came from are not this app's alone
    /// (Go's `markShared`).
    fn mark_shared(&mut self) {
        let mut ids = self.app.helper_ids.clone();
        ids.extend(self.app.declared_jobs.iter().cloned());
        let main = self.app.bundle_id.clone();
        self.others.spotlight(&main, &ids);
        let whole = self.whole_app_shared_note();
        let paths: Vec<String> = self.items.keys().cloned().collect();
        for p in paths {
            let it = &self.items[&p];
            let (derived, detail, kind, shared) = (id_derived(it), it.detail.clone(), it.kind.clone(), it.shared);
            let mut note = String::new();
            if derived {
                note = whole.clone();
                if note.is_empty() {
                    note = self.item_shared_note(&detail);
                }
            }
            if note.is_empty() && kind != kind::BUNDLE && !self.others.spotlight_ok && is_apple_id(&detail) {
                note = APPLE_NO_SPOTLIGHT_NOTE.into();
            }
            if !note.is_empty()
                && !shared
                && let Some(it) = self.items.get_mut(&p)
            {
                it.shared = true;
                it.note = note;
            }
        }
    }

    /// Applies the structural guard, fills each item's state and returns the items sorted by path
    /// (Go's `finish`).
    pub fn finish(&mut self) -> Vec<Item> {
        let mut items = Vec::with_capacity(self.items.len());
        for it in self.items.values() {
            if check_item_path(self.o, &self.app.path, it).is_err() {
                continue;
            }
            if let Err(e) = check_resolved_parent(self.o, it) {
                self.refused.push(format!("not planned: {e}"));
                continue;
            }
            let mut it = it.clone();
            finish_item(self.o, &self.app, &mut it);
            items.push(it);
        }
        let mut items = drop_nested(items);
        items.sort_by(|a, b| a.path.cmp(&b.path));
        dedupe_commands(&mut items);
        items
    }
}

fn is_host_id(s: &str) -> bool {
    s.len() >= 12 && s.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-')
}

/// Whether an item was tied to the app only through an id (bundle, helper, label, group) or a
/// name, as opposed to the bundle itself, a job that runs from it, or a receipt that lists it.
fn id_derived(it: &Item) -> bool {
    it.kind != kind::BUNDLE && it.reason != reason::LAUNCHD_PROGRAM && it.reason != reason::RECEIPT
}

const APPLE_NOTE: &str = "a com.apple.* id, and the bundle is not signed by Apple (anchor apple)";

/// Marks `com.apple.*` items when Spotlight did not answer: a system app outside the scanned
/// folders may use the same id.
const APPLE_NO_SPOTLIGHT_NOTE: &str =
    "a com.apple.* id, and Spotlight did not answer, so another copy of the Apple app cannot be ruled out";

/// What [`collect`] found.
pub(crate) struct Collected {
    pub items: Vec<Item>,
    pub labels: Vec<String>,
    /// Items dropped by the guard, as warnings.
    pub refused: Vec<String>,
    /// False when mdfind failed or timed out, so only the app folders were searched for other
    /// copies.
    pub spotlight_ok: bool,
}

/// Runs every matcher and returns the items in a stable order (Go's `collect`).
pub(crate) fn collect(o: &Resolved<'_>, app: &App) -> Collected {
    let mut m = Matcher::new(o, app);
    if app.bundle_present || ufs::exists(o.fs, &app.path) {
        m.add(&app.path, kind::BUNDLE, reason::BUNDLE_ID, &app.bundle_id);
    }
    m.match_ids();
    m.match_groups();
    m.match_launchd();
    m.match_receipts();
    m.match_names();
    m.mark_shared();
    let items = m.finish();
    Collected { items, labels: unique_sorted(std::mem::take(&mut m.labels)), refused: m.refused, spotlight_ok: m.others.spotlight_ok }
}

/// Matches only `<location>/<bundle id><suffix>` for an app whose bundle is gone: no helpers,
/// jobs, groups, receipts or names (Go's `collectLeftovers`).
pub(crate) fn collect_leftovers(o: &Resolved<'_>, app: &App) -> Vec<Item> {
    let mut m = Matcher::new(o, app);
    let locs = m.id_locations();
    m.match_id_at(&locs, &app.bundle_id, reason::BUNDLE_ID);
    m.finish()
}

/// Keeps the first copy of a repeated root command, such as one `pkgutil --forget` for a
/// receipt's `.bom` and `.plist`.
fn dedupe_commands(items: &mut [Item]) {
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for it in items.iter_mut() {
        if it.command.is_empty() {
            continue;
        }
        if let Some(first) = seen.get(&it.command) {
            it.note = format!("handled by the command shown for {first}");
            it.command = String::new();
            continue;
        }
        seen.insert(it.command.clone(), it.path.clone());
    }
}

/// Removes items that live inside another planned item: moving the outer one already moves them.
fn drop_nested(mut items: Vec<Item>) -> Vec<Item> {
    items.sort_by_key(|it| it.path.len());
    let mut out: Vec<Item> = Vec::new();
    for it in items {
        let nested = out
            .iter()
            .any(|outer| it.path != outer.path && inside(&it.path, &outer.path) && !outer.shared && outer.confidence == CONFIDENCE_HIGH);
        if !nested {
            out.push(it);
        }
    }
    out
}

/// Fills ownership, size, removability, the default action and the command from the current
/// state of the path (Go's `finishItem`).
fn finish_item(o: &Resolved<'_>, app: &App, it: &mut Item) {
    let Ok(meta) = o.fs.meta(&it.path) else { return };
    it.owner_uid = meta.uid;
    it.symlink = meta.is_symlink();
    it.size_bytes = ufs::size(o.fs, o.clock, &it.path);
    it.removable_by_user =
        it.kind != kind::RECEIPT && it.kind != kind::RECEIPT_FILE && ufs::removable(o.fs, &it.path, &meta, o.uid, &o.gids);
    it.action = action_for(it, false).into();
    if it.kind == kind::RECEIPT_FILE {
        it.command = format!("pkgutil --file-info {}", shell_quote(&it.path));
        if it.note.is_empty() {
            it.note = format!("installed by receipt {}; check that no other tool replaced it, then remove it yourself", it.detail);
        }
    } else if it.action == action::NEEDS_ROOT {
        it.command = root_command(o, app, it);
    }
}

/// What apply does with an item. A file a receipt installed is never moved: another installer
/// may have replaced it with its own file or symlink since (Go's `actionFor`).
pub(crate) fn action_for(it: &Item, include_low: bool) -> &'static str {
    if it.kind == kind::RECEIPT_FILE || it.shared || (it.confidence != CONFIDENCE_HIGH && !include_low) {
        action::REPORT_ONLY
    } else if it.removable_by_user {
        action::TRASH
    } else {
        action::NEEDS_ROOT
    }
}

/// The command a user could run with sudo for an item Spectra will not touch. Paths are
/// single-quoted for a POSIX shell; a bootout is suggested only for a label the app owns.
pub(crate) fn root_command(o: &Resolved<'_>, app: &App, it: &Item) -> String {
    let mv = format!("sudo mv -n -- {} {}", shell_quote(&it.path), shell_quote(&format!("{}/", o.trash)));
    if it.kind == kind::RECEIPT {
        format!("sudo pkgutil --forget {}", shell_quote(&it.detail))
    } else if it.kind == kind::LAUNCH_DAEMON && app.boots_out(&it.detail) {
        format!("sudo launchctl bootout system/{} ; {mv}", shell_quote(&it.detail))
    } else if it.kind == kind::LAUNCH_AGENT && app.boots_out(&it.detail) {
        format!("launchctl bootout gui/{}/{} ; {mv}", o.uid, shell_quote(&it.detail))
    } else {
        mv
    }
}

/// Single quotes for a POSIX shell.
pub(crate) fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

//! The structural guard (Go's `guard.go`): ids that are safe path components, the folders each
//! item kind may sit directly in, the locations no item may be or contain, and the refusal of an
//! item reached through a symbolic link. It runs at plan time and again at apply time.

use std::collections::BTreeMap;

use spectra_host::pressure::gopath;

use super::fs::{self as ufs};
use super::identity::inside;
use super::matcher::{system_id_locations, user_id_locations};
use super::{Item, Resolved, kind};
use crate::bundleid;

/// Bounds an id used as a path component: a file name is at most 255 bytes and a suffix such as
/// `.savedState` is appended to some.
const MAX_ID_LEN: usize = 200;

/// Whether `s` is safe to use as one path component: a reverse-DNS id of at least two non-empty
/// dot-separated segments, made only of the characters bundleid allows. It rejects `.`, `..`,
/// `a/b`, `com..x`, `.x` and `x.`, so a join can never climb out of a location.
pub(crate) fn valid_id(s: &str) -> bool {
    if s.len() > MAX_ID_LEN || !bundleid::valid(s) {
        return false;
    }
    let segs: Vec<&str> = s.split('.').collect();
    segs.len() >= 2 && segs.iter().all(|seg| !seg.is_empty())
}

/// `<loc>/<name>`, only when the result sits directly in that directory (Go's `idPath`).
pub(crate) fn id_path(loc: &str, name: &str) -> Option<String> {
    let loc = gopath::clean(loc);
    let p = gopath::join(&[&loc, name]);
    (gopath::dir(&p) == loc && gopath::base(&p) == name).then_some(p)
}

/// The directories each item kind's items must sit directly in. The bundle and receipt files are
/// checked separately.
pub(crate) fn allowed_parents(o: &Resolved<'_>) -> BTreeMap<&'static str, Vec<String>> {
    let mut out: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    for l in user_id_locations(&o.user_library).into_iter().chain(system_id_locations(&o.system_library)) {
        out.entry(l.kind).or_default().push(gopath::clean(&l.dir));
    }
    out.entry(kind::PREFERENCES).or_default().push(gopath::join(&[&o.user_library, "Preferences", "ByHost"]));
    out.insert(kind::GROUP_CONTAINER, vec![gopath::join(&[&o.user_library, "Group Containers"])]);
    out.insert(
        kind::LAUNCH_AGENT,
        vec![gopath::join(&[&o.user_library, "LaunchAgents"]), gopath::join(&[&o.system_library, "LaunchAgents"])],
    );
    out.insert(kind::LAUNCH_DAEMON, vec![gopath::join(&[&o.system_library, "LaunchDaemons"])]);
    out.insert(kind::PRIVILEGED_HELPER, vec![gopath::join(&[&o.system_library, "PrivilegedHelperTools"])]);
    out.insert(kind::RECEIPT, vec![gopath::clean(&o.receipts)]);
    out
}

/// The directories no item may be, or contain.
fn protected_roots(o: &Resolved<'_>) -> Vec<String> {
    let mut roots: Vec<String> = ["/", "/Applications", "/Library", "/System", "/Users"].iter().map(|s| s.to_string()).collect();
    roots.extend([o.home.clone(), o.user_library.clone(), o.system_library.clone(), o.trash.clone(), o.receipts.clone()]);
    roots.extend(o.app_roots.iter().cloned());
    roots.extend(o.system_app_roots.iter().cloned());
    roots.extend(o.system_roots.iter().cloned());
    for dirs in allowed_parents(o).into_values() {
        roots.extend(dirs);
    }
    roots
}

/// The structural guard (Go's `checkItemPath`): an item is never a protected location or an
/// ancestor of one, the bundle item is exactly the app path, and every other id-derived item sits
/// directly in a location directory for its kind.
pub(crate) fn check_item_path(o: &Resolved<'_>, app_path: &str, it: &Item) -> Result<(), String> {
    let p = gopath::clean(&it.path);
    if p != it.path || !p.starts_with('/') {
        return Err(format!("item path {} is not a clean absolute path", super::identity::go_quote(&it.path)));
    }
    for r in protected_roots(o) {
        if !r.is_empty() && inside(&r, &p) {
            return Err(format!("item {p} is, or contains, the protected location {}", gopath::clean(&r)));
        }
    }
    match it.kind.as_str() {
        kind::BUNDLE => {
            if p != gopath::clean(app_path) {
                return Err(format!("bundle item {p} is not the app path {app_path}"));
            }
            return Ok(());
        }
        // Never moved; see actionFor.
        kind::RECEIPT_FILE => return Ok(()),
        _ => {}
    }
    let parents = allowed_parents(o);
    if parents.get(it.kind.as_str()).is_some_and(|dirs| dirs.iter().any(|d| gopath::dir(&p) == *d)) {
        return Ok(());
    }
    Err(format!("{} item {p} is not directly inside a {} location", it.kind, it.kind))
}

/// Refuses an item whose folder is reached through a symbolic link: a location folder that is
/// itself a link, or any parent whose resolved path differs from its text (Go's
/// `checkResolvedParent`). Receipts and the files they list are never moved and are not checked.
pub(crate) fn check_resolved_parent(o: &Resolved<'_>, it: &Item) -> Result<(), String> {
    if it.kind == kind::RECEIPT || it.kind == kind::RECEIPT_FILE {
        return Ok(());
    }
    let parent = gopath::dir(&gopath::clean(&it.path));
    if o.fs.meta(&parent).is_ok_and(|m| m.is_symlink()) {
        return Err(format!("{}: the folder {parent} is a symbolic link", it.path));
    }
    let resolved = ufs::eval_symlinks(o.fs, &parent).map_err(|e| format!("{}: resolve {parent}: {e}", it.path))?;
    if resolved != parent {
        return Err(format!("{}: the folder {parent} resolves to {resolved} through a symbolic link", it.path));
    }
    Ok(())
}

//! The app's identity from its bundle on disk (Go's `identity.go`): bundle id, helper ids,
//! declared launchd labels, verified team id and app groups, and the rules a plan's recorded
//! identity must pass.

use std::collections::BTreeSet;

use spectra_base::plist::{self, Value};
use spectra_base::proc::{Cmd, Runner};
use spectra_host::pressure::gopath;

use super::fs::{self as ufs, Fs};
use super::guard::valid_id;
use super::{App, ERR_APP_NOT_FOUND, ERR_SYSTEM_APP, Error, ErrorKind, Resolved};
use crate::codesignout;
use crate::detect::parse_signing_output;

/// The subset of Info.plist the planner uses.
#[derive(Clone, Debug, Default)]
pub(crate) struct BundleInfo {
    pub id: String,
    pub name: String,
    pub display_name: String,
    pub version: String,
    pub privileged: Vec<String>,
}

pub(crate) fn read_bundle_info(f: &dyn Fs, bundle: &str) -> Result<BundleInfo, String> {
    let data = ufs::read_file(f, &gopath::join(&[bundle, "Contents", "Info.plist"])).map_err(|e| format!("read Info.plist: {e}"))?;
    let root = plist::decode(&data).map_err(|e| format!("decode Info.plist: {e}"))?;
    let s = |k: &str| match root.lookup(k) {
        Some(Value::String(v)) => v.clone(),
        _ => String::new(),
    };
    let mut bi = BundleInfo {
        id: s("CFBundleIdentifier"),
        name: s("CFBundleName"),
        display_name: s("CFBundleDisplayName"),
        version: s("CFBundleShortVersionString"),
        privileged: Vec::new(),
    };
    if let Value::Dict(d) = &root
        && let Some(Value::Dict(p)) = d.get("SMPrivilegedExecutables")
    {
        bi.privileged = p.keys().cloned().collect();
    }
    Ok(bi)
}

/// Go's `filepath.Abs`.
fn abs(o: &Resolved<'_>, target: &str) -> Result<String, Error> {
    if target.starts_with('/') {
        return Ok(gopath::clean(target));
    }
    match (o.cwd)() {
        Some(cwd) => Ok(gopath::join(&[&cwd, target])),
        None => Err(Error::other(format!("resolve {target}: getwd: no working directory"))),
    }
}

/// Turns a `.app` path or a bundle id into a bundle path (Go's `resolveApp`).
pub(crate) fn resolve_app(o: &Resolved<'_>, target: &str) -> Result<String, Error> {
    if target.contains('/') {
        return abs(o, target);
    }
    // A bundle id may itself end in ".app" (com.foo.app), so an id lookup comes first and a bare
    // "Foo.app" falls back to a relative path.
    if valid_id(target) {
        for app in installed_apps(o.fs, &o.app_roots) {
            if read_bundle_info(o.fs, &app).is_ok_and(|bi| equal_fold(&bi.id, target)) {
                return Ok(app);
            }
        }
    }
    if target.ends_with(".app") && ufs::is_dir(o.fs, target) {
        return abs(o, target);
    }
    Err(Error::new(ErrorKind::AppNotFound, format!("{target}: {ERR_APP_NOT_FOUND}")))
}

/// The `.app` bundles under each root: directories and top-level symbolic links directly in the
/// root, and bundle directories one folder below it (Go's `installedApps`).
pub(crate) fn installed_apps(f: &dyn Fs, roots: &[String]) -> Vec<String> {
    let mut apps = Vec::new();
    let mut seen = BTreeSet::new();
    let mut add = |p: String| {
        if seen.insert(p.clone()) {
            apps.push(p);
        }
    };
    for root in roots {
        let Ok(entries) = ufs::read_dir(f, root) else { continue };
        for e in entries {
            let p = gopath::join(&[root, &e.name]);
            let Ok(meta) = f.meta(&p) else { continue };
            if e.name.ends_with(".app") {
                if meta.is_dir() || meta.is_symlink() {
                    add(p);
                }
            } else if meta.is_dir() {
                for sub in app_dirs_in(f, &p) {
                    add(sub);
                }
            }
        }
    }
    apps
}

/// The `.app` directories (not symlinks) directly in `dir`.
fn app_dirs_in(f: &dyn Fs, dir: &str) -> Vec<String> {
    let Ok(entries) = ufs::read_dir(f, dir) else { return Vec::new() };
    entries
        .into_iter()
        .map(|e| (e.name.ends_with(".app"), gopath::join(&[dir, &e.name])))
        .filter(|(is_app, p)| *is_app && ufs::is_dir(f, p))
        .map(|(_, p)| p)
        .collect()
}

pub(crate) fn under_any(path: &str, roots: &[String]) -> bool {
    roots.iter().any(|r| inside(path, r))
}

/// Whether `path` is `root` or below it, lexically.
pub(crate) fn inside(path: &str, root: &str) -> bool {
    let (path, root) = (gopath::clean(path), gopath::clean(root));
    path == root || path.starts_with(&format!("{}/", root.strip_suffix('/').unwrap_or(&root)))
}

/// [`inside`] ignoring case, as the default APFS volume compares names.
pub(crate) fn inside_fold(path: &str, root: &str) -> bool {
    inside(&path.to_lowercase(), &root.to_lowercase())
}

/// Builds the app identity from the bundle on disk (Go's `readIdentity`).
pub(crate) fn read_identity(o: &Resolved<'_>, bundle: &str) -> Result<App, Error> {
    if under_any(bundle, &o.system_roots) {
        return Err(Error::new(ErrorKind::SystemApp, format!("{bundle}: {ERR_SYSTEM_APP}")));
    }
    if o.fs.meta(bundle).is_ok_and(|m| m.is_symlink()) {
        return Err(symlinked_bundle_error(o, bundle));
    }
    if !ufs::is_dir(o.fs, bundle) {
        return Err(Error::other(format!("{bundle}: not an app bundle directory")));
    }
    let bi = read_bundle_info(o.fs, bundle).map_err(|e| Error::other(format!("{bundle}: {e}")))?;
    if !valid_id(&bi.id) {
        return Err(Error::other(format!("{bundle}: bundle id {} is not a usable reverse-DNS id", go_quote(&bi.id))));
    }
    let name = gopath::base(bundle);
    let name = name.strip_suffix(".app").unwrap_or(&name).to_string();
    let mut app = App {
        path: bundle.to_string(),
        bundle_id: bi.id.clone(),
        display_names: unique_sorted(non_empty(&[&name, &bi.name, &bi.display_name])),
        name,
        version: bi.version.clone(),
        bundle_present: true,
        ..App::default()
    };
    app.helper_ids = helper_ids(o.fs, bundle, &bi.id);
    app.declared_jobs = declared_jobs(o.fs, bundle, &bi);
    app.team_id = read_team_id(o.runner, bundle);
    app.app_groups = read_app_groups(o.runner, bundle);
    if app.uses_apple_id() {
        app.apple_signed = run_ok(o.runner, "codesign", &["--verify", "--strict", "-R=anchor apple", bundle]);
    }
    Ok(app)
}

/// Go's `%q`.
pub(crate) fn go_quote(s: &str) -> String {
    spectra_host::goerr::quote(s)
}

/// Explains a `.app` path that is a symbolic link, such as `/Applications/Safari.app` pointing
/// into the system volume.
fn symlinked_bundle_error(o: &Resolved<'_>, bundle: &str) -> Error {
    let Ok(target) = ufs::readlink(o.fs, bundle) else {
        return Error::other(format!("{bundle} is a symbolic link, not an app bundle; plan the bundle it points to"));
    };
    let target = if target.starts_with('/') { gopath::clean(&target) } else { gopath::join(&[&gopath::dir(bundle), &target]) };
    if under_any(&target, &o.system_roots) {
        return Error::new(ErrorKind::SystemApp, format!("{bundle} is a symbolic link to {target}: {ERR_SYSTEM_APP}"));
    }
    Error::other(format!("{bundle} is a symbolic link to {target}, not an app bundle; plan {target} itself"))
}

/// Bundle ids of sub-bundles that extend the main id (`id + "."`); sub-bundles with an unrelated
/// id are ignored, since their caches may belong to a shared framework.
fn helper_ids(f: &dyn Fs, bundle: &str, main_id: &str) -> Vec<String> {
    let dirs = [
        &["Contents", "Frameworks"][..],
        &["Contents", "Library", "LoginItems"],
        &["Contents", "XPCServices"],
        &["Contents", "PlugIns"],
        &["Contents", "Library", "SystemExtensions"],
    ];
    let mut ids = Vec::new();
    for d in dirs {
        let mut parts = vec![bundle];
        parts.extend_from_slice(d);
        let d = gopath::join(&parts);
        let Ok(entries) = ufs::read_dir(f, &d) else { continue };
        for e in entries {
            if !is_sub_bundle(&e.name) {
                continue;
            }
            if let Ok(bi) = read_bundle_info(f, &gopath::join(&[&d, &e.name]))
                && extends_id(&bi.id, main_id)
            {
                ids.push(bi.id);
            }
        }
    }
    unique_sorted(ids)
}

fn is_sub_bundle(name: &str) -> bool {
    matches!(ufs::ext(name), ".app" | ".xpc" | ".appex" | ".systemextension")
}

/// Launchd labels the app declares it installs: `SMPrivilegedExecutables` keys and tools in
/// `Contents/Library/LaunchServices`. The matcher trusts only those under the app's own id.
fn declared_jobs(f: &dyn Fs, bundle: &str, bi: &BundleInfo) -> Vec<String> {
    let mut labels: Vec<String> = bi.privileged.iter().filter(|k| valid_id(k)).cloned().collect();
    if let Ok(entries) = ufs::read_dir(f, &gopath::join(&[bundle, "Contents", "Library", "LaunchServices"])) {
        labels.extend(entries.into_iter().map(|e| e.name).filter(|n| valid_id(n)));
    }
    unique_sorted(labels)
}

/// The bundle's verified team id, or "" when the signature does not verify, codesign fails, the
/// signature is ad hoc, or no team is set.
pub(crate) fn read_team_id(r: &dyn Runner, bundle: &str) -> String {
    if !verified_bundle(r, bundle) {
        return String::new();
    }
    let Ok(res) = r.run(&Cmd::new("codesign", ["-dv", bundle])) else { return String::new() };
    if res.exit_code != 0 {
        return String::new();
    }
    let out = format!("{}\n{}", String::from_utf8_lossy(&res.stderr), String::from_utf8_lossy(&res.stdout));
    let (team, _) = parse_signing_output(&out);
    if out.contains("Signature=adhoc") || !valid_team_id(&team) {
        return String::new();
    }
    team
}

/// Whether the bundle passes `codesign --verify --strict`; a rejection that is only Finder
/// metadata is retried with a plain verify, which still checks code and resources.
fn verified_bundle(r: &dyn Runner, bundle: &str) -> bool {
    let Ok(res) = r.run(&Cmd::new("codesign", ["--verify", "--strict", bundle])) else { return false };
    if res.exit_code == 0 {
        return true;
    }
    let text = format!("{}{}", String::from_utf8_lossy(&res.stderr), String::from_utf8_lossy(&res.stdout));
    if !codesignout::only_detritus(&text) {
        return false;
    }
    run_ok(r, "codesign", &["--verify", bundle])
}

/// Whether the command ran and exited 0.
pub(crate) fn run_ok(r: &dyn Runner, name: &str, args: &[&str]) -> bool {
    r.run(&Cmd::new(name, args.iter().copied())).is_ok_and(|res| res.exit_code == 0)
}

/// Whether `id` is in Apple's namespace: `com.apple`, `com.apple.*`, or the app group
/// `group.com.apple.*`.
pub(crate) fn is_apple_id(id: &str) -> bool {
    equal_fold(id, "com.apple") || has_fold_prefix(id, "com.apple.") || has_fold_prefix(id, "group.com.apple.")
}

impl App {
    /// Whether the main id, a helper id, a declared label or an app group is Apple's.
    pub(crate) fn uses_apple_id(&self) -> bool {
        std::iter::once(&self.bundle_id)
            .chain(&self.helper_ids)
            .chain(&self.declared_jobs)
            .chain(&self.app_groups)
            .any(|id| is_apple_id(id))
    }

    /// Whether apply may run `launchctl bootout` for `label`: only the app's own label (its
    /// bundle id or under it), never a `com.apple.*` one.
    pub(crate) fn boots_out(&self, label: &str) -> bool {
        owns_id(&self.bundle_id, label) && !is_apple_id(label)
    }

    /// Whether the app may claim group `g` as its own: `group.<bundle id>[.*]`, or `<team id>.*`
    /// for the app's verified team id.
    pub(crate) fn owns_group(&self, g: &str) -> bool {
        if owns_id(&format!("group.{}", self.bundle_id), g) {
            return true;
        }
        !self.team_id.is_empty() && valid_team_id(&self.team_id) && valid_id(g) && has_fold_prefix(g, &format!("{}.", self.team_id))
    }
}

/// The dot-separated segments of `id`.
pub(crate) fn id_segments(id: &str) -> usize {
    id.matches('.').count() + 1
}

pub(crate) fn valid_team_id(s: &str) -> bool {
    s.len() == 10 && s.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

/// The application-group ids in the bundle's entitlements.
pub(crate) fn read_app_groups(r: &dyn Runner, bundle: &str) -> Vec<String> {
    let Ok(out) = spectra_base::proc::output(r, &Cmd::new("codesign", ["-d", "--entitlements", ":-", bundle])) else { return Vec::new() };
    if String::from_utf8_lossy(&out).trim().is_empty() {
        return Vec::new();
    }
    let Ok(Value::Dict(root)) = plist::decode(&out) else { return Vec::new() };
    let Some(Value::Array(groups)) = root.get("com.apple.security.application-groups") else { return Vec::new() };
    unique_sorted(
        groups
            .iter()
            .filter_map(|g| match g {
                Value::String(s) if valid_id(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
    )
}

/// Go's `strings.HasPrefix` ignoring ASCII case: bundle ids name folders on a case-insensitive
/// volume.
pub(crate) fn has_fold_prefix(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Whether `id` is `main_id` itself or `main_id` followed by more dot segments, ignoring case.
pub(crate) fn owns_id(main_id: &str, id: &str) -> bool {
    valid_id(id) && (equal_fold(id, main_id) || extends_id(id, main_id))
}

/// Whether `id` is `main_id` followed by more dot segments.
pub(crate) fn extends_id(id: &str, main_id: &str) -> bool {
    valid_id(id) && id.len() > main_id.len() + 1 && has_fold_prefix(id, &format!("{main_id}."))
}

/// Go's `strings.EqualFold`: equal under simple Unicode case folding.
pub(crate) fn equal_fold(a: &str, b: &str) -> bool {
    let one = |mut it: std::char::ToLowercase| match (it.next(), it.next()) {
        (Some(c), None) => Some(c),
        _ => None,
    };
    let upper = |c: char| {
        let mut it = c.to_uppercase();
        match (it.next(), it.next()) {
            (Some(u), None) => Some(u),
            _ => None,
        }
    };
    let (mut x, mut y) = (a.chars(), b.chars());
    loop {
        match (x.next(), y.next()) {
            (None, None) => return true,
            (Some(c), Some(d)) if c == d => {}
            (Some(c), Some(d)) => {
                let lower_same = one(c.to_lowercase()).is_some_and(|l| Some(l) == one(d.to_lowercase()));
                if !lower_same && !upper(c).is_some_and(|u| Some(u) == upper(d)) {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

pub(crate) fn contains_fold(list: &[String], s: &str) -> bool {
    list.iter().any(|v| equal_fold(v, s))
}

fn non_empty(vals: &[&str]) -> Vec<String> {
    vals.iter().filter(|v| !v.trim().is_empty()).map(|v| v.to_string()).collect()
}

/// Go's `uniqueSorted`: never nil.
pub(crate) fn unique_sorted(vals: Vec<String>) -> Vec<String> {
    let set: BTreeSet<String> = vals.into_iter().collect();
    set.into_iter().collect()
}

/// Checks a plan's recorded identity against the rules the planner itself applies, so an edited
/// plan cannot widen what is matched (Go's `validateIdentity`).
pub(crate) fn validate_identity(a: &App) -> Result<(), String> {
    if !valid_id(&a.bundle_id) {
        return Err(format!("plan bundle id {} is invalid", go_quote(&a.bundle_id)));
    }
    if !a.path.ends_with(".app") || !a.path.starts_with('/') || gopath::clean(&a.path) != a.path {
        return Err(format!("plan app path {} is not a clean absolute .app path", go_quote(&a.path)));
    }
    if let Some(h) = a.helper_ids.iter().find(|h| !extends_id(h, &a.bundle_id)) {
        return Err(format!("plan helper id {} does not extend {}", go_quote(h), a.bundle_id));
    }
    if let Some(l) = a.declared_jobs.iter().find(|l| !valid_id(l)) {
        return Err(format!("plan launchd label {} is invalid", go_quote(l)));
    }
    if !a.team_id.is_empty() && !valid_team_id(&a.team_id) {
        return Err(format!("plan team id {} is invalid", go_quote(&a.team_id)));
    }
    if let Some(g) = a.app_groups.iter().find(|g| !valid_id(g)) {
        return Err(format!("plan app group {} is invalid", go_quote(g)));
    }
    if let Some(r) = a.receipts.iter().find(|r| !valid_id(r)) {
        return Err(format!("plan receipt {} is invalid", go_quote(r)));
    }
    Ok(())
}

/// Whether the plan was built from the bundle now on disk (Go's `sameIdentity`).
pub(crate) fn same_identity(plan: &App, fresh: &App) -> Result<(), String> {
    if plan.bundle_id != fresh.bundle_id {
        return Err(format!("bundle id changed: plan {}, bundle {}", plan.bundle_id, fresh.bundle_id));
    }
    if plan.team_id != fresh.team_id {
        return Err(format!("team id changed: plan {}, bundle {}", go_quote(&plan.team_id), go_quote(&fresh.team_id)));
    }
    if plan.apple_signed != fresh.apple_signed {
        return Err(format!("apple signature changed: plan {}, bundle {}", plan.apple_signed, fresh.apple_signed));
    }
    if plan.helper_ids.join(",") != fresh.helper_ids.join(",") {
        return Err("helper bundle ids differ from the bundle on disk".into());
    }
    if plan.declared_jobs.join(",") != fresh.declared_jobs.join(",") {
        return Err("declared launchd labels differ from the bundle on disk".into());
    }
    if plan.app_groups.join(",") != fresh.app_groups.join(",") {
        return Err("app groups differ from the bundle on disk".into());
    }
    Ok(())
}

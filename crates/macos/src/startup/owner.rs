//! Which app a startup item belongs to (Go's `startup/owner.go`): the `.app` containing its
//! program, an app named by its AssociatedBundleIdentifiers, or an app whose bundle id equals or
//! prefixes its label. Team ids come from the classifier's codesign reading.

use std::path::Path;
use std::sync::Arc;

use spectra_base::plist::{self, Value};
use spectra_base::proc::CancelToken;
use spectra_host::classify::{self, Classification, Classifier, Input};

use super::{Env, Item, MAX_PLIST, Merger, Owner, SOURCE_OWNER, STATUS_OK, SourceStatus, add_source, fill_from_btm};
use crate::detect::gopath;

/// One `.app` found under the app directories.
#[derive(Clone, Debug, Default)]
struct InstalledApp {
    name: String,
    path: String,
    bundle_id: String,
    main_exe: String,
}

impl Env<'_> {
    /// Fills `Item::owner` for rows BTM did not already attribute.
    pub(super) fn attribute_owners(&self, m: &mut Merger) -> SourceStatus {
        let cl = Classifier::new(classify::Options {
            os: self.deps.os,
            runner: Arc::clone(&self.deps.runner),
            fs: Arc::clone(&self.deps.fs),
            store: None,
            workers: 0,
            max_scan_bytes: 0,
            proc_fs: String::new(),
            arch: String::new(),
        });
        let mut rows: Vec<&mut Item> = m.rows.iter_mut().filter(|r| self.owners_for.is_empty() || r.label == self.owners_for).collect();
        owners_from_programs(&cl, &mut rows);
        self.owners_from_apps(&cl, &mut rows);
        for r in rows {
            fill_from_btm(r);
            if r.owner.is_some() {
                add_source(r, SOURCE_OWNER);
            }
        }
        SourceStatus { name: SOURCE_OWNER.into(), status: STATUS_OK.into(), detail: String::new() }
    }

    /// Attributes the remaining rows by bundle id, reading the installed apps only when some
    /// row still needs an owner.
    fn owners_from_apps(&self, cl: &Classifier, rows: &mut [&mut Item]) {
        let mut apps: Option<Vec<InstalledApp>> = None;
        let mut matched = Vec::new();
        let mut exes = Vec::new();
        for (i, r) in rows.iter_mut().enumerate() {
            if r.owner.is_some() {
                continue;
            }
            let apps = apps.get_or_insert_with(|| self.installed_apps());
            let Some((app, via)) = match_app(apps, r) else { continue };
            r.owner = Some(Owner {
                app: app.name.clone(),
                bundle_path: app.path.clone(),
                bundle_id: app.bundle_id.clone(),
                via: via.into(),
                ..Owner::default()
            });
            if !app.main_exe.is_empty() {
                matched.push(i);
                exes.push(Input { executable_path: app.main_exe.clone(), ..Input::default() });
            }
        }
        for (k, res) in classify_all(cl, &exes).iter().enumerate() {
            if let Some(o) = rows[matched[k]].owner.as_mut() {
                o.team_id = team_id(res);
            }
        }
    }

    fn app_dirs(&self) -> Vec<String> {
        if let Some(dirs) = &self.opts.app_dirs {
            return dirs.clone();
        }
        let mut dirs = vec!["/Applications".to_string(), "/Applications/Utilities".to_string()];
        if !self.home.is_empty() {
            dirs.push(gopath::join(&[&self.home, "Applications"]));
        }
        dirs
    }

    /// The `.app` bundles directly in each app directory and one folder level down.
    fn installed_apps(&self) -> Vec<InstalledApp> {
        let mut apps = Vec::new();
        for d in self.app_dirs() {
            self.walk_apps(&d, 0, &mut apps);
        }
        apps
    }

    fn walk_apps(&self, dir: &str, depth: u8, apps: &mut Vec<InstalledApp>) {
        let Ok(entries) = self.deps.fs.read_dir(Path::new(dir)) else { return };
        for ent in entries {
            let path = gopath::join(&[dir, &ent.name]);
            if ent.name.ends_with(".app") {
                apps.push(self.read_app(&path));
            } else if ent.file_type == spectra_base::fs::FileType::Dir && depth == 0 {
                self.walk_apps(&path, 1, apps);
            }
        }
    }

    fn read_app(&self, path: &str) -> InstalledApp {
        let base = gopath::base(path);
        let mut app =
            InstalledApp { name: base.strip_suffix(".app").unwrap_or(&base).to_string(), path: path.into(), ..InstalledApp::default() };
        let Ok(data) = self.read_limited(&gopath::join(&[path, "Contents", "Info.plist"]), MAX_PLIST) else { return app };
        let Ok(v) = plist::decode(&data) else { return app };
        if let Some(Value::String(id)) = v.lookup("CFBundleIdentifier") {
            app.bundle_id = id.clone();
        }
        if let Some(Value::String(exe)) = v.lookup("CFBundleExecutable")
            && !exe.is_empty()
            && !exe.contains('/')
        {
            app.main_exe = gopath::join(&[path, "Contents", "MacOS", exe]);
        }
        app
    }
}

fn classify_all(cl: &Classifier, inputs: &[Input]) -> Vec<Classification> {
    if inputs.is_empty() {
        return Vec::new();
    }
    cl.classify(inputs, &|_| Vec::new(), &CancelToken::new()).0
}

/// Attributes rows whose program sits inside a `.app`; the rest are skipped, so no helper
/// binary is read or codesigned for nothing.
fn owners_from_programs(cl: &Classifier, rows: &mut [&mut Item]) {
    let mut pending = Vec::new();
    let mut inputs = Vec::new();
    for (i, r) in rows.iter().enumerate() {
        if r.owner.is_none() && r.program.starts_with('/') && r.program.contains(".app/") {
            pending.push(i);
            inputs.push(Input { executable_path: r.program.clone(), ..Input::default() });
        }
    }
    for (k, res) in classify_all(cl, &inputs).iter().enumerate() {
        if let Some(app) = &res.app {
            rows[pending[k]].owner = Some(Owner {
                app: app.name.clone(),
                bundle_path: app.bundle_path.clone(),
                bundle_id: app.bundle_id.clone(),
                team_id: team_id(res),
                via: "program_in_bundle".into(),
                ..Owner::default()
            });
        }
    }
}

fn team_id(res: &Classification) -> String {
    res.signing.as_ref().map(|s| s.team_id.clone()).unwrap_or_default()
}

/// The app an item belongs to by bundle id: an exact AssociatedBundleIdentifiers match wins,
/// else the longest bundle id that equals the label or is a dotted prefix of it.
fn match_app<'a>(apps: &'a [InstalledApp], r: &Item) -> Option<(&'a InstalledApp, &'static str)> {
    for id in &r.assoc {
        if let Some(a) = apps.iter().find(|a| &a.bundle_id == id) {
            return Some((a, "associated_bundle_identifier"));
        }
    }
    let mut best: Option<&InstalledApp> = None;
    for a in apps {
        let id = &a.bundle_id;
        if id.is_empty() || (&r.label != id && !r.label.starts_with(&format!("{id}."))) {
            continue;
        }
        if best.is_none_or(|b| id.len() > b.bundle_id.len()) {
            best = Some(a);
        }
    }
    best.map(|b| (b, "bundle_id_prefix"))
}

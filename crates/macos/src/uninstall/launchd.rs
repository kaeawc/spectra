//! Launchd jobs tied to the app (Go's `launchd.go`): agents and daemons whose program runs from
//! the bundle, whose label is the bundle id or one the app declares, or that name the app in
//! `AssociatedBundleIdentifiers`, and the privileged helper tools they run.

use spectra_base::plist::{self, Value};
use spectra_host::pressure::gopath;

use super::fs::{self as ufs};
use super::guard::id_path;
use super::identity::{contains_fold, inside, owns_id};
use super::matcher::Matcher;
use super::{kind, reason};
use crate::gostrings::go_equal_fold;

/// The subset of a launchd plist used for matching.
#[derive(Default)]
struct LaunchJob {
    label: String,
    program: String,
    associated: Vec<String>,
}

fn read_launch_job(f: &dyn super::fs::Fs, path: &str) -> Option<LaunchJob> {
    let data = ufs::read_file(f, path).ok()?;
    let Ok(Value::Dict(root)) = plist::decode(&data) else { return None };
    let mut j = LaunchJob::default();
    if let Some(Value::String(s)) = root.get("Label") {
        j.label = s.clone();
    }
    if let Some(Value::String(s)) = root.get("Program") {
        j.program = s.clone();
    } else if let Some(Value::Array(a)) = root.get("ProgramArguments")
        && let Some(Value::String(s)) = a.first()
    {
        j.program = s.clone();
    }
    if let Some(v) = root.get("AssociatedBundleIdentifiers") {
        j.associated = strings_of(v);
    }
    Some(j)
}

fn strings_of(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a
            .iter()
            .filter_map(|e| match e {
                Value::String(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

const DECLARED_NOT_OWNED: &str = "declared by the app, but the label is not under its bundle id";

impl Matcher<'_, '_> {
    /// Ties a launchd job to the app: its program runs from inside the bundle, its label is the
    /// bundle id or an id the app declares, or it names the app in AssociatedBundleIdentifiers.
    /// Returns the reason and, when the job is reported only, why.
    fn job_match(&self, j: &LaunchJob) -> Option<(&'static str, &'static str)> {
        if !j.program.is_empty()
            && j.program.starts_with('/')
            && inside(&j.program, &self.app.path)
            && gopath::clean(&j.program) != gopath::clean(&self.app.path)
        {
            return Some((reason::LAUNCHD_PROGRAM, ""));
        }
        let own = owns_id(&self.app.bundle_id, &j.label);
        if go_equal_fold(&j.label, &self.app.bundle_id) {
            return Some((reason::BUNDLE_ID, ""));
        }
        if contains_fold(&self.app.helper_ids, &j.label) {
            return Some((reason::HELPER_OF_BUNDLE, ""));
        }
        if contains_fold(&self.app.declared_jobs, &j.label) {
            return Some((reason::HELPER_OF_BUNDLE, if own { "" } else { DECLARED_NOT_OWNED }));
        }
        let (mut associated, mut all_own) = (false, true);
        for a in &j.associated {
            if owns_id(&self.app.bundle_id, a) {
                associated = true;
            } else {
                all_own = false;
            }
        }
        if !associated {
            return None;
        }
        if !own || !all_own {
            return Some((
                reason::BUNDLE_ID,
                "AssociatedBundleIdentifiers names this app, but the job's label or other entries are not under its bundle id",
            ));
        }
        Some((reason::BUNDLE_ID, ""))
    }

    pub(crate) fn match_launchd(&mut self) {
        let dirs = [
            (gopath::join(&[&self.o.user_library, "LaunchAgents"]), kind::LAUNCH_AGENT),
            (gopath::join(&[&self.o.system_library, "LaunchAgents"]), kind::LAUNCH_AGENT),
            (gopath::join(&[&self.o.system_library, "LaunchDaemons"]), kind::LAUNCH_DAEMON),
        ];
        let helpers = gopath::join(&[&self.o.system_library, "PrivilegedHelperTools"]);
        for (dir, k) in &dirs {
            let Ok(entries) = ufs::read_dir(self.o.fs, dir) else { continue };
            for e in entries {
                if e.name.ends_with(".plist") {
                    self.match_job(&gopath::join(&[dir, &e.name]), k, &helpers);
                }
            }
        }
        for label in self.app.declared_jobs.clone() {
            let Some(p) = id_path(&helpers, &label) else { continue };
            if owns_id(&self.app.bundle_id, &label) {
                self.add(&p, kind::PRIVILEGED_HELPER, reason::HELPER_OF_BUNDLE, &label);
            } else {
                self.add_shared(&p, kind::PRIVILEGED_HELPER, reason::HELPER_OF_BUNDLE, &label, DECLARED_NOT_OWNED);
            }
        }
    }

    fn match_job(&mut self, path: &str, k: &str, helpers: &str) {
        match self.o.fs.meta(path) {
            Ok(m) if !m.is_symlink() => {}
            _ => return,
        }
        let Some(j) = read_launch_job(self.o.fs, path) else { return };
        if j.label.is_empty() {
            return;
        }
        let Some((reason, note)) = self.job_match(&j) else { return };
        if !self.add_job_item(path, k, reason, &j.label, note) {
            return;
        }
        self.labels.push(j.label.clone());
        if !j.program.is_empty() && j.program.starts_with('/') && gopath::dir(&gopath::clean(&j.program)) == helpers {
            self.add_job_item(&gopath::clean(&j.program), kind::PRIVILEGED_HELPER, reason, &j.label, note);
        }
    }

    /// Adds a job's file, shared with `note` when it has one; reports whether an item is there.
    fn add_job_item(&mut self, path: &str, k: &str, reason: &str, label: &str, note: &str) -> bool {
        if note.is_empty() {
            return self.add(path, k, reason, label).is_some();
        }
        self.add_shared(path, k, reason, label, note);
        self.items.contains_key(&gopath::clean(path))
    }
}

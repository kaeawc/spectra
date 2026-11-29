//! Checks 1-6 of the design (Go's `launchd_checks.go`): the label, the one plist path it may
//! have, its owner and mode, no duplicate definitions, and the program and the bundle that owns
//! it. Nothing here changes state.

use spectra_base::plist::{self, Value};
use spectra_host::goerr::quote;
use spectra_host::helperclient::{LaunchdState, LaunchdTarget};
use spectra_macos::detect::gopath;

use super::fs::{FileMeta, perm_string, read_no_follow, root_dir, same_file, writable_by_others};
use super::{
    APPLICATIONS_DIR, Check, HELPER_LABEL, LAUNCH_DAEMONS_DIR, LAUNCHCTL, MAX_LABEL_LEN, MAX_LABEL_SCAN, MAX_PLIST_BYTES,
    PRIVILEGED_HELPER_TOOLS_DIR, SYSTEM_LAUNCH_DAEMONS_DIR, Service, eq_fold, has_fold_prefix, reason, refuse,
};

/// The outcome of every check passing for one label and action (Go's `verified`).
#[derive(Clone, Debug, Default)]
pub struct Verified {
    pub action: String,
    pub label: String,
    pub target: LaunchdTarget,
    pub plist_meta: FileMeta,
    pub program_meta: FileMeta,
    pub cdhash: String,
    pub assoc: Vec<String>,
    pub state: LaunchdState,
    pub planned: Vec<Vec<String>>,
}

impl Service {
    /// Go's `verify`: checks 0-9 from scratch. A refusal is a failed check; a fault is anything
    /// else.
    pub(super) fn verify(&self, label: &str, action: &str) -> Check<Verified> {
        let deny = self.load_denylist()?;
        deny.match_label(label)?;
        check_label(label)?;
        let mut v = Verified { action: action.into(), label: label.into(), ..Verified::default() };
        let root = self.read_target(&mut v)?;
        self.check_duplicates(label, &v.target.plist_path)?;
        self.resolve_program(&mut v, &root)?;
        self.check_signing(&mut v)?;
        deny.match_team(&v.target.team_id)?;
        self.check_launchd(&mut v)?;
        self.check_managed(&v)?;
        v.planned = plan(action, label, &v.target.plist_path, v.state.loaded);
        Ok(v)
    }

    /// Checks 2-4: the plist, and its parsed contents.
    fn read_target(&self, v: &mut Verified) -> Check<Value> {
        let Some(plist_path) = plist_path_for(&v.label) else {
            return Err(refuse(reason::LABEL_FILE_MISMATCH, format!("no plist path can be built for {}", quote(&v.label))));
        };
        root_dir(self.fs.as_ref(), LAUNCH_DAEMONS_DIR).map_err(|e| refuse(reason::PLIST_PERMISSIONS, e))?;
        if self.fs.eval_symlinks(LAUNCH_DAEMONS_DIR).map_or(true, |r| r != LAUNCH_DAEMONS_DIR) {
            return Err(refuse(reason::SYMLINK, format!("{LAUNCH_DAEMONS_DIR} resolves through a symbolic link")));
        }
        let lst = match self.fs.lstat(&plist_path) {
            Ok(m) => m,
            Err(e) if e.not_exist => return Err(self.missing_plist(&v.label, &plist_path)),
            Err(e) => return Err(refuse(reason::UNREADABLE_PLIST, format!("lstat {plist_path}: {e}"))),
        };
        check_plist_file(&plist_path, &lst)?;
        let (data, meta) =
            read_no_follow(self.fs.as_ref(), &plist_path, &lst, MAX_PLIST_BYTES).map_err(|e| refuse(reason::UNREADABLE_PLIST, e))?;
        check_plist_file(&plist_path, &meta)?;
        v.plist_meta = meta;
        v.target.plist_path.clone_from(&plist_path);
        v.target.plist_sha256 = crate::sha256::hex(&data);
        let root = match plist::decode(&data) {
            Ok(root @ Value::Dict(_)) => root,
            _ => return Err(refuse(reason::UNREADABLE_PLIST, format!("{plist_path} is not a property list dictionary"))),
        };
        let got = string_key(&root, "Label");
        if got != v.label {
            return Err(refuse(
                reason::LABEL_FILE_MISMATCH,
                format!("{plist_path} defines label {}, not {}", quote(&got), quote(&v.label)),
            ));
        }
        if dict_has(&root, "BundleProgram") {
            return Err(refuse(
                reason::BUNDLE_PROGRAM,
                format!("{plist_path} uses BundleProgram (an SMAppService job); those are out of scope"),
            ));
        }
        Ok(root)
    }

    /// Go's `missingPlist`: a label defined under another file name, or by no plist.
    fn missing_plist(&self, label: &str, plist_path: &str) -> super::Fail {
        let names = match self.fs.read_dir(LAUNCH_DAEMONS_DIR) {
            Ok(n) => n,
            Err(e) => return refuse(reason::UNREADABLE_PLIST, format!("read {LAUNCH_DAEMONS_DIR}: {e}")),
        };
        let mut others = Vec::new();
        for name in names {
            let p = format!("{LAUNCH_DAEMONS_DIR}/{name}");
            if !candidate_plist(&name) {
                continue;
            }
            if eq_fold(&self.peek_label(&p).label, label) {
                others.push(p);
            }
        }
        if !others.is_empty() {
            return refuse(
                reason::LABEL_FILE_MISMATCH,
                format!(
                    "{plist_path} does not exist; the label is defined by {}, and the helper acts only on {plist_path}",
                    others.join(", ")
                ),
            );
        }
        refuse(reason::UNKNOWN_LABEL, format!("no system launch daemon plist {plist_path}"))
    }

    /// Check 5: no other plist in a system-domain directory defines the label, and none it
    /// cannot read might.
    fn check_duplicates(&self, label: &str, plist_path: &str) -> Check<()> {
        let mut unknown = Vec::new();
        for dir in [LAUNCH_DAEMONS_DIR, SYSTEM_LAUNCH_DAEMONS_DIR] {
            let names = self.fs.read_dir(dir).map_err(|e| refuse(reason::UNREADABLE_PLIST, format!("read {dir}: {e}")))?;
            for name in names {
                let p = format!("{dir}/{name}");
                if p == plist_path || !candidate_plist(&name) {
                    continue;
                }
                let peek = self.peek_label(&p);
                if eq_fold(&peek.label, label) {
                    return Err(refuse(
                        reason::DUPLICATE_LABEL,
                        format!(
                            "{p} also defines {label} and launchd loads only one job per label; remove or rename the extra plist first"
                        ),
                    ));
                }
                if !(peek.ok || peek.inert || !peek.label.is_empty()) {
                    unknown.push(p);
                }
            }
        }
        if !unknown.is_empty() {
            return Err(refuse(
                reason::UNREADABLE_PLIST,
                format!("could not read the label of {}, so a second job with this label cannot be ruled out", unknown.join(", ")),
            ));
        }
        Ok(())
    }

    /// Go's `peekLabel`: the Label of the plist at `path`.
    fn peek_label(&self, path: &str) -> Peek {
        let Ok(lst) = self.fs.lstat(path) else { return Peek::default() };
        if !lst.is_regular() {
            return Peek::default();
        }
        if lst.size == 0 {
            return Peek { inert: true, ok: true, ..Peek::default() };
        }
        if lst.size > MAX_PLIST_BYTES {
            return self.scan_large_label(path, &lst);
        }
        let Ok((data, _)) = read_no_follow(self.fs.as_ref(), path, &lst, MAX_PLIST_BYTES) else { return Peek::default() };
        let Ok(Value::Dict(d)) = plist::decode(&data) else { return Peek::default() };
        match d.get("Label") {
            None => Peek { inert: true, ok: true, ..Peek::default() },
            Some(Value::String(s)) => Peek { label: s.clone(), ok: true, ..Peek::default() },
            Some(_) => Peek::default(),
        }
    }

    /// A plist over the read cap: its label from a bounded streaming scan, never `ok`.
    fn scan_large_label(&self, path: &str, lst: &FileMeta) -> Peek {
        use std::io::Read;
        let Ok((rc, meta)) = self.fs.open_no_follow(path) else { return Peek::default() };
        if !same_file(lst, &meta) {
            return Peek::default();
        }
        let mut data = Vec::new();
        if rc.take(MAX_LABEL_SCAN).read_to_end(&mut data).is_err() {
            return Peek::default();
        }
        match spectra_macos::startup::plistlabel::scan_plist_label(&data) {
            Ok(label) => Peek { label, ..Peek::default() },
            Err(spectra_macos::startup::plistlabel::ScanError::NoLabel) => Peek { inert: true, ..Peek::default() },
            Err(_) => Peek::default(),
        }
    }

    /// Go's `checkProgramFile`: a clean absolute path outside the system trees, with no
    /// symlink, to a regular file only root can replace; records the file's identity.
    fn check_program_file(&self, v: &mut Verified, program: &str) -> Check<()> {
        if program.is_empty() || !gopath::is_abs(program) || gopath::clean(program) != program {
            return Err(refuse(
                reason::PROGRAM_NOT_IN_BUNDLE,
                format!("the job's program {} is not a clean absolute path", quote(program)),
            ));
        }
        for p in SYSTEM_PREFIXES {
            if under_fold(program, p) {
                return Err(refuse(reason::SYSTEM_PATH, format!("the program {program} is under {p}")));
            }
        }
        if self.fs.eval_symlinks(program).map_or(true, |r| r != program) {
            return Err(refuse(
                reason::SYMLINK,
                format!("the program path {program} is or passes through a symbolic link (or does not resolve)"),
            ));
        }
        let pm = match self.fs.lstat(program) {
            Ok(m) if m.is_regular() => m,
            _ => return Err(refuse(reason::PROGRAM_NOT_IN_BUNDLE, format!("the program {program} is not a regular file"))),
        };
        v.program_meta = pm;
        self.check_program_path(program)
    }

    /// Check 6: the program and the bundle that owns it.
    fn resolve_program(&self, v: &mut Verified, root: &Value) -> Check<()> {
        let program = job_program(root);
        v.assoc = string_list(root, "AssociatedBundleIdentifiers");
        v.target.program.clone_from(&program);
        self.check_program_file(v, &program)?;
        if program.starts_with(&format!("{APPLICATIONS_DIR}/")) {
            return self.app_program(v, &program);
        }
        if gopath::dir(&program) == PRIVILEGED_HELPER_TOOLS_DIR {
            return self.helper_tool_program(v, &program);
        }
        Err(refuse(
            reason::PROGRAM_NOT_IN_BUNDLE,
            format!("the program {program} is neither inside an app in {APPLICATIONS_DIR} nor directly in {PRIVILEGED_HELPER_TOOLS_DIR}"),
        ))
    }

    /// A program inside `/Applications/<Name>.app`.
    fn app_program(&self, v: &mut Verified, program: &str) -> Check<()> {
        let rel = program.strip_prefix(&format!("{APPLICATIONS_DIR}/")).unwrap_or(program);
        let (first, rest) = rel.split_once('/').unwrap_or((rel, ""));
        if !first.ends_with(".app") || rest.is_empty() {
            return Err(refuse(
                reason::PROGRAM_NOT_IN_BUNDLE,
                format!("the program {program} is not inside an .app directly under {APPLICATIONS_DIR}"),
            ));
        }
        let bundle = format!("{APPLICATIONS_DIR}/{first}");
        let id = self.bundle_id(&bundle)?;
        v.target.bundle_path = bundle;
        v.target.bundle_id = id;
        Ok(())
    }

    /// Go's `checkProgramPath`: the program and every ancestor up to `/` owned by root, no
    /// symlink, not world-writable, and not group-writable except a directory whose group is
    /// admin (an admin can already act as root). launchd runs whatever sits at that path as
    /// root, on this launch and every later one.
    fn check_program_path(&self, program: &str) -> Check<()> {
        let mut p = program.to_string();
        loop {
            let m = self.fs.lstat(&p).map_err(|e| refuse(reason::PROGRAM_WRITABLE, format!("lstat {p}: {e}")))?;
            let group_ok = m.is_dir() && m.gid == ADMIN_GID;
            if m.is_symlink() {
                return Err(refuse(reason::SYMLINK, format!("{p} on the program path is a symbolic link")));
            }
            if m.uid != 0 {
                return Err(refuse(
                    reason::PROGRAM_WRITABLE,
                    format!(
                        "{p} on the program path is owned by uid {}, not root; a non-root user could replace what launchd runs as root",
                        m.uid
                    ),
                ));
            }
            if m.perm() & 0o002 != 0 || (m.perm() & 0o020 != 0 && !group_ok) {
                return Err(refuse(
                    reason::PROGRAM_WRITABLE,
                    format!("{p} on the program path is writable by group or others (mode {}, gid {})", perm_string(m.perm()), m.gid),
                ));
            }
            if p == "/" {
                return Ok(());
            }
            p = gopath::dir(&p);
        }
    }

    /// `/Library/PrivilegedHelperTools/<tool>`, owned by the one app in `/Applications` named by
    /// AssociatedBundleIdentifiers.
    fn helper_tool_program(&self, v: &mut Verified, program: &str) -> Check<()> {
        root_dir(self.fs.as_ref(), PRIVILEGED_HELPER_TOOLS_DIR).map_err(|e| refuse(reason::PROGRAM_NOT_IN_BUNDLE, e))?;
        let ids: Vec<String> = v.assoc.iter().filter(|id| valid_label(id)).cloned().collect();
        if ids.is_empty() {
            return Err(refuse(
                reason::PROGRAM_NOT_IN_BUNDLE,
                format!("the program {program} is in {PRIVILEGED_HELPER_TOOLS_DIR} but the plist names no AssociatedBundleIdentifiers"),
            ));
        }
        let names = self
            .fs
            .read_dir(APPLICATIONS_DIR)
            .map_err(|e| refuse(reason::PROGRAM_NOT_IN_BUNDLE, format!("read {APPLICATIONS_DIR}: {e}")))?;
        let (mut matches, mut matched_id) = (Vec::new(), String::new());
        for name in names {
            if !name.ends_with(".app") {
                continue;
            }
            let bundle = format!("{APPLICATIONS_DIR}/{name}");
            if !self.fs.lstat(&bundle).is_ok_and(|m| m.is_dir()) {
                continue;
            }
            let Ok(id) = self.bundle_id(&bundle) else { continue };
            if ids.iter().any(|want| eq_fold(&id, want)) {
                matches.push(bundle);
                matched_id = id;
            }
        }
        match matches.len() {
            0 => Err(refuse(reason::PROGRAM_NOT_IN_BUNDLE, format!("no app in {APPLICATIONS_DIR} has bundle id {}", ids.join(" or ")))),
            1 => {
                v.target.bundle_path = matches.remove(0);
                v.target.bundle_id = matched_id;
                Ok(())
            }
            _ => Err(refuse(
                reason::PROGRAM_NOT_IN_BUNDLE,
                format!("more than one app matches {} ({}); the owner is ambiguous", ids.join(", "), matches.join(", ")),
            )),
        }
    }

    /// Go's `bundleID`: CFBundleIdentifier of a real (not symlinked) bundle outside /System.
    fn bundle_id(&self, bundle: &str) -> Check<String> {
        if under_fold(bundle, "/System") {
            return Err(refuse(reason::SYSTEM_PATH, format!("the bundle {bundle} is under /System")));
        }
        let m = self.fs.lstat(bundle).map_err(|e| refuse(reason::PROGRAM_NOT_IN_BUNDLE, format!("lstat {bundle}: {e}")))?;
        if m.is_symlink() {
            return Err(refuse(reason::SYMLINK, format!("the bundle {bundle} is a symbolic link")));
        }
        if !m.is_dir() {
            return Err(refuse(reason::PROGRAM_NOT_IN_BUNDLE, format!("the bundle {bundle} is not a directory")));
        }
        if self.fs.eval_symlinks(bundle).map_or(true, |r| r != bundle) {
            return Err(refuse(reason::SYMLINK, format!("the bundle path {bundle} passes through a symbolic link")));
        }
        let info = format!("{bundle}/Contents/Info.plist");
        let lst = match self.fs.lstat(&info) {
            Ok(m) if m.is_regular() => m,
            _ => return Err(refuse(reason::PROGRAM_NOT_IN_BUNDLE, format!("the bundle {bundle} has no readable Info.plist"))),
        };
        let (data, _) = read_no_follow(self.fs.as_ref(), &info, &lst, MAX_PLIST_BYTES)
            .map_err(|e| refuse(reason::PROGRAM_NOT_IN_BUNDLE, format!("the bundle {bundle} has no readable Info.plist: {e}")))?;
        let root = match plist::decode(&data) {
            Ok(root @ Value::Dict(_)) => root,
            _ => return Err(refuse(reason::PROGRAM_NOT_IN_BUNDLE, format!("the bundle {bundle} has an unparseable Info.plist"))),
        };
        let id = string_key(&root, "CFBundleIdentifier");
        if !valid_label(&id) {
            return Err(refuse(reason::PROGRAM_NOT_IN_BUNDLE, format!("the bundle {bundle} has no usable bundle id")));
        }
        if is_apple(&id) {
            return Err(refuse(reason::APPLE_LABEL, format!("the bundle {bundle} is an Apple bundle ({id})")));
        }
        Ok(id)
    }
}

/// What [`Service::peek_label`] learned: `ok` is Go's `err == nil` (the file was fully read and
/// parsed); `label` may still be set from a partial scan of a large file; `inert` marks a file
/// that defines no job (empty, or a dict with no Label).
#[derive(Default)]
struct Peek {
    label: String,
    inert: bool,
    ok: bool,
}

/// The macOS admin group. `/Applications` is root:admin 0775, and an admin can already act as
/// root, so admin group write on a directory does not let anyone less privileged replace the
/// program.
const ADMIN_GID: u32 = 80;

/// The trees a program may never live in, compared ignoring case as the default APFS volume
/// compares names.
const SYSTEM_PREFIXES: [&str; 5] = ["/System", "/usr", "/bin", "/sbin", "/Library/Apple"];

fn under_fold(path: &str, root: &str) -> bool {
    eq_fold(path, root) || has_fold_prefix(path, &format!("{root}/"))
}

fn is_apple(id: &str) -> bool {
    has_fold_prefix(id, "com.apple.") || eq_fold(id, "com.apple")
}

/// The exact argv list a change runs (Go's `plan`).
pub fn plan(action: &str, label: &str, plist_path: &str, loaded: bool) -> Vec<Vec<String>> {
    let target = format!("system/{label}");
    let argv = |words: &[&str]| words.iter().map(|w| (*w).to_string()).collect::<Vec<String>>();
    if action == "disable" {
        let mut out = vec![argv(&[LAUNCHCTL, "disable", &target])];
        if loaded {
            out.push(argv(&[LAUNCHCTL, "bootout", &target]));
        }
        return out;
    }
    let mut out = vec![argv(&[LAUNCHCTL, "enable", &target])];
    if !loaded {
        out.push(argv(&[LAUNCHCTL, "bootstrap", "system", plist_path]));
    }
    out
}

/// Check 1's shape rule (the uninstaller's `validID`): a reverse-DNS id of at most 200 bytes
/// with at least two non-empty segments.
pub fn valid_label(s: &str) -> bool {
    s.len() <= MAX_LABEL_LEN && spectra_macos::bundleid::valid(s) && s.contains('.') && s.split('.').all(|seg| !seg.is_empty())
}

/// Check 1.
fn check_label(label: &str) -> Check<()> {
    if !valid_label(label) {
        return Err(refuse(reason::UNKNOWN_LABEL, format!("{} is not a valid launchd label", quote(label))));
    }
    if is_apple(label) {
        return Err(refuse(reason::APPLE_LABEL, format!("refusing to change Apple job {label}: macOS components can break when disabled")));
    }
    if eq_fold(label, HELPER_LABEL) {
        return Err(refuse(
            reason::DENYLISTED,
            format!("refusing to change {label}: it is the Spectra helper itself (built-in denylist entry, kind label)"),
        ));
    }
    Ok(())
}

/// Check 2: the one path a label's plist may have, directly in /Library/LaunchDaemons.
pub fn plist_path_for(label: &str) -> Option<String> {
    valid_label(label).then(|| format!("{LAUNCH_DAEMONS_DIR}/{label}.plist"))
}

/// Check 3 for the plist itself.
fn check_plist_file(path: &str, m: &FileMeta) -> Check<()> {
    if m.is_symlink() {
        return Err(refuse(reason::SYMLINK, format!("{path} is a symbolic link")));
    }
    if !m.is_regular() {
        return Err(refuse(reason::PLIST_PERMISSIONS, format!("{path} is not a regular file")));
    }
    if m.uid != 0 || m.gid != 0 {
        return Err(refuse(reason::PLIST_PERMISSIONS, format!("{path} is owned by {}:{}, not root:wheel", m.uid, m.gid)));
    }
    if writable_by_others(m) {
        return Err(refuse(reason::PLIST_PERMISSIONS, format!("{path} is writable by group or others (mode {})", perm_string(m.perm()))));
    }
    if m.size > MAX_PLIST_BYTES {
        return Err(refuse(reason::UNREADABLE_PLIST, format!("{path} is larger than {MAX_PLIST_BYTES} bytes")));
    }
    Ok(())
}

/// Go's `candidatePlist`: a name ending in `.plist` that is not a dotfile. A candidate that is
/// not a regular file still counts, and blocks as unreadable: launchd may follow it.
fn candidate_plist(name: &str) -> bool {
    name.ends_with(".plist") && !name.starts_with('.')
}

fn dict_has(root: &Value, key: &str) -> bool {
    matches!(root, Value::Dict(d) if d.contains_key(key))
}

/// Go's `stringKey`.
pub(super) fn string_key(root: &Value, key: &str) -> String {
    match root {
        Value::Dict(d) => match d.get(key) {
            Some(Value::String(s)) => s.clone(),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

/// Go's `stringList`: a string or an array of strings.
fn string_list(root: &Value, key: &str) -> Vec<String> {
    let Value::Dict(d) = root else { return Vec::new() };
    match d.get(key) {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a.iter().filter_map(|e| if let Value::String(s) = e { Some(s.clone()) } else { None }).collect(),
        _ => Vec::new(),
    }
}

/// Program, else the first ProgramArguments element.
fn job_program(root: &Value) -> String {
    let p = string_key(root, "Program");
    if !p.is_empty() {
        return p;
    }
    if let Value::Dict(d) = root
        && let Some(Value::Array(a)) = d.get("ProgramArguments")
        && let Some(Value::String(s)) = a.first()
    {
        return s.clone();
    }
    String::new()
}

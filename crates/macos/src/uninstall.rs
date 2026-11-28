//! Plans and applies the removal of a macOS app and the files that belong to it (Go's
//! `internal/uninstall`). Planning is read-only. Applying acts only on the items of a plan file,
//! re-verifies each one, and moves user-owned items to the user's Trash; it never deletes, and
//! never touches root-owned or shared items, which are reported with the command a user could
//! run instead (`sudo mv`, `sudo launchctl bootout`, `sudo pkgutil --forget`).
//!
//! Matching is deliberately conservative: a path is tied to the app only by its exact bundle id,
//! a helper bundle id the app declares, the app's application-group entitlements, a launchd job
//! that runs from the bundle or carries a declared label, or a pkgutil receipt that lists the
//! bundle. A folder that merely shares the app's name is reported at low confidence and is never
//! acted on unless asked for.
//!
//! Everything goes through seams: files through [`fs::Fs`] (lstat-based, with the one rename and
//! `mkdir` apply makes), `codesign`, `mdfind`, `pkgutil`, `kill` and `launchctl` through the
//! [`Runner`], the process table through [`Options::procs`]. Uninstall is macOS-only; elsewhere
//! both entry points return [`ErrorKind::Unsupported`].

pub mod apply;
pub mod fs;
mod guard;
mod identity;
mod launchd;
mod matcher;
pub mod memfs;
mod others;
pub mod plan_json;
mod receipts;

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Serialize, Serializer};
use spectra_base::clock::{Clock, Sleeper};
use spectra_base::gojson::{GoTime, is_empty};
use spectra_base::hostos::{Kind as OsKind, Unsupported};
use spectra_base::proc::Runner;
use spectra_host::pressure::gopath;

pub use apply::{ApplyOptions, Bootout, Moved, NeedsRoot, Result as ApplyResult, Skipped, apply};
use fs::Fs;

/// The plan file format.
pub const PLAN_SCHEMA: &str = "spectra.uninstall.plan/v1";

/// Item kinds (Go's `Kind` constants).
pub mod kind {
    pub const BUNDLE: &str = "bundle";
    pub const SUPPORT: &str = "support";
    pub const CACHE: &str = "cache";
    pub const PREFERENCES: &str = "preferences";
    pub const CONTAINER: &str = "container";
    pub const GROUP_CONTAINER: &str = "group_container";
    pub const SAVED_STATE: &str = "saved_state";
    pub const HTTP_STORAGE: &str = "http_storage";
    pub const WEBKIT: &str = "webkit";
    pub const LOGS: &str = "logs";
    pub const COOKIES: &str = "cookies";
    pub const LAUNCH_AGENT: &str = "launch_agent";
    pub const LAUNCH_DAEMON: &str = "launch_daemon";
    pub const PRIVILEGED_HELPER: &str = "privileged_helper";
    pub const LOGIN_ITEM: &str = "login_item";
    pub const RECEIPT: &str = "receipt";
    pub const RECEIPT_FILE: &str = "receipt_file";
    pub const OTHER: &str = "other";
}

/// How an item was tied to the app (Go's `Reason` constants).
pub mod reason {
    pub const BUNDLE_ID: &str = "bundle_id";
    pub const TEAM_ID: &str = "team_id";
    pub const ENTITLEMENT_GROUP: &str = "entitlement_group";
    pub const RECEIPT: &str = "receipt";
    pub const HELPER_OF_BUNDLE: &str = "helper_of_bundle";
    pub const LAUNCHD_PROGRAM: &str = "launchd_program_in_bundle";
    pub const NAME: &str = "name";
}

pub const CONFIDENCE_HIGH: &str = "high";
pub const CONFIDENCE_LOW: &str = "low";

/// What apply does with an item (Go's `Action` constants).
pub mod action {
    pub const TRASH: &str = "trash";
    pub const NEEDS_ROOT: &str = "needs_root";
    pub const REPORT_ONLY: &str = "report_only";
}

/// One path that belongs to the app. Kind, reason, confidence and action are strings, as in Go,
/// so a hand-edited plan round-trips whatever it says.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Item {
    pub path: String,
    pub kind: String,
    pub size_bytes: u64,
    pub owner_uid: i64,
    pub removable_by_user: bool,
    pub reason: String,
    pub shared: bool,
    pub confidence: String,
    pub action: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub symlink: bool,
    /// The identifier the match used: bundle id, label, pkgid or group id.
    #[serde(skip_serializing_if = "is_empty")]
    pub detail: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub command: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub note: String,
}

/// The identity an uninstall plan was built from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct App {
    pub path: String,
    pub bundle_id: String,
    pub name: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub version: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub team_id: String,
    /// Set when the bundle satisfies `anchor apple`; checked only when the app uses a
    /// `com.apple.*` id.
    #[serde(skip_serializing_if = "is_empty")]
    pub apple_signed: bool,
    #[serde(rename = "helper_bundle_ids")]
    pub helper_ids: Vec<String>,
    #[serde(rename = "declared_launchd_labels")]
    pub declared_jobs: Vec<String>,
    pub app_groups: Vec<String>,
    pub receipts: Vec<String>,
    pub display_names: Vec<String>,
    #[serde(skip)]
    pub bundle_present: bool,
}

/// A running process of the app.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Process {
    pub pid: i64,
    pub name: String,
    pub start_time: GoTime,
}

impl Default for Process {
    fn default() -> Self {
        Process { pid: 0, name: String::new(), start_time: GoTime::zero() }
    }
}

/// The read-only result of planning an uninstall.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Plan {
    pub schema: String,
    pub created_at: GoTime,
    pub home: String,
    pub uid: i64,
    pub app: App,
    /// Go's nil slice (`null`) when nothing survived the guard.
    #[serde(serialize_with = "null_when_empty")]
    pub items: Vec<Item>,
    pub processes: Vec<Process>,
    pub launchd_labels: Vec<String>,
    pub limitations: Vec<String>,
    /// Facts about this plan's inputs, such as Spotlight being unavailable.
    #[serde(skip_serializing_if = "is_empty")]
    pub warnings: Vec<String>,
}

fn null_when_empty<S: Serializer, T: Serialize>(v: &[T], s: S) -> Result<S::Ok, S::Error> {
    if v.is_empty() { s.serialize_none() } else { v.serialize(s) }
}

/// The process facts uninstall reads (a subset of Go's `process.Info`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcInfo {
    pub pid: i64,
    pub command: String,
    pub executable_path: String,
    pub full_command_line: String,
    pub start_time: GoTime,
}

impl Default for ProcInfo {
    fn default() -> Self {
        ProcInfo {
            pid: 0,
            command: String::new(),
            executable_path: String::new(),
            full_command_line: String::new(),
            start_time: GoTime::zero(),
        }
    }
}

/// Why planning or applying stopped (Go's sentinel errors); [`Error::message`] is the full Go
/// text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    Unsupported,
    SystemApp,
    AppNotFound,
    ProcessesRunning,
    QuitTimeout,
    PlanRejected,
    RunAsRoot,
    BundleMissing,
    BundleNotMovable,
    Relaunched,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub kind: ErrorKind,
    pub message: String,
}

impl Error {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Error {
        Error { kind, message: message.into() }
    }

    fn other(message: impl Into<String>) -> Error {
        Error::new(ErrorKind::Other, message)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

/// Go's `ErrSystemApp` text.
pub const ERR_SYSTEM_APP: &str = "system app on the sealed system volume; it cannot be uninstalled";
/// Go's `ErrAppNotFound` text.
pub const ERR_APP_NOT_FOUND: &str = "no installed app with that bundle id";

/// Every root path, identity and side-effect seam, so the planner and applier can run against a
/// fixture tree (Go's `Options`). Empty paths and `None` root lists take Go's defaults.
pub struct Options<'a> {
    pub home: String,
    /// The user's Trash; default `<home>/.Trash`.
    pub trash: String,
    /// Searched to resolve a bundle id and to find other apps that may share a name or an app
    /// group. Default `/Applications`, `/Applications/Utilities` and `<home>/Applications`.
    pub app_roots: Option<Vec<String>>,
    /// Default `<home>/Library`.
    pub user_library: String,
    /// Default `/Library`.
    pub system_library: String,
    /// The pkgutil receipt database, default `/var/db/receipts`.
    pub receipts: String,
    /// Sealed system apps that are never planned; default `/System`.
    pub system_roots: Option<Vec<String>>,
    /// Scanned, never planned, when deciding whether an id or an app group is also used by
    /// another installed app. Default `/System/Applications`, `/System/Library/CoreServices` and
    /// `/System/Library/CoreServices/Applications`.
    pub system_app_roots: Option<Vec<String>>,
    pub uid: i64,
    pub gids: Vec<i64>,
    pub runner: &'a dyn Runner,
    pub fs: &'a dyn Fs,
    /// The process table, read again at every step of apply.
    pub procs: &'a dyn Fn() -> Vec<ProcInfo>,
    pub clock: &'a dyn Clock,
    pub sleeper: &'a dyn Sleeper,
    /// The working directory a relative app path resolves against (Go's `os.Getwd`).
    pub cwd: &'a dyn Fn() -> Option<String>,
    /// Never signalled.
    pub self_pid: i64,
    pub os: OsKind,
}

/// [`Options`] with every default filled in (Go's `withDefaults`).
pub(crate) struct Resolved<'a> {
    pub home: String,
    pub trash: String,
    pub app_roots: Vec<String>,
    pub user_library: String,
    pub system_library: String,
    pub receipts: String,
    pub system_roots: Vec<String>,
    pub system_app_roots: Vec<String>,
    pub uid: i64,
    pub gids: Vec<i64>,
    pub runner: &'a dyn Runner,
    pub fs: &'a dyn Fs,
    pub procs: &'a dyn Fn() -> Vec<ProcInfo>,
    pub clock: &'a dyn Clock,
    pub sleeper: &'a dyn Sleeper,
    pub cwd: &'a dyn Fn() -> Option<String>,
    pub self_pid: i64,
}

fn or_default(v: &str, d: impl FnOnce() -> String) -> String {
    if v.is_empty() { d() } else { v.to_string() }
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

impl<'a> Options<'a> {
    pub(crate) fn resolved(&self) -> Resolved<'a> {
        let home = self.home.clone();
        Resolved {
            trash: or_default(&self.trash, || gopath::join(&[&home, ".Trash"])),
            app_roots: self
                .app_roots
                .clone()
                .unwrap_or_else(|| vec!["/Applications".into(), "/Applications/Utilities".into(), gopath::join(&[&home, "Applications"])]),
            user_library: or_default(&self.user_library, || gopath::join(&[&home, "Library"])),
            system_library: or_default(&self.system_library, || "/Library".into()),
            receipts: or_default(&self.receipts, || "/var/db/receipts".into()),
            system_roots: self.system_roots.clone().unwrap_or_else(|| strs(&["/System"])),
            system_app_roots: self.system_app_roots.clone().unwrap_or_else(|| {
                strs(&["/System/Applications", "/System/Library/CoreServices", "/System/Library/CoreServices/Applications"])
            }),
            home,
            uid: self.uid,
            gids: self.gids.clone(),
            runner: self.runner,
            fs: self.fs,
            procs: self.procs,
            clock: self.clock,
            sleeper: self.sleeper,
            cwd: self.cwd,
            self_pid: self.self_pid,
        }
    }

    fn supported(&self) -> Result<(), Error> {
        let os = self.os.resolve();
        if os != OsKind::Darwin {
            return Err(Error::new(ErrorKind::Unsupported, Unsupported::new("app uninstall", os).to_string()));
        }
        Ok(())
    }
}

/// Where the live seams come from, so recorded cases replay without the host: the filesystem
/// (with owners and the two changes apply makes), the user's groups and the process table.
pub trait Source: Send + Sync {
    fn fs(&self) -> &dyn Fs;
    /// Go's `os.Getgid` followed by `os.Getgroups`.
    fn gids(&self) -> Vec<i64>;
    /// Go's `process.CollectAll`, reduced to what uninstall reads.
    fn processes(&self) -> Vec<ProcInfo>;
}

/// A recorded host: a fixture filesystem, groups, and the process tables successive reads
/// return (the last repeats; none means no processes).
pub struct FixedUninstall {
    pub fs: Arc<dyn Fs>,
    pub gids: Vec<i64>,
    pub tables: Vec<Vec<ProcInfo>>,
    next: Mutex<usize>,
}

impl FixedUninstall {
    pub fn new(fs: Arc<dyn Fs>, gids: Vec<i64>, tables: Vec<Vec<ProcInfo>>) -> FixedUninstall {
        FixedUninstall { fs, gids, tables, next: Mutex::new(0) }
    }
}

impl Source for FixedUninstall {
    fn fs(&self) -> &dyn Fs {
        self.fs.as_ref()
    }

    fn gids(&self) -> Vec<i64> {
        self.gids.clone()
    }

    fn processes(&self) -> Vec<ProcInfo> {
        let mut next = self.next.lock().unwrap_or_else(PoisonError::into_inner);
        let i = (*next).min(self.tables.len().saturating_sub(1));
        *next += 1;
        self.tables.get(i).cloned().unwrap_or_default()
    }
}

/// The live host: the real filesystem, this process's groups and the process table.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostUninstall;

impl Source for HostUninstall {
    fn fs(&self) -> &dyn Fs {
        &fs::OsUninstallFs
    }

    fn gids(&self) -> Vec<i64> {
        #[cfg(unix)]
        {
            let mut gids = vec![spectra_sys::gid()];
            gids.extend(spectra_sys::groups());
            gids
        }
        #[cfg(not(unix))]
        {
            Vec::new()
        }
    }

    fn processes(&self) -> Vec<ProcInfo> {
        use spectra_base::clock::SystemClock;
        use spectra_base::env::SystemEnv;
        use spectra_base::fs::OsFs;
        use spectra_base::proc::OsRunner;
        let tz = spectra_host::localtz::local(&SystemEnv, &OsFs);
        let seams = spectra_host::process::Seams {
            os: OsKind::Unknown,
            runner: &OsRunner,
            env: &SystemEnv,
            fs: &OsFs,
            clock: &SystemClock,
            source: &spectra_host::process::HostProcesses,
            tz: &tz,
            proc_fs: "",
        };
        spectra_host::process::collect_all(&seams, &spectra_host::process::CollectOptions::default())
            .into_iter()
            .map(|p| ProcInfo {
                pid: p.pid,
                command: p.command,
                executable_path: p.executable_path,
                full_command_line: p.full_command_line,
                start_time: p.start_time,
            })
            .collect()
    }
}

/// The limitations attached to every plan (Go's `planLimitations`).
pub const PLAN_LIMITATIONS: &[&str] = &[
    "Only paths tied to the app by bundle id, declared helper ids, app-group entitlements, launchd jobs or pkgutil receipts are planned; nothing is matched by substring.",
    "A declared launchd label, helper id or app group that is not under the app's own bundle id (or its verified team id, for groups) is reported as shared and never acted on.",
    "If another installed app (in the app folders, one folder below them, or found by Spotlight) has the same bundle id ignoring case, or an id under this app's id, every id-derived item is reported as shared; so is an item whose helper id or label is another installed app's id.",
    "A com.apple.* id (main, helper, label or group.com.apple.* group) is report-only unless the bundle satisfies codesign's `anchor apple` requirement and Spotlight answered.",
    "An item whose location folder is a symbolic link, or whose parent folder resolves elsewhere through one, is never planned or moved.",
    "A bundle id of fewer than three segments is report-only for id-derived items unless the app has a verified team id; a team id counts only when `codesign --verify --strict` passes (or, if it rejects only Finder metadata, a plain `codesign --verify`).",
    "A launch agent or daemon is booted out (or a bootout command printed) only for a label under the app's own bundle id, never for com.apple.*.",
    "Files a pkgutil receipt installed are reported only; another tool may have replaced them.",
    "Name-only matches are low confidence and are acted on only with --include-low-confidence.",
    "Items are moved to the Trash, never deleted. Root-owned items are listed with a sudo command and never touched.",
    "Login items registered through Background Task Management (no plist on disk) and ACL-based permissions are not inspected.",
    "Preferences may be rewritten by cfprefsd if the app or a helper is still running.",
];

const SPOTLIGHT_WARNING: &str = "Spotlight (mdfind) did not answer, so other copies of the app were looked for only in the app folders; an install elsewhere was not seen. Every com.apple.* item is report-only, and apply --leftovers refuses until Spotlight answers.";

/// Inspects `target` (a `.app` path or a bundle id) and returns everything that belongs to it
/// (Go's `BuildPlan`). It reads only; nothing is changed.
pub fn build_plan(opts: &Options<'_>, target: &str) -> Result<Plan, Error> {
    opts.supported()?;
    let o = opts.resolved();
    let bundle = identity::resolve_app(&o, target)?;
    let mut app = identity::read_identity(&o, &bundle)?;
    app.receipts = receipts::receipt_ids_for(o.runner, &app.path);
    let c = matcher::collect(&o, &app);
    let mut warnings = Vec::new();
    if !c.spotlight_ok {
        warnings.push(SPOTLIGHT_WARNING.to_string());
    }
    warnings.extend(c.refused);
    Ok(Plan {
        schema: PLAN_SCHEMA.to_string(),
        created_at: GoTime::utc(o.clock.now()),
        home: o.home.clone(),
        uid: o.uid,
        processes: app_processes(&(o.procs)(), &app.path),
        app,
        items: c.items,
        launchd_labels: c.labels,
        limitations: strs(PLAN_LIMITATIONS),
        warnings,
    })
}

/// The processes whose executable (or command line) lives inside `bundle`, by pid.
pub(crate) fn app_processes(procs: &[ProcInfo], bundle: &str) -> Vec<Process> {
    let prefix = format!("{}/", bundle.strip_suffix('/').unwrap_or(bundle));
    let mut out: Vec<Process> = procs
        .iter()
        .filter(|p| p.pid > 1 && (p.executable_path.starts_with(&prefix) || p.full_command_line.starts_with(&prefix)))
        .map(|p| Process { pid: p.pid, name: p.command.clone(), start_time: p.start_time })
        .collect();
    out.sort_by_key(|p| p.pid);
    out
}

#[cfg(test)]
mod tests;

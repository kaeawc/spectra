//! What launches at login or boot on macOS (Go's `internal/startup`): one row per item, merged
//! from launchd plists, launchctl's disabled and loaded state, and Background Task Management
//! (the Login Items list in System Settings), plus disabling and enabling user-scope launchd
//! items with launchctl ([`systemd`] answers the same on Linux). Plists, bundles and the BTM store are read through
//! [`spectra_base::fs::Fs`]; `launchctl`, `sfltool`, `dscl` and `codesign` run through
//! [`spectra_base::proc::Runner`]; who runs it comes from [`Accounts`].

pub mod accounts;
pub mod btm;
pub mod btmstore;
mod change;
mod gourl;
pub mod launchctl;
mod owner;
pub mod plistlabel;
pub mod systemd;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use spectra_base::clock::Clock;
use spectra_base::env::Env as EnvVars;
use spectra_base::fs::{FileType, Fs};
use spectra_base::gojson::{self, GoTime};
use spectra_base::hostos::{Kind, Unsupported};
use spectra_base::proc::{self, Cmd, Runner};
use spectra_host::goerr;

pub use accounts::{Accounts, FixedAccounts, HostAccounts};
use btm::BtmItem;
pub use change::{
    ChangeResult, Command, LOGIN_ITEMS_SETTINGS_URL, REFUSE_APPLE, REFUSE_APPLE_DIR, REFUSE_BTM_ONLY, REFUSE_DUPLICATE, REFUSE_SCOPE,
    REFUSE_SYSTEM, REFUSE_UNKNOWN, REFUSE_UNREADABLE, disable, enable, shell_quote, system_manual_commands, system_scope_refusal,
};
use launchctl::ServiceState;

use crate::detect::gopath;
use crate::services;

/// Fixed absolute paths, so a PATH entry cannot substitute either tool.
pub(crate) const LAUNCHCTL: &str = "/bin/launchctl";
pub(crate) const SFLTOOL: &str = "/usr/bin/sfltool";
const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// The parse cap of one plist.
pub const MAX_PLIST: u64 = 1 << 20;
/// How much of a plist over the cap the Label scan reads.
const MAX_LABEL_SCAN: usize = 64 << 20;
/// Go's `errNoLabel`.
pub const NO_LABEL: &str = "plist has no Label";

/// Who an item belongs to and therefore what it takes to change it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Scope {
    /// `~/Library/LaunchAgents` or a per-user BTM item: changeable without root.
    #[default]
    User,
    /// Installed for every user: changing it needs root.
    System,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::User => "user",
            Scope::System => "system",
        }
    }
}

impl Serialize for Scope {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

/// Only `user` reads as [`Scope::User`]: anything else needs root to change.
impl<'de> Deserialize<'de> for Scope {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = std::borrow::Cow::<str>::deserialize(d)?;
        Ok(if s == "user" { Scope::User } else { Scope::System })
    }
}

/// Trigger values: when launchd starts a job.
pub const TRIGGER_LOGIN: &str = "login";
pub const TRIGGER_BOOT: &str = "boot";
pub const TRIGGER_KEEP_ALIVE: &str = "keep_alive";
pub const TRIGGER_INTERVAL: &str = "interval";
pub const TRIGGER_CALENDAR: &str = "calendar";
pub const TRIGGER_ON_DEMAND: &str = "on_demand";

/// Where an item comes from.
pub const KIND_LAUNCH_AGENT: &str = "launch_agent";
pub const KIND_LAUNCH_DAEMON: &str = "launch_daemon";
/// A BTM item with no launchd plist in the scanned directories.
pub const KIND_LOGIN_ITEM: &str = "login_item";

/// Source names, in `Item::sources` and `Report::sources`.
pub const SOURCE_PLIST: &str = "launchd_plist";
pub const SOURCE_PRINT_DISABLED: &str = "launchctl_print_disabled";
pub const SOURCE_LAUNCHCTL: &str = "launchctl_print";
pub const SOURCE_BTM: &str = "btm";
/// BTM read from the store file, without root.
pub const SOURCE_BTM_STORE: &str = "btm_store";
pub const SOURCE_OWNER: &str = "owner";

/// Source status values.
pub const STATUS_OK: &str = "ok";
pub const STATUS_SKIPPED: &str = "skipped";
pub const STATUS_NEEDS_ROOT: &str = "needs_root";
pub const STATUS_ERROR: &str = "error";

/// One thing that launches at login or boot (Go's `startup.Item`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Item {
    pub label: String,
    /// The display name BTM shows in System Settings, when known.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub name: String,
    pub kind: String,
    pub scope: Scope,
    /// The launchd domain the job loads into: `gui/<uid>` or `system`.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub domain: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub plist_path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub plist_owner: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub program: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub program_arguments: Vec<String>,
    /// The dominant start condition; `triggers` lists all of them.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub trigger: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub triggers: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub run_at_load: bool,
    /// The effective state: the launchctl override, else the plist Disabled key, else BTM.
    pub disabled: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub disabled_by: String,
    pub loaded: bool,
    pub running: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub last_exit: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub apple: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<Owner>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub btm: Option<Btm>,
    /// Which inputs contributed to this row.
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub sources: Vec<String>,
    /// The other plists defining the same label in the same domain.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub duplicate_of: Vec<String>,
    /// AssociatedBundleIdentifiers, for owner attribution only.
    #[serde(skip)]
    pub(crate) assoc: Vec<String>,
    /// The plist is under `/System/Library`.
    #[serde(skip)]
    pub(crate) apple_dir: bool,
}

/// The app an item belongs to (Go's `startup.Owner`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Owner {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub app: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub bundle_path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub bundle_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub team_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub developer: String,
    /// How the owner was found: `program_in_bundle`, `associated_bundle_identifier`,
    /// `bundle_id_prefix` or `btm`.
    pub via: String,
}

/// What Background Task Management records for an item (Go's `startup.BTM`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Btm {
    pub identifier: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub disposition: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub url: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub executable_path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub bundle_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub team_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub developer_name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub parent_identifier: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub assoc_bundle_ids: Vec<String>,
    /// The record the item came from: a user's uid, or 0 / -2 for the whole machine.
    pub uid: i64,
}

/// Whether one input could be read (Go's `startup.SourceStatus`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SourceStatus {
    pub name: String,
    /// ok, skipped, needs_root, or error.
    pub status: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub detail: String,
}

/// A plist that could not be read or parsed: reported, not fatal (Go's `startup.PlistError`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PlistError {
    pub path: String,
    pub error: String,
    /// What a streaming scan read from a plist too large to parse.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub label: String,
    /// In a LaunchAgents directory: its jobs load into `gui/<uid>`.
    #[serde(skip)]
    pub(crate) gui: bool,
    /// Empty, or a dict with no Label: launchd loads no job from it.
    #[serde(skip)]
    pub(crate) inert: bool,
}

/// The result of [`list`] (Go's `startup.Report`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub uid: i64,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub items: Vec<Item>,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub sources: Vec<SourceStatus>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub errors: Vec<PlistError>,
    pub collected_at: GoTime,
}

/// One launchd plist directory and what its plists are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlistDir {
    pub path: String,
    pub scope: Scope,
    pub kind: &'static str,
    /// `/System/Library`, read only with `include_apple`.
    pub apple: bool,
}

/// What a listing or change reads (Go's `startup.Options` without its seams).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Also read `/System/Library/LaunchAgents` and `LaunchDaemons`.
    pub include_apple: bool,
    /// `user`, `system`, or "" / `all`.
    pub scope: String,
    /// Overrides the launchd directories (tests).
    pub plist_dirs: Option<Vec<PlistDir>>,
    /// The directories searched for apps whose bundle id matches a label (default
    /// `/Applications`, `/Applications/Utilities`, `~/Applications`).
    pub app_dirs: Option<Vec<String>>,
    /// The BTM store directory read without root ("" is the system's).
    pub btm_store_dir: String,
    /// How long the BTM store's plist decode may take; `None` is
    /// [`btmstore::BTM_DECODE_BUDGET`] (tests shrink it).
    pub btm_decode_budget: Option<std::time::Duration>,
}

/// The seams a listing reads through.
#[derive(Clone)]
pub struct Deps<'a> {
    pub os: Kind,
    pub fs: Arc<dyn Fs>,
    pub runner: Arc<dyn Runner>,
    /// `SUDO_UID`, so `sudo spectra startup list` reports the invoking user's session.
    pub env: &'a dyn EnvVars,
    pub clock: &'a dyn Clock,
    pub accounts: &'a dyn Accounts,
}

/// One listing's resolved identity and options (Go's `env`).
pub(crate) struct Env<'a> {
    pub(crate) deps: &'a Deps<'a>,
    pub(crate) opts: Options,
    pub(crate) uid: i64,
    pub(crate) home: String,
    pub(crate) root: bool,
    /// Limits owner attribution to one label (a change reports only its own item).
    pub(crate) owners_for: String,
    /// Set by a change once BTM items were read.
    pub(crate) btm_listed: bool,
}

/// A plist read that produced no row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReadError {
    /// It parses but defines no Label.
    NoLabel,
    /// Over [`MAX_PLIST`].
    TooLarge(String),
    Other(String),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::NoLabel => f.write_str(NO_LABEL),
            ReadError::TooLarge(s) | ReadError::Other(s) => f.write_str(s),
        }
    }
}

/// One read of Background Task Management, from `sfltool dumpbtm` or the store file.
#[derive(Clone, Debug, Default)]
pub(crate) struct BtmRead {
    pub(crate) status: SourceStatus,
    pub(crate) items: Vec<BtmItem>,
    /// [`SOURCE_BTM`] or [`SOURCE_BTM_STORE`], for `Item::sources`.
    pub(crate) source: String,
}

impl BtmRead {
    pub(crate) fn listed(&self) -> bool {
        self.status.status == STATUS_OK
    }
}

impl<'a> Env<'a> {
    pub(crate) fn new(deps: &'a Deps<'a>, opts: Options) -> Env<'a> {
        let euid = deps.accounts.euid();
        let mut uid = euid;
        let root = euid == 0;
        if root && let Some(n) = deps.env.var("SUDO_UID").as_deref().and_then(launchctl::go_atoi).filter(|n| *n > 0) {
            uid = n;
        }
        let home = deps.accounts.home(uid).unwrap_or_default();
        Env { deps, opts, uid, home, root, owners_for: String::new(), btm_listed: false }
    }

    pub(crate) fn gui_domain(&self) -> String {
        format!("gui/{}", self.uid)
    }

    fn plist_dirs(&self) -> Vec<PlistDir> {
        if let Some(dirs) = &self.opts.plist_dirs {
            return dirs.clone();
        }
        let mut dirs = Vec::new();
        if !self.home.is_empty() {
            dirs.push(PlistDir {
                path: gopath::join(&[&self.home, "Library", "LaunchAgents"]),
                scope: Scope::User,
                kind: KIND_LAUNCH_AGENT,
                apple: false,
            });
        }
        let sys = |path: &str, kind, apple| PlistDir { path: path.into(), scope: Scope::System, kind, apple };
        dirs.push(sys("/Library/LaunchAgents", KIND_LAUNCH_AGENT, false));
        dirs.push(sys("/Library/LaunchDaemons", KIND_LAUNCH_DAEMON, false));
        dirs.push(sys("/System/Library/LaunchAgents", KIND_LAUNCH_AGENT, true));
        dirs.push(sys("/System/Library/LaunchDaemons", KIND_LAUNCH_DAEMON, true));
        dirs
    }

    fn domain_for(&self, kind: &str) -> String {
        if kind == KIND_LAUNCH_DAEMON { "system".into() } else { self.gui_domain() }
    }

    /// A read-only subprocess call bounded by [`READ_TIMEOUT`] (Go's `proc.Output`).
    pub(crate) fn run(&self, name: &str, args: &[&str]) -> Result<Vec<u8>, String> {
        proc::output(self.deps.runner.as_ref(), &Cmd::new(name, args.iter().copied()).timeout(READ_TIMEOUT)).map_err(|e| e.to_string())
    }

    /// Go's classify `ReadFile(path, limit)`: a regular file of at most `limit` bytes.
    pub(crate) fn read_limited(&self, path: &str, limit: u64) -> Result<Vec<u8>, ReadError> {
        let info = self.deps.fs.metadata(Path::new(path)).map_err(|e| ReadError::Other(goerr::path_error("stat", path, &e)))?;
        if info.file_type != FileType::File {
            return Err(ReadError::Other(format!("open {path}: not a regular file")));
        }
        let data = self.deps.fs.read(Path::new(path)).map_err(|e| ReadError::Other(goerr::path_error("open", path, &e)))?;
        if data.len() as u64 > limit {
            return Err(ReadError::TooLarge(format!("{path}: file exceeds read limit ({limit} bytes)")));
        }
        Ok(data)
    }

    /// Builds the report from a BTM read the caller made, so a change reuses one
    /// `sfltool dumpbtm` for its before and after listings (Go's `env.list`).
    pub(crate) fn list(&self, b: &BtmRead) -> Report {
        let mut rep = Report { uid: self.uid, collected_at: GoTime::utc(self.deps.clock.now()), ..Report::default() };
        let mut m = Merger::default();
        rep.errors = self.read_plists(&mut m);
        rep.sources.push(SourceStatus {
            name: SOURCE_PLIST.into(),
            status: STATUS_OK.into(),
            detail: format!("{} plists read, {} unreadable", m.rows.len(), rep.errors.len()),
        });
        m.merge_btm(b, self);
        let (disabled, st) = self.read_disabled();
        rep.sources.push(st);
        let (loaded, st) = self.read_loaded();
        rep.sources.push(st);
        rep.sources.push(b.status.clone());
        let empty_d = HashMap::new();
        let empty_l = HashMap::new();
        for r in &mut m.rows {
            apply_state(r, disabled.get(&r.domain).unwrap_or(&empty_d), loaded.get(&r.domain).unwrap_or(&empty_l));
        }
        rep.sources.push(self.attribute_owners(&mut m));
        rep.items = m.items(&self.opts.scope);
        rep
    }

    fn read_plists(&self, m: &mut Merger) -> Vec<PlistError> {
        let mut errs = Vec::new();
        for dir in self.plist_dirs() {
            if dir.apple && !self.opts.include_apple {
                continue;
            }
            let entries = match self.deps.fs.read_dir(Path::new(&dir.path)) {
                Ok(e) => e,
                Err(e) => {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        errs.push(PlistError {
                            path: dir.path.clone(),
                            error: goerr::path_error("open", &dir.path, &e),
                            gui: dir.kind == KIND_LAUNCH_AGENT,
                            ..PlistError::default()
                        });
                    }
                    continue;
                }
            };
            for ent in entries {
                if ent.file_type == FileType::Dir || !ent.name.ends_with(".plist") || ent.name.rfind('.') != Some(ent.name.len() - 6) {
                    continue;
                }
                let path = gopath::join(&[&dir.path, &ent.name]);
                match self.read_plist(&path, &dir) {
                    Ok(it) => {
                        m.add(it);
                    }
                    Err(e) => errs.push(self.unreadable(&path, &dir, &e)),
                }
            }
        }
        errs
    }

    fn read_plist(&self, path: &str, dir: &PlistDir) -> Result<Item, ReadError> {
        self.deps.fs.metadata(Path::new(path)).map_err(|e| ReadError::Other(format!("stat: {}", goerr::path_error("stat", path, &e))))?;
        let data = self.read_limited(path, MAX_PLIST).map_err(|e| match e {
            ReadError::TooLarge(s) => ReadError::TooLarge(format!("read: {s}")),
            other => ReadError::Other(format!("read: {other}")),
        })?;
        let job = services::parse_launch_plist(&data, path, dir.scope.as_str(), GoTime::zero()).map_err(ReadError::Other)?;
        if job.label.is_empty() {
            return Err(ReadError::NoLabel);
        }
        let program = if job.program.is_empty() { job.program_arguments.first().cloned().unwrap_or_default() } else { job.program.clone() };
        let trig = triggers(&job, dir.kind == KIND_LAUNCH_DAEMON);
        let mut it = Item {
            label: job.label.clone(),
            kind: dir.kind.to_string(),
            scope: dir.scope,
            domain: self.domain_for(dir.kind),
            plist_path: path.to_string(),
            plist_owner: self.file_owner(path),
            program,
            program_arguments: job.program_arguments.clone(),
            trigger: trig[0].clone(),
            triggers: trig,
            run_at_load: job.run_at_load,
            apple: is_apple(&job.label),
            sources: vec![SOURCE_PLIST.into()],
            apple_dir: dir.apple,
            assoc: job.associated_bundle_identifiers.clone(),
            ..Item::default()
        };
        if job.disabled {
            it.disabled = true;
            it.disabled_by = "plist Disabled key".into();
        }
        Ok(it)
    }

    /// What a change needs to judge a plist the listing could not read (Go's `unreadable`).
    fn unreadable(&self, path: &str, dir: &PlistDir, err: &ReadError) -> PlistError {
        let mut pe = PlistError { path: path.into(), error: err.to_string(), gui: dir.kind == KIND_LAUNCH_AGENT, ..PlistError::default() };
        match err {
            ReadError::NoLabel => pe.inert = true,
            ReadError::TooLarge(_) => match self.scan_label(path) {
                Ok(label) => pe.label = label,
                Err(plistlabel::ScanError::NoLabel) => {
                    pe.inert = true;
                    pe.error.push_str(&format!("; label scan: {NO_LABEL}"));
                }
                Err(e) => pe.error.push_str(&format!("; label scan: {e}")),
            },
            ReadError::Other(_) => {
                if let Ok(fi) = self.deps.fs.metadata(Path::new(path))
                    && fi.file_type == FileType::File
                    && fi.len == 0
                {
                    pe.inert = true;
                }
            }
        }
        pe
    }

    fn scan_label(&self, path: &str) -> Result<String, plistlabel::ScanError> {
        let data = self
            .deps
            .fs
            .read(Path::new(path))
            .map_err(|e| plistlabel::ScanError::Other(format!("open: {}", goerr::path_error("open", path, &e))))?;
        plistlabel::scan_plist_label(&data[..data.len().min(MAX_LABEL_SCAN)])
    }

    fn file_owner(&self, path: &str) -> String {
        self.deps.accounts.file_uid(path).map(|uid| self.deps.accounts.owner_name(uid)).unwrap_or_default()
    }

    fn read_disabled(&self) -> (HashMap<String, HashMap<String, bool>>, SourceStatus) {
        let mut got = HashMap::new();
        let mut failed = Vec::new();
        for d in [self.gui_domain(), "system".to_string()] {
            match self.run(LAUNCHCTL, &["print-disabled", &d]) {
                Ok(out) => {
                    got.insert(d, launchctl::parse_print_disabled(&out));
                }
                Err(e) => failed.push(format!("{d}: {e}")),
            }
        }
        (got, status(SOURCE_PRINT_DISABLED, &failed))
    }

    /// Loaded and running state from `launchctl print <domain>`: one call per domain lists every
    /// loaded job with its pid.
    fn read_loaded(&self) -> (HashMap<String, HashMap<String, ServiceState>>, SourceStatus) {
        let mut got = HashMap::new();
        let mut failed = Vec::new();
        for d in [self.gui_domain(), "system".to_string()] {
            match self.run(LAUNCHCTL, &["print", &d]) {
                Ok(out) => {
                    got.insert(d, launchctl::parse_domain_services(&out));
                }
                Err(e) => failed.push(format!("{d}: {e}")),
            }
        }
        (got, status(SOURCE_LAUNCHCTL, &failed))
    }

    /// Runs `sfltool dumpbtm` only as root: for anyone else it asks for administrator
    /// authorization in a dialog. Without root the store is decoded instead, and needs_root is
    /// reported when it cannot be.
    pub(crate) fn read_btm(&self) -> BtmRead {
        if !self.root {
            return match self.read_btm_store() {
                Ok(b) => BtmRead { status: b.status, items: b.items, source: SOURCE_BTM_STORE.into() },
                Err(e) => BtmRead {
                    status: SourceStatus {
                        name: SOURCE_BTM.into(),
                        status: STATUS_NEEDS_ROOT.into(),
                        detail: format!(
                            "BTM store not used ({e}); sfltool dumpbtm asks for administrator authorization unless run as root; run `sudo spectra startup list` to include Login Items and SMAppService jobs"
                        ),
                    },
                    ..BtmRead::default()
                },
            };
        }
        match self.run(SFLTOOL, &["dumpbtm"]) {
            Err(e) => {
                BtmRead { status: SourceStatus { name: SOURCE_BTM.into(), status: STATUS_ERROR.into(), detail: e }, ..BtmRead::default() }
            }
            Ok(out) => {
                let items = btm::parse_dump_btm(&out);
                BtmRead {
                    status: SourceStatus { name: SOURCE_BTM.into(), status: STATUS_OK.into(), detail: format!("{} items", items.len()) },
                    items,
                    source: SOURCE_BTM.into(),
                }
            }
        }
    }
}

fn status(name: &str, failed: &[String]) -> SourceStatus {
    if failed.is_empty() {
        return SourceStatus { name: name.into(), status: STATUS_OK.into(), detail: String::new() };
    }
    SourceStatus { name: name.into(), status: STATUS_ERROR.into(), detail: failed.join("; ") }
}

/// The plist's start conditions, strongest first.
fn triggers(job: &services::LaunchJob, daemon: bool) -> Vec<String> {
    let mut out = Vec::new();
    if job.keep_alive {
        out.push(TRIGGER_KEEP_ALIVE);
    }
    if job.run_at_load {
        out.push(if daemon { TRIGGER_BOOT } else { TRIGGER_LOGIN });
    }
    if job.start_interval > 0 {
        out.push(TRIGGER_INTERVAL);
    }
    if !job.start_calendar.is_empty() {
        out.push(TRIGGER_CALENDAR);
    }
    if out.is_empty() {
        out.push(TRIGGER_ON_DEMAND);
    }
    out.into_iter().map(String::from).collect()
}

pub(crate) fn is_apple(label: &str) -> bool {
    label.starts_with("com.apple.")
}

/// Disabled and loaded state from launchctl. A BTM-only item keeps BTM's disposition: that is
/// what System Settings shows and changes.
fn apply_state(r: &mut Item, disabled: &HashMap<String, bool>, loaded: &HashMap<String, ServiceState>) {
    if let Some(d) = disabled.get(&r.label)
        && !r.plist_path.is_empty()
    {
        r.disabled = *d;
        r.disabled_by = "launchctl override".into();
    }
    if let Some(st) = loaded.get(&r.label) {
        r.loaded = true;
        r.pid = st.pid;
        r.running = st.pid > 0;
        r.last_exit = st.last_exit.clone();
        add_source(r, SOURCE_LAUNCHCTL);
    }
}

pub(crate) fn add_source(r: &mut Item, src: &str) {
    if !r.sources.iter().any(|s| s == src) {
        r.sources.push(src.into());
    }
}

/// Rows keyed by domain and label, with plist paths indexed, so a BTM legacy item and its
/// launchd plist become one row (Go's `merger`).
#[derive(Default)]
pub(crate) struct Merger {
    pub(crate) rows: Vec<Item>,
    by_key: HashMap<String, Vec<usize>>,
    by_path: HashMap<String, usize>,
    by_label: HashMap<String, usize>,
}

impl Merger {
    /// Keeps every plist row; a second plist with the same domain and label stays a separate
    /// row marked `duplicate_of`.
    fn add(&mut self, mut it: Item) -> usize {
        let key = format!("{}/{}", it.domain, it.label);
        let idx = self.rows.len();
        if !it.plist_path.is_empty() {
            self.by_path.insert(it.plist_path.clone(), idx);
        }
        let prevs = self.by_key.entry(key).or_default();
        for &p in prevs.iter() {
            let prev_path = self.rows[p].plist_path.clone();
            self.rows[p].duplicate_of.push(it.plist_path.clone());
            it.duplicate_of.push(prev_path);
        }
        prevs.push(idx);
        self.by_label.entry(it.label.clone()).or_insert(idx);
        self.rows.push(it);
        idx
    }

    fn merge_btm(&mut self, read: &BtmRead, e: &Env<'_>) {
        let mut by_id: HashMap<String, BtmItem> = HashMap::new();
        for b in &read.items {
            let replace = match by_id.get(&b.btm.identifier) {
                None => true,
                Some(prev) => prev.btm.url.is_empty() || b.btm.uid == e.uid,
            };
            if replace {
                by_id.insert(b.btm.identifier.clone(), b.clone());
            }
        }
        for b in &read.items {
            if (b.btm.uid > 0 && b.btm.uid != e.uid) || !b.starts_at_login() {
                continue;
            }
            let mut b = b.clone();
            b.resolve(&by_id);
            if let Some(row) = self.row_for(&b, e) {
                attach_btm(&mut self.rows[row], &b, &by_id, &read.source);
            }
        }
    }

    /// The launchd row a BTM item describes, by plist path then label, or a new BTM-only row;
    /// `None` for an Apple item left out.
    fn row_for(&mut self, b: &BtmItem, e: &Env<'_>) -> Option<usize> {
        let label = b.label();
        if let Some(&row) = self.by_path.get(&b.plist_path()) {
            return Some(row);
        }
        if let Some(&row) = self.by_label.get(&label) {
            return Some(row);
        }
        if is_apple(&label) && !e.opts.include_apple {
            return None;
        }
        Some(self.add(btm_row(b, &label, e)))
    }

    fn items(&self, scope: &str) -> Vec<Item> {
        let mut out: Vec<Item> =
            self.rows.iter().filter(|r| scope.is_empty() || scope == "all" || r.scope.as_str() == scope).cloned().collect();
        out.sort_by(|a, b| {
            if a.scope != b.scope {
                return if a.scope == Scope::User { std::cmp::Ordering::Less } else { std::cmp::Ordering::Greater };
            }
            a.label.cmp(&b.label)
        });
        out
    }
}

fn attach_btm(row: &mut Item, b: &BtmItem, by_id: &HashMap<String, BtmItem>, source: &str) {
    row.btm = Some(b.btm.clone());
    if row.name.is_empty() {
        row.name = b.name.clone();
    }
    if row.assoc.is_empty() {
        row.assoc = b.btm.assoc_bundle_ids.clone();
    }
    if b.disabled() && row.disabled_by.is_empty() {
        row.disabled = true;
        row.disabled_by = "btm disposition".into();
    }
    add_source(row, source);
    if row.owner.is_none() {
        row.owner = btm_owner(b, by_id);
    }
}

fn btm_row(b: &BtmItem, label: &str, e: &Env<'_>) -> Item {
    let mut it = Item {
        label: label.into(),
        name: b.name.clone(),
        kind: KIND_LOGIN_ITEM.into(),
        scope: b.scope(),
        program: b.btm.executable_path.clone(),
        trigger: TRIGGER_LOGIN.into(),
        triggers: vec![TRIGGER_LOGIN.into()],
        apple: is_apple(label),
        ..Item::default()
    };
    if it.program.is_empty() {
        it.program = btm::file_url_path(&b.btm.url, ".app");
    }
    let t = &b.btm.kind;
    if t.contains("daemon") {
        it.domain = "system".into();
        it.trigger = TRIGGER_BOOT.into();
        it.triggers = vec![TRIGGER_BOOT.into()];
    } else if t.contains("agent") || t.contains("login item") {
        // SMAppService agents and login items run as launchd jobs in the user's GUI domain.
        it.domain = e.gui_domain();
    }
    it
}

/// The app BTM attributes an item to: its parent app, else the item itself when it is an app;
/// `None` when BTM names no app.
fn btm_owner(b: &BtmItem, by_id: &HashMap<String, BtmItem>) -> Option<Owner> {
    let app = match by_id.get(&b.btm.parent_identifier) {
        Some(p) if !btm::file_url_path(&p.btm.url, ".app").is_empty() => p,
        _ => b,
    };
    let path = btm::file_url_path(&app.btm.url, ".app");
    if path.is_empty() {
        return None;
    }
    let base = gopath::base(&path);
    let mut o = Owner {
        app: base.strip_suffix(".app").unwrap_or(&base).to_string(),
        bundle_path: path,
        bundle_id: app.btm.bundle_id.clone(),
        team_id: app.btm.team_id.clone(),
        developer: app.btm.developer_name.clone(),
        via: "btm".into(),
    };
    if o.team_id.is_empty() {
        o.team_id = b.btm.team_id.clone();
    }
    if o.developer.is_empty() {
        o.developer = b.btm.developer_name.clone();
    }
    Some(o)
}

/// Completes an owner found on disk with the team and developer BTM recorded, or records just
/// those when no app was found.
fn fill_from_btm(r: &mut Item) {
    let Some(b) = &r.btm else { return };
    if b.team_id.is_empty() && b.developer_name.is_empty() {
        return;
    }
    let (team, dev) = (b.team_id.clone(), b.developer_name.clone());
    let o = r.owner.get_or_insert_with(|| Owner { via: "btm".into(), ..Owner::default() });
    if o.team_id.is_empty() {
        o.team_id = team;
    }
    if o.developer.is_empty() {
        o.developer = dev;
    }
}

/// What launches at login or boot (Go's `startup.List`). Only read-only commands run:
/// `launchctl print-disabled`, `launchctl print`, `codesign` and, as root, `sfltool dumpbtm`
/// (otherwise the BTM store is read). Unreadable sources are reported in `Report::sources`.
pub fn list(deps: &Deps<'_>, opts: &Options) -> Result<Report, Unsupported> {
    let os = deps.os.resolve();
    if os == Kind::Linux {
        return Ok(systemd::list(deps, opts));
    }
    if os != Kind::Darwin {
        return Err(Unsupported::new("startup items", os));
    }
    let e = Env::new(deps, opts.clone());
    let b = e.read_btm();
    Ok(e.list(&b))
}

#[cfg(test)]
mod tests;

//! The systemd mutation methods (Linux): `helper.systemd.system.prepare` verifies one system
//! unit from scratch and returns the plan with a single-use confirmation token;
//! `helper.systemd.system.disable` and `.enable` run every check again, compare the result with
//! what the token was bound to, and only then run `systemctl disable|enable --now`. They follow
//! the launchd methods' protocol (docs/design/helper-launchd-mutation.md) and answer in the same
//! result shapes. docs/operations/startup-items.md ("System units") lists the refusals.
//!
//! Administrators only (uid 0, or a member of `sudo`, `wheel` or `admin`); every call is audited
//! without the token. The checks, in order:
//!
//! 1. The unit name is a plain service or timer name (decoded with the parameters), and not on
//!    the built-in denylist: systemd's own units, D-Bus, logins, remote access, network setup,
//!    the security services and the helper itself.
//! 2. `systemctl show` reports it loaded under that exact name (not an alias), with unit file
//!    state `enabled` or `disabled`: nothing else has an `[Install]` section to change.
//! 3. Its unit file sits directly in a system unit directory (`/etc/systemd/system`,
//!    `/usr/lib/systemd/system`, `/lib/systemd/system`), every directory of that path is
//!    root's and not writable by group or others, and the file itself is a regular file that
//!    root owns and only root can write. Drop-ins are held to the same rules.
//! 4. For `enable`, which starts the unit as root: the program of the service (of the service
//!    a timer triggers) is root's and only root can replace it or any directory above it.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::Timestamp;
use serde::Serialize;
use spectra_base::clock::{Clock, SystemClock};
use spectra_base::hostos::{Kind, Unsupported};
use spectra_base::proc::{Cmd, OsRunner, Output, RunError, Runner};
use spectra_host::goerr::quote;
use spectra_host::helperclient::wire::{METHOD_SYSTEMD_DISABLE, METHOD_SYSTEMD_ENABLE, METHOD_SYSTEMD_PREPARE};
use spectra_host::helperclient::{Command, LaunchdChangeResult, LaunchdPrepareResult, LaunchdState, LaunchdTarget};
use spectra_macos::services::systemd::{Properties, parse_show, record_field};

use crate::dispatcher::{AuditLog, CODE_INVALID_PARAMS, CODE_RATE_LIMITED, Dispatcher, HandlerError, HandlerResult, encode, rfc3339_nano};
use crate::jsonin::{self, Spec};
use crate::launchd::fs::{FileMeta, LaunchdFs, OsLaunchdFs, perm_string, read_no_follow, root_dir, writable_by_others};
use crate::launchd::token::{Bound, SlidingLimiter, TokenStore, encode_token, token_hash_prefix, token_key};
use crate::launchd::{COMMAND_TIMEOUT, TOKEN_BYTES, TOKEN_TTL, join_output, outcome};
use crate::random::{OsRandom, Random};

/// The helper's own unit; it is never changed through the helper.
pub const HELPER_UNIT: &str = "spectra-helper.service";

/// The directories a changeable unit file may sit in directly.
pub const UNIT_DIRS: [&str; 3] = ["/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"];
/// The directories a drop-in may sit under (in a `<unit>.d` directory).
const DROP_IN_DIRS: [&str; 5] =
    ["/etc/systemd/system", "/lib/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system", "/usr/local/lib/systemd/system"];

/// Units never changed through the helper: disabling one can lock every user out, cut the
/// network or turn off a security control.
pub const DENYLIST: [&str; 18] = [
    "apparmor.service",
    "auditd.service",
    "dbus-broker.service",
    "dbus.service",
    "emergency.service",
    "firewalld.service",
    "network.service",
    "networking.service",
    "NetworkManager.service",
    "nftables.service",
    "polkit.service",
    "rescue.service",
    "selinux-autorelabel.service",
    "spectra-helper.service",
    "ssh.service",
    "sshd.service",
    "ufw.service",
    "wpa_supplicant.service",
];
/// Name prefixes on the denylist.
pub const DENYLIST_PREFIXES: [&str; 8] =
    ["autovt@", "container-getty@", "dbus-", "getty@", "serial-getty@", "systemd-", "user-runtime-dir@", "user@"];

/// The groups whose members are administrators.
pub const ADMIN_GROUPS: [&str; 3] = ["sudo", "wheel", "admin"];

const SYSTEMCTL: &str = "systemctl";
const GETENT: &str = "getent";
const ID: &str = "id";
const PATH_ENV: &str = "/usr/bin:/bin:/usr/sbin:/sbin";
const MAX_UNIT_LEN: usize = 256;
const MAX_UNIT_BYTES: i64 = 1 << 20;
const MAX_SHOW_OUTPUT: usize = 1 << 20;
/// What prepare and execute read for the target.
const SHOW_PROPERTIES: &str = "--property=Id,LoadState,UnitFileState,ActiveState,MainPID,FragmentPath,DropInPaths,ExecStart,Triggers";

/// Refusal reasons; those shared with launchd keep its names.
pub mod reason {
    pub const NOT_ADMIN: &str = "not_admin";
    pub const DENYLISTED: &str = "denylisted";
    pub const UNKNOWN_LABEL: &str = "unknown_label";
    pub const ALIAS: &str = "alias";
    pub const MASKED: &str = "masked";
    pub const NOT_LOADED: &str = "not_loaded";
    pub const NO_INSTALL: &str = "no_install";
    pub const SYSTEM_PATH: &str = "system_path";
    pub const UNIT_PERMISSIONS: &str = "unit_permissions";
    pub const UNREADABLE_UNIT: &str = "unreadable_unit";
    pub const PROGRAM_WRITABLE: &str = "program_writable";
    pub const TOKEN_INVALID: &str = "token_invalid";
    pub const TOKEN_EXPIRED: &str = "token_expired";
    pub const TARGET_CHANGED: &str = "target_changed";
}

/// A failed check (a normal result) or a fault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fail {
    Refused { reason: &'static str, message: String },
    Fault(String),
}

fn refuse(reason: &'static str, message: impl Into<String>) -> Fail {
    Fail::Refused { reason, message: message.into() }
}

type Check<T> = Result<T, Fail>;

/// Whether a uid is an administrator; uid 0 never reaches it. The error says why it could not
/// be told.
pub type IsAdmin = dyn Fn(u32) -> Result<bool, String> + Send + Sync;

/// Configures the systemd methods; `None` picks the real host, commands, filesystem, clock,
/// random source and group lookup.
#[derive(Default, Clone)]
pub struct Options {
    /// The OS to behave as; [`Kind::Unknown`] is the host.
    pub os: Kind,
    /// The host OS named in the unsupported error; unknown is the host.
    pub host: Kind,
    pub runner: Option<Arc<dyn Runner>>,
    pub fs: Option<Arc<dyn LaunchdFs>>,
    pub clock: Option<Arc<dyn Clock>>,
    pub random: Option<Arc<dyn Random>>,
    pub is_admin: Option<Arc<IsAdmin>>,
}

/// A file's identity and contents hash, bound into a token.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileFacts {
    pub path: String,
    pub dev: u64,
    pub ino: u64,
    pub size: i64,
    pub mtime_ns: i64,
    pub sha: String,
}

/// Everything a token is bound to besides the caller and expiry. Execute compares a fresh
/// derivation with `==`. The unit's run state (active, pid) is left out: a service may restart
/// on its own between the plan and the confirmation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub action: String,
    pub unit: String,
    pub unit_file_state: String,
    pub fragment: FileFacts,
    pub drop_ins: Vec<FileFacts>,
    /// For `enable`: each program that will run as root and its file identity.
    pub programs: Vec<(String, FileMeta)>,
    pub planned: Vec<Vec<String>>,
}

/// A live token's binding.
#[derive(Clone, Debug)]
pub struct Binding {
    pub uid: u32,
    pub facts: Facts,
    pub created: Timestamp,
    pub expires: Timestamp,
}

impl Bound for Binding {
    fn uid(&self) -> u32 {
        self.uid
    }

    fn created(&self) -> Timestamp {
        self.created
    }

    fn expires(&self) -> Timestamp {
        self.expires
    }
}

/// A verified target.
#[derive(Clone, Debug, Default)]
pub struct Verified {
    pub facts: Facts,
    pub target: LaunchdTarget,
    pub state: LaunchdState,
}

/// The systemd methods' state: the live tokens, rate limits and the one-change-in-flight lock.
pub struct Service {
    os: Kind,
    host: Kind,
    runner: Arc<dyn Runner>,
    fs: Arc<dyn LaunchdFs>,
    clock: Arc<dyn Clock>,
    random: Arc<dyn Random>,
    is_admin: Arc<IsAdmin>,
    audit: Arc<AuditLog>,
    tokens: TokenStore<Binding>,
    prepare_limit: SlidingLimiter,
    change_limit: SlidingLimiter,
    change_mu: Mutex<()>,
}

impl Service {
    pub fn new(opts: Options, audit: Arc<AuditLog>) -> Service {
        let runner = opts.runner.unwrap_or_else(|| Arc::new(OsRunner));
        let is_admin = opts.is_admin.unwrap_or_else(|| group_admin(Arc::clone(&runner)));
        Service {
            os: opts.os.resolve(),
            host: opts.host.resolve(),
            runner,
            fs: opts.fs.unwrap_or_else(|| Arc::new(OsLaunchdFs)),
            clock: opts.clock.unwrap_or_else(|| Arc::new(SystemClock)),
            random: opts.random.unwrap_or_else(|| Arc::new(OsRandom)),
            is_admin,
            audit,
            tokens: TokenStore::default(),
            prepare_limit: SlidingLimiter::new(30, Duration::from_secs(60)),
            change_limit: SlidingLimiter::new(10, Duration::from_secs(600)),
            change_mu: Mutex::new(()),
        }
    }

    fn now(&self) -> Timestamp {
        self.clock.now()
    }

    /// How many tokens are live (for tests).
    pub fn live_tokens(&self) -> usize {
        self.tokens.len()
    }
}

/// Adds the three systemd methods to `d` and returns their service.
pub fn register(d: &Dispatcher, opts: Options) -> Arc<Service> {
    let s = Arc::new(Service::new(opts, d.audit_log()));
    let p = Arc::clone(&s);
    d.register(METHOD_SYSTEMD_PREPARE, move |uid, params| p.handle_prepare(uid, params));
    let dis = Arc::clone(&s);
    d.register(METHOD_SYSTEMD_DISABLE, move |uid, params| dis.handle_execute("disable", uid, params));
    let en = Arc::clone(&s);
    d.register(METHOD_SYSTEMD_ENABLE, move |uid, params| en.handle_execute("enable", uid, params));
    s
}

/// Every method name [`register`] adds, sorted.
pub const METHODS: [&str; 3] = [METHOD_SYSTEMD_DISABLE, METHOD_SYSTEMD_ENABLE, METHOD_SYSTEMD_PREPARE];

/// Whether `name` is a plain service or timer unit name: ASCII letters, digits and `:_.@-`,
/// not starting with `-` or `.`, and not a template (`name@.service`).
pub fn valid_unit(name: &str) -> bool {
    let Some((stem, kind)) = name.rsplit_once('.') else { return false };
    name.len() <= MAX_UNIT_LEN
        && matches!(kind, "service" | "timer")
        && !stem.is_empty()
        && !stem.ends_with('@')
        && !stem.starts_with(['-', '.'])
        && stem.bytes().all(|b| b.is_ascii_alphanumeric() || b":_.@-".contains(&b))
}

/// Whether `unit` is on the built-in denylist.
pub fn denylisted(unit: &str) -> bool {
    DENYLIST.contains(&unit) || DENYLIST_PREFIXES.iter().any(|p| unit.starts_with(p))
}

/// The exact commands a change runs.
pub fn plan(action: &str, unit: &str) -> Vec<Vec<String>> {
    vec![[SYSTEMCTL, action, "--now", "--", unit].iter().map(|s| s.to_string()).collect()]
}

/// The `sudo systemctl` command for an administrator to run by hand.
fn manual_commands(action: &str, unit: &str) -> Vec<String> {
    spectra_macos::startup::systemd::system_manual_commands(action, unit)
}

const PREPARE_SPEC: Spec = Spec { name: "systemdPrepareParams", type_string: "helper.systemdPrepareParams", fields: &["unit", "action"] };
const EXECUTE_SPEC: Spec = Spec { name: "executeParams", type_string: "helper.executeParams", fields: &["token"] };

/// `(unit, action)` from prepare's parameters.
pub fn decode_prepare_params(params: &[u8]) -> Result<(String, String), HandlerError> {
    let (mut unit, mut action) = (String::new(), String::new());
    jsonin::decode_strict(params, &PREPARE_SPEC, &mut |name, raw, f| {
        let slot = if name == "unit" { &mut unit } else { &mut action };
        if let Some(v) = f.string(raw) {
            *slot = v;
        }
    })
    .map_err(|e| HandlerError::rpc(CODE_INVALID_PARAMS, format!("{METHOD_SYSTEMD_PREPARE} invalid params: {e}")))?;
    if action != "disable" && action != "enable" {
        return Err(HandlerError::rpc(CODE_INVALID_PARAMS, format!("{METHOD_SYSTEMD_PREPARE}: action must be disable or enable")));
    }
    if !valid_unit(&unit) {
        return Err(HandlerError::rpc(
            CODE_INVALID_PARAMS,
            format!("{METHOD_SYSTEMD_PREPARE}: unit must be a service or timer name of at most {MAX_UNIT_LEN} bytes"),
        ));
    }
    Ok((unit, action))
}

/// The token from execute's parameters.
pub fn decode_execute_params(method: &str, params: &[u8]) -> Result<String, HandlerError> {
    let mut token = String::new();
    jsonin::decode_strict(params, &EXECUTE_SPEC, &mut |_, raw, f| {
        if let Some(v) = f.string(raw) {
            token = v;
        }
    })
    .map_err(|e| HandlerError::rpc(CODE_INVALID_PARAMS, format!("{method} invalid params: {e}")))?;
    if token.is_empty() || token.len() > 64 {
        return Err(HandlerError::rpc(CODE_INVALID_PARAMS, format!("{method} requires {{\"token\":\"...\"}}")));
    }
    Ok(token)
}

/// One audit record. It never carries the token.
#[derive(Clone, Debug, Default, Serialize)]
struct AuditLine {
    time: String,
    uid: u32,
    event: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    token_hash: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    action: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    unit: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    unit_file: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    unit_sha256: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    program: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    before: Option<LaunchdState>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    planned: Vec<Vec<String>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    commands: Vec<Command>,
    outcome: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    reason: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    message: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    mismatch: String,
}

impl AuditLine {
    fn set_target(&mut self, t: &LaunchdTarget) {
        self.unit_file.clone_from(&t.plist_path);
        self.unit_sha256.clone_from(&t.plist_sha256);
        self.program.clone_from(&t.program);
    }
}

fn first<'p>(props: &'p Properties, key: &str) -> &'p str {
    props.get(key).and_then(|v| v.first()).map_or("", String::as_str)
}

/// The words of a space-separated list property (`DropInPaths`, `Triggers`).
fn words(props: &Properties, key: &str) -> Vec<String> {
    props.get(key).into_iter().flatten().flat_map(|v| v.split_whitespace()).map(String::from).collect()
}

/// The first `ExecStart`'s program path.
fn program_of(props: &Properties) -> String {
    props.get("ExecStart").and_then(|v| v.first()).and_then(|e| record_field(e, "path")).unwrap_or_default()
}

/// The unit's state in the launchd result shape.
pub fn state_of(props: &Properties) -> LaunchdState {
    let pid: i64 = first(props, "MainPID").trim().parse().unwrap_or(0);
    LaunchdState {
        loaded: matches!(first(props, "ActiveState"), "active" | "activating" | "reloading"),
        running: pid > 0,
        disabled: matches!(first(props, "UnitFileState"), "disabled" | "masked" | "masked-runtime"),
        pid,
        path: first(props, "FragmentPath").into(),
        program: program_of(props),
    }
}

/// `path`'s directory.
fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) => "/",
        Some(i) => &path[..i],
        None => "",
    }
}

impl Service {
    fn write_audit(&self, mut l: AuditLine) {
        l.time = rfc3339_nano(self.now());
        self.audit.write(&l);
    }

    fn run_cmd(&self, name: &str, args: &[&str]) -> Result<Output, RunError> {
        let cmd = Cmd::new(name, args.iter().copied())
            .env(vec![("PATH".into(), PATH_ENV.into()), ("LC_ALL".into(), "C".into()), ("SYSTEMD_PAGER".into(), String::new())])
            .timeout(COMMAND_TIMEOUT);
        self.runner.run(&cmd)
    }

    fn unsupported(&self) -> Result<(), HandlerError> {
        if self.os != Kind::Linux {
            return Err(HandlerError::internal(Unsupported::new("helper.systemd.system", self.host).to_string()));
        }
        Ok(())
    }

    /// Uid 0 or an administrator group, on every call.
    fn authorize(&self, uid: u32) -> Check<()> {
        if uid == 0 {
            return Ok(());
        }
        let groups = ADMIN_GROUPS.join(", ");
        match (self.is_admin)(uid) {
            Err(e) => Err(refuse(
                reason::NOT_ADMIN,
                format!("changing system units needs an administrator account ({groups}); membership could not be confirmed: {e}"),
            )),
            Ok(false) => Err(refuse(reason::NOT_ADMIN, format!("changing system units needs an administrator account ({groups})"))),
            Ok(true) => Ok(()),
        }
    }

    /// `systemctl show` of one unit.
    fn show(&self, unit: &str) -> Check<Properties> {
        let out = self
            .run_cmd(SYSTEMCTL, &["show", SHOW_PROPERTIES, "--no-pager", "--", unit])
            .map_err(|e| Fail::Fault(format!("systemctl show: {e}")))?;
        if out.exit_code != 0 {
            return Err(Fail::Fault(format!("systemctl show exited {}: {}", out.exit_code, join_output(&out))));
        }
        if out.stdout.len() > MAX_SHOW_OUTPUT {
            return Err(Fail::Fault(format!("systemctl show output is larger than {MAX_SHOW_OUTPUT} bytes")));
        }
        Ok(parse_show(&out.stdout).into_iter().next().unwrap_or_default())
    }

    /// Every directory from `/` down to `dir` is root's and not writable by group or others.
    fn root_chain(&self, dir: &str) -> Result<(), String> {
        let mut path = String::new();
        root_dir(self.fs.as_ref(), "/")?;
        for part in dir.split('/').filter(|p| !p.is_empty()) {
            path.push('/');
            path.push_str(part);
            root_dir(self.fs.as_ref(), &path)?;
        }
        Ok(())
    }

    /// A unit file or drop-in: in an allowed directory whose every component is root's, a
    /// regular file root owns and only root can write, read without following links.
    fn check_unit_file(&self, unit: &str, path: &str, allowed: &[&str], direct: bool) -> Check<FileFacts> {
        let inside = |dir: &str| -> bool {
            allowed.iter().any(|d| if direct { dir == *d } else { dir.strip_prefix(d).is_some_and(|rest| rest.starts_with('/')) })
        };
        let outside = || {
            refuse(
                reason::SYSTEM_PATH,
                format!("{unit}: {path} is not in a system unit directory ({}); only those units can be changed", UNIT_DIRS.join(", ")),
            )
        };
        let dir = parent(path);
        if !path.starts_with('/') || path.contains("/../") || path.contains("/./") || !inside(dir) {
            return Err(outside());
        }
        // Both the path systemd names and the directory it really is must be a system one.
        let resolved = self.fs.eval_symlinks(dir).map_err(|e| refuse(reason::UNREADABLE_UNIT, format!("{unit}: resolve {dir}: {e}")))?;
        if !inside(&resolved) {
            return Err(outside());
        }
        self.root_chain(&resolved).map_err(|e| refuse(reason::UNIT_PERMISSIONS, format!("{unit}: {e}")))?;
        // The file is read where its directory really is, so no link is followed after the
        // directories were checked.
        let real = format!("{}/{}", resolved.trim_end_matches('/'), path.rsplit('/').next().unwrap_or_default());
        let lst = self.fs.lstat(&real).map_err(|e| refuse(reason::UNREADABLE_UNIT, format!("{unit}: {e}")))?;
        let perms = |msg: String| refuse(reason::UNIT_PERMISSIONS, format!("{unit}: {path} {msg}"));
        if lst.is_symlink() {
            return Err(perms("is a symbolic link".into()));
        }
        if !lst.is_regular() {
            return Err(perms("is not a regular file".into()));
        }
        if lst.uid != 0 {
            return Err(perms(format!("is owned by uid {}, not root", lst.uid)));
        }
        if writable_by_others(&lst) {
            return Err(perms(format!("is writable by group or others (mode {})", perm_string(lst.perm()))));
        }
        let (data, meta) = read_no_follow(self.fs.as_ref(), &real, &lst, MAX_UNIT_BYTES)
            .map_err(|e| refuse(reason::UNREADABLE_UNIT, format!("{unit}: {e}")))?;
        Ok(FileFacts {
            path: path.into(),
            dev: meta.dev,
            ino: meta.ino,
            size: meta.size,
            mtime_ns: meta.mtime_ns,
            sha: crate::sha256::hex(&data),
        })
    }

    /// A program `enable` will start as root: a regular file root owns, that only root can
    /// replace, in directories only root can change.
    fn check_program(&self, unit: &str, program: &str) -> Check<FileMeta> {
        let writable = |msg: String| refuse(reason::PROGRAM_WRITABLE, format!("{unit}: program {program} {msg}"));
        if !program.starts_with('/') {
            return Err(writable("is not an absolute path".into()));
        }
        let real = self.fs.eval_symlinks(program).map_err(|e| writable(format!("cannot be resolved: {e}")))?;
        self.root_chain(parent(&real)).map_err(|e| writable(format!("is in a directory a non-root user can change: {e}")))?;
        let m = self.fs.lstat(&real).map_err(|e| writable(format!("cannot be read: {e}")))?;
        if !m.is_regular() {
            return Err(writable(format!("({real}) is not a regular file")));
        }
        if m.uid != 0 {
            return Err(writable(format!("({real}) is owned by uid {}, not root", m.uid)));
        }
        if writable_by_others(&m) {
            return Err(writable(format!("({real}) is writable by group or others (mode {})", perm_string(m.perm()))));
        }
        Ok(m)
    }

    /// Derives and checks everything about `unit` from scratch.
    pub fn verify(&self, unit: &str, action: &str) -> Check<Verified> {
        if denylisted(unit) {
            return Err(refuse(reason::DENYLISTED, format!("{unit} is on the helper's denylist of units it never changes")));
        }
        let props = self.show(unit)?;
        match first(&props, "LoadState") {
            "loaded" => {}
            "not-found" | "" => {
                return Err(refuse(
                    reason::UNKNOWN_LABEL,
                    format!("no system unit named {}; run `spectra startup list --scope system` to see units", quote(unit)),
                ));
            }
            "masked" => {
                return Err(refuse(reason::MASKED, format!("{unit} is masked; unmasking is left to an administrator (systemctl unmask)")));
            }
            other => return Err(refuse(reason::NOT_LOADED, format!("{unit} has load state {}", quote(other)))),
        }
        let id = first(&props, "Id");
        if id != unit {
            return Err(refuse(reason::ALIAS, format!("{unit} is an alias of {id}; name the unit itself")));
        }
        let file_state = first(&props, "UnitFileState");
        if !matches!(file_state, "enabled" | "disabled") {
            return Err(refuse(
                reason::NO_INSTALL,
                format!("{unit} has unit file state {}; only enabled or disabled units can be changed", quote(file_state)),
            ));
        }
        let fragment = first(&props, "FragmentPath");
        if fragment.is_empty() {
            return Err(refuse(reason::UNREADABLE_UNIT, format!("{unit} has no unit file")));
        }
        let fragment = self.check_unit_file(unit, fragment, &UNIT_DIRS, true)?;
        let mut drop_ins = Vec::new();
        for d in words(&props, "DropInPaths") {
            drop_ins.push(self.check_unit_file(unit, &d, &DROP_IN_DIRS, false)?);
        }
        let mut programs = Vec::new();
        if action == "enable" {
            let services = if unit.ends_with(".timer") { words(&props, "Triggers") } else { vec![unit.to_string()] };
            for svc in services {
                let p = if svc == unit { props.clone() } else { self.show(&svc)? };
                let prog = program_of(&p);
                if prog.is_empty() {
                    continue;
                }
                let meta = self.check_program(&svc, &prog)?;
                programs.push((prog, meta));
            }
        }
        let target = LaunchdTarget {
            plist_path: fragment.path.clone(),
            plist_sha256: fragment.sha.clone(),
            program: program_of(&props),
            ..LaunchdTarget::default()
        };
        let facts = Facts {
            action: action.into(),
            unit: unit.into(),
            unit_file_state: file_state.into(),
            fragment,
            drop_ins,
            programs,
            planned: plan(action, unit),
        };
        Ok(Verified { facts, target, state: state_of(&props) })
    }

    fn handle_prepare(&self, uid: u32, params: Option<&[u8]>) -> HandlerResult {
        self.unsupported()?;
        let (unit, action) = decode_prepare_params(params.unwrap_or_default())?;
        if !self.prepare_limit.allow(uid, self.now()) {
            return Err(HandlerError::rpc(CODE_RATE_LIMITED, "too many prepare requests; try again in a minute"));
        }
        let res = self.prepare(uid, &unit, &action).map_err(HandlerError::internal)?;
        encode(&res)
    }

    /// A refusal is a result; only a fault is an error.
    pub fn prepare(&self, uid: u32, unit: &str, action: &str) -> Result<LaunchdPrepareResult, String> {
        let mut res = LaunchdPrepareResult { label: unit.into(), action: action.into(), ..LaunchdPrepareResult::default() };
        let mut line =
            AuditLine { uid, event: "systemd.system.prepare".into(), action: action.into(), unit: unit.into(), ..AuditLine::default() };
        let v = match self.authorize(uid).and_then(|()| self.verify(unit, action)) {
            Ok(v) => v,
            Err(Fail::Refused { reason, message }) => {
                res.refused = true;
                res.reason = reason.into();
                res.message.clone_from(&message);
                res.suggested = manual_commands(action, unit);
                (line.outcome, line.reason, line.message) = (outcome::REFUSED.into(), reason.into(), message);
                self.write_audit(line);
                return Ok(res);
            }
            Err(Fail::Fault(e)) => {
                (line.outcome, line.message) = (outcome::ERROR.into(), e.clone());
                self.write_audit(line);
                return Err(e);
            }
        };
        let mut buf = [0u8; TOKEN_BYTES];
        if let Err(e) = self.random.fill(&mut buf) {
            let e = format!("token: read random: {e}");
            (line.outcome, line.message) = (outcome::ERROR.into(), e.clone());
            self.write_audit(line);
            return Err(e);
        }
        let token = encode_token(&buf);
        let now = self.now();
        let ttl = jiff::SignedDuration::try_from(TOKEN_TTL).unwrap_or(jiff::SignedDuration::ZERO);
        let expires = now.checked_add(ttl).unwrap_or(now);
        res.token.clone_from(&token);
        res.expires_at = crate::dispatcher::rfc3339_nano(Timestamp::from_second(expires.as_second()).unwrap_or(expires));
        self.tokens.put(token_key(&token), Binding { uid, facts: v.facts.clone(), created: now, expires }, now);
        res.target = Some(v.target.clone());
        res.before = Some(v.state.clone());
        res.planned.clone_from(&v.facts.planned);
        line.token_hash = token_hash_prefix(&token);
        line.set_target(&v.target);
        line.before = Some(v.state);
        line.planned = v.facts.planned;
        line.outcome = outcome::OK.into();
        self.write_audit(line);
        Ok(res)
    }

    fn handle_execute(&self, action: &str, uid: u32, params: Option<&[u8]>) -> HandlerResult {
        let method = if action == "enable" { METHOD_SYSTEMD_ENABLE } else { METHOD_SYSTEMD_DISABLE };
        self.unsupported()?;
        let token = decode_execute_params(method, params.unwrap_or_default())?;
        let res = self.execute(uid, action, &token)?;
        encode(&res)
    }

    /// The token is gone before anything else happens, whatever the outcome.
    pub fn execute(&self, uid: u32, action: &str, token: &str) -> Result<LaunchdChangeResult, HandlerError> {
        let bound = self.tokens.take(&token_key(token));
        let mut res = LaunchdChangeResult {
            action: action.into(),
            domain: "system".into(),
            via: "spectra-helper".into(),
            commands: Some(Vec::new()),
            ..LaunchdChangeResult::default()
        };
        let mut line = AuditLine {
            uid,
            event: format!("systemd.system.{action}"),
            token_hash: token_hash_prefix(token),
            action: action.into(),
            ..AuditLine::default()
        };
        let now = self.now();
        if !self.change_limit.allow(uid, now) {
            (line.outcome, line.message) = (outcome::ERROR.into(), "rate limit exceeded".into());
            self.write_audit(line);
            return Err(HandlerError::rpc(CODE_RATE_LIMITED, "too many changes; try again in 10 minutes"));
        }
        let Ok(_guard) = self.change_mu.try_lock() else {
            (line.outcome, line.message) = (outcome::ERROR.into(), "another change is in progress".into());
            self.write_audit(line);
            return Err(HandlerError::rpc(CODE_RATE_LIMITED, "another system unit change is in progress; try again shortly"));
        };
        let checked = self.authorize(uid).and_then(|()| check_binding(bound.as_ref(), uid, action, now)).and_then(|()| {
            let b = bound.as_ref().map(|b| b.facts.clone()).unwrap_or_default();
            res.label.clone_from(&b.unit);
            line.unit.clone_from(&b.unit);
            let v = self.verify(&b.unit, action)?;
            if v.facts != b {
                return Err(refuse(
                    reason::TARGET_CHANGED,
                    "the unit, its files or systemd's state changed since the change was prepared; run the command again to see the new plan",
                ));
            }
            Ok(v)
        });
        let v = match checked {
            Ok(v) => v,
            Err(Fail::Refused { reason, message }) => {
                (res.refused, res.reason, res.message, res.outcome) = (true, reason.into(), message.clone(), outcome::REFUSED.into());
                if !res.label.is_empty() {
                    res.suggested = manual_commands(action, &res.label);
                }
                (line.outcome, line.reason, line.message) = (outcome::REFUSED.into(), reason.into(), message);
                self.write_audit(line);
                return Ok(res);
            }
            Err(Fail::Fault(e)) => {
                (line.outcome, line.message) = (outcome::ERROR.into(), e.clone());
                self.write_audit(line);
                return Err(HandlerError::internal(e));
            }
        };
        res.target = Some(v.target.clone());
        res.before = Some(v.state.clone());
        line.set_target(&v.target);
        self.run(&mut res, &v);
        line.commands = res.commands.clone().unwrap_or_default();
        line.outcome.clone_from(&res.outcome);
        line.reason.clone_from(&res.reason);
        line.mismatch.clone_from(&res.mismatch);
        line.message.clone_from(&res.message);
        self.write_audit(line);
        Ok(res)
    }

    /// Runs the plan, then reads the unit again and compares.
    fn run(&self, res: &mut LaunchdChangeResult, v: &Verified) {
        let commands = res.commands.get_or_insert_with(Vec::new);
        for argv in &v.facts.planned {
            let args: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
            match self.run_cmd(&argv[0], &args) {
                Ok(out) => {
                    let failed = out.exit_code != 0;
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    commands.push(Command { argv: argv.clone(), exit_code: i64::from(out.exit_code), stderr: stderr.clone() });
                    if failed {
                        res.outcome = outcome::ERROR.into();
                        res.message = format!("{} exited {}: {}", argv.join(" "), out.exit_code, join_output(&out));
                        break;
                    }
                }
                Err(e) => {
                    commands.push(Command { argv: argv.clone(), exit_code: -1, stderr: String::new() });
                    res.outcome = outcome::ERROR.into();
                    res.message = format!("{}: {e}", argv.join(" "));
                    break;
                }
            }
        }
        match self.show(&v.facts.unit) {
            Ok(p) => res.after = Some(state_of(&p)),
            Err(e) => {
                if res.outcome.is_empty() {
                    res.outcome = outcome::ERROR.into();
                    res.message = format!(
                        "re-read after the change: {}",
                        match e {
                            Fail::Refused { message, .. } | Fail::Fault(message) => message,
                        }
                    );
                }
                return;
            }
        }
        if !res.outcome.is_empty() {
            return;
        }
        res.mismatch = mismatch(&res.action, res.after.as_ref());
        res.outcome = if res.mismatch.is_empty() { outcome::OK } else { outcome::MISMATCH }.into();
    }
}

/// How the re-read state differs from what the change asked for.
pub fn mismatch(action: &str, after: Option<&LaunchdState>) -> String {
    let Some(a) = after else { return "the unit was not found when re-read after the change".into() };
    if action == "disable" {
        if !a.disabled {
            return "systemctl still reports the unit enabled".into();
        }
        if a.loaded {
            return "the unit is still active".into();
        }
    } else if a.disabled {
        return "systemctl still reports the unit disabled".into();
    }
    String::new()
}

/// A looked-up token against the caller and method.
fn check_binding(b: Option<&Binding>, uid: u32, action: &str, now: Timestamp) -> Check<()> {
    let Some(b) = b else {
        return Err(refuse(reason::TOKEN_INVALID, "the confirmation token is unknown or was already used; run the command again"));
    };
    if b.uid != uid {
        return Err(refuse(reason::TOKEN_INVALID, "the confirmation token belongs to another user; run the command again"));
    }
    if b.facts.action != action {
        return Err(refuse(
            reason::TOKEN_INVALID,
            format!("the confirmation token was prepared for {}, not {action}; run the command again", b.facts.action),
        ));
    }
    if now >= b.expires {
        return Err(refuse(reason::TOKEN_EXPIRED, "the confirmation token expired; run the command again"));
    }
    Ok(())
}

/// The default administrator check: the uid's account name from `getent passwd`, then its
/// groups from `id -Gn`, failing closed on any output it does not recognise.
pub fn group_admin(runner: Arc<dyn Runner>) -> Arc<IsAdmin> {
    Arc::new(move |uid: u32| {
        let run = |name: &str, args: Vec<String>| -> Result<String, String> {
            let cmd =
                Cmd::new(name, args).env(vec![("PATH".into(), PATH_ENV.into()), ("LC_ALL".into(), "C".into())]).timeout(COMMAND_TIMEOUT);
            let res = runner.run(&cmd).map_err(|e| format!("{name}: {e}"))?;
            if res.exit_code != 0 {
                return Err(format!("{name} exited {}: {}", res.exit_code, join_output(&res)));
            }
            Ok(String::from_utf8_lossy(&res.stdout).trim().to_string())
        };
        let entry = run(GETENT, vec!["passwd".into(), uid.to_string()])?;
        let mut fields = entry.split(':');
        let (Some(name), Some(_), Some(id)) = (fields.next(), fields.next(), fields.next()) else {
            return Err(format!("getent: unexpected output {}", quote(&entry)));
        };
        if name.is_empty() || id != uid.to_string() {
            return Err(format!("getent: unexpected output {}", quote(&entry)));
        }
        let groups = run(ID, vec!["-Gn".into(), "--".into(), name.into()])?;
        Ok(groups.split_whitespace().any(|g| ADMIN_GROUPS.contains(&g)))
    })
}

#[cfg(test)]
mod tests;

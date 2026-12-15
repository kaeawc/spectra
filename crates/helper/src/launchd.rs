//! The launchd mutation methods (Go's `helper/launchd*.go`; docs/design/helper-launchd-mutation.md):
//! `helper.launchd.system.prepare` verifies one third-party system launch daemon from scratch and
//! returns the plan with a single-use confirmation token; `.disable` and `.enable` re-run every
//! check, compare it with what the token was bound to, and only then run the planned launchctl
//! commands. Administrators only; every call is audited without the token.

mod checks;
mod codesign;
mod denylist;
mod exec;
pub mod fs;
mod launchctl;
mod manage;
pub(crate) mod token;
#[cfg(spectra_vm_test)]
mod vmtest;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::Timestamp;
use serde::Serialize;
use spectra_base::clock::{Clock, SystemClock};
use spectra_base::hostos::{Kind, Unsupported};
use spectra_base::proc::{Cmd, OsRunner, Output, RunError, Runner};
use spectra_host::helperclient::wire::{METHOD_LAUNCHD_DISABLE, METHOD_LAUNCHD_ENABLE, METHOD_LAUNCHD_PREPARE};
use spectra_host::helperclient::{Command, LaunchdChangeResult, LaunchdPrepareResult, LaunchdState, LaunchdTarget};

use crate::dispatcher::{AuditLog, CODE_INVALID_PARAMS, CODE_RATE_LIMITED, Dispatcher, HandlerError, HandlerResult, encode, rfc3339_nano};
use crate::jsonin::{self, Spec};
use crate::random::{OsRandom, Random};

pub use checks::{plan, plist_path_for, valid_label};
pub use denylist::DEFAULT_DENYLIST_PLIST;
pub use fs::{FileMeta, FsError, LaunchdFs, OsLaunchdFs};
pub use launchctl::parse_launchctl_print;
use token::{SlidingLimiter, TokenStore, token_hash_prefix, token_key};

/// The helper's own launchd label; it is never changed through the helper.
pub const HELPER_LABEL: &str = "dev.spectra.helper";

const LAUNCH_DAEMONS_DIR: &str = "/Library/LaunchDaemons";
const SYSTEM_LAUNCH_DAEMONS_DIR: &str = "/System/Library/LaunchDaemons";
const PRIVILEGED_HELPER_TOOLS_DIR: &str = "/Library/PrivilegedHelperTools";
const APPLICATIONS_DIR: &str = "/Applications";
const MANAGED_PREFS_DIR: &str = "/Library/Managed Preferences";
const SERVICE_MANAGEMENT_PLIST: &str = "com.apple.servicemanagement.plist";

/// The root-owned helper denylist's directory.
pub const DENYLIST_DIR: &str = "/Library/Application Support/Spectra";
/// The root-owned helper denylist.
pub const DENYLIST_PATH: &str = "/Library/Application Support/Spectra/helper-denylist.plist";

const LAUNCHCTL: &str = "/bin/launchctl";
const CODESIGN: &str = "/usr/bin/codesign";
const SFLTOOL: &str = "/usr/bin/sfltool";
const DSMEMBERUTIL: &str = "/usr/bin/dsmemberutil";

const MAX_PLIST_BYTES: i64 = 1 << 20;
const MAX_LABEL_SCAN: u64 = 64 << 20;
const MAX_BTM_OUTPUT: usize = 16 << 20;
const MAX_LABEL_LEN: usize = 200;
pub(crate) const TOKEN_BYTES: usize = 16;
pub(crate) const TOKEN_TTL: Duration = Duration::from_secs(60);
pub(crate) const MAX_LIVE_TOKENS: usize = 4;
pub(crate) const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

/// Refusal reasons, as in the design's failure-mode table.
pub mod reason {
    pub const NOT_ADMIN: &str = "not_admin";
    pub const DENYLISTED: &str = "denylisted";
    pub const DENYLIST_INVALID: &str = "denylist_invalid";
    pub const APPLE_LABEL: &str = "apple_label";
    pub const APPLE_SIGNED: &str = "apple_signed";
    pub const SYSTEM_PATH: &str = "system_path";
    pub const SYMLINK: &str = "symlink";
    pub const PLIST_PERMISSIONS: &str = "plist_permissions";
    pub const LABEL_FILE_MISMATCH: &str = "label_file_mismatch";
    pub const DUPLICATE_LABEL: &str = "duplicate_label";
    pub const UNREADABLE_PLIST: &str = "unreadable_plist";
    pub const UNKNOWN_LABEL: &str = "unknown_label";
    pub const BUNDLE_PROGRAM: &str = "bundle_program";
    pub const PROGRAM_NOT_IN_BUNDLE: &str = "program_not_in_bundle";
    pub const PROGRAM_WRITABLE: &str = "program_writable";
    pub const UNSIGNED: &str = "unsigned";
    pub const TEAM_MISMATCH: &str = "team_mismatch";
    pub const LAUNCHD_MISMATCH: &str = "launchd_mismatch";
    pub const MANAGED: &str = "managed";
    pub const MANAGEMENT_UNKNOWN: &str = "management_unknown";
    pub const TOKEN_INVALID: &str = "token_invalid";
    pub const TOKEN_EXPIRED: &str = "token_expired";
    pub const TARGET_CHANGED: &str = "target_changed";
}

/// Outcomes of a change.
pub mod outcome {
    pub const OK: &str = "ok";
    pub const REFUSED: &str = "refused";
    pub const MISMATCH: &str = "mismatch";
    pub const ERROR: &str = "error";
}

/// A failed check (a normal result: Go's `*Refusal`) or a fault (any other Go error).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fail {
    Refused { reason: &'static str, message: String },
    Fault(String),
}

impl Fail {
    /// Go's `refusalMessage`: a refusal's message, or a fault's text.
    fn message(&self) -> String {
        match self {
            Fail::Refused { message, .. } | Fail::Fault(message) => message.clone(),
        }
    }
}

fn refuse(reason: &'static str, message: impl Into<String>) -> Fail {
    Fail::Refused { reason, message: message.into() }
}

type Check<T> = Result<T, Fail>;

/// Whether a uid is in the admin group; uid 0 never reaches it. The error is Go's text.
pub type IsAdmin = dyn Fn(u32) -> Result<bool, String> + Send + Sync;

/// Configures the launchd methods (Go's `LaunchdOptions`). `None` picks the real host,
/// commands, filesystem, clock, random source and Directory Services.
#[derive(Default, Clone)]
pub struct Options {
    /// The OS to behave as; [`Kind::Unknown`] is the host.
    pub os: Kind,
    /// The host OS named in the unsupported error (Go's `hostos.Current()`); unknown is the host.
    pub host: Kind,
    pub runner: Option<Arc<dyn Runner>>,
    pub fs: Option<Arc<dyn LaunchdFs>>,
    pub clock: Option<Arc<dyn Clock>>,
    pub random: Option<Arc<dyn Random>>,
    pub is_admin: Option<Arc<IsAdmin>>,
    /// The VM suite's signing identity: the SHA-1 of a self-signed leaf certificate that stands in
    /// for a Developer ID. Exists only under `--cfg spectra_vm_test` (see build.rs).
    #[cfg(spectra_vm_test)]
    pub test_signer_sha1: Option<String>,
}

/// The launchd methods' state: the live tokens, rate limits and the one-change-in-flight lock.
pub struct Service {
    os: Kind,
    host: Kind,
    runner: Arc<dyn Runner>,
    fs: Arc<dyn LaunchdFs>,
    clock: Arc<dyn Clock>,
    random: Arc<dyn Random>,
    is_admin: Arc<IsAdmin>,
    #[cfg(spectra_vm_test)]
    test_signer_sha1: Option<String>,
    audit: Arc<AuditLog>,
    tokens: TokenStore,
    prepare_limit: SlidingLimiter,
    change_limit: SlidingLimiter,
    /// Allows one mutation in flight across the helper.
    change_mu: Mutex<()>,
}

impl Service {
    pub fn new(opts: Options, audit: Arc<AuditLog>) -> Service {
        let runner = opts.runner.unwrap_or_else(|| Arc::new(OsRunner));
        let is_admin = opts.is_admin.unwrap_or_else(|| dsmember_admin(Arc::clone(&runner)));
        Service {
            os: opts.os.resolve(),
            host: opts.host.resolve(),
            runner,
            fs: opts.fs.unwrap_or_else(|| Arc::new(OsLaunchdFs)),
            clock: opts.clock.unwrap_or_else(|| Arc::new(SystemClock)),
            random: opts.random.unwrap_or_else(|| Arc::new(OsRandom)),
            is_admin,
            #[cfg(spectra_vm_test)]
            test_signer_sha1: opts.test_signer_sha1,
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

    /// Holds the one-change-in-flight lock (for tests).
    pub fn hold_change_lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.change_mu.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Adds the three launchd methods to `d` and returns their service.
pub fn register(d: &Dispatcher, opts: Options) -> Arc<Service> {
    let s = Arc::new(Service::new(opts, d.audit_log()));
    let p = Arc::clone(&s);
    d.register(METHOD_LAUNCHD_PREPARE, move |uid, params| p.handle_prepare(uid, params));
    let dis = Arc::clone(&s);
    d.register(METHOD_LAUNCHD_DISABLE, move |uid, params| dis.handle_execute("disable", uid, params));
    let en = Arc::clone(&s);
    d.register(METHOD_LAUNCHD_ENABLE, move |uid, params| en.handle_execute("enable", uid, params));
    s
}

const PREPARE_SPEC: Spec = Spec { name: "prepareParams", type_string: "helper.prepareParams", fields: &["label", "action"] };
const EXECUTE_SPEC: Spec = Spec { name: "executeParams", type_string: "helper.executeParams", fields: &["token"] };

/// Go's `decodePrepareParams`: `(label, action)`.
pub fn decode_prepare_params(params: &[u8]) -> Result<(String, String), HandlerError> {
    let (mut label, mut action) = (String::new(), String::new());
    jsonin::decode_strict(params, &PREPARE_SPEC, &mut |name, raw, f| {
        let slot = if name == "label" { &mut label } else { &mut action };
        if let Some(v) = f.string(raw) {
            *slot = v;
        }
    })
    .map_err(|e| HandlerError::rpc(CODE_INVALID_PARAMS, format!("{METHOD_LAUNCHD_PREPARE} invalid params: {e}")))?;
    if action != "disable" && action != "enable" {
        return Err(HandlerError::rpc(CODE_INVALID_PARAMS, format!("{METHOD_LAUNCHD_PREPARE}: action must be disable or enable")));
    }
    if !valid_label(&label) {
        return Err(HandlerError::rpc(
            CODE_INVALID_PARAMS,
            format!("{METHOD_LAUNCHD_PREPARE}: label must be a reverse-DNS id of at most {MAX_LABEL_LEN} bytes"),
        ));
    }
    Ok((label, action))
}

/// Go's `decodeExecuteParams`: the token.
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

/// One launchd audit record (Go's `auditLine`). It never carries the token.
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
    label: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    plist: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    plist_sha256: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    program: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    bundle_path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    bundle_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    team_id: String,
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
        self.plist.clone_from(&t.plist_path);
        self.plist_sha256.clone_from(&t.plist_sha256);
        self.program.clone_from(&t.program);
        self.bundle_path.clone_from(&t.bundle_path);
        self.bundle_id.clone_from(&t.bundle_id);
        self.team_id.clone_from(&t.team_id);
    }
}

/// Go's `time.Time.UTC().Format(time.RFC3339)`: whole seconds.
fn rfc3339(t: Timestamp) -> String {
    let secs = Timestamp::from_second(t.as_second()).unwrap_or(t);
    rfc3339_nano(secs)
}

impl Service {
    fn write_audit(&self, mut l: AuditLine) {
        l.time = rfc3339_nano(self.now());
        self.audit.write(&l);
    }

    fn warn(&self, event: &str, msg: &str) {
        self.write_audit(AuditLine { event: event.into(), outcome: "warning".into(), message: msg.into(), ..AuditLine::default() });
    }

    /// Runs a command with the fixed environment, so output parsing does not depend on root's
    /// locale.
    fn run_cmd(&self, name: &str, args: &[&str]) -> Result<Output, RunError> {
        let cmd = Cmd::new(name, args.iter().copied())
            .env(vec![("PATH".into(), "/usr/bin:/bin:/usr/sbin:/sbin".into()), ("LC_ALL".into(), "C".into())])
            .timeout(COMMAND_TIMEOUT);
        self.runner.run(&cmd)
    }

    fn unsupported(&self) -> Result<(), HandlerError> {
        if self.os != Kind::Darwin {
            return Err(HandlerError::internal(Unsupported::new("helper.launchd.system", self.host).to_string()));
        }
        Ok(())
    }

    /// Uid 0 or admin group membership, on every call.
    fn authorize(&self, uid: u32) -> Check<()> {
        if uid == 0 {
            return Ok(());
        }
        match (self.is_admin)(uid) {
            Err(e) => Err(refuse(
                reason::NOT_ADMIN,
                format!("changing system daemons needs an administrator account; membership of admin could not be confirmed: {e}"),
            )),
            Ok(false) => Err(refuse(reason::NOT_ADMIN, "changing system daemons needs an administrator account")),
            Ok(true) => Ok(()),
        }
    }

    fn handle_prepare(&self, uid: u32, params: Option<&[u8]>) -> HandlerResult {
        self.unsupported()?;
        let (label, action) = decode_prepare_params(params.unwrap_or_default())?;
        if !self.prepare_limit.allow(uid, self.now()) {
            return Err(HandlerError::rpc(CODE_RATE_LIMITED, "too many prepare requests; try again in a minute"));
        }
        let res = self.prepare(uid, &label, &action).map_err(HandlerError::internal)?;
        encode(&res)
    }

    /// Go's `prepare`: a refusal is a result; only a fault is an error.
    pub fn prepare(&self, uid: u32, label: &str, action: &str) -> Result<LaunchdPrepareResult, String> {
        let mut res = LaunchdPrepareResult { label: label.into(), action: action.into(), ..LaunchdPrepareResult::default() };
        let mut line =
            AuditLine { uid, event: "launchd.system.prepare".into(), action: action.into(), label: label.into(), ..AuditLine::default() };
        let v = self.authorize(uid).and_then(|()| self.verify(label, action));
        let v = match v {
            Ok(v) => v,
            Err(Fail::Refused { reason, message }) => {
                res.refused = true;
                res.reason = reason.into();
                res.message.clone_from(&message);
                res.suggested = manual_commands(action, label);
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
        let token = match self.new_token() {
            Ok(t) => t,
            Err(e) => {
                (line.outcome, line.message) = (outcome::ERROR.into(), e.clone());
                self.write_audit(line);
                return Err(e);
            }
        };
        let now = self.now();
        let b = v.binding(uid, action, now);
        res.token.clone_from(&token);
        res.expires_at = rfc3339(b.expires);
        self.tokens.put(token_key(&token), b, now);
        res.target = Some(v.target.clone());
        res.before = Some(v.state.clone());
        res.planned.clone_from(&v.planned);
        line.token_hash = token_hash_prefix(&token);
        line.set_target(&v.target);
        line.before = Some(v.state.clone());
        line.planned.clone_from(&v.planned);
        line.outcome = outcome::OK.into();
        self.write_audit(line);
        Ok(res)
    }

    fn new_token(&self) -> Result<String, String> {
        let mut buf = [0u8; TOKEN_BYTES];
        self.random.fill(&mut buf).map_err(|e| format!("token: read random: {e}"))?;
        Ok(token::encode_token(&buf))
    }

    fn handle_execute(&self, action: &str, uid: u32, params: Option<&[u8]>) -> HandlerResult {
        let method = if action == "enable" { METHOD_LAUNCHD_ENABLE } else { METHOD_LAUNCHD_DISABLE };
        self.unsupported()?;
        let token = decode_execute_params(method, params.unwrap_or_default())?;
        let res = self.execute(uid, action, &token)?;
        encode(&res)
    }

    /// Go's `execute`: the token is gone before anything else happens, whatever the outcome.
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
            event: format!("launchd.system.{action}"),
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
            return Err(HandlerError::rpc(CODE_RATE_LIMITED, "another system daemon change is in progress; try again shortly"));
        };
        let checked = self.authorize(uid).and_then(|()| token::check_binding(bound.as_ref(), uid, action, now)).and_then(|()| {
            let b = bound.as_ref().map(|b| b.facts.clone()).unwrap_or_default();
            res.label.clone_from(&b.label);
            line.label.clone_from(&b.label);
            let v = self.verify(&b.label, action)?;
            if v.facts() != b {
                return Err(refuse(
                    reason::TARGET_CHANGED,
                    "the daemon, its files or launchd's state changed since the change was prepared; run the command again to see the new plan",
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
}

/// The sudo launchctl commands for an administrator to run by hand; the plist path is the fixed
/// one for the label.
fn manual_commands(action: &str, label: &str) -> Vec<String> {
    match plist_path_for(label) {
        Some(plist) => spectra_macos::startup::system_manual_commands(action, label, &plist),
        None => Vec::new(),
    }
}

/// Go's `strings.TrimSpace(stderr + "\n" + stdout)`.
pub(crate) fn join_output(r: &Output) -> String {
    format!("{}\n{}", String::from_utf8_lossy(&r.stderr), String::from_utf8_lossy(&r.stdout)).trim().to_string()
}

/// Go's `dsmemberAdmin`: Directory Services' answer for the numeric uid, failing closed on any
/// output it does not recognise.
pub fn dsmember_admin(runner: Arc<dyn Runner>) -> Arc<IsAdmin> {
    Arc::new(move |uid: u32| {
        let cmd = Cmd::new(DSMEMBERUTIL, ["checkmembership".to_string(), "-u".into(), uid.to_string(), "-G".into(), "admin".into()])
            .env(vec![("PATH".into(), "/usr/bin:/bin:/usr/sbin:/sbin".into()), ("LC_ALL".into(), "C".into())]);
        let res = runner.run(&cmd).map_err(|e| format!("dsmemberutil: {e}"))?;
        if res.exit_code != 0 {
            return Err(format!("dsmemberutil exited {}: {}", res.exit_code, join_output(&res)));
        }
        match String::from_utf8_lossy(&res.stdout).trim() {
            "user is a member of the group" => Ok(true),
            "user is not a member of the group" => Ok(false),
            other => Err(format!("dsmemberutil: unexpected output {}", spectra_host::goerr::quote(other))),
        }
    })
}

/// Go's `strings.EqualFold` where one side is ASCII: ASCII letters match in either case, and `ſ`
/// and the Kelvin sign fold onto `s` and `k`.
fn eq_fold(a: &str, b: &str) -> bool {
    let (mut x, mut y) = (a.chars(), b.chars());
    loop {
        match (x.next(), y.next()) {
            (None, None) => return true,
            (Some(p), Some(q)) => {
                let fold = |c: char| match c {
                    '\u{17f}' => 's',
                    '\u{212a}' => 'k',
                    c => c.to_ascii_lowercase(),
                };
                if p != q && fold(p) != fold(q) {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// Go's `hasFoldPrefix`: `len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)`.
fn has_fold_prefix(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.get(..prefix.len()).is_some_and(|head| eq_fold(head, prefix))
}

/// The sorted list of every method name [`register`] adds.
pub const METHODS: [&str; 3] = [METHOD_LAUNCHD_PREPARE, METHOD_LAUNCHD_DISABLE, METHOD_LAUNCHD_ENABLE];

#[cfg(test)]
mod tests;

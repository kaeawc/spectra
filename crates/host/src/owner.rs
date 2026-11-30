//! "Who has this?" for a port, a file path, a pid or a directory tree (Go's `internal/owner`):
//! which processes listen on or hold connections from a local port, which hold a path open (fd,
//! cwd, executable), who works under a directory, and who launched them.
//!
//! macOS asks `lsof`; Linux reads `/proc` through [`Fs`] and `ss` through the [`Runner`]. The OS
//! comes from [`Finder::os`], so both paths run against fixtures on any host.

mod net;
mod procfs;
mod under;

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use spectra_base::clock::Clock;
use spectra_base::fs::Fs;
use spectra_base::gojson::{self, GoTime};
use spectra_base::hostos::{Kind, Unsupported};
use spectra_base::proc::{Cmd, Runner};

use crate::goerr::{parse_int, quote};
use crate::pressure::gopath;
use crate::process::Info;

pub use under::{CwdMatcher, UnderResult, path_under};

/// How a process holds the target.
pub const HOLD_LISTEN: &str = "listen";
pub const HOLD_CONNECTED: &str = "connected";
pub const HOLD_FD: &str = "fd";
pub const HOLD_CWD: &str = "cwd";
pub const HOLD_TXT: &str = "txt";
pub const HOLD_PROCESS: &str = "process";

/// Bounds a whole owner lookup: the CLI's `--timeout` default.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

const MAX_CHAIN: usize = 64;

const ROOT_HINT: &str = "not running as root: only this user's processes are visible, so other owners may exist; re-run with sudo";
const AMBIGUOUS_HINT: &str = "relative-bound sockets matched by working directory; more than one candidate, so the listed holders may include a process that bound elsewhere";

/// One ancestor in a parent chain.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Link {
    pub pid: i64,
    pub command: String,
}

/// One process holding the target (Go's `Holder`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Holder {
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub user: String,
    pub command: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub executable: String,
    /// Go's `omitempty` never omits a `time.Time`; the zero time prints.
    pub started: GoTime,
    pub hold: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub mode: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub detail: String,
    /// Set by `--under`.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub cwd: String,
    /// Nearest parent first, up to pid 1.
    #[serde(skip_serializing_if = "gojson::is_empty", deserialize_with = "gojson::null_as_zero")]
    pub chain: Vec<Link>,
}

/// The class of thing a [`Target`] names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetKind {
    #[default]
    Port,
    Path,
    Pid,
}

/// A parsed owner query (Go's `Target`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Target {
    pub kind: TargetKind,
    pub raw: String,
    /// `tcp`, `udp`, or empty for both.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub proto: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub port: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pid: i64,
}

/// The answer to one owner query.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub target: Target,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub holders: Vec<Holder>,
    /// Set when only part of the system was visible because Spectra is not running as root.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub incomplete: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub hint: String,
}

/// A failed lookup, with Go's text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<Unsupported> for Error {
    fn from(u: Unsupported) -> Error {
        Error(u.to_string())
    }
}

/// Go's `ParseTarget`: classifies `s`; relative paths are resolved against `cwd`.
pub fn parse_target(s: &str, cwd: &str) -> std::result::Result<Target, Error> {
    let s = s.trim();
    if s.is_empty() {
        return Err(Error("empty target".into()));
    }
    if let Some(r) = parse_port_target(s) {
        return r;
    }
    if let Ok(n) = parse_int(s) {
        if n <= 0 {
            return Err(Error(format!("invalid pid {}", quote(s))));
        }
        return Ok(Target { kind: TargetKind::Pid, raw: s.to_string(), pid: n, ..Target::default() });
    }
    if s.contains('/') || s.starts_with('.') {
        let p = if s.starts_with('/') { s.to_string() } else { gopath::join(&[cwd, s]) };
        return Ok(Target { kind: TargetKind::Path, raw: s.to_string(), path: gopath::clean(&p), ..Target::default() });
    }
    Err(Error(format!("unrecognised target {} (want :PORT, tcp:PORT, udp:PORT, a path, or a pid)", quote(s))))
}

/// `None` when `s` is not a port target at all.
fn parse_port_target(s: &str) -> Option<std::result::Result<Target, Error>> {
    let i = s.find(':')?;
    if s.contains('/') {
        return None;
    }
    let proto = s[..i].to_lowercase();
    if !proto.is_empty() && proto != "tcp" && proto != "udp" {
        return None;
    }
    let port = match parse_int(&s[i + 1..]) {
        Ok(p) if (1..=65535).contains(&p) => p,
        _ => return Some(Err(Error(format!("invalid port in {} (want 1-65535)", quote(s))))),
    };
    Some(Ok(Target { kind: TargetKind::Port, raw: s.to_string(), proto, port, ..Target::default() }))
}

/// Go's `AbsDirs`: joins relative dirs onto `cwd` and cleans every one.
pub fn abs_dirs(args: &[String], cwd: &str) -> Vec<String> {
    args.iter().map(|a| gopath::clean(&if a.starts_with('/') { a.clone() } else { gopath::join(&[cwd, a]) })).collect()
}

/// A time limit on a whole lookup (Go's context deadline).
#[derive(Clone, Copy)]
pub struct Deadline<'a> {
    pub clock: &'a dyn Clock,
    pub end: jiff::Timestamp,
}

impl Deadline<'_> {
    /// Go's `ctx.Err()` text once the deadline passed.
    pub fn err(&self) -> Option<&'static str> {
        (self.clock.now() >= self.end).then_some("context deadline exceeded")
    }

    fn remaining(&self) -> Duration {
        let ns = self.end.as_nanosecond() - self.clock.now().as_nanosecond();
        Duration::from_nanos(u64::try_from(ns.max(1)).unwrap_or(u64::MAX))
    }
}

/// Resolves owner queries (Go's `Finder`) over its seams.
#[derive(Clone, Copy)]
pub struct Finder<'a> {
    /// [`Kind::Unknown`] means the host.
    pub os: Kind,
    pub runner: &'a dyn Runner,
    pub fs: &'a dyn Fs,
    /// The Linux procfs root; empty means `/proc`.
    pub proc_fs: &'a str,
    /// The effective uid is 0.
    pub is_root: bool,
    /// The effective uid.
    pub uid: i64,
    /// This process.
    pub self_pid: i64,
    /// Another process `--under` leaves out with its children, such as the client a daemon
    /// answers for; zero excludes nobody.
    pub exclude_pid: i64,
    /// Resolves symlinks in a path (Go's `FS.EvalSymlinks`); the error is Go's text.
    pub eval_symlinks: &'a dyn Fn(&str) -> std::result::Result<String, String>,
    /// Lists running processes.
    pub procs: &'a dyn Fn() -> Vec<Info>,
    pub deadline: Option<Deadline<'a>>,
}

impl Finder<'_> {
    fn procfs(&self) -> &str {
        if self.proc_fs.is_empty() { "/proc" } else { self.proc_fs }
    }

    /// Go's `Find`: answers the query for `t`.
    pub fn find(&self, t: &Target) -> std::result::Result<Report, Error> {
        let osk = self.os.resolve();
        if osk != Kind::Darwin && osk != Kind::Linux {
            return Err(Unsupported::new("owner lookup", osk).into());
        }
        let procs = (self.procs)();
        let mut res = Report { target: t.clone(), ..Report::default() };
        let mut ambiguous = false;
        match t.kind {
            TargetKind::Pid => res.holders = pid_holders(&procs, t.pid),
            TargetKind::Port => (res.holders, res.incomplete) = self.port_holders(osk, t)?,
            TargetKind::Path => (res.holders, res.incomplete, ambiguous) = self.path_holders(osk, t)?,
        }
        // A Linux path scan reads /proc directly, so a denial under uid 0 (no CAP_SYS_PTRACE in
        // a container) is real and must stay visible.
        if res.incomplete && self.is_root && (osk != Kind::Linux || t.kind != TargetKind::Path) {
            res.incomplete = false;
        }
        (res.incomplete, res.hint) = incomplete_hint(res.incomplete, ambiguous);
        res.holders = dedupe(res.holders);
        enrich(&mut res.holders, &procs);
        if osk == Kind::Linux {
            self.fill_linux_exe(&mut res.holders);
        }
        Ok(res)
    }

    /// Covers the Linux process collector, which leaves the executable path empty. An unreadable
    /// link leaves the field empty.
    fn fill_linux_exe(&self, hs: &mut [Holder]) {
        for h in hs {
            if !h.executable.is_empty() {
                continue;
            }
            let link = gopath::join(&[self.procfs(), &h.pid.to_string(), "exe"]);
            if let Ok(t) = self.fs.read_link(Path::new(&link)) {
                let t = t.to_string_lossy();
                h.executable = t.strip_suffix(" (deleted)").unwrap_or(&t).to_string();
            }
        }
    }

    /// Holders of a local port, and whether the answer may be missing processes the caller is
    /// not allowed to see.
    fn port_holders(&self, osk: Kind, t: &Target) -> std::result::Result<(Vec<Holder>, bool), Error> {
        let protos: Vec<&str> = if t.proto.is_empty() { vec!["tcp", "udp"] } else { vec![t.proto.as_str()] };
        let mut all = Vec::new();
        let mut hidden = osk == Kind::Darwin;
        for p in protos {
            if osk == Kind::Darwin {
                all.extend(self.lsof_port(p, t.port)?);
            } else {
                let (hs, h) = self.ss_port(p, t.port)?;
                all.extend(hs);
                hidden = hidden || h;
            }
        }
        Ok((all, hidden))
    }

    fn lsof_port(&self, proto: &str, port: i64) -> std::result::Result<Vec<Holder>, Error> {
        let out = self.lsof(&["-nP", &format!("-i{}:{port}", if proto == "udp" { "UDP" } else { "TCP" }), "-F", net::LSOF_PORT_FIELDS])?;
        Ok(net::lsof_port_holders(&net::parse_lsof_f(&out), port))
    }

    /// `lsof` exits 1 with empty output when nothing matches; only a failure that also wrote to
    /// stderr is an error.
    pub(crate) fn lsof(&self, args: &[&str]) -> std::result::Result<Vec<u8>, Error> {
        let res = self
            .run(Cmd::new("lsof", args.iter().copied()))
            .map_err(|e| Error(format!("lsof: {}", crate::goerr::run_error("lsof", &e))))?;
        if res.exit_code != 0 && res.stdout.is_empty() && !res.stderr.is_empty() {
            return Err(Error(format!("lsof exited {}: {}", res.exit_code, String::from_utf8_lossy(&res.stderr))));
        }
        Ok(res.stdout)
    }

    pub(crate) fn run(&self, cmd: Cmd) -> std::result::Result<spectra_base::proc::Output, spectra_base::proc::RunError> {
        match &self.deadline {
            Some(d) => self.runner.run(&cmd.timeout(d.remaining())),
            None => self.runner.run(&cmd),
        }
    }

    fn ss_port(&self, proto: &str, port: i64) -> std::result::Result<(Vec<Holder>, bool), Error> {
        let (mut all, mut hidden) = (Vec::new(), false);
        for args in [["-H", "-lntup"], ["-H", "-ntup"]] {
            let res = self.run(Cmd::new("ss", args)).map_err(|e| Error(format!("ss: {}", crate::goerr::run_error("ss", &e))))?;
            if res.exit_code != 0 {
                return Err(Error(format!("ss exited {}: {}", res.exit_code, String::from_utf8_lossy(&res.stderr))));
            }
            let (hs, h) = net::parse_ss(&res.stdout, proto, port);
            all.extend(hs);
            hidden = hidden || h;
        }
        Ok((all, hidden))
    }

    fn path_holders(&self, osk: Kind, t: &Target) -> std::result::Result<(Vec<Holder>, bool, bool), Error> {
        if let Err(e) = self.fs.metadata(Path::new(&t.path))
            && e.kind() == std::io::ErrorKind::NotFound
        {
            return Err(Error(format!("no such file or directory: {}", t.path)));
        }
        // The kernel and lsof report resolved names (/tmp -> /private/tmp, /var/run -> /run), so
        // match against both spellings.
        let mut paths = vec![t.path.clone()];
        if let Ok(r) = (self.eval_symlinks)(&t.path)
            && r != t.path
        {
            paths.push(r);
        }
        if osk == Kind::Darwin {
            let out = self.lsof(&["-nP", "-F", net::LSOF_PATH_FIELDS, "--", &t.path])?;
            return Ok((net::lsof_path_holders(&net::parse_lsof_f(&out), &paths), true, false));
        }
        Ok(procfs::proc_path_holders(self.fs, self.procfs(), &paths))
    }
}

/// Folds the not-root and ambiguous-candidate causes into the incomplete flag and the hint that
/// explains it.
fn incomplete_hint(denied: bool, ambiguous: bool) -> (bool, String) {
    let mut hints = Vec::new();
    if denied {
        hints.push(ROOT_HINT);
    }
    if ambiguous {
        hints.push(AMBIGUOUS_HINT);
    }
    (!hints.is_empty(), hints.join("; "))
}

fn pid_holders(procs: &[Info], pid: i64) -> Vec<Holder> {
    if procs.iter().any(|p| p.pid == pid) {
        return vec![Holder { pid, hold: HOLD_PROCESS.to_string(), ..Holder::default() }];
    }
    Vec::new()
}

fn dedupe(hs: Vec<Holder>) -> Vec<Holder> {
    let mut seen = HashSet::new();
    hs.into_iter().filter(|h| seen.insert((h.pid, h.hold.clone(), h.mode.clone(), h.detail.clone()))).collect()
}

/// Fills user, executable, start time and the parent chain from the process table, keeping fields
/// the finding tool already reported.
fn enrich(hs: &mut [Holder], procs: &[Info]) {
    let by_pid: BTreeMap<i64, &Info> = procs.iter().map(|p| (p.pid, p)).collect();
    for h in hs {
        let Some(p) = by_pid.get(&h.pid) else { continue };
        if h.user.is_empty() {
            h.user = p.user.clone();
        }
        if h.command.is_empty() {
            h.command = p.command.clone();
        }
        h.executable = p.executable_path.clone();
        h.started = p.start_time;
        h.chain = parent_chain(&by_pid, p.ppid);
    }
}

fn parent_chain(by_pid: &BTreeMap<i64, &Info>, ppid: i64) -> Vec<Link> {
    let mut chain = Vec::new();
    let mut seen = HashSet::new();
    let mut pid = ppid;
    while pid > 0 && !seen.contains(&pid) && chain.len() < MAX_CHAIN {
        seen.insert(pid);
        let Some(p) = by_pid.get(&pid) else { break };
        chain.push(Link { pid, command: p.command.clone() });
        pid = p.ppid;
    }
    chain
}

/// Go's `BuildReport`: answers "who has this?" as the `spectra owner --json` document.
pub fn build_report(f: &Finder<'_>, t: &Target) -> std::result::Result<Report, Error> {
    f.find(t)
}

/// Go's `BuildUnderReport`: lists processes working under `dirs` as the `spectra owner --under
/// --json` document; `dirs` fill in when the lookup reported none.
pub fn build_under_report(f: &Finder<'_>, dirs: &[String]) -> std::result::Result<UnderResult, Error> {
    let mut res = f.under(dirs)?;
    if res.dirs.is_empty() {
        res.dirs = dirs.to_vec();
    }
    Ok(res)
}

#[cfg(test)]
mod tests;

//! Periodic snapshots through a per-user launchd agent (Go's `cmd/spectra/schedule.go` and
//! `schedule_deps.go`): the agent's plist, installing it (write, then `launchctl bootout` and
//! `bootstrap` in `gui/<uid>`), removing it, and asking launchd whether it is loaded.
//!
//! The plist and its folders are written through [`Source`], `launchctl` runs through the
//! [`Runner`]; [`FixedSchedule`] records every write and removal in a [`Log`] instead of touching
//! the disk. Only launchd (macOS) is implemented; the command layer refuses elsewhere.

use crate::gostrings::go_to_lower;
use std::io::{self, Write};
use std::path::Path;
use std::sync::Mutex;

use spectra_base::gojson::GoDuration;
use spectra_base::proc::{Cmd, Runner};
use spectra_host::goerr;
use spectra_host::pressure::gopath;

use crate::mutlog::{Log, Mutation, mode_text};

/// The agent's launchd label.
pub const AGENT_LABEL: &str = "dev.spectra.snapshot";

/// Where the agent lives under a home directory (Go's `scheduleAgentPathSet`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    pub launch_agents_dir: String,
    pub log_dir: String,
    pub plist_path: String,
    pub stdout_path: String,
    pub stderr_path: String,
}

/// Go's `scheduleAgentPaths`.
pub fn paths(home: &str) -> Paths {
    let agents = gopath::join(&[home, "Library", "LaunchAgents"]);
    let logs = gopath::join(&[home, "Library", "Logs", "Spectra"]);
    Paths {
        plist_path: gopath::join(&[&agents, &format!("{AGENT_LABEL}.plist")]),
        stdout_path: gopath::join(&[&logs, "snapshot.launchd.out.log"]),
        stderr_path: gopath::join(&[&logs, "snapshot.launchd.err.log"]),
        launch_agents_dir: agents,
        log_dir: logs,
    }
}

/// Rejects intervals a LaunchAgent's whole-second `StartInterval` cannot hold exactly, so the
/// plist and the reported value never disagree (Go's `validateScheduleInterval`).
pub fn validate_interval(interval: GoDuration) -> Result<(), &'static str> {
    const SECOND: i64 = 1_000_000_000;
    if interval.0 < 60 * SECOND {
        return Err("--interval must be at least 1m");
    }
    if interval.0 % SECOND != 0 {
        return Err("--interval must be a whole number of seconds");
    }
    Ok(())
}

/// Go's `xml.EscapeText`.
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c if is_xml_char(c) => out.push(c),
            _ => out.push('\u{FFFD}'),
        }
    }
    out
}

/// Go's `encoding/xml` `isInCharacterRange`.
fn is_xml_char(c: char) -> bool {
    matches!(c as u32, 0x09 | 0x0A | 0x0D | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF)
}

fn key_string(b: &mut String, key: &str, value: &str) {
    b.push_str(&format!("    <key>{}</key>\n", xml_escape(key)));
    string(b, value);
}

fn string(b: &mut String, value: &str) {
    b.push_str(&format!("        <string>{}</string>\n", xml_escape(value)));
}

/// The agent's plist (Go's `snapshotLaunchAgentPlist`).
pub fn launch_agent_plist(executable: &str, interval_sec: i64, stdout_path: &str, stderr_path: &str) -> String {
    let mut b = String::new();
    b.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    b.push_str("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n");
    b.push_str("<plist version=\"1.0\">\n<dict>\n");
    key_string(&mut b, "Label", AGENT_LABEL);
    b.push_str("    <key>ProgramArguments</key>\n    <array>\n");
    string(&mut b, executable);
    string(&mut b, "snapshot");
    b.push_str("    </array>\n    <key>StartInterval</key>\n");
    b.push_str(&format!("    <integer>{interval_sec}</integer>\n"));
    b.push_str("    <key>RunAtLoad</key>\n    <true/>\n");
    key_string(&mut b, "StandardOutPath", stdout_path);
    key_string(&mut b, "StandardErrorPath", stderr_path);
    b.push_str("</dict>\n</plist>\n");
    b
}

/// Where the agent's files go and this binary's path (Go's `scheduleAgentDeps` without
/// `launchctl`, which runs through the [`Runner`]). Errors carry Go's full text.
pub trait Source: Send + Sync {
    /// Go's `os.Executable`.
    fn executable(&self) -> Result<String, String>;
    /// Go's `os.MkdirAll`.
    fn mkdir_all(&self, path: &str, perm: u32) -> Result<(), String>;
    /// Go's `fsutil.WriteFileAtomic`.
    fn write_file(&self, path: &str, data: &[u8], perm: u32) -> Result<(), String>;
    /// Go's `os.Remove`; a missing file is `Err` with [`io::ErrorKind::NotFound`].
    fn remove(&self, path: &str) -> io::Result<()>;
}

/// The real host.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostSchedule;

impl Source for HostSchedule {
    fn executable(&self) -> Result<String, String> {
        std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).map_err(|e| goerr::errno_text(&e))
    }

    fn mkdir_all(&self, path: &str, perm: u32) -> Result<(), String> {
        mkdir_all(path, perm)
    }

    fn write_file(&self, path: &str, data: &[u8], perm: u32) -> Result<(), String> {
        spectra_base::fsutil::write_file_atomic(Path::new(path), data, perm).map_err(|e| e.to_string())
    }

    fn remove(&self, path: &str) -> io::Result<()> {
        std::fs::remove_file(path).map_err(|e| io::Error::new(e.kind(), goerr::path_error("remove", path, &e)))
    }
}

/// Go's `os.MkdirAll` on the real filesystem, with its error texts.
#[allow(clippy::disallowed_methods)] // the real filesystem
fn mkdir_all(path: &str, perm: u32) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    match std::fs::metadata(path) {
        Ok(m) if m.is_dir() => return Ok(()),
        Ok(_) => return Err(format!("mkdir {path}: not a directory")),
        Err(_) => {}
    }
    let trimmed = path.trim_end_matches('/');
    if let Some(j) = trimmed.rfind('/')
        && j >= 1
    {
        mkdir_all(&trimmed[..j], perm)?;
    }
    match std::fs::DirBuilder::new().mode(perm).create(path) {
        Ok(()) => Ok(()),
        Err(_) if std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) => Ok(()),
        Err(e) => Err(goerr::path_error("mkdir", path, &e)),
    }
}

/// A recorded host: a fixed executable, scripted failures, and every change logged in order.
pub struct FixedSchedule {
    pub executable: Result<String, String>,
    /// Paths whose `mkdir_all` fails, with Go's error text.
    pub mkdir_errors: Vec<(String, String)>,
    /// The error the plist write fails with, if any.
    pub write_error: Option<String>,
    /// The error `remove` fails with, if any; `missing` makes it a not-exist error.
    pub remove_error: Option<(String, bool)>,
    pub log: Log,
    written: Mutex<Vec<(String, Vec<u8>)>>,
}

impl FixedSchedule {
    /// A host whose executable is `exe` and where every write succeeds.
    pub fn new(exe: &str) -> FixedSchedule {
        FixedSchedule {
            executable: Ok(exe.to_string()),
            mkdir_errors: Vec::new(),
            write_error: None,
            remove_error: None,
            log: Log::new(),
            written: Mutex::new(Vec::new()),
        }
    }

    /// What was written, by path.
    pub fn written(&self) -> Vec<(String, Vec<u8>)> {
        self.written.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }
}

impl Source for FixedSchedule {
    fn executable(&self) -> Result<String, String> {
        self.executable.clone()
    }

    fn mkdir_all(&self, path: &str, perm: u32) -> Result<(), String> {
        let err = self.mkdir_errors.iter().find(|(p, _)| p == path).map(|(_, e)| e.clone());
        self.log.push(Mutation {
            op: "mkdir_all".into(),
            path: path.into(),
            mode: mode_text(perm),
            error: err.clone().unwrap_or_default(),
            ..Mutation::default()
        });
        err.map_or(Ok(()), Err)
    }

    fn write_file(&self, path: &str, data: &[u8], perm: u32) -> Result<(), String> {
        let err = self.write_error.clone();
        self.log.push(Mutation {
            op: "write".into(),
            path: path.into(),
            mode: mode_text(perm),
            data: String::from_utf8_lossy(data).into_owned(),
            error: err.clone().unwrap_or_default(),
            ..Mutation::default()
        });
        if err.is_none() {
            self.written.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push((path.to_string(), data.to_vec()));
        }
        err.map_or(Ok(()), Err)
    }

    fn remove(&self, path: &str) -> io::Result<()> {
        let err = self.remove_error.clone();
        self.log.push(Mutation {
            op: "remove".into(),
            path: path.into(),
            error: err.clone().map(|(e, _)| e).unwrap_or_default(),
            ..Mutation::default()
        });
        match err {
            None => Ok(()),
            Some((text, missing)) => Err(io::Error::new(if missing { io::ErrorKind::NotFound } else { io::ErrorKind::Other }, text)),
        }
    }
}

/// What the install, removal and status run against: the files, `launchctl`, the home
/// directory (Go's `os.UserHomeDir` result), the uid and where an inherited launchctl's output
/// goes.
pub struct Seams<'a> {
    pub source: &'a dyn Source,
    pub runner: &'a dyn Runner,
    pub home: Result<String, String>,
    pub uid: String,
    pub stdout: &'a mut dyn Write,
    pub stderr: &'a mut dyn Write,
}

/// Go's `exec.ExitError` text for a non-zero exit.
fn exit_text(code: i32) -> String {
    if code < 0 { "signal: killed".to_string() } else { format!("exit status {code}") }
}

impl Seams<'_> {
    /// Go's `runLaunchctl`: launchctl with this process's stdout and stderr.
    fn run(&mut self, args: &[&str]) -> Result<(), String> {
        let out = self.runner.run(&Cmd::new("launchctl", args.iter().copied())).map_err(|e| e.to_string())?;
        let _ = self.stdout.write_all(&out.stdout);
        let _ = self.stderr.write_all(&out.stderr);
        if out.exit_code != 0 {
            return Err(exit_text(out.exit_code));
        }
        Ok(())
    }

    /// Go's `outputLaunchctl`: combined output and the exit error.
    fn output(&self, args: &[&str]) -> (Vec<u8>, Option<String>) {
        match self.runner.run(&Cmd::new("launchctl", args.iter().copied())) {
            Err(e) => (Vec::new(), Some(e.to_string())),
            Ok(out) => {
                let mut combined = out.stdout;
                combined.extend_from_slice(&out.stderr);
                let err = (out.exit_code != 0).then(|| exit_text(out.exit_code));
                (combined, err)
            }
        }
    }

    fn home(&self) -> Result<String, String> {
        self.home.clone().map_err(|e| format!("resolve home directory: {e}"))
    }
}

/// Writes the plist and, unless `no_load`, (re)loads it with launchd; returns the plist's path
/// (Go's `installScheduleAgent`). The error is Go's text.
pub fn install(s: &mut Seams<'_>, interval_sec: i64, no_load: bool) -> Result<String, String> {
    let exe = s.source.executable().map_err(|e| format!("resolve executable: {e}"))?;
    let home = s.home()?;
    let p = paths(&home);
    s.source.mkdir_all(&p.launch_agents_dir, 0o700).map_err(|e| format!("create LaunchAgents directory: {e}"))?;
    s.source.mkdir_all(&p.log_dir, 0o700).map_err(|e| format!("create snapshot log directory: {e}"))?;
    let plist = launch_agent_plist(&exe, interval_sec, &p.stdout_path, &p.stderr_path);
    s.source.write_file(&p.plist_path, plist.as_bytes(), 0o644).map_err(|e| format!("write LaunchAgent plist: {e}"))?;
    if no_load {
        return Ok(p.plist_path);
    }
    let domain = format!("gui/{}", s.uid);
    let _ = s.run(&["bootout", &domain, &p.plist_path]);
    s.run(&["bootstrap", &domain, &p.plist_path]).map_err(|e| format!("launchctl bootstrap: {e}"))?;
    Ok(p.plist_path)
}

/// Boots the agent out and removes its plist; returns the plist's path (Go's
/// `uninstallScheduleAgent`).
pub fn uninstall(s: &mut Seams<'_>) -> Result<String, String> {
    let home = s.home()?;
    let p = paths(&home);
    let domain = format!("gui/{}", s.uid);
    let _ = s.run(&["bootout", &domain, &p.plist_path]);
    match s.source.remove(&p.plist_path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(format!("remove LaunchAgent plist: {e}")),
        _ => Ok(p.plist_path),
    }
}

/// `launchctl print` of the agent, or `None` when launchd does not know it (Go's
/// `scheduleAgentStatus`); any other launchctl failure is an error.
pub fn status(s: &Seams<'_>) -> Result<Option<Vec<u8>>, String> {
    let (out, err) = s.output(&["print", &format!("gui/{}/{AGENT_LABEL}", s.uid)]);
    match err {
        None => Ok(Some(out)),
        Some(e) if is_service_not_found(&out, &e) => Ok(None),
        Some(e) => Err(format!("launchctl print: {e}")),
    }
}

/// Go's `isServiceNotFound`.
fn is_service_not_found(out: &[u8], err: &str) -> bool {
    let blob = go_to_lower(&format!("{} {err}", String::from_utf8_lossy(out)));
    blob.contains("could not find") || blob.contains("no such process")
}

#[cfg(test)]
mod tests;

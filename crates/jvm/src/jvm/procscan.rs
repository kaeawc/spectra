//! Linux JVM discovery without `jps` (a JRE-only install has none): every `/proc/<pid>` whose
//! executable is `java`, its main class read from `cmdline`, and the JDK tools (`jcmd`, `jstat`)
//! looked up beside that executable or under `$JAVA_HOME/bin` before `$PATH` when running them
//! from there cannot hand another user's binary this process's privileges ([`Trust`]).

use std::collections::BTreeMap;
use std::path::Path;

use spectra_base::env::Env;
use spectra_base::fs::{FileInfo, FileType, Fs};
use spectra_base::proc::{Cmd, Output, RunError, Runner};
use spectra_host::pressure::gopath;

/// One JVM found in `/proc`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcJvm {
    /// What `jps -l` would print: the main class, the `-jar` path, or the `-m` module.
    pub main_class: String,
    /// The directory of `/proc/<pid>/exe` (the JVM's own `bin`).
    pub exe_dir: String,
    /// The process's uid from `/proc/<pid>/status`; `None` when unreadable or when its real,
    /// effective, saved and filesystem uids differ.
    pub uid: Option<u32>,
}

/// Every process whose `/proc/<pid>/exe` is named `java`; `None` when `/proc` cannot be listed.
/// Processes whose `exe` cannot be read (another user's, or a kernel thread) are skipped, as jps
/// skips JVMs it cannot see. jps's own `sun.tools` helpers are left out as [`super::jps::parse_jps`]
/// does.
pub fn discover(fs: &dyn Fs) -> Option<BTreeMap<i64, ProcJvm>> {
    let entries = fs.read_dir(Path::new("/proc")).ok()?;
    let mut found = BTreeMap::new();
    for e in entries {
        let Ok(pid) = e.name.parse::<i64>() else { continue };
        if pid <= 0 {
            continue;
        }
        let Ok(target) = fs.read_link(Path::new(&format!("/proc/{pid}/exe"))) else { continue };
        let target = target.to_string_lossy();
        let exe = target.strip_suffix(" (deleted)").unwrap_or(&target);
        let (dir, base) = exe.rsplit_once('/').unwrap_or(("", exe));
        if base != "java" {
            continue;
        }
        let argv = fs.read(Path::new(&format!("/proc/{pid}/cmdline"))).map(|b| split_cmdline(&b)).unwrap_or_default();
        let main_class = main_class(&argv);
        if main_class.starts_with("sun.tools.") || main_class.contains("/sun.tools.") {
            continue;
        }
        found.insert(pid, ProcJvm { main_class, exe_dir: dir.to_string(), uid: status_uid(fs, &pid.to_string()) });
    }
    Some(found)
}

/// The single uid on the `Uid:` line of `/proc/<who>/status` (`who` is a pid or `self`); `None`
/// when the line is missing or its four uids are not all the same.
fn status_uid(fs: &dyn Fs, who: &str) -> Option<u32> {
    let uids = status_uids(fs, who)?;
    let first = *uids.first()?;
    uids.iter().all(|&u| u == first).then_some(first)
}

/// This process's effective uid, read from `/proc/self/status` (the second `Uid:` field).
pub fn self_euid(fs: &dyn Fs) -> Option<u32> {
    status_uids(fs, "self")?.get(1).copied()
}

/// The real, effective, saved and filesystem uids on the `Uid:` line of `/proc/<who>/status`.
fn status_uids(fs: &dyn Fs, who: &str) -> Option<Vec<u32>> {
    let status = fs.read_to_string(Path::new(&format!("/proc/{who}/status"))).ok()?;
    let line = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    let uids: Vec<u32> = line.split_whitespace().map(str::parse).collect::<Result<_, _>>().ok()?;
    (uids.len() == 4).then_some(uids)
}

/// Which JDK tools outside `$PATH` may run for one JVM. Any local user can start a binary named
/// `java` from a directory they own with a `jcmd` beside it, so running that `jcmd` as root would
/// run their code as root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    /// The JVM runs as this process's user, who already trusts the directory it was started from.
    SameUser,
    /// Running as root for another user's JVM: only a tool that root owns, reached through
    /// root-owned directories none of which is a symlink or group- or world-writable.
    RootOwned,
    /// Neither: only the bare `$PATH` names run, as they did before the `/proc` scan existed.
    PathOnly,
}

impl Trust {
    /// `euid` is this process's effective uid; `target` is the JVM's uid. Unknown is untrusted.
    pub fn of(euid: Option<u32>, target: Option<u32>) -> Trust {
        match (euid, target) {
            // Root never takes the same-user shortcut: a root JVM's JRE dir may be writable by
            // another account, JAVA_HOME may survive `sudo -E`, and the pid may have been reused.
            (Some(0), _) => Trust::RootOwned,
            (Some(e), Some(t)) if e == t => Trust::SameUser,
            _ => Trust::PathOnly,
        }
    }

    fn allows(self, fs: &dyn Fs, tool: &str) -> bool {
        match self {
            Trust::SameUser => true,
            Trust::RootOwned => root_owned_chain(fs, Path::new(tool)),
            Trust::PathOnly => false,
        }
    }
}

/// A regular file with an execute bit: one without would fail `execve` with EACCES, and
/// [`ToolRunner`] does not fall back to the next candidate.
fn is_executable_file(m: &FileInfo) -> bool {
    m.file_type == FileType::File && m.mode & 0o111 != 0
}

/// `path` and every directory above it up to `/` are owned by root, are not symlinks, and are not
/// group- or world-writable.
fn root_owned_chain(fs: &dyn Fs, path: &Path) -> bool {
    path.is_absolute()
        && path
            .ancestors()
            .all(|p| fs.symlink_metadata(p).is_ok_and(|m| m.file_type != FileType::Symlink && m.uid == 0 && m.mode & 0o022 == 0))
}

/// `/proc/<pid>/cmdline`: NUL-separated arguments, the last one NUL-terminated.
fn split_cmdline(b: &[u8]) -> Vec<String> {
    let s = String::from_utf8_lossy(b);
    let s = s.strip_suffix('\0').unwrap_or(&s);
    if s.is_empty() {
        return Vec::new();
    }
    s.split('\0').map(str::to_string).collect()
}

/// The main class a `java` command line launches, as `jps -l` names it: the `-jar` path as
/// written, the `-m`/`--module` value, or the first argument that is not an option. Empty when
/// there is none (`java -version`), as jps prints nothing for such a JVM.
pub fn main_class(argv: &[String]) -> String {
    let mut i = 1;
    while i < argv.len() {
        let a = argv[i].as_str();
        if a == "-jar" || a == "-m" || a == "--module" {
            return argv.get(i + 1).cloned().unwrap_or_default();
        }
        if let Some(m) = a.strip_prefix("--module=") {
            return m.to_string();
        }
        if super::classpath::OPTS_WITH_VALUE.contains(&a) {
            i += 2;
            continue;
        }
        if !a.starts_with('-') && !a.starts_with('@') {
            return a.to_string();
        }
        i += 1;
    }
    String::new()
}

/// The JDK tools to run for one `/proc`-discovered JVM: an absolute path for each tool found in
/// the JVM's own `bin` or else `$JAVA_HOME/bin` that [`Trust`] allows; any other tool stays a
/// `$PATH` lookup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ToolPaths {
    pub jcmd: Option<String>,
    pub jstat: Option<String>,
}

impl ToolPaths {
    /// The JVM's own `bin` comes first: its `jcmd` speaks the attach protocol of that exact JVM.
    pub fn resolve(fs: &dyn Fs, env: &dyn Env, exe_dir: &str, trust: Trust) -> ToolPaths {
        if trust == Trust::PathOnly {
            return ToolPaths::default();
        }
        let java_home = env.var("JAVA_HOME").unwrap_or_default();
        let mut dirs = Vec::new();
        if !exe_dir.is_empty() {
            dirs.push(exe_dir.to_string());
        }
        if !java_home.is_empty() {
            dirs.push(gopath::join(&[&java_home, "bin"]));
        }
        let find = |tool: &str| {
            dirs.iter()
                .map(|d| gopath::join(&[d, tool]))
                .find(|p| fs.metadata(Path::new(p)).is_ok_and(|m| is_executable_file(&m)) && trust.allows(fs, p))
        };
        ToolPaths { jcmd: find("jcmd"), jstat: find("jstat") }
    }

    fn path_for(&self, name: &str) -> Option<&str> {
        match name {
            "jcmd" => self.jcmd.as_deref(),
            "jstat" => self.jstat.as_deref(),
            _ => None,
        }
    }
}

/// A runner that runs `jcmd` and `jstat` from [`ToolPaths`] and everything else unchanged.
pub struct ToolRunner<'a> {
    pub inner: &'a dyn Runner,
    pub tools: &'a ToolPaths,
}

impl ToolRunner<'_> {
    fn rewrite(&self, cmd: &Cmd) -> Option<Cmd> {
        let path = self.tools.path_for(&cmd.name)?;
        Some(Cmd { name: path.to_string(), ..cmd.clone() })
    }
}

impl Runner for ToolRunner<'_> {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        match self.rewrite(cmd) {
            Some(c) => self.inner.run(&c),
            None => self.inner.run(cmd),
        }
    }

    fn run_streaming(&self, cmd: &Cmd, on_stdout: &mut dyn FnMut(&[u8])) -> Result<Output, RunError> {
        match self.rewrite(cmd) {
            Some(c) => self.inner.run_streaming(&c, on_stdout),
            None => self.inner.run_streaming(cmd, on_stdout),
        }
    }
}

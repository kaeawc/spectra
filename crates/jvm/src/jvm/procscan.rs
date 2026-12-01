//! Linux JVM discovery without `jps` (a JRE-only install has none): every `/proc/<pid>` whose
//! executable is `java`, its main class read from `cmdline`, and the JDK tools (`jcmd`, `jstat`)
//! looked up beside that executable or under `$JAVA_HOME/bin` before `$PATH`.

use std::collections::BTreeMap;
use std::path::Path;

use spectra_base::env::Env;
use spectra_base::fs::{FileType, Fs};
use spectra_base::proc::{Cmd, Output, RunError, Runner};
use spectra_host::pressure::gopath;

/// One JVM found in `/proc`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcJvm {
    /// What `jps -l` would print: the main class, the `-jar` path, or the `-m` module.
    pub main_class: String,
    /// The directory of `/proc/<pid>/exe` (the JVM's own `bin`).
    pub exe_dir: String,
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
        found.insert(pid, ProcJvm { main_class, exe_dir: dir.to_string() });
    }
    Some(found)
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
/// the JVM's own `bin` or else `$JAVA_HOME/bin`; a tool found in neither stays a `$PATH` lookup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ToolPaths {
    pub jcmd: Option<String>,
    pub jstat: Option<String>,
}

impl ToolPaths {
    /// The JVM's own `bin` comes first: its `jcmd` speaks the attach protocol of that exact JVM.
    pub fn resolve(fs: &dyn Fs, env: &dyn Env, exe_dir: &str) -> ToolPaths {
        let java_home = env.var("JAVA_HOME").unwrap_or_default();
        let mut dirs = Vec::new();
        if !exe_dir.is_empty() {
            dirs.push(exe_dir.to_string());
        }
        if !java_home.is_empty() {
            dirs.push(gopath::join(&[&java_home, "bin"]));
        }
        let find = |tool: &str| {
            dirs.iter().map(|d| gopath::join(&[d, tool])).find(|p| fs.metadata(Path::new(p)).is_ok_and(|m| m.file_type == FileType::File))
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

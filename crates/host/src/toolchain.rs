//! Every language runtime and package manager installed on the machine (Go's
//! `internal/toolchain`): Homebrew formulae, casks and taps, JDKs, Node, Python, Go, Ruby, Rust
//! toolchains, JVM version managers, build tools and the environment that resolves them.
//! Discovery is read-only and local: directories through [`Fs`], `brew`, `which` and version
//! probes through the [`Runner`], named variables through [`Env`].

mod brew;
mod env;
mod jdk;
mod runtime;
mod shim;

use serde::{Deserialize, Serialize};
use spectra_base::env::Env;
use spectra_base::fs::Fs;
use spectra_base::gojson;
use spectra_base::hostos::Kind;
use spectra_base::proc::{self, Cmd, Runner};
use std::collections::BTreeMap;

use crate::pressure::gopath;

pub use brew::{parse_brew_casks, parse_brew_formulae};
pub use jdk::{parse_jdk_release, sanitize};
pub use runtime::{rust_channel, version_from_output};

/// The aggregate result of every discoverer (Go's `Toolchains`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Toolchains {
    pub brew: BrewInventory,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub jdks: Vec<JdkInstall>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub node: Vec<RuntimeInstall>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub python: Vec<RuntimeInstall>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub go: Vec<RuntimeInstall>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub ruby: Vec<RuntimeInstall>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub rust: Vec<RustToolchain>,
    /// "sdkman", "asdf", "mise", "jenv".
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub jvm_managers: Vec<String>,
    /// The manager whose java shim wins PATH resolution.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub active_jvm_manager: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub build_tools: Vec<BuildTool>,
    pub env: EnvSnapshot,
}

/// One build tool installation (Maven, Gradle, Bazel, Make, CMake).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BuildTool {
    pub name: String,
    pub version: String,
    /// "brew" or "system".
    pub source: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub config_path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub user_home: String,
}

/// Installed Homebrew formulae, casks and taps.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BrewInventory {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub formulae: Vec<BrewFormula>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub casks: Vec<BrewCask>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub taps: Vec<BrewTap>,
}

/// One installed formula.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BrewFormula {
    pub name: String,
    pub version: String,
    /// "core" or "tap".
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub installed_via: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub deprecated: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pinned: bool,
}

/// One installed cask.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BrewCask {
    pub name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub version: String,
}

/// One configured tap.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BrewTap {
    pub name: String,
}

/// One installed JDK (Go's `JDKInstall`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct JdkInstall {
    pub install_id: String,
    pub path: String,
    /// "system", "manual", "brew", "sdkman", "asdf", "mise", "coursier", "jbr-toolbox".
    pub source: String,
    pub version_major: i64,
    pub version_minor: i64,
    pub version_patch: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub vendor: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub release_string: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub is_active_java_home: bool,
}

/// A version of Node, Python, Go or Ruby from a version manager or a system install.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimeInstall {
    pub version: String,
    pub source: String,
    pub path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub active: bool,
}

/// One rustup toolchain.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RustToolchain {
    pub toolchain: String,
    /// "stable", "beta", "nightly" or "custom".
    pub channel: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub default: bool,
}

/// The named environment variables runtime resolution depends on (never the whole environment).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EnvSnapshot {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub shell: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub path_dirs: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub java_home: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub go_path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub go_root: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub npm_prefix: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pnpm_home: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub proxy_env_vars: BTreeMap<String, String>,
}

/// What the discoverers read the machine through.
#[derive(Clone, Copy)]
pub struct Seams<'a> {
    /// [`Kind::Unknown`] means the host.
    pub os: Kind,
    /// Go's `runtime.GOARCH`, naming asdf's Go tool directory.
    pub arch: &'a str,
    pub runner: &'a dyn Runner,
    pub env: &'a dyn Env,
    pub fs: &'a dyn Fs,
}

/// Where to look (Go's `CollectOptions` path fields); empty fields take the OS's defaults.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CollectOptions {
    /// The user's home directory; defaults to `$HOME`.
    pub home: String,
    /// Candidate Homebrew Cellar roots.
    pub brew_cellars: Vec<String>,
    /// The system JVM directory (`/Library/Java/JavaVirtualMachines`, `/usr/lib/jvm`).
    pub system_jvm_root: String,
    /// `~/Library/Java/JavaVirtualMachines` on macOS; none on Linux.
    pub user_jvm_root: String,
}

/// The options and seams after Go's `withDefaults`.
pub(crate) struct Resolved<'a> {
    pub os: Kind,
    pub arch: &'a str,
    pub runner: &'a dyn Runner,
    pub env: &'a dyn Env,
    pub fs: &'a dyn Fs,
    pub home: String,
    pub brew_cellars: Vec<String>,
    pub system_jvm_root: String,
    pub user_jvm_root: String,
}

impl Resolved<'_> {
    /// Go's `getenv`: unset reads as empty.
    pub fn getenv(&self, key: &str) -> String {
        self.env.var(key).unwrap_or_default()
    }

    /// Go's `CmdRunner` (`proc.BoundedOutput`): stdout, or an error when the command could not run
    /// or exited non-zero.
    pub fn run(&self, name: &str, args: &[&str]) -> Option<Vec<u8>> {
        proc::output(self.runner, &Cmd::new(name, args.iter().copied()).bounded()).ok()
    }
}

/// Go's `withDefaults`.
fn resolve<'a>(s: &Seams<'a>, o: &CollectOptions) -> Resolved<'a> {
    let os = s.os.resolve();
    let linux = os == Kind::Linux;
    let home = if o.home.is_empty() { s.env.var("HOME").unwrap_or_default() } else { o.home.clone() };
    let brew_cellars = if !o.brew_cellars.is_empty() {
        o.brew_cellars.clone()
    } else if linux {
        vec!["/home/linuxbrew/.linuxbrew/Cellar".to_string(), gopath::join(&[&home, ".linuxbrew", "Cellar"])]
    } else {
        vec!["/opt/homebrew/Cellar".to_string(), "/usr/local/Cellar".to_string()]
    };
    let system_jvm_root = match (o.system_jvm_root.is_empty(), linux) {
        (false, _) => o.system_jvm_root.clone(),
        (true, true) => "/usr/lib/jvm".to_string(),
        (true, false) => "/Library/Java/JavaVirtualMachines".to_string(),
    };
    let user_jvm_root = if o.user_jvm_root.is_empty() && !linux {
        gopath::join(&[&home, "Library", "Java", "JavaVirtualMachines"])
    } else {
        o.user_jvm_root.clone()
    };
    Resolved { os, arch: s.arch, runner: s.runner, env: s.env, fs: s.fs, home, brew_cellars, system_jvm_root, user_jvm_root }
}

/// Go's `Collect`: every discoverer; any discoverer's failure is absorbed, since a partial
/// inventory is still useful.
pub fn collect(s: &Seams<'_>, opts: &CollectOptions) -> Toolchains {
    let r = resolve(s, opts);
    Toolchains {
        brew: brew::discover(&r),
        jdks: jdk::discover(&r),
        node: runtime::discover_node(&r),
        python: runtime::discover_python(&r),
        go: runtime::discover_go(&r),
        ruby: runtime::discover_ruby(&r),
        rust: runtime::discover_rust(r.fs, &r.home),
        jvm_managers: runtime::discover_jvm_managers(r.fs, &r.home),
        active_jvm_manager: runtime::discover_active_jvm_manager(&r),
        build_tools: runtime::discover_build_tools(&r),
        env: env::collect(r.env),
    }
}

/// Go's `CollectJDKs`: only the installed JDKs, for JVM attribution without the whole inventory.
pub fn collect_jdks(s: &Seams<'_>, opts: &CollectOptions) -> Vec<JdkInstall> {
    jdk::discover(&resolve(s, opts))
}

/// Go's `lines`: output split into trimmed, non-empty lines.
pub(crate) fn lines(b: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(b).trim().split('\n').map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect()
}

#[cfg(test)]
mod tests;

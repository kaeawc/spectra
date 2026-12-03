//! Node, Python, Go, Ruby and Rust installs, JVM managers and build tools (Go's `runtime.go`).

use std::path::Path;

use spectra_base::fs::{FileType, Fs};
use spectra_base::hostos::Kind;

use super::{BuildTool, Resolved, RuntimeInstall, RustToolchain, shim};
use crate::pressure::gopath;

fn join(elems: &[&str]) -> String {
    gopath::join(elems)
}

/// Go's `listDirs`: the names of the directories (and symlinks) directly in `dir`.
fn list_dirs(fs: &dyn Fs, dir: &str) -> Vec<String> {
    fs.read_dir(Path::new(dir))
        .map(|es| es.into_iter().filter(|e| matches!(e.file_type, FileType::Dir | FileType::Symlink)).map(|e| e.name).collect())
        .unwrap_or_default()
}

fn exists(fs: &dyn Fs, path: &str) -> bool {
    fs.metadata(Path::new(path)).is_ok()
}

/// Go's `activeVersion`: what `which <bin>` resolves, or "".
fn active_version(r: &Resolved<'_>, bin: &str) -> String {
    r.run("which", &[bin]).map(|out| String::from_utf8_lossy(&out).trim().to_string()).unwrap_or_default()
}

/// Go's `runtimeInstall`: active when the resolved `which` path lies in the binary's directory.
fn runtime_install(source: &str, version: &str, bin_path: &str, active_path: &str) -> RuntimeInstall {
    let dir = gopath::dir(bin_path);
    RuntimeInstall {
        version: version.to_string(),
        source: source.to_string(),
        path: bin_path.to_string(),
        active: !active_path.is_empty() && active_path.starts_with(&dir),
    }
}

/// Go's `versionFromExecutable`: the trimmed output of `<path> <args>` when `path` is an
/// executable file, else "".
fn version_from_executable(r: &Resolved<'_>, path: &str, args: &[&str]) -> String {
    match r.fs.metadata(Path::new(path)) {
        Ok(info) if info.file_type != FileType::Dir && info.mode & 0o111 != 0 => {}
        _ => return String::new(),
    }
    r.run(path, args).map(|out| String::from_utf8_lossy(&out).trim().to_string()).unwrap_or_default()
}

/// The versions under each Cellar package whose name `want` accepts, as brew installs of `bin`.
fn brew_installs(r: &Resolved<'_>, want: &dyn Fn(&str) -> bool, bin: &str, active: &str, out: &mut Vec<RuntimeInstall>) {
    for cellar in &r.brew_cellars {
        for pkg in list_dirs(r.fs, cellar) {
            if !want(&pkg) {
                continue;
            }
            for v in list_dirs(r.fs, &join(&[cellar, &pkg])) {
                out.push(runtime_install("brew", &v, &join(&[cellar, &pkg, &v, "bin", bin]), active));
            }
        }
    }
}

/// Each version directory under `base` (relative to home), with its binary at `<v>/<rel>`.
fn manager_installs(r: &Resolved<'_>, source: &str, base: &[&str], rel: &[&str], active: &str, out: &mut Vec<RuntimeInstall>) {
    let mut dir = vec![r.home.as_str()];
    dir.extend_from_slice(base);
    let dir = join(&dir);
    for v in list_dirs(r.fs, &dir) {
        let mut bin = vec![dir.as_str(), v.as_str()];
        bin.extend_from_slice(rel);
        out.push(runtime_install(source, &v, &join(&bin), active));
    }
}

/// Go's `discoverNode`: nvm, fnm, volta, mise, asdf and brew; each binary that runs reports its
/// own `--version`.
pub(super) fn discover_node(r: &Resolved<'_>) -> Vec<RuntimeInstall> {
    let active = active_version(r, "node");
    let mut out = Vec::new();
    let fnm1 = join(&[&r.home, ".fnm", "node-versions"]);
    let fnm2 = join(&[&r.home, ".local", "share", "fnm", "node-versions"]);
    let mut found: Vec<(&str, String, String)> = Vec::new();
    let nvm = join(&[&r.home, ".nvm", "versions", "node"]);
    for v in list_dirs(r.fs, &nvm) {
        found.push(("nvm", join(&[&nvm, &v, "bin", "node"]), v));
    }
    for base in [&fnm1, &fnm2] {
        for v in list_dirs(r.fs, base) {
            found.push(("fnm", join(&[base, &v, "installation", "bin", "node"]), v));
        }
    }
    for (source, rel) in [
        ("volta", &[".volta", "tools", "image", "node"][..]),
        ("mise", &[".local", "share", "mise", "installs", "node"]),
        ("asdf", &[".asdf", "installs", "nodejs"]),
    ] {
        let mut dir = vec![r.home.as_str()];
        dir.extend_from_slice(rel);
        let dir = join(&dir);
        for v in list_dirs(r.fs, &dir) {
            found.push((source, join(&[&dir, &v, "bin", "node"]), v));
        }
    }
    for cellar in &r.brew_cellars {
        for pkg in list_dirs(r.fs, cellar) {
            if !pkg.starts_with("node") {
                continue;
            }
            for v in list_dirs(r.fs, &join(&[cellar, &pkg])) {
                found.push(("brew", join(&[cellar, &pkg, &v, "bin", "node"]), v));
            }
        }
    }
    for (source, bin, version) in found {
        let mut install = runtime_install(source, &version, &bin, &active);
        let probed = version_from_executable(r, &bin, &["--version"]);
        if !probed.is_empty() {
            install.version = probed;
        }
        out.push(install);
    }
    shim::mark_selected(r, &shim::NODE, &active, &mut out);
    path_installs(r, "node", &active, parse_raw, &mut out);
    out
}

/// A system install at `path`, active when the `which` path starts with `prefix`. On Linux the
/// version is what `<path> --version` prints, parsed by `parse`; macOS keeps "system" because
/// `/usr/bin/python3` there is an Xcode shim that can prompt for the command line tools.
fn system_install(r: &Resolved<'_>, path: &str, prefix: &str, active: &str, parse: fn(&str) -> String, out: &mut Vec<RuntimeInstall>) {
    if exists(r.fs, path) {
        // `go` takes `version`, not `--version`.
        let args: &[&str] = if gopath::base(path) == "go" { &["version"] } else { &["--version"] };
        let probed = if r.os == Kind::Linux { parse(&version_from_executable(r, path, args)) } else { String::new() };
        out.push(RuntimeInstall {
            version: if probed.is_empty() { "system".to_string() } else { probed },
            source: "system".to_string(),
            path: path.to_string(),
            active: active.starts_with(prefix),
        });
    }
}

/// The first dotted version in `--version` output ("Python 3.10.12" is "3.10.12").
fn parse_dotted(out: &str) -> String {
    version_from_output(out.as_bytes())
}

/// The trimmed output as is, as the version managers' node installs report ("v22.1.0").
fn parse_raw(out: &str) -> String {
    out.lines().next().unwrap_or_default().trim().to_string()
}

/// `path` with every symlink resolved, component by component, so `/bin/node` and
/// `/usr/bin/node` agree on a merged-/usr host. An unresolvable link keeps the path as far as it got.
pub(super) fn resolve_links(fs: &dyn Fs, path: &str) -> String {
    let mut pending: Vec<String> = path.split('/').filter(|c| !c.is_empty()).rev().map(str::to_string).collect();
    let mut resolved: Vec<String> = Vec::new();
    let mut links = 0;
    while let Some(c) = pending.pop() {
        match c.as_str() {
            "." => continue,
            ".." => {
                resolved.pop();
                continue;
            }
            _ => {}
        }
        resolved.push(c);
        let cur = format!("/{}", resolved.join("/"));
        let is_link = matches!(fs.symlink_metadata(Path::new(&cur)), Ok(i) if i.file_type == FileType::Symlink);
        if !is_link {
            continue;
        }
        links += 1;
        let Ok(target) = fs.read_link(Path::new(&cur)) else { break };
        if links > 16 {
            break;
        }
        let target = target.to_string_lossy().into_owned();
        resolved.pop();
        if target.starts_with('/') {
            resolved.clear();
        }
        pending.extend(target.split('/').filter(|c| !c.is_empty()).rev().map(str::to_string));
    }
    format!("/{}", resolved.join("/"))
}

/// Directories (under home) whose binaries are shims or installs of a version manager. A manager
/// scan already lists the real installs, so a `PATH` entry here is not a system install.
pub(super) fn manager_roots(home: &str) -> Vec<String> {
    [
        &[".nvm"][..],
        &[".fnm"],
        &[".volta"],
        &[".asdf"],
        &[".rbenv"],
        &[".pyenv"],
        &[".goenv"],
        &[".sdkman"],
        &[".jenv"],
        &[".local", "share", "fnm"],
        &[".local", "share", "mise"],
        &[".local", "share", "uv"],
        &[".local", "state", "fnm_multishells"],
    ]
    .iter()
    .map(|rel| {
        let mut p = vec![home];
        p.extend_from_slice(rel);
        join(&p)
    })
    .collect()
}

pub(super) fn under(path: &str, root: &str) -> bool {
    path == root || path.strip_prefix(root).is_some_and(|rest| rest.starts_with('/'))
}

/// Every executable `bin` in a `PATH` directory, in `PATH` order, each real file once. Directories
/// a version manager owns are left to its scan.
fn path_binaries(r: &Resolved<'_>, bin: &str) -> Vec<String> {
    let roots = manager_roots(&r.home);
    let mut found: Vec<String> = Vec::new();
    let mut real: Vec<String> = Vec::new();
    for dir in r.getenv("PATH").split(':').filter(|d| d.starts_with('/')) {
        if roots.iter().any(|root| under(dir, root)) || dir.contains("/fnm_multishells/") {
            continue;
        }
        let path = join(&[dir, bin]);
        let executable = matches!(r.fs.metadata(Path::new(&path)), Ok(i) if i.file_type != FileType::Dir && i.mode & 0o111 != 0);
        let canonical = resolve_links(r.fs, &path);
        if executable && !real.contains(&canonical) {
            real.push(canonical);
            found.push(path);
        }
    }
    found
}

/// Linux only: `bin` on `PATH` that no manager install already covers, as a system install with
/// the version it prints. macOS finds these through brew and the managers, and keeps its output.
fn path_installs(r: &Resolved<'_>, bin: &str, active: &str, parse: fn(&str) -> String, out: &mut Vec<RuntimeInstall>) {
    if r.os != Kind::Linux {
        return;
    }
    let known: Vec<String> = out.iter().map(|i| resolve_links(r.fs, &i.path)).collect();
    for path in path_binaries(r, bin) {
        if known.contains(&resolve_links(r.fs, &path)) {
            continue;
        }
        let prefix = gopath::dir(&path);
        let before = out.len();
        system_install(r, &path, &prefix, active, parse, out);
        // The selected executable, not its directory: a sibling directory sharing the prefix is not active.
        if out.len() > before {
            out[before].active = !active.is_empty() && resolve_links(r.fs, active) == resolve_links(r.fs, &path);
        }
    }
}

/// Go's `discoverPython`.
pub(super) fn discover_python(r: &Resolved<'_>) -> Vec<RuntimeInstall> {
    let active = active_version(r, "python3");
    let mut out = Vec::new();
    system_install(r, "/usr/bin/python3", "/usr/bin", &active, parse_dotted, &mut out);
    let bin = &["bin", "python3"][..];
    manager_installs(r, "pyenv", &[".pyenv", "versions"], bin, &active, &mut out);
    manager_installs(r, "uv", &[".local", "share", "uv", "python"], bin, &active, &mut out);
    manager_installs(r, "mise", &[".local", "share", "mise", "installs", "python"], bin, &active, &mut out);
    manager_installs(r, "asdf", &[".asdf", "installs", "python"], bin, &active, &mut out);
    brew_installs(r, &|p| p.starts_with("python"), "python3", &active, &mut out);
    shim::mark_selected(r, &shim::PYTHON, &active, &mut out);
    out
}

/// Go's `discoverGo`. asdf's binary sits under `packages/pkg/tool/<GOOS>_<GOARCH>`.
pub(super) fn discover_go(r: &Resolved<'_>) -> Vec<RuntimeInstall> {
    let active = active_version(r, "go");
    let mut out = Vec::new();
    system_install(r, "/usr/local/go/bin/go", "/usr/local/go", &active, parse_dotted, &mut out);
    let bin = &["bin", "go"][..];
    manager_installs(r, "goenv", &[".goenv", "versions"], bin, &active, &mut out);
    manager_installs(r, "mise", &[".local", "share", "mise", "installs", "go"], bin, &active, &mut out);
    let platform = format!("{}_{}", r.os, r.arch);
    manager_installs(r, "asdf", &[".asdf", "installs", "golang"], &["packages", "pkg", "tool", &platform, "go"], &active, &mut out);
    brew_installs(r, &|p| p == "go" || p.starts_with("go@"), "go", &active, &mut out);
    shim::mark_selected(r, &shim::GO, &active, &mut out);
    out
}

/// Go's `discoverRuby`.
pub(super) fn discover_ruby(r: &Resolved<'_>) -> Vec<RuntimeInstall> {
    let active = active_version(r, "ruby");
    let mut out = Vec::new();
    let bin = &["bin", "ruby"][..];
    manager_installs(r, "rbenv", &[".rbenv", "versions"], bin, &active, &mut out);
    manager_installs(r, "mise", &[".local", "share", "mise", "installs", "ruby"], bin, &active, &mut out);
    manager_installs(r, "asdf", &[".asdf", "installs", "ruby"], bin, &active, &mut out);
    brew_installs(r, &|p| p == "ruby" || p.starts_with("ruby@"), "ruby", &active, &mut out);
    shim::mark_selected(r, &shim::RUBY, &active, &mut out);
    path_installs(r, "ruby", &active, parse_dotted, &mut out);
    out
}

/// Go's `discoverRust`: `~/.rustup/toolchains`, the default named by `settings.toml`.
pub(super) fn discover_rust(fs: &dyn Fs, home: &str) -> Vec<RustToolchain> {
    let def = read_rust_default(fs, &join(&[home, ".rustup", "settings.toml"]));
    list_dirs(fs, &join(&[home, ".rustup", "toolchains"]))
        .into_iter()
        .map(|name| RustToolchain {
            channel: rust_channel(&name).to_string(),
            default: !def.is_empty() && name.starts_with(&def),
            toolchain: name,
        })
        .collect()
}

/// Go's `rustChannel`: "stable", "beta" or "nightly" from the name's prefix, else "custom".
pub fn rust_channel(name: &str) -> &'static str {
    ["stable", "beta", "nightly"].into_iter().find(|ch| name.starts_with(ch)).unwrap_or("custom")
}

/// Go's `readRustDefault`: `default_toolchain = "..."`.
fn read_rust_default(fs: &dyn Fs, path: &str) -> String {
    let Ok(data) = fs.read(Path::new(path)) else { return String::new() };
    for line in String::from_utf8_lossy(&data).split('\n') {
        if let Some((k, v)) = line.split_once('=')
            && k.trim() == "default_toolchain"
        {
            return v.trim().trim_matches('"').to_string();
        }
    }
    String::new()
}

/// Go's `discoverJVMManagers`: the managers whose canonical files exist.
pub(super) fn discover_jvm_managers(fs: &dyn Fs, home: &str) -> Vec<String> {
    [
        ("sdkman", join(&[home, ".sdkman", "bin", "sdkman-init.sh"])),
        ("asdf", join(&[home, ".asdf", "bin", "asdf"])),
        ("mise", join(&[home, ".local", "share", "mise"])),
        ("jenv", join(&[home, ".jenv", "bin", "jenv"])),
    ]
    .into_iter()
    .filter(|(_, p)| exists(fs, p))
    .map(|(n, _)| n.to_string())
    .collect()
}

/// Go's `discoverActiveJVMManager`: the manager whose directory the `which java` path is in.
pub(super) fn discover_active_jvm_manager(r: &Resolved<'_>) -> String {
    let java = active_version(r, "java");
    if java.is_empty() {
        return String::new();
    }
    let home = r.home.as_str();
    [
        ("jenv", join(&[home, ".jenv", "shims"])),
        ("asdf", join(&[home, ".asdf", "shims"])),
        ("mise", join(&[home, ".local", "share", "mise", "shims"])),
        ("sdkman", join(&[home, ".sdkman", "candidates", "java"])),
    ]
    .into_iter()
    .find(|(_, p)| java.starts_with(&format!("{p}/")))
    .map(|(n, _)| n.to_string())
    .unwrap_or_default()
}

/// Go's `discoverBuildTools`: each tool from the brew Cellar (no subprocess) when it is there,
/// else from its version command.
pub(super) fn discover_build_tools(r: &Resolved<'_>) -> Vec<BuildTool> {
    let mut tools = Vec::new();
    let mut add = |name: &str, version: String, source: &str| {
        if !version.is_empty() {
            tools.push(BuildTool {
                name: name.to_string(),
                version,
                source: source.to_string(),
                config_path: build_tool_config_path(r.fs, &r.home, name),
                user_home: if name == "gradle" { r.env.var("GRADLE_USER_HOME").unwrap_or_default() } else { String::new() },
            });
        }
    };
    let from_brew_or_cmd = |formulae: &[&str], cmd: &str, args: &[&str]| -> (String, &'static str) {
        for f in formulae {
            let v = brew_version(r, f);
            if !v.is_empty() {
                return (v, "brew");
            }
        }
        (version_from_cmd(r, cmd, args), "system")
    };
    let (v, s) = from_brew_or_cmd(&["maven"], "mvn", &["-version"]);
    add("maven", v, s);
    let (v, s) = from_brew_or_cmd(&["gradle"], "gradle", &["-version"]);
    add("gradle", v, s);
    let (v, s) = from_brew_or_cmd(&["bazel", "bazelbuild/tap/bazel"], "bazel", &["version"]);
    add("bazel", v, s);
    // macOS ships make with the Xcode command line tools, run through xcrun; xcrun exists
    // nowhere else.
    let (make, make_args): (&str, &[&str]) =
        if r.os == Kind::Darwin { ("xcrun", &["make", "--version"]) } else { ("make", &["--version"]) };
    let (v, s) = from_brew_or_cmd(&["make"], make, make_args);
    add("make", v, s);
    let (v, s) = from_brew_or_cmd(&["cmake"], "cmake", &["--version"]);
    add("cmake", v, s);
    // Linux only: on macOS /usr/bin/gcc and /usr/bin/git are command line tools shims that can
    // raise the install dialog, and the rows were never part of macOS output.
    if r.os == Kind::Linux {
        let (v, s) = from_brew_or_cmd(&["gcc"], "gcc", &["--version"]);
        add("gcc", v, s);
        let (v, s) = from_brew_or_cmd(&["git"], "git", &["--version"]);
        add("git", v, s);
        let (v, s) = from_brew_or_cmd(&[], "npm", &["--version"]);
        add("npm", v, s);
    }
    tools
}

/// Go's `buildToolConfigPath`: `~/.m2/settings.xml` for Maven and `~/.bazelrc` for Bazel, when
/// they exist.
fn build_tool_config_path(fs: &dyn Fs, home: &str, name: &str) -> String {
    let path = match name {
        "maven" => join(&[home, ".m2", "settings.xml"]),
        "bazel" => join(&[home, ".bazelrc"]),
        _ => return String::new(),
    };
    if exists(fs, &path) { path } else { String::new() }
}

/// Go's `brewVersion`: the highest-sorting version directory of `formula` in the first Cellar
/// that has one.
fn brew_version(r: &Resolved<'_>, formula: &str) -> String {
    let base = gopath::base(formula);
    for cellar in &r.brew_cellars {
        let Ok(entries) = r.fs.read_dir(Path::new(&join(&[cellar, &base]))) else { continue };
        let mut names: Vec<String> = entries.into_iter().filter(|e| e.file_type == FileType::Dir).map(|e| e.name).collect();
        names.sort();
        if let Some(last) = names.pop() {
            return last;
        }
    }
    String::new()
}

/// Go's `versionFromCmd`: the first `\d+\.\d+[\.\d]*` in the command's output.
fn version_from_cmd(r: &Resolved<'_>, cmd: &str, args: &[&str]) -> String {
    r.run(cmd, args).map(|out| version_from_output(&out)).unwrap_or_default()
}

/// The leftmost match of Go's `\d+\.\d+[\.\d]*` in `out`, or "".
pub fn version_from_output(out: &[u8]) -> String {
    let digits = |from: usize| out[from..].iter().take_while(|b| b.is_ascii_digit()).count();
    for start in 0..out.len() {
        let a = digits(start);
        if a == 0 || out.get(start + a) != Some(&b'.') {
            continue;
        }
        let b = digits(start + a + 1);
        if b == 0 {
            continue;
        }
        let mut end = start + a + 1 + b;
        while end < out.len() && (out[end] == b'.' || out[end].is_ascii_digit()) {
            end += 1;
        }
        return String::from_utf8_lossy(&out[start..end]).into_owned();
    }
    String::new()
}

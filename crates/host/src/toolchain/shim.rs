//! The manager install a version-manager `PATH` hit selects (#1039): `which` names a shim or a
//! multishell link, not the install's own bin dir. Filesystem state only; no manager is run.

use std::path::Path;

use super::runtime::{resolve_links, under};
use super::{Resolved, RuntimeInstall};
use crate::pressure::gopath;

/// A runtime's names in each manager.
pub(super) struct Tool {
    /// The asdf plugin, which is also its `installs/` directory.
    pub asdf: &'static str,
    /// The mise names a config may use; the first is its `installs/` directory.
    pub mise: &'static [&'static str],
    /// Whether volta manages it.
    pub volta: bool,
}

pub(super) const NODE: Tool = Tool { asdf: "nodejs", mise: &["node", "nodejs"], volta: true };
pub(super) const PYTHON: Tool = Tool { asdf: "python", mise: &["python"], volta: false };
pub(super) const GO: Tool = Tool { asdf: "golang", mise: &["go", "golang"], volta: false };
pub(super) const RUBY: Tool = Tool { asdf: "ruby", mise: &["ruby"], volta: false };

fn join(elems: &[&str]) -> String {
    gopath::join(elems)
}

/// Marks active the install a shim or multishell `active` path selects. Rows already active stay
/// so; when the selection cannot be read, nothing more is marked.
pub(super) fn mark_selected(r: &Resolved<'_>, tool: &Tool, active: &str, out: &mut [RuntimeInstall]) {
    if active.is_empty() {
        return;
    }
    let home = r.home.as_str();
    let mut mark = |source: &str, dir: String| {
        for i in out.iter_mut().filter(|i| i.source == source && under(&i.path, &dir)) {
            i.active = true;
        }
    };
    if under(active, &join(&[home, ".asdf", "shims"])) {
        if let Some(v) = asdf_selected(r, tool) {
            mark("asdf", join(&[home, ".asdf", "installs", tool.asdf, &v]));
        }
    } else if under(active, &join(&[home, ".local", "share", "mise", "shims"])) {
        if let Some(v) = mise_selected(r, tool) {
            mark("mise", join(&[home, ".local", "share", "mise", "installs", tool.mise[0], &v]));
        }
    } else if tool.volta && under(active, &join(&[home, ".volta", "bin"])) {
        if let Some(v) = volta_selected(r) {
            mark("volta", join(&[home, ".volta", "tools", "image", "node", &v]));
        }
    } else if active.contains("/fnm_multishells/") || super::runtime::manager_roots(home).iter().any(|root| under(active, root)) {
        // A link into the selected version (fnm's multishell dirs): compare the real binaries.
        let target = resolve_links(r.fs, active);
        for i in out.iter_mut().filter(|i| resolve_links(r.fs, &i.path) == target) {
            i.active = true;
        }
    }
}

/// The working directory and its parents, nearest first, stopping at home (or `/` outside it).
fn search_dirs(r: &Resolved<'_>) -> Vec<String> {
    let mut dirs = Vec::new();
    let mut dir = r.getenv("PWD");
    if !dir.starts_with('/') {
        return dirs;
    }
    loop {
        dirs.push(dir.clone());
        if dir == r.home || dir == "/" {
            return dirs;
        }
        dir = gopath::dir(&dir);
    }
}

fn read(r: &Resolved<'_>, path: &str) -> Option<String> {
    r.fs.read(Path::new(path)).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// A pinned version, or `None` for the managers' non-install selections.
fn pinned(v: String) -> Option<String> {
    (!v.is_empty() && v != "system").then_some(v)
}

/// asdf: `ASDF_<PLUGIN>_VERSION`, then the nearest `.tool-versions` naming the plugin, then
/// `~/.tool-versions`.
fn asdf_selected(r: &Resolved<'_>, tool: &Tool) -> Option<String> {
    let var = r.getenv(&format!("ASDF_{}_VERSION", tool.asdf.to_uppercase()));
    if !var.is_empty() {
        return pinned(var);
    }
    let mut dirs = search_dirs(r);
    dirs.push(r.home.clone());
    dirs.iter().find_map(|d| read(r, &join(&[d, ".tool-versions"])).and_then(|s| tool_versions(&s, &[tool.asdf]))).and_then(pinned)
}

/// mise: `MISE_<TOOL>_VERSION`, then the nearest config naming the tool, then the global config.
fn mise_selected(r: &Resolved<'_>, tool: &Tool) -> Option<String> {
    let var = r.getenv(&format!("MISE_{}_VERSION", tool.mise[0].to_uppercase()));
    if !var.is_empty() {
        return pinned(var);
    }
    let mut dirs = search_dirs(r);
    dirs.push(r.home.clone());
    let local = dirs.iter().find_map(|d| {
        ["mise.local.toml", ".mise.local.toml", "mise.toml", ".mise.toml"]
            .iter()
            .find_map(|f| read(r, &join(&[d, f])).and_then(|s| mise_toml(&s, tool.mise)))
            .or_else(|| read(r, &join(&[d, ".tool-versions"])).and_then(|s| tool_versions(&s, tool.mise)))
    });
    let config = match r.getenv("XDG_CONFIG_HOME") {
        x if x.starts_with('/') => x,
        _ => join(&[&r.home, ".config"]),
    };
    local.or_else(|| read(r, &join(&[&config, "mise", "config.toml"])).and_then(|s| mise_toml(&s, tool.mise))).and_then(pinned)
}

/// volta: the nearest `package.json`'s `volta.node` pin, else the default platform's node.
fn volta_selected(r: &Resolved<'_>) -> Option<String> {
    if let Some(pkg) = search_dirs(r).iter().find_map(|d| read(r, &join(&[d, "package.json"]))) {
        let v: serde_json::Value = serde_json::from_str(&pkg).ok()?;
        if let Some(node) = v.pointer("/volta/node").and_then(|n| n.as_str()) {
            return pinned(node.to_string());
        }
    }
    let platform = read(r, &join(&[&r.home, ".volta", "tools", "user", "platform.json"]))?;
    let v: serde_json::Value = serde_json::from_str(&platform).ok()?;
    pinned(v.pointer("/node/runtime")?.as_str()?.to_string())
}

/// The first version a `.tool-versions` file lists for any of `names`.
pub(super) fn tool_versions(data: &str, names: &[&str]) -> Option<String> {
    data.lines().find_map(|line| {
        let mut f = line.split('#').next().unwrap_or_default().split_whitespace();
        let name = f.next()?;
        if names.contains(&name) { f.next().map(str::to_string) } else { None }
    })
}

/// The version a `mise.toml` `[tools]` table gives any of `names`: `node = "20"`, the first of
/// `node = ["20", "18"]`, `node = { version = "20" }`, or `version` under `[tools.node]`.
pub(super) fn mise_toml(data: &str, names: &[&str]) -> Option<String> {
    let mut table = String::new();
    for line in data.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            table = line.trim_matches(|c| c == '[' || c == ']').trim().to_string();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        let key = key.trim().trim_matches(|c| c == '"' || c == '\'');
        let value = value.trim();
        let hit = match table.strip_prefix("tools.") {
            Some(t) => key == "version" && names.contains(&t.trim_matches(|c| c == '"' || c == '\'')),
            None => table == "tools" && names.contains(&key),
        };
        if !hit {
            continue;
        }
        let value = match value.strip_prefix('{') {
            Some(inline) => inline.split_once("version")?.1.split_once('=')?.1,
            None => value,
        };
        return first_quoted(value);
    }
    None
}

/// The contents of the first quoted string in `s`.
fn first_quoted(s: &str) -> Option<String> {
    let start = s.find(['"', '\''])?;
    let quote = s[start..].chars().next()?;
    let rest = &s[start + 1..];
    rest.find(quote).map(|end| rest[..end].to_string())
}

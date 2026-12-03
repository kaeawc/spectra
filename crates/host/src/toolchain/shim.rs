//! The manager install a version-manager `PATH` hit selects (#1039): `which` names a shim or a
//! multishell link, not the install's own bin dir. Filesystem state only; no manager is run.

use std::path::Path;

use spectra_base::fs::FileType;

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
    } else if active.contains("/fnm_multishells/") {
        // A link into the selected version: compare the real binaries, and mark one row.
        let target = resolve_links(r.fs, active);
        let hits: Vec<usize> = (0..out.len()).filter(|&i| resolve_links(r.fs, &out[i].path) == target).collect();
        if let Some(&i) = hits.iter().find(|&&i| names_exact_version(&out[i].path)).or(hits.first()) {
            out[i].active = true;
        }
    }
}

/// Whether the install-version directory (the component under `node-versions`) is a full version
/// (`20.11.0`, `v20.11.0`), not an alias such as `20` or `latest`. Other path components, such as a
/// home directory named like a version, do not count.
pub(super) fn names_exact_version(path: &str) -> bool {
    let mut comps = path.split('/');
    comps.find(|c| *c == "node-versions");
    comps.next().is_some_and(|c| {
        let parts: Vec<&str> = c.strip_prefix('v').unwrap_or(c).split('.').collect();
        parts.len() >= 3 && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    })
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

/// mise: `MISE_<TOOL>_VERSION`, then the nearest directory whose config names the tool (its files
/// in mise's precedence order), then the global config.
fn mise_selected(r: &Resolved<'_>, tool: &Tool) -> Option<String> {
    let var = r.getenv(&format!("MISE_{}_VERSION", tool.mise[0].to_uppercase()));
    if !var.is_empty() {
        return pinned(var);
    }
    let envs: Vec<String> = r.getenv("MISE_ENV").split(',').map(str::trim).filter(|e| !e.is_empty()).rev().map(str::to_string).collect();
    let mut dirs = search_dirs(r);
    dirs.push(r.home.clone());
    let local = dirs.iter().find_map(|d| {
        mise_files(r, d, &envs)
            .iter()
            .find_map(|f| read(r, f).and_then(|s| mise_toml(&s, tool.mise)))
            .or_else(|| read(r, &join(&[d, ".tool-versions"])).and_then(|s| tool_versions(&s, tool.mise).map(Some)))
    });
    let config = match r.getenv("XDG_CONFIG_HOME") {
        x if x.starts_with('/') => x,
        _ => join(&[&r.home, ".config"]),
    };
    local.or_else(|| read(r, &join(&[&config, "mise", "config.toml"])).and_then(|s| mise_toml(&s, tool.mise))).flatten().and_then(pinned)
}

/// The TOML config files mise reads in `dir`, highest precedence first: environment-local, local,
/// environment, then shared files (`envs` is `MISE_ENV`, last listed first).
fn mise_files(r: &Resolved<'_>, dir: &str, envs: &[String]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for env in envs {
        names.extend([format!(".mise.{env}.local.toml"), format!("mise.{env}.local.toml")]);
    }
    for f in [
        ".mise.local.toml",
        "mise.local.toml",
        "mise/config.local.toml",
        ".mise/config.local.toml",
        ".config/mise.local.toml",
        ".config/mise/config.local.toml",
    ] {
        names.push(f.to_string());
    }
    for env in envs {
        names.extend([format!(".mise.{env}.toml"), format!("mise.{env}.toml")]);
    }
    let mut files: Vec<String> = names.iter().map(|n| join(&[dir, n])).collect();
    files.extend([".mise.toml", "mise.toml", "mise/config.toml"].map(|n| join(&[dir, n])));
    files.extend(conf_d(r, &join(&[dir, "mise", "conf.d"])));
    files.push(join(&[dir, ".mise", "config.toml"]));
    files.extend(conf_d(r, &join(&[dir, ".mise", "conf.d"])));
    files.extend([".config/mise.toml", ".config/mise/mise.toml", ".config/mise/config.toml"].map(|n| join(&[dir, n])));
    files.extend(conf_d(r, &join(&[dir, ".config", "mise", "conf.d"])));
    files
}

/// A `conf.d` directory's fragments, highest precedence first: they load alphabetically, folder
/// fragments (`*/mise.toml`) after single files, and a later file overrides an earlier one.
fn conf_d(r: &Resolved<'_>, dir: &str) -> Vec<String> {
    let Ok(mut entries) = r.fs.read_dir(Path::new(dir)) else { return Vec::new() };
    entries.sort_by(|a, b| b.name.cmp(&a.name));
    let folders =
        entries.iter().filter(|e| matches!(e.file_type, FileType::Dir | FileType::Symlink)).map(|e| join(&[dir, &e.name, "mise.toml"]));
    let files = entries.iter().filter(|e| e.file_type != FileType::Dir && e.name.ends_with(".toml")).map(|e| join(&[dir, &e.name]));
    folders.chain(files).collect()
}

/// volta: the nearest `package.json`'s `volta.node` pin, following `volta.extends`, else the
/// default platform's node. An `extends` that cannot be followed selects nothing.
fn volta_selected(r: &Resolved<'_>) -> Option<String> {
    // A directory directly under `node_modules` holds a dependency, not a project.
    let project = search_dirs(r)
        .iter()
        .filter(|d| !gopath::dir(d).ends_with("/node_modules"))
        .map(|d| join(&[d, "package.json"]))
        .find(|p| read(r, p).is_some());
    if let Some(mut path) = project {
        let mut seen: Vec<String> = Vec::new();
        loop {
            let v: serde_json::Value = serde_json::from_str(&read(r, &path)?).ok()?;
            if let Some(node) = v.pointer("/volta/node").and_then(|n| n.as_str()) {
                return pinned(node.to_string());
            }
            let Some(ext) = v.pointer("/volta/extends") else { break };
            seen.push(path.clone());
            let ext = ext.as_str()?;
            path = if ext.starts_with('/') { join(&[ext]) } else { join(&[&gopath::dir(&path), ext]) };
            if seen.contains(&path) || seen.len() > VOLTA_EXTENDS_HOPS {
                return None;
            }
        }
    }
    let platform = read(r, &join(&[&r.home, ".volta", "tools", "user", "platform.json"]))?;
    let v: serde_json::Value = serde_json::from_str(&platform).ok()?;
    pinned(v.pointer("/node/runtime")?.as_str()?.to_string())
}

/// How many `volta.extends` links are followed before giving up.
const VOLTA_EXTENDS_HOPS: usize = 4;

/// The first version a `.tool-versions` file lists for any of `names`.
pub(super) fn tool_versions(data: &str, names: &[&str]) -> Option<String> {
    data.lines().find_map(|line| {
        let mut f = line.split('#').next().unwrap_or_default().split_whitespace();
        let name = f.next()?;
        if names.contains(&name) { f.next().map(str::to_string) } else { None }
    })
}

/// The version a `mise.toml` `[tools]` table gives any of `names`: `node = "20"`, the first of
/// `node = ["20", "18"]` (on one line or several), `node = { version = "20" }`, or `version` under
/// `[tools.node]`. `None` when the file does not name the tool; `Some(None)` when it does but the
/// value cannot be read, so the file still decides and nothing is guessed.
pub(super) fn mise_toml(data: &str, names: &[&str]) -> Option<Option<String>> {
    let mut table = String::new();
    let mut lines = data.lines();
    while let Some(line) = lines.next() {
        let line = line.trim();
        if line.starts_with('[') {
            let header = line.split('#').next().unwrap_or_default().trim();
            table = header.trim_matches(|c| c == '[' || c == ']').trim().to_string();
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
            Some(inline) => inline.split_once("version").and_then(|(_, v)| v.split_once('=')).map_or("", |(_, v)| v),
            None => value,
        };
        let value = strip_comment(value);
        if let Some(v) = first_quoted(value) {
            return Some(Some(v));
        }
        if !value.starts_with('[') || value.contains(']') {
            return Some(None);
        }
        // A multi-line array: its first quoted item.
        for next in lines.by_ref() {
            let next = strip_comment(next);
            if let Some(v) = first_quoted(next) {
                return Some(Some(v));
            }
            if next.contains(']') {
                break;
            }
        }
        return Some(None);
    }
    None
}
/// `s` up to a `#` that is not inside a quoted string.
fn strip_comment(s: &str) -> &str {
    let mut quote = None;
    for (i, c) in s.char_indices() {
        match (quote, c) {
            (None, '"' | '\'') => quote = Some(c),
            (Some(q), c) if c == q => quote = None,
            (None, '#') => return &s[..i],
            _ => {}
        }
    }
    s
}

/// The contents of the first quoted string in `s`.
fn first_quoted(s: &str) -> Option<String> {
    let start = s.find(['"', '\''])?;
    let quote = s[start..].chars().next()?;
    let rest = &s[start + 1..];
    rest.find(quote).map(|end| rest[..end].to_string())
}

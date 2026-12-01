//! Homebrew formulae, casks and taps (Go's `brew.go`), from `brew` through the runner.

use serde::Deserialize;

use super::{BrewCask, BrewFormula, BrewInventory, BrewTap, Resolved, lines};

/// Go's `discoverBrew`: each of the three `brew` queries that answers fills its part.
pub(super) fn discover(r: &Resolved<'_>) -> BrewInventory {
    let mut inv = BrewInventory::default();
    if let Some(out) = r.run("brew", &["info", "--json=v2", "--installed"]) {
        inv.formulae = parse_brew_formulae(&out);
    }
    if let Some(out) = r.run("brew", &["list", "--cask", "--versions"]) {
        inv.casks = parse_brew_casks(&out);
    }
    if let Some(out) = r.run("brew", &["tap"]) {
        inv.taps = lines(&out).into_iter().map(|name| BrewTap { name }).collect();
    }
    inv
}

/// The part of `brew info --json=v2 --installed` read (Go's `brewInfoV2`).
#[derive(Deserialize, Default)]
#[serde(default)]
struct InfoV2 {
    formulae: Option<Vec<Formula>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Formula {
    name: Option<String>,
    full_name: Option<String>,
    tap: Option<String>,
    deprecated: Option<bool>,
    installed: Option<Vec<Installed>>,
    pinned: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Installed {
    version: Option<String>,
}

/// Go's `parseBrewFormulae`: a formula from a tap other than homebrew/core (or with a
/// `user/tap/formula` full name) is "tap", else "core"; unparseable JSON is no formulae.
pub fn parse_brew_formulae(data: &[u8]) -> Vec<BrewFormula> {
    let Ok(info) = serde_json::from_slice::<InfoV2>(data) else { return Vec::new() };
    info.formulae
        .unwrap_or_default()
        .into_iter()
        .map(|f| {
            let tap = f.tap.unwrap_or_default();
            let full = f.full_name.unwrap_or_default();
            let via = if (!tap.is_empty() && tap != "homebrew/core") || full.matches('/').count() >= 2 { "tap" } else { "core" };
            let version = f.installed.unwrap_or_default().into_iter().next().and_then(|i| i.version).unwrap_or_default();
            BrewFormula {
                name: f.name.unwrap_or_default(),
                version,
                installed_via: via.to_string(),
                deprecated: f.deprecated.unwrap_or_default(),
                pinned: f.pinned.unwrap_or_default(),
            }
        })
        .collect()
}

/// Go's `parseBrewCasks`: `brew list --cask --versions`, one `<name> <version>` per line.
pub fn parse_brew_casks(data: &[u8]) -> Vec<BrewCask> {
    lines(data)
        .iter()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let name = parts.next()?.to_string();
            Some(BrewCask { name, version: parts.next().unwrap_or_default().to_string() })
        })
        .collect()
}

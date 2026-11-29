//! App profiles from YAML files (Go's `profile_yaml.go`).

use std::path::Path;

use spectra_base::fs::Fs;

use super::profile::{AppProfile, builtin_profiles};
use super::types::{RuleError, read_error};
use super::yaml::top_level_list;
use super::yamlnode::{self, Node, duplicate_keys, unmarshal_errors};

const PROFILE_FIELDS: [&str; 6] = ["id", "name", "main_class_contains", "java_home_contains", "vm_args_has", "tags"];

/// Go's `LoadProfilesFromYAML`: every file's profiles in input order.
pub fn load_profiles_from_yaml(fs: &dyn Fs, paths: &[String]) -> Result<Vec<AppProfile>, RuleError> {
    let mut out = Vec::new();
    for path in paths {
        for spec in load_profile_specs(fs, path)? {
            out.push(compile_profile(spec, path)?);
        }
    }
    Ok(out)
}

fn load_profile_specs(fs: &dyn Fs, path: &str) -> Result<Vec<AppProfile>, RuleError> {
    let data = fs.read(Path::new(path)).map_err(|e| read_error(path, &e))?;
    let text = String::from_utf8_lossy(&data);
    let root = yamlnode::parse(&text).map_err(|e| RuleError::other(format!("{path}: parse YAML: {e}")))?;
    let Some(root) = root else { return Ok(Vec::new()) };
    let list = top_level_list(&root, "profiles", "profile").map_err(|e| RuleError::other(format!("{path}:{}: {e}", root.line)))?;
    let mut specs = Vec::new();
    for child in list {
        if !child.is_map() {
            return Err(RuleError::other(format!("{path}:{}: profile must be a mapping", child.line)));
        }
        for (k, _) in child.pairs() {
            let key = k.scalar().unwrap_or("");
            if !PROFILE_FIELDS.contains(&key) {
                return Err(RuleError::other(format!("{path}:{}: unknown profile field {}", child.line, super::gofmt::quote(key))));
            }
        }
        specs.push(decode_profile(child).map_err(|e| RuleError::other(format!("{path}:{}: {e}", child.line)))?);
    }
    Ok(specs)
}

fn decode_profile(node: &Node) -> Result<AppProfile, String> {
    let mut p = AppProfile::default();
    let mut errs = Vec::new();
    let dups = duplicate_keys(node);
    if !dups.is_empty() {
        return Err(unmarshal_errors(&dups));
    }
    for (k, v) in node.pairs() {
        let key = k.scalar().unwrap_or("");
        match key {
            "id" => p.id = v.decode_string(&mut errs),
            "name" => p.name = v.decode_string(&mut errs),
            "main_class_contains" => p.main_class_contains = v.decode_string(&mut errs),
            "java_home_contains" => p.java_home_contains = v.decode_string(&mut errs),
            "vm_args_has" => p.vm_args_has = v.decode_strings(&mut errs),
            "tags" => p.tags = v.decode_strings(&mut errs),
            _ => {}
        }
    }
    if errs.is_empty() { Ok(p) } else { Err(unmarshal_errors(&errs)) }
}

fn compile_profile(spec: AppProfile, source: &str) -> Result<AppProfile, RuleError> {
    if spec.id.trim().is_empty() {
        return Err(RuleError::other(format!("{source}: profile is missing id")));
    }
    if spec.main_class_contains.is_empty() && spec.java_home_contains.is_empty() && spec.vm_args_has.is_empty() {
        return Err(RuleError::other(format!("{source}: profile {} has no matchers (would never match)", super::gofmt::quote(&spec.id))));
    }
    Ok(spec)
}

/// Go's `MergeProfiles`: an extension profile with a base ID replaces it in place; new ones are
/// appended.
pub fn merge_profiles(base: Vec<AppProfile>, extension: Vec<AppProfile>) -> Vec<AppProfile> {
    let mut out = base;
    for p in extension {
        match out.iter().position(|b| b.id == p.id) {
            Some(i) => out[i] = p,
            None => out.push(p),
        }
    }
    out
}

/// Go's `ResolveProfileCatalog`: the built-ins merged with the profiles in `paths`.
pub fn resolve_profile_catalog(fs: &dyn Fs, paths: &[String]) -> Result<Vec<AppProfile>, RuleError> {
    if paths.is_empty() {
        return Ok(builtin_profiles());
    }
    Ok(merge_profiles(builtin_profiles(), load_profiles_from_yaml(fs, paths)?))
}

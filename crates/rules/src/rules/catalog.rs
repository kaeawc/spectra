//! The built-in V1 catalog and catalog sources (Go's `catalog.go` and `catalog_source.go`).

use std::sync::Arc;

use spectra_base::clock::{Clock, SystemClock};
use spectra_base::fs::{Fs, OsFs};

use super::types::{Rule, RuleError, Severity};
use super::{apps, backup, build_daemon, electron_eol, fd_pressure, jvm_rules, memstate, network, storage, toolchain_rules, yaml};

/// The seams the built-in rules read through: project files and login-item plists (`fs`), the
/// user's home for `~/.gradle` when a daemon reports no `user.home` (`home`), and the time for the
/// rules that age staged updates (`clock`).
#[derive(Clone)]
pub struct Seams {
    pub fs: Arc<dyn Fs>,
    pub home: String,
    pub clock: Arc<dyn Clock>,
}

impl Seams {
    /// The real filesystem and clock, with `home` as the user's home directory (Go's
    /// `os.UserHomeDir`; "" when unknown).
    pub fn os(home: &str) -> Seams {
        Seams { fs: Arc::new(OsFs), home: home.to_string(), clock: Arc::new(SystemClock) }
    }
}

impl std::fmt::Debug for Seams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Seams").field("home", &self.home).finish_non_exhaustive()
    }
}

/// Go's `V1Catalog`: every built-in rule, ordered by severity within each category.
pub fn builtins(seams: &Seams) -> Vec<Rule> {
    vec![
        jvm_rules::jvm_eol_version(),
        jvm_rules::jvm_heap_vs_system_ram(),
        memstate::memory_compressor_excess(),
        memstate::memory_swap_excess(),
        memstate::memory_sustained_pressure(),
        storage::storage_staged_major_update(seams.clock.clone()),
        storage::storage_data_volume_near_full(),
        storage::storage_system_volume_near_full(),
        storage::spotlight_large_resident_indexer(),
        backup::backup_destinationless_scheduler_leak(),
        storage::updates_stale_major_prepared(seams.clock.clone()),
        jvm_rules::jvm_gc_pressure(),
        jvm_rules::jvm_gc_log_pressure(),
        jvm_rules::jvm_metaspace_pressure(),
        jvm_rules::jvm_oom_dump_disabled(),
        jvm_rules::jvm_gc_logging_disabled(),
        jvm_rules::jvm_rss_exceeds_heap(),
        jvm_rules::jvm_native_memory_growth(),
        jvm_rules::jvm_gc_algorithm(),
        jvm_rules::jvm_oom_detected(),
        jvm_rules::jvm_heap_dump_found(),
        jvm_rules::jvm_deadlock(),
        build_daemon::build_daemon_jdk_gone(),
        build_daemon::build_daemon_jdk_mismatch(seams.fs.clone(), &seams.home),
        toolchain_rules::jdk_major_version_drift(),
        toolchain_rules::java_home_mismatch(),
        storage::storage_footprint(),
        apps::app_no_hardened_runtime(),
        apps::app_unsigned(),
        apps::app_debuggable_posture(),
        electron_eol::electron_chromium_eol(),
        apps::login_item_dangling(seams.fs.clone()),
        toolchain_rules::brew_deprecated_formula(),
        toolchain_rules::brew_stale_pinned(),
        toolchain_rules::path_shadows_active_runtime(),
        apps::permission_mismatch(),
        apps::sparse_file_inflation(),
        apps::gatekeeper_rejected(),
        apps::app_many_trackers(),
        fd_pressure::fd_pressure(),
        apps::process_memory_hog(),
        network::network_proxy_configured(),
        network::network_hosts_override(),
    ]
}

/// Loads rules from one source (Go's `CatalogSource`).
pub trait CatalogSource {
    fn name(&self) -> &str;
    fn load_rules(&self) -> Result<Vec<Rule>, RuleError>;
}

/// The compiled V1 catalog (Go's `BuiltinCatalogSource`).
#[derive(Clone, Debug)]
pub struct BuiltinCatalogSource {
    pub seams: Seams,
}

impl CatalogSource for BuiltinCatalogSource {
    fn name(&self) -> &str {
        "built-in"
    }

    fn load_rules(&self) -> Result<Vec<Rule>, RuleError> {
        Ok(builtins(&self.seams))
    }
}

/// CEL/YAML rules from local files (Go's `YAMLFileCatalogSource`).
#[derive(Clone)]
pub struct YamlFileCatalogSource {
    pub fs: Arc<dyn Fs>,
    pub paths: Vec<String>,
}

impl CatalogSource for YamlFileCatalogSource {
    fn name(&self) -> &str {
        "yaml-files"
    }

    fn load_rules(&self) -> Result<Vec<Rule>, RuleError> {
        if self.paths.is_empty() {
            return Ok(Vec::new());
        }
        yaml::load_files(self.fs.as_ref(), &self.paths)
    }
}

/// Go's `LoadCatalog`: sources in order, refusing a rule ID that two sources define.
pub fn load_catalog(sources: &[&dyn CatalogSource]) -> Result<Vec<Rule>, RuleError> {
    let mut catalog: Vec<Rule> = Vec::new();
    for source in sources {
        let rules = source.load_rules()?;
        if catalog.is_empty() {
            catalog = rules;
            continue;
        }
        catalog = merge_catalogs(catalog, rules)?;
    }
    Ok(catalog)
}

/// Go's `MergeCatalogs`: `extension` appended to `base`, refusing duplicate IDs.
pub fn merge_catalogs(base: Vec<Rule>, extension: Vec<Rule>) -> Result<Vec<Rule>, RuleError> {
    let mut seen: std::collections::HashMap<String, String> =
        base.iter().map(|r| (r.id.clone(), if r.source.is_empty() { "built-in".to_string() } else { r.source.clone() })).collect();
    let mut out = base;
    for rule in extension {
        if let Some(prev) = seen.get(&rule.id) {
            return Err(RuleError::diag(&rule.source, 0, &rule.id, format!("duplicate rule ID, already defined in {prev}")));
        }
        seen.insert(rule.id.clone(), rule.source.clone());
        out.push(rule);
    }
    Ok(out)
}

/// A printable view of one catalog rule (Go's `CatalogSummary`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct CatalogSummary {
    pub id: String,
    pub severity: Severity,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub source: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub message: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub fix: String,
}

/// Go's `SummarizeCatalog`: sorted by ID, then source.
pub fn summarize_catalog(catalog: &[Rule]) -> Vec<CatalogSummary> {
    let mut out: Vec<CatalogSummary> = catalog
        .iter()
        .map(|r| CatalogSummary {
            id: r.id.clone(),
            severity: r.severity,
            source: if r.source.is_empty() { "built-in".to_string() } else { r.source.clone() },
            message: r.message.clone(),
            fix: r.fix.clone(),
        })
        .collect();
    out.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.source.cmp(&b.source)));
    out
}

/// Go's `SplitRulePaths`: comma-separated paths, each glob that matches replaced by its matches.
/// `glob` expands one pattern (Go's `filepath.Glob`), returning its matches sorted.
pub fn split_rule_paths(raw: &str, glob: &dyn Fn(&str) -> Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let matches = glob(part);
        if matches.is_empty() {
            out.push(part.to_string());
        } else {
            out.extend(matches);
        }
    }
    out
}

/// Go's `appDisplayName`: the bundle name without `.app`.
pub(crate) fn app_display_name(app_path: &str) -> String {
    let base = spectra_host::pressure::gopath::base(app_path);
    base.strip_suffix(".app").map(str::to_string).unwrap_or(base)
}

/// Go's `parseMajor`: the Java major version of `1.8.0_362` (8) or `21.0.6` (21).
pub(crate) fn parse_major(v: &str) -> i64 {
    if let Some(rest) = v.strip_prefix("1.") {
        return super::jvm_facts::atoi(rest.split('.').next().unwrap_or(""));
    }
    super::jvm_facts::atoi(v.split('.').next().unwrap_or(""))
}

/// Go's `parseXmxMB`: the first usable `-Xmx` in MiB; 0 when absent.
pub(crate) fn parse_xmx_mb(vm_args: &str) -> i64 {
    for part in vm_args.split_whitespace() {
        let Some(raw) = part.strip_prefix("-Xmx") else { continue };
        let Some(&suffix) = raw.as_bytes().last() else { continue };
        let digits = if (b'A'..=b'z').contains(&suffix) { &raw[..raw.len() - 1] } else { raw };
        let n = super::jvm_facts::atoi(digits);
        if n == 0 {
            continue;
        }
        return match suffix {
            b'g' | b'G' => n.wrapping_mul(1024),
            b'm' | b'M' => n,
            b'k' | b'K' => n / 1024,
            _ => n / (1024 * 1024),
        };
    }
    0
}

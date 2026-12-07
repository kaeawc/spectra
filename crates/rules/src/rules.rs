//! The recommendations engine (Go's `internal/rules`).
//!
//! Rules are built-in Rust functions ([`builtins`]) or CEL/YAML rule files ([`load_files`]). Both
//! compile to [`Rule`] values, so [`evaluate`] has one evaluation path. Callers outside this crate
//! (issues, playbook, whatswrong, the CLI) use:
//!
//! - [`builtins`] with [`Seams`]: the 42-rule V1 catalog.
//! - [`load_files`] / [`load_catalog`]: YAML rule files, merged after the built-ins with duplicate
//!   IDs refused.
//! - [`load_overrides`] / [`apply_overrides`]: `spectra.yml` disables and severity changes.
//! - [`evaluate`] or [`Engine`]: findings, sorted by severity, rule ID and subject.

mod apps;
mod backup;
mod build_daemon;
mod catalog;
mod cel_check;
mod cel_env;
mod data;
mod electron_eol;
mod engine;
mod fd_pressure;
mod gofmt;
mod history;
mod intel;
mod jvm_facts;
mod jvm_rules;
mod memstate;
mod network;
mod nmt_growth;
mod overrides;
mod predicates;
mod printf;
mod profile;
mod profile_yaml;
mod projection;
mod storage;
mod template;
mod toolchain_rules;
mod types;
mod yaml;
mod yamlnode;

#[cfg(test)]
mod tests;

pub use catalog::{
    BuiltinCatalogSource, CatalogSource, CatalogSummary, Seams, YamlFileCatalogSource, builtins, load_catalog, merge_catalogs,
    split_rule_paths, summarize_catalog,
};
pub use cel_env::compare_version_strings;
pub use data::Data;
pub use engine::{Engine, evaluate};
pub use history::{has_fd_trend_for, has_trend_for, rising_fds_for, rising_old_gen_for};
pub use intel::{contacts_at_least, tracker_facts};
pub use jvm_facts::{VmArgsFacts, facts_for, parse_vm_args};
pub use nmt_growth::NmtGrowthConfig;
pub use overrides::{Overrides, apply_overrides, load_overrides, override_warnings, parse_overrides};
pub use predicates::{
    compressed_class_ceiling_pct, full_gc_burst, metaspace_ceiling_pct, old_gen_high, old_gen_used_pct, tight_heap_by_design,
    tight_metaspace_by_design,
};
pub use profile::{AppProfile, builtin_profiles, has_tag, match_profile};
pub use profile_yaml::{load_profiles_from_yaml, merge_profiles, resolve_profile_catalog};
pub use projection::snapshot_activation;
pub use types::{Finding, Rule, RuleDiagnostic, RuleError, Severity};
pub use yaml::{YamlRuleSpec, compile_yaml_rule, load_files, load_yaml_rule_specs};

/// Profile tags (Go's `Tag*` constants).
pub mod tags {
    pub const TIGHT_HEAP_EXPECTED: &str = "tight_heap_expected";
    pub const LARGE_HEAP_EXPECTED: &str = "large_heap_expected";
    pub const LAUNCHER: &str = "launcher";
    pub const BUILD_TOOL_DAEMON: &str = "build_tool_daemon";
    pub const IDE: &str = "ide";
}

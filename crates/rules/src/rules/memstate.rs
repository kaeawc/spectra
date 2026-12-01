//! Host memory rules (Go's `memstate_facts.go`).

use spectra_store::snapshot::Snapshot;

use super::gofmt::fixed;
use super::jvm_rules::finding;
use super::types::{Finding, Rule, Severity};

/// The rule-facing projection of host memory state (Go's `MemoryFacts`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MemoryFacts {
    pub compressor_occupied_fraction: f64,
    pub swap_used_fraction: f64,
    pub pressure_level: String,
    pub uptime_hours: f64,
}

/// Go's `MemoryFactsFor`.
pub fn memory_facts_for(s: &Snapshot) -> MemoryFacts {
    let m = &s.host.memory;
    let physical = m.physical_bytes as f64;
    let mut f = MemoryFacts::default();
    if physical > 0.0 {
        f.compressor_occupied_fraction = m.compressor_occupied as f64 / physical;
        f.swap_used_fraction = m.swap.used_bytes as f64 / physical;
    }
    f.pressure_level = m.pressure_level.as_str().to_string();
    f.uptime_hours = s.host.uptime_seconds as f64 / 3600.0;
    f
}

pub(crate) fn memory_compressor_excess() -> Rule {
    Rule::new("memory.compressor_excess", Severity::Medium, |s: &Snapshot| {
        let f = memory_facts_for(s);
        if f.compressor_occupied_fraction <= 0.25 || f.uptime_hours <= 24.0 {
            return Vec::new();
        }
        vec![finding(
            "memory.compressor_excess",
            Severity::Medium,
            "host memory".into(),
            format!(
                "VM compressor holds {}% of physical RAM after {}h uptime; likely a leaking subscriber.",
                fixed(f.compressor_occupied_fraction * 100.0, 0),
                fixed(f.uptime_hours, 0)
            ),
            "Run `spectra memory` and check long-lived daemons.".into(),
        )]
    })
    .with_meta("VM compressor holds >25% of physical RAM after 24h+ uptime.", "Run `spectra memory` and check long-lived daemons.")
}

pub(crate) fn memory_swap_excess() -> Rule {
    Rule::new("memory.swap_excess", Severity::Medium, |s: &Snapshot| {
        let f = memory_facts_for(s);
        if f.swap_used_fraction <= 0.10 {
            return Vec::new();
        }
        vec![finding(
            "memory.swap_excess",
            Severity::Medium,
            "host memory".into(),
            format!("Swap used is {}% of physical RAM; expect latency spikes.", fixed(f.swap_used_fraction * 100.0, 0)),
            "Run `spectra memory` and inspect top resident processes with `spectra process`.".into(),
        )]
    })
    .with_meta(
        "Swap used exceeds 10% of physical RAM.",
        "Run `spectra memory`; expect latency spikes until the leaking or memory-heavy process is stopped.",
    )
}

pub(crate) fn memory_sustained_pressure() -> Rule {
    Rule::new("memory.sustained_pressure", Severity::Medium, |s: &Snapshot| {
        let f = memory_facts_for(s);
        match f.pressure_level.as_str() {
            "Critical" => vec![pressure_finding(Severity::Medium, &f, "Critical memory pressure; user-visible stalls are likely.")],
            "Warning" if f.uptime_hours > 1.0 => {
                vec![pressure_finding(Severity::Info, &f, "Memory pressure has stayed at Warning past the first hour of uptime.")]
            }
            _ => Vec::new(),
        }
    })
    .with_meta(
        "Pressure is Warning for >1h uptime, or Critical at any uptime.",
        "Run `spectra memory` to inspect compressor, swap, and pressure details.",
    )
}

fn pressure_finding(severity: Severity, f: &MemoryFacts, message: &str) -> Finding {
    finding(
        "memory.sustained_pressure",
        severity,
        "host memory".into(),
        format!("{message} pressure={} uptime={}h.", f.pressure_level, fixed(f.uptime_hours, 1)),
        "Run `spectra memory` to inspect compressor, swap, and pressure details.".into(),
    )
}

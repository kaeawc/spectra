//! `jvm-native-memory-growth` (Go's `nmt_growth.go`): a committed NMT category growing steadily
//! across the sampled history.

use spectra_base::gojson::{GoDuration, GoTime};
use spectra_jvm::jvm::Info;
use spectra_store::snapshot::history::nmt_samples_for;
use spectra_store::snapshot::{JvmSample, Snapshot};
use spectra_store::snapshotquery::duration_string;

use super::gofmt::{fixed, quote};
use super::jvm_facts::facts_for;
use super::jvm_rules::finding;
use super::types::{Rule, Severity};

const NANOS_PER_MINUTE: i64 = 60_000_000_000;

/// Go's `NMTGrowthConfig`. Durations are nanoseconds.
#[derive(Clone, Debug, PartialEq)]
pub struct NmtGrowthConfig {
    /// Both must be met by the committed growth between the first and last sample.
    pub min_growth_kib: i64,
    pub min_growth_pct: f64,
    pub min_samples: usize,
    pub min_span_nanos: i64,
    /// The largest single-step decrease tolerated, as a fraction of the total growth.
    pub noise_fraction: f64,
    /// Process age before which warmup categories are ignored.
    pub settle_age_nanos: i64,
    /// Categories that grow legitimately while the JIT and class loader warm up.
    pub warmup_categories: Vec<String>,
}

impl Default for NmtGrowthConfig {
    /// Go's `DefaultNMTGrowthConfig`: >= 64 MiB and >= 25% over >= 4 samples spanning >= 15m.
    fn default() -> Self {
        NmtGrowthConfig {
            min_growth_kib: 64 * 1024,
            min_growth_pct: 25.0,
            min_samples: 4,
            min_span_nanos: 15 * NANOS_PER_MINUTE,
            noise_fraction: 0.10,
            settle_age_nanos: 30 * NANOS_PER_MINUTE,
            warmup_categories: vec!["Class".into(), "Code".into(), "Compiler".into()],
        }
    }
}

pub(crate) fn jvm_native_memory_growth() -> Rule {
    jvm_native_memory_growth_with(NmtGrowthConfig::default())
}

/// Go's `ruleJVMNativeMemoryGrowthWith`.
pub(crate) fn jvm_native_memory_growth_with(cfg: NmtGrowthConfig) -> Rule {
    Rule::new("jvm-native-memory-growth", Severity::Medium, move |s: &Snapshot| {
        let mut out = Vec::new();
        for j in &s.jvms {
            if !facts_for(j).nmt_enabled {
                continue;
            }
            let samples = nmt_samples(&s.jvm_history, j.pid);
            for cat in category_names(&samples) {
                let Some(g) = eval_category(&samples, &cat, &cfg) else { continue };
                out.push(finding(
                    "jvm-native-memory-growth",
                    Severity::Medium,
                    format!("PID {} NMT {cat}", j.pid),
                    format!(
                        "{}: NMT category {} committed memory grew {} MiB ({} -> {} MiB, +{}%) over {} across {} samples without shrinking.",
                        jvm_label(j),
                        quote(&cat),
                        g.growth_kib / 1024,
                        g.first_kib / 1024,
                        g.last_kib / 1024,
                        fixed(g.pct, 0),
                        duration_string(GoDuration(round_minute(g.span_nanos))),
                        g.samples
                    ),
                    format!(
                        "Attribute the growth to call sites: run `spectra jvm nmt baseline {}`, let it grow further, then `spectra jvm nmt diff {}`.",
                        j.pid, j.pid
                    ),
                ));
            }
        }
        out
    })
}

/// Go's `Duration.Round(time.Minute)` for a non-negative duration: halves round up.
fn round_minute(d: i64) -> i64 {
    let r = d.rem_euclid(NANOS_PER_MINUTE);
    if r + r < NANOS_PER_MINUTE { d - r } else { d.saturating_add(NANOS_PER_MINUTE - r) }
}

fn nanos_between(a: &GoTime, b: &GoTime) -> i64 {
    let d = b.instant.as_nanosecond() - a.instant.as_nanosecond();
    i64::try_from(d).unwrap_or(if d < 0 { i64::MIN } else { i64::MAX })
}

/// Go's `nmtSamplesFor`: the pid's samples carrying NMT data, oldest first; none when the newest
/// sample has none.
fn nmt_samples(h: &[JvmSample], pid: i64) -> Vec<JvmSample> {
    let all = nmt_samples_for(h, pid);
    let Some(mut newest) = all.first() else { return Vec::new() };
    for sm in &all {
        if sm.at.instant > newest.at.instant {
            newest = sm;
        }
    }
    if newest.nmt_committed_kib.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<JvmSample> = all.iter().filter(|sm| !sm.nmt_committed_kib.is_empty()).cloned().collect();
    out.sort_by_key(|s| s.at.instant);
    out
}

/// The newest sample's categories, sorted, minus Java heap and the total.
fn category_names(samples: &[JvmSample]) -> Vec<String> {
    let Some(last) = samples.last() else { return Vec::new() };
    last.nmt_committed_kib.keys().filter(|name| !matches!(name.to_lowercase().as_str(), "java heap" | "total")).cloned().collect()
}

struct Growth {
    growth_kib: i64,
    first_kib: i64,
    last_kib: i64,
    pct: f64,
    span_nanos: i64,
    samples: usize,
}

fn eval_category(samples: &[JvmSample], cat: &str, cfg: &NmtGrowthConfig) -> Option<Growth> {
    let mut not_before: Option<jiff::Timestamp> = None;
    if cfg.warmup_categories.iter().any(|w| w.eq_ignore_ascii_case(cat) || w.to_lowercase() == cat.to_lowercase()) {
        let start = &samples.last()?.proc_start;
        if start.is_zero() {
            return None;
        }
        not_before = Some(start.instant.checked_add(jiff::SignedDuration::from_nanos(cfg.settle_age_nanos)).ok()?);
    }
    let pts: Vec<(GoTime, i64)> = samples
        .iter()
        .filter(|sm| not_before.is_none_or(|nb| sm.at.instant >= nb))
        .filter_map(|sm| sm.nmt_committed_kib.get(cat).map(|kib| (sm.at, *kib)))
        .collect();
    growth_over(&pts, cfg)
}

fn growth_over(pts: &[(GoTime, i64)], cfg: &NmtGrowthConfig) -> Option<Growth> {
    if pts.len() < cfg.min_samples {
        return None;
    }
    let (first, last) = (pts.first()?, pts.last()?);
    let span = nanos_between(&first.0, &last.0);
    let growth = last.1 - first.1;
    if span < cfg.min_span_nanos || growth < cfg.min_growth_kib {
        return None;
    }
    let pct = if first.1 > 0 { growth as f64 * 100.0 / first.1 as f64 } else { 100.0 };
    if pct < cfg.min_growth_pct {
        return None;
    }
    let tolerance = growth as f64 * cfg.noise_fraction;
    if pts.windows(2).any(|w| {
        let drop = w[0].1 - w[1].1;
        drop > 0 && drop as f64 > tolerance
    }) {
        return None;
    }
    Some(Growth { growth_kib: growth, first_kib: first.1, last_kib: last.1, pct, span_nanos: span, samples: pts.len() })
}

/// Go's `jvmLabel`: the message names the main class when known.
fn jvm_label(j: &Info) -> String {
    if j.main_class.is_empty() { format!("PID {}", j.pid) } else { format!("PID {} ({})", j.pid, j.main_class) }
}

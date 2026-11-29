//! Composable predicates over JVM facts (Go's `predicates.go`). Rules combine these instead of
//! re-implementing thresholds.

use spectra_jvm::jvm::Info;

use super::jvm_facts::VmArgsFacts;

/// Old-gen occupancy at or above which a finding is reported unless something explains it.
pub const OLD_GEN_HIGH_PCT: f64 = 90.0;
/// `-XX:MaxHeapFreeRatio` at or below this keeps the heap close to full by design.
pub const TIGHT_HEAP_MAX_FREE_RATIO: i64 = 20;
pub const FULL_GC_BURST_COUNT: i64 = 5;
pub const FULL_GC_BURST_SECONDS: f64 = 1.0;
/// Used class-metadata space, as a share of its configured ceiling, reported as pressure.
pub const METASPACE_NEAR_LIMIT_PCT: f64 = 90.0;

/// Go's `OldGenUsedPct`: 0 without GC stats.
pub fn old_gen_used_pct(j: &Info) -> f64 {
    match &j.gc {
        Some(gc) if gc.oc > 0.0 => gc.ou * 100.0 / gc.oc,
        _ => 0.0,
    }
}

/// Go's `OldGenHigh`.
pub fn old_gen_high(j: &Info) -> bool {
    old_gen_used_pct(j) >= OLD_GEN_HIGH_PCT
}

/// Go's `MetaspaceCeilingPct`: used metaspace as a percent of `-XX:MaxMetaspaceSize`; `None`
/// when the ceiling is unset or the counters are missing.
pub fn metaspace_ceiling_pct(j: &Info, f: &VmArgsFacts) -> Option<f64> {
    let gc = j.gc.as_ref()?;
    if f.max_metaspace_size_bytes <= 0 || gc.mu <= 0.0 {
        return None;
    }
    Some(gc.mu * 1024.0 * 100.0 / f.max_metaspace_size_bytes as f64)
}

/// Go's `CompressedClassCeilingPct`.
pub fn compressed_class_ceiling_pct(j: &Info, f: &VmArgsFacts) -> Option<f64> {
    let gc = j.gc.as_ref()?;
    if f.compressed_class_space_size_bytes <= 0 || gc.ccsu <= 0.0 {
        return None;
    }
    Some(gc.ccsu * 1024.0 * 100.0 / f.compressed_class_space_size_bytes as f64)
}

/// Go's `TightHeapByDesign`.
pub fn tight_heap_by_design(f: &VmArgsFacts) -> bool {
    f.max_heap_free_ratio > 0 && f.max_heap_free_ratio <= TIGHT_HEAP_MAX_FREE_RATIO
}

/// Go's `TightMetaspaceByDesign`.
pub fn tight_metaspace_by_design(f: &VmArgsFacts) -> bool {
    f.max_metaspace_free_ratio > 0 && f.max_metaspace_free_ratio <= TIGHT_HEAP_MAX_FREE_RATIO
}

/// Go's `FullGCBurst`: full GC count and time both over their thresholds.
pub fn full_gc_burst(j: &Info) -> bool {
    match &j.gc {
        Some(gc) => gc.fgc >= FULL_GC_BURST_COUNT && gc.fgct >= FULL_GC_BURST_SECONDS,
        None => false,
    }
}

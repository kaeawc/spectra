//! Trend predicates over the snapshot's sample history (Go's `history.go`).

use spectra_store::snapshot::history::{fd_samples_for, samples_for};
use spectra_store::snapshot::{FdSample, JvmSample};

/// Samples needed before any trend predicate has an opinion.
pub const MIN_TREND_SAMPLES: usize = 3;
/// Percentage points between the oldest and newest sample that count as a rising old gen.
pub const MIN_OLD_GEN_RISE_DELTA: f64 = 5.0;

/// Go's `RisingOldGenFor`: a coarse first/last comparison over at least three samples.
pub fn rising_old_gen_for(h: &[JvmSample], pid: i64) -> bool {
    let samples = samples_for(h, pid).unwrap_or_default();
    match (samples.first(), samples.last()) {
        (Some(first), Some(last)) if samples.len() >= MIN_TREND_SAMPLES => last.old_gen_pct - first.old_gen_pct >= MIN_OLD_GEN_RISE_DELTA,
        _ => false,
    }
}

/// Go's `HasTrendFor`.
pub fn has_trend_for(h: &[JvmSample], pid: i64) -> bool {
    samples_for(h, pid).is_some_and(|s| s.len() >= MIN_TREND_SAMPLES)
}

/// Go's `HasFDTrendFor`.
pub fn has_fd_trend_for(h: &[FdSample], pid: i64) -> bool {
    fd_samples_for(h, pid).is_some_and(|s| s.len() >= MIN_TREND_SAMPLES)
}

/// Go's `RisingFDsFor`: non-decreasing across the window and a net climb.
pub fn rising_fds_for(h: &[FdSample], pid: i64) -> bool {
    let samples = fd_samples_for(h, pid).unwrap_or_default();
    if samples.len() < MIN_TREND_SAMPLES {
        return false;
    }
    if samples.windows(2).any(|w| w[1].open_fds < w[0].open_fds) {
        return false;
    }
    samples[samples.len() - 1].open_fds > samples[0].open_fds
}

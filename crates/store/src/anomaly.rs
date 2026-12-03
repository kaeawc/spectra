//! A small rolling-baseline detector (Go's `internal/anomaly`). It builds an exponentially
//! weighted (EWMA) mean and variance for each series and flags the latest point when it sits more
//! than a z-score threshold from that baseline: a sudden jump or step change. A slow creep the
//! baseline follows is not flagged.

use serde::{Deserialize, Serialize};
use spectra_base::gojson::GoTime;

/// One observation in a series (Go's `Point`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Point {
    pub value: f64,
    pub at: GoTime,
}

/// A named sequence of observations, in any order (Go's `Series`).
#[derive(Clone, Debug, PartialEq)]
pub struct Series {
    pub key: String,
    pub points: Vec<Point>,
}

/// A series whose latest value is anomalous against its baseline (Go's `Finding`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub key: String,
    pub latest: f64,
    #[serde(rename = "baseline_mean")]
    pub mean: f64,
    #[serde(rename = "baseline_stddev")]
    pub std_dev: f64,
    pub z: f64,
    /// The baseline's sample count: the latest point is not in it.
    pub samples: i64,
}

/// The EWMA smoothing factor: higher weights recent points more.
const DEFAULT_ALPHA: f64 = 0.3;

/// Go's `Detect`: each series whose latest point is more than `z_threshold` standard deviations
/// from its EWMA baseline. A series needs `min_samples` baseline points (the cold-start guard)
/// and a non-zero baseline variance. Sorted by descending absolute z-score; equal scores keep
/// the series order (Go leaves their order unspecified).
pub fn detect(series: &[Series], min_samples: i64, z_threshold: f64) -> Vec<Finding> {
    let mut out: Vec<Finding> = series.iter().filter_map(|s| detect_one(s, min_samples, z_threshold)).collect();
    out.sort_by(|a, b| b.z.abs().total_cmp(&a.z.abs()));
    out
}

fn detect_one(s: &Series, min_samples: i64, z_threshold: f64) -> Option<Finding> {
    let mut pts = s.points.clone();
    pts.sort_by_key(|p| p.at.instant);
    // A cold start: not enough baseline yet. Go's `minSamples+1` wraps, so `i64::MAX` lets every
    // series through.
    if i64::try_from(pts.len()).is_ok_and(|n| n < min_samples.wrapping_add(1)) {
        return None;
    }
    // The EWMA mean and variance over every point but the latest: the baseline. Go panics on an
    // empty series past the guard (only a negative `min_samples` lets one through); this skips it.
    let mut mean = pts.first()?.value;
    let mut variance = 0.0_f64;
    for p in pts.get(1..pts.len() - 1).unwrap_or_default() {
        let diff = p.value - mean;
        mean += DEFAULT_ALPHA * diff;
        variance = (1.0 - DEFAULT_ALPHA) * (variance + DEFAULT_ALPHA * diff * diff);
    }
    let std = variance.sqrt();
    // A flat baseline has no meaningful z-score.
    if std <= 0.0 {
        return None;
    }
    let latest = pts.last()?.value;
    let z = (latest - mean) / std;
    if z.abs() < z_threshold {
        return None;
    }
    Some(Finding { key: s.key.clone(), latest, mean, std_dev: std, z, samples: i64::try_from(pts.len() - 1).ok()? })
}

#[cfg(test)]
mod tests;

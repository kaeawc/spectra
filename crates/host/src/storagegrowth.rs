//! Diffs the storage sections of two snapshots to find what grew over time, and how fast
//! (bytes/day) (Go's `internal/storagegrowth`). It reads only.

use std::collections::HashMap;

use serde::Serialize;
use spectra_base::gojson::{self, GoTime};

pub mod decode;

pub use decode::{SnapshotStorage, decode_snapshot};

use crate::storagestate::{AppSize, State, Volume};

/// The change in one storage area between two captures (Go's `Delta`).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Delta {
    /// `volume`, `user-library`, `app-caches` or `app`.
    pub category: String,
    /// A mount point, an app path, or a fixed name.
    pub label: String,
    pub before_bytes: i64,
    pub after_bytes: i64,
    pub growth_bytes: i64,
    pub bytes_per_day: f64,
}

/// The storage areas that grew between two captures, ranked (Go's `Report`).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Report {
    pub before_at: GoTime,
    pub after_at: GoTime,
    pub days: f64,
    pub total_growth_bytes: i64,
    pub deltas: Vec<Delta>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub note: String,
}

/// Go's `Time.Sub(...).Hours() / 24`: the interval in days, with `Duration`'s saturation at about
/// 292 years and its split into whole hours plus a fractional remainder.
fn days_between(later: &GoTime, earlier: &GoTime) -> f64 {
    let nanos = later.instant.as_nanosecond() - earlier.instant.as_nanosecond();
    let d = i64::try_from(nanos).unwrap_or(if nanos < 0 { i64::MIN } else { i64::MAX });
    const HOUR: i64 = 3_600_000_000_000;
    let hours = (d / HOUR) as f64 + (d % HOUR) as f64 / HOUR as f64;
    hours / 24.0
}

/// Go's `Compute`: diffs two storage states and ranks growth descending, keeping the top `top_n`
/// growers (`top_n <= 0` keeps all growers). Shrinking areas are excluded from the ranking but still
/// count toward `total_growth_bytes`.
pub fn compute(before: &State, after: &State, before_at: GoTime, after_at: GoTime, top_n: i64) -> Report {
    let mut rep = Report {
        before_at,
        after_at,
        days: days_between(&after_at, &before_at),
        total_growth_bytes: 0,
        deltas: Vec::new(),
        note: String::new(),
    };
    if rep.days <= 0.0 {
        rep.note = "non-positive interval between snapshots; rates are zero".to_string();
    }
    let days = rep.days;
    let mut deltas: Vec<Delta> = Vec::new();
    let mut add_over = |category: &str, label: &str, b: i64, a: i64, days: f64| {
        let g = a.wrapping_sub(b);
        rep.total_growth_bytes = rep.total_growth_bytes.wrapping_add(g);
        deltas.push(Delta {
            category: category.to_string(),
            label: label.to_string(),
            before_bytes: b,
            after_bytes: a,
            growth_bytes: g,
            bytes_per_day: per_day(g, days),
        });
    };

    let before_vols = index_volumes(&before.volumes);
    for v in &after.volumes {
        add_over("volume", &v.mount_point, before_vols.get(v.mount_point.as_str()).copied().unwrap_or(0), v.used_bytes, days);
    }
    // The footprint may be cached, so its own measurement times give the real interval when both
    // captures recorded them.
    let footprint_days = if !before.user_footprint_as_of.is_zero() && !after.user_footprint_as_of.is_zero() {
        days_between(&after.user_footprint_as_of, &before.user_footprint_as_of)
    } else {
        days
    };
    add_over("user-library", "~/Library", before.user_library_bytes, after.user_library_bytes, footprint_days);
    add_over("app-caches", "~/Library/Caches", before.app_caches_bytes, after.app_caches_bytes, footprint_days);

    let before_apps = index_apps(&before.largest_apps);
    for app in &after.largest_apps {
        add_over("app", &app.path, before_apps.get(app.path.as_str()).copied().unwrap_or(0), app.on_disk_bytes, days);
    }

    // Rank only growers, largest first.
    let mut growers: Vec<Delta> = deltas.into_iter().filter(|d| d.growth_bytes > 0).collect();
    growers.sort_by(|a, b| b.growth_bytes.cmp(&a.growth_bytes).then_with(|| a.label.cmp(&b.label)));
    if let Ok(n) = usize::try_from(top_n)
        && n > 0
    {
        growers.truncate(n);
    }
    rep.deltas = growers;
    rep
}

fn per_day(growth: i64, days: f64) -> f64 {
    if days <= 0.0 { 0.0 } else { growth as f64 / days }
}

/// Mount point to bytes used; a later volume with the same mount point wins, as a Go map does.
fn index_volumes(vols: &[Volume]) -> HashMap<&str, i64> {
    vols.iter().map(|v| (v.mount_point.as_str(), v.used_bytes)).collect()
}

fn index_apps(apps: &[AppSize]) -> HashMap<&str, i64> {
    apps.iter().map(|a| (a.path.as_str(), a.on_disk_bytes)).collect()
}

#[cfg(test)]
mod tests;

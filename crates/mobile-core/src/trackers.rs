//! Tracker attribution from the embedded Exodus list (the `intel` feature).

use std::collections::HashMap;

use spectra_intel::Dataset;

use crate::types::{IntelInfo, TrackerRef};

/// Hostnames whose lookup is remembered; the cache is cleared when full.
const MAX_CACHED: usize = 4096;

/// Lookups by hostname. The dataset's regular expressions run once per distinct name.
#[derive(Debug, Default)]
pub(crate) struct TrackerCache {
    by_host: HashMap<String, Vec<TrackerRef>>,
}

impl TrackerCache {
    pub(crate) fn lookup(&mut self, host: &str) -> Vec<TrackerRef> {
        if let Some(found) = self.by_host.get(host) {
            return found.clone();
        }
        let found: Vec<TrackerRef> = Dataset::embedded()
            .trackers_for_domain(host)
            .into_iter()
            .map(|t| TrackerRef { id: t.id, name: t.name.clone(), categories: t.categories.clone() })
            .collect();
        if self.by_host.len() >= MAX_CACHED {
            self.by_host.clear();
        }
        self.by_host.insert(host.to_string(), found.clone());
        found
    }
}

pub(crate) fn intel_info() -> IntelInfo {
    let d = Dataset::embedded();
    intel_info_of(d.version(), &d.provenance().attribution, d.load_error())
}

pub(crate) fn intel_info_of(version: &str, attribution: &str, load_error: Option<&str>) -> IntelInfo {
    IntelInfo { dataset_version: version.to_string(), attribution: attribution.to_string(), load_error: load_error.map(str::to_string) }
}

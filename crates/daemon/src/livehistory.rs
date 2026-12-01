//! Recent daemon live-collector snapshots in memory (Go's `internal/livehistory`).

use std::sync::{Mutex, PoisonError};

use spectra_store::snapshot::Snapshot;

/// The daemon's in-memory replay window for broad live collector snapshots. At the current
/// 1-minute cadence this keeps 30 minutes.
pub const DEFAULT_CAPACITY: usize = 30;

struct Inner<T> {
    slots: Vec<Option<T>>,
    head: usize,
    count: usize,
}

/// Stores recent values in chronological order behind a circular buffer (Go's `Ring`).
pub struct Ring<T = Snapshot> {
    inner: Mutex<Inner<T>>,
}

impl<T: Clone> Ring<T> {
    /// A ring that retains at most `capacity` values (the default when zero).
    pub fn new(capacity: usize) -> Ring<T> {
        let capacity = if capacity == 0 { DEFAULT_CAPACITY } else { capacity };
        Ring { inner: Mutex::new(Inner { slots: vec![None; capacity], head: 0, count: 0 }) }
    }

    /// Records one value, overwriting the oldest when the ring is full.
    pub fn add(&self, v: T) {
        let mut r = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let (head, cap) = (r.head, r.slots.len());
        r.slots[head] = Some(v);
        r.head = (head + 1) % cap;
        if r.count < cap {
            r.count += 1;
        }
    }

    /// The values in chronological order, capped to the newest `limit` when it is positive.
    pub fn recent(&self, limit: usize) -> Vec<T> {
        let r = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let cap = r.slots.len();
        let start = (r.head + cap - r.count) % cap;
        let all: Vec<T> = (0..r.count).filter_map(|i| r.slots[(start + i) % cap].clone()).collect();
        if limit > 0 && all.len() > limit { all[all.len() - limit..].to_vec() } else { all }
    }

    /// The newest value, if any.
    pub fn latest(&self) -> Option<T> {
        self.recent(1).pop()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Go: TestRingRecentKeepsChronologicalOrder.
    #[test]
    fn recent_keeps_chronological_order() {
        let r = Ring::new(3);
        for id in ["a", "b", "c", "d", "e"] {
            r.add(Snapshot { id: id.to_string(), ..Snapshot::default() });
        }
        let got = r.recent(0);
        assert_eq!(got.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(), ["c", "d", "e"]);
    }

    // Go: TestRingLimitAndLatest.
    #[test]
    fn limit_and_latest() {
        let r = Ring::new(4);
        r.add(Snapshot { id: "first".into(), ..Snapshot::default() });
        r.add(Snapshot { id: "second".into(), ..Snapshot::default() });
        let recent = r.recent(1);
        assert!(recent.len() == 1 && recent[0].id == "second", "{recent:?}");
        assert_eq!(r.latest().expect("latest").id, "second");
        assert!(Ring::<Snapshot>::new(0).latest().is_none(), "an empty ring has no latest");
        assert_eq!(Ring::<Snapshot>::new(0).inner.lock().expect("lock").slots.len(), DEFAULT_CAPACITY);
    }
}

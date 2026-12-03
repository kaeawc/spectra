//! A recency-bounded map for the classifier's in-memory caches. Recency is an access counter,
//! not a clock, so eviction is deterministic.

use std::collections::HashMap;
use std::hash::Hash;

/// Default cap on each in-memory cache (executable verdicts, bundles).
pub const DEFAULT_CACHE_CAP: usize = 4096;

pub struct Lru<K, V> {
    map: HashMap<K, (V, u64)>,
    tick: u64,
}

impl<K: Eq + Hash + Clone, V> Lru<K, V> {
    pub fn new() -> Self {
        Lru { map: HashMap::new(), tick: 0 }
    }

    fn touch(&mut self) -> u64 {
        self.tick += 1;
        self.tick
    }

    /// The value for `k`, marking it most recently used.
    pub fn get(&mut self, k: &K) -> Option<&V> {
        let t = self.touch();
        self.map.get_mut(k).map(|e| {
            e.1 = t;
            &e.0
        })
    }

    pub fn contains_key(&self, k: &K) -> bool {
        self.map.contains_key(k)
    }

    pub fn insert(&mut self, k: K, v: V) {
        let t = self.touch();
        self.map.insert(k, (v, t));
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Drops the least recently used entries until at most `cap` remain. Called between
    /// classify calls, never inside one, so a call's own entries cannot vanish before it reads
    /// them (eviction would otherwise change that call's verdicts).
    pub fn trim(&mut self, cap: usize) {
        let excess = self.map.len().saturating_sub(cap);
        if excess == 0 {
            return;
        }
        let mut ticks: Vec<u64> = self.map.values().map(|e| e.1).collect();
        ticks.sort_unstable();
        let cutoff = ticks[excess - 1];
        self.map.retain(|_, e| e.1 > cutoff);
    }
}

#[cfg(test)]
mod tests {
    use super::Lru;

    #[test]
    fn trim_evicts_the_least_recently_used_first() {
        let mut l = Lru::new();
        for k in 1..=4 {
            l.insert(k, k * 10);
        }
        l.trim(3);
        assert!(!l.contains_key(&1), "the oldest went");
        assert_eq!((l.len(), l.contains_key(&2)), (3, true));
    }

    #[test]
    fn a_hit_refreshes_recency() {
        let mut l = Lru::new();
        for k in 1..=3 {
            l.insert(k, k);
        }
        assert_eq!(l.get(&1), Some(&1));
        l.trim(2);
        assert!(l.contains_key(&1), "the hit survives");
        assert!(!l.contains_key(&2), "the now-oldest went");
        assert!(l.contains_key(&3));
    }

    #[test]
    fn a_reinsert_refreshes_and_trim_within_the_cap_is_a_no_op() {
        let mut l = Lru::new();
        l.insert("a", 1);
        l.insert("b", 2);
        l.insert("a", 3);
        l.trim(5);
        assert_eq!(l.len(), 2);
        l.trim(1);
        assert_eq!((l.contains_key(&"a"), l.contains_key(&"b")), (true, false));
    }
}

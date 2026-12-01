//! The kinds `spectra cache stats|clear` walk (Go's `Registry`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use spectra_host::goerr::quote;

use super::{ShardedStore, StoreStats};

type ClearFn = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;
type StatsFn = Arc<dyn Fn() -> Result<StoreStats, String> + Send + Sync>;

/// Every registered cache kind, with how to clear it and read its stats (Go's `Registry`).
/// Errors are Go's error text.
#[derive(Default)]
pub struct Registry {
    kinds: Mutex<BTreeMap<String, (ClearFn, StatsFn)>>,
}

impl Registry {
    pub fn new() -> Registry {
        Registry::default()
    }

    /// Go's `Register`; a duplicate name replaces the earlier one.
    pub fn register(
        &self,
        name: &str,
        clear: impl Fn() -> Result<(), String> + Send + Sync + 'static,
        stats: impl Fn() -> Result<StoreStats, String> + Send + Sync + 'static,
    ) {
        self.lock().insert(name.to_string(), (Arc::new(clear), Arc::new(stats)));
    }

    /// Go's `RegisterStore`: `store` under its kind.
    pub fn register_store(&self, store: &Arc<ShardedStore>) {
        let (c, s) = (Arc::clone(store), Arc::clone(store));
        self.register(&store.kind(), move || c.clear().map_err(|e| e.to_string()), move || s.stats().map_err(|e| e.to_string()));
    }

    /// Go's `Stats`: every kind's stats, by name.
    pub fn stats(&self) -> Result<Vec<StoreStats>, String> {
        let kinds: Vec<(String, StatsFn)> = self.lock().iter().map(|(k, (_, s))| (k.clone(), Arc::clone(s))).collect();
        kinds.into_iter().map(|(name, stats)| stats().map_err(|e| format!("cache stats {}: {e}", quote(&name)))).collect()
    }

    /// Go's `Clear`: the named kind, or every kind when `name` is empty.
    pub fn clear(&self, name: &str) -> Result<(), String> {
        let kinds = self.lock();
        if !name.is_empty() {
            let Some((clear, _)) = kinds.get(name) else { return Err(format!("cache: unknown kind {}", quote(name))) };
            return clear();
        }
        kinds.values().try_for_each(|(clear, _)| clear())
    }

    /// Go's `Names`, sorted.
    pub fn names(&self) -> Vec<String> {
        self.lock().keys().cloned().collect()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, (ClearFn, StatsFn)>> {
        self.kinds.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

//! Time-bounded entries over a sharded store (Go's `TTLStore`).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use spectra_base::clock::{Clock, SystemClock};

use super::{AsyncWriter, ShardedStore};

/// A [`ShardedStore`] whose entries expire, for whole-collector outputs that describe a moment
/// of host state (Go's `TTLStore`). The blob is `<8-byte big-endian unix-nano expiry><payload>`,
/// so a get decides freshness without decoding the payload.
pub struct TtlStore {
    store: Option<Arc<ShardedStore>>,
    writer: Option<Arc<AsyncWriter>>,
    clock: Mutex<Arc<dyn Clock>>,
}

impl TtlStore {
    /// Go's `NewTTLStore`. With `writer`, puts are queued instead of written in line.
    pub fn new(store: Arc<ShardedStore>, writer: Option<Arc<AsyncWriter>>) -> TtlStore {
        TtlStore { store: Some(store), writer, clock: Mutex::new(Arc::new(SystemClock)) }
    }

    /// A store with nothing behind it: every get misses and every put fails (Go's nil
    /// `*TTLStore`).
    pub fn none() -> TtlStore {
        TtlStore { store: None, writer: None, clock: Mutex::new(Arc::new(SystemClock)) }
    }

    /// Go's `SetClock`.
    pub fn set_clock(&self, clock: Arc<dyn Clock>) {
        *self.clock.lock().unwrap_or_else(PoisonError::into_inner) = clock;
    }

    fn now_nanos(&self) -> i128 {
        self.clock.lock().unwrap_or_else(PoisonError::into_inner).now().as_nanosecond()
    }

    /// Go's `Get`: the payload when present, well formed and unexpired.
    pub fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let blob = self.store.as_ref()?.get(key).ok()??;
        let header: [u8; 8] = blob.get(..8)?.try_into().ok()?;
        let expires_at = i64::try_from(u64::from_be_bytes(header)).ok()?;
        if self.now_nanos() >= i128::from(expires_at) {
            return None;
        }
        Some(blob[8..].to_vec())
    }

    /// Go's `Put`: stores `payload` fresh for `ttl`. A queued write's failure is not reported.
    pub fn put(&self, key: &[u8], payload: &[u8], ttl: Duration) -> Result<(), String> {
        let Some(store) = self.store.as_ref() else { return Err("ttl store: nil backing store".to_string()) };
        let expires = self.now_nanos().saturating_add(i128::try_from(ttl.as_nanos()).unwrap_or(i128::MAX));
        let Ok(expires) = i64::try_from(expires) else { return Err("ttl store: ttl yields negative unix-nano expiry".to_string()) };
        if expires < 0 {
            return Err("ttl store: ttl yields negative unix-nano expiry".to_string());
        }
        let mut blob = Vec::with_capacity(8 + payload.len());
        blob.extend_from_slice(&expires.to_be_bytes());
        blob.extend_from_slice(payload);
        if let Some(w) = &self.writer {
            w.write(key, &blob);
            return Ok(());
        }
        store.put(key, &blob).map_err(|e| e.to_string())
    }
}

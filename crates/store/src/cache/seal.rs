//! The detector's persistent seal and verdict cache (Go's `sealCache()`: a `TTLStore` over the
//! `seal` kind).

use std::time::Duration;

use spectra_macos::detect::SealCache;

use super::{TtlStore, key};

/// A [`TtlStore`] serving [`SealCache`]: the detector hands over the preimage of Go's
/// `cache.Key` and this store hashes it, so its entries are the Go build's.
pub struct SealStore(pub TtlStore);

impl SealCache for SealStore {
    fn get(&self, k: &[u8]) -> Option<Vec<u8>> {
        self.0.get(&key(&[k]))
    }

    fn put(&self, k: &[u8], payload: &[u8], ttl: Duration) -> Result<(), String> {
        self.0.put(&key(&[k]), payload, ttl)
    }
}

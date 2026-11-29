//! TTL caches for the slow but slow-changing collectors (Go's `cached_collectors.go`).

use std::sync::Arc;
use std::time::Duration;

use spectra_base::hostos::Kind;
use spectra_host::storagestate::State as StorageState;

use super::footprint_cache::{FootprintCache, FootprintPolicy, kind_number};
use crate::cache::TtlStore;

/// Go's `toolchainCacheTTL`.
pub const TOOLCHAIN_CACHE_TTL: Duration = Duration::from_secs(5 * 60);
/// Go's `storageCacheTTL`.
pub const STORAGE_CACHE_TTL: Duration = Duration::from_secs(30);

/// The cache-relevant toolchain inputs (Go's `toolchain.CollectOptions` path fields).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ToolchainKey {
    pub home: String,
    pub brew_cellars: Vec<String>,
    pub system_jvm_root: String,
    pub user_jvm_root: String,
}

/// Go's `toolchainCacheKey`.
pub fn toolchain_cache_key(k: &ToolchainKey) -> Vec<u8> {
    let parts = ["toolchain".to_string(), k.home.clone(), k.brew_cellars.join("|"), k.system_jvm_root.clone(), k.user_jvm_root.clone()];
    crate::cache::key(&[parts.join("\0").as_bytes()])
}

/// The cache-relevant storage inputs (Go's `storagestate.CollectOptions`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StorageKey {
    pub os: Kind,
    pub home: String,
    pub app_paths: Vec<String>,
    pub largest_apps_n: usize,
    pub include_snapshots: bool,
    pub include_spotlight: bool,
}

/// Go's `storageCacheKey` (v2 entries exclude the user footprint, cached separately).
pub fn storage_cache_key(k: &StorageKey) -> Vec<u8> {
    let parts = [
        "storage-v2".to_string(),
        kind_number(k.os.resolve()).to_string(),
        k.home.clone(),
        k.app_paths.join("|"),
        k.largest_apps_n.to_string(),
        k.include_snapshots.to_string(),
        k.include_spotlight.to_string(),
    ];
    crate::cache::key(&[parts.join("\0").as_bytes()])
}

/// A collector's output served from `ttl` while fresh, else collected and stored for `fresh_for`
/// (the pattern of Go's `collectToolchainCached` and `collectStorageBase`). A payload `decode`
/// rejects counts as a miss.
pub fn ttl_cached<T>(
    ttl: Option<&TtlStore>,
    key: &[u8],
    fresh_for: Duration,
    decode: &dyn Fn(&[u8]) -> Option<T>,
    encode: &dyn Fn(&T) -> Option<Vec<u8>>,
    live: &dyn Fn() -> T,
) -> T {
    let Some(ttl) = ttl else { return live() };
    if let Some(v) = ttl.get(key).and_then(|blob| decode(&blob)) {
        return v;
    }
    let v = live();
    if let Some(blob) = encode(&v) {
        let _ = ttl.put(key, &blob, fresh_for);
    }
    v
}

/// Go's `collectStorageCached`: the volume and mount data cached in `ttl` for
/// [`STORAGE_CACHE_TTL`] and the footprint served by `fp` under `policy`, walked concurrently.
/// `live(skip_footprint)` is the plain collector. With neither cache it is a live collection;
/// without `fp` the footprint is walked live with the rest.
pub fn collect_storage_cached(
    key: &StorageKey,
    live: &(dyn Fn(bool) -> StorageState + Sync),
    ttl: Option<&TtlStore>,
    fp: Option<&Arc<FootprintCache>>,
    policy: FootprintPolicy,
) -> StorageState {
    let Some(fp) = fp else {
        return ttl_cached(ttl, &storage_cache_key(key), STORAGE_CACHE_TTL, &decode_state, &encode_state, &|| live(false));
    };
    std::thread::scope(|scope| {
        let walk = scope.spawn(|| fp.footprint(key.os, &key.home, policy));
        let mut s = ttl_cached(ttl, &storage_cache_key(key), STORAGE_CACHE_TTL, &decode_state, &encode_state, &|| live(true));
        let (footprint, stale) = walk.join().unwrap_or_default();
        s.apply_footprint(footprint, stale);
        s
    })
}

fn decode_state(blob: &[u8]) -> Option<StorageState> {
    serde_json::from_slice(blob).ok()
}

fn encode_state(s: &StorageState) -> Option<Vec<u8>> {
    spectra_base::gojson::to_vec(s).ok()
}

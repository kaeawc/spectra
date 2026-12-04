//! The two-level hash-sharded blob store (Go's `internal/cache`; `docs/design/storage.md`, Tier
//! 2, and `docs/operations/caching.md`).
//!
//! Layout: `~/.cache/spectra/v1/<kind>/<hash[:2]>/<hash[2:]>`. Two-level sharding keeps no
//! directory above 256 entries at scale. Writes are atomic (temp file, then rename), and the
//! file names and blob formats are the Go build's, so either build reads what the other wrote.
//!
//! [`Stores`] holds one [`ShardedStore`] per kind for the commands that read or write a kind
//! directly (detect results, thread dumps, JFR recordings, `sample` captures, the classify and
//! seal caches); [`Registry`] is what `spectra cache stats|clear` walk.

mod async_writer;
mod kinds;
mod registry;
mod seal;
mod sha256;
mod sharded;
mod ttl;

#[cfg(test)]
mod tests;

use std::path::PathBuf;

use spectra_base::env::Env;
use spectra_base::hostos::Kind;

pub use async_writer::AsyncWriter;
pub use kinds::{
    CLASSIFY_MAX_AGE, KIND_CLASSIFY, KIND_DETECT, KIND_HPROF, KIND_JFR, KIND_NETCAP, KIND_SAMPLES, KIND_SEAL, KIND_STORAGE, KIND_THREADS,
    KIND_TOOLCHAIN, SEAL_MAX_AGE, Stores,
};
pub use registry::Registry;
pub use seal::SealStore;
pub use sharded::{ShardedStore, StoreStats};
pub use ttl::TtlStore;

/// Go's `Key`: the SHA-256 of the chunks fed in order (so `key(&[b"ab"]) == key(&[b"a", b"b"])`),
/// used as the file path.
pub fn key(chunks: &[&[u8]]) -> Vec<u8> {
    sha256::sum(&chunks.concat()).to_vec()
}

/// Go's `os.UserCacheDir` for `os`: `$HOME/Library/Caches` on macOS; `$XDG_CACHE_HOME`, else
/// `$HOME/.cache`, elsewhere. `Err` is Go's error text.
pub fn user_cache_dir(os: Kind, env: &dyn Env) -> Result<PathBuf, String> {
    let get = |k: &str| env.var(k).unwrap_or_default();
    let home = get("HOME");
    if os.resolve() == Kind::Darwin {
        if home.is_empty() {
            return Err("$HOME is not defined".to_string());
        }
        return Ok(PathBuf::from(home).join("Library/Caches"));
    }
    let xdg = get("XDG_CACHE_HOME");
    if !xdg.is_empty() {
        if !xdg.starts_with('/') {
            return Err("path in $XDG_CACHE_HOME is relative".to_string());
        }
        return Ok(PathBuf::from(xdg));
    }
    if home.is_empty() {
        return Err("neither $XDG_CACHE_HOME nor $HOME are defined".to_string());
    }
    Ok(PathBuf::from(home).join(".cache"))
}

/// Go's `DefaultRoot`: the versioned root, `<user cache dir>/spectra/v1`.
pub fn default_root(os: Kind, env: &dyn Env) -> Result<PathBuf, String> {
    user_cache_dir(os, env).map(|d| d.join("spectra").join("v1"))
}

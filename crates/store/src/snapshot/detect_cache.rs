//! The persistent per-bundle detect cache (Go's `detect_cache.go`).
//!
//! Entries are keyed by content: SHA-256 of a schema salt, `Info.plist` and the first 64 KiB of
//! the main executable, so a changed bundle misses. The Rust `detect::Result` cannot be decoded
//! from JSON yet, so this build writes entries (the Go build serves them) but never serves one:
//! every lookup walks the bundle live.

use std::path::Path;

use spectra_base::fs::Fs;
use spectra_base::proc::{self, Cmd, Runner};
use spectra_macos::detect::Result as DetectResult;
use spectra_macos::detect::gopath;

use crate::cache::{AsyncWriter, ShardedStore};

/// Go's `detectCacheSchema`.
pub const DETECT_CACHE_SCHEMA: &[u8] = b"detect-v2\0";

/// How much of the main executable the key covers.
const EXE_PREFIX: usize = 64 * 1024;

/// Go's `detectCacheKey`: `None` when `Info.plist` cannot be read.
pub fn detect_cache_key(fs: &dyn Fs, runner: &dyn Runner, app_path: &str) -> Option<Vec<u8>> {
    let plist = gopath::join(&[app_path, "Contents", "Info.plist"]);
    let plist_bytes = fs.read(Path::new(&plist)).ok()?;
    let mut exe = Vec::new();
    let name = plist_executable_name(runner, &plist);
    if !name.is_empty() {
        let exe_path = gopath::join(&[app_path, "Contents", "MacOS", &name]);
        let mut buf = vec![0u8; EXE_PREFIX];
        if let Ok(n) = fs.read_at(Path::new(&exe_path), 0, &mut buf) {
            buf.truncate(n);
            exe = buf;
        }
    }
    Some(crate::cache::key(&[DETECT_CACHE_SCHEMA, &plist_bytes, &exe]))
}

/// Go's `plistExecutableName`: `CFBundleExecutable` through `plutil`, or "".
fn plist_executable_name(runner: &dyn Runner, plist: &str) -> String {
    let cmd = Cmd::new("plutil", ["-extract", "CFBundleExecutable", "raw", "-o", "-", plist]).bounded();
    proc::output(runner, &cmd).map(|out| String::from_utf8_lossy(&out).trim().to_string()).unwrap_or_default()
}

/// Where detect results are cached.
pub struct DetectCache<'a> {
    pub store: &'a ShardedStore,
    /// Queues writes off the snapshot's path; `None` writes in line.
    pub writer: Option<&'a AsyncWriter>,
    pub fs: &'a dyn Fs,
    pub runner: &'a dyn Runner,
}

/// Go's `detectWithCache`: a live detection (see the module note on hits), stored without its
/// spctl verdict on success.
pub fn detect_with_cache(
    app_path: &str,
    cache: Option<&DetectCache<'_>>,
    detect: &dyn Fn() -> Result<DetectResult, String>,
) -> Result<DetectResult, String> {
    let Some(cache) = cache else { return detect() };
    let key = detect_cache_key(cache.fs, cache.runner, app_path);
    let r = detect()?;
    if let Some(key) = key
        && let Ok(blob) = spectra_base::gojson::to_vec(&spectra_macos::detect::without_gatekeeper_assessment(r.clone()))
    {
        match cache.writer {
            Some(w) => {
                w.write(&key, &blob);
            }
            None => {
                let _ = cache.store.put(&key, &blob);
            }
        }
    }
    Ok(r)
}

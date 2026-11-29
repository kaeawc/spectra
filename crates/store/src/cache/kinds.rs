//! The well-known cache kinds (Go's `kinds.go`).

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use spectra_base::fs::Fs;

use super::{Registry, ShardedStore};

pub const KIND_DETECT: &str = "detect";
pub const KIND_HPROF: &str = "hprof";
pub const KIND_JFR: &str = "jfr";
pub const KIND_THREADS: &str = "threads";
pub const KIND_SAMPLES: &str = "samples";
pub const KIND_NETCAP: &str = "netcap";
pub const KIND_TOOLCHAIN: &str = "toolchain";
pub const KIND_STORAGE: &str = "storage";
pub const KIND_CLASSIFY: &str = "classify";
pub const KIND_SEAL: &str = "seal";

/// How long a classify entry survives after it was written: entries are keyed by executable
/// identity, so every rebuilt binary orphans its old one.
pub const CLASSIFY_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 3600);

/// The seal store's bound: entries are keyed by bundle path + CDHash.
pub const SEAL_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 3600);

/// One store per kind (Go's `Stores`), for the callers that read or write a kind directly.
#[derive(Clone, Debug)]
pub struct Stores {
    pub detect: Arc<ShardedStore>,
    pub hprof: Arc<ShardedStore>,
    pub jfr: Arc<ShardedStore>,
    pub threads: Arc<ShardedStore>,
    pub samples: Arc<ShardedStore>,
    pub netcap: Arc<ShardedStore>,
    pub toolchain: Arc<ShardedStore>,
    pub storage: Arc<ShardedStore>,
    pub classify: Arc<ShardedStore>,
    pub seal: Arc<ShardedStore>,
}

impl Stores {
    /// Go's `NewStores`: every kind under `versioned_root`, each registered in `reg`.
    pub fn new(versioned_root: &Path, fs: &Arc<dyn Fs>, reg: &Registry) -> Stores {
        let mk = |kind: &str, max_age: Option<Duration>| {
            let mut s = ShardedStore::new(versioned_root, kind, Arc::clone(fs));
            if let Some(age) = max_age {
                s = s.with_max_age(age);
            }
            let s = Arc::new(s);
            reg.register_store(&s);
            s
        };
        Stores {
            detect: mk(KIND_DETECT, None),
            hprof: mk(KIND_HPROF, None),
            jfr: mk(KIND_JFR, None),
            threads: mk(KIND_THREADS, None),
            samples: mk(KIND_SAMPLES, None),
            netcap: mk(KIND_NETCAP, None),
            toolchain: mk(KIND_TOOLCHAIN, None),
            storage: mk(KIND_STORAGE, None),
            classify: mk(KIND_CLASSIFY, Some(CLASSIFY_MAX_AGE)),
            seal: mk(KIND_SEAL, Some(SEAL_MAX_AGE)),
        }
    }
}

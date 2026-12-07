//! The engine's lock types: std's, or loom's in the unit tests under `--cfg spectra_loom`, where
//! the interleaving model of concurrent persists (scripts/concurrency.sh) explores every
//! schedule of them. Loom is a dev-dependency, so a non-test build under the cfg keeps std's.

#[cfg(all(spectra_loom, test))]
pub(crate) use loom::sync::{Mutex, MutexGuard};
pub(crate) use std::sync::PoisonError;
#[cfg(not(all(spectra_loom, test)))]
pub(crate) use std::sync::{Mutex, MutexGuard};

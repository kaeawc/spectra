//! The live data ring buffer (Go's `internal/metrics`; `docs/design/storage.md`, tier 3).
//! Process-level metrics are sampled at about 1 Hz and the last 30 minutes per process are held
//! in RAM as a circular buffer. When the daemon asks, samples are aggregated to 1-minute rows for
//! the `process_metrics` table ([`crate::store`]).
//!
//! Go ranges over maps when it aggregates, so the order of the aggregates a flush returns is
//! unspecified there; here they come out by pid, then minute.

mod ring;
mod sampler;
#[cfg(test)]
mod tests;

pub use ring::{Aggregate, Collector, Commit, DEFAULT_RETAIN_WINDOW, MAX_SAMPLES, RingBuffer, Sample};
pub use sampler::{Sampler, parse_sample_line};

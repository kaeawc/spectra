//! The live per-process ring buffers (Go's `internal/metrics`: `ring.go`): the last 30 minutes of
//! each process's samples in RAM, aggregated to one-minute rows for the store on flush.
//!
//! Go's `Sampler` (a `ps` poller) is not ported: the daemon feeds [`Collector::add`] from its
//! host-watch ticks.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use spectra_base::gojson::GoTime;

/// The in-memory per-process replay window (Go's `DefaultRetainWindow`).
pub const DEFAULT_RETAIN_WINDOW: Duration = Duration::from_secs(30 * 60);

/// [`DEFAULT_RETAIN_WINDOW`] at 1 Hz: the per-process sample cap whatever the sampling interval.
const MAX_SAMPLES: usize = 30 * 60;

const NANOS_PER_MINUTE: i128 = 60_000_000_000;

/// One point-in-time observation of a single process (Go's `Sample`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Sample {
    pub taken_at: GoTime,
    pub pid: i64,
    pub rss_kib: i64,
    pub cpu_pct: f64,
    pub vsize_kib: i64,
}

/// The one-minute summary written to the store on flush (Go's `Aggregate`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Aggregate {
    pub pid: i64,
    /// Truncated to the minute, in UTC.
    pub minute_at: GoTime,
    pub avg_rss_kib: i64,
    pub max_rss_kib: i64,
    pub avg_cpu_pct: f64,
    pub max_cpu_pct: f64,
    pub sample_count: i64,
}

/// `t` truncated to the minute since the zero time, in UTC (Go's `Time.Truncate(time.Minute)`,
/// which counts from year 1; a minute divides the offset between that and the Unix epoch).
fn minute_of(t: &GoTime) -> Timestamp {
    let nanos = t.instant.as_nanosecond();
    let floor = nanos.div_euclid(NANOS_PER_MINUTE) * NANOS_PER_MINUTE;
    Timestamp::from_nanosecond(floor).unwrap_or(t.instant)
}

/// The most recent samples of one pid: at most [`MAX_SAMPLES`], none older than the retain window
/// before the newest (Go's `RingBuffer`).
#[derive(Clone, Debug, Default)]
pub struct RingBuffer {
    samples: VecDeque<Sample>,
    /// The minute of the newest aggregate already returned by a committed flush; later flushes
    /// return that minute (it may have been partial) and newer ones only.
    flushed: Option<Timestamp>,
}

impl RingBuffer {
    /// Appends `s` after dropping samples beyond the count cap or older than the retain window
    /// relative to it.
    pub fn add(&mut self, s: Sample) {
        let window = i128::try_from(DEFAULT_RETAIN_WINDOW.as_nanos()).unwrap_or(i128::MAX);
        let cutoff = s.taken_at.instant.as_nanosecond().saturating_sub(window);
        while let Some(oldest) = self.samples.front() {
            if self.samples.len() >= MAX_SAMPLES || oldest.taken_at.instant.as_nanosecond() < cutoff {
                self.samples.pop_front();
            } else {
                break;
            }
        }
        self.samples.push_back(s);
    }

    /// The number of samples held.
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Every sample, oldest first.
    pub fn samples(&self) -> Vec<Sample> {
        self.tail(0)
    }

    /// The newest `limit` samples (all when `limit` is zero), oldest first.
    pub fn tail(&self, limit: usize) -> Vec<Sample> {
        let skip = if limit > 0 { self.samples.len().saturating_sub(limit) } else { 0 };
        self.samples.iter().skip(skip).cloned().collect()
    }

    /// The one-minute aggregates of the stored samples.
    pub fn aggregate(&self) -> Vec<Aggregate> {
        aggregate(self.samples.iter())
    }

    /// The aggregates of the minutes at or after `since` (all when `None`). A backward wall-clock
    /// jump skips minutes until the clock catches up (accepted, as in Go).
    fn aggregate_since(&self, since: Option<Timestamp>) -> Vec<Aggregate> {
        let mut first = 0;
        if let Some(since) = since {
            first = self.samples.len();
            while first > 0 && minute_of(&self.samples[first - 1].taken_at) >= since {
                first -= 1;
            }
        }
        aggregate(self.samples.iter().skip(first))
    }
}

fn aggregate<'a>(samples: impl Iterator<Item = &'a Sample>) -> Vec<Aggregate> {
    let mut groups: BTreeMap<(i64, Timestamp), Aggregate> = BTreeMap::new();
    for s in samples {
        let minute = minute_of(&s.taken_at);
        let agg = groups.entry((s.pid, minute)).or_insert_with(|| Aggregate {
            pid: s.pid,
            minute_at: GoTime::utc(minute),
            ..Aggregate::default()
        });
        agg.sample_count += 1;
        agg.avg_rss_kib += s.rss_kib;
        agg.max_rss_kib = agg.max_rss_kib.max(s.rss_kib);
        agg.avg_cpu_pct += s.cpu_pct;
        if s.cpu_pct > agg.max_cpu_pct {
            agg.max_cpu_pct = s.cpu_pct;
        }
    }
    groups
        .into_values()
        .map(|mut agg| {
            agg.avg_rss_kib /= agg.sample_count;
            agg.avg_cpu_pct /= agg.sample_count as f64;
            agg
        })
        .collect()
}

/// Per-pid ring buffers, safe for concurrent use (Go's `Collector`).
#[derive(Debug, Default)]
pub struct Collector {
    pids: Mutex<BTreeMap<i64, RingBuffer>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Collector {
    pub fn new() -> Collector {
        Collector::default()
    }

    /// Records one sample, creating the pid's buffer on first sight.
    pub fn add(&self, s: Sample) {
        lock(&self.pids).entry(s.pid).or_default().add(s);
    }

    /// The newest `limit` samples of `pid`, oldest first; `None` when the pid has no data.
    pub fn recent(&self, pid: i64, limit: usize) -> Option<Vec<Sample>> {
        lock(&self.pids).get(&pid).map(|rb| rb.tail(limit))
    }

    /// The pids with any data.
    pub fn pids(&self) -> Vec<i64> {
        lock(&self.pids).keys().copied().collect()
    }

    /// The number of pids held.
    pub fn len(&self) -> usize {
        lock(&self.pids).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The one-minute aggregates an earlier flush has not committed (plus each pid's last
    /// committed minute, which may have been partial), and the [`Commit`] to run once they are
    /// saved. Without a commit (a failed save) the next flush returns the same minutes again.
    /// Pids whose newest sample is older than `retain` before `now` are removed by the flush
    /// itself, committed or not, so failing saves cannot grow the map.
    pub fn flush_aggregates(&self, now: Timestamp, retain: Duration) -> (Vec<Aggregate>, Commit<'_>) {
        let mut pids = lock(&self.pids);
        let cutoff = now.as_nanosecond().saturating_sub(i128::try_from(retain.as_nanos()).unwrap_or(i128::MAX));
        let mut all = Vec::new();
        let mut marks = BTreeMap::new();
        let mut evict = Vec::new();
        for (pid, rb) in pids.iter() {
            let aggs = rb.aggregate_since(rb.flushed);
            let newest = rb.samples.back().map(|s| s.taken_at.instant.as_nanosecond());
            if newest.is_none_or(|n| n < cutoff) {
                evict.push(*pid);
                all.extend(aggs);
                continue;
            }
            let mark = aggs.iter().map(|a| a.minute_at.instant).chain(rb.flushed).max();
            all.extend(aggs);
            if let Some(mark) = mark {
                marks.insert(*pid, mark);
            }
        }
        for pid in evict {
            pids.remove(&pid);
        }
        (all, Commit { collector: self, marks })
    }
}

/// Marks the minutes a flush returned as saved (Go's commit func).
#[derive(Debug)]
pub struct Commit<'a> {
    collector: &'a Collector,
    marks: BTreeMap<i64, Timestamp>,
}

impl Commit<'_> {
    /// Records that the flush's aggregates were persisted.
    pub fn commit(self) {
        let mut pids = lock(&self.collector.pids);
        for (pid, mark) in self.marks {
            if let Some(rb) = pids.get_mut(&pid)
                && rb.flushed.is_none_or(|f| mark > f)
            {
                rb.flushed = Some(mark);
            }
        }
    }
}

#[cfg(test)]
mod tests;

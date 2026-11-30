//! Samples, their per-minute aggregates, the per-process ring buffer and the collector that
//! holds one per pid (Go's `ring.go`).

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use jiff::Timestamp;
use serde::Serialize;
use spectra_base::gojson::{GoDuration, GoTime};

/// The in-memory per-process replay window (Go's `DefaultRetainWindow`): 30 minutes.
pub const DEFAULT_RETAIN_WINDOW: GoDuration = GoDuration(30 * 60 * 1_000_000_000);

/// [`DEFAULT_RETAIN_WINDOW`] at 1 Hz: the per-process sample cap whatever the sampling interval.
pub const MAX_SAMPLES: usize = 30 * 60;

const MIN_RING_CAP: usize = 4;

const NANOS_PER_MINUTE: i128 = 60 * 1_000_000_000;

/// One point-in-time observation of a single process (Go's `Sample`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
pub struct Sample {
    pub taken_at: GoTime,
    pub pid: i64,
    pub rss_kib: i64,
    /// From `ps -o pcpu`: an average since the process started.
    pub cpu_pct: f64,
    pub vsize_kib: i64,
}

/// The 1-minute summary written to SQLite on a flush (Go's `Aggregate`).
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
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

/// The start of the minute `t` is in (Go's `t.UTC().Truncate(time.Minute)`; the zero time is on a
/// minute boundary, so this agrees with truncating Unix time).
fn minute_of(t: &GoTime) -> Timestamp {
    let nanos = t.instant.as_nanosecond().div_euclid(NANOS_PER_MINUTE) * NANOS_PER_MINUTE;
    Timestamp::from_nanosecond(nanos).unwrap_or(t.instant)
}

fn retain_window() -> jiff::SignedDuration {
    jiff::SignedDuration::from_nanos(DEFAULT_RETAIN_WINDOW.0)
}

/// The most recent samples for one pid: at most [`MAX_SAMPLES`], and none older than
/// [`DEFAULT_RETAIN_WINDOW`] before the newest. It is a circular buffer sized to what it holds,
/// so a process sampled every 15 s costs about 120 samples rather than a fixed 1 Hz array, and a
/// short-lived one a handful (Go's `RingBuffer`).
#[derive(Clone, Debug, Default)]
pub struct RingBuffer {
    buf: Vec<Sample>,
    /// Index of the oldest sample.
    head: usize,
    n: usize,
    /// The minute of the newest aggregate a flush already returned; later flushes return that
    /// minute (it may have been partial) and newer ones only.
    flushed: Option<Timestamp>,
}

impl RingBuffer {
    pub fn new() -> RingBuffer {
        RingBuffer::default()
    }

    /// Go's `Add`: appends `s` after dropping samples beyond the count cap or older than the
    /// retain window relative to it. Dropping first lets a steady cadence reuse the slot it
    /// frees instead of growing the buffer.
    pub fn add(&mut self, s: Sample) {
        let cutoff = s.taken_at.instant.checked_sub(retain_window()).unwrap_or(Timestamp::MIN);
        while self.n > 0 && (self.n >= MAX_SAMPLES || self.buf[self.head].taken_at.instant < cutoff) {
            self.buf[self.head] = Sample::default();
            self.head = (self.head + 1) % self.buf.len();
            self.n -= 1;
        }
        if self.n == self.buf.len() {
            self.resize((2 * self.buf.len()).clamp(MIN_RING_CAP, MAX_SAMPLES));
        } else if self.buf.len() > 16 * MIN_RING_CAP && self.n < self.buf.len() / 4 {
            // The cadence slowed or a gap emptied it; give back the space.
            self.resize((2 * self.n).max(MIN_RING_CAP));
        }
        let at = (self.head + self.n) % self.buf.len();
        self.buf[at] = s;
        self.n += 1;
    }

    fn resize(&mut self, size: usize) {
        let mut nb = vec![Sample::default(); size];
        let (a, b) = self.from(0);
        nb[..a.len()].copy_from_slice(a);
        nb[a.len()..a.len() + b.len()].copy_from_slice(b);
        self.buf = nb;
        self.head = 0;
    }

    /// The logical samples `[i, n)` as at most two views of the buffer.
    fn from(&self, i: usize) -> (&[Sample], &[Sample]) {
        if i >= self.n {
            return (&[], &[]);
        }
        let start = (self.head + i) % self.buf.len();
        let mut end = self.head + self.n;
        if end <= self.buf.len() {
            return (&self.buf[start..end], &[]);
        }
        end -= self.buf.len();
        if start < self.head {
            return (&self.buf[start..end], &[]);
        }
        (&self.buf[start..], &self.buf[..end])
    }

    fn at(&self, i: usize) -> &Sample {
        &self.buf[(self.head + i) % self.buf.len()]
    }

    /// Go's `Len`: the number of samples held.
    pub fn len(&self) -> usize {
        self.n
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// The buffer's capacity, to check it stays proportional to what it holds.
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Go's `Samples`: chronological order, oldest first.
    pub fn samples(&self) -> Vec<Sample> {
        self.tail(0)
    }

    /// Copies the newest `limit` samples (all when `limit` is 0 or less), oldest first.
    fn tail(&self, limit: i64) -> Vec<Sample> {
        let i = match usize::try_from(limit) {
            Ok(l) if l > 0 && self.n > l => self.n - l,
            _ => 0,
        };
        let (a, b) = self.from(i);
        [a, b].concat()
    }

    /// Go's `Aggregate`: 1-minute aggregates from the stored samples.
    pub fn aggregate(&self) -> Vec<Aggregate> {
        let (a, b) = self.from(0);
        aggregate(a, b)
    }

    /// Aggregates the minutes at or after `since` (all when `None`). A backward wall-clock jump
    /// skips minutes until the clock catches up (accepted).
    fn aggregate_since(&self, since: Option<Timestamp>) -> Vec<Aggregate> {
        let mut i = 0;
        if let Some(since) = since {
            i = self.n;
            while i > 0 && minute_of(&self.at(i - 1).taken_at) >= since {
                i -= 1;
            }
        }
        let (a, b) = self.from(i);
        aggregate(a, b)
    }
}

fn aggregate(first: &[Sample], second: &[Sample]) -> Vec<Aggregate> {
    // Group by (pid, truncated minute).
    let mut groups: BTreeMap<(i64, Timestamp), Aggregate> = BTreeMap::new();
    for s in first.iter().chain(second) {
        let minute = minute_of(&s.taken_at);
        let agg = groups.entry((s.pid, minute)).or_insert(Aggregate {
            pid: s.pid,
            minute_at: GoTime::utc(minute),
            avg_rss_kib: 0,
            max_rss_kib: 0,
            avg_cpu_pct: 0.0,
            max_cpu_pct: 0.0,
            sample_count: 0,
        });
        agg.sample_count += 1;
        agg.avg_rss_kib = agg.avg_rss_kib.wrapping_add(s.rss_kib);
        if s.rss_kib > agg.max_rss_kib {
            agg.max_rss_kib = s.rss_kib;
        }
        agg.avg_cpu_pct += s.cpu_pct;
        if s.cpu_pct > agg.max_cpu_pct {
            agg.max_cpu_pct = s.cpu_pct;
        }
    }
    groups
        .into_values()
        .map(|mut agg| {
            if agg.sample_count > 0 {
                agg.avg_rss_kib /= agg.sample_count;
                agg.avg_cpu_pct /= agg.sample_count as f64;
            }
            agg
        })
        .collect()
}

#[derive(Debug, Default)]
struct Rings {
    pids: BTreeMap<i64, Ring>,
    /// Numbers the rings, so a commit never marks a ring that replaced the one it was for.
    next_id: u64,
}

#[derive(Debug)]
struct Ring {
    id: u64,
    buf: RingBuffer,
}

/// Per-pid ring buffers, safe for concurrent use (Go's `Collector`).
#[derive(Debug, Default)]
pub struct Collector {
    rings: Mutex<Rings>,
}

impl Collector {
    pub fn new() -> Collector {
        Collector::default()
    }

    fn lock(&self) -> MutexGuard<'_, Rings> {
        self.rings.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Go's `Add`: records one sample, creating the pid's ring buffer on first sight.
    pub fn add(&self, s: Sample) {
        let mut g = self.lock();
        let g = &mut *g;
        let ring = g.pids.entry(s.pid).or_insert_with(|| {
            g.next_id += 1;
            Ring { id: g.next_id, buf: RingBuffer::new() }
        });
        ring.buf.add(s);
    }

    /// Go's `Recent`: the newest `limit` samples for `pid` (all when `limit` is 0 or less), or
    /// `None` when the pid has no data.
    pub fn recent(&self, pid: i64, limit: i64) -> Option<Vec<Sample>> {
        self.lock().pids.get(&pid).map(|r| r.buf.tail(limit))
    }

    /// Go's `PIDs`: the pids with any data, in order.
    pub fn pids(&self) -> Vec<i64> {
        self.lock().pids.keys().copied().collect()
    }

    /// Go's `Len`: the number of pids held.
    pub fn len(&self) -> usize {
        self.lock().pids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Go's `FlushAggregates`: the 1-minute aggregates no earlier flush committed (plus each
    /// pid's last committed minute, which may have been partial) and a [`Commit`] to run once the
    /// caller has persisted them. Without a commit (a failed save) the next flush returns the
    /// same minutes again, so each completed minute is persisted once rather than on every
    /// flush. Pids whose newest sample is older than `retain_window` before `now` are removed by
    /// the flush itself, committed or not, so failing saves cannot grow the map; their unsaved
    /// minutes are then lost.
    pub fn flush_aggregates(&self, now: Timestamp, retain_window: GoDuration) -> (Vec<Aggregate>, Commit<'_>) {
        let mut g = self.lock();
        let cutoff = now.checked_sub(jiff::SignedDuration::from_nanos(retain_window.0)).unwrap_or(Timestamp::MIN);
        let mut all = Vec::new();
        let mut marks = Vec::new();
        g.pids.retain(|&pid, ring| {
            let aggs = ring.buf.aggregate_since(ring.buf.flushed);
            all.extend_from_slice(&aggs);
            if ring.buf.n == 0 || ring.buf.at(ring.buf.n - 1).taken_at.instant < cutoff {
                return false;
            }
            let mark = aggs.iter().map(|a| a.minute_at.instant).fold(ring.buf.flushed, |m, t| Some(m.map_or(t, |m| m.max(t))));
            marks.push((pid, ring.id, mark));
            true
        });
        (all, Commit { collector: self, marks })
    }
}

/// What [`Collector::flush_aggregates`] hands back to run once its aggregates are saved (Go's
/// commit func).
#[must_use = "run the commit once the aggregates are saved, or the next flush returns them again"]
pub struct Commit<'a> {
    collector: &'a Collector,
    marks: Vec<(i64, u64, Option<Timestamp>)>,
}

impl Commit<'_> {
    /// Marks the flushed minutes as persisted.
    pub fn commit(self) {
        let mut g = self.collector.lock();
        for (pid, id, mark) in self.marks {
            let Some(ring) = g.pids.get_mut(&pid).filter(|r| r.id == id) else { continue };
            if mark > ring.buf.flushed {
                ring.buf.flushed = mark;
            }
        }
    }
}

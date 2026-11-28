//! The daemon's bounded in-memory record of process lineage (Go's `internal/spawnorigin`): for
//! every process of the daemon's user it saw, the parent it had when first seen, that parent's
//! command and cwd, and when each exited. A process is identified by (pid, start time) so a
//! reused pid never inherits another lifetime's origin.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use spectra_base::gojson::{self, GoTime};

/// How far two start times of one pid may differ and still name the same process: `ps lstart`
/// has 1s resolution and Linux start times derive from a btime that can drift by about a second.
pub const START_TOLERANCE: Duration = Duration::from_secs(2);

/// The store's defaults bound it to a few MB: argv, cwd and comm are truncated to these byte
/// limits, so a record's strings total under 2 KiB.
pub const DEFAULT_MAX_RECORDS: usize = 4096;
pub const DEFAULT_EXITED_TTL: Duration = Duration::from_secs(24 * 3600);
const MAX_ANCESTORS: usize = 32;
const MAX_ARGV_BYTES: usize = 512;
const MAX_CWD_BYTES: usize = 1024;
const MAX_COMM_BYTES: usize = 64;

/// How many lookups one request may carry.
pub const MAX_QUERIES: usize = 4096;

/// One process-table row as the daemon's spawn probe sees it.
#[derive(Clone, Copy, Debug)]
pub struct Proc<'a> {
    pub pid: i64,
    pub ppid: i64,
    pub uid: i64,
    pub comm: &'a str,
    pub start: GoTime,
}

/// What the store knows about one process lifetime. `ppid` and `parent_start` are the parent
/// when the process was first seen, kept after the process is reparented. `exited_at` is the
/// first probe that no longer saw it, so the exit happened at most one probe interval earlier.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Record {
    pub pid: i64,
    pub start_time: GoTime,
    pub ppid: i64,
    #[serde(skip_serializing_if = "GoTime::is_zero")]
    pub parent_start_time: GoTime,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub parent_comm: String,
    pub comm: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub argv: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub cwd: String,
    pub first_seen: GoTime,
    pub last_seen: GoTime,
    #[serde(skip_serializing_if = "GoTime::is_zero")]
    pub exited_at: GoTime,
    /// Marks a process already running at the daemon's first probe.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub baseline: bool,
    #[serde(skip)]
    /// Whether the daemon has read this process's argv and cwd yet (never serialized).
    pub detailed: bool,
}

/// Identifies one process lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Key {
    pub pid: i64,
    /// Unix nanoseconds.
    pub start: i128,
}

/// Go's `KeyOf`.
pub fn key_of(pid: i64, start: &GoTime) -> Key {
    Key { pid, start: start.instant.as_nanosecond() }
}

impl Record {
    pub fn key(&self) -> Key {
        key_of(self.pid, &self.start_time)
    }

    fn parent_key(&self) -> Option<Key> {
        (self.ppid > 1 && !self.parent_start_time.is_zero()).then(|| key_of(self.ppid, &self.parent_start_time))
    }
}

/// Configures a [`Store`]. Zero values pick the defaults; a negative `uid` records every user's
/// processes.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    pub max_records: usize,
    pub exited_ttl: Duration,
    pub uid: i64,
}

#[derive(Default)]
struct Inner {
    recs: BTreeMap<Key, Record>,
    by_pid: BTreeMap<i64, Vec<Key>>,
    since: Option<GoTime>,
    observed: bool,
}

/// The record of recent process lifetimes. Safe for concurrent use.
pub struct Store {
    opts: Options,
    inner: Mutex<Inner>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn ns(a: &GoTime, b: &GoTime) -> i128 {
    a.instant.as_nanosecond() - b.instant.as_nanosecond()
}

fn within(a: &GoTime, b: &GoTime) -> bool {
    ns(a, b).abs() <= START_TOLERANCE.as_nanos() as i128
}

fn utc(t: &GoTime) -> GoTime {
    GoTime::utc(t.instant)
}

impl Store {
    pub fn new(mut opts: Options) -> Store {
        if opts.max_records == 0 {
            opts.max_records = DEFAULT_MAX_RECORDS;
        }
        if opts.exited_ttl.is_zero() {
            opts.exited_ttl = DEFAULT_EXITED_TTL;
        }
        Store { opts, inner: Mutex::new(Inner::default()) }
    }

    /// Folds one process-table snapshot taken at `at` into the store. Rows without a start time
    /// cannot be keyed and are ignored.
    pub fn observe(&self, at: &GoTime, procs: &[Proc<'_>]) {
        let at = utc(at);
        let by_pid: BTreeMap<i64, &Proc<'_>> = procs.iter().filter(|p| p.pid > 0 && !p.start.is_zero()).map(|p| (p.pid, p)).collect();
        let mut g = lock(&self.inner);
        if !g.observed {
            g.since = Some(at);
        }
        let mut present: HashSet<Key> = HashSet::with_capacity(procs.len());
        for p in by_pid.values() {
            if self.opts.uid >= 0 && p.uid != self.opts.uid {
                continue;
            }
            let k = key_of(p.pid, &p.start);
            if let Some(r) = g.recs.get_mut(&k) {
                // A probe that missed this process marked it exited; seeing the same lifetime
                // again revives it rather than duplicating it.
                r.last_seen = at;
                r.exited_at = GoTime::zero();
                present.insert(k);
                continue;
            }
            let mut r = Record {
                pid: p.pid,
                start_time: utc(&p.start),
                ppid: p.ppid,
                comm: truncate(p.comm, MAX_COMM_BYTES),
                first_seen: at,
                last_seen: at,
                baseline: !g.observed,
                ..Record::default()
            };
            if let Some(parent) = by_pid.get(&p.ppid)
                && p.ppid > 1
            {
                r.parent_start_time = utc(&parent.start);
                r.parent_comm = truncate(parent.comm, MAX_COMM_BYTES);
            }
            g.by_pid.entry(r.pid).or_default().push(k);
            g.recs.insert(k, r);
            present.insert(k);
        }
        for (k, r) in &mut g.recs {
            if r.exited_at.is_zero() && !present.contains(k) {
                r.exited_at = at;
            }
        }
        g.observed = true;
        self.prune(&mut g, &at);
    }

    /// Up to `limit` live processes that are some recorded process's parent and whose argv and
    /// cwd have not been read yet. The argv and cwd must be read while the process lives, so this
    /// is polled per probe.
    pub fn pending_detail(&self, limit: usize) -> Vec<Key> {
        let g = lock(&self.inner);
        let mut seen = HashSet::new();
        let mut out: Vec<&Record> = Vec::new();
        for r in g.recs.values() {
            let Some(pk) = r.parent_key() else { continue };
            if !seen.insert(pk) {
                continue;
            }
            if let Some(p) = g.recs.get(&pk)
                && p.exited_at.is_zero()
                && !p.detailed
            {
                out.push(p);
            }
        }
        // Newest parents first: they are the ones about to spawn work.
        out.sort_by(|a, b| b.first_seen.instant.cmp(&a.first_seen.instant).then(a.pid.cmp(&b.pid)));
        if limit > 0 && out.len() > limit {
            out.truncate(limit);
        }
        out.iter().map(|r| r.key()).collect()
    }

    /// Stores the argv and cwd read for `k`. It marks `k` read even when both are empty, so an
    /// unreadable process is not retried every probe.
    pub fn set_detail(&self, k: Key, argv: &str, cwd: &str) {
        if let Some(r) = lock(&self.inner).recs.get_mut(&k) {
            r.argv = truncate(argv, MAX_ARGV_BYTES);
            r.cwd = truncate(cwd, MAX_CWD_BYTES);
            r.detailed = true;
        }
    }

    /// The record of `pid` started at `start` (within [`START_TOLERANCE`]) and its recorded
    /// ancestors, nearest first.
    pub fn lookup(&self, pid: i64, start: &GoTime) -> Option<(Record, Vec<Record>)> {
        let g = lock(&self.inner);
        let mut best: Option<&Record> = None;
        for k in g.by_pid.get(&pid).into_iter().flatten() {
            let Some(r) = g.recs.get(k) else { continue };
            if !within(&r.start_time, start) {
                continue;
            }
            if best.is_none_or(|b| ns(&r.start_time, start).abs() < ns(&b.start_time, start).abs()) {
                best = Some(r);
            }
        }
        let best = best?;
        let mut ancestors = Vec::new();
        let mut seen = HashSet::from([best.key()]);
        let mut cur = best;
        while ancestors.len() < MAX_ANCESTORS {
            let Some(pk) = cur.parent_key() else { break };
            if seen.contains(&pk) {
                break;
            }
            let Some(p) = g.recs.get(&pk) else { break };
            seen.insert(pk);
            ancestors.push(p.clone());
            cur = p;
        }
        Some((best.clone(), ancestors))
    }

    /// The number of records held.
    pub fn len(&self) -> usize {
        lock(&self.inner).recs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The time of the first probe, `None` before it.
    pub fn since(&self) -> Option<GoTime> {
        lock(&self.inner).since
    }

    /// The store's record bound.
    pub fn max_records(&self) -> usize {
        self.opts.max_records
    }

    /// Drops exited records past the TTL unless a live process descends from them, then evicts
    /// down to the bound: unneeded exited records first, then exited ancestors of live processes,
    /// then live records nothing live descends from, and last live ancestors, so long-lived agent
    /// and shell ancestors outlast their short-lived children; oldest first within each tier.
    fn prune(&self, g: &mut Inner, at: &GoTime) {
        let keep = live_ancestry(g);
        let mut cands: Vec<(Key, u8, GoTime)> = Vec::new();
        let mut expired = Vec::new();
        for (k, r) in &g.recs {
            if !r.exited_at.is_zero() && !keep.contains(k) {
                if ns(at, &r.exited_at) > self.opts.exited_ttl.as_nanos() as i128 {
                    expired.push(*k);
                    continue;
                }
                cands.push((*k, 0, r.exited_at));
            } else if !r.exited_at.is_zero() {
                cands.push((*k, 1, r.exited_at));
            } else if keep.contains(k) {
                cands.push((*k, 3, r.first_seen));
            } else {
                cands.push((*k, 2, r.first_seen));
            }
        }
        for k in expired {
            delete(g, k);
        }
        let Some(excess) = g.recs.len().checked_sub(self.opts.max_records).filter(|&e| e > 0) else { return };
        cands.sort_by(|a, b| a.1.cmp(&b.1).then(a.2.instant.cmp(&b.2.instant)).then(a.0.pid.cmp(&b.0.pid)).then(a.0.start.cmp(&b.0.start)));
        for (k, ..) in cands.into_iter().take(excess) {
            delete(g, k);
        }
    }

    /// Looks up every query. Duplicate queries (same pid and start) are answered once and each
    /// ancestor is returned once, so the response is bounded by the store size rather than by
    /// the request. Queries beyond [`MAX_QUERIES`] are dropped and `truncated` is set.
    pub fn answer(&self, queries: &[Query]) -> Response {
        let mut resp = Response {
            recording_since: self.since().unwrap_or_default(),
            records: self.len() as i64,
            max_records: self.max_records() as i64,
            answers: Vec::new(),
            ..Response::default()
        };
        let mut seen_query = HashSet::new();
        let mut seen_anc = HashSet::new();
        for q in queries {
            let qk = key_of(q.pid, &q.start_time);
            if seen_query.contains(&qk) {
                continue;
            }
            if resp.answers.len() >= MAX_QUERIES {
                resp.truncated = true;
                break;
            }
            seen_query.insert(qk);
            let mut a = Answer { pid: q.pid, start_time: q.start_time, ..Answer::default() };
            if !q.start_time.is_zero()
                && let Some((rec, anc)) = self.lookup(q.pid, &q.start_time)
            {
                a.found = true;
                a.record = Some(rec);
                for r in anc {
                    a.ancestors.push(Ref { pid: r.pid, start_time: r.start_time });
                    if seen_anc.insert(r.key()) {
                        resp.ancestors.push(r);
                    }
                }
            }
            resp.answers.push(a);
        }
        resp
    }
}

/// Every record on the recorded ancestor chain of a live process: the records an orphan's origin
/// is built from.
fn live_ancestry(g: &Inner) -> HashSet<Key> {
    let mut keep = HashSet::new();
    for r in g.recs.values().filter(|r| r.exited_at.is_zero()) {
        let mut cur = r;
        for _ in 0..MAX_ANCESTORS {
            let Some(pk) = cur.parent_key() else { break };
            if keep.contains(&pk) {
                break;
            }
            let Some(p) = g.recs.get(&pk) else { break };
            keep.insert(pk);
            cur = p;
        }
    }
    keep
}

fn delete(g: &mut Inner, k: Key) {
    g.recs.remove(&k);
    if let Some(keys) = g.by_pid.get_mut(&k.pid) {
        if let Some(i) = keys.iter().position(|v| *v == k) {
            keys.remove(i);
        }
        if keys.is_empty() {
            g.by_pid.remove(&k.pid);
        }
    }
}

/// Cuts `s` to at most `n` bytes without splitting a UTF-8 sequence.
fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut n = n;
    while n > 0 && !s.is_char_boundary(n) {
        n -= 1;
    }
    s[..n].to_string()
}

/// Names one process lifetime to look up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Query {
    pub pid: i64,
    pub start_time: GoTime,
}

/// Names one entry of [`Response::ancestors`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ref {
    pub pid: i64,
    pub start_time: GoTime,
}

/// The lookup result for one [`Query`]. On the wire `ancestors` are [`Ref`]s into
/// [`Response::ancestors`], so an ancestor shared by many answers is sent once;
/// [`Response::resolve`] fills `chain` from them.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Answer {
    pub pid: i64,
    pub start_time: GoTime,
    pub found: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<Record>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub ancestors: Vec<Ref>,
    /// The recorded ancestors, nearest first, rebuilt by [`Response::resolve`].
    #[serde(skip)]
    pub chain: Vec<Record>,
}

/// The reply to a lookup. `truncated` reports that the queries were cut to [`MAX_QUERIES`];
/// answers cover the leading unique ones.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Response {
    #[serde(skip_serializing_if = "GoTime::is_zero")]
    pub recording_since: GoTime,
    pub records: i64,
    pub max_records: i64,
    pub answers: Vec<Answer>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub ancestors: Vec<Record>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub truncated: bool,
}

impl Response {
    /// Rebuilds each answer's chain from the shared ancestor table.
    pub fn resolve(&mut self) {
        let table: HashMap<Key, &Record> = self.ancestors.iter().map(|r| (r.key(), r)).collect();
        for a in &mut self.answers {
            a.chain = a.ancestors.iter().filter_map(|r| table.get(&key_of(r.pid, &r.start_time)).map(|r| (*r).clone())).collect();
        }
    }
}

#[cfg(test)]
mod tests;

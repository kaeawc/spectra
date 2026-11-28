//! Facts that cannot change for the life of a JVM, cached by pid and process start time (Go's
//! `static_cache.go`), and the `ps` start times that key them.

use std::collections::BTreeMap;
use std::sync::Mutex;

use spectra_base::proc::Runner;

use super::jcmd;

/// The cache collections share when they are given none (Go's `DefaultStaticCache`), so a
/// long-lived caller benefits across calls.
pub static DEFAULT_STATIC_CACHE: StaticCache = StaticCache::new();

/// Bounds the cache for a long-lived holder on a host that churns through short-lived JVMs.
pub const MAX_STATIC_CACHE_ENTRIES: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct StaticKey {
    pub pid: i64,
    pub start: String,
}

/// `VM.system_properties` and `VM.command_line` for one process.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StaticFacts {
    pub sys_props: Option<BTreeMap<String, String>>,
    pub vm_flags: String,
    pub vm_args: String,
    pub have_prop: bool,
    pub have_args: bool,
}

/// Static JVM facts keyed on pid plus start time, so a reused pid never returns a previous
/// process's facts (Go's `StaticCache`). There is no TTL. Safe for concurrent use; the desktop
/// and daemon keep one across collections.
#[derive(Debug, Default)]
pub struct StaticCache {
    m: Mutex<BTreeMap<StaticKey, StaticFacts>>,
}

impl StaticCache {
    /// Go's `NewStaticCache`.
    pub const fn new() -> StaticCache {
        StaticCache { m: Mutex::new(BTreeMap::new()) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<StaticKey, StaticFacts>> {
        self.m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn get(&self, k: &StaticKey) -> Option<StaticFacts> {
        self.lock().get(k).cloned()
    }

    pub(crate) fn put(&self, k: StaticKey, f: StaticFacts) {
        let mut m = self.lock();
        if !m.contains_key(&k) && m.len() >= MAX_STATIC_CACHE_ENTRIES {
            // Arbitrary eviction, as Go's map iteration; the cap is a safety net.
            if let Some(old) = m.keys().next().cloned() {
                m.remove(&old);
            }
        }
        m.insert(k, f);
    }

    /// Go's `Prune`: drops entries that do not match a live (pid, start time) pair.
    pub fn prune(&self, live: &BTreeMap<i64, String>) {
        self.lock().retain(|k, _| live.get(&k.pid).is_some_and(|s| *s == k.start));
    }

    /// Go's `Len`.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Go's `processStartTimes`: pid → `ps -o lstart=` (the same on macOS and procps Linux) for
/// `pids` in one subprocess; pids ps does not know are left out. `None` when the start times are
/// unknown (no pids, or ps failed for the only one).
pub fn process_start_times(runner: &dyn Runner, pids: &[i64]) -> Option<BTreeMap<i64, String>> {
    if pids.is_empty() {
        return None;
    }
    let ids: Vec<String> = pids.iter().map(i64::to_string).collect();
    let list = ids.join(",");
    let (out, err) = super::run(runner, "ps", &["-o", "pid=,lstart=", "-p", &list]);
    if err.is_some() && out.is_empty() {
        // ps exits 1 when any listed pid is gone; ask for each pid on its own.
        if pids.len() == 1 {
            return None;
        }
        let mut m = BTreeMap::new();
        for p in pids {
            m.extend(process_start_times(runner, &[*p]).unwrap_or_default());
        }
        return Some(m);
    }
    Some(parse_start_times(&String::from_utf8_lossy(&out)))
}

fn parse_start_times(out: &str) -> BTreeMap<i64, String> {
    let mut m = BTreeMap::new();
    for line in out.split('\n') {
        let Some((pid, start)) = line.trim().split_once(' ') else { continue };
        let start = start.split_whitespace().collect::<Vec<_>>().join(" ");
        let Ok(pid) = spectra_host::goerr::parse_int(pid) else { continue };
        if start.is_empty() {
            continue;
        }
        m.insert(pid, start);
    }
    m
}

/// Go's `collectStatic`: from the cache when `start` is known and cached, otherwise by running
/// jcmd, caching only a complete result (a failed probe must be retried).
pub(crate) fn collect_static(pid: i64, start: &str, runner: &dyn Runner, cache: &StaticCache) -> StaticFacts {
    let key = StaticKey { pid, start: start.to_string() };
    if !start.is_empty()
        && let Some(f) = cache.get(&key)
    {
        return f;
    }
    let sys_props = jcmd::collect_sys_props(pid, runner);
    let (vm_flags, vm_args, have_args) = jcmd::collect_command_line_ok(pid, runner);
    let f = StaticFacts { have_prop: sys_props.is_some(), sys_props, vm_flags, vm_args, have_args };
    if !start.is_empty() && f.have_prop && f.have_args {
        cache.put(key, f.clone());
    }
    f
}

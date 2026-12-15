//! Runtime-neutral thread inspection models and analysis helpers (Go's `internal/threadinspect`).
//! Runtime adapters ([`crate::jvm::threads`]) turn their native dumps into a [`Snapshot`].

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use spectra_base::gojson::{self, GoTime};

/// The runtime that produced a snapshot (Go's `Runtime`).
pub const RUNTIME_UNKNOWN: &str = "unknown";
pub const RUNTIME_JVM: &str = "jvm";
pub const RUNTIME_PROCESS: &str = "process";
pub const RUNTIME_GO: &str = "go";
pub const RUNTIME_NODE: &str = "node";
pub const RUNTIME_NATIVE: &str = "native";

/// Normalized thread states (Go's `State`).
pub const STATE_UNKNOWN: &str = "UNKNOWN";
pub const STATE_RUNNABLE: &str = "RUNNABLE";
pub const STATE_BLOCKED: &str = "BLOCKED";
pub const STATE_WAITING: &str = "WAITING";
pub const STATE_TIMED_WAITING: &str = "TIMED_WAITING";
pub const STATE_TERMINATED: &str = "TERMINATED";

/// Triage groups across runtimes (Go's `WaitCategory`).
pub const WAIT_RUNNING: &str = "running";
pub const WAIT_SLEEPING: &str = "sleeping";
pub const WAIT_WAIT: &str = "wait";
pub const WAIT_PARK: &str = "park";
pub const WAIT_MONITOR: &str = "monitor";
pub const WAIT_UNKNOWN: &str = "unknown";

/// One thread capture (Go's `Snapshot`). `threads` is `None` (Go's nil slice, `null`) when the
/// capture parsed no threads.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Snapshot {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub runtime: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pid: i64,
    /// Go's `omitempty` never omits a `time.Time`.
    pub captured_at: GoTime,
    pub threads: Option<Vec<Thread>>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub deadlocks: Vec<DeadlockCycle>,
}

impl Snapshot {
    /// The threads, empty when there are none.
    pub fn threads(&self) -> &[Thread] {
        self.threads.as_deref().unwrap_or_default()
    }
}

/// One thread from any runtime (Go's `Thread`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Thread {
    pub name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub runtime_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub native_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub daemon: bool,
    #[serde(rename = "virtual", skip_serializing_if = "gojson::is_empty")]
    pub is_virtual: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub state: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub category: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub detail: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub lock: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub lock_owner: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub lock_owner_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub top_frame: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub stack: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub raw_header: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub raw_block: String,
}

/// One detected lock cycle (Go's `DeadlockCycle`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeadlockCycle {
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub threads: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub locks: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub waits: Vec<DeadlockWait>,
}

/// One edge of a cycle: `thread` is blocked on `lock`, which `held_by` owns.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeadlockWait {
    pub thread: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub lock: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub held_by: String,
}

/// Aggregates of one snapshot (Go's `Summary`). Go's maps are always made, so `omitempty` drops
/// them only when empty.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Summary {
    pub total: i64,
    pub daemon: i64,
    #[serde(rename = "virtual")]
    pub virtual_count: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub by_state: BTreeMap<String, i64>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub by_category: BTreeMap<String, i64>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub by_top_frame: BTreeMap<String, i64>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub monitor_locks: BTreeMap<String, i64>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub deadlocks: i64,
}

/// Selects threads; empty fields do not filter (Go's `Filter`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    pub name_contains: String,
    pub stack_contains: String,
    pub states: Vec<String>,
    pub categories: Vec<String>,
    pub virtual_only: bool,
    pub include_daemon: bool,
    pub lock_contains: String,
    pub top_frame_contains: String,
}

/// Two snapshots compared (Go's `Diff`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Diff {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub added: Vec<Thread>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub removed: Vec<Thread>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub state_changed: Vec<Change>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub category_delta: BTreeMap<String, i64>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub state_delta: BTreeMap<String, i64>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub deadlock_delta: i64,
}

/// A state or category transition of a stable thread (Go's `Change`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Change {
    pub name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub runtime_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub native_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub before_state: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub after_state: String,
    #[serde(rename = "before_category", skip_serializing_if = "gojson::is_empty")]
    pub before_cat: String,
    #[serde(rename = "after_category", skip_serializing_if = "gojson::is_empty")]
    pub after_cat: String,
    #[serde(rename = "before_top_frame", skip_serializing_if = "gojson::is_empty")]
    pub before_top: String,
    #[serde(rename = "after_top_frame", skip_serializing_if = "gojson::is_empty")]
    pub after_top: String,
}

/// Aggregates over repeated snapshots (Go's `Timeline`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Timeline {
    pub points: Vec<TimelinePoint>,
}

/// One point of a [`Timeline`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TimelinePoint {
    pub captured_at: GoTime,
    pub total: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub by_category: BTreeMap<String, i64>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub by_state: BTreeMap<String, i64>,
    #[serde(rename = "virtual", skip_serializing_if = "gojson::is_empty")]
    pub virtual_count: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub deadlocks: i64,
}

fn count(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// Go's `Summarize`.
pub fn summarize(snapshot: &Snapshot) -> Summary {
    let mut s = Summary { total: count(snapshot.threads().len()), deadlocks: count(snapshot.deadlocks.len()), ..Summary::default() };
    for t in snapshot.threads() {
        if t.daemon {
            s.daemon += 1;
        }
        if t.is_virtual {
            s.virtual_count += 1;
        }
        *s.by_state.entry(t.state.clone()).or_default() += 1;
        *s.by_category.entry(t.category.clone()).or_default() += 1;
        if !t.top_frame.is_empty() {
            *s.by_top_frame.entry(t.top_frame.clone()).or_default() += 1;
        }
        if t.category == WAIT_MONITOR && !t.lock.is_empty() {
            *s.monitor_locks.entry(t.lock.clone()).or_default() += 1;
        }
    }
    s
}

/// Go's `FilterThreads`.
pub fn filter_threads(snapshot: &Snapshot, filter: &Filter) -> Vec<Thread> {
    snapshot.threads().iter().filter(|t| thread_matches(t, filter)).cloned().collect()
}

fn thread_matches(t: &Thread, f: &Filter) -> bool {
    matches_kind(t, f) && matches_text(t, f) && matches_state(t, f)
}

fn matches_kind(t: &Thread, f: &Filter) -> bool {
    if !f.include_daemon && t.daemon {
        return false;
    }
    !f.virtual_only || t.is_virtual
}

fn matches_text(t: &Thread, f: &Filter) -> bool {
    if !f.name_contains.is_empty() && !contains_fold(&t.name, &f.name_contains) {
        return false;
    }
    if !f.stack_contains.is_empty() && !contains_fold(&t.stack.join("\n"), &f.stack_contains) {
        return false;
    }
    if !f.lock_contains.is_empty() && !contains_fold(&t.lock, &f.lock_contains) {
        return false;
    }
    f.top_frame_contains.is_empty() || contains_fold(&t.top_frame, &f.top_frame_contains)
}

fn matches_state(t: &Thread, f: &Filter) -> bool {
    if !f.states.is_empty() && !f.states.contains(&t.state) {
        return false;
    }
    f.categories.is_empty() || f.categories.contains(&t.category)
}

fn contains_fold(s: &str, sub: &str) -> bool {
    spectra_macos::gostrings::go_to_lower(s).contains(&spectra_macos::gostrings::go_to_lower(sub))
}

/// Go's `DiffSnapshots`: stable identities (native id, then runtime id, then name) compared.
pub fn diff_snapshots(before: &Snapshot, after: &Snapshot) -> Diff {
    let mut diff = Diff {
        category_delta: delta(&summarize(before).by_category, &summarize(after).by_category),
        state_delta: delta(&summarize(before).by_state, &summarize(after).by_state),
        deadlock_delta: count(after.deadlocks.len()) - count(before.deadlocks.len()),
        ..Diff::default()
    };
    let before_by = index_threads(before.threads());
    let after_by = index_threads(after.threads());
    for (key, t) in &after_by {
        let Some(prev) = before_by.get(key) else {
            diff.added.push(t.clone());
            continue;
        };
        if prev.state != t.state || prev.category != t.category || prev.top_frame != t.top_frame {
            diff.state_changed.push(Change {
                name: t.name.clone(),
                runtime_id: t.runtime_id.clone(),
                native_id: t.native_id.clone(),
                before_state: prev.state.clone(),
                after_state: t.state.clone(),
                before_cat: prev.category.clone(),
                after_cat: t.category.clone(),
                before_top: prev.top_frame.clone(),
                after_top: t.top_frame.clone(),
            });
        }
    }
    for (key, t) in &before_by {
        if !after_by.contains_key(key) {
            diff.removed.push(t.clone());
        }
    }
    diff.added.sort_by_key(thread_key);
    diff.removed.sort_by_key(thread_key);
    // Same-named threads tie-break on their ids: `after_by` iterates in hash order.
    diff.state_changed
        .sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.native_id.cmp(&b.native_id)).then_with(|| a.runtime_id.cmp(&b.runtime_id)));
    diff
}

/// Go's `BuildTimeline`.
pub fn build_timeline(snapshots: &[Snapshot]) -> Timeline {
    let points = snapshots
        .iter()
        .map(|s| {
            let sum = summarize(s);
            TimelinePoint {
                captured_at: s.captured_at,
                total: sum.total,
                by_category: sum.by_category,
                by_state: sum.by_state,
                virtual_count: sum.virtual_count,
                deadlocks: sum.deadlocks,
            }
        })
        .collect();
    Timeline { points }
}

/// Later threads with the same key replace earlier ones, as Go's map assignment does.
fn index_threads(threads: &[Thread]) -> HashMap<String, Thread> {
    threads.iter().map(|t| (thread_key(t), t.clone())).collect()
}

fn thread_key(t: &Thread) -> String {
    if !t.native_id.is_empty() {
        return format!("native:{}", t.native_id);
    }
    if !t.runtime_id.is_empty() {
        return format!("runtime:{}", t.runtime_id);
    }
    format!("name:{}", t.name)
}

fn delta(before: &BTreeMap<String, i64>, after: &BTreeMap<String, i64>) -> BTreeMap<String, i64> {
    let mut out = after.clone();
    for (k, v) in before {
        *out.entry(k.clone()).or_default() -= v;
    }
    out
}

/// Go's `RuntimeIDFromInt`: empty for 0.
pub fn runtime_id_from_int(id: i64) -> String {
    if id == 0 { String::new() } else { id.to_string() }
}

#[cfg(test)]
mod tests;

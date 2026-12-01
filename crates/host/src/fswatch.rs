//! "What keeps writing here?" (Go's `internal/fswatch`): a directory tree snapshotted on an
//! interval, consecutive snapshots diffed into created, modified and removed events. The tree is
//! read through a [`Tree`] and the loop runs on the caller's clock and sleep, so a recorded run
//! replays from a sequence of snapshots. This is Go's polling mechanism; a push backend
//! (FSEvents, inotify) is separate work.

mod root;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;

use serde::Serialize;
use spectra_base::clock::Clock;
use spectra_base::fs::{FileType, Fs};
use spectra_base::gojson::{self, GoDuration, GoTime};

use crate::goerr;
use crate::pressure::gopath;

pub use root::resolve_root;

pub const KIND_CREATED: &str = "created";
pub const KIND_MODIFIED: &str = "modified";
pub const KIND_REMOVED: &str = "removed";

/// The default bound on tracked entries.
pub const DEFAULT_MAX_ENTRIES: i64 = 200_000;

/// The most events kept for the result; counts and rankings still cover every event.
const MAX_KEPT_EVENTS: usize = 50_000;

/// Shown in text and JSON output.
pub const LIMITATIONS: [&str; 3] = [
    "polling misses files that appear and vanish between polls",
    "multiple writes within one interval count as one modification",
    "holders are the processes with the file open when the watch ended, not necessarily the writers",
];

pub const ENTRY_FILE: &str = "file";
pub const ENTRY_DIR: &str = "dir";
pub const ENTRY_SYMLINK: &str = "symlink";
pub const ENTRY_OTHER: &str = "other";

/// One directory entry with its own (lstat) metadata, never a symlink target's.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    /// Devices, sockets, pipes and the like.
    pub is_other: bool,
    pub size: i64,
    /// Seconds and nanoseconds since the Unix epoch.
    pub mod_time: Option<(i64, u32)>,
}

fn entry_kind(e: &Entry) -> &'static str {
    if e.is_symlink {
        ENTRY_SYMLINK
    } else if e.is_dir {
        ENTRY_DIR
    } else if e.is_other {
        ENTRY_OTHER
    } else {
        ENTRY_FILE
    }
}

/// A failed listing, with Go's text; `not_exist` is `errors.Is(err, fs.ErrNotExist)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeError {
    pub message: String,
    pub not_exist: bool,
}

impl fmt::Display for TreeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// The filesystem seam (Go's `FS`): a listing must not follow symlinks for its entries.
pub trait Tree {
    fn read_dir(&self, path: &str) -> Result<Vec<Entry>, TreeError>;
}

/// The real tree over an [`Fs`] (Go's `OSFS`).
pub struct FsTree<'a>(pub &'a dyn Fs);

impl Tree for FsTree<'_> {
    fn read_dir(&self, path: &str) -> Result<Vec<Entry>, TreeError> {
        let des = self.0.read_dir(Path::new(path)).map_err(|e| TreeError {
            message: format!("read dir {path}: {}", goerr::path_error("open", path, &e)),
            not_exist: e.kind() == std::io::ErrorKind::NotFound,
        })?;
        let mut out = Vec::with_capacity(des.len());
        for de in des {
            let p = gopath::join(&[path, &de.name]);
            let info = match self.0.symlink_metadata(Path::new(&p)) {
                // Vanished between listing and stat.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                // Listable but not statable (mode 0400): an empty listing would read as mass
                // removal, so the directory is unreadable.
                Err(e) => {
                    return Err(TreeError { message: format!("stat {p}: {}", goerr::path_error("lstat", &p, &e)), not_exist: false });
                }
                Ok(info) => info,
            };
            out.push(Entry {
                name: de.name,
                is_dir: info.file_type == FileType::Dir,
                is_symlink: info.file_type == FileType::Symlink,
                is_other: info.file_type == FileType::Other,
                size: i64::try_from(info.len).unwrap_or(i64::MAX),
                mod_time: info.modified,
            });
        }
        Ok(out)
    }
}

/// The tracked state of one path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    pub size: i64,
    pub mod_time: Option<(i64, u32)>,
    pub kind: &'static str,
}

/// The tracked state of a tree, in pre-order (a directory, then its children, names sorted per
/// directory). When `truncated`, `last` is the final tracked path and everything after it in
/// that order is untracked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub entries: HashMap<String, Meta>,
    pub unreadable: HashSet<String>,
    pub truncated: bool,
    pub last: String,
}

/// Why a snapshot failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TakeError {
    /// Ctrl-C ended the scan (Go's `scan interrupted: context canceled`).
    Interrupted,
    /// The root could not be read.
    Tree(TreeError),
}

impl fmt::Display for TakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TakeError::Interrupted => f.write_str("scan interrupted: context canceled"),
            TakeError::Tree(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for TakeError {}

/// Go's `pathLess`: component-wise, so a directory precedes its children and `a.b` follows all
/// of `a/...`.
pub fn path_less(a: &str, b: &str) -> bool {
    let (aa, bb): (Vec<&str>, Vec<&str>) = (a.split('/').collect(), b.split('/').collect());
    for (x, y) in aa.iter().zip(&bb) {
        if x != y {
            return x < y;
        }
    }
    aa.len() < bb.len()
}

/// Go's `Take`: walks `root` without following symlinks, tracking at most `limit` entries.
/// Unreadable subdirectories go in `unreadable`; an unreadable root is an error. Ctrl-C is
/// checked before every directory read, and an interrupted scan is an error, never a partial
/// snapshot.
pub fn take(tree: &dyn Tree, root: &str, limit: i64, interrupted: &dyn Fn() -> bool) -> Result<Snapshot, TakeError> {
    let mut snap = Snapshot::default();
    if interrupted() {
        return Err(TakeError::Interrupted);
    }
    let sorted = |mut es: Vec<Entry>| {
        es.sort_by(|a, b| a.name.cmp(&b.name));
        es
    };
    let root_entries = tree.read_dir(root).map_err(TakeError::Tree)?;
    let mut stack: Vec<(String, Vec<Entry>, usize)> = vec![(root.to_string(), sorted(root_entries), 0)];
    while let Some(top) = stack.last_mut() {
        if top.2 >= top.1.len() {
            stack.pop();
            continue;
        }
        let e = top.1[top.2].clone();
        top.2 += 1;
        if snap.entries.len() as i64 >= limit {
            snap.truncated = true;
            break;
        }
        let p = gopath::join(&[&top.0, &e.name]);
        let kind = entry_kind(&e);
        snap.entries.insert(p.clone(), Meta { size: e.size, mod_time: e.mod_time, kind });
        snap.last.clone_from(&p);
        if kind != ENTRY_DIR {
            continue;
        }
        if interrupted() {
            return Err(TakeError::Interrupted);
        }
        match tree.read_dir(&p) {
            Err(_) => {
                snap.unreadable.insert(p);
            }
            Ok(sub) => stack.push((p, sorted(sub), 0)),
        }
    }
    if interrupted() {
        return Err(TakeError::Interrupted);
    }
    Ok(snap)
}

/// One observed change. `entry_kind` is the kind at the path (the old kind for a removal).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Event {
    #[serde(rename = "event")]
    pub kind: &'static str,
    #[serde(rename = "kind")]
    pub entry_kind: &'static str,
    pub path: String,
    pub time: GoTime,
    pub size: i64,
}

/// Go's `cutoff`: the last path both snapshots vouch for, when either is truncated.
fn cutoff(prev: &Snapshot, next: &Snapshot) -> Option<String> {
    let mut cut: Option<String> = None;
    for s in [prev, next] {
        if !s.truncated {
            continue;
        }
        if cut.as_deref().is_none_or(|c| path_less(&s.last, c)) {
            cut = Some(s.last.clone());
        }
    }
    cut
}

/// Go's `underAny`: whether a proper ancestor of `p` is in `set`.
fn under_any(set: &HashSet<String>, p: &str) -> bool {
    if set.is_empty() {
        return false;
    }
    let mut d = gopath::dir(p);
    loop {
        if set.contains(&d) {
            return true;
        }
        let parent = gopath::dir(&d);
        if parent == d {
            return false;
        }
        d = parent;
    }
}

fn event_rank(k: &str) -> u8 {
    match k {
        KIND_REMOVED => 0,
        KIND_CREATED => 1,
        _ => 2,
    }
}

/// Go's `Diff`: the changes between two snapshots at `t`, in path order. Directory mtime changes
/// only echo child creates and removes, so they are ignored; a change of kind at one path is a
/// removal then a creation. With a truncated snapshot only paths up to the smaller cut-off are
/// compared, and paths under a directory unreadable in the snapshot that would show them are not
/// reported.
pub fn diff(prev: &Snapshot, next: &Snapshot, t: GoTime) -> Vec<Event> {
    let cut = cutoff(prev, next);
    let tracked = |p: &str| cut.as_deref().is_none_or(|c| !path_less(c, p));
    let ev = |kind, entry_kind, path: &str, size| Event { kind, entry_kind, path: path.to_string(), time: t, size };
    let mut evs = Vec::new();
    for (p, m) in &next.entries {
        if !tracked(p) {
            continue;
        }
        match prev.entries.get(p) {
            None => {
                if !under_any(&prev.unreadable, p) {
                    evs.push(ev(KIND_CREATED, m.kind, p, m.size));
                }
            }
            Some(old) if old.kind != m.kind => {
                evs.push(ev(KIND_REMOVED, old.kind, p, old.size));
                evs.push(ev(KIND_CREATED, m.kind, p, m.size));
            }
            Some(old) if m.kind != ENTRY_DIR && (m.size != old.size || m.mod_time != old.mod_time) => {
                evs.push(ev(KIND_MODIFIED, m.kind, p, m.size));
            }
            Some(_) => {}
        }
    }
    for (p, old) in &prev.entries {
        if !tracked(p) || next.entries.contains_key(p) || under_any(&next.unreadable, p) {
            continue;
        }
        evs.push(ev(KIND_REMOVED, old.kind, p, old.size));
    }
    evs.sort_by(|a, b| a.path.cmp(&b.path).then(event_rank(a.kind).cmp(&event_rank(b.kind))));
    evs
}

/// A process holding a path open.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Holder {
    pub pid: i64,
    pub command: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub mode: String,
}

/// A path with its event count.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Busy {
    pub path: String,
    pub events: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub exists: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub holders: Vec<Holder>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub holder_error: String,
}

/// Events by kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub created: i64,
    pub modified: i64,
    pub removed: i64,
}

/// A watch, aggregated.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub counts: Counts,
    pub total_events: i64,
    pub busiest_files: Vec<Busy>,
    pub busiest_dirs: Vec<Busy>,
    pub distinct_files: i64,
    pub distinct_dirs: i64,
    pub tracked_entries: i64,
    pub truncated: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub truncation_note: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub events_dropped: i64,
    /// Set by the caller when holder lookup could not see every holder (non-root, timed out or
    /// interrupted).
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub holders_incomplete: bool,
}

/// What [`run`] returns (Go's `Result`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct WatchResult {
    pub root: String,
    pub duration_ms: i64,
    pub interval_ms: i64,
    pub polls: i64,
    pub polls_failed: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub warnings: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub ended_reason: String,
    pub events: Vec<Event>,
    pub summary: Summary,
    #[serde(rename = "limitations")]
    pub limits: Vec<String>,
}

/// What [`run`] watches with (Go's `Config`).
pub struct Config<'a> {
    pub root: String,
    pub interval: GoDuration,
    pub duration: GoDuration,
    pub top: usize,
    pub max_entries: i64,
    pub tree: &'a dyn Tree,
    pub clock: &'a dyn Clock,
    /// The zone event times are shown in (Go's `time.Local`).
    pub tz: &'a jiff::tz::TimeZone,
    /// Waits `d`; `Err` when Ctrl-C ended the wait.
    pub sleep: &'a dyn Fn(GoDuration) -> Result<(), ()>,
    /// Whether Ctrl-C has been pressed (Go's `ctx.Err() != nil`).
    pub interrupted: &'a dyn Fn() -> bool,
}

/// Receives each event and warning as it is raised (Go's `Emit` and `Warn`).
pub trait Observer {
    fn event(&mut self, e: &Event);
    fn warning(&mut self, msg: &str);
}

/// An observer that ignores everything (JSON mode).
pub struct Quiet;

impl Observer for Quiet {
    fn event(&mut self, _: &Event) {}
    fn warning(&mut self, _: &str) {}
}

/// Go's `Run`: watches `cfg.root` until `cfg.duration` elapses or Ctrl-C. The error is only for
/// a failed first snapshot. A poll whose root cannot be read is skipped and counted in
/// `polls_failed`; a root that no longer exists ends the watch.
pub fn run(cfg: &Config<'_>, obs: &mut dyn Observer) -> Result<WatchResult, TakeError> {
    let now = || crate::process::in_zone(cfg.tz, cfg.clock.now());
    let start = cfg.clock.now();
    let elapsed = || i64::try_from(cfg.clock.now().as_nanosecond() - start.as_nanosecond()).unwrap_or(i64::MAX);
    let mut prev = take(cfg.tree, &cfg.root, cfg.max_entries, cfg.interrupted)?;
    let mut res = WatchResult {
        root: cfg.root.clone(),
        interval_ms: cfg.interval.0 / 1_000_000,
        limits: LIMITATIONS.iter().map(|s| (*s).to_string()).collect(),
        ..WatchResult::default()
    };
    let mut w = Watcher { res: &mut res, obs, acc: Accumulator::default(), warned: HashSet::new(), dropped: 0 };
    w.warn(&prev);
    let mut truncated = prev.truncated;
    while !(cfg.interrupted)() {
        let remaining = cfg.duration.0 - elapsed();
        if remaining <= 0 {
            break;
        }
        if (cfg.sleep)(GoDuration(cfg.interval.0.min(remaining))).is_err() {
            break;
        }
        let next = match take(cfg.tree, &cfg.root, cfg.max_entries, cfg.interrupted) {
            Ok(n) => n,
            Err(e) => {
                if (cfg.interrupted)() {
                    break; // abandon the partial scan; do not diff it
                }
                if let TakeError::Tree(te) = &e
                    && te.not_exist
                {
                    w.res.ended_reason = format!("watched path no longer exists: {e}");
                    break;
                }
                w.res.polls_failed += 1;
                continue;
            }
        };
        w.res.polls += 1;
        truncated = truncated || next.truncated;
        w.warn(&next);
        w.record(diff(&prev, &next, now()));
        prev = next;
    }
    let (acc, dropped) = (std::mem::take(&mut w.acc), w.dropped);
    res.duration_ms = elapsed() / 1_000_000;
    res.summary = acc.summary(cfg.top, &prev);
    res.summary.events_dropped = dropped;
    res.summary.truncated = truncated;
    if truncated {
        res.summary.truncation_note = format!(
            "tree exceeded --max-entries ({}); {} entries tracked; changes to entries beyond the cap are not seen",
            cfg.max_entries,
            prev.entries.len()
        );
    }
    Ok(res)
}

struct Watcher<'a, 'o> {
    res: &'a mut WatchResult,
    obs: &'o mut dyn Observer,
    acc: Accumulator,
    warned: HashSet<String>,
    dropped: i64,
}

impl Watcher<'_, '_> {
    /// Each unreadable directory is reported once.
    fn warn(&mut self, snap: &Snapshot) {
        let mut fresh: Vec<&String> = snap.unreadable.iter().filter(|d| !self.warned.contains(*d)).collect();
        fresh.sort();
        for d in fresh {
            self.warned.insert(d.clone());
            let msg = format!("directory {d} is unreadable; changes under it are not seen");
            self.obs.warning(&msg);
            self.res.warnings.push(msg);
        }
    }

    fn record(&mut self, evs: Vec<Event>) {
        for ev in evs {
            self.acc.add(&ev);
            self.obs.event(&ev);
            if self.res.events.len() < MAX_KEPT_EVENTS {
                self.res.events.push(ev);
            } else {
                self.dropped += 1;
            }
        }
    }
}

#[derive(Default)]
struct Accumulator {
    counts: Counts,
    total: i64,
    files: HashMap<String, i64>,
    dirs: HashMap<String, i64>,
}

impl Accumulator {
    fn add(&mut self, ev: &Event) {
        match ev.kind {
            KIND_CREATED => self.counts.created += 1,
            KIND_MODIFIED => self.counts.modified += 1,
            _ => self.counts.removed += 1,
        }
        self.total += 1;
        if ev.entry_kind != ENTRY_DIR {
            *self.files.entry(ev.path.clone()).or_default() += 1;
        }
        *self.dirs.entry(gopath::dir(&ev.path)).or_default() += 1;
    }

    fn summary(&self, top: usize, last: &Snapshot) -> Summary {
        let mut s = Summary {
            counts: self.counts,
            total_events: self.total,
            tracked_entries: last.entries.len() as i64,
            distinct_files: self.files.len() as i64,
            distinct_dirs: self.dirs.len() as i64,
            busiest_files: rank(&self.files, top),
            busiest_dirs: rank(&self.dirs, top),
            ..Summary::default()
        };
        for f in &mut s.busiest_files {
            // Tracked metadata is lstat-based, so a symlink is never a file.
            f.exists = last.entries.get(&f.path).is_some_and(|m| m.kind == ENTRY_FILE);
        }
        s
    }
}

fn rank(m: &HashMap<String, i64>, top: usize) -> Vec<Busy> {
    let mut out: Vec<Busy> = m.iter().map(|(p, n)| Busy { path: p.clone(), events: *n, ..Busy::default() }).collect();
    out.sort_by(|a, b| b.events.cmp(&a.events).then_with(|| a.path.cmp(&b.path)));
    out.truncate(top);
    out
}

#[cfg(test)]
mod tests;

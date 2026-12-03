//! `completion/complete` (Go's `completion.go`): argument values for the prompts and the
//! artifact template, from the host's processes and JVMs, directories, stored snapshots and
//! stored artifacts.
//!
//! A process, JVM or snapshot listing is cached for [`TTL`] and refreshed in the background, so
//! a completion waits at most [`BUDGET`] for one: a slower listing answers from the last one,
//! or with nothing.

use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use jiff::Timestamp;
use serde::Serialize;
use serde_json::value::RawValue;
use spectra_base::fs::{FileType, Fs};
use spectra_host::pressure::gopath;

use crate::artifacts::{self, KINDS, MAX_DIR_SCAN};
use crate::ctx::{Cancel, lock};
use crate::params::Fields;
use crate::protocol::Protocol;
use crate::resources::encode;
use crate::wire::{CODE_INVALID_PARAMS, RpcError};

/// Go's `maxCompletions`: the values one completion returns.
pub const MAX_COMPLETIONS: usize = 50;
/// Go's `completionBudget`: how long one completion waits for a host listing.
pub const BUDGET: Duration = Duration::from_millis(150);
/// Go's `completionTTL`: how long a listing is reused.
pub const TTL: Duration = Duration::from_secs(2);

/// One candidate for a `pid` argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PidEntry {
    pub pid: i64,
    pub name: String,
}

type Load<T> = Arc<dyn Fn() -> Vec<T> + Send + Sync>;

struct ListState<T> {
    entries: Arc<Vec<T>>,
    at: Option<Timestamp>,
    inflight: bool,
    /// Counts finished refreshes, so a waiter sees one end.
    done: u64,
}

/// A host listing cached and refreshed in the background (Go's `listing`).
pub struct Listing<T> {
    state: Mutex<ListState<T>>,
    changed: Condvar,
}

impl<T> Default for Listing<T> {
    fn default() -> Self {
        Listing {
            state: Mutex::new(ListState { entries: Arc::new(Vec::new()), at: None, inflight: false, done: 0 }),
            changed: Condvar::new(),
        }
    }
}

impl<T: Send + Sync + 'static> Listing<T> {
    /// Starts a refresh unless one is running.
    fn refresh(self: &Arc<Self>, st: &mut ListState<T>, now: Timestamp, load: &Load<T>) {
        if st.inflight {
            return;
        }
        st.inflight = true;
        let (me, load) = (Arc::clone(self), Arc::clone(load));
        std::thread::spawn(move || {
            let entries = load();
            let mut st = lock(&me.state);
            st.entries = Arc::new(entries);
            st.at = Some(now);
            st.inflight = false;
            st.done += 1;
            me.changed.notify_all();
        });
    }

    /// Go's `warm`: a refresh nobody waits for, unless the listing was ever taken.
    pub fn warm(self: &Arc<Self>, now: Timestamp, load: &Load<T>) {
        let mut st = lock(&self.state);
        if st.at.is_none() {
            self.refresh(&mut st, now, load);
        }
    }

    /// Go's `get`: the cached listing, refreshed first when older than [`TTL`], waiting at most
    /// `budget` (or until `cancel` fires) for the refresh.
    pub fn get(self: &Arc<Self>, now: Timestamp, budget: Duration, cancel: &Cancel, load: &Load<T>) -> Arc<Vec<T>> {
        let mut st = lock(&self.state);
        if let Some(at) = st.at
            && now.duration_since(at) < jiff::SignedDuration::try_from(TTL).unwrap_or_default()
        {
            return Arc::clone(&st.entries);
        }
        self.refresh(&mut st, now, load);
        let seen = st.done;
        let mut left = budget;
        while st.done == seen && !left.is_zero() && !cancel.is_cancelled() {
            // Short slices, so a cancelled request stops waiting.
            let slice = left.min(Duration::from_millis(10));
            let (g, timeout) = self.changed.wait_timeout(st, slice).unwrap_or_else(|e| e.into_inner());
            st = g;
            if timeout.timed_out() {
                left -= slice;
            }
        }
        Arc::clone(&st.entries)
    }
}

/// The completion caches of one server.
#[derive(Default)]
pub struct Caches {
    pub procs: Arc<Listing<PidEntry>>,
    pub jvms: Arc<Listing<PidEntry>>,
    pub snapshots: Arc<Listing<String>>,
}

/// The process table as pid candidates (Go's `loadProcesses`).
pub fn load_processes(ctx: Arc<spectra_cli::api::Ctx>) -> Load<PidEntry> {
    Arc::new(move || {
        let report = spectra_cli::process::collect(&ctx, &spectra_cli::process::Options::default());
        match report.map(|r| r.view) {
            Ok(spectra_cli::process::View::Rows(rows)) => rows.into_iter().map(|p| PidEntry { pid: p.pid, name: p.command }).collect(),
            _ => Vec::new(),
        }
    })
}

/// Every JVM as a pid candidate (Go's `loadJVMs`).
pub fn load_jvms(ctx: Arc<spectra_cli::api::Ctx>) -> Load<PidEntry> {
    Arc::new(move || {
        let infos = spectra_cli::jvm::collect(&ctx, &spectra_cli::jvm::Options::default()).unwrap_or_default();
        infos.into_iter().map(|j| PidEntry { pid: j.pid, name: j.main_class }).collect()
    })
}

/// Go's `capValues`.
fn cap(mut values: Vec<String>) -> (Vec<String>, bool) {
    if values.len() > MAX_COMPLETIONS {
        values.truncate(MAX_COMPLETIONS);
        return (values, true);
    }
    (values, false)
}

/// Go's `strconv.Atoi` accepting the text.
fn is_int(s: &str) -> bool {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) && s.parse::<i64>().is_ok()
}

/// Go's `completePIDs` over a listing.
fn complete_pids(entries: &[PidEntry], prefix: &str) -> (Vec<String>, bool) {
    let numeric = is_int(prefix);
    let needle = prefix.to_lowercase();
    let mut pids: Vec<i64> = entries
        .iter()
        .filter(|e| {
            prefix.is_empty() || (numeric && e.pid.to_string().starts_with(prefix)) || (!numeric && e.name.to_lowercase().contains(&needle))
        })
        .map(|e| e.pid)
        .collect();
    pids.sort_unstable();
    cap(pids.into_iter().map(|p| p.to_string()).collect())
}

/// Go's `completeDirs`: directory names for an absolute (or `~`-relative) prefix. With no prefix
/// it offers the subdirectories of the home directory.
fn complete_dirs(fs: &dyn Fs, home: Option<String>, prefix: &str) -> (Vec<String>, bool) {
    let mut prefix = prefix.to_string();
    if prefix.starts_with('~') {
        let Some(home) = &home else { return (Vec::new(), false) };
        prefix = format!("{home}{}", &prefix[1..]);
    }
    if prefix.is_empty() {
        let Some(home) = &home else { return (Vec::new(), false) };
        prefix = format!("{home}/");
    }
    if !prefix.starts_with('/') {
        return (Vec::new(), false);
    }
    let (dir, base) = if prefix.ends_with('/') {
        (prefix.clone(), String::new())
    } else {
        let i = prefix.rfind('/').map_or(0, |i| i + 1);
        (prefix[..i].to_string(), prefix[i..].to_string())
    };
    let Ok(entries) = fs.read_dir(Path::new(&gopath::clean(&dir))) else { return (Vec::new(), false) };
    let mut out = Vec::new();
    for e in entries.into_iter().take(MAX_DIR_SCAN) {
        if !e.name.starts_with(&base) || (e.name.starts_with('.') && !base.starts_with('.')) {
            continue;
        }
        let full = gopath::join(&[&dir, &e.name]);
        let is_dir = match e.file_type {
            FileType::Dir => true,
            FileType::Symlink => fs.metadata(Path::new(&full)).is_ok_and(|m| m.file_type == FileType::Dir),
            _ => false,
        };
        if is_dir {
            out.push(full);
        }
    }
    out.sort();
    cap(out)
}

#[derive(Serialize)]
struct Details {
    #[serde(rename = "hasMore", skip_serializing_if = "std::ops::Not::not")]
    has_more: bool,
    values: Vec<String>,
}

#[derive(Serialize)]
struct Completion {
    completion: Details,
}

impl Protocol {
    /// Go's `completeSnapshotIDs`.
    fn complete_snapshot_ids(&self, cancel: &Cancel, prefix: &str) -> (Vec<String>, bool) {
        let store = Arc::clone(&self.snapshots);
        let load: Load<String> = Arc::new(move || store.snapshot_ids());
        let ids = self.caches.snapshots.get(self.wall.now(), self.budget, cancel, &load);
        cap(ids.iter().filter(|id| id.starts_with(prefix)).cloned().collect())
    }

    /// Go's `completeArtifact`: the `{kind}` and `{id}` variables of the artifact template; ids
    /// depend on the kind resolved earlier.
    fn complete_artifact(
        &self,
        cancel: &Cancel,
        name: &str,
        prefix: &str,
        context: Option<&std::collections::BTreeMap<String, String>>,
    ) -> (Vec<String>, bool) {
        match name {
            "kind" => (KINDS.iter().filter(|k| k.starts_with(prefix)).map(|k| (*k).to_string()).collect(), false),
            "id" => {
                let kind = context.and_then(|c| c.get("kind")).map_or("", String::as_str);
                if !artifacts::valid_kind(kind) {
                    return (Vec::new(), false);
                }
                if kind == artifacts::KIND_SNAPSHOT {
                    return self.complete_snapshot_ids(cancel, prefix);
                }
                cap(self.deps.artifacts.list_ids(kind, prefix))
            }
            _ => (Vec::new(), false),
        }
    }

    /// Go's `completeValues`.
    fn complete_values(&self, cancel: &Cancel, fields: &Fields) -> (Vec<String>, bool) {
        let argument = fields.obj("argument");
        let name = argument.map_or("", |a| a.str("name"));
        let prefix = argument.map_or("", |a| a.str("value"));
        let Some(reference) = fields.reference("ref") else { return (Vec::new(), false) };
        if reference.kind == "ref/resource" {
            if reference.uri != artifacts::URI_TEMPLATE {
                return (Vec::new(), false);
            }
            let context = fields.obj("context").and_then(|c| c.map("arguments"));
            return self.complete_artifact(cancel, name, prefix, context);
        }
        match name {
            "pid" => {
                let (listing, load) = if reference.kind == "ref/prompt" && reference.name == "jvm-memory-debug" {
                    (&self.caches.jvms, load_jvms(Arc::clone(&self.deps.cli)))
                } else {
                    (&self.caches.procs, load_processes(Arc::clone(&self.deps.cli)))
                };
                let entries = listing.get(self.wall.now(), self.budget, cancel, &load);
                complete_pids(&entries, prefix)
            }
            "roots" | "under" => {
                let home = self.deps.cli.env.var("HOME").filter(|h| !h.is_empty());
                complete_dirs(self.deps.cli.fs.as_ref(), home, prefix)
            }
            "id_a" | "id_b" => self.complete_snapshot_ids(cancel, prefix),
            _ => (Vec::new(), false),
        }
    }

    /// `completion/complete`: go-sdk checks the required fields, then the handler answers;
    /// unknown arguments get an empty list.
    pub fn complete(&self, cancel: &Cancel, fields: &Fields) -> Result<Box<RawValue>, RpcError> {
        if fields.reference("ref").is_none() {
            return Err(RpcError::new(CODE_INVALID_PARAMS, "invalid params: missing required 'ref' field"));
        }
        if fields.obj("argument").is_none_or(|a| a.str("name").is_empty()) {
            return Err(RpcError::new(CODE_INVALID_PARAMS, "invalid params: missing required 'argument.name' field"));
        }
        let (values, has_more) = self.complete_values(cancel, fields);
        encode(&Completion { completion: Details { has_more, values } })
    }

    /// Go's `warmCompletions`: the process listing starts at the session's start.
    pub fn warm_completions(&self) {
        if self.warm {
            self.caches.procs.warm(self.wall.now(), &load_processes(Arc::clone(&self.deps.cli)));
        }
    }
}

#[cfg(test)]
mod tests;

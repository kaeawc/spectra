//! A model-based test of the engine's persistence (#1220): random sequences of ingest, app
//! metadata, persist (at fresh, equal and earlier timestamps), keep_snapshots variants and
//! close-and-reopen on one store, run against the real engine and a reference model (the
//! saved snapshot timestamps and the last accepted one). Invariants are checked after every
//! step; a failure prints the operation sequence so far.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bolero::{TypeGenerator, check};
use spectra_base::clock::FakeClock;
use spectra_base::idgen::Sequence;
use spectra_store::store::{Db, Options};

use super::*;

const DEVICE: &str = "device-sm";
/// Operations per generated sequence.
const MAX_OPS: usize = 40;

#[derive(Debug, Clone, Copy, TypeGenerator)]
enum Keep {
    Unlimited,
    One,
    Two,
    Three,
}

impl Keep {
    fn get(self) -> Option<u32> {
        match self {
            Keep::Unlimited => None,
            Keep::One => Some(1),
            Keep::Two => Some(2),
            Keep::Three => Some(3),
        }
    }
}

#[derive(Debug, Clone, Copy, TypeGenerator)]
enum At {
    /// Later than every timestamp this run has used.
    Fresh(u8),
    /// The last accepted persist's timestamp again.
    Equal,
    /// Slightly before the last accepted one (or before the newest stored one on a fresh engine).
    Earlier(u8),
}

#[derive(Debug, Clone, Copy, TypeGenerator)]
enum Op {
    SetApp(u8),
    Ingest(u8),
    Persist(At),
    /// Drop the engine and open a new one on the same store.
    Reopen(Keep),
    /// A config with `keep_snapshots: Some(0)` is refused and the running engine is unaffected.
    RejectedKeepZero,
    /// A resolved connection to a tracker host, so persists raise issues (with `intel`).
    Tracker(u8),
    /// Acknowledge (even) or dismiss (odd) one of the store's open or acknowledged issues.
    Triage(u8),
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!("spectra-mobile-sm-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&dir);
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `ids` is the run's one issue-id sequence: a fresh one per reopen would hand out ids the
/// store already holds.
fn options(ids: &Arc<Sequence>) -> Options {
    let start = jiff::Timestamp::from_second(1_700_000_000).expect("time");
    Options { clock: Some(Arc::new(FakeClock::new(start))), ids: Some(ids.clone()) }
}

fn open(path: &str, keep: Option<u32>, ids: &Arc<Sequence>) -> Result<Engine, MobileError> {
    let config =
        EngineConfig { store_path: Some(path.to_string()), device_id: DEVICE.into(), keep_snapshots: keep, ..EngineConfig::default() };
    Engine::with_store_options(config, options(ids))
}

/// What the store should hold, and what the engine accepted last.
#[derive(Default)]
struct Model {
    /// Snapshot timestamp to the report stored under it. A persist at a timestamp already stored
    /// is refused (a restarted engine has no last-persist, so the store is checked instead).
    saved: BTreeMap<u64, String>,
    /// The running engine's last accepted persist; reset by a reopen.
    last: Option<u64>,
    /// The newest accepted persist of the run, across reopens.
    latest: Option<u64>,
    /// Every accepted persist of the run, pruned or not.
    accepted: BTreeSet<u64>,
    /// Every timestamp the run has used, accepted or not.
    max_used: u64,
    keep: Option<u32>,
}

impl Model {
    /// The store after a persist at `ts`: the new snapshot, then the newest `keep - 1` others.
    fn save(&mut self, ts: u64, report: String) {
        self.saved.entry(ts).or_insert(report);
        if let Some(keep) = self.keep {
            let keep = keep as usize;
            let others: Vec<u64> = self.saved.keys().rev().copied().filter(|t| *t != ts).take(keep - 1).collect();
            self.saved.retain(|t, _| *t == ts || others.contains(t));
        }
    }

    fn timestamp(&self, at: At) -> u64 {
        let anchor = self.last.or_else(|| self.saved.keys().next_back().copied()).unwrap_or(T0);
        match at {
            At::Fresh(d) => self.max_used.max(T0) + 1 + u64::from(d % 5),
            At::Equal => anchor,
            At::Earlier(d) => anchor.saturating_sub(1 + u64::from(d % 8)).max(1),
        }
    }
}

struct Run {
    _dir: TempDir,
    path: String,
    ids: Arc<Sequence>,
    engine: Engine,
    model: Model,
    log: Vec<String>,
    clock: u64,
    /// Whether the last step was an accepted persist.
    pruned: bool,
}

impl Run {
    fn new() -> Run {
        let dir = TempDir::new();
        let path = dir.0.join("mobile.db").display().to_string();
        let ids = Arc::new(Sequence::new("issue"));
        let engine = open(&path, None, &ids).expect("engine");
        Run { _dir: dir, path, ids, engine, model: Model::default(), log: Vec::new(), clock: T0, pruned: false }
    }

    fn fail(&self, what: &str) -> ! {
        panic!("{what}\nafter operations:\n  {}", self.log.join("\n  "));
    }

    fn step(&mut self, op: Op) {
        self.log.push(format!("{op:?}"));
        self.pruned = false;
        match op {
            Op::SetApp(b) => {
                let uid = 10_000 + u32::from(b % 3);
                self.engine.set_app_metadata(AppMetadata { uid, app_id: format!("com.example.a{uid}"), ..AppMetadata::default() });
            }
            Op::Ingest(b) => {
                self.clock += 1_000;
                let src = (CLIENT, 40_000 + u16::from(b % 4));
                let uid = Some(10_000 + u32::from(b % 3));
                self.engine.ingest_packet(udp4(src, (AD_ADDR, 9_999), b"x"), self.clock, uid);
            }
            Op::Persist(at) => self.persist(at),
            Op::Reopen(keep) => {
                let engine = open(&self.path, keep.get(), &self.ids).unwrap_or_else(|e| self.fail(&format!("reopen: {e}")));
                self.engine = engine;
                self.model.last = None;
                self.model.keep = keep.get();
            }
            Op::Tracker(b) => {
                self.clock += 1_000;
                let host = ["t.appsflyer.com", "googleads.g.doubleclick.net"][usize::from(b % 2)];
                resolve_and_connect(
                    &self.engine,
                    self.clock,
                    host,
                    TRACKER_ADDR,
                    41_000 + u16::from(b % 4),
                    Some(10_000 + u32::from(b % 3)),
                );
            }
            Op::Triage(b) => {
                let db = Db::open(std::path::Path::new(&self.path)).expect("store");
                let live: Vec<_> = db
                    .list_issues(DEVICE, "")
                    .expect("issues")
                    .into_iter()
                    .filter(|r| r.status == "open" || r.status == "acknowledged")
                    .collect();
                if !live.is_empty() {
                    let status = if b % 2 == 0 { "acknowledged" } else { "dismissed" };
                    db.update_issue_status(&live[usize::from(b) % live.len()].id, status).expect("triage");
                }
            }
            Op::RejectedKeepZero => {
                let err = open(&self.path, Some(0), &self.ids).err();
                if err != Some(MobileError::InvalidConfig("keep_snapshots must be at least 1".into())) {
                    self.fail(&format!("keep_snapshots 0 gave {err:?}"));
                }
            }
        }
        self.check();
    }

    fn persist(&mut self, at: At) {
        let ts = self.model.timestamp(at);
        self.log.push(format!("  -> persist at {ts}"));
        self.model.max_used = self.model.max_used.max(ts);
        let report = self.engine.report_json(ts).expect("report");
        let result = self.engine.persist(ts);
        let rejected = self.model.last.is_some_and(|last| ts <= last) || self.model.saved.contains_key(&ts);
        match (result, rejected) {
            (Ok(_), false) => {
                self.model.save(ts, report);
                self.model.last = Some(ts);
                self.model.latest = Some(ts);
                self.model.accepted.insert(ts);
                self.pruned = true;
            }
            (Err(MobileError::InvalidTimestamp(_)), true) => {}
            (other, _) => self.fail(&format!("persist at {ts} (rejected expected: {rejected}) returned {other:?}")),
        }
    }

    /// The invariants, against what the store holds right now.
    fn check(&self) {
        let db = Db::open(std::path::Path::new(&self.path)).unwrap_or_else(|e| self.fail(&format!("open store: {e}")));
        let rows = db.list_snapshots(DEVICE).expect("snapshots");
        let stored: BTreeSet<u64> = rows.iter().filter(|r| r.kind == "mobile").map(|r| snapshot_ts(&r.id)).collect();
        if let Some(ts) = &self.model.latest
            && !stored.contains(ts)
        {
            self.fail(&format!("the newest saved snapshot {ts} is gone; store has {stored:?}"));
        }
        // Pruning runs inside a persist, so a reopen with a smaller keep_snapshots only takes
        // effect at the next accepted one.
        if let Some(keep) = self.model.keep
            && self.pruned
            && stored.len() > keep as usize
        {
            self.fail(&format!("{} snapshots remain with keep_snapshots {keep}: {stored:?}", stored.len()));
        }
        let expected: BTreeSet<u64> = self.model.saved.keys().copied().collect();
        if stored != expected {
            self.fail(&format!("store holds {stored:?}, model expects {expected:?}"));
        }
        for (ts, report) in &self.model.saved {
            let json = db.get_snapshot_json(&format!("mobile-{DEVICE}-{ts}")).expect("json").expect("stored");
            if json != report.as_bytes() {
                self.fail(&format!("the stored report at {ts} differs from the one persisted"));
            }
        }
        self.check_read_back(&db);
    }

    /// The engine's read-back (#1269) agrees with the model and with the store's own rows.
    fn check_read_back(&self, db: &Db) {
        let read = |since, until| self.engine.stored_reports(since, until).unwrap_or_else(|e| self.fail(&format!("stored_reports: {e}")));
        let json = |reports: Vec<Report>| -> Vec<String> { reports.iter().map(|r| serde_json::to_string(r).expect("json")).collect() };
        let all: Vec<String> = self.model.saved.values().cloned().collect();
        if json(read(0, u64::MAX)) != all {
            self.fail("stored_reports over every time differs from the persisted reports, oldest first");
        }
        for ts in self.model.saved.keys() {
            if json(read(*ts, *ts)) != [self.model.saved[ts].clone()] {
                self.fail(&format!("stored_reports({ts}, {ts}) is not the one report persisted then"));
            }
        }
        if let (Some(first), Some(last)) = (self.model.saved.keys().next(), self.model.saved.keys().next_back())
            && first < last
        {
            let inner: Vec<String> = self.model.saved.range(first + 1..*last).map(|(_, r)| r.clone()).collect();
            if json(read(first + 1, last - 1)) != inner {
                self.fail(&format!(
                    "stored_reports({}, {}) is not the reports strictly between the oldest and newest",
                    first + 1,
                    last - 1
                ));
            }
        }
        let issues = self.engine.stored_issues().unwrap_or_else(|e| self.fail(&format!("stored_issues: {e}")));
        let live: Vec<(String, bool)> = db
            .list_issues(DEVICE, "")
            .expect("issues")
            .into_iter()
            .filter(|r| r.status == "open" || r.status == "acknowledged")
            .map(|r| (r.id, r.status == "acknowledged"))
            .collect();
        // As sets: issues touched by one persist share updated_at, and SQLite leaves ties unordered.
        let mut got: Vec<(String, bool)> = issues.iter().map(|i| (i.id.clone(), i.acknowledged)).collect();
        let mut live = live;
        got.sort();
        live.sort();
        if got != live {
            self.fail(&format!("stored_issues {issues:?} are not the store's open and acknowledged issues {live:?}"));
        }
        if let Some(i) = issues
            .iter()
            .find(|i| !self.model.accepted.contains(&i.first_seen_micros) || !self.model.accepted.contains(&i.last_seen_micros))
        {
            self.fail(&format!("issue {i:?} names a persist that was never accepted; accepted: {:?}", self.model.accepted));
        }
    }
}

fn snapshot_ts(id: &str) -> u64 {
    id.rsplit('-').next().and_then(|t| t.parse().ok()).expect("mobile snapshot id ends in its timestamp")
}

fn run(ops: &[Op]) {
    let mut run = Run::new();
    for op in ops.iter().take(MAX_OPS) {
        run.step(*op);
    }
}

#[test]
fn persistence_matches_the_reference_model() {
    check!().with_type::<Vec<Op>>().with_iterations(100).for_each(|ops| run(ops));
}

/// The #1204 shape, kept as a plain case: a restarted engine persists older than what is stored.
#[test]
fn a_rolled_back_clock_keeps_the_just_saved_snapshot() {
    use Op::{Persist, Reopen};
    run(&[Persist(At::Fresh(0)), Persist(At::Fresh(0)), Reopen(Keep::Two), Persist(At::Earlier(7)), Persist(At::Fresh(1))]);
}

/// #1240: a restarted engine persisting at an already-stored timestamp is refused, not dropped.
#[test]
fn a_persist_at_a_stored_timestamp_after_reopen_is_refused() {
    use Op::{Persist, Reopen};
    run(&[Persist(At::Fresh(0)), Reopen(Keep::Two), Persist(At::Equal), Persist(At::Fresh(1))]);
}

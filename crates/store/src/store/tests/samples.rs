//! The ported sample-history tests: `jvm_samples_test.go`, `fd_samples_test.go`,
//! `nmt_samples_test.go`, `nmt_only_test.go`, `history_test.go`, `history_drift_test.go` and
//! the parts of `jvm_samples_{cancel,commit_race,discard}_test.go` a synchronous driver has.

use std::collections::BTreeMap;
use std::time::Duration;

use jiff::SignedDuration;
use spectra_base::gojson::GoTime;
use spectra_host::process::Info as ProcessInfo;
use spectra_jvm::jvm::{GcStats, Info as JvmInfo};

use super::{TempDir, fake_clock, open_test_db, open_test_db_with, t};
use crate::snapshot::history::{fd_samples_for, nmt_samples_for, samples_for};
use crate::snapshot::{FdSample, JvmSample, Snapshot};
use crate::store::samples::{AFTER_BEGIN_HOOK, proc_start_range};
use crate::store::{Db, Options};

const BASE: &str = "2026-05-08T10:00:00Z";

fn base() -> GoTime {
    t(BASE)
}

/// `BASE` plus `d`, in UTC.
fn plus(d: SignedDuration) -> GoTime {
    GoTime::utc(base().instant + d)
}

fn mins(n: i64) -> SignedDuration {
    SignedDuration::from_mins(n)
}

fn secs(n: i64) -> SignedDuration {
    SignedDuration::from_secs(n)
}

fn jvm(pid: i64, at: GoTime, old_gen_pct: f64) -> JvmSample {
    JvmSample { pid, at, old_gen_pct, ..JvmSample::default() }
}

fn fd(pid: i64, at: GoTime, open_fds: i64) -> FdSample {
    FdSample { pid, at, open_fds, ..FdSample::default() }
}

fn gc(oc: f64, ou: f64) -> Option<GcStats> {
    Some(GcStats { oc, ou, ..GcStats::default() })
}

fn proc_with(pid: i64, start: GoTime, open_fds: i64) -> ProcessInfo {
    ProcessInfo { pid, start_time: start, open_fds, ..ProcessInfo::default() }
}

fn cats(pairs: &[(&str, i64)]) -> BTreeMap<String, i64> {
    pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
}

fn count(db: &Db, sql: &str) -> i64 {
    db.with_connection(|c| c.query_row(sql, [], |r| r.get(0))).expect("count")
}

#[test]
fn save_and_get_jvm_samples() {
    let db = open_test_db();
    db.save_jvm_samples(&[
        JvmSample { fgc: 100, fgct: 5.0, heap_mb: 190, ..jvm(1127, base(), 70.0) },
        JvmSample { fgc: 102, fgct: 5.4, ..jvm(1127, plus(mins(1)), 80.0) },
        JvmSample { fgc: 105, fgct: 5.9, ..jvm(1127, plus(mins(2)), 90.0) },
        jvm(999, plus(mins(1)), 30.0),
    ])
    .expect("save");
    let got = db.get_recent_jvm_samples(1127, GoTime::zero(), 0).expect("get");
    assert_eq!(got.iter().map(|s| s.old_gen_pct).collect::<Vec<_>>(), [70.0, 80.0, 90.0]);
    assert_eq!(got[0].heap_mb, 190);
    assert_eq!(got[0].at, base());
}

#[test]
fn get_recent_jvm_samples_limit() {
    let db = open_test_db();
    for i in 0..10 {
        db.save_jvm_samples(&[jvm(7, plus(mins(i)), (i * 10) as f64)]).expect("save");
    }
    let got = db.get_recent_jvm_samples(7, GoTime::zero(), 3).expect("get");
    assert_eq!(got.iter().map(|s| s.old_gen_pct).collect::<Vec<_>>(), [70.0, 80.0, 90.0]);
}

#[test]
fn get_recent_jvm_samples_none() {
    let db = open_test_db();
    assert!(db.get_recent_jvm_samples(12345, GoTime::zero(), 0).expect("get").is_empty());
}

#[test]
fn save_jvm_samples_idempotent() {
    let db = open_test_db();
    db.save_jvm_samples(&[jvm(1, base(), 50.0)]).expect("first");
    db.save_jvm_samples(&[jvm(1, base(), 95.0)]).expect("upsert");
    let got = db.get_recent_jvm_samples(1, GoTime::zero(), 0).expect("get");
    assert_eq!(got.iter().map(|s| s.old_gen_pct).collect::<Vec<_>>(), [95.0]);
}

#[test]
fn save_jvm_samples_sub_second_distinct() {
    let db = open_test_db();
    let us = |n: i64| plus(SignedDuration::from_micros(n));
    db.save_jvm_samples(&[jvm(1, us(100), 60.0), jvm(1, us(200), 65.0), jvm(1, us(300), 70.0)]).expect("save");
    assert_eq!(db.get_recent_jvm_samples(1, GoTime::zero(), 0).expect("get").len(), 3);
}

#[test]
fn prune_jvm_samples() {
    let db = open_test_db_with(Options { clock: Some(fake_clock(BASE)), ids: None });
    let day = SignedDuration::from_hours(24);
    db.save_jvm_samples(&[
        jvm(1, plus(-day * 30), 10.0),
        jvm(1, plus(-day * 10), 20.0),
        jvm(1, plus(SignedDuration::from_hours(-1)), 90.0),
    ])
    .expect("save");
    assert_eq!(db.prune_jvm_samples(7).expect("prune"), 2);
    let got = db.get_recent_jvm_samples(1, GoTime::zero(), 0).expect("get");
    assert_eq!(got.iter().map(|s| s.old_gen_pct).collect::<Vec<_>>(), [90.0]);
}

#[test]
fn save_and_get_fd_samples() {
    let db = open_test_db();
    db.save_fd_samples(&[fd(1127, base(), 100), fd(1127, plus(mins(1)), 130), fd(1127, plus(mins(2)), 170), fd(999, plus(mins(1)), 30)])
        .expect("save");
    let got = db.get_recent_fd_samples(1127, GoTime::zero(), 0).expect("get");
    assert_eq!(got.iter().map(|s| s.open_fds).collect::<Vec<_>>(), [100, 130, 170]);
    assert_eq!(got[0].at, base());
}

#[test]
fn get_recent_fd_samples_limit() {
    let db = open_test_db();
    for i in 0..10 {
        db.save_fd_samples(&[fd(7, plus(mins(i)), i * 10)]).expect("save");
    }
    let got = db.get_recent_fd_samples(7, GoTime::zero(), 3).expect("get");
    assert_eq!(got.iter().map(|s| s.open_fds).collect::<Vec<_>>(), [70, 80, 90]);
}

#[test]
fn get_recent_fd_samples_none() {
    let db = open_test_db();
    assert!(db.get_recent_fd_samples(12345, GoTime::zero(), 0).expect("get").is_empty());
}

#[test]
fn save_fd_samples_idempotent() {
    let db = open_test_db();
    db.save_fd_samples(&[fd(1, base(), 50)]).expect("first");
    db.save_fd_samples(&[fd(1, base(), 95)]).expect("upsert");
    assert_eq!(db.get_recent_fd_samples(1, GoTime::zero(), 0).expect("get").iter().map(|s| s.open_fds).collect::<Vec<_>>(), [95]);
}

#[test]
fn prune_fd_samples() {
    let db = open_test_db_with(Options { clock: Some(fake_clock(BASE)), ids: None });
    let day = SignedDuration::from_hours(24);
    db.save_fd_samples(&[fd(1, plus(-day * 30), 10), fd(1, plus(-day * 10), 20), fd(1, plus(SignedDuration::from_hours(-1)), 90)])
        .expect("save");
    assert_eq!(db.prune_fd_samples(7).expect("prune"), 2);
    assert_eq!(db.get_recent_fd_samples(1, GoTime::zero(), 0).expect("get").iter().map(|s| s.open_fds).collect::<Vec<_>>(), [90]);
}

#[test]
fn attach_fd_history() {
    let db = open_test_db();
    db.save_fd_samples(&[fd(42, base(), 100), fd(42, plus(mins(1)), 130)]).expect("seed");
    let mut snap = Snapshot { taken_at: plus(mins(2)), processes: vec![proc_with(42, GoTime::zero(), 170)], ..Snapshot::default() };
    db.attach_fd_history(&mut snap).expect("attach");
    let got = fd_samples_for(&snap.fd_history, 42).expect("history");
    assert_eq!(got.iter().map(|s| s.open_fds).collect::<Vec<_>>(), [100, 130, 170]);
}

#[test]
fn attach_fd_history_no_open_fds() {
    let db = open_test_db();
    let mut snap = Snapshot { taken_at: base(), processes: vec![proc_with(42, GoTime::zero(), 0)], ..Snapshot::default() };
    db.attach_fd_history(&mut snap).expect("attach");
    assert!(snap.fd_history.is_empty());
}

#[test]
fn prune_samples_uses_injected_clock() {
    let clock = fake_clock(BASE);
    let db = open_test_db_with(Options { clock: Some(clock.clone()), ids: None });
    db.save_jvm_samples(&[jvm(1, base(), 10.0)]).expect("jvm");
    db.save_fd_samples(&[fd(1, base(), 10)]).expect("fd");
    clock.advance(Duration::from_secs(6 * 24 * 3600));
    assert_eq!((db.prune_jvm_samples(7).expect("jvm"), db.prune_fd_samples(7).expect("fd")), (0, 0));
    clock.advance(Duration::from_secs(2 * 24 * 3600));
    assert_eq!((db.prune_jvm_samples(7).expect("jvm"), db.prune_fd_samples(7).expect("fd")), (1, 1));
}

#[test]
fn attach_history_zero_taken_at_uses_injected_clock() {
    let db = open_test_db_with(Options { clock: Some(fake_clock(BASE)), ids: None });
    let mut snap = Snapshot {
        jvms: vec![JvmInfo { pid: 42, gc: gc(100.0, 50.0), ..JvmInfo::default() }],
        processes: vec![proc_with(42, GoTime::zero(), 17)],
        ..Snapshot::default()
    };
    db.attach_jvm_history(&mut snap).expect("jvm");
    db.attach_fd_history(&mut snap).expect("fd");
    assert_eq!(samples_for(&snap.jvm_history, 42).expect("jvm").iter().map(|s| s.at).collect::<Vec<_>>(), [base()]);
    assert_eq!(fd_samples_for(&snap.fd_history, 42).expect("fd").iter().map(|s| s.at).collect::<Vec<_>>(), [base()]);
}

#[test]
fn attach_jvm_history_reused_pid_does_not_inherit_samples() {
    let db = open_test_db();
    let dead = plus(SignedDuration::from_hours(-1));
    let new_start = plus(secs(90));
    db.save_jvm_samples(&[
        JvmSample { proc_start: dead, ..jvm(42, base(), 40.0) },
        JvmSample { proc_start: dead, ..jvm(42, plus(mins(1)), 60.0) },
    ])
    .expect("seed");
    let mut snap = Snapshot {
        taken_at: plus(mins(2)),
        processes: vec![proc_with(42, new_start, 0)],
        jvms: vec![JvmInfo { pid: 42, gc: gc(100.0, 80.0), ..JvmInfo::default() }],
        ..Snapshot::default()
    };
    db.attach_jvm_history(&mut snap).expect("attach");
    let got = samples_for(&snap.jvm_history, 42).expect("history");
    assert_eq!(got.len(), 1);
    assert_eq!((got[0].old_gen_pct, got[0].proc_start), (80.0, new_start));
    assert_eq!(db.get_recent_jvm_samples(42, dead, 0).expect("dead").len(), 2, "the dead process's samples keep their identity");
}

#[test]
fn attach_fd_history_reused_pid_does_not_inherit_samples() {
    let db = open_test_db();
    let dead = plus(SignedDuration::from_hours(-1));
    let new_start = plus(secs(90));
    db.save_fd_samples(&[
        FdSample { proc_start: dead, ..fd(42, base(), 100) },
        FdSample { proc_start: dead, ..fd(42, plus(mins(1)), 500) },
    ])
    .expect("seed");
    let mut snap = Snapshot { taken_at: plus(mins(2)), processes: vec![proc_with(42, new_start, 20)], ..Snapshot::default() };
    db.attach_fd_history(&mut snap).expect("attach");
    let got = fd_samples_for(&snap.fd_history, 42).expect("history");
    assert_eq!(got.len(), 1);
    assert_eq!((got[0].open_fds, got[0].proc_start), (20, new_start));
}

#[test]
fn attach_fd_history_same_process_accumulates() {
    let db = open_test_db();
    // Sub-second start precision must not split one process's history.
    let start = plus(SignedDuration::from_hours(-1) + SignedDuration::from_millis(250));
    for (i, fds) in [100, 200, 300].into_iter().enumerate() {
        let mut snap = Snapshot { taken_at: plus(mins(i as i64)), processes: vec![proc_with(42, start, fds)], ..Snapshot::default() };
        db.attach_fd_history(&mut snap).expect("attach");
        assert_eq!(fd_samples_for(&snap.fd_history, 42).map_or(0, |v| v.len()), i + 1);
    }
}

#[test]
fn attach_history_unknown_start_ignores_identified_samples() {
    let db = open_test_db();
    db.save_fd_samples(&[FdSample { proc_start: plus(SignedDuration::from_hours(-1)), ..fd(42, base(), 100) }, fd(42, plus(mins(1)), 110)])
        .expect("seed");
    let mut snap = Snapshot { taken_at: plus(mins(2)), processes: vec![proc_with(42, GoTime::zero(), 120)], ..Snapshot::default() };
    db.attach_fd_history(&mut snap).expect("attach");
    let got = fd_samples_for(&snap.fd_history, 42).expect("history");
    assert_eq!(got.iter().map(|s| s.open_fds).collect::<Vec<_>>(), [110, 120]);
}

/// Go's `sql.Open` on a raw database: builds a pre-migration schema before `Db::open`.
fn legacy_db(dir: &TempDir, name: &str, stmts: &[&str]) -> std::path::PathBuf {
    let path = dir.path().join(name);
    let raw = rusqlite::Connection::open(&path).expect("raw");
    for s in stmts {
        raw.execute_batch(s).unwrap_or_else(|e| panic!("legacy setup {s}: {e}"));
    }
    path
}

#[test]
fn migrate_adds_proc_start_to_legacy_sample_tables() {
    let dir = TempDir::new();
    let path = legacy_db(
        &dir,
        "legacy.db",
        &[
            "CREATE TABLE jvm_samples (pid INTEGER NOT NULL, at_nano INTEGER NOT NULL,
                old_gen_pct REAL NOT NULL DEFAULT 0, fgc INTEGER NOT NULL DEFAULT 0,
                fgct REAL NOT NULL DEFAULT 0, heap_mb INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (pid, at_nano))",
            "CREATE TABLE fd_samples (pid INTEGER NOT NULL, at_nano INTEGER NOT NULL,
                open_fds INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (pid, at_nano))",
            "INSERT INTO jvm_samples (pid, at_nano, old_gen_pct) VALUES (42, 1, 50)",
            "INSERT INTO fd_samples (pid, at_nano, open_fds) VALUES (42, 1, 10)",
        ],
    );
    let db = Db::open(&path).expect("open legacy");
    let jvms = db.get_recent_jvm_samples(42, GoTime::zero(), 0).expect("jvm");
    assert!(jvms.len() == 1 && jvms[0].proc_start.is_zero(), "{jvms:?}");
    let fds = db.get_recent_fd_samples(42, GoTime::zero(), 0).expect("fd");
    assert!(fds.len() == 1 && fds[0].proc_start.is_zero(), "{fds:?}");
    assert!(db.get_recent_fd_samples(42, base(), 0).expect("identified").is_empty(), "an identified process must not see legacy rows");
    drop(db);
    Db::open(&path).expect("reopening a migrated database is a no-op");
}

/// Makes every INSERT into `table` abort while reads keep working.
fn fail_inserts(db: &Db, table: &str) {
    db.with_connection(|c| {
        c.execute_batch(&format!(
            "CREATE TRIGGER fail_{table} BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT, 'injected write failure'); END"
        ))
    })
    .expect("install trigger");
}

#[test]
fn attach_jvm_history_failed_write_skips_history() {
    let db = open_test_db();
    db.save_jvm_samples(&[jvm(42, base(), 40.0), jvm(42, plus(mins(1)), 60.0)]).expect("seed");
    fail_inserts(&db, "jvm_samples");
    let mut snap = Snapshot {
        taken_at: plus(mins(2)),
        jvms: vec![JvmInfo { pid: 42, gc: gc(100.0, 80.0), ..JvmInfo::default() }],
        jvm_history: vec![jvm(42, GoTime::zero(), 99.0)],
        ..Snapshot::default()
    };
    let err = db.attach_jvm_history(&mut snap).expect_err("failed sample write");
    assert!(err.to_string().starts_with("store: save jvm samples: store: insert jvm_samples: "), "{err}");
    assert!(snap.jvm_history.is_empty(), "history must not load after a failed write");
}

#[test]
fn attach_fd_history_failed_write_skips_history() {
    let db = open_test_db();
    db.save_fd_samples(&[fd(42, base(), 100), fd(42, plus(mins(1)), 200)]).expect("seed");
    fail_inserts(&db, "fd_samples");
    let mut snap = Snapshot {
        taken_at: plus(mins(2)),
        processes: vec![proc_with(42, GoTime::zero(), 300)],
        fd_history: vec![fd(42, GoTime::zero(), 999)],
        ..Snapshot::default()
    };
    assert!(db.attach_fd_history(&mut snap).is_err());
    assert!(snap.fd_history.is_empty());
}

#[test]
fn attach_jvm_history_start_time_jitter_keeps_history() {
    let db = open_test_db();
    let start = plus(SignedDuration::from_hours(-1));
    for (i, jitter) in [0, 1, -1].into_iter().enumerate() {
        let mut snap = Snapshot {
            taken_at: plus(mins(i as i64)),
            processes: vec![proc_with(42, GoTime::utc(start.instant + secs(jitter)), 0)],
            jvms: vec![JvmInfo { pid: 42, gc: gc(100.0, 50.0), ..JvmInfo::default() }],
            ..Snapshot::default()
        };
        db.attach_jvm_history(&mut snap).expect("attach");
        assert_eq!(samples_for(&snap.jvm_history, 42).map_or(0, |v| v.len()), i + 1);
    }
}

#[test]
fn attach_fd_history_start_time_jitter_keeps_history() {
    let db = open_test_db();
    let start = plus(SignedDuration::from_hours(-1));
    for (i, jitter) in [0, 1, -1].into_iter().enumerate() {
        let mut snap = Snapshot {
            taken_at: plus(mins(i as i64)),
            processes: vec![proc_with(42, GoTime::utc(start.instant + secs(jitter)), 10 + i as i64)],
            ..Snapshot::default()
        };
        db.attach_fd_history(&mut snap).expect("attach");
        assert_eq!(fd_samples_for(&snap.fd_history, 42).map_or(0, |v| v.len()), i + 1);
    }
}

#[test]
fn history_distinct_lifetimes_and_unknown_stay_separate() {
    let db = open_test_db();
    let a = plus(SignedDuration::from_hours(-1));
    let b = GoTime::utc(a.instant + secs(10));
    db.save_jvm_samples(&[
        JvmSample { proc_start: a, ..jvm(7, base(), 0.0) },
        JvmSample { proc_start: b, ..jvm(7, plus(mins(1)), 0.0) },
        jvm(7, plus(mins(2)), 0.0),
    ])
    .expect("jvm");
    db.save_fd_samples(&[
        FdSample { proc_start: a, ..fd(7, base(), 0) },
        FdSample { proc_start: b, ..fd(7, plus(mins(1)), 0) },
        fd(7, plus(mins(2)), 0),
    ])
    .expect("fd");
    for (name, start) in [("a", a), ("b", b), ("unknown", GoTime::zero())] {
        let j = db.get_recent_jvm_samples(7, start, 0).expect("jvm");
        assert_eq!(j.len(), 1, "jvm {name}");
        assert_eq!(j[0].proc_start, start, "jvm {name}");
        let f = db.get_recent_fd_samples(7, start, 0).expect("fd");
        assert_eq!(f.len(), 1, "fd {name}");
        assert_eq!(f[0].proc_start, start, "fd {name}");
    }
}

#[test]
fn proc_start_range_bounds() {
    assert_eq!(proc_start_range(GoTime::zero()), (0, 0));
    let u = base().instant.as_second();
    assert_eq!(proc_start_range(base()), (u - 2, u + 2));
}

#[test]
fn attach_jvm_history_nmt_round_trip() {
    let db = open_test_db();
    db.save_jvm_samples(&[
        JvmSample { nmt_committed_kib: cats(&[("Internal", 1000), ("Thread", 500)]), ..jvm(42, base(), 0.0) },
        jvm(42, plus(mins(1)), 0.0),
    ])
    .expect("seed");
    let mut snap = Snapshot {
        taken_at: plus(mins(2)),
        jvms: vec![JvmInfo { pid: 42, gc: gc(100.0, 10.0), nmt_committed_kib: cats(&[("Internal", 3000)]), ..JvmInfo::default() }],
        ..Snapshot::default()
    };
    db.attach_jvm_history(&mut snap).expect("attach");
    let got = samples_for(&snap.jvm_history, 42).expect("history");
    assert_eq!(got.len(), 3);
    assert_eq!(got[0].nmt_committed_kib, cats(&[("Internal", 1000), ("Thread", 500)]));
    assert!(got[1].nmt_committed_kib.is_empty());
    assert_eq!(got[2].nmt_committed_kib, cats(&[("Internal", 3000)]));
}

#[test]
fn save_jvm_samples_nmt_upsert_and_clear() {
    let db = open_test_db();
    let save = |c: BTreeMap<String, i64>| db.save_jvm_samples(&[JvmSample { nmt_committed_kib: c, ..jvm(7, base(), 0.0) }]).expect("save");
    let load = || {
        let mut got = db.get_recent_jvm_samples(7, GoTime::zero(), 0).expect("get");
        assert_eq!(got.len(), 1);
        db.load_nmt_samples(7, &mut got).expect("nmt");
        got.remove(0).nmt_committed_kib
    };
    save(cats(&[("Class", 1)]));
    save(cats(&[("Class", 2)]));
    assert_eq!(load(), cats(&[("Class", 2)]));
    save(BTreeMap::new());
    assert!(load().is_empty());
}

#[test]
fn prune_jvm_samples_removes_nmt_rows() {
    let db = open_test_db_with(Options { clock: Some(fake_clock(BASE)), ids: None });
    let old = plus(SignedDuration::from_hours(-24 * 30));
    db.save_jvm_samples(&[
        JvmSample { nmt_committed_kib: cats(&[("Class", 1)]), ..jvm(1, old, 0.0) },
        JvmSample { nmt_committed_kib: cats(&[("Class", 2)]), ..jvm(1, base(), 0.0) },
    ])
    .expect("save");
    db.prune_jvm_samples(7).expect("prune");
    assert_eq!(count(&db, "SELECT COUNT(*) FROM jvm_nmt_samples"), 1);
}

#[test]
fn migrate_adds_nmt_samples_table() {
    let dir = TempDir::new();
    let path = legacy_db(
        &dir,
        "pre-nmt.db",
        &[
            "CREATE TABLE jvm_samples (pid INTEGER NOT NULL, proc_start_unix INTEGER NOT NULL DEFAULT 0,
                at_nano INTEGER NOT NULL, old_gen_pct REAL NOT NULL DEFAULT 0, fgc INTEGER NOT NULL DEFAULT 0,
                fgct REAL NOT NULL DEFAULT 0, heap_mb INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (pid, at_nano))",
            "INSERT INTO jvm_samples (pid, at_nano, old_gen_pct) VALUES (42, 1, 50)",
        ],
    );
    for pass in 0..2 {
        let db = Db::open(&path).unwrap_or_else(|e| panic!("open pass {pass}: {e}"));
        let mut got = db.get_recent_jvm_samples(42, GoTime::zero(), 0).expect("legacy rows");
        assert_eq!(got.len(), 1, "pass {pass}");
        db.load_nmt_samples(42, &mut got).expect("nmt");
        assert!(got[0].nmt_committed_kib.is_empty(), "pass {pass}");
    }
}

#[test]
fn attach_jvm_history_nmt_only_when_gc_unavailable() {
    let db = open_test_db();
    for i in 0..3_i64 {
        let mut snap = Snapshot {
            taken_at: plus(mins(i * 10)),
            jvms: vec![JvmInfo { pid: 42, nmt_committed_kib: cats(&[("Internal", 1000 * (i + 1))]), ..JvmInfo::default() }],
            ..Snapshot::default()
        };
        db.attach_jvm_history(&mut snap).expect("attach");
        if i < 2 {
            continue;
        }
        let got = nmt_samples_for(&snap.jvm_history, 42);
        assert_eq!(got.len(), 3);
        for (k, sm) in got.iter().enumerate() {
            assert!(sm.nmt_only && sm.nmt_committed_kib["Internal"] == 1000 * (k as i64 + 1), "sample {k}: {sm:?}");
        }
        assert!(samples_for(&snap.jvm_history, 42).is_none(), "GC trend samples exclude NMT-only");
    }
    assert_eq!(count(&db, "SELECT COUNT(*) FROM jvm_samples"), 0, "no zero GC rows");
}

#[test]
fn load_nmt_only_samples_tolerates_start_jitter() {
    let db = open_test_db();
    let start = plus(SignedDuration::from_hours(-1));
    for (i, jitter) in [0, 1, -1].into_iter().enumerate() {
        db.save_jvm_samples(&[JvmSample {
            proc_start: GoTime::utc(start.instant + secs(jitter)),
            nmt_only: true,
            nmt_committed_kib: cats(&[("Other", i as i64 + 1)]),
            ..jvm(42, plus(mins(i as i64)), 0.0)
        }])
        .expect("save");
    }
    assert_eq!(db.load_nmt_only_samples(42, GoTime::utc(start.instant + secs(1))).expect("jitter").len(), 3);
    assert!(db.load_nmt_only_samples(42, GoTime::utc(start.instant + mins(10))).expect("far").is_empty());
    assert!(db.load_nmt_only_samples(42, GoTime::zero()).expect("unknown").is_empty());
}

#[test]
fn load_nmt_only_samples_isolated_by_process_lifetime() {
    let db = open_test_db();
    let start = plus(SignedDuration::from_hours(-1));
    db.save_jvm_samples(&[JvmSample {
        proc_start: start,
        nmt_only: true,
        nmt_committed_kib: cats(&[("Other", 5)]),
        ..jvm(42, base(), 0.0)
    }])
    .expect("save");
    assert_eq!(db.load_nmt_only_samples(42, start).expect("own").len(), 1);
    assert!(db.load_nmt_only_samples(42, plus(SignedDuration::from_hours(-2))).expect("other").is_empty());
}

/// Go's `TestSaveJVMSamples_PanicRollsBackAndPoolStaysUsable`: a panic inside the open
/// transaction rolls it back and leaves the connection usable.
#[test]
fn save_jvm_samples_panic_rolls_back_and_connection_stays_usable() {
    let db = open_test_db();
    AFTER_BEGIN_HOOK.with(|h| *h.borrow_mut() = Some(Box::new(|| panic!("boom"))));
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| db.save_jvm_samples(&[jvm(1, t("1970-01-01T00:00:01Z"), 0.0)])));
    AFTER_BEGIN_HOOK.with(|h| *h.borrow_mut() = None);
    assert!(caught.is_err());
    assert!(db.with_connection(|c| c.is_autocommit()), "connection left inside a transaction");
    db.save_jvm_samples(&[jvm(2, t("1970-01-01T00:00:02Z"), 1.0)]).expect("save after panic");
    // The one connection keeps its per-connection pragmas (Go re-checks them on a replacement).
    assert_eq!((count(&db, "PRAGMA foreign_keys"), count(&db, "PRAGMA synchronous")), (1, 1));
}

/// Go's `TestSaveJVMSamples_CommitWaitsForReaderThenSucceeds`: a commit delayed by another
/// connection's read succeeds once the reader finishes, and busy_timeout is left as set.
#[test]
fn save_jvm_samples_commit_waits_for_reader_then_succeeds() {
    let dir = TempDir::new();
    let path = dir.path().join("spectra.db");
    let db = Db::open(&path).expect("open");
    db.with_connection(|c| c.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA busy_timeout=60000")).expect("pragmas");
    let reader = rusqlite::Connection::open(&path).expect("reader");
    reader.execute_batch("BEGIN").expect("begin");
    let _: i64 = reader.query_row("SELECT count(*) FROM jvm_samples", [], |r| r.get(0)).expect("select");
    let release = std::thread::spawn(move || {
        #[allow(clippy::disallowed_methods)]
        std::thread::sleep(Duration::from_millis(200));
        reader.execute_batch("ROLLBACK").expect("rollback");
    });
    db.save_jvm_samples(&[jvm(1, t("1970-01-01T00:00:01Z"), 1.0)]).expect("save");
    release.join().expect("reader thread");
    assert_eq!(count(&db, "PRAGMA busy_timeout"), 60000);
    assert_eq!(count(&db, "SELECT count(*) FROM jvm_samples"), 1);
}

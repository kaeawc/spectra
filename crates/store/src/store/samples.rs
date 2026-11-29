//! Per-process sample history for trend rules: jvm_samples (+ the jvm_nmt_samples side table)
//! and fd_samples.

use std::collections::BTreeMap;

use rusqlite::{Connection, params};
use spectra_base::gojson::{self, GoTime};

use super::{Db, Error, days_before_nano, from_unix_nano, join_errors, unix_nano, unix_seconds};
use crate::snapshot::{
    FdSample, JvmSample, Snapshot, fd_sample_from, jvm_sample_from, nmt_sample_from, process_start, process_starts_by_pid,
};

/// How far a stored `proc_start_unix` may differ from a queried start and still be the same
/// process lifetime (Go's `procStartTolerance`, 2s): Linux start times drift by about a second.
const PROC_START_TOLERANCE_SECS: i64 = 2;

/// The default number of recent samples read per process lifetime (Go's `defaultSampleLimit`).
const DEFAULT_SAMPLE_LIMIT: i64 = 60;

/// Go's `procStartUnix`: the `proc_start_unix` value, 0 for unknown.
fn proc_start_unix(t: GoTime) -> i64 {
    if t.is_zero() { 0 } else { unix_seconds(t.instant) }
}

/// Go's `procStartRange`: the inclusive `proc_start_unix` bounds matching `t`; unknown matches
/// only unknown.
pub(crate) fn proc_start_range(t: GoTime) -> (i64, i64) {
    match proc_start_unix(t) {
        0 => (0, 0),
        u => (u - PROC_START_TOLERANCE_SECS, u + PROC_START_TOLERANCE_SECS),
    }
}

/// Go's `procStartTime`.
fn proc_start_time(unix: i64) -> GoTime {
    if unix == 0 {
        return GoTime::zero();
    }
    jiff::Timestamp::from_second(unix).map(GoTime::utc).unwrap_or_default()
}

fn limit_or_default(limit: i64) -> i64 {
    if limit <= 0 { DEFAULT_SAMPLE_LIMIT } else { limit }
}

#[cfg(test)]
thread_local! {
    /// Runs inside the open jvm_samples transaction (Go's `testHookAfterBegin`).
    pub(crate) static AFTER_BEGIN_HOOK: std::cell::RefCell<Option<Box<dyn Fn()>>> = const { std::cell::RefCell::new(None) };
}

fn run_after_begin_hook() {
    #[cfg(test)]
    AFTER_BEGIN_HOOK.with(|h| {
        if let Some(f) = h.borrow().as_ref() {
            f();
        }
    });
}

impl Db {
    /// Go's `SaveJVMSamples`: upserts samples keyed by (pid, at in nanoseconds) in one
    /// `BEGIN IMMEDIATE` transaction. NMT-only samples write only the NMT side table.
    pub fn save_jvm_samples(&self, samples: &[JvmSample]) -> Result<(), Error> {
        if samples.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| Error::wrap("store: begin jvm_samples", super::sqlite_text(&e)))?;
        run_after_begin_hook();
        save_jvm_sample_rows(&tx, samples)?;
        tx.commit().map_err(|e| Error::wrap("store: commit jvm_samples", super::sqlite_text(&e)))
    }

    /// Go's `loadNMTSamples`: fills each sample's NMT categories from jvm_nmt_samples. Rows that
    /// fail to decode are skipped.
    pub(crate) fn load_nmt_samples(&self, pid: i64, samples: &mut [JvmSample]) -> Result<(), Error> {
        let (Some(first), Some(last)) = (samples.first(), samples.last()) else { return Ok(()) };
        let (lo, hi) = (unix_nano(first.at.instant), unix_nano(last.at.instant));
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT at_nano, committed_json FROM jvm_nmt_samples WHERE pid=? AND at_nano BETWEEN ? AND ?")?;
        let rows = stmt.query_map(params![pid, lo, hi], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        let mut by_at: BTreeMap<i64, BTreeMap<String, i64>> = BTreeMap::new();
        for row in rows {
            let (at, raw) = row?;
            if let Ok(cats) = decode_nmt(&raw) {
                by_at.insert(at, cats);
            }
        }
        for s in samples.iter_mut() {
            s.nmt_committed_kib = by_at.get(&unix_nano(s.at.instant)).cloned().unwrap_or_default();
        }
        Ok(())
    }

    /// Go's `loadNMTOnlySamples`: the NMT-only samples (no jvm_samples row) of one process
    /// lifetime, oldest first, capped at the default window.
    pub(crate) fn load_nmt_only_samples(&self, pid: i64, proc_start: GoTime) -> Result<Vec<JvmSample>, Error> {
        let (lo, hi) = proc_start_range(proc_start);
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT at_nano, committed_json FROM jvm_nmt_samples
             WHERE pid=? AND proc_start_unix BETWEEN ? AND ?
               AND at_nano NOT IN (
                   SELECT at_nano FROM jvm_samples
                   WHERE pid=? AND proc_start_unix BETWEEN ? AND ?)
             ORDER BY at_nano DESC LIMIT ?",
        )?;
        let rows =
            stmt.query_map(params![pid, lo, hi, pid, lo, hi, DEFAULT_SAMPLE_LIMIT], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (at, raw) = row?;
            let Ok(cats) = decode_nmt(&raw) else { continue };
            if cats.is_empty() {
                continue;
            }
            out.push(JvmSample {
                pid,
                proc_start,
                at: from_unix_nano(at),
                nmt_committed_kib: cats,
                nmt_only: true,
                ..JvmSample::default()
            });
        }
        out.reverse();
        Ok(out)
    }

    /// Go's `GetRecentJVMSamples`: up to `limit` (0 means 60) samples of the process lifetime
    /// (pid, proc_start), oldest first. Starts match within 2s; an unknown (zero) start matches
    /// only samples whose start was also unknown.
    pub fn get_recent_jvm_samples(&self, pid: i64, proc_start: GoTime, limit: i64) -> Result<Vec<JvmSample>, Error> {
        let (lo, hi) = proc_start_range(proc_start);
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT pid, proc_start_unix, at_nano, old_gen_pct, fgc, fgct, heap_mb
             FROM jvm_samples WHERE pid=? AND proc_start_unix BETWEEN ? AND ?
             ORDER BY at_nano DESC LIMIT ?",
        )?;
        let rows = stmt.query_map(params![pid, lo, hi, limit_or_default(limit)], |r| {
            Ok(JvmSample {
                pid: r.get(0)?,
                proc_start: proc_start_time(r.get(1)?),
                at: from_unix_nano(r.get(2)?),
                old_gen_pct: r.get(3)?,
                fgc: r.get(4)?,
                fgct: r.get(5)?,
                heap_mb: r.get(6)?,
                ..JvmSample::default()
            })
        })?;
        let mut out = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        out.reverse();
        Ok(out)
    }

    /// Go's `AttachJVMHistory`: saves the snapshot's JVMs as samples, then loads each pid's
    /// recent window into `snap.jvm_history`. A failed save leaves the history empty and loads
    /// nothing; per-pid read failures skip that pid and are joined into the error.
    pub fn attach_jvm_history(&self, snap: &mut Snapshot) -> Result<(), Error> {
        if snap.jvms.is_empty() {
            return Ok(());
        }
        snap.jvm_history = Vec::new();
        let now = self.sample_time(snap);
        let starts = process_starts_by_pid(&snap.processes);
        let start_of = |pid: i64| starts.get(&pid).copied().unwrap_or_default();
        let current: Vec<JvmSample> = snap
            .jvms
            .iter()
            .filter_map(|j| {
                jvm_sample_from(j, now).or_else(|| nmt_sample_from(j, now)).map(|sm| JvmSample { proc_start: start_of(j.pid), ..sm })
            })
            .collect();
        self.save_jvm_samples(&current).map_err(|e| Error::wrap("store: save jvm samples", e))?;

        let mut history = Vec::new();
        let mut errs = Vec::new();
        for j in &snap.jvms {
            let mut samples = match self.get_recent_jvm_samples(j.pid, start_of(j.pid), 0) {
                Ok(s) => s,
                Err(e) => {
                    errs.push(Error::wrap(&format!("store: load jvm samples for pid {}", j.pid), e));
                    continue;
                }
            };
            if let Err(e) = self.load_nmt_samples(j.pid, &mut samples) {
                errs.push(Error::wrap(&format!("store: load nmt samples for pid {}", j.pid), e));
            }
            let only = self.load_nmt_only_samples(j.pid, start_of(j.pid)).unwrap_or_else(|e| {
                errs.push(Error::wrap(&format!("store: load nmt-only samples for pid {}", j.pid), e));
                Vec::new()
            });
            history.extend(merge_by_time(samples, only));
        }
        snap.jvm_history = history;
        join_errors(errs)
    }

    /// Go's `sampleTime`: the snapshot's time, or the clock when it has none.
    fn sample_time(&self, snap: &Snapshot) -> GoTime {
        if snap.taken_at.is_zero() { GoTime::utc(self.now()) } else { snap.taken_at }
    }

    /// Go's `PruneJVMSamples`: rows older than `keep_days` (0 keeps 7), NMT rows included;
    /// returns the jvm_samples rows removed.
    pub fn prune_jvm_samples(&self, keep_days: i64) -> Result<i64, Error> {
        let keep_days = if keep_days <= 0 { 7 } else { keep_days };
        let cutoff = days_before_nano(self.now(), keep_days);
        let conn = self.conn();
        let n = conn.execute("DELETE FROM jvm_samples WHERE at_nano < ?", [cutoff])?;
        conn.execute("DELETE FROM jvm_nmt_samples WHERE at_nano < ?", [cutoff])?;
        Ok(i64::try_from(n).unwrap_or(i64::MAX))
    }

    /// Go's `SaveFDSamples`: upserts samples keyed by (pid, at in nanoseconds).
    pub fn save_fd_samples(&self, samples: &[FdSample]) -> Result<(), Error> {
        if samples.is_empty() {
            return Ok(());
        }
        self.in_tx(|tx| {
            for sm in samples {
                tx.execute(
                    "INSERT INTO fd_samples (pid, proc_start_unix, at_nano, open_fds)
                     VALUES (?,?,?,?)
                     ON CONFLICT(pid, at_nano) DO UPDATE SET
                        proc_start_unix=excluded.proc_start_unix,
                        open_fds=excluded.open_fds",
                    params![sm.pid, proc_start_unix(sm.proc_start), unix_nano(sm.at.instant), sm.open_fds],
                )?;
            }
            Ok(())
        })
    }

    /// Go's `GetRecentFDSamples`: as [`Db::get_recent_jvm_samples`], for open descriptors.
    pub fn get_recent_fd_samples(&self, pid: i64, proc_start: GoTime, limit: i64) -> Result<Vec<FdSample>, Error> {
        let (lo, hi) = proc_start_range(proc_start);
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT pid, proc_start_unix, at_nano, open_fds
             FROM fd_samples WHERE pid=? AND proc_start_unix BETWEEN ? AND ?
             ORDER BY at_nano DESC LIMIT ?",
        )?;
        let rows = stmt.query_map(params![pid, lo, hi, limit_or_default(limit)], |r| {
            Ok(FdSample { pid: r.get(0)?, proc_start: proc_start_time(r.get(1)?), at: from_unix_nano(r.get(2)?), open_fds: r.get(3)? })
        })?;
        let mut out = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        out.reverse();
        Ok(out)
    }

    /// Go's `AttachFDHistory`: as [`Db::attach_jvm_history`], for the processes' open-fd counts.
    pub fn attach_fd_history(&self, snap: &mut Snapshot) -> Result<(), Error> {
        if snap.processes.is_empty() {
            return Ok(());
        }
        snap.fd_history = Vec::new();
        let now = self.sample_time(snap);
        let current: Vec<FdSample> = snap.processes.iter().filter_map(|p| fd_sample_from(p, now)).collect();
        if current.is_empty() {
            return Ok(());
        }
        self.save_fd_samples(&current).map_err(|e| Error::wrap("store: save fd samples", e))?;
        let mut history = Vec::new();
        let mut errs = Vec::new();
        for p in snap.processes.iter().filter(|p| p.open_fds > 0) {
            match self.get_recent_fd_samples(p.pid, process_start(p), 0) {
                Ok(s) => history.extend(s),
                Err(e) => errs.push(Error::wrap(&format!("store: load fd samples for pid {}", p.pid), e)),
            }
        }
        snap.fd_history = history;
        join_errors(errs)
    }

    /// Go's `PruneFDSamples`: rows older than `keep_days` (0 keeps 7).
    pub fn prune_fd_samples(&self, keep_days: i64) -> Result<i64, Error> {
        let keep_days = if keep_days <= 0 { 7 } else { keep_days };
        let n = self.conn().execute("DELETE FROM fd_samples WHERE at_nano < ?", [days_before_nano(self.now(), keep_days)])?;
        Ok(i64::try_from(n).unwrap_or(i64::MAX))
    }
}

fn save_jvm_sample_rows(conn: &Connection, samples: &[JvmSample]) -> Result<(), Error> {
    let mut stmt = conn
        .prepare(
            "INSERT INTO jvm_samples (pid, proc_start_unix, at_nano, old_gen_pct, fgc, fgct, heap_mb)
             VALUES (?,?,?,?,?,?,?)
             ON CONFLICT(pid, at_nano) DO UPDATE SET
                proc_start_unix=excluded.proc_start_unix,
                old_gen_pct=excluded.old_gen_pct,
                fgc=excluded.fgc,
                fgct=excluded.fgct,
                heap_mb=excluded.heap_mb",
        )
        .map_err(|e| Error::wrap("store: prepare jvm_samples", super::sqlite_text(&e)))?;
    for sm in samples {
        // NMT-only samples have unknown GC counters: no jvm_samples row, so GC trends never
        // see zeros.
        if !sm.nmt_only {
            stmt.execute(params![
                sm.pid,
                proc_start_unix(sm.proc_start),
                unix_nano(sm.at.instant),
                sm.old_gen_pct,
                sm.fgc,
                sm.fgct,
                sm.heap_mb
            ])
            .map_err(|e| Error::wrap("store: insert jvm_samples", super::sqlite_text(&e)))?;
        }
        save_nmt_sample(conn, sm).map_err(|e| Error::wrap("store: save nmt sample", e))?;
    }
    Ok(())
}

/// Go's `saveNMTSample`: upserts the categories, or clears a stale row when there are none.
fn save_nmt_sample(conn: &Connection, sm: &JvmSample) -> Result<(), Error> {
    let at = unix_nano(sm.at.instant);
    if sm.nmt_committed_kib.is_empty() {
        conn.execute("DELETE FROM jvm_nmt_samples WHERE pid=? AND at_nano=?", params![sm.pid, at])?;
        return Ok(());
    }
    let data = gojson::to_vec(&sm.nmt_committed_kib).map_err(|e| Error::wrap("store: encode nmt sample", e))?;
    conn.execute(
        "INSERT INTO jvm_nmt_samples (pid, proc_start_unix, at_nano, committed_json) VALUES (?,?,?,?)
         ON CONFLICT(pid, at_nano) DO UPDATE SET
            proc_start_unix=excluded.proc_start_unix,
            committed_json=excluded.committed_json",
        params![sm.pid, proc_start_unix(sm.proc_start), at, String::from_utf8_lossy(&data)],
    )?;
    Ok(())
}

/// Go's `json.Unmarshal` into `map[string]int64` (`null` decodes to no categories).
fn decode_nmt(raw: &str) -> Result<BTreeMap<String, i64>, serde_json::Error> {
    Ok(serde_json::from_str::<Option<BTreeMap<String, i64>>>(raw)?.unwrap_or_default())
}

/// Go's `mergeByTime`: two oldest-first slices into one, stably by time.
fn merge_by_time(a: Vec<JvmSample>, b: Vec<JvmSample>) -> Vec<JvmSample> {
    if b.is_empty() {
        return a;
    }
    let mut out = a;
    out.extend(b);
    out.sort_by_key(|s| s.at.instant);
    out
}

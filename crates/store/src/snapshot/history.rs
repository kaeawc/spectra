//! Compact per-pid samples kept across snapshots for trend rules (Go's `jvm_history.go`,
//! `fd_history.go` and `proc_identity.go`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use spectra_base::gojson::{self, GoTime};
use spectra_host::process::Info as ProcessInfo;
use spectra_jvm::jvm::Info as JvmInfo;

/// One historical point of JVM observability for one pid (Go's `JVMSample`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct JvmSample {
    pub pid: i64,
    /// Tells apart process lifetimes that share a reused pid; zero when the start was unknown.
    #[serde(skip_serializing_if = "GoTime::is_zero")]
    pub proc_start: GoTime,
    pub at: GoTime,
    pub old_gen_pct: f64,
    /// Cumulative full-GC count.
    pub fgc: i64,
    /// Cumulative full-GC seconds.
    pub fgct: f64,
    /// jstat OC + EC + survivors in MiB; 0 when unknown.
    pub heap_mb: i64,
    /// Committed KiB per Native Memory Tracking category; empty when NMT is off.
    #[serde(skip_serializing_if = "gojson::is_empty", deserialize_with = "gojson::null_as_zero")]
    pub nmt_committed_kib: BTreeMap<String, i64>,
    /// Taken when the GC counters were unavailable but NMT answered: its GC fields are unknown,
    /// not zero.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub nmt_only: bool,
}

/// One historical point of open-descriptor usage for one pid (Go's `FDSample`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FdSample {
    pub pid: i64,
    #[serde(skip_serializing_if = "GoTime::is_zero")]
    pub proc_start: GoTime,
    pub at: GoTime,
    pub open_fds: i64,
}

/// JVM samples, oldest first (Go's `JVMHistory`). Empty means "no history": rules fall back to
/// point-in-time checks.
pub type JvmHistory = Vec<JvmSample>;

/// Open-descriptor samples, oldest first (Go's `FDHistory`).
pub type FdHistory = Vec<FdSample>;

/// Go's `JVMHistory.SamplesFor`: `pid`'s samples in order, without NMT-only ones; `None` (Go's
/// nil) when there are none.
pub fn samples_for(h: &[JvmSample], pid: i64) -> Option<Vec<JvmSample>> {
    let out: Vec<JvmSample> = h.iter().filter(|s| s.pid == pid && !s.nmt_only).cloned().collect();
    (!out.is_empty()).then_some(out)
}

/// Go's `JVMHistory.NMTSamplesFor`: every sample of `pid` in order, NMT-only ones included.
pub fn nmt_samples_for(h: &[JvmSample], pid: i64) -> Vec<JvmSample> {
    h.iter().filter(|s| s.pid == pid).cloned().collect()
}

/// Go's `FDHistory.SamplesFor`: `pid`'s samples in order; `None` when there are none.
pub fn fd_samples_for(h: &[FdSample], pid: i64) -> Option<Vec<FdSample>> {
    let out: Vec<FdSample> = h.iter().filter(|s| s.pid == pid).cloned().collect();
    (!out.is_empty()).then_some(out)
}

/// `t` shown in UTC, like Go's `t.UTC()`.
fn utc(t: GoTime) -> GoTime {
    GoTime::utc(t.instant)
}

/// Go's `ProcessStart`: the start time that, with the pid, identifies one process lifetime,
/// in UTC and truncated to whole seconds (collectors differ in precision); zero when unknown.
pub fn process_start(p: &ProcessInfo) -> GoTime {
    let start = if p.start_time.is_zero() { p.started_at } else { p.start_time };
    if start.is_zero() {
        return GoTime::zero();
    }
    let secs = start.instant.as_second();
    // Go's Truncate rounds toward the zero time, which for instants after year 1 is flooring.
    let floored = if start.instant.subsec_nanosecond() < 0 { secs - 1 } else { secs };
    jiff::Timestamp::from_second(floored).map(GoTime::utc).unwrap_or_else(|_| utc(start))
}

/// Go's `ProcessStartsByPID`: each pid with a known start mapped to its [`process_start`].
pub fn process_starts_by_pid(procs: &[ProcessInfo]) -> BTreeMap<i64, GoTime> {
    procs
        .iter()
        .filter_map(|p| {
            let start = process_start(p);
            (!start.is_zero()).then_some((p.pid, start))
        })
        .collect()
}

/// Go's `NMTSampleFrom`: an NMT-only sample for a JVM with no GC stats but an NMT reading.
pub fn nmt_sample_from(j: &JvmInfo, at: GoTime) -> Option<JvmSample> {
    if j.gc.is_some() || j.nmt_committed_kib.is_empty() {
        return None;
    }
    Some(JvmSample { pid: j.pid, at: utc(at), nmt_committed_kib: j.nmt_committed_kib.clone(), nmt_only: true, ..JvmSample::default() })
}

/// Go's `JVMSampleFrom`: a sample from a live reading; `None` when the JVM has no GC stats.
pub fn jvm_sample_from(j: &JvmInfo, at: GoTime) -> Option<JvmSample> {
    let gc = j.gc.as_ref()?;
    let old_gen_pct = if gc.oc > 0.0 { gc.ou * 100.0 / gc.oc } else { 0.0 };
    let heap_kib = gc.oc + gc.ec + gc.s0c + gc.s1c;
    // Go's int64(float64) truncates toward zero.
    #[allow(clippy::cast_possible_truncation)]
    let heap_mb = (heap_kib as i64) / 1024;
    Some(JvmSample {
        pid: j.pid,
        at: utc(at),
        old_gen_pct,
        fgc: gc.fgc,
        fgct: gc.fgct,
        heap_mb,
        nmt_committed_kib: j.nmt_committed_kib.clone(),
        ..JvmSample::default()
    })
}

/// Go's `FDSampleFrom`: a sample from a live reading; `None` when the process reports no open
/// descriptors (shallow mode).
pub fn fd_sample_from(p: &ProcessInfo, at: GoTime) -> Option<FdSample> {
    if p.open_fds <= 0 {
        return None;
    }
    Some(FdSample { pid: p.pid, proc_start: process_start(p), at: utc(at), open_fds: p.open_fds })
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectra_jvm::jvm::GcStats;

    fn t(s: &str) -> GoTime {
        GoTime::parse_rfc3339(s).expect("time")
    }

    #[test]
    fn process_start_is_utc_and_whole_seconds() {
        let start = t("2026-05-08T10:00:00.75+01:00");
        let want = t("2026-05-08T09:00:00Z");
        for p in [ProcessInfo { start_time: start, ..ProcessInfo::default() }, ProcessInfo { started_at: start, ..ProcessInfo::default() }]
        {
            assert_eq!(process_start(&p), want);
        }
        assert!(process_start(&ProcessInfo::default()).is_zero());
    }

    #[test]
    fn process_starts_by_pid_skips_unknown() {
        let start = t("2026-05-08T10:00:00Z");
        let got = process_starts_by_pid(&[
            ProcessInfo { pid: 1, start_time: start, ..ProcessInfo::default() },
            ProcessInfo { pid: 2, ..ProcessInfo::default() },
        ]);
        assert_eq!(got, BTreeMap::from([(1, start)]));
    }

    #[test]
    fn fd_sample_from_carries_process_start() {
        let start = t("2026-05-08T10:00:00Z");
        let p = ProcessInfo { pid: 7, start_time: start, open_fds: 3, ..ProcessInfo::default() };
        let sm = fd_sample_from(&p, t("2026-05-08T11:00:00Z")).expect("sample");
        assert_eq!(sm.proc_start, start);
    }

    #[test]
    fn jvm_sample_from_copies_nmt_categories() {
        let mut info = JvmInfo {
            pid: 5,
            gc: Some(GcStats { oc: 10.0, ..GcStats::default() }),
            nmt_committed_kib: BTreeMap::from([("Thread".to_string(), 64)]),
            ..JvmInfo::default()
        };
        let s = jvm_sample_from(&info, t("1970-01-01T00:01:40Z")).expect("sample");
        assert_eq!(s.nmt_committed_kib["Thread"], 64);
        info.nmt_committed_kib.insert("Thread".to_string(), 999);
        assert_eq!(s.nmt_committed_kib["Thread"], 64, "sample must not alias the live map");
    }

    fn jvm(pid: i64, at: &str, old_gen_pct: f64) -> JvmSample {
        JvmSample { pid, at: t(at), old_gen_pct, ..JvmSample::default() }
    }

    #[test]
    fn jvm_history_samples_for() {
        let h = vec![
            jvm(10, "2026-05-07T12:00:00Z", 70.0),
            jvm(11, "2026-05-07T12:00:00Z", 50.0),
            jvm(10, "2026-05-07T12:01:00Z", 80.0),
            jvm(10, "2026-05-07T12:02:00Z", 90.0),
        ];
        let got = samples_for(&h, 10).expect("samples");
        assert_eq!(got.iter().map(|s| s.old_gen_pct).collect::<Vec<_>>(), [70.0, 80.0, 90.0]);
        assert_eq!(samples_for(&[jvm(10, "2026-05-07T12:00:00Z", 50.0)], 99), None);
        assert_eq!(samples_for(&[], 10), None);
    }

    #[test]
    fn jvm_history_nmt_samples_for_keeps_nmt_only() {
        let mut only = jvm(10, "2026-05-07T12:01:00Z", 0.0);
        only.nmt_only = true;
        let h = vec![jvm(10, "2026-05-07T12:00:00Z", 1.0), only];
        assert_eq!(samples_for(&h, 10).map(|v| v.len()), Some(1));
        assert_eq!(nmt_samples_for(&h, 10).len(), 2);
    }

    fn fd(pid: i64, at: &str, open_fds: i64) -> FdSample {
        FdSample { pid, at: t(at), open_fds, ..FdSample::default() }
    }

    #[test]
    fn fd_history_samples_for() {
        let h = vec![
            fd(10, "2026-05-07T12:00:00Z", 100),
            fd(11, "2026-05-07T12:00:00Z", 50),
            fd(10, "2026-05-07T12:01:00Z", 120),
            fd(10, "2026-05-07T12:02:00Z", 140),
        ];
        let got = fd_samples_for(&h, 10).expect("samples");
        assert_eq!(got.iter().map(|s| s.open_fds).collect::<Vec<_>>(), [100, 120, 140]);
        assert_eq!(fd_samples_for(&[fd(10, "2026-05-07T12:00:00Z", 50)], 99), None);
        assert_eq!(fd_samples_for(&[], 10), None);
    }

    #[test]
    fn fd_sample_from_normalizes_to_utc() {
        let at = t("2026-05-08T10:00:00-06:00");
        let sm = fd_sample_from(&ProcessInfo { pid: 42, open_fds: 128, ..ProcessInfo::default() }, at).expect("sample");
        assert_eq!((sm.pid, sm.open_fds), (42, 128));
        assert_eq!(sm.at.instant, at.instant);
        assert_eq!(sm.at.offset, jiff::tz::Offset::UTC);
    }

    #[test]
    fn fd_sample_from_skips_no_descriptors() {
        for open_fds in [0, -1] {
            assert_eq!(fd_sample_from(&ProcessInfo { pid: 42, open_fds, ..ProcessInfo::default() }, GoTime::zero()), None);
        }
    }
}

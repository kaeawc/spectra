//! Runtime-neutral process telemetry (Go's `internal/telemetry`): the snapshot types, re-exported
//! from `spectra_jvm::telemetry` where the JVM adapter that fills them was ported first, and the
//! live collector, the per-subject rings live UI clients replay (Go's `live.go`).

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use spectra_base::gojson::GoTime;

pub use spectra_jvm::telemetry::*;

/// The in-memory replay window live UI clients get (Go's `DefaultLiveRetainWindow`).
pub const DEFAULT_LIVE_RETAIN_WINDOW: Duration = Duration::from_secs(30 * 60);

/// One sample per second over the window (Go's `defaultLiveMaxSamples`).
const LIVE_MAX_SAMPLES: usize = 30 * 60;

/// Go's `Subject.Key`: what a subject's ring is keyed by.
pub fn subject_key(s: &Subject) -> String {
    if !s.kind.is_empty() && s.pid > 0 {
        format!("{}:pid:{}", s.kind, s.pid)
    } else if !s.bundle_id.is_empty() {
        format!("bundle:{}", s.bundle_id)
    } else if !s.path.is_empty() {
        format!("path:{}", s.path)
    } else if !s.name.is_empty() {
        format!("name:{}", s.name)
    } else {
        "unknown".to_string()
    }
}

/// A runtime-specific chart sample (Go's `LiveSample`).
pub trait LiveSample: Send + Sync {
    fn telemetry_subject(&self) -> Subject;
    fn telemetry_taken_at(&self) -> GoTime;
}

/// A fixed-size ring of the newest samples (Go's `liveRing`).
struct Ring {
    samples: Vec<Arc<dyn LiveSample>>,
    head: usize,
}

impl Ring {
    fn add(&mut self, s: Arc<dyn LiveSample>) {
        if self.samples.len() < LIVE_MAX_SAMPLES {
            self.samples.push(s);
        } else {
            self.samples[self.head] = s;
            self.head = (self.head + 1) % LIVE_MAX_SAMPLES;
        }
    }

    /// Oldest first, the newest `limit` when `limit` > 0.
    fn recent(&self, limit: usize) -> Vec<Arc<dyn LiveSample>> {
        let (newer, older) = self.samples.split_at(self.head);
        let all: Vec<Arc<dyn LiveSample>> = older.iter().chain(newer).cloned().collect();
        if limit > 0 && all.len() > limit { all[all.len() - limit..].to_vec() } else { all }
    }

    fn newest(&self) -> Option<Arc<dyn LiveSample>> {
        self.recent(1).pop()
    }
}

/// Live telemetry rings keyed by subject (Go's `LiveCollector`).
#[derive(Default)]
pub struct LiveCollector {
    subjects: RwLock<BTreeMap<String, Ring>>,
}

impl LiveCollector {
    pub fn new() -> LiveCollector {
        LiveCollector::default()
    }

    /// Go's `Add`.
    pub fn add(&self, s: Arc<dyn LiveSample>) {
        let key = subject_key(&s.telemetry_subject());
        let mut subjects = self.subjects.write().unwrap_or_else(PoisonError::into_inner);
        subjects.entry(key).or_insert_with(|| Ring { samples: Vec::new(), head: 0 }).add(s);
    }

    /// Go's `Recent`: `subject`'s samples, oldest first; `limit` 0 means all.
    pub fn recent(&self, subject: &Subject, limit: usize) -> Vec<Arc<dyn LiveSample>> {
        self.recent_key(&subject_key(subject), limit)
    }

    /// Go's `RecentKey`.
    pub fn recent_key(&self, key: &str, limit: usize) -> Vec<Arc<dyn LiveSample>> {
        let subjects = self.subjects.read().unwrap_or_else(PoisonError::into_inner);
        subjects.get(key).map(|r| r.recent(limit)).unwrap_or_default()
    }

    /// Go's `RecentPID`.
    pub fn recent_pid(&self, kind: &str, pid: i64, limit: usize) -> Vec<Arc<dyn LiveSample>> {
        self.recent(&Subject { kind: kind.to_string(), pid, ..Subject::default() }, limit)
    }

    /// Go's `RecentAll`: every subject with samples.
    pub fn recent_all(&self, limit: usize) -> BTreeMap<String, Vec<Arc<dyn LiveSample>>> {
        let subjects = self.subjects.read().unwrap_or_else(PoisonError::into_inner);
        subjects.iter().map(|(k, r)| (k.clone(), r.recent(limit))).filter(|(_, v)| !v.is_empty()).collect()
    }

    /// Go's `Flush`: drops subjects whose newest sample is older than `retain` before `now`.
    pub fn flush(&self, retain: Duration, now: GoTime) {
        let span = jiff::SignedDuration::try_from(retain).unwrap_or(jiff::SignedDuration::MAX);
        let cutoff = now.instant.checked_sub(span).unwrap_or(jiff::Timestamp::MIN);
        let mut subjects = self.subjects.write().unwrap_or_else(PoisonError::into_inner);
        subjects.retain(|_, r| r.newest().is_none_or(|s| s.telemetry_taken_at().instant >= cutoff));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestSample {
        subject: Subject,
        at: GoTime,
    }

    impl LiveSample for TestSample {
        fn telemetry_subject(&self) -> Subject {
            self.subject.clone()
        }

        fn telemetry_taken_at(&self) -> GoTime {
            self.at
        }
    }

    fn sample(kind: &str, runtime: &str, pid: i64, at: &str) -> Arc<dyn LiveSample> {
        let subject = Subject { kind: kind.into(), runtime: runtime.into(), pid, ..Subject::default() };
        Arc::new(TestSample { subject, at: GoTime::parse_rfc3339(at).expect("time") })
    }

    /// Which sample this is: its seconds past the minute (Go's test compares a value field).
    fn value(s: &Arc<dyn LiveSample>) -> i64 {
        s.telemetry_taken_at().instant.as_second() % 60
    }

    // Go: TestLiveCollectorRecentPID.
    #[test]
    fn recent_pid() {
        let c = LiveCollector::new();
        for i in 0..5 {
            c.add(sample("process", "jvm", 42, &format!("2026-05-07T12:00:0{i}Z")));
        }
        let got = c.recent_pid("process", 42, 2);
        assert_eq!(got.iter().map(value).collect::<Vec<_>>(), [3, 4]);
    }

    // Go: TestLiveCollectorRecentAllKeepsSubjectsSeparate.
    #[test]
    fn recent_all_keeps_subjects_separate() {
        let c = LiveCollector::new();
        c.add(sample("process", "jvm", 42, "2026-05-07T12:00:00Z"));
        c.add(sample("process", "electron", 43, "2026-05-07T12:00:00Z"));
        let got = c.recent_all(10);
        assert_eq!(got.keys().collect::<Vec<_>>(), ["process:pid:42", "process:pid:43"]);
        assert!(got.values().all(|v| v.len() == 1));
    }

    // Go: TestLiveCollectorFlushEvictsStaleSubjects.
    #[test]
    fn flush_evicts_stale_subjects() {
        let c = LiveCollector::new();
        c.add(sample("process", "", 42, "2026-05-07T11:00:00Z"));
        c.add(sample("process", "", 43, "2026-05-07T12:00:00Z"));
        c.flush(Duration::from_secs(30 * 60), GoTime::parse_rfc3339("2026-05-07T12:00:00Z").expect("time"));
        assert!(c.recent_pid("process", 42, 1).is_empty(), "stale subject retained");
        assert_eq!(c.recent_pid("process", 43, 1).len(), 1, "fresh subject missing");
    }

    #[test]
    fn ring_keeps_the_newest_window() {
        let c = LiveCollector::new();
        let subject = Subject { kind: "process".into(), pid: 7, ..Subject::default() };
        for i in 0..(LIVE_MAX_SAMPLES as i64 + 5) {
            let at = GoTime::utc(jiff::Timestamp::from_second(i).expect("ts"));
            c.add(Arc::new(TestSample { subject: subject.clone(), at }));
        }
        let all = c.recent(&subject, 0);
        assert_eq!(all.len(), LIVE_MAX_SAMPLES);
        assert_eq!(all[0].telemetry_taken_at().instant.as_second(), 5);
        assert_eq!(all.last().map(|s| s.telemetry_taken_at().instant.as_second()), Some(LIVE_MAX_SAMPLES as i64 + 4));
    }

    #[test]
    fn subject_key_matches_go() {
        let s = |kind: &str, pid: i64, bundle: &str, path: &str, name: &str| Subject {
            kind: kind.into(),
            pid,
            bundle_id: bundle.into(),
            path: path.into(),
            name: name.into(),
            ..Subject::default()
        };
        assert_eq!(subject_key(&s("process", 9, "b", "p", "n")), "process:pid:9");
        assert_eq!(subject_key(&s("", 9, "com.x", "p", "n")), "bundle:com.x");
        assert_eq!(subject_key(&s("app", 0, "", "/A.app", "n")), "path:/A.app");
        assert_eq!(subject_key(&s("", 0, "", "", "n")), "name:n");
        assert_eq!(subject_key(&Subject::default()), "unknown");
    }
}

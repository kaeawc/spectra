use super::*;

fn base() -> Timestamp {
    "2026-05-04T12:00:00Z".parse().expect("timestamp")
}

fn at(offset: Duration) -> GoTime {
    GoTime::utc(base().checked_add(jiff::SignedDuration::try_from(offset).expect("duration")).expect("in range"))
}

fn secs(s: u64) -> GoTime {
    at(Duration::from_secs(s))
}

fn sample(taken_at: GoTime, pid: i64, rss: i64) -> Sample {
    Sample { taken_at, pid, rss_kib: rss, ..Sample::default() }
}

// Go: TestRingBufferOrdering.
#[test]
fn ring_buffer_ordering() {
    let mut rb = RingBuffer::default();
    for i in 0..5 {
        rb.add(sample(secs(i), 1, i64::try_from(i).expect("small") * 100));
    }
    let got = rb.samples();
    assert_eq!(got.len(), 5);
    for (i, s) in got.iter().enumerate() {
        assert_eq!(s.rss_kib, i64::try_from(i).expect("small") * 100, "oldest first");
    }
}

// Go: TestRingBufferWrap.
#[test]
fn ring_buffer_wraps_at_the_sample_cap() {
    let mut rb = RingBuffer::default();
    // One sample a second for MAX_SAMPLES + 10 seconds stays inside the 30 minute window, so the
    // count cap is what drops the oldest.
    for i in 0..(MAX_SAMPLES as u64 + 10) {
        rb.add(sample(secs(i), 1, i64::try_from(i).expect("small")));
    }
    let got = rb.samples();
    assert_eq!(got.len(), MAX_SAMPLES);
    assert_eq!(got[0].rss_kib, 10, "the oldest retained sample is the 11th");
    assert_eq!(got[MAX_SAMPLES - 1].rss_kib, i64::try_from(MAX_SAMPLES).expect("small") + 9);
}

// Go: TestRingBufferAggregate.
#[test]
fn ring_buffer_aggregates_per_minute() {
    let mut rb = RingBuffer::default();
    for (offset, rss, cpu) in [(10, 1000, 1.0), (20, 2000, 2.0), (30, 3000, 3.0), (70, 4000, 4.0), (80, 5000, 5.0)] {
        rb.add(Sample { taken_at: secs(offset), pid: 1, rss_kib: rss, cpu_pct: cpu, vsize_kib: 0 });
    }
    let aggs = rb.aggregate();
    assert_eq!(aggs.len(), 2, "one aggregate per minute");
    let m0 = aggs.iter().find(|a| a.minute_at == secs(0)).expect("minute 0");
    assert_eq!((m0.sample_count, m0.avg_rss_kib, m0.max_rss_kib, m0.max_cpu_pct), (3, 2000, 3000, 3.0));
    assert_eq!(m0.avg_cpu_pct, 2.0);
}

// Go: TestCollectorAddAndRecent, TestCollectorPIDs, TestCollectorMissingPID.
#[test]
fn collector_recent_pids_and_missing() {
    let c = Collector::new();
    for i in 0..10_i64 {
        c.add(sample(secs(u64::try_from(i).expect("small")), 42, i * 100));
    }
    let recent = c.recent(42, 5).expect("pid 42");
    assert_eq!((recent.len(), recent[0].rss_kib), (5, 500), "the newest five, oldest first");
    c.add(sample(secs(0), 1, 0));
    c.add(sample(secs(1), 1, 0));
    assert_eq!(c.pids(), vec![1, 42]);
    assert!(c.recent(999, 10).is_none(), "an unknown pid has no data");
}

// Go: TestCollectorRecentLimit.
#[test]
fn collector_recent_returns_a_copy() {
    let c = Collector::new();
    for i in 0..10_i64 {
        c.add(sample(secs(u64::try_from(i).expect("small")), 3, i));
    }
    let mut got = c.recent(3, 3).expect("pid 3");
    assert_eq!((got.len(), got[0].rss_kib, got[2].rss_kib), (3, 7, 9));
    got[0].rss_kib = -1;
    assert_eq!(c.recent(3, 3).expect("pid 3")[0].rss_kib, 7, "callers own the copy");
}

// Go: TestRingBufferBoundedByRetainWindow.
#[test]
fn ring_buffer_is_bounded_by_the_retain_window() {
    let mut rb = RingBuffer::default();
    for i in 0..(4 * 60 * 4_u64) {
        rb.add(sample(secs(i * 15), 1, i64::try_from(i).expect("small")));
    }
    let want = usize::try_from(DEFAULT_RETAIN_WINDOW.as_secs() / 15).expect("small") + 1;
    assert_eq!(rb.len(), want);
    let got = rb.samples();
    let span = got[got.len() - 1].taken_at.instant.as_second() - got[0].taken_at.instant.as_second();
    assert_eq!(span, i64::try_from(DEFAULT_RETAIN_WINDOW.as_secs()).expect("small"));
}

// Go: TestCollectorChurningPIDsStayBounded.
#[test]
fn churning_pids_stay_bounded() {
    let c = Collector::new();
    let per_tick = 50_i64;
    let ticks_per_window = DEFAULT_RETAIN_WINDOW.as_secs() / 15;
    let mut max_len = 0;
    for tick in 0..(6 * ticks_per_window) {
        let t = secs(tick * 15);
        let tick_i = i64::try_from(tick).expect("small");
        c.add(sample(t, 1, 0));
        for j in 0..per_tick {
            c.add(sample(t, 1000 + tick_i * per_tick + j, 0));
        }
        if tick % 4 == 0 {
            let (_, commit) = c.flush_aggregates(t.instant, DEFAULT_RETAIN_WINDOW);
            commit.commit();
        }
        max_len = max_len.max(c.len());
    }
    let bound = (usize::try_from(ticks_per_window).expect("small") + 5) * 50 + 1;
    assert!(max_len <= bound, "collector held {max_len} pids, bound {bound}");
    assert!(c.recent(1, 0).expect("long-lived pid").len() <= usize::try_from(ticks_per_window).expect("small") + 1);
}

fn flush(c: &Collector, now: GoTime) -> Vec<Aggregate> {
    let (aggs, commit) = c.flush_aggregates(now.instant, DEFAULT_RETAIN_WINDOW);
    commit.commit();
    aggs
}

// Go: TestFlushAggregatesIncremental.
#[test]
fn flush_aggregates_returns_each_completed_minute_once() {
    let c = Collector::new();
    c.add(sample(secs(10), 7, 100));
    c.add(sample(secs(40), 7, 300));
    c.add(sample(secs(70), 7, 500)); // minute 1, partial
    assert_eq!(flush(&c, secs(75)).len(), 2);
    c.add(sample(secs(100), 7, 700)); // completes minute 1
    c.add(sample(secs(130), 7, 900)); // minute 2
    let second = flush(&c, secs(135));
    assert_eq!(second.len(), 2, "minutes 1 and 2 only: {second:?}");
    let m1 = second.iter().find(|a| a.minute_at == secs(60)).expect("minute 1");
    assert_eq!((m1.sample_count, m1.avg_rss_kib), (2, 600));
    assert_eq!(flush(&c, secs(140)).len(), 1, "only the newest minute");
}

// Go: TestFlushAggregatesUncommittedRetries.
#[test]
fn an_uncommitted_flush_returns_the_same_minutes_again() {
    let c = Collector::new();
    c.add(sample(secs(10), 7, 100));
    c.add(sample(secs(70), 7, 200));
    let now = secs(120);
    let (failed, _lost) = c.flush_aggregates(now.instant, DEFAULT_RETAIN_WINDOW);
    assert_eq!(failed.len(), 2);
    let (retried, commit) = c.flush_aggregates(now.instant, DEFAULT_RETAIN_WINDOW);
    assert_eq!(retried.len(), 2, "both minutes again");
    commit.commit();
    assert_eq!(c.flush_aggregates(now.instant, DEFAULT_RETAIN_WINDOW).0.len(), 1, "only the newest minute");
}

// Go: TestFlushAggregatesEvictsWithoutCommit.
#[test]
fn failing_saves_still_evict_gone_pids() {
    let c = Collector::new();
    let ticks_per_window = DEFAULT_RETAIN_WINDOW.as_secs() / 15;
    let mut max_len = 0;
    for tick in 0..(6 * ticks_per_window) {
        let t = secs(tick * 15);
        let tick_i = i64::try_from(tick).expect("small");
        for j in 0..50 {
            c.add(sample(t, 1000 + tick_i * 50 + j, 0));
        }
        if tick % 4 == 0 {
            let _ = c.flush_aggregates(t.instant, DEFAULT_RETAIN_WINDOW); // every save fails
        }
        max_len = max_len.max(c.len());
    }
    let bound = (usize::try_from(ticks_per_window).expect("small") + 5) * 50;
    assert!(max_len <= bound, "collector held {max_len} pids with failing saves, bound {bound}");
}

// Go: TestRingBufferGapAfterDenseCadence (the ring here is a deque, so only the contents matter).
#[test]
fn a_gap_longer_than_the_window_empties_the_buffer() {
    let mut rb = RingBuffer::default();
    for i in 1..=600 {
        rb.add(sample(secs(i), 1, 0));
    }
    let later = at(Duration::from_secs(600) + DEFAULT_RETAIN_WINDOW * 2);
    rb.add(sample(later, 1, 9));
    rb.add(sample(GoTime::utc(later.instant.checked_add(jiff::SignedDuration::from_secs(1)).expect("in range")), 1, 10));
    let got = rb.samples();
    assert_eq!(got.iter().map(|s| s.rss_kib).collect::<Vec<_>>(), [9, 10]);
}

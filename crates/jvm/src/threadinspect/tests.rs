//! Go's `threadinspect_test.go`.

use spectra_base::gojson::GoTime;

use super::*;

fn at(secs: i64) -> GoTime {
    GoTime::utc(jiff::Timestamp::new(secs, 0).expect("timestamp"))
}

fn thread(name: &str, rid: &str, nid: &str, state: &str, cat: &str, top: &str) -> Thread {
    Thread {
        name: name.into(),
        runtime_id: rid.into(),
        native_id: nid.into(),
        state: state.into(),
        category: cat.into(),
        top_frame: top.into(),
        ..Thread::default()
    }
}

#[test]
fn runtime_neutral_summary_filter_diff_and_timeline() {
    // 2026-05-07T10:00:00Z.
    let base = 1_778_148_000;
    let first = Snapshot {
        runtime: RUNTIME_NATIVE.into(),
        pid: 42,
        captured_at: at(base),
        threads: Some(vec![
            thread("main", "1", "0x1", STATE_RUNNABLE, WAIT_RUNNING, "main"),
            Thread { daemon: true, ..thread("worker", "2", "0x2", STATE_WAITING, WAIT_WAIT, "wait") },
            Thread { is_virtual: true, ..thread("fiber", "3", "", STATE_WAITING, WAIT_PARK, "park") },
        ]),
        deadlocks: Vec::new(),
    };
    let second = Snapshot {
        runtime: RUNTIME_NATIVE.into(),
        pid: 42,
        captured_at: at(base + 5),
        threads: Some(vec![
            thread("main", "1", "0x1", STATE_TIMED_WAITING, WAIT_SLEEPING, "sleep"),
            thread("new-worker", "4", "0x4", STATE_RUNNABLE, WAIT_RUNNING, "work"),
        ]),
        deadlocks: Vec::new(),
    };

    let summary = summarize(&first);
    assert_eq!((summary.total, summary.daemon, summary.virtual_count), (3, 1, 1));
    assert_eq!(summary.by_category[WAIT_RUNNING], 1);
    assert_eq!(summary.by_category[WAIT_PARK], 1);

    let virt = filter_threads(&first, &Filter { virtual_only: true, include_daemon: true, ..Filter::default() });
    assert_eq!(virt.len(), 1);
    assert_eq!(virt[0].name, "fiber");

    let diff = diff_snapshots(&first, &second);
    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.added[0].name, "new-worker");
    assert_eq!(diff.removed.len(), 2);
    assert_eq!(diff.state_changed.len(), 1);
    assert_eq!(diff.state_changed[0].after_cat, WAIT_SLEEPING);

    let timeline = build_timeline(&[first, second]);
    assert_eq!(timeline.points.len(), 2);
    assert_eq!(timeline.points[1].by_category[WAIT_SLEEPING], 1);
}

#[test]
fn runtime_id_from_int_is_empty_for_zero() {
    assert_eq!(runtime_id_from_int(17), "17");
    assert_eq!(runtime_id_from_int(0), "");
}

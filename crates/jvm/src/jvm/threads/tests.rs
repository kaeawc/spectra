//! Go's `threads_test.go` and `deadlock_test.go`.

use spectra_base::gojson::GoTime;

use super::*;
use crate::threadinspect::{Filter, build_timeline, diff_snapshots, filter_threads};

const SAMPLE: &str = "2026-05-07 10:00:00
Full thread dump OpenJDK 64-Bit Server VM:

\"main\" #1 prio=5 os_prio=31 cpu=12.34ms elapsed=1.23s tid=0x1 nid=0x101 runnable [0x0]
   java.lang.Thread.State: RUNNABLE
\tat com.example.Main.run(Main.java:10)

\"worker\" #7 daemon prio=5 os_prio=31 cpu=1.00ms elapsed=1.23s tid=0x7 nid=0x107 waiting on condition [0x0]
   java.lang.Thread.State: TIMED_WAITING (parking)
\tat jdk.internal.misc.Unsafe.park(Native Method)
\t- parking to wait for  <0x0000000700012340> (a java.util.concurrent.locks.AbstractQueuedSynchronizer$ConditionObject)

\"blocked\" #8 prio=5 os_prio=31 cpu=0.50ms elapsed=1.23s tid=0x8 nid=0x108 waiting for monitor entry [0x0]
   java.lang.Thread.State: BLOCKED (on object monitor)
\t- waiting to lock <0x00000007000abc00> (a java.lang.Object) owned by \"owner\" Id=9
\tat com.example.Locked.enter(Locked.java:20)

\"virtual-task\" #11 virtual prio=5 os_prio=31 cpu=0.10ms elapsed=1.23s tid=0x11 nid=0x111 waiting on condition [0x0]
   java.lang.Thread.State: WAITING (parking)
\tat java.base/java.lang.VirtualThread.park(VirtualThread.java:582)
";

fn at(secs: i64) -> GoTime {
    GoTime::utc(jiff::Timestamp::new(secs, 0).expect("timestamp"))
}

/// 2026-05-07T10:00:00Z.
const BASE: i64 = 1_778_148_000;

#[test]
fn parse_thread_dump_extracts_reusable_thread_signals() {
    let dump = parse_thread_dump(SAMPLE, at(BASE));
    let threads = dump.threads();
    assert_eq!(threads.len(), 4);
    assert_eq!(dump.captured_at, at(BASE));
    let main = &threads[0];
    assert_eq!((main.name.as_str(), main.runtime_id.as_str(), main.native_id.as_str()), ("main", "1", "0x101"));
    assert_eq!((main.state.as_str(), main.category.as_str()), (threadinspect::STATE_RUNNABLE, WAIT_RUNNING));
    assert_eq!(main.top_frame, "com.example.Main.run(Main.java:10)");
    let parked = &threads[1];
    assert_eq!((parked.category.as_str(), parked.lock.as_str()), (WAIT_PARK, "<0x0000000700012340>"));
    assert!(parked.daemon);
    let blocked = &threads[2];
    assert_eq!((blocked.category.as_str(), blocked.lock_owner.as_str(), blocked.lock_owner_id.as_str()), (WAIT_MONITOR, "owner", "9"));
    let virt = &threads[3];
    assert!(virt.is_virtual);
    assert_eq!(virt.category, WAIT_PARK);
}

#[test]
fn summarize_and_filter_threads() {
    let dump = parse_thread_dump(SAMPLE, GoTime::zero());
    let s = summarize_threads(&dump);
    assert_eq!((s.total, s.daemon, s.virtual_count), (4, 1, 1));
    assert_eq!((s.by_category[WAIT_RUNNING], s.by_category[WAIT_PARK], s.by_category[WAIT_MONITOR]), (1, 2, 1));
    assert_eq!(s.monitor_locks["<0x00000007000abc00>"], 1);
    let virt = filter_threads(&dump, &Filter { virtual_only: true, include_daemon: true, ..Filter::default() });
    assert_eq!(virt.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["virtual-task"]);
    let parked = filter_threads(&dump, &Filter { categories: vec![WAIT_PARK.into()], ..Filter::default() });
    assert_eq!(parked.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["virtual-task"]);
}

const AFTER: &str = "\"main\" #1 prio=5 os_prio=31 cpu=12.34ms elapsed=2.23s tid=0x1 nid=0x101 waiting on condition [0x0]
   java.lang.Thread.State: TIMED_WAITING (sleeping)
\tat java.base/java.lang.Thread.sleep(Native Method)

\"new-worker\" #12 prio=5 os_prio=31 cpu=0.01ms elapsed=0.10s tid=0x12 nid=0x112 runnable [0x0]
   java.lang.Thread.State: RUNNABLE
\tat com.example.Work.run(Work.java:1)
";

#[test]
fn diff_thread_dumps_shows_what_changed() {
    let before = parse_thread_dump(SAMPLE, at(BASE));
    let after = parse_thread_dump(AFTER, at(BASE + 5));
    let diff = diff_snapshots(&before, &after);
    assert_eq!(diff.added.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["new-worker"]);
    assert_eq!(diff.removed.len(), 3);
    assert_eq!(diff.state_changed.len(), 1);
    assert_eq!(diff.state_changed[0].name, "main");
    assert_eq!((diff.state_changed[0].before_cat.as_str(), diff.state_changed[0].after_cat.as_str()), (WAIT_RUNNING, WAIT_SLEEPING));
    assert_eq!((diff.category_delta[WAIT_PARK], diff.category_delta[WAIT_SLEEPING]), (-2, 1));
}

#[test]
fn build_thread_timeline() {
    let first = parse_thread_dump(SAMPLE, at(BASE));
    let second = parse_thread_dump(
        "\"main\" #1 prio=5 os_prio=31 cpu=12.34ms elapsed=2.23s tid=0x1 nid=0x101 waiting on condition [0x0]\n   java.lang.Thread.State: TIMED_WAITING (sleeping)\n",
        at(BASE + 5),
    );
    let tl = build_timeline(&[first, second]);
    assert_eq!(tl.points.len(), 2);
    assert_eq!(tl.points[0].by_category[WAIT_PARK], 2);
    assert_eq!((tl.points[1].total, tl.points[1].by_category[WAIT_SLEEPING]), (1, 1));
}

const DEADLOCKED: &str = "2026-05-07 10:00:00
Full thread dump OpenJDK 64-Bit Server VM:

\"DeadlockDetector\" #2 prio=5 os_prio=31 tid=0x2 nid=0x102 runnable [0x0]
   java.lang.Thread.State: RUNNABLE

\"worker-1\" #12 prio=5 os_prio=31 tid=0xc nid=0x10c waiting for monitor entry [0x0]
   java.lang.Thread.State: BLOCKED (on object monitor)
\tat com.example.A.run(A.java:10)
\t- waiting to lock <0x0000000700000001> (a java.lang.Object)
\t- locked <0x0000000700000002> (a java.lang.Object)

\"worker-2\" #13 prio=5 os_prio=31 tid=0xd nid=0x10d waiting for monitor entry [0x0]
   java.lang.Thread.State: BLOCKED (on object monitor)
\tat com.example.B.run(B.java:20)
\t- waiting to lock <0x0000000700000002> (a java.lang.Object)
\t- locked <0x0000000700000001> (a java.lang.Object)

Found one Java-level deadlock:
=============================
\"worker-1\":
  waiting to lock monitor 0x00007f8b0c006b00 (object 0x0000000700000001, a java.lang.Object),
  which is held by \"worker-2\"

\"worker-2\":
  waiting to lock monitor 0x00007f8b0c004200 (object 0x0000000700000002, a java.lang.Object),
  which is held by \"worker-1\"

Java stack information for the threads listed above:
===================================================
\"worker-1\":
\tat com.example.A.run(A.java:10)
\t- waiting to lock <0x0000000700000001> (a java.lang.Object)

Found one Java-level deadlock:
=============================
\"pool-1\":
  waiting for ownable synchronizer 0x0000000700000003, (a java.util.concurrent.locks.ReentrantLock$NonfairSync),
  which is held by \"pool-2\"

\"pool-2\":
  waiting for ownable synchronizer 0x0000000700000004, (a java.util.concurrent.locks.ReentrantLock$NonfairSync),
  which is held by \"pool-1\"

Java stack information for the threads listed above:
===================================================
\"pool-1\":
\tat jdk.internal.misc.Unsafe.park(Native Method)

Found 2 deadlocks.
";

#[test]
fn parse_thread_dump_deadlock_cycles() {
    let dump = parse_thread_dump(DEADLOCKED, at(0));
    assert_eq!(dump.deadlocks.len(), 2, "{:?}", dump.deadlocks);
    let monitor = &dump.deadlocks[0];
    assert_eq!(monitor.threads, ["worker-1", "worker-2"]);
    assert_eq!(
        monitor.waits,
        [
            DeadlockWait {
                thread: "worker-1".into(),
                lock: "<0x0000000700000001> (a java.lang.Object)".into(),
                held_by: "worker-2".into()
            },
            DeadlockWait {
                thread: "worker-2".into(),
                lock: "<0x0000000700000002> (a java.lang.Object)".into(),
                held_by: "worker-1".into()
            },
        ]
    );
    assert_eq!(monitor.locks.len(), 2);
    let ownable = &dump.deadlocks[1];
    assert_eq!(ownable.waits[0].lock, "<0x0000000700000003> (a java.util.concurrent.locks.ReentrantLock$NonfairSync)");
    assert_eq!(ownable.waits[0].held_by, "pool-2");
}

#[test]
fn parse_thread_dump_no_deadlock_section() {
    let dump = parse_thread_dump(
        "\"DeadlockDetector\" #2 prio=5 tid=0x2 nid=0x102 runnable [0x0]\n   java.lang.Thread.State: RUNNABLE\n\tat com.example.DeadlockDetector.run(DeadlockDetector.java:5)\n",
        at(0),
    );
    assert!(dump.deadlocks.is_empty(), "{:?}", dump.deadlocks);
}

#[test]
fn empty_dump_writes_null_threads_as_go_does() {
    let dump = parse_thread_dump("no threads here\n", GoTime::zero());
    let got = String::from_utf8(spectra_base::gojson::to_vec(&dump).expect("json")).expect("utf8");
    assert_eq!(got, r#"{"runtime":"jvm","captured_at":"0001-01-01T00:00:00Z","threads":null}"#);
}

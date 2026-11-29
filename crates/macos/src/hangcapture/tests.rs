use super::*;

fn idle_sample() -> &'static str {
    "Call graph:
    500 Thread_1   DispatchQueue_2: com.apple.libdispatch  (serial)
      500 worker  (in App) + 1  [0x1]
    900 Thread_2   DispatchQueue_1: com.apple.main-thread  (serial)
      900 start  (in dyld) + 1  [0x2]
        900 CFRunLoopRunSpecific  (in CoreFoundation) + 1  [0x3]
          900 __CFRunLoopServiceMachPort  (in CoreFoundation) + 1  [0x4]
            900 mach_msg2_trap  (in libsystem_kernel.dylib) + 1  [0x5]
"
}

// Go: TestAnalyzeIdle.
#[test]
fn analyze_idle() {
    let mt = analyze(idle_sample()).main_thread;
    assert!(mt.found);
    assert_eq!(mt.verdict, Verdict::Idle, "leaf {}", mt.leaf);
}

// Go: TestAnalyzeLockBlocked.
#[test]
fn analyze_lock_blocked() {
    let sample = "Call graph:
    900 Thread_2   DispatchQueue_1: com.apple.main-thread  (serial)
      900 main  (in App) + 1  [0x1]
        900 -[Store save]  (in App) + 1  [0x2]
          900 pthread_mutex_lock  (in libsystem_pthread.dylib) + 1  [0x3]
            900 __psynch_mutexwait  (in libsystem_kernel.dylib) + 1  [0x4]
";
    let mt = analyze(sample).main_thread;
    assert_eq!((mt.verdict, mt.leaf.as_str()), (Verdict::LockBlocked, "__psynch_mutexwait"));
}

// Go: TestAnalyzeIOBlocked.
#[test]
fn analyze_io_blocked() {
    let sample = "Call graph:
    900 Thread_2   DispatchQueue_1: com.apple.main-thread  (serial)
      900 main  (in App) + 1  [0x1]
        900 -[Net fetch]  (in App) + 1  [0x2]
          900 read  (in libsystem_kernel.dylib) + 1  [0x3]
";
    assert_eq!(analyze(sample).main_thread.verdict, Verdict::IoBlocked);
}

// Go: TestAnalyzeSpinning.
#[test]
fn analyze_spinning() {
    let sample = "Call graph:
    900 Thread_2   DispatchQueue_1: com.apple.main-thread  (serial)
      900 main  (in App) + 1  [0x1]
        900 -[Layout compute]  (in App) + 1  [0x2]
          900 crunchNumbers  (in App) + 1  [0x3]
";
    let mt = analyze(sample).main_thread;
    assert_eq!((mt.verdict, mt.leaf.as_str()), (Verdict::Spinning, "crunchNumbers"));
}

// Go: TestAnalyzeMachMsgOutsideRunLoop.
#[test]
fn analyze_mach_msg_outside_run_loop() {
    let sample = "Call graph:
    900 Thread_2   DispatchQueue_1: com.apple.main-thread  (serial)
      900 main  (in App) + 1  [0x1]
        900 xpc_connection_send_message_with_reply_sync  (in libxpc) + 1  [0x2]
          900 mach_msg2_trap  (in libsystem_kernel.dylib) + 1  [0x3]
";
    assert_eq!(analyze(sample).main_thread.verdict, Verdict::LockBlocked);
}

// Go: TestAnalyzeNoMainThread.
#[test]
fn analyze_no_main_thread() {
    let sample = "Call graph:
    500 Thread_1   DispatchQueue_2: com.apple.libdispatch  (serial)
      500 worker  (in App) + 1  [0x1]
";
    let mt = analyze(sample).main_thread;
    assert!(!mt.found);
    assert_eq!(mt.verdict, Verdict::Unknown);
}

// Go: TestTopFramesLeafLast.
#[test]
fn top_frames_leaf_last() {
    let frames = analyze(idle_sample()).main_thread.top_frames;
    assert_eq!(frames.last().map(String::as_str), Some("mach_msg2_trap"), "{frames:?}");
}

// Go: TestAnalyzeRealSampleMarkers (fixtures trimmed from macOS 26 captures).
#[test]
fn analyze_real_sample_markers() {
    let cases = [
        (
            "idle run loop",
            "Call graph:
    170 Thread_6828   DispatchQueue_1: com.apple.main-thread  (serial)
    + 170 start  (in dyld) + 6992  [0x187b804e4]
    +   170 ???  (in Dock)  load address 0x1005e0000 + 0x60d0  [0x1005e60d0]
    +     170 _CFRunLoopRunSpecificWithOptions  (in CoreFoundation) + 532  [0x1880da264]
    +       170 __CFRunLoopRun  (in CoreFoundation) + 1188  [0x1880079f4]
    +         170 __CFRunLoopServiceMachPort  (in CoreFoundation) + 160  [0x188009108]
    +           170 mach_msg  (in libsystem_kernel.dylib) + 24  [0x187f07fc0]
    +             170 mach_msg2_trap  (in libsystem_kernel.dylib) + 8  [0x187f07c34]
    170 Thread_6829
    + 170 start_wqthread  (in libsystem_pthread.dylib) + 8  [0x187f45b80]
    +   170 __workq_kernreturn  (in libsystem_kernel.dylib) + 8  [0x187f09f0c]
",
            Verdict::Idle,
            "mach_msg2_trap",
        ),
        (
            "lock with branch markers",
            "Call graph:
    800 Thread_185646496   DispatchQueue_1: com.apple.main-thread  (serial)
    + 800 start  (in dyld) + 6992  [0x187b804e4]
    +   800 main  (in lock) + 52  [0x100003f34]  lock.c:20
    +     790 pthread_mutex_lock  (in libsystem_pthread.dylib) + 96  [0x187f46a1c]
    +     ! 790 __psynch_mutexwait  (in libsystem_kernel.dylib) + 8  [0x187f0a5f0]
    +     10 helper  (in lock) + 8  [0x100003f00]
    +       10 inner  (in lock) + 8  [0x100003f10]
    +         10 spin_leaf  (in lock) + 8  [0x100003f20]
    800 Thread_185646497
    + 800 thread_start  (in libsystem_pthread.dylib) + 8  [0x187f45b8c]
    +   800 __semwait_signal  (in libsystem_kernel.dylib) + 8  [0x187f0b2c0]
",
            Verdict::LockBlocked,
            "__psynch_mutexwait",
        ),
    ];
    for (name, sample, want, leaf) in cases {
        let mt = analyze(sample).main_thread;
        assert_eq!((mt.verdict, mt.leaf.as_str()), (want, leaf), "{name}");
    }
}

// Go's semwait_test.go: the call graph `sample` produced for `sleep 60` on macOS 26.6.
const REAL_SLEEP_SAMPLE: &str = "Call graph:
    871 Thread_1492604   DispatchQueue_1: com.apple.main-thread  (serial)
      871 start  (in dyld) + 6992  [0x184e784e4]
        871 ???  (in sleep)  load address 0x100038000 + 0x740  [0x100038740]
          871 nanosleep  (in libsystem_c.dylib) + 220  [0x1850decc0]
            871 __semwait_signal  (in libsystem_kernel.dylib) + 8  [0x185203308]

Total number in stack (recursive counted multiple, when >=5):
";

// Go: TestAnalyzeTimedSleepIsNotIOBlocked.
#[test]
fn analyze_timed_sleep_is_not_io_blocked() {
    let mt = analyze(REAL_SLEEP_SAMPLE).main_thread;
    assert_eq!(mt.leaf, "__semwait_signal");
    assert_eq!(mt.verdict, Verdict::Idle, "{}", mt.reason);
    assert_eq!(mt.reason, "main thread is in a timed sleep (nanosleep → __semwait_signal), not blocked on I/O or a lock");
}

// Go: TestAnalyzeSemwaitWithoutSleepIsLockWait.
#[test]
fn analyze_semwait_without_sleep_is_lock_wait() {
    let sample = "Call graph:
    900 Thread_2   DispatchQueue_1: com.apple.main-thread  (serial)
      900 main  (in App) + 1  [0x1]
        900 semaphore_timedwait_signal  (in libsystem_kernel.dylib) + 1  [0x2]
          900 __semwait_signal  (in libsystem_kernel.dylib) + 1  [0x3]
";
    assert_eq!(analyze(sample).main_thread.verdict, Verdict::LockBlocked);
}

#[test]
fn verdicts_print_and_gate_like_go() {
    let all = [Verdict::Idle, Verdict::LockBlocked, Verdict::IoBlocked, Verdict::Spinning, Verdict::Unknown];
    let names: Vec<&str> = all.iter().map(|v| v.as_str()).collect();
    assert_eq!(names, ["idle", "lock-blocked", "io-blocked", "spinning", "unknown"]);
    let hung: Vec<bool> = all.iter().map(|v| v.is_hung()).collect();
    assert_eq!(hung, [false, true, true, true, false]);
    for v in all {
        assert_eq!(gojson::to_vec(&v).expect("json"), format!("\"{}\"", v.as_str()).into_bytes());
    }
}

#[test]
fn top_frames_keep_the_deepest_eight() {
    let chain: Vec<String> = (0..12).map(|i| format!("f{i}")).collect();
    assert_eq!(top_frames(&chain, 8), chain[4..].to_vec());
    assert_eq!(top_frames(&chain[..3], 8), chain[..3].to_vec());
}

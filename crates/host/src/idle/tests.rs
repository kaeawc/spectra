//! Ports of Go's `idle_test.go` and `cwdmatch_test.go`.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use spectra_base::clock::{Clock, FakeClock, Sleeper};
use spectra_base::fs::{DirEntry, FileInfo, FileType, Fs};
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, Output, match_exact, match_prefix};

use super::*;
use crate::owner::CwdMatcher;

fn now() -> GoTime {
    GoTime::utc("2026-11-20T12:00:00Z".parse::<Timestamp>().expect("ts"))
}

fn ago(secs: i64) -> GoTime {
    GoTime::utc(now().instant - SignedDuration::from_secs(secs))
}

/// zsh (10) runs spectra (99); under /work/lane a slot wrapper (20) runs a nested wrapper (21)
/// waiting on the slot; (30) is a build whose child (31) is compiling.
fn fixture() -> Vec<Info> {
    let p = |pid: i64, ppid: i64, command: &str, start: GoTime| Info {
        pid,
        ppid,
        command: command.into(),
        start_time: start,
        ..Info::default()
    };
    vec![
        Info { pid: 1, command: "launchd".into(), ..Info::default() },
        p(10, 1, "zsh", ago(3600)),
        p(99, 10, "spectra", ago(1)),
        Info { user: "me".into(), full_command_line: "slot run".into(), ..p(20, 1, "slot", ago(1800)) },
        p(21, 20, "slot", ago(29 * 60)),
        p(30, 1, "wrapper", ago(1800)),
        p(31, 30, "javac", ago(20 * 60)),
        p(40, 1, "young", ago(60)),
    ]
}

fn cwds() -> BTreeMap<i64, String> {
    [
        (10, "/work/lane"),
        (99, "/work/lane"),
        (20, "/work/lane"),
        (21, "/work/lane/sub"),
        (30, "/private/work/lane/b"),
        (31, "/tmp"),
        (40, "/work/lane"),
    ]
    .into_iter()
    .map(|(k, v)| (k, v.to_string()))
    .collect()
}

fn sample(cpu: BTreeMap<i64, f64>) -> Sample {
    Sample { procs: fixture(), cpu, window: Duration::from_secs(5), basis: BASIS_WINDOW.to_string() }
}

fn idle_cpu() -> BTreeMap<i64, f64> {
    [(1, 3.0), (10, 0.0), (99, 50.0), (20, 0.1), (21, 0.0), (30, 0.0), (31, 0.2), (40, 0.0)].into()
}

fn opts<'a>() -> Options<'a> {
    Options {
        roots: vec![Root { path: "/work/lane".into(), resolved: "/private/work/lane".into() }],
        pids: Vec::new(),
        min_age: Duration::from_secs(600),
        max_cpu_pct: 1.0,
        now: now(),
        self_pid: 99,
        under: None,
    }
}

fn pids(hs: &[Holder]) -> Vec<i64> {
    hs.iter().map(|h| h.pid).collect()
}

// Go: TestFindIdleParentAndChild.
#[test]
fn find_idle_parent_and_child() {
    let res = find(&sample(idle_cpu()), &cwds(), &opts());
    assert_eq!(pids(&res.holders), vec![20, 30]);
    let h = &res.holders[0];
    assert!(h.matched == "/work/lane" && h.cwd == "/work/lane" && h.descendants_total == 1 && h.descendants[0].pid == 21, "{h:?}");
    assert!(h.age_seconds == 1800 && h.tree_cpu_pct > 0.09 && h.tree_cpu_pct < 0.11 && h.chain.len() == 1 && h.chain[0].pid == 1, "{h:?}");
    // 21 is idle too but folded into 20; zsh and spectra are excluded; 40 is young.
    assert_eq!((res.nested, res.young, res.busy), (1, 1, 0), "{res:?}");
}

// Go: TestFindBusyChildSuppresses.
#[test]
fn find_busy_child_suppresses() {
    let mut cpu = idle_cpu();
    cpu.insert(21, 40.0);
    cpu.insert(31, 95.0);
    let res = find(&sample(cpu), &cwds(), &opts());
    assert!(res.holders.is_empty(), "holders = {:?}", pids(&res.holders));
    assert_eq!(res.busy, 3, "20 (via 21), 21 itself, 30 (via 31)");
}

// Go: TestFindTreeSumCounts.
#[test]
fn find_tree_sum_counts() {
    let mut cpu = idle_cpu();
    cpu.insert(20, 0.6);
    cpu.insert(21, 0.6); // each under 1%, together over: only the leaf 21 is idle
    assert_eq!(pids(&find(&sample(cpu), &cwds(), &opts()).holders), vec![21, 30]);
}

fn with_child_born_in_window() -> Sample {
    let mut s = sample(idle_cpu());
    s.procs.push(Info { pid: 22, ppid: 20, command: "sh".into(), start_time: ago(2), ..Info::default() });
    s
}

// Go: TestFindChildSpawnedInWindowIsActivity.
#[test]
fn find_child_spawned_in_window_is_activity() {
    let mut s = with_child_born_in_window();
    s.cpu.insert(22, 0.0);
    // 20 is spawning, so it is active; its other child 21 is still idle.
    assert_eq!(pids(&find(&s, &cwds(), &opts()).holders), vec![21, 30]);
}

// Go: TestFindChildBornAndGoneInWindowIsBusy. A child born inside the window that is gone by the
// second reading has no CPU figure; it is still activity, not a reason to call 20 unmeasured.
#[test]
fn find_child_born_and_gone_in_window_is_busy() {
    let res = find(&with_child_born_in_window(), &cwds(), &opts());
    assert_eq!((res.busy, res.unmeasured), (1, 0), "{res:?}");
}

// Go: TestFindUnmeasured.
#[test]
fn find_unmeasured() {
    let mut cpu = idle_cpu();
    cpu.remove(&21);
    let res = find(&sample(cpu), &cwds(), &opts());
    assert_eq!((pids(&res.holders), res.unmeasured), (vec![30], 2));
    let mut s = sample(idle_cpu());
    s.basis = "lifetime".into();
    assert!(find(&s, &cwds(), &opts()).holders.is_empty(), "a non-window basis must report nothing");
}

// Go: TestFindByPID.
#[test]
fn find_by_pid() {
    let mut o = opts();
    o.roots.clear();
    o.pids = vec![31, 777];
    let res = find(&sample(idle_cpu()), &cwds(), &o);
    assert!(pids(&res.holders) == vec![31] && res.holders[0].matched == "pid", "{:?}", res.holders);
    assert_eq!(res.missing_pids, vec![777]);
    // Spectra's own ancestor is never a candidate, even by pid.
    o.pids = vec![10];
    assert!(find(&sample(idle_cpu()), &cwds(), &o).holders.is_empty());
}

// Go: TestParseCPUTime.
#[test]
fn parse_cpu_time_table() {
    let ms = |m: i64| m * 1_000_000;
    for (input, want) in [
        ("0:00.09", ms(90)),
        ("3:51.98", ms(3 * 60_000 + 51_980)),
        ("123:45.00", ms(123 * 60_000 + 45_000)),
        ("01:02:03", ms(3_600_000 + 2 * 60_000 + 3_000)),
        ("2-01:00:00", ms(49 * 3_600_000)),
        ("10:00:00.50", ms(10 * 3_600_000 + 500)),
    ] {
        let got = parse_cpu_time(input).unwrap_or_else(|| panic!("{input:?} did not parse"));
        assert!((got - want).abs() <= ms(1), "{input:?} = {got}, want {want}");
    }
    for bad in ["", "12", "a:b", "1:2:3:4", "x-1:00"] {
        assert!(parse_cpu_time(bad).is_none(), "{bad:?} parsed");
    }
}

/// A sleeper that moves a fake clock, as the Go tests' `Sleep` does.
struct Advance(Arc<FakeClock>);

impl Sleeper for Advance {
    fn sleep(&self, d: Duration) {
        self.0.advance(d);
    }
}

fn never() -> Option<String> {
    None
}

// Go: TestSampleDarwin.
#[test]
fn sample_darwin() {
    let runner = FakeRunner::new();
    runner.on(
        match_prefix("ps", &["-axo", "pid=,time="]),
        Output { stdout: b" 20 0:01.00\n 21 0:02.00\n 50 0:00.00\n".to_vec(), ..Output::default() },
    );
    let clock = Arc::new(FakeClock::new(now().instant));
    let sleeper = Advance(Arc::clone(&clock));
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let collect = || {
        calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let p = |pid| Info { pid, start_time: ago(3600), ..Info::default() };
        vec![p(20), p(21), p(60)] // 60 is not in ps output
    };
    let fs = crate::testfs::MapFs::new([]);
    let h = HostSampler {
        os: Kind::Darwin,
        runner: &runner,
        fs: &fs,
        cpus: 1,
        collect: &collect,
        clock: clock.as_ref() as &dyn Clock,
        sleeper: &sleeper,
        cancelled: &never,
        baseline: None,
    };
    let s = h.sample(Duration::from_secs(4)).expect("sample");
    assert!(s.basis == BASIS_WINDOW && s.window == Duration::from_secs(4) && calls.load(std::sync::atomic::Ordering::SeqCst) == 1, "{s:?}");
    assert_eq!(s.cpu, BTreeMap::from([(20, 0.0), (21, 0.0)]));
}

// Go: TestSampleLinuxUsesHostload.
#[test]
fn sample_linux_uses_hostload() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct StatFs(AtomicUsize);
    impl Fs for StatFs {
        fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
            if path != Path::new("/proc/20/stat") {
                return Err(io::Error::from(io::ErrorKind::NotFound));
            }
            let cpu = if self.0.fetch_add(1, Ordering::SeqCst) == 0 { 100 } else { 150 };
            Ok(format!("20 (slot) S 1 20 20 0 -1 0 0 0 0 0 {cpu} 0 0 0 20 0 1 0 100 0 0").into_bytes())
        }
        fn read_dir(&self, _: &Path) -> io::Result<Vec<DirEntry>> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
        fn metadata(&self, _: &Path) -> io::Result<FileInfo> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
        fn symlink_metadata(&self, _: &Path) -> io::Result<FileInfo> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
        fn read_link(&self, _: &Path) -> io::Result<PathBuf> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
    }
    let fs = StatFs(AtomicUsize::new(0));
    let runner = FakeRunner::new();
    let clock = Arc::new(FakeClock::new(now().instant));
    let sleeper = Advance(Arc::clone(&clock));
    let collect = || vec![Info { pid: 20, start_time: ago(3600), ..Info::default() }];
    let h = HostSampler {
        os: Kind::Linux,
        runner: &runner,
        fs: &fs,
        cpus: 1,
        collect: &collect,
        clock: clock.as_ref() as &dyn Clock,
        sleeper: &sleeper,
        cancelled: &never,
        baseline: None,
    };
    let s = h.sample(Duration::from_secs(1)).expect("sample");
    // 50 ticks at 100 Hz in 1s is 50%.
    assert!(s.basis == BASIS_WINDOW && s.cpu[&20] > 49.0 && s.cpu[&20] < 51.0, "{s:?}");
    assert_eq!(h.sample(Duration::ZERO).expect_err("zero window"), "sample window must be positive");
}

// Go: TestWaitLinux.
#[test]
fn wait_linux() {
    use crate::testfs::MapFs;
    let fs = MapFs::new([
        ("/proc/20/wchan", "futex_wait_queue\n"),
        ("/proc/21/wchan", "0"),
        ("/proc/20/fd/3", ""),
        ("/proc/20/fd/4", ""),
        ("/proc/21/fd/0", ""),
    ])
    .with_links([
        ("/proc/20/fd/3", "/work/lane/.slot.lock"),
        ("/proc/20/fd/4", "/work/lane/build.log"),
        ("/proc/21/fd/0", "pipe:[1]"),
    ]);
    let runner = FakeRunner::new();
    let got = WaitReader { os: Kind::Linux, runner: &runner, fs: &fs, proc_fs: "" }.read(&[20, 21]);
    let want = BTreeMap::from([(20, Wait { wchan: "futex_wait_queue".into(), lock_files: vec!["/work/lane/.slot.lock".into()] })]);
    assert_eq!(got, want);
}

// Go: TestWaitDarwin.
#[test]
fn wait_darwin() {
    let out = "p20\nfcwd\nn/work/lane\nf5\nn/work/lane/slot.lock\nf6\nn/work/lane/slot.lock\np21\nf3\nn/usr/lib/libclock.dylib\n";
    let runner = FakeRunner::new();
    runner.on(
        match_exact("lsof", &["-w", "-nP", "-p", "20,21", "-Fpn"]),
        Output { exit_code: 1, stdout: out.as_bytes().to_vec(), ..Output::default() },
    );
    let fs = crate::testfs::MapFs::new([]);
    let got = WaitReader { os: Kind::Darwin, runner: &runner, fs: &fs, proc_fs: "" }.read(&[20, 21]);
    assert_eq!(got, BTreeMap::from([(20, Wait { lock_files: vec!["/work/lane/slot.lock".into()], ..Wait::default() })]));
}

// Go: TestIsLockPath.
#[test]
fn is_lock_path_table() {
    for (p, want) in [
        ("/a/x.lock", true),
        ("/a/LOCK", true),
        ("/a/x.lck", true),
        ("/a/.lock-foo", true),
        ("/a/gc.lock.tmp", true),
        ("/a/clock.so", false),
        ("/a/locksmith", false),
        ("x.lock", false),
        ("/a/x.lock (deleted)", true),
    ] {
        assert_eq!(is_lock_path(p), want, "{p}");
    }
}

/// Go's `idFS`: two spellings of one directory (different case on a case-insensitive volume)
/// share an identity.
struct IdFs(BTreeMap<String, u64>);

impl Fs for IdFs {
    fn read(&self, _: &Path) -> io::Result<Vec<u8>> {
        Err(io::Error::from(io::ErrorKind::NotFound))
    }
    fn read_dir(&self, _: &Path) -> io::Result<Vec<DirEntry>> {
        Err(io::Error::from(io::ErrorKind::NotFound))
    }
    fn metadata(&self, path: &Path) -> io::Result<FileInfo> {
        let id = self.0.get(path.to_string_lossy().as_ref()).ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        Ok(FileInfo {
            file_type: FileType::Dir,
            len: 0,
            mode: 0,
            modified: None,
            dev: 1,
            ino: *id,
            ctime: None,
            uid: 0,
            nlink: 1,
            blocks: 0,
        })
    }
    fn symlink_metadata(&self, path: &Path) -> io::Result<FileInfo> {
        self.metadata(path)
    }
    fn read_link(&self, _: &Path) -> io::Result<PathBuf> {
        Err(io::Error::from(io::ErrorKind::NotFound))
    }
}

// Go: TestFindUsesOwnerCwdDecodingAndIdentity. idle reads cwds through owner's `Cwds` and matches
// through owner's matcher, so lsof's escaped non-ASCII names and a case-only difference on macOS
// both still put the process in scope.
#[test]
fn find_uses_owner_cwd_decoding_and_identity() {
    use crate::owner::Finder;
    let lsof_out = "p20\nR1\nfcwd\nn/work/gr\\xc3\\xbcn/wt\np30\nR1\nfcwd\nn/work/Lane\n";
    let fs = IdFs(
        [("/work/grün/WT", 1), ("/work/grün/wt", 1), ("/work/lane", 2), ("/work/Lane", 2)]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    );
    let runner = FakeRunner::new();
    runner
        .on(match_prefix("lsof", &["-w", "-nP", "-a", "-d", "cwd"]), Output { stdout: lsof_out.as_bytes().to_vec(), ..Output::default() });
    let eval = |p: &str| Ok(p.to_string());
    let procs = || Vec::new();
    let f = Finder {
        os: Kind::Darwin,
        runner: &runner,
        fs: &fs,
        proc_fs: "",
        is_root: true,
        uid: 0,
        self_pid: 0,
        exclude_pid: 0,
        eval_symlinks: &eval,
        procs: &procs,
        deadline: None,
    };
    let s = sample(idle_cpu());
    let (found, _) = f.cwds(&s.procs).expect("cwds");
    let matcher = std::cell::RefCell::new(CwdMatcher::new(&fs, &eval, true));
    let under = |cwd: &str, roots: &[String]| matcher.borrow_mut().under(cwd, roots);
    let mut o = opts();
    o.roots =
        vec![Root { path: "/work/grün/WT".into(), resolved: String::new() }, Root { path: "/work/lane".into(), resolved: String::new() }];
    o.under = Some(&under);
    let res = find(&s, &found, &o);
    assert_eq!(pids(&res.holders), vec![20, 30], "cwds {found:?}");
    assert_eq!(res.holders[0].matched, "/work/grün/WT");
}

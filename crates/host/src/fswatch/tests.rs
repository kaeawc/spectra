//! Go's `internal/fswatch` tests (`fswatch_test.go` and `robust_test.go`).
#![allow(clippy::disallowed_methods)] // the real-filesystem tests write their fixtures with std::fs

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::time::Duration;

use jiff::Timestamp;
use spectra_base::clock::FakeClock;
use spectra_base::fs::OsFs;

use super::*;

const SEC: i64 = 1_000_000_000;

fn t0() -> Timestamp {
    "2026-01-01T00:00:00Z".parse().expect("t0")
}

type OnRead = Box<dyn Fn(&str)>;

/// Go's `fakeFS`: a directory's entries; a missing directory fails (not as "not exist"), and
/// `/r` can be made to fail with `root_err`.
#[derive(Default)]
struct FakeTree {
    dirs: RefCell<HashMap<String, Vec<Entry>>>,
    root_err: RefCell<Option<TreeError>>,
    /// Called on every listing (Go's `cancelFS`).
    on_read: Option<OnRead>,
}

impl FakeTree {
    fn new(dirs: &[(&str, Vec<Entry>)]) -> FakeTree {
        FakeTree { dirs: RefCell::new(dirs.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect()), ..FakeTree::default() }
    }

    fn set(&self, dir: &str, es: Vec<Entry>) {
        self.dirs.borrow_mut().insert(dir.to_string(), es);
    }
}

impl Tree for FakeTree {
    fn read_dir(&self, path: &str) -> Result<Vec<Entry>, TreeError> {
        if let Some(f) = &self.on_read {
            f(path);
        }
        if path == "/r"
            && let Some(e) = self.root_err.borrow().clone()
        {
            return Err(e);
        }
        self.dirs.borrow().get(path).cloned().ok_or(TreeError { message: "no such dir".into(), not_exist: false })
    }
}

fn file(name: &str, size: i64, modsec: i64) -> Entry {
    Entry { name: name.into(), size, mod_time: Some((t0().as_second() + modsec, 0)), ..Entry::default() }
}

fn dir_entry(name: &str) -> Entry {
    Entry { name: name.into(), is_dir: true, ..Entry::default() }
}

fn link_entry(name: &str) -> Entry {
    Entry { name: name.into(), is_symlink: true, ..Entry::default() }
}

#[derive(Default)]
struct Collect {
    events: usize,
    warnings: Vec<String>,
}

impl Observer for Collect {
    fn event(&mut self, _: &Event) {
        self.events += 1;
    }
    fn warning(&mut self, msg: &str) {
        self.warnings.push(msg.to_string());
    }
}

struct Opts {
    top: usize,
    max_entries: i64,
    duration: i64,
}

/// Go's `harness`: `steps[i]` changes the tree before poll i+1, on a fake clock.
fn harness_with(tree: &FakeTree, steps: &[&dyn Fn()], o: Opts, obs: &mut dyn Observer) -> WatchResult {
    let clk = FakeClock::new(t0());
    let n = Cell::new(0usize);
    let sleep = |d: GoDuration| {
        if let Some(step) = steps.get(n.get()) {
            step();
        }
        n.set(n.get() + 1);
        clk.advance(Duration::from_nanos(u64::try_from(d.0).expect("positive")));
        Ok(())
    };
    let duration = if o.duration == 0 { steps.len() as i64 * SEC } else { o.duration };
    let cfg = Config {
        root: "/r".into(),
        interval: GoDuration(SEC),
        duration: GoDuration(duration),
        top: o.top,
        max_entries: o.max_entries,
        tree,
        clock: &clk,
        tz: &jiff::tz::TimeZone::UTC,
        sleep: &sleep,
        interrupted: &|| false,
    };
    run(&cfg, obs).expect("run")
}

fn harness(tree: &FakeTree, steps: &[&dyn Fn()]) -> WatchResult {
    harness_with(tree, steps, Opts { top: 10, max_entries: DEFAULT_MAX_ENTRIES, duration: 0 }, &mut Quiet)
}

fn kinds(res: &WatchResult) -> Vec<String> {
    res.events.iter().map(|e| format!("{}:{}", e.kind, e.path)).collect()
}

// Go: TestCreatedModifiedRemoved.
#[test]
fn created_modified_removed() {
    let t = FakeTree::new(&[("/r", vec![file("a", 1, 0), file("b", 1, 0)])]);
    let res = harness(
        &t,
        &[&|| t.set("/r", vec![file("a", 2, 0), file("b", 1, 0), file("c", 5, 1)]), &|| {
            t.set("/r", vec![file("a", 2, 0), file("c", 5, 1)])
        }],
    );
    assert_eq!(kinds(&res), ["modified:/r/a", "created:/r/c", "removed:/r/b"]);
    assert_eq!(res.summary.counts, Counts { created: 1, modified: 1, removed: 1 });
    assert_eq!((res.polls, res.duration_ms), (2, 2000));
}

// Go: TestMtimeOnlyChangeIsModified.
#[test]
fn mtime_only_change_is_modified() {
    let t = FakeTree::new(&[("/r", vec![file("a", 1, 0)])]);
    assert_eq!(kinds(&harness(&t, &[&|| t.set("/r", vec![file("a", 1, 9)])])), ["modified:/r/a"]);
}

// Go: TestUnchangedTreeEmitsNothing.
#[test]
fn unchanged_tree_emits_nothing() {
    let t = FakeTree::new(&[("/r", vec![file("a", 1, 0), dir_entry("d")]), ("/r/d", vec![file("x", 1, 0)])]);
    let mut obs = Collect::default();
    let res = harness_with(&t, &[&|| {}, &|| {}, &|| {}], Opts { top: 10, max_entries: DEFAULT_MAX_ENTRIES, duration: 0 }, &mut obs);
    assert!(obs.events == 0 && res.events.is_empty() && res.summary.total_events == 0 && res.polls == 3, "{res:?}");
}

// Go: TestBusiestRanking.
#[test]
fn busiest_ranking() {
    let t = FakeTree::new(&[
        ("/r", vec![dir_entry("d"), dir_entry("e")]),
        ("/r/d", vec![file("hot", 1, 0), file("warm", 1, 0)]),
        ("/r/e", vec![file("x", 1, 0)]),
    ]);
    let bump = |hot, warm, x| {
        t.set("/r/d", vec![file("hot", hot, 0), file("warm", warm, 0)]);
        t.set("/r/e", vec![file("x", x, 0)]);
    };
    let res = harness_with(
        &t,
        &[&|| bump(2, 1, 2), &|| bump(3, 2, 2), &|| bump(4, 2, 2)],
        Opts { top: 2, max_entries: DEFAULT_MAX_ENTRIES, duration: 0 },
        &mut Quiet,
    );
    let f: Vec<(&str, i64)> = res.summary.busiest_files.iter().map(|b| (b.path.as_str(), b.events)).collect();
    assert_eq!(f, [("/r/d/hot", 3), ("/r/d/warm", 1)]);
    let d: Vec<(&str, i64)> = res.summary.busiest_dirs.iter().map(|b| (b.path.as_str(), b.events)).collect();
    assert_eq!(d, [("/r/d", 4), ("/r/e", 1)]);
    assert!(res.summary.busiest_files[0].exists && res.summary.distinct_files == 3);
}

// Go: TestRemovedFileNotExists, TestSymlinkBusiestFileDoesNotExistAsFile.
#[test]
fn removed_or_symlinked_file_does_not_exist() {
    let t = FakeTree::new(&[("/r", vec![file("a", 1, 0)])]);
    let res = harness(&t, &[&|| t.set("/r", vec![])]);
    assert!(res.summary.busiest_files.len() == 1 && !res.summary.busiest_files[0].exists);
    let t = FakeTree::new(&[("/r", vec![file("g", 1, 0)])]);
    let res = harness(&t, &[&|| t.set("/r", vec![link_entry("g")])]);
    assert!(res.summary.busiest_files.len() == 1 && !res.summary.busiest_files[0].exists);
}

// Go: TestEarlyCancelReportsElapsed.
#[test]
fn early_cancel_reports_elapsed() {
    let t = FakeTree::new(&[("/r", vec![file("a", 1, 0)])]);
    let clk = FakeClock::new(t0());
    let polls = Cell::new(0);
    let cancelled = Cell::new(false);
    let sleep = |d: GoDuration| {
        polls.set(polls.get() + 1);
        if polls.get() == 3 {
            cancelled.set(true);
            return Err(());
        }
        clk.advance(Duration::from_nanos(u64::try_from(d.0).expect("positive")));
        Ok(())
    };
    let interrupted = || cancelled.get();
    let cfg = Config {
        root: "/r".into(),
        interval: GoDuration(SEC),
        duration: GoDuration(60 * SEC),
        top: 5,
        max_entries: 100,
        tree: &t,
        clock: &clk,
        tz: &jiff::tz::TimeZone::UTC,
        sleep: &sleep,
        interrupted: &interrupted,
    };
    let res = run(&cfg, &mut Quiet).expect("run");
    assert_eq!((res.duration_ms, res.polls), (2000, 2));
}

// Go: TestTruncation, TestTruncationDoesNotInventEvents.
#[test]
fn truncation() {
    let t = FakeTree::new(&[("/r", vec![file("a", 1, 0), file("b", 1, 0), file("c", 1, 0), file("d", 1, 0)])]);
    let res = harness_with(&t, &[&|| {}], Opts { top: 10, max_entries: 2, duration: 0 }, &mut Quiet);
    assert!(res.summary.truncated && !res.summary.truncation_note.is_empty() && res.summary.tracked_entries == 2);
    assert!(res.events.is_empty());
    let t = FakeTree::new(&[("/r", vec![file("a", 1, 0), file("b", 1, 0), file("c", 1, 0), file("d", 1, 0), file("e", 1, 0)])]);
    let res = harness_with(
        &t,
        &[&|| t.set("/r", vec![file("b", 1, 0), file("c", 1, 0), file("d", 1, 0), file("e", 1, 0)])],
        Opts { top: 10, max_entries: 3, duration: 0 },
        &mut Quiet,
    );
    assert_eq!(kinds(&res), ["removed:/r/a"], "d slid into the window; it was not created");
    assert!(res.summary.truncated && res.summary.tracked_entries == 3);
}

// Go: TestSymlinkNotFollowed, TestTruncatedLastFollowsTreeOrder.
#[test]
fn take_order_and_symlinks() {
    let t = FakeTree::new(&[("/r", vec![Entry { is_dir: true, ..link_entry("link") }]), ("/r/link", vec![file("secret", 1, 0)])]);
    let snap = take(&t, "/r", 100, &|| false).expect("take");
    assert!(!snap.entries.contains_key("/r/link/secret"));
    assert_eq!(snap.entries["/r/link"].kind, ENTRY_SYMLINK);
    let t = FakeTree::new(&[("/r", vec![dir_entry("a"), file("a.b", 1, 0)]), ("/r/a", vec![file("x", 1, 0)])]);
    let snap = take(&t, "/r", 2, &|| false).expect("take");
    assert!(snap.entries.contains_key("/r/a/x") && snap.last == "/r/a/x" && snap.truncated, "{snap:?}");
    assert!(path_less("/r/a/x", "/r/a.b") && !path_less("/r/a.b", "/r/a/x") && path_less("/r/a", "/r/a/x"));
}

// Go: TestTypeChangesAreRemovedThenCreated.
#[test]
fn type_changes_are_removed_then_created() {
    let linkdir = Entry { is_dir: true, ..link_entry("x") };
    for (name, from, to, want) in [
        ("file to dir", file("x", 1, 0), dir_entry("x"), ["removed:file:/r/x", "created:dir:/r/x"]),
        ("dir to file", dir_entry("x"), file("x", 1, 0), ["removed:dir:/r/x", "created:file:/r/x"]),
        ("file to symlink", file("x", 1, 0), link_entry("x"), ["removed:file:/r/x", "created:symlink:/r/x"]),
        ("symlink to dir", linkdir, dir_entry("x"), ["removed:symlink:/r/x", "created:dir:/r/x"]),
    ] {
        let t = FakeTree::new(&[("/r", vec![from]), ("/r/x", vec![])]);
        let res = harness(&t, &[&|| t.set("/r", vec![to.clone()])]);
        let got: Vec<String> = res.events.iter().map(|e| format!("{}:{}:{}", e.kind, e.entry_kind, e.path)).collect();
        assert_eq!(got, want, "{name}");
    }
}

// Go: TestUnreadableSubdirWarnsOnceAndKeepsEntries.
#[test]
fn unreadable_subdir_warns_once() {
    let t = FakeTree::new(&[("/r", vec![dir_entry("d"), file("a", 1, 0)]), ("/r/d", vec![file("x", 1, 0)])]);
    let mut obs = Collect::default();
    let res = harness_with(
        &t,
        &[
            &|| {
                t.dirs.borrow_mut().remove("/r/d");
            },
            &|| {},
            &|| t.set("/r/d", vec![file("x", 1, 0)]),
        ],
        Opts { top: 10, max_entries: DEFAULT_MAX_ENTRIES, duration: 0 },
        &mut obs,
    );
    assert_eq!((obs.warnings.len(), res.events.len(), res.warnings.len()), (1, 0, 1));
    assert_eq!(res.warnings[0], "directory /r/d is unreadable; changes under it are not seen");
}

fn root_err_run(t: &FakeTree, duration: i64, on_sleep: &dyn Fn(usize)) -> WatchResult {
    let clk = FakeClock::new(t0());
    let n = Cell::new(0);
    let sleep = |d: GoDuration| {
        n.set(n.get() + 1);
        on_sleep(n.get());
        clk.advance(Duration::from_nanos(u64::try_from(d.0).expect("positive")));
        Ok(())
    };
    let cfg = Config {
        root: "/r".into(),
        interval: GoDuration(SEC),
        duration: GoDuration(duration),
        top: 5,
        max_entries: 100,
        tree: t,
        clock: &clk,
        tz: &jiff::tz::TimeZone::UTC,
        sleep: &sleep,
        interrupted: &|| false,
    };
    run(&cfg, &mut Quiet).expect("run")
}

// Go: TestTransientRootErrorSkipsPoll.
#[test]
fn transient_root_error_skips_poll() {
    let t = FakeTree::new(&[("/r", vec![file("a", 1, 0), file("b", 1, 0)])]);
    let res = root_err_run(&t, 3 * SEC, &|n| {
        *t.root_err.borrow_mut() = (n == 1).then(|| TreeError { message: "permission blip".into(), not_exist: false });
    });
    assert_eq!((res.polls_failed, res.polls, res.events.len()), (1, 2, 0));
}

// Go: TestRootGoneEndsWatch.
#[test]
fn root_gone_ends_watch() {
    let t = FakeTree::new(&[("/r", vec![file("a", 1, 0)])]);
    let res = root_err_run(&t, 60 * SEC, &|_| {
        *t.root_err.borrow_mut() = Some(TreeError { message: "read dir /r: file does not exist".into(), not_exist: true });
    });
    assert_eq!(res.ended_reason, "watched path no longer exists: read dir /r: file does not exist");
    assert_eq!((res.polls, res.events.len(), res.duration_ms), (0, 0, 1000));
}

// Go: TestCancelledScanIsAbandoned.
#[test]
fn cancelled_scan_is_abandoned() {
    let armed = std::rc::Rc::new(Cell::new(false));
    let cancelled = std::rc::Rc::new(Cell::new(false));
    let mut t =
        FakeTree::new(&[("/r", vec![dir_entry("d"), dir_entry("e")]), ("/r/d", vec![file("x", 1, 0)]), ("/r/e", vec![file("y", 1, 0)])]);
    let (a, c) = (armed.clone(), cancelled.clone());
    t.on_read = Some(Box::new(move |p| {
        if a.get() && p == "/r/d" {
            c.set(true);
        }
    }));
    let clk = FakeClock::new(t0());
    let sleep = |d: GoDuration| {
        armed.set(true);
        t.set("/r", vec![dir_entry("d")]); // a diff of the partial scan would report e removed
        clk.advance(Duration::from_nanos(u64::try_from(d.0).expect("positive")));
        Ok(())
    };
    let interrupted = || cancelled.get();
    let cfg = Config {
        root: "/r".into(),
        interval: GoDuration(SEC),
        duration: GoDuration(60 * SEC),
        top: 5,
        max_entries: 100,
        tree: &t,
        clock: &clk,
        tz: &jiff::tz::TimeZone::UTC,
        sleep: &sleep,
        interrupted: &interrupted,
    };
    let res = run(&cfg, &mut Quiet).expect("run");
    assert!(res.events.is_empty() && res.polls == 0, "{res:?}");
    assert_eq!(take(&t, "/r", 10, &interrupted), Err(TakeError::Interrupted));
    assert_eq!(TakeError::Interrupted.to_string(), "scan interrupted: context canceled");
}

// Go: TestUnreadableRootIsError.
#[test]
fn unreadable_root_is_error() {
    let clk = FakeClock::new(t0());
    let cfg = Config {
        root: "/nope".into(),
        interval: GoDuration(SEC),
        duration: GoDuration(SEC),
        top: 1,
        max_entries: 1,
        tree: &FakeTree::default(),
        clock: &clk,
        tz: &jiff::tz::TimeZone::UTC,
        sleep: &|_| Ok(()),
        interrupted: &|| false,
    };
    assert!(run(&cfg, &mut Quiet).is_err());
}

fn tmp(name: &str) -> String {
    crate::process::test_dir(&format!("fswatch-{name}")).to_string_lossy().into_owned()
}

// Go: TestRealFilesystem.
#[test]
fn real_filesystem() {
    let dir = tmp("real");
    let a = format!("{dir}/a.txt");
    std::fs::write(&a, "x").expect("write");
    std::os::unix::fs::symlink(&dir, format!("{dir}/loop")).expect("symlink");
    let clk = FakeClock::new(t0());
    let n = Cell::new(0);
    let sleep = |d: GoDuration| {
        n.set(n.get() + 1);
        if n.get() == 1 {
            std::fs::write(&a, "longer").expect("write");
            std::fs::write(format!("{dir}/new.txt"), "n").expect("write");
        }
        clk.advance(Duration::from_nanos(u64::try_from(d.0).expect("positive")));
        Ok(())
    };
    let tree = FsTree(&OsFs);
    let cfg = Config {
        root: dir.clone(),
        interval: GoDuration(SEC),
        duration: GoDuration(2 * SEC),
        top: 5,
        max_entries: 100,
        tree: &tree,
        clock: &clk,
        tz: &jiff::tz::TimeZone::UTC,
        sleep: &sleep,
        interrupted: &|| false,
    };
    let res = run(&cfg, &mut Quiet).expect("run");
    assert_eq!(res.summary.counts, Counts { created: 1, modified: 1, removed: 0 }, "{:?}", res.events);
    let missing = FsTree(&OsFs).read_dir(&format!("{dir}/missing")).expect_err("missing");
    assert!(missing.not_exist);
    assert_eq!(missing.message, format!("read dir {dir}/missing: open {dir}/missing: no such file or directory"));
}

// Go: TestOSFSUnstattableChildrenAreUnreadable.
#[test]
fn unstattable_children_are_unreadable() {
    if spectra_sys::euid() == 0 {
        return; // permission checks do not apply to root
    }
    let base = tmp("unstattable");
    let d = format!("{base}/d");
    std::fs::create_dir(&d).expect("mkdir");
    std::fs::write(format!("{d}/f"), "x").expect("write");
    std::fs::set_permissions(&d, std::os::unix::fs::PermissionsExt::from_mode(0o400)).expect("chmod");
    let listed = FsTree(&OsFs).read_dir(&d);
    let snap = take(&FsTree(&OsFs), &base, 100, &|| false);
    std::fs::set_permissions(&d, std::os::unix::fs::PermissionsExt::from_mode(0o700)).expect("chmod back");
    assert!(listed.is_err(), "{listed:?}");
    assert!(snap.expect("take").unreadable.contains(&d));
}

// Go: TestFswatchRootResolvesDotDotAfterSymlink (cmd/spectra), for resolve_root.
#[test]
fn resolve_root_applies_dotdot_after_symlink() {
    let base = tmp("root");
    let base = crate::hostload::resolve::eval_symlinks(&OsFs, &base).expect("eval");
    let child = format!("{base}/other/child");
    std::fs::create_dir_all(&child).expect("mkdir");
    let link = format!("{base}/link");
    std::os::unix::fs::symlink(&child, &link).expect("symlink");
    assert_eq!(resolve_root(&OsFs, Some("/"), &format!("{link}/..")), Ok(format!("{base}/other")));
    assert_eq!(resolve_root(&OsFs, Some("/"), &link), Ok(child));
    assert!(resolve_root(&OsFs, None, "x").is_err());
}

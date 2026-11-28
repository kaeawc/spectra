#![allow(clippy::disallowed_methods)]

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use spectra_base::clock::FakeClock;
use spectra_base::fs::{DirEntry as FsDirEntry, FileInfo, Fs, OsFs};

use super::*;
use crate::process::test_dir;

fn write_file(path: &Path, size: usize) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    std::fs::write(path, vec![0u8; size]).expect("write");
}

fn root_str(p: &Path) -> String {
    p.to_str().expect("utf8").to_string()
}

fn run_on(fs: &dyn Fs, root: &str, opts: Options, cancelled: &dyn Fn() -> bool) -> Result {
    let clock = FakeClock::new(jiff::Timestamp::UNIX_EPOCH);
    let cwd = || Some("/".to_string());
    let env = Env { fs, clock: &clock, cwd: &cwd, cancelled };
    walk(&env, root, &opts).expect("walk")
}

fn walk_root(root: &Path, opts: Options) -> Result {
    run_on(&OsFs, &root_str(root), opts, &|| false)
}

fn dir_size(r: &Result, path: &Path) -> Option<u64> {
    r.dirs.iter().find(|d| d.path == root_str(path)).map(|d| d.allocated_bytes)
}

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

// Go: TestCumulativeDirSizes.
#[test]
fn cumulative_dir_sizes() {
    let root = test_dir("du-cumulative");
    write_file(&root.join("a/f1"), 64 * 1024);
    write_file(&root.join("a/b/f2"), 128 * 1024);
    let r = walk_root(&root, Options::default());
    let a = dir_size(&r, &root.join("a")).expect("a");
    let b = dir_size(&r, &root.join("a/b")).expect("b");
    assert!(a > b && b >= 128 * 1024, "a={a} b={b}");
    assert!(r.total_bytes >= a);
    assert_eq!((r.file_count, r.dir_count), (2, 3));
    std::fs::remove_dir_all(root).expect("cleanup");
}

// Go: TestTopNOrderingAndTruncation.
#[test]
fn top_n_ordering_and_truncation() {
    let root = test_dir("du-topn");
    for (i, sz) in [40usize, 400, 4, 4000, 40000].iter().enumerate() {
        write_file(&root.join(char::from(b'a' + u8::try_from(i).expect("small")).to_string()), sz * 1024);
    }
    let r = walk_root(&root, Options { top: 3, ..Options::default() });
    assert_eq!(r.files.len(), 3);
    assert!(r.files.windows(2).all(|w| w[0].allocated_bytes >= w[1].allocated_bytes), "{:?}", r.files);
    assert_eq!((base(&r.files[0].path), base(&r.files[2].path)), ("e", "b"));
    std::fs::remove_dir_all(root).expect("cleanup");
}

// Go: TestDepthLimitsReportingNotTotals.
#[test]
fn depth_limits_reporting_not_totals() {
    let root = test_dir("du-depth");
    write_file(&root.join("a/b/c/f"), 256 * 1024);
    let deep = walk_root(&root, Options::default());
    let shallow = walk_root(&root, Options { depth: 1, ..Options::default() });
    assert_eq!(shallow.dirs.len(), 1);
    assert_eq!(base(&shallow.dirs[0].path), "a");
    assert_eq!(shallow.total_bytes, deep.total_bytes);
    let a1 = dir_size(&shallow, &root.join("a")).expect("a shallow");
    let a2 = dir_size(&deep, &root.join("a")).expect("a deep");
    assert!(a1 != 0 && a1 == a2);
    std::fs::remove_dir_all(root).expect("cleanup");
}

// Go: TestHardLinkCountedOnce.
#[test]
fn hard_link_counted_once() {
    let root = test_dir("du-hardlink");
    write_file(&root.join("orig"), 128 * 1024);
    std::fs::hard_link(root.join("orig"), root.join("link")).expect("link");
    let r = walk_root(&root, Options::default());
    assert_eq!(r.file_count, 1);
    assert_eq!(r.files.len(), 1, "{:?}", r.files);
    std::fs::remove_dir_all(root).expect("cleanup");
}

// Go: TestSymlinkNotFollowed.
#[test]
fn symlink_not_followed() {
    let root = test_dir("du-symlink");
    let outside = test_dir("du-symlink-outside");
    write_file(&outside.join("big"), 1024 * 1024);
    std::os::unix::fs::symlink(&outside, root.join("out")).expect("link");
    std::os::unix::fs::symlink(&root, root.join("loop")).expect("loop");
    let r = walk_root(&root, Options::default());
    assert!(r.total_bytes < 1024 * 1024, "total {} suggests the symlink was followed", r.total_bytes);
    assert!(r.files.iter().all(|f| !f.path.contains("big")), "{:?}", r.files);
    std::fs::remove_dir_all(root).expect("cleanup");
    std::fs::remove_dir_all(outside).expect("cleanup");
}

// Go: TestSparseFileAllocatedLessThanApparent.
#[test]
fn sparse_file_allocated_less_than_apparent() {
    let root = test_dir("du-sparse");
    let f = std::fs::File::create(root.join("sparse")).expect("create");
    f.set_len(64 * 1024 * 1024).expect("truncate");
    drop(f);
    let r = walk_root(&root, Options::default());
    assert_eq!(r.files.len(), 1, "{:?}", r.files);
    let fe = &r.files[0];
    if fe.allocated_bytes < 64 * 1024 * 1024 {
        assert_eq!(fe.apparent_bytes, 64 * 1024 * 1024);
    }
    std::fs::remove_dir_all(root).expect("cleanup");
}

// Go: TestUnreadableDirRecorded.
#[test]
fn unreadable_dir_recorded() {
    use std::os::unix::fs::PermissionsExt;
    let root = test_dir("du-unreadable");
    let locked = root.join("locked");
    write_file(&locked.join("x"), 1024);
    write_file(&root.join("ok/y"), 128 * 1024);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o0)).expect("chmod");
    if std::fs::read_dir(&locked).is_ok() {
        // Running as root: chmod 000 is not enforced.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        std::fs::remove_dir_all(root).expect("cleanup");
        return;
    }
    let r = walk_root(&root, Options::default());
    assert_eq!(r.unreadable.len(), 1, "{:?}", r.unreadable);
    assert_eq!(r.unreadable[0].path, root_str(&locked));
    // The error names the resolved path, as Go's os.Open of the real root does.
    let real = std::fs::canonicalize(&root).expect("canonical").join("locked");
    assert_eq!(r.unreadable[0].error, format!("open {}: permission denied", root_str(&real)));
    assert!(dir_size(&r, &root.join("ok")).is_some(), "walk did not continue past the unreadable dir");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::remove_dir_all(root).expect("cleanup");
}

// Go: TestMissingPath.
#[test]
fn missing_path() {
    let root = test_dir("du-missing");
    let missing = root_str(&root.join("nope"));
    let clock = FakeClock::new(jiff::Timestamp::UNIX_EPOCH);
    let cwd = || None;
    let env = Env { fs: &OsFs, clock: &clock, cwd: &cwd, cancelled: &|| false };
    let err = walk(&env, &missing, &Options::default()).expect_err("missing");
    assert_eq!(err, format!("stat {missing}: stat {missing}: no such file or directory"));
    std::fs::remove_dir_all(root).expect("cleanup");
}

// Go: TestMinSize.
#[test]
fn min_size_filters_reporting_only() {
    let root = test_dir("du-minsize");
    write_file(&root.join("small"), 1024);
    write_file(&root.join("big"), 1024 * 1024);
    let r = walk_root(&root, Options { min_size: 512 * 1024, ..Options::default() });
    assert_eq!(r.files.len(), 1, "{:?}", r.files);
    assert_eq!(base(&r.files[0].path), "big");
    assert_eq!(r.file_count, 2);
    std::fs::remove_dir_all(root).expect("cleanup");
}

// Go: TestCancelledContextPartial.
#[test]
fn cancelled_walk_is_partial() {
    let root = test_dir("du-cancelled");
    write_file(&root.join("a/f"), 1024);
    let r = run_on(&OsFs, &root_str(&root), Options::default(), &|| true);
    assert!(r.partial);
    assert_eq!((r.file_count, r.dir_count), (0, 1));
    std::fs::remove_dir_all(root).expect("cleanup");
}

// Go: TestSymlinkedRootKeepsTypedPrefix.
#[test]
fn symlinked_root_keeps_typed_prefix() {
    let real = test_dir("du-real");
    write_file(&real.join("d/f"), 64 * 1024);
    let holder = test_dir("du-link-holder");
    let link = holder.join("link");
    std::os::unix::fs::symlink(&real, &link).expect("link");
    let r = walk_root(&link, Options::default());
    assert_eq!(r.root, root_str(&link));
    assert!(!r.resolved_root.is_empty());
    assert!(dir_size(&r, &link.join("d")).is_some(), "entries not under the typed root: {:?}", r.dirs);
    std::fs::remove_dir_all(real).expect("cleanup");
    std::fs::remove_dir_all(holder).expect("cleanup");
}

/// An [`Fs`] over the real one that rewrites what `lstat` reports.
struct HookFs<F: Fn(&Path, &mut FileInfo) + Send + Sync> {
    hook: F,
}

impl<F: Fn(&Path, &mut FileInfo) + Send + Sync> Fs for HookFs<F> {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        OsFs.read(path)
    }
    fn read_dir(&self, path: &Path) -> io::Result<Vec<FsDirEntry>> {
        OsFs.read_dir(path)
    }
    fn metadata(&self, path: &Path) -> io::Result<FileInfo> {
        let mut fi = OsFs.metadata(path)?;
        (self.hook)(path, &mut fi);
        Ok(fi)
    }
    fn symlink_metadata(&self, path: &Path) -> io::Result<FileInfo> {
        let mut fi = OsFs.symlink_metadata(path)?;
        (self.hook)(path, &mut fi);
        Ok(fi)
    }
    fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        OsFs.read_link(path)
    }
}

// Go: TestVisitedDirectorySkipped.
#[test]
fn visited_directory_skipped() {
    let root = test_dir("du-visited");
    write_file(&root.join("a/f"), 4096);
    write_file(&root.join("b/f"), 4096);
    let fs = HookFs {
        hook: |_: &Path, fi: &mut FileInfo| {
            if fi.file_type == FileType::Dir {
                fi.dev = 1;
                fi.ino = 42;
            }
        },
    };
    let r = run_on(&fs, &root_str(&root), Options::default(), &|| false);
    // The hook gives the root the same identity as its children, so both are already visited.
    assert_eq!(r.skipped.len(), 2, "{:?}", r.skipped);
    assert!(r.skipped.iter().all(|s| s.reason == "already visited"));
    std::fs::remove_dir_all(root).expect("cleanup");
}

// Go: TestOtherFilesystemRecorded.
#[test]
fn other_filesystem_recorded() {
    let root = test_dir("du-otherfs");
    write_file(&root.join("m/f"), 4096);
    let fs = HookFs {
        hook: |p: &Path, fi: &mut FileInfo| {
            if fi.file_type == FileType::Dir && p.file_name().is_some_and(|n| n == "m") {
                fi.dev += 1;
            }
        },
    };
    let r = run_on(&fs, &root_str(&root), Options::default(), &|| false);
    assert_eq!(r.skipped.len(), 1, "{:?}", r.skipped);
    assert_eq!(r.skipped[0].reason, "different filesystem");
    let r = run_on(&fs, &root_str(&root), Options { cross_mounts: true, ..Options::default() }, &|| false);
    assert!(r.skipped.is_empty(), "{:?}", r.skipped);
    std::fs::remove_dir_all(root).expect("cleanup");
}

// Go: TestCancelMidDirectoryPartial.
#[test]
fn cancel_mid_directory_is_partial() {
    let root = test_dir("du-middir");
    for i in 0..300 {
        write_file(&root.join(format!("d/f{i:04}")), 1);
    }
    let calls = AtomicUsize::new(0);
    let cancel = AtomicBool::new(false);
    let fs = HookFs {
        hook: |_: &Path, _: &mut FileInfo| {
            if calls.fetch_add(1, Ordering::SeqCst) + 1 == 50 {
                cancel.store(true, Ordering::SeqCst);
            }
        },
    };
    let r = run_on(&fs, &root_str(&root), Options::default(), &|| cancel.load(Ordering::SeqCst));
    assert!(r.partial && r.file_count < 300, "partial={} files={}", r.partial, r.file_count);
    std::fs::remove_dir_all(root).expect("cleanup");
}

// Go: TestJSONShape.
#[test]
fn json_shape() {
    let root = test_dir("du-json");
    write_file(&root.join("a/f"), 4096);
    let r = walk_root(&root, Options::default());
    let v: serde_json::Value = serde_json::from_slice(&spectra_base::gojson::to_vec(&r).expect("json")).expect("parse");
    for k in ["root", "total_bytes", "file_count", "dir_count", "top_dirs", "top_files", "unreadable", "partial", "elapsed_ms", "skipped"] {
        assert!(v.get(k).is_some(), "missing key {k} in {v}");
    }
    assert_eq!(v["unreadable"], serde_json::json!([]), "unreadable should be [] not null");
    std::fs::remove_dir_all(root).expect("cleanup");
}

// Go: TestDotDotAfterSymlinkedRoot.
#[test]
fn dot_dot_after_symlinked_root() {
    let base_dir = test_dir("du-dotdot");
    write_file(&base_dir.join("real/data/f"), 64 * 1024);
    std::fs::create_dir_all(base_dir.join("real/sub")).expect("mkdir");
    std::os::unix::fs::symlink(base_dir.join("real/sub"), base_dir.join("link")).expect("link");
    // Join would clean the "..".
    let typed = format!("{}/link/..", root_str(&base_dir));
    let r2 = run_on(&OsFs, &typed, Options::default(), &|| false);
    assert!(r2.unreadable.is_empty(), "{:?}", r2.unreadable);
    assert_eq!(r2.file_count, 1, "files={}", r2.file_count);
    std::fs::remove_dir_all(base_dir).expect("cleanup");
}

// Go: TestDeepTreeBoundedHandles. A listing is read whole and closed before recursing, so a deep
// tree holds no descriptors; this checks the recursion itself copes with the depth.
#[test]
fn deep_tree_walks() {
    let root = test_dir("du-deep");
    let mut dir = root.clone();
    for _ in 0..300 {
        dir = dir.join("d");
    }
    write_file(&dir.join("bottom"), 64 * 1024);
    let r = walk_root(&root, Options::default());
    assert_eq!((r.file_count, r.dir_count), (1, 301));
    assert!(r.unreadable.is_empty(), "{:?}", r.unreadable);
    std::fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn ranked_order_breaks_ties_by_descending_path() {
    let mut top = TopN::new(2);
    for (size, path) in [(5u64, "b"), (5, "a"), (5, "c"), (9, "z")] {
        top.push(size, path, path.to_string());
    }
    // The 9 stays; of the equal 5s the smaller path ranks higher, so "a" beats "b" and "c".
    assert_eq!(top.sorted(), vec!["z".to_string(), "a".to_string()]);
}

#[test]
fn apparent_size_shown_only_past_ten_percent() {
    assert!(!differs_by_10_pct(100, 100));
    assert!(!differs_by_10_pct(100, 111));
    assert!(differs_by_10_pct(100, 112));
    assert!(differs_by_10_pct(112, 100));
    assert!(!differs_by_10_pct(0, 0));
    assert!(differs_by_10_pct(0, 1));
}

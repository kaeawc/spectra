#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use jiff::tz::{Offset, TimeZone};
use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_base::fs::{Fs, OsFs};
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, match_exact};

use super::footprint::{DirSize, top_dirs};
use super::logs::{is_log_shaped_file, log_roots};
use super::mounts::{DarwinMount, convert_mounts};
use super::snapshots::{classify_snapshot_name, parse_apfs_snapshots};
use super::spotlight::{SpotlightStatus, collect_spotlight, parse_mdutil_status, spotlight_for_path};
use super::volumes::{parse_df, parse_mount_infos, parse_proc_mounts};
use super::walk::{disk_bytes, walk_tree, walk_tree_lstat};
use super::*;
use crate::process::test_dir;

const DF_OUTPUT: &str = "Filesystem                       1024-blocks      Used Available Capacity Mounted on
/dev/disk3s1s1                   971309944 413876292 444843444    49% /
devfs                                  386       386         0   100% /dev
/dev/disk3s6                     971309944    753792 444843444     1% /System/Volumes/VM
/dev/disk3s2                     971309944  13285364 444843444     3% /System/Volumes/Preboot
/dev/disk3s4                     971309944   1107516 444843444     1% /System/Volumes/Recovery
/dev/disk3s5                     971309944   5312168 444843444     2% /data
map auto_home                            0         0         0   100% /System/Volumes/Data/home
";

const MOUNT_OUTPUT: &str = "/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
devfs on /dev (devfs, local, nobrowse)
/dev/disk3s5 on /data (apfs, local, journaled)
";

const SNAPSHOT_FIXTURE: &[u8] = include_bytes!("testdata/apfs-snapshots.plist");

fn utc() -> TimeZone {
    TimeZone::UTC
}

fn write_sized(path: &Path, n: usize) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    std::fs::write(path, vec![0u8; n]).expect("write");
}

fn lstat_bytes(path: &Path) -> i64 {
    disk_bytes(&OsFs.symlink_metadata(path).expect("lstat"))
}

fn sum_regular(dir: &Path) -> i64 {
    let mut total = 0;
    for e in OsFs.read_dir(dir).expect("dir") {
        let p = dir.join(&e.name);
        if e.file_type == spectra_base::fs::FileType::Dir {
            total += sum_regular(&p);
        } else {
            total += lstat_bytes(&p);
        }
    }
    total
}

fn s(p: &Path) -> String {
    p.to_str().expect("utf8").to_string()
}

fn run_with(runner: &FakeRunner) -> impl Fn(&str, &[&str]) -> Result<Vec<u8>, String> + Sync + '_ {
    move |name, args| {
        let cmd = spectra_base::proc::Cmd::new(name, args.iter().copied());
        spectra_base::proc::output(runner, &cmd).map_err(|e| e.to_string())
    }
}

// Go: TestParseDFLinux.
#[test]
fn parse_df_linux() {
    let df = "Filesystem     1024-blocks      Used Available Capacity Mounted on
/dev/nvme0n1p2   488384032 200000000 263000000      44% /
tmpfs             16384000         0  16384000       0% /dev/shm
devtmpfs           8192000         0   8192000       0% /dev
/dev/loop3           56320     56320         0     100% /snap/core
/dev/nvme0n1p1      523248     12000    511248       3% /boot/efi
";
    let mounts: Vec<String> = parse_df(df, Kind::Linux).into_iter().map(|v| v.mount_point).collect();
    assert_eq!(mounts, vec!["/", "/boot/efi"], "pseudo and loop filesystems are excluded on Linux");
}

// Go: TestParseProcMounts.
#[test]
fn parse_proc_mounts_decodes_escaped_spaces() {
    let got = parse_proc_mounts(
        "/dev/nvme0n1p2 / ext4 rw,relatime 0 0\ntmpfs /dev/shm tmpfs rw,nosuid 0 0\n/dev/sdb1 /mnt/my\\040disk xfs rw 0 0\n",
    );
    assert_eq!(got["/"].fs_type, "ext4");
    assert_eq!(got["/mnt/my disk"].fs_type, "xfs");
    assert!(!got["/"].read_only);
}

#[test]
fn parse_proc_mounts_reads_ro_option_and_octal_escapes() {
    let got = parse_proc_mounts(
        "overlay /mnt/ov overlay ro,relatime,lowerdir=/a:/b 0 0\n/dev/sdb1 /mnt/a\\011b\\134c xfs rw,errors=ro 0 0\nx /mnt/rw ext4 rw 0 0\n",
    );
    assert!(got["/mnt/ov"].read_only);
    assert!(!got["/mnt/rw"].read_only);
    assert!(!got["/mnt/a\tb\\c"].read_only, "only the ro token counts, not errors=ro");
}

#[test]
fn parse_df_linux_keeps_boundary_lookalikes_and_spaced_mounts() {
    let df = "Filesystem 1024-blocks Used Available Capacity Mounted on
overlay 100 10 90 10% /devel
/dev/sdb1 100 10 90 10% /runner-data
/dev/sdc1 100 10 90 10% /mnt/My Disk
devtmpfs 100 0 100 0% /dev
/dev/sdd1 100 10 90 10% /run/media
/dev/sde1 100 10 90 10% /dev/foo
";
    let mounts: Vec<String> = parse_df(df, Kind::Linux).into_iter().map(|v| v.mount_point).collect();
    assert_eq!(mounts, vec!["/devel", "/runner-data", "/mnt/My Disk"]);
}

#[test]
fn parse_df_darwin_prefix_filter_unchanged() {
    let df = "Filesystem 1024-blocks Used Available Capacity Mounted on
/dev/disk1 100 10 90 10% /devel
";
    assert!(parse_df(df, Kind::Darwin).is_empty(), "macOS keeps its raw prefix filter");
}

// Go: TestParseDF, TestParseDFBytes, TestParseDFEmpty.
#[test]
fn parse_df_darwin() {
    let vols = parse_df(DF_OUTPUT, Kind::Darwin);
    let mounts: Vec<&str> = vols.iter().map(|v| v.mount_point.as_str()).collect();
    assert_eq!(mounts, vec!["/", "/data"], "devfs, maps and /System/Volumes/* are skipped");
    assert_eq!(vols[0].device, "/dev/disk3s1s1");
    assert_eq!(vols[0].total_bytes, 971_309_944 * 1024);
    assert!(parse_df("", Kind::Darwin).is_empty());
}

// Go: TestParseMountFSTypes, TestApplyFSTypes.
#[test]
fn mount_output_gives_fs_type_and_read_only() {
    let infos = parse_mount_infos(MOUNT_OUTPUT);
    assert_eq!(infos["/"].fs_type, "apfs");
    assert_eq!(infos["/dev"].fs_type, "devfs");
    assert!(infos["/"].read_only);
    assert!(!infos["/data"].read_only);
}

struct Fixture {
    runner: FakeRunner,
    env: MapEnv,
    clock: FakeClock,
    tz: TimeZone,
    mounts: FixedMounts,
}

impl Fixture {
    fn new(runner: FakeRunner) -> Fixture {
        Fixture {
            runner,
            env: MapEnv::default(),
            clock: FakeClock::new(jiff::Timestamp::UNIX_EPOCH),
            tz: utc(),
            mounts: FixedMounts::default(),
        }
    }

    fn collect(&self, os: Kind, opts: &Options) -> State {
        let seams = Seams {
            os,
            runner: &self.runner,
            fs: &OsFs,
            env: &self.env,
            clock: &self.clock,
            tz: &self.tz,
            mounts: &self.mounts,
            kernel: &spectra_sys::kernel::NoKernel,
        };
        collect(&seams, opts)
    }
}

fn stub_runner() -> FakeRunner {
    let r = FakeRunner::new();
    r.on_stdout(match_exact("df", &["-Pk"]), DF_OUTPUT);
    r.on_stdout(match_exact("mount", &[]), MOUNT_OUTPUT);
    r
}

// Go: TestCollect.
#[test]
fn collect_reads_volumes_and_the_library_footprint() {
    let home = test_dir("ss-collect");
    write_sized(&home.join("Library/Caches/test.dat"), 2048);
    let st = Fixture::new(stub_runner()).collect(Kind::Darwin, &Options { home: s(&home), ..Options::default() });
    assert!(!st.volumes.is_empty());
    assert_eq!(st.volumes[0].fs_type, "apfs");
    assert!(st.volumes[0].read_only);
    assert!(st.app_caches_bytes > 0 && st.user_library_bytes > 0, "{st:?}");
    assert!(!st.user_footprint_as_of.is_zero());
    std::fs::remove_dir_all(home).expect("cleanup");
}

// Go: TestCollectSnapshots.
#[test]
fn collect_attaches_snapshots_to_apfs_volumes() {
    let home = test_dir("ss-snapshots");
    let runner = stub_runner();
    runner.on_stdout(match_exact("diskutil", &["apfs", "listSnapshots", "/", "-plist"]), SNAPSHOT_FIXTURE);
    runner.on_stdout(
        match_exact("diskutil", &["apfs", "listSnapshots", "/data", "-plist"]),
        r#"<?xml version="1.0"?><plist version="1.0"><dict><key>Snapshots</key><array/></dict></plist>"#,
    );
    let st = Fixture::new(runner).collect(Kind::Darwin, &Options { home: s(&home), include_snapshots: true, ..Options::default() });
    let root = st.volumes.iter().find(|v| v.mount_point == "/").expect("root");
    assert_eq!(root.snapshots.len(), 2);
    assert_eq!(root.snapshots[1].kind, SnapshotKind::MsuPrepare);
    std::fs::remove_dir_all(home).expect("cleanup");
}

// Go: TestCollectSkipUserFootprint.
#[test]
fn collect_skips_the_footprint_when_asked() {
    let home = test_dir("ss-skipfp");
    write_sized(&home.join("Library/a.bin"), 12_000);
    let st =
        Fixture::new(FakeRunner::new()).collect(Kind::Darwin, &Options { home: s(&home), skip_user_footprint: true, ..Options::default() });
    assert_eq!(st.user_library_bytes, 0);
    assert!(st.user_footprint_as_of.is_zero());
    std::fs::remove_dir_all(home).expect("cleanup");
}

// Go: TestDirBytes, TestDirBytesMissing, TestTopApps, TestTopAppsLimit.
#[test]
fn app_sizes_rank_and_limit() {
    let dir = test_dir("ss-apps");
    let (big, small) = (dir.join("Big.app"), dir.join("Small.app"));
    write_sized(&big.join("exec"), 4096);
    write_sized(&small.join("exec"), 128);
    assert_eq!(walk_tree(&OsFs, "/nonexistent/path", &[]).total, 0);
    let apps = top_apps(&OsFs, &[s(&big), s(&small)], 10);
    assert_eq!(apps.iter().map(|a| a.path.clone()).collect::<Vec<_>>(), vec![s(&big), s(&small)]);
    let many: Vec<String> = std::iter::repeat_n(s(&big), 20).collect();
    assert!(top_apps(&OsFs, &many, 5).len() <= 5);
    std::fs::remove_dir_all(dir).expect("cleanup");
}

// Go: TestCollectUserFootprintLinux.
#[test]
fn linux_footprint_walks_only_the_cache_dir() {
    let home = test_dir("ss-linux-fp");
    write_sized(&home.join(".cache/blob"), 4096);
    let fp = collect_footprint(&OsFs, &MapEnv::default(), Kind::Linux, &s(&home), GoTime::zero());
    assert_eq!(fp.library_bytes, 0);
    assert!(fp.caches_bytes > 0);
    std::fs::remove_dir_all(home).expect("cleanup");
}

// Go: TestFootprintRootLinuxHonoursXDG.
#[test]
fn footprint_root_honours_xdg() {
    let xdg = MapEnv::new([("XDG_CACHE_HOME", "/xdg/cache")]);
    assert_eq!(footprint_root(Kind::Linux, "/home/u", &xdg), "/xdg/cache");
    let empty = MapEnv::new([("XDG_CACHE_HOME", "")]);
    assert_eq!(footprint_root(Kind::Linux, "/home/u", &empty), "/home/u/.cache");
    assert_eq!(footprint_root(Kind::Darwin, "/Users/u", &xdg), "/Users/u/Library");
}

// Go: TestLogRootsLinux.
#[test]
fn linux_log_roots() {
    let roots = log_roots(Kind::Linux, "/home/u", &MapEnv::default());
    assert_eq!(roots, vec!["/var/log", "/home/u/.local/state"]);
    let xdg = MapEnv::new([("XDG_STATE_HOME", "/xdg/state")]);
    assert_eq!(log_roots(Kind::Linux, "/home/u", &xdg)[1], "/xdg/state");
    assert!(log_roots(Kind::Darwin, "/Users/u", &xdg).contains(&"/Library/Logs".to_string()));
}

// Go: TestWalkTreeTotalsAndSubtree.
#[test]
fn walk_tree_totals_and_subtree() {
    let root = test_dir("ss-walk");
    write_sized(&root.join("a.bin"), 10_000);
    write_sized(&root.join("x/y/z/deep.bin"), 70_000);
    for i in 0..40 {
        write_sized(&root.join(format!("wide/d{i}/f.bin")), 5_000);
    }
    write_sized(&root.join("Caches/c1.bin"), 20_000);
    write_sized(&root.join("Caches/nested/c2.bin"), 30_000);
    let u = walk_tree(&OsFs, &s(&root), &[s(&root.join("Caches"))]);
    assert_eq!(u.total, sum_regular(&root));
    assert_eq!(u.tracked[0], sum_regular(&root.join("Caches")));
    assert!(u.tracked[0] > 0);
    assert_eq!(u.skipped_dirs, 0);
    std::fs::remove_dir_all(root).expect("cleanup");
}

// Go: TestWalkTreeDoesNotFollowSymlinkedDir.
#[test]
fn walk_tree_does_not_follow_symlinked_dir() {
    let root = test_dir("ss-symlink");
    let outside = test_dir("ss-symlink-out");
    write_sized(&outside.join("big.bin"), 200_000);
    write_sized(&root.join("small.bin"), 4_000);
    std::os::unix::fs::symlink(&outside, root.join("link")).expect("link");
    let u = walk_tree(&OsFs, &s(&root), &[]);
    assert_eq!(u.total, lstat_bytes(&root.join("small.bin")) + lstat_bytes(&root.join("link")));
    std::fs::remove_dir_all(root).expect("cleanup");
    std::fs::remove_dir_all(outside).expect("cleanup");
}

// Go: TestWalkTreeCountsHardlinksOnce.
#[test]
fn walk_tree_counts_hardlinks_once() {
    let root = test_dir("ss-hardlink");
    let orig = root.join("a/orig.bin");
    write_sized(&orig, 100_000);
    std::fs::create_dir_all(root.join("b")).expect("mkdir");
    std::fs::hard_link(&orig, root.join("b/link.bin")).expect("link");
    assert_eq!(walk_tree(&OsFs, &s(&root), &[]).total, lstat_bytes(&orig));
    std::fs::remove_dir_all(root).expect("cleanup");
}

// Go: TestWalkTreeSkipsUnreadableDir.
#[test]
fn walk_tree_skips_unreadable_dir() {
    use std::os::unix::fs::PermissionsExt;
    let root = test_dir("ss-unreadable");
    write_sized(&root.join("ok.bin"), 8_000);
    let locked = root.join("locked");
    write_sized(&locked.join("hidden.bin"), 50_000);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o0)).expect("chmod");
    if std::fs::read_dir(&locked).is_err() {
        let u = walk_tree(&OsFs, &s(&root), &[]);
        assert_eq!(u.total, lstat_bytes(&root.join("ok.bin")));
        assert_eq!(u.skipped_dirs, 1);
    }
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::remove_dir_all(root).expect("cleanup");
}

// Go: TestWalkTreeSparseFileUsesBlocks.
#[test]
fn walk_tree_sparse_file_uses_blocks() {
    let root = test_dir("ss-sparse");
    let path = root.join("sparse.img");
    let f = std::fs::File::create(&path).expect("create");
    f.set_len(1 << 30).expect("truncate");
    drop(f);
    let u = walk_tree(&OsFs, &s(&root), &[]);
    assert_eq!(u.total, lstat_bytes(&path));
    std::fs::remove_dir_all(root).expect("cleanup");
}

/// The bulk walk (getattrlistbulk on macOS) and the lstat walk agree on every total, top-level
/// split and tracked subtree, across files, nested dirs, a symlink, hard links within and across
/// tracked subtrees, a sparse file, an empty file and an unreadable directory.
#[test]
fn walk_tree_bulk_matches_lstat_walk() {
    use std::os::unix::fs::PermissionsExt;
    let root = test_dir("ss-bulk");
    write_sized(&root.join("loose.bin"), 3_000);
    write_sized(&root.join("empty.bin"), 0);
    write_sized(&root.join("A/x/y/deep.bin"), 70_000);
    for i in 0..300 {
        write_sized(&root.join(format!("Wide/f{i:03}.bin")), 1_000 + i * 37);
    }
    write_sized(&root.join("Caches/c1.bin"), 20_000);
    std::fs::hard_link(root.join("Caches/c1.bin"), root.join("A/c1-link.bin")).expect("link");
    std::fs::hard_link(root.join("A/x/y/deep.bin"), root.join("A/deep-link.bin")).expect("link");
    std::os::unix::fs::symlink("A/x", root.join("sym")).expect("symlink");
    let f = std::fs::File::create(root.join("Caches/sparse.img")).expect("create");
    f.set_len(1 << 30).expect("truncate");
    drop(f);
    let locked = root.join("locked");
    write_sized(&locked.join("hidden.bin"), 50_000);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o0)).expect("chmod");

    let tracked = [s(&root.join("Caches")), s(&root.join("A")), s(&root.join("A/x"))];
    let bulk = walk_tree(&OsFs, &s(&root), &tracked);
    let lstat = walk_tree_lstat(&OsFs, &s(&root), &tracked);
    assert_eq!(bulk, lstat);
    assert!(bulk.total > 0 && bulk.tracked.iter().all(|&t| t > 0), "{bulk:?}");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::remove_dir_all(root).expect("cleanup");
}

/// Compares the bulk and lstat walks on a real tree named by `SPECTRA_WALK_COMPARE_ROOT`
/// (read-only), for checking the bulk walk against a large live directory by hand.
#[test]
#[ignore = "walks a real tree named by SPECTRA_WALK_COMPARE_ROOT"]
fn walk_tree_bulk_matches_lstat_walk_on_a_named_tree() {
    let Ok(root) = std::env::var("SPECTRA_WALK_COMPARE_ROOT") else { return };
    let bulk = walk_tree(&OsFs, &root, &[]);
    let lstat = walk_tree_lstat(&OsFs, &root, &[]);
    assert_eq!(bulk, lstat);
}

// Go: TestWalkTreeMissingRoot.
#[test]
fn walk_tree_missing_root_is_zero() {
    let u = walk_tree(&OsFs, "/nonexistent-spectra-walk", &[]);
    assert_eq!((u.total, u.top.len()), (0, 0));
}

// Go: TestWalkTreeTopBreakdownSumsToTotal.
#[test]
fn walk_tree_top_breakdown_sums_to_total() {
    let root = test_dir("ss-top");
    write_sized(&root.join("loose.bin"), 4_000);
    write_sized(&root.join("A/deep/a.bin"), 30_000);
    write_sized(&root.join("B/b.bin"), 60_000);
    let u = walk_tree(&OsFs, &s(&root), &[]);
    assert_eq!(u.top.values().sum::<i64>(), u.total);
    assert_eq!(u.top["A"], sum_regular(&root.join("A")));
    assert_eq!(u.top[""], lstat_bytes(&root.join("loose.bin")));
    std::fs::remove_dir_all(root).expect("cleanup");
}

// Go: TestWalkTreeTrackedDedupesWithinSubtreeOnly.
#[test]
fn walk_tree_tracked_dedupes_within_subtree_only() {
    let root = test_dir("ss-tracked");
    let inside = root.join("Caches/x/orig.bin");
    write_sized(&inside, 100_000);
    std::fs::hard_link(&inside, root.join("Caches/dup.bin")).expect("link");
    for d in ["a", "b", "c", "d"] {
        std::fs::create_dir_all(root.join(d)).expect("mkdir");
        std::fs::hard_link(&inside, root.join(d).join("out.bin")).expect("link");
    }
    let want = lstat_bytes(&inside);
    let u = walk_tree(&OsFs, &s(&root), &[s(&root.join("Caches")), s(&root.join("missing"))]);
    assert_eq!((u.total, u.tracked.clone()), (want, vec![want, 0]));
    std::fs::remove_dir_all(root).expect("cleanup");
}

// Go: TestWalkTreeDotRootTracksSubdir. A relative root is walked as "." and its children are
// "sub", not "./sub".
#[test]
fn walk_tree_dot_root_tracks_subdir() {
    use spectra_base::fs::RootedFs;
    let root = test_dir("ss-dot");
    write_sized(&root.join("sub/a.bin"), 10_000);
    write_sized(&root.join("sub/deep/b.bin"), 5_000);
    write_sized(&root.join("top.bin"), 1_000);
    // A rooted fs reads relative paths from its root, standing in for the working directory.
    let fs = RootedFs::new(&root);
    let u = walk_tree(&fs, ".", &["sub".to_string()]);
    assert_eq!(u.tracked[0], sum_regular(&root.join("sub")));
    assert_eq!(u.top["sub"], u.tracked[0]);
    std::fs::remove_dir_all(root).expect("cleanup");
}

// Go: TestCollectFootprintBreakdownAndReclaimable.
#[test]
fn footprint_breakdown_and_reclaimable() {
    let home = test_dir("ss-fp");
    let lib = home.join("Library");
    write_sized(&lib.join("Developer/Xcode/DerivedData/App-abc/x.o"), 90_000);
    write_sized(&lib.join("Developer/CoreSimulator/Devices/d.img"), 50_000);
    write_sized(&lib.join("Caches/c.bin"), 20_000);
    write_sized(&lib.join("Mail/m.emlx"), 10_000);
    let fp = collect_footprint(&OsFs, &MapEnv::default(), Kind::Darwin, &s(&home), GoTime::zero());
    assert_eq!(fp.top[0].name, "Developer");
    assert_eq!(fp.top.iter().map(|d| d.bytes).sum::<i64>(), fp.library_bytes);
    let got: BTreeMap<&str, i64> = fp.reclaimable.iter().map(|r| (r.name.as_str(), r.bytes)).collect();
    assert_eq!(got[AREA_DERIVED_DATA], sum_regular(&lib.join("Developer/Xcode/DerivedData")));
    assert_eq!(got[AREA_CORE_SIMULATOR], sum_regular(&lib.join("Developer/CoreSimulator")));
    assert!(!got.contains_key(AREA_IOS_DEVICE_SUPPORT), "an absent area is omitted");
    std::fs::remove_dir_all(home).expect("cleanup");
}

// Go: TestTopDirsRollsUpTail.
#[test]
fn top_dirs_rolls_up_the_tail() {
    let input: BTreeMap<String, i64> =
        [("", 5), ("a", 100), ("b", 90), ("c", 80), ("d", 1)].into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    let got = top_dirs(&input, 2);
    let want = vec![
        DirSize { name: "a".into(), bytes: 100 },
        DirSize { name: "b".into(), bytes: 90 },
        DirSize { name: OTHER_DIR_NAME.into(), bytes: 86 },
    ];
    assert_eq!(got, want);
}

// Go: TestCollectFootprintDarwinSingleWalk.
#[test]
fn darwin_footprint_is_one_walk() {
    let home = test_dir("ss-fp-one");
    write_sized(&home.join("Library/Preferences/p.plist"), 12_000);
    write_sized(&home.join("Library/Caches/com.x/blob"), 40_000);
    let at = GoTime::utc("2026-11-21T10:00:00Z".parse().expect("ts"));
    let fp = collect_footprint(&OsFs, &MapEnv::default(), Kind::Darwin, &s(&home), at);
    assert_eq!(fp.library_bytes, sum_regular(&home.join("Library")));
    assert_eq!(fp.caches_bytes, sum_regular(&home.join("Library/Caches")));
    assert_eq!(fp.as_of, at);
    std::fs::remove_dir_all(home).expect("cleanup");
}

// Go: TestCollectLogFiles.
#[test]
fn log_files_by_owner() {
    let home = test_dir("ss-logs");
    write_sized(&home.join("Library/Logs/Foo/foo.log"), 3);
    write_sized(&home.join("Library/Logs/Bar/bar.txt"), 3);
    write_sized(&home.join("Library/Application Support/Slack/Logs/main.log"), 3);
    write_sized(&home.join("Library/Application Support/Slack/Cache/x.bin"), 4);
    let files = collect_log_files(&OsFs, &MapEnv::default(), &utc(), &s(&home), Kind::Darwin);
    let got: BTreeMap<&str, &str> = files.iter().map(|f| (f.path.as_str(), f.owner.as_str())).collect();
    let p = |rel: &str| s(&home.join(rel));
    assert_eq!(got.get(p("Library/Logs/Foo/foo.log").as_str()), Some(&""));
    assert_eq!(got.get(p("Library/Logs/Bar/bar.txt").as_str()), Some(&""));
    assert_eq!(got.get(p("Library/Application Support/Slack/Logs/main.log").as_str()), Some(&"Slack"));
    assert!(!got.contains_key(p("Library/Application Support/Slack/Cache/x.bin").as_str()), "{got:?}");
    std::fs::remove_dir_all(home).expect("cleanup");
}

// Go: TestCollectLogFiles_SortedBySizeDesc.
#[test]
fn log_files_sorted_by_size_descending() {
    let home = test_dir("ss-logs-sorted");
    write_sized(&home.join("Library/Logs/small.log"), 1);
    write_sized(&home.join("Library/Logs/big.log"), 20_000);
    let files = collect_log_files(&OsFs, &MapEnv::default(), &utc(), &s(&home), Kind::Darwin);
    assert!(files.len() >= 2 && files[0].size_bytes >= files[1].size_bytes);
    std::fs::remove_dir_all(home).expect("cleanup");
}

// Go: TestIsLogShapedFile.
#[test]
fn log_shaped_files() {
    let cases = [
        ("/Users/foo/Library/Logs/x.log", true),
        ("/Users/foo/Library/Logs/sub/notes.txt", true),
        ("/Users/foo/Library/Caches/myapp/cache.bin", false),
        ("/Users/foo/work/Catalogs/index", false),
        ("/var/log/system.log", true),
        ("", false),
    ];
    for (path, want) in cases {
        assert_eq!(is_log_shaped_file(path), want, "{path:?}");
    }
}

// Go: TestLogWalkerMatchesSerialWalk: a symlinked directory is not followed.
#[test]
fn log_walk_skips_symlinked_dirs() {
    let home = test_dir("ss-logwalk");
    let root = home.join("Library/Logs");
    write_sized(&root.join("dev-0/nested/f0.log"), 3);
    write_sized(&root.join("dev-0/nested/f0.txt"), 3);
    let outside = test_dir("ss-logwalk-out");
    write_sized(&outside.join("hidden.log"), 1);
    std::os::unix::fs::symlink(&outside, root.join("linkdir")).expect("link");
    let files = collect_log_files(&OsFs, &MapEnv::default(), &utc(), &s(&home), Kind::Darwin);
    assert!(files.iter().all(|f| !f.path.contains("hidden.log")), "{files:?}");
    // The host's own /var/log and /Library/Logs are scanned too; only the fixture's are checked.
    let mine: Vec<&LogFile> = files.iter().filter(|f| f.path.starts_with(&s(&home))).collect();
    // The symlink itself sits under /Logs/, so it is listed as a (zero-size) file, as in Go.
    assert_eq!(mine.len(), 3, "{mine:?}");
    std::fs::remove_dir_all(home).expect("cleanup");
    std::fs::remove_dir_all(outside).expect("cleanup");
}

// Go: TestClassifySnapshotName.
#[test]
fn classify_snapshot_names() {
    let tz = utc();
    let cases = [
        ("com.apple.os.update-9E3B7EFBB732B00D98BF266D7444FDC8348CC3B2CCEF551FF262CA73E4E23BAE", SnapshotKind::OsUpdate, false),
        ("com.apple.os.update-MSUPrepareUpdate", SnapshotKind::MsuPrepare, false),
        ("com.apple.TimeMachine.2026-05-24-135501.local", SnapshotKind::TmLocal, true),
        ("com.apple.TimeMachine.2026-05-24-135501", SnapshotKind::TmRemote, true),
        ("manual.snapshot", SnapshotKind::Unknown, false),
        ("com.apple.TimeMachine.2026-13-24-135501", SnapshotKind::TmRemote, false),
    ];
    for (name, kind, dated) in cases {
        let (got, at) = classify_snapshot_name(name, &tz);
        assert_eq!((got, !at.is_zero()), (kind, dated), "{name}");
    }
}

// Go: TestParseAPFSSnapshotsFixture, TestParseAPFSSnapshotsEmpty.
#[test]
fn parse_apfs_snapshot_fixture() {
    let got = parse_apfs_snapshots(SNAPSHOT_FIXTURE, &utc()).expect("parse").expect("some");
    assert_eq!(got.len(), 2);
    assert!(got[0].kind == SnapshotKind::OsUpdate && !got[0].uuid.is_empty() && got[0].xid != 0, "{:?}", got[0]);
    assert!(got[1].kind == SnapshotKind::MsuPrepare && got[1].pins_capacity, "{:?}", got[1]);
    let empty = br#"<?xml version="1.0"?><plist version="1.0"><dict><key>Snapshots</key><array/></dict></plist>"#;
    assert_eq!(parse_apfs_snapshots(empty, &utc()).expect("parse").expect("some").len(), 0);
    assert_eq!(parse_apfs_snapshots(b"  \n", &utc()).expect("blank"), None);
}

#[test]
fn a_time_machine_name_is_read_in_the_local_zone() {
    let tz = TimeZone::fixed(Offset::from_seconds(-6 * 3600).expect("offset"));
    let (_, at) = classify_snapshot_name("com.apple.TimeMachine.2026-05-24-135501.local", &tz);
    assert_eq!(at.to_string(), "2026-05-24T13:55:01-06:00");
}

// Go: TestParseMdutilStatusFixtures.
#[test]
fn mdutil_status_fixtures() {
    let macos14 = include_str!("testdata/mdutil_macos14.txt");
    let macos15 = include_str!("testdata/mdutil_macos15.txt");
    let statuses = |text: &str| -> BTreeMap<String, SpotlightStatus> {
        parse_mdutil_status(text).into_iter().map(|v| (v.mount_point, v.status)).collect()
    };
    let table = |rows: &[(&str, SpotlightStatus)]| -> BTreeMap<String, SpotlightStatus> {
        rows.iter().map(|(k, v)| ((*k).to_string(), *v)).collect()
    };
    assert_eq!(
        statuses(macos14),
        table(&[
            ("/", SpotlightStatus::Enabled),
            ("/System/Volumes/Data", SpotlightStatus::Enabled),
            ("/Volumes/Disabled", SpotlightStatus::Disabled),
            ("/Volumes/SearchDisabled", SpotlightStatus::Disabled),
        ])
    );
    assert_eq!(
        statuses(macos15),
        table(&[
            ("/", SpotlightStatus::Error),
            ("/System/Volumes/Data", SpotlightStatus::NoIndex),
            ("/Volumes/Unknown", SpotlightStatus::Unknown),
        ])
    );
}

// Go: TestSpotlightForPath and TestSpotlightForPathNeverRunsMdutilProgress.
#[test]
fn spotlight_for_path_reads_the_mounts_volume() {
    let runner = FakeRunner::new();
    runner.on_stdout(
        match_exact("df", &["-Pk", "/Users/tester/wt"]),
        "Filesystem   1024-blocks Used Available Capacity  Mounted on\n/dev/disk3s5 100 50 50 50%    /System/Volumes/Data\n",
    );
    runner.on_stdout(match_exact("/usr/bin/mdutil", &["-s", "/System/Volumes/Data"]), "/System/Volumes/Data:\n\tIndexing enabled. \n");
    let run = run_with(&runner);
    let v = spotlight_for_path(&run, "/Users/tester/wt").expect("volume");
    assert_eq!((v.mount_point.as_str(), v.status), ("/System/Volumes/Data", SpotlightStatus::Enabled));
    assert!(spotlight_for_path(&run, "/elsewhere").is_err(), "df has no answer");
    assert_eq!(super::spotlight::df_mount_point("Filesystem x\n/dev/disk4s1 1 1 1 1% /Volumes/My Disk\n"), "/Volumes/My Disk");
}

// Go: TestCollectSpotlightFiltersWritableAPFS.
#[test]
fn spotlight_keeps_writable_apfs_mounts_and_falls_back_per_mount() {
    let runner = FakeRunner::new();
    runner.on_stdout(
        match_exact("/usr/bin/mdutil", &["-sa"]),
        "/:\n\tIndexing enabled.\n/System/Volumes/Data:\n\tIndexing enabled.\n/System/Volumes/Data:\n\tIndexing enabled.\n/System/Volumes/Preboot:\n\tIndexing disabled.\n",
    );
    runner.on_stdout(match_exact("/usr/bin/mdutil", &["-s", "/System/Volumes/Update"]), "/System/Volumes/Update:\n\tNo index.\n");
    let mount = |mp: &str, ro: bool, role: &str| Mount {
        mount_point: mp.into(),
        fs_type: "apfs".into(),
        read_only: ro,
        apfs_role: role.into(),
        ..Mount::default()
    };
    let mounts = vec![
        mount("/", true, "system"),
        mount("/System/Volumes/Data", false, "data"),
        mount("/System/Volumes/Preboot", false, "preboot"),
        mount("/System/Volumes/Update", false, "update"),
        mount("/Library/Developer/CoreSimulator/Volumes/iOS", true, "simulator"),
    ];
    let got = collect_spotlight(&run_with(&runner), &mounts);
    let names: Vec<&str> = got.iter().map(|v| v.mount_point.as_str()).collect();
    assert_eq!(names, vec!["/System/Volumes/Data", "/System/Volumes/Preboot", "/System/Volumes/Update"]);
    assert_eq!(got[2].status, SpotlightStatus::NoIndex);
}

fn statfs(mount_point: &str, device: &str, fs_type: &str, flags: u32) -> DarwinMount {
    DarwinMount {
        device: device.into(),
        mount_point: mount_point.into(),
        fs_type: fs_type.into(),
        block_size: 4096,
        blocks: 100,
        bfree: 50,
        bavail: 50,
        flags,
        ..DarwinMount::default()
    }
}

fn convert_one(raw: DarwinMount) -> Mount {
    let runner = FakeRunner::new();
    convert_mounts(&[raw], &run_with(&runner)).remove(0)
}

// Go: TestConvertStatfsRootFlagsAndRole.
#[test]
fn root_mount_flags_role_and_capacity() {
    let mut raw = statfs("/", "/dev/disk1s1", "apfs", 0x4000 | 0x1 | 0x1000 | 0x80_0000 | 0x4000_0000);
    (raw.blocks, raw.bfree, raw.bavail, raw.files, raw.ffree) = (100, 10, 8, 1000, 200);
    let m = convert_one(raw);
    assert_eq!(m.apfs_role, "system");
    assert!(m.read_only && m.sealed);
    assert_eq!(m.flags, vec!["sealed", "ro", "journaled", "local"]);
    assert_eq!((m.capacity.total, m.capacity.used, m.capacity.available), (409_600, 368_640, 32_768));
    assert_eq!((m.capacity.inodes, m.capacity.inodes_free), (1000, 200));
}

// Go: TestConvertStatfsDataAndSimulatorRoles.
#[test]
fn data_and_simulator_roles() {
    let mut data = statfs("/System/Volumes/Data", "/dev/disk1s5", "apfs", 0x1000 | 0x80_0000);
    data.flags_ext = 0x1;
    assert_eq!(convert_one(data).apfs_role, "data");
    let sim = statfs("/Library/Developer/CoreSimulator/Volumes/iOS", "/dev/disk5s1", "apfs", 0x1 | 0x1000);
    assert_eq!(convert_one(sim).apfs_role, "simulator");
    assert_eq!(convert_one(statfs("/Volumes/X", "/dev/disk6", "msdos", 0)).apfs_role, "", "only APFS has a role");
}

// Go: TestParseDiskutilInfo, through a mount whose role diskutil names.
#[test]
fn diskutil_info_names_role_sealed_and_capacity() {
    let runner = FakeRunner::new();
    runner.on_stdout(
        match_exact("diskutil", &["info", "-plist", "/dev/disk1s5"]),
        r#"<?xml version="1.0"?><plist version="1.0"><dict><key>VolumeRole</key><string>Data</string><key>Sealed</key><string>Yes</string><key>TotalSize</key><integer>1000</integer><key>CapacityInUse</key><integer>900</integer><key>APFSContainerFree</key><integer>100</integer></dict></plist>"#,
    );
    let m = convert_mounts(&[statfs("/x", "/dev/disk1s5", "apfs", 0x1000)], &run_with(&runner)).remove(0);
    assert_eq!((m.apfs_role.as_str(), m.sealed), ("data", true));
    assert_eq!((m.capacity.total, m.capacity.used, m.capacity.available), (1000, 900, 100));
    assert!((m.capacity.used_percent - 90.0).abs() < f64::EPSILON);
    assert_eq!(m.flags, vec!["sealed", "local"]);
}

// Go: TestConvertStatfsAllRunsDiskutilConcurrentlyInOrder.
#[test]
fn diskutil_runs_concurrently_and_keeps_order() {
    let n = 12;
    let raw: Vec<DarwinMount> =
        (0..n).map(|i| statfs(&format!("/Volumes/conc-{i}"), &format!("/dev/disk-conc-test-{i}"), "apfs", 0x1000)).collect();
    let (in_flight, peak) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let run = |_: &str, _: &[&str]| -> Result<Vec<u8>, String> {
        let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        peak.fetch_max(now, Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(30));
        in_flight.fetch_sub(1, Ordering::SeqCst);
        Ok(br#"<?xml version="1.0"?><plist version="1.0"><dict><key>VolumeRole</key><string>Data</string></dict></plist>"#.to_vec())
    };
    let mounts = convert_mounts(&raw, &run);
    let peak = peak.load(Ordering::SeqCst);
    assert!((2..=super::mounts::MAX_DISKUTIL_WORKERS).contains(&peak), "peak concurrent diskutil calls = {peak}");
    assert_eq!(mounts.len(), n);
    for (i, m) in mounts.iter().enumerate() {
        assert_eq!((m.mount_point.clone(), m.apfs_role.as_str()), (format!("/Volumes/conc-{i}"), "data"));
    }
}

#[test]
fn state_json_omits_what_go_omits() {
    let st = State { user_library_bytes: 5, ..State::default() };
    let json = String::from_utf8(spectra_base::gojson::to_vec(&st).expect("json")).expect("utf8");
    assert_eq!(json, r#"{"user_library_bytes":5,"app_caches_bytes":0}"#);
}

// Go: TestStatusAndKindDecodeTheOlderIntegerForm.
#[test]
fn a_status_and_a_kind_decode_from_a_name_or_the_older_integer() {
    let status = |j: &str| serde_json::from_str::<SpotlightStatus>(j).expect("status");
    assert_eq!(
        (status("\"enabled\""), status("1"), status("4"), status("9"), status("-1")),
        (SpotlightStatus::Enabled, SpotlightStatus::Enabled, SpotlightStatus::NoIndex, SpotlightStatus::Unknown, SpotlightStatus::Unknown)
    );
    assert_eq!(status("\"nonsense\""), SpotlightStatus::Unknown);
    let kind = |j: &str| serde_json::from_str::<SnapshotKind>(j).expect("kind");
    assert_eq!(
        (kind("\"tm_local\""), kind("3"), kind("2"), kind("77")),
        (SnapshotKind::TmLocal, SnapshotKind::TmLocal, SnapshotKind::MsuPrepare, SnapshotKind::Unknown)
    );
    assert!(serde_json::from_str::<SnapshotKind>("1.5").is_err());
}

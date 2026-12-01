use std::cell::Cell;
use std::collections::BTreeMap;

use spectra_base::gojson::GoDuration;

use super::super::analyze::*;
use super::super::devices::Devices;
use crate::process::Info;

pub(super) fn pi(pid: i64, cmd: &str, cpu: f64, rss_kib: i64) -> Info {
    Info { pid, command: cmd.to_string(), cpu_pct: cpu, rss_kib, ..Info::default() }
}

fn exists_in<'a>(paths: &'a [&'a str]) -> impl Fn(&str) -> bool + 'a {
    move |p| paths.contains(&p)
}

fn cwds(pairs: &[(i64, &str)]) -> BTreeMap<i64, String> {
    pairs.iter().map(|(p, d)| (*p, (*d).to_string())).collect()
}

fn opts<'a>(top_n: i64, roots: &'a [Root], exists: Option<&'a dyn Fn(&str) -> bool>) -> Options<'a> {
    Options { top_n, roots, exists, now: spectra_base::gojson::GoTime::zero(), boot_window: GoDuration(0) }
}

fn root(path: &str, resolved: &str) -> Root {
    Root { path: path.to_string(), resolved: resolved.to_string() }
}

// Go: TestAnalyzeRollup.
#[test]
fn rollup_to_the_nearest_repo() {
    let paths = [
        "/r/main/.git",             // directory
        "/r/main/wt/feat/.git",     // file (linked worktree), nested inside main
        "/r/main/wt/feat/sub/.git", // nested repo closer still
    ];
    let exists = exists_in(&paths);
    let procs = [
        pi(1, "go", 50.0, 100),
        pi(2, "node", 30.0, 200),
        pi(3, "javac", 20.0, 300),
        pi(4, "vim", 5.0, 50),
        pi(5, "daemon", 1.0, 10),
        pi(6, "root-owned", 1.0, 10),
    ];
    let cwds = cwds(&[
        (1, "/r/main/wt/feat/a/b"), // -> feat
        (2, "/r/main/src"),         // -> main
        (3, "/r/main/wt/feat/sub/x"),
        (4, "/home/u"), // outside any repo -> own cwd
        (5, "/home/u"),
    ]);
    let a = analyze(&procs, &cwds, &opts(10, &[], Some(&exists)));
    let dirs: BTreeMap<&str, &DirUsage> = a.dirs.iter().map(|d| (d.dir.as_str(), d)).collect();
    assert_eq!((dirs["/r/main/wt/feat"].cpu_pct, dirs["/r/main/wt/feat"].procs), (50.0, 1));
    assert_eq!(dirs["/r/main"].cpu_pct, 30.0);
    assert_eq!(dirs["/r/main/wt/feat/sub"].cpu_pct, 20.0);
    assert_eq!((dirs["/home/u"].cpu_pct, dirs["/home/u"].procs), (6.0, 2));
    assert_eq!((a.unknown.procs, a.unknown.dir.as_str()), (1, UNKNOWN_DIR));
    assert_eq!(a.dirs[0].dir, "/r/main/wt/feat", "dirs are sorted: {:?}", a.dirs);
}

// Go: TestAnalyzeMemoizesRollup.
#[test]
fn rollup_is_memoized_per_cwd() {
    let calls = Cell::new(0);
    let exists = |_: &str| {
        calls.set(calls.get() + 1);
        false
    };
    let procs = [pi(1, "a", 1.0, 1), pi(2, "b", 1.0, 1), pi(3, "c", 1.0, 1)];
    analyze(&procs, &cwds(&[(1, "/x/y"), (2, "/x/y"), (3, "/x/y")]), &opts(0, &[], Some(&exists)));
    assert_eq!(calls.get(), 3, "/x/y, /x, / once each");
}

// Go: TestAnalyzeTopN.
#[test]
fn top_tables_are_cut_and_tie_broken_by_pid() {
    let procs = [pi(1, "a", 10.0, 5), pi(2, "b", 30.0, 1), pi(3, "c", 20.0, 9), pi(4, "d", 20.0, 7)];
    let a = analyze(&procs, &BTreeMap::new(), &opts(2, &[], None));
    assert_eq!(a.top_cpu.iter().map(|r| r.pid).collect::<Vec<_>>(), [2, 3]);
    assert_eq!(a.top_rss.iter().map(|r| r.pid).collect::<Vec<_>>(), [3, 4]);
    assert_eq!(a.unknown.procs, 4);
    assert!(!a.families.is_empty());
}

type Check = fn(&Cause) -> bool;
type Case = (&'static str, Vec<Info>, BTreeMap<i64, String>, &'static str, Option<Check>);

// Go: TestAnalyzeCause.
#[test]
fn the_cause_names_the_leading_group() {
    let paths = ["/work/roots/wt1/.git", "/work/roots/wt2/.git"];
    let exists = exists_in(&paths);
    let roots = [root("/work/roots", "/work/roots")];
    let cases: Vec<Case> = vec![
        (
            "indexing",
            vec![pi(1, "mds_stores", 40.0, 1), pi(2, "mdworker_shared", 30.0, 1), pi(3, "go", 50.0, 1)],
            BTreeMap::new(),
            CAUSE_INDEXING,
            Some(|c| c.cpu_pct == 70.0),
        ),
        ("linux indexing", vec![pi(1, "tracker-miner-fs-3", 60.0, 1), pi(2, "go", 20.0, 1)], BTreeMap::new(), CAUSE_INDEXING, None),
        (
            "roots",
            vec![pi(1, "go", 30.0, 1), pi(2, "node", 40.0, 1), pi(3, "other", 50.0, 1)],
            cwds(&[(1, "/work/roots/wt1/pkg"), (2, "/work/roots/wt1"), (3, "/elsewhere")]),
            CAUSE_ROOTS,
            Some(|c| c.root == "/work/roots" && c.worktree == "wt1" && c.cpu_pct == 70.0),
        ),
        (
            "other names process",
            vec![pi(1, "chrome", 80.0, 1), pi(2, "go", 30.0, 1)],
            cwds(&[(1, "/elsewhere"), (2, "/work/roots/wt2")]),
            CAUSE_OTHER,
            Some(|c| c.detail.contains("chrome")),
        ),
        (
            "non-root directory summed beats indexing",
            vec![
                pi(1, "clang", 50.0, 1),
                pi(2, "clang", 50.0, 1),
                pi(3, "clang", 50.0, 1),
                pi(4, "clang", 50.0, 1),
                pi(5, "mds_stores", 60.0, 1),
            ],
            cwds(&[(1, "/src/app"), (2, "/src/app"), (3, "/src/app"), (4, "/src/app")]),
            CAUSE_OTHER,
            Some(|c| c.cpu_pct == 200.0 && c.detail.contains("/src/app") && c.detail.contains("clang")),
        ),
        ("idle", vec![pi(1, "a", 2.0, 1), pi(2, "b", 3.0, 1)], BTreeMap::new(), CAUSE_NONE, None),
        ("empty", Vec::new(), BTreeMap::new(), CAUSE_NONE, None),
    ];
    for (name, procs, cwds, kind, check) in cases {
        let a = analyze(&procs, &cwds, &opts(3, &roots, Some(&exists)));
        assert_eq!(a.cause.kind, kind, "{name}: {:?}", a.cause);
        if let Some(check) = check {
            assert!(check(&a.cause), "{name}: cause check failed: {:?}", a.cause);
        }
    }
}

// Go: TestRootMatchesResolvedSymlinkAndReportsTyped.
#[test]
fn a_root_matches_its_resolved_form_and_reports_as_typed() {
    let roots = [root("/tmp/wts", "/private/tmp/wts")];
    let a = analyze(&[pi(1, "go", 50.0, 1)], &cwds(&[(1, "/private/tmp/wts/a")]), &opts(3, &roots, None));
    assert_eq!((a.cause.kind.as_str(), a.cause.root.as_str(), a.cause.worktree.as_str()), (CAUSE_ROOTS, "/tmp/wts", "a"));
}

// Go: TestRootsDoNotMatchSiblingPrefix.
#[test]
fn roots_do_not_match_a_sibling_prefix() {
    assert!(!under_root("/work/rootsX/a", "/work/roots"));
    assert!(under_root("/work/roots/a", "/work/roots"));
    assert!(under_root("/work/roots", "/work/roots"));
}

// Go: TestAnalyzeCauseIndependentOfTopN.
#[test]
fn the_cause_does_not_depend_on_the_table_size() {
    let paths = ["/work/roots/wt1/.git"];
    let exists = exists_in(&paths);
    let roots = [root("/work/roots", "/work/roots")];
    let mut procs = vec![pi(1, "mds_stores", 60.0, 1)];
    let mut dirs = BTreeMap::new();
    for i in 0..10 {
        procs.push(pi(100 + i, "go", 20.0, 1));
        dirs.insert(100 + i, "/work/roots/wt1/pkg".to_string());
    }
    for n in [1, 5, 50] {
        let a = analyze(&procs, &dirs, &opts(n, &roots, Some(&exists)));
        assert_eq!((a.cause.kind.as_str(), a.cause.worktree.as_str(), a.cause.cpu_pct), (CAUSE_ROOTS, "wt1", 200.0), "top={n}");
    }
}

#[test]
fn analysis_carries_empty_devices_as_arrays() {
    let a = analyze(&[], &BTreeMap::new(), &opts(0, &[], None));
    assert_eq!(a.devices, Devices { boot_window_seconds: 300, ..Devices::default() });
    let json = String::from_utf8(spectra_base::gojson::to_vec(&a).expect("json")).expect("utf8");
    assert!(json.contains("\"top_cpu\":[]") && json.contains("\"by_root\":[]") && json.contains("\"list\":[]"), "{json}");
}

#[test]
fn repo_root_falls_back_to_the_cwd() {
    let paths = ["/a/.git"];
    let exists = exists_in(&paths);
    assert_eq!(repo_root("/a/b/c", &exists), "/a");
    assert_eq!(repo_root("/x/y", &exists), "/x/y");
    assert_eq!(repo_root("/", &exists), "/");
}

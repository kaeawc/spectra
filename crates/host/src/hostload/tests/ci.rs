use std::collections::BTreeMap;

use spectra_base::gojson::GoTime;

use super::super::analyze::*;
use super::super::ci::*;
use crate::process::Info;

const RUNNER_DIR: &str = "/Users/tester/actions-runner";
const CI_REPO: &str = "/Users/tester/actions-runner/_work/app/app";

fn p(pid: i64, ppid: i64, cmd: &str, cpu: f64) -> Info {
    Info { pid, ppid, command: cmd.to_string(), cpu_pct: cpu, ..Info::default() }
}

fn cwds(pairs: &[(i64, &str)]) -> BTreeMap<i64, String> {
    pairs.iter().map(|(p, d)| (*p, (*d).to_string())).collect()
}

fn root(path: &str) -> Root {
    Root { path: path.to_string(), resolved: String::new() }
}

fn run(procs: &[Info], cwds: &BTreeMap<i64, String>, roots: &[Root], exists: Option<&dyn Fn(&str) -> bool>) -> Analysis {
    analyze(procs, cwds, &Options { top_n: 5, roots, exists, now: GoTime::zero(), boot_window: Default::default() })
}

/// A self-hosted GitHub Actions runner running a Swift build, plus one agent lane under /wt
/// using `lane_cpu`.
fn runner_table(lane_cpu: f64) -> (Vec<Info>, BTreeMap<i64, String>) {
    let procs = vec![
        p(100, 1, "Runner.Listener", 0.5),
        p(101, 100, "/Users/tester/actions-runner/bin/Runner.Worker", 1.0),
        p(102, 101, "bash", 0.0),
        p(103, 102, "swift-frontend", 180.0),
        p(104, 102, "swift-frontend", 120.0),
        p(200, 1, "zsh", 0.0),
        p(201, 200, "go", lane_cpu),
    ];
    let c = cwds(&[
        (100, RUNNER_DIR),
        (101, RUNNER_DIR),
        (102, CI_REPO),
        (103, &format!("{CI_REPO}/Sources")),
        (104, CI_REPO),
        (200, "/wt/lane1"),
        (201, "/wt/lane1"),
    ]);
    (procs, c)
}

fn ci_fs(path: &str) -> bool {
    path == format!("{CI_REPO}/.git") || path == "/wt/lane1/.git"
}

// Go: TestRunnerWorkLeadsAsCIRunner.
#[test]
fn runner_work_leads_as_a_ci_runner() {
    let (procs, c) = runner_table(50.0);
    let a = run(&procs, &c, &[root("/wt")], Some(&ci_fs));
    let cause = &a.cause;
    assert_eq!(
        (cause.kind.as_str(), cause.runner.as_str(), cause.repo.as_str()),
        (CAUSE_CI_RUNNER, RUNNER_GITHUB_ACTIONS, CI_REPO),
        "{cause:?}"
    );
    assert_eq!(cause.cpu_pct, 301.5);
    assert!(cause.detail.contains(CI_REPO) && cause.detail.contains("swift-frontend (pid 103)"), "{}", cause.detail);
    let f = &a.families[0];
    assert_eq!((f.kind.as_str(), f.members, f.name.as_str()), (FAMILY_CI_RUNNER, 5, "GitHub Actions runner"), "{:?}", a.families);
}

// Go: TestLaneUnderRootStillWinsOverRunner.
#[test]
fn a_lane_under_a_root_still_wins_over_the_runner() {
    let (procs, c) = runner_table(400.0);
    let a = run(&procs, &c, &[root("/wt")], Some(&ci_fs));
    assert_eq!((a.cause.kind.as_str(), a.cause.worktree.as_str()), (CAUSE_ROOTS, "lane1"), "{:?}", a.cause);
    // A tie also goes to the lane.
    let (procs, c) = runner_table(301.5);
    assert_eq!(run(&procs, &c, &[root("/wt")], Some(&ci_fs)).cause.kind, CAUSE_ROOTS);
}

// Go: TestRunnerChildUnderRootCountsForTheRoot.
#[test]
fn a_runner_child_under_a_root_counts_for_the_root() {
    // A job step that cds into a --root is that root's work, not the runner's.
    let procs = [p(1, 0, "Runner.Worker", 1.0), p(2, 1, "go", 200.0)];
    let c = cwds(&[(1, RUNNER_DIR), (2, "/wt/lane2")]);
    assert_eq!(run(&procs, &c, &[root("/wt")], None).cause.kind, CAUSE_ROOTS);
}

// Go: TestOtherRunnersByAncestry.
#[test]
fn other_runners_by_ancestry() {
    for (bin, want) in [("gitlab-runner", RUNNER_GITLAB), ("buildkite-agent", RUNNER_BUILDKITE)] {
        let procs = [p(1, 0, bin, 0.0), p(2, 1, "make", 90.0)];
        let a = run(&procs, &BTreeMap::new(), &[], None);
        assert_eq!(
            (a.cause.kind.as_str(), a.cause.runner.as_str(), a.cause.repo.as_str()),
            (CAUSE_CI_RUNNER, want, ""),
            "{bin}: {:?}",
            a.cause
        );
        assert!(a.cause.detail.contains("on this host"), "{}", a.cause.detail);
    }
}

// Go: TestCwdUnderWorkWithoutRunnerAncestor.
#[test]
fn a_cwd_under_work_needs_no_runner_ancestor() {
    // The runner itself may be missing from the table (another user).
    let procs = [p(7, 1, "xcodebuild", 60.0)];
    let c = cwds(&[(7, "/opt/actions-runner-2/_work/svc/svc/ios")]);
    let a = run(&procs, &c, &[], None);
    assert_eq!((a.cause.kind.as_str(), a.cause.repo.as_str()), (CAUSE_CI_RUNNER, "/opt/actions-runner-2/_work/svc/svc"), "{:?}", a.cause);
}

// Go: TestRunnerInstallsSumAcrossJobDirectories.
#[test]
fn runner_installs_sum_across_job_directories() {
    // Two runner installs each build less than the lane outside any root, but together they lead.
    let mut procs = vec![
        p(1, 0, "Runner.Worker", 0.0),
        p(2, 1, "swift-frontend", 90.0),
        p(3, 0, "Runner.Worker", 0.0),
        p(4, 3, "swift-frontend", 80.0),
        p(5, 0, "git", 120.0),
    ];
    let mut c = cwds(&[
        (2, "/Users/tester/actions-runner-2/_work/app/app"),
        (4, "/Users/tester/actions-runner-4/_work/app/app"),
        (5, "/Users/tester/src/app"),
    ]);
    // A smaller root (100% < 170%) does not displace the summed CI work.
    procs.push(p(6, 0, "go", 100.0));
    c.insert(6, "/wt/lane1".to_string());
    let cause = run(&procs, &c, &[root("/wt")], None).cause;
    assert_eq!(
        (cause.kind.as_str(), cause.cpu_pct, cause.repo.as_str()),
        (CAUSE_CI_RUNNER, 170.0, "/Users/tester/actions-runner-2/_work/app/app"),
        "{cause:?}"
    );
    assert!(cause.detail.contains("across 2 job directories"), "{}", cause.detail);
}

/// `n` CI jobs at `ci_cpu` percent each in distinct runner installs, plus one lane under /wt per
/// `lanes` value.
fn ci_vs_root(n: i64, ci_cpu: f64, lanes: &[f64]) -> (Vec<Info>, BTreeMap<i64, String>) {
    let mut procs = Vec::new();
    let mut c = BTreeMap::new();
    for i in 0..n {
        procs.push(p(10 + i, 0, "swift-frontend", ci_cpu));
        c.insert(10 + i, format!("/Users/tester/actions-runner-{i}/_work/app/app"));
    }
    for (i, l) in lanes.iter().enumerate() {
        procs.push(p(100 + i as i64, 0, "go", *l));
        c.insert(100 + i as i64, format!("/wt/lane{i}"));
    }
    (procs, c)
}

// Go: TestRootTotalBeatsSummedCI.
#[test]
fn a_root_total_beats_summed_ci() {
    let roots = [root("/wt")];
    // Four lanes at 50% make a 200% root; four CI jobs at 40% make 160%.
    let (procs, c) = ci_vs_root(4, 40.0, &[50.0; 4]);
    let cause = run(&procs, &c, &roots, None).cause;
    assert!(
        cause.kind == CAUSE_ROOTS && cause.root == "/wt" && cause.cpu_pct == 200.0 && cause.detail.contains("CI runner"),
        "root at 200 vs CI at 160: {cause:?}"
    );
    // Equal totals go to the root.
    let (procs, c2) = ci_vs_root(4, 50.0, &[50.0; 4]);
    assert_eq!(run(&procs, &c2, &roots, None).cause.kind, CAUSE_ROOTS, "tie");
    // Four CI jobs at 80% (320%) beat the same 200% root.
    let (procs, c3) = ci_vs_root(4, 80.0, &[50.0; 4]);
    let cause = run(&procs, &c3, &roots, None).cause;
    assert_eq!((cause.kind.as_str(), cause.cpu_pct), (CAUSE_CI_RUNNER, 320.0), "root at 200 vs CI at 320");
    // Without --root, CI stays the cause.
    let (procs, _) = ci_vs_root(4, 40.0, &[50.0; 4]);
    assert_eq!(run(&procs, &c, &[], None).cause.kind, CAUSE_CI_RUNNER, "no roots");
}

// Go: TestGitHubWorkRepo.
#[test]
fn github_work_repo_names_the_checkout() {
    for (cwd, repo, ok) in [
        ("/Users/tester/actions-runner/_work/app/app/src", "/Users/tester/actions-runner/_work/app/app", true),
        ("/Users/tester/actions-runner/_work/app", "/Users/tester/actions-runner/_work/app", true),
        ("/Users/tester/actions-runner/_work/app/other", "/Users/tester/actions-runner/_work/app", true),
        ("/Users/tester/actions-runner/_work/_temp", "", true),
        ("/Users/tester/actions-runner/_work", "", true),
        ("/Users/tester/actions-runner", "", false),
        ("/Users/tester/src/_work/app", "", false),
        ("", "", false),
    ] {
        assert_eq!(github_work_repo(cwd), (repo.to_string(), ok), "{cwd:?}");
    }
}

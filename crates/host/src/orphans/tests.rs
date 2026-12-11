//! Ports of Go's `orphans_test.go` and `origin_test.go`.

use std::collections::BTreeMap;
use std::io;

use jiff::{SignedDuration, Timestamp};
use spectra_base::gojson::{GoDuration, GoTime};
use spectra_base::hostos::Kind;

use super::origin::{ORIGIN_NO_DAEMON, REASON_NO_PARENT, REASON_NO_RECORD, REASON_NO_START_TIME, attach_origins, queries};
use super::report::{ReportDeps, ReportOptions, build_report};
use super::*;
use crate::classify::{Input, Role};
use crate::hostload::{Host, Root};
use crate::spawnorigin::{Answer, Record, Response};
use crate::testfs::MapFs;

fn now() -> GoTime {
    GoTime::utc("2026-11-19T12:00:00Z".parse::<Timestamp>().expect("ts"))
}

fn ago(secs: i64) -> GoTime {
    GoTime::utc(now().instant - SignedDuration::from_secs(secs))
}

const HOUR: i64 = 3600;

fn proc(pid: i64, ppid: i64, rss: i64, age_secs: i64) -> Info {
    Info { pid, ppid, uid: 501, user: "me".into(), command: "cmd".into(), rss_kib: rss, start_time: ago(age_secs), ..Info::default() }
}

fn opts<'a>(roots: &[&str], stat: Option<StatFn<'a>>) -> Options<'a> {
    Options {
        os: Kind::Darwin,
        roots: roots.iter().map(|r| Root { path: r.to_string(), resolved: r.to_string() }).collect(),
        min_age: Duration::from_secs(60),
        now: now(),
        self_pid: 999,
        stat,
    }
}

fn cwds<const N: usize>(m: [(i64, &str); N]) -> BTreeMap<i64, String> {
    m.into_iter().map(|(k, v)| (k, v.to_string())).collect()
}

fn stat_of(existing: &'static [&'static str]) -> impl Fn(&str) -> io::Result<()> {
    move |p| if existing.contains(&p) { Ok(()) } else { Err(io::Error::from(io::ErrorKind::NotFound)) }
}

// Go: TestFindBasics.
#[test]
fn find_basics() {
    let procs = vec![
        Info { pid: 1, ppid: 0, command: "launchd".into(), ..Info::default() },
        proc(10, 1, 100, HOUR),  // orphan under root
        proc(11, 10, 50, HOUR),  // its child
        proc(20, 30, 100, HOUR), // child of live non-init parent
        proc(30, 5, 10, HOUR),
        proc(40, 1, 100, HOUR), // outside roots
        proc(50, 1, 100, HOUR), // unreadable cwd
        proc(60, 1, 100, 1),
    ];
    let c = cwds([(10, "/r/wt1/sub"), (11, "/r/wt1"), (20, "/r/wt1"), (40, "/elsewhere"), (60, "/r/wt1")]);
    let res = find(&procs, &c, &opts(&["/r"], None));
    assert_eq!((res.total, res.skipped), (1, 1), "{res:?}");
    let p = &res.groups[0].processes[0];
    assert!(p.pid == 10 && p.descendants == 1 && p.subtree_rss_kib == 150 && p.age_seconds == 3600 && !p.cwd_missing, "{p:?}");
}

// Go: TestFindSelfAndAncestorsExcluded.
#[test]
fn find_self_and_ancestors_excluded() {
    let procs = vec![proc(10, 1, 1, HOUR), proc(11, 10, 1, HOUR), proc(999, 11, 1, HOUR)];
    let c = cwds([(10, "/r"), (11, "/r"), (999, "/r")]);
    assert_eq!(find(&procs, &c, &opts(&["/r"], None)).total, 0, "self/ancestors listed");
}

// Go: TestFindCwdMissingAndGrouping.
#[test]
fn find_cwd_missing_and_grouping() {
    let procs = vec![proc(10, 1, 100, HOUR), proc(11, 1, 300, HOUR), proc(12, 1, 200, HOUR), proc(13, 1, 50, HOUR)];
    let c = cwds([(10, "/r/a"), (11, "/r/b/src"), (12, "/r/b/src"), (13, "/r/gone")]);
    let stat = stat_of(&["/r/a", "/r/b/.git"]);
    let res = find(&procs, &c, &opts(&["/r"], Some(&stat)));
    assert_eq!(res.groups.len(), 3, "{:?}", res.groups);
    assert!(
        res.groups[0].worktree == "/r/b" && res.groups[0].rss_kib == 500 && res.groups[0].processes[0].pid == 11,
        "order/sort wrong: {:?}",
        res.groups
    );
    let missing: Vec<i64> = res.groups.iter().flat_map(|g| &g.processes).filter(|p| p.cwd_missing).map(|p| p.pid).collect();
    assert_eq!(missing.len(), 3, "b/src x2 and gone are flagged; a exists: {missing:?}");
}

// Go: TestMinAgeUnknownAgeKept.
#[test]
fn min_age_unknown_age_kept() {
    let mut p = Info { pid: 10, ppid: 1, uid: 501, command: "x".into(), ..Info::default() };
    let c = cwds([(10, "/r")]);
    assert_eq!(find(std::slice::from_ref(&p), &c, &opts(&["/r"], None)).total, 1, "unknown age filtered");
    p.elapsed = GoDuration(10_000_000_000);
    assert_eq!(find(&[p], &c, &opts(&["/r"], None)).total, 0, "young by elapsed listed");
}

// Go: TestRootUserNotReparented.
#[test]
fn root_user_not_reparented() {
    let mut p = proc(10, 1, 1, HOUR);
    p.uid = 0;
    let res = find(&[p], &cwds([(10, "/r")]), &opts(&["/r"], None));
    assert_eq!((res.total, res.skipped), (0, 0), "root daemon listed: {res:?}");
}

// Go: TestDaemonByDesignExcluded.
#[test]
fn daemon_by_design_excluded() {
    let mk = |pid: i64, cmd: &str, line: &str| Info { command: cmd.into(), full_command_line: line.into(), ..proc(pid, 1, 100, HOUR) };
    let procs = vec![
        mk(10, "tmux", "tmux new"),
        mk(11, "qemu-system-aarch64-headless", "qemu x"),
        mk(12, "java", "java -cp x org.gradle.launcher.daemon.bootstrap.GradleDaemon"),
        mk(13, "java", "java -jar app.jar"),
        mk(14, "bun", "bun proxy-session.ts serve"),
        mk(15, "limactl", "limactl hostagent"),
        mk(16, "caffeinate", "caffeinate -i"),
    ];
    let c: BTreeMap<i64, String> = procs.iter().map(|p| (p.pid, "/r/wt".to_string())).collect();
    let res = find(&procs, &c, &opts(&["/r"], None));
    assert_eq!((res.total, res.daemon_total), (2, 5), "{res:?}");
    let got = pids(&res.groups);
    assert!(got.len() == 2 && got[0] != 10, "pids = {got:?}, want only 13 and 14");
    let g = &res.groups[0];
    assert_eq!(g.rss_kib, 200, "non-daemon only");
    for p in &g.processes {
        assert_eq!(p.daemon_by_design, p.pid != 13 && p.pid != 14, "pid {}", p.pid);
    }
}

// Go: TestCommandLineFallsBackToCommand.
#[test]
fn command_line_falls_back_to_command() {
    let a = proc(10, 1, 1, HOUR);
    let b = Info { full_command_line: "cmd --flag".into(), ..proc(11, 1, 1, HOUR) };
    let res = find(&[a, b], &cwds([(10, "/r"), (11, "/r")]), &opts(&["/r"], None));
    let got: BTreeMap<i64, String> = res.groups[0].processes.iter().map(|p| (p.pid, p.command_line.clone())).collect();
    assert_eq!(got, BTreeMap::from([(10, "cmd".to_string()), (11, "cmd --flag".to_string())]));
}

fn removed_map(res: &FindResult) -> BTreeMap<String, bool> {
    res.groups.iter().map(|g| (g.worktree.clone(), g.worktree_removed)).collect()
}

// Go: TestRemovedWorktreeGrouping.
#[test]
fn removed_worktree_grouping() {
    let procs = vec![proc(10, 1, 100, HOUR), proc(11, 1, 100, HOUR), proc(12, 1, 100, HOUR)];
    let c = cwds([
        (10, "/r/repo/.claude/worktrees/gone/src/x"), // worktree dir lost its .git
        (11, "/r/repo/.claude/worktrees/live/src"),   // live linked worktree
        (12, "/r/repo/src"),                          // main repo
    ]);
    let stat = stat_of(&["/r/repo/.git", "/r/repo/.claude/worktrees/live/.git", "/r/repo/.claude/worktrees/gone/src"]);
    let got = removed_map(&find(&procs, &c, &opts(&["/r"], Some(&stat))));
    let want = BTreeMap::from([
        ("/r/repo/.claude/worktrees/gone".to_string(), true),
        ("/r/repo/.claude/worktrees/live".to_string(), false),
        ("/r/repo".to_string(), false),
    ]);
    assert_eq!(got, want);
}

// Go: TestCwdMissingVersusUnreadable.
#[test]
fn cwd_missing_versus_unreadable() {
    let procs = vec![proc(10, 1, 1, HOUR), proc(11, 1, 1, HOUR), proc(12, 1, 1, HOUR), proc(13, 1, 1, HOUR)];
    let c = cwds([(10, "/r/gone"), (11, "/r/denied"), (12, "/r/ok"), (13, "/r/dead (deleted)")]);
    let stat = |p: &str| match p {
        "/r/gone" => Err(io::Error::from(io::ErrorKind::NotFound)),
        "/r/denied" => Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        "/r/ok" => Ok(()),
        other => Err(io::Error::other(format!("unexpected {other}"))),
    };
    let res = find(&procs, &c, &opts(&["/r"], Some(&stat)));
    let got: BTreeMap<i64, (bool, bool)> =
        res.groups.iter().flat_map(|g| &g.processes).map(|p| (p.pid, (p.cwd_missing, p.cwd_unreadable))).collect();
    let want = BTreeMap::from([(10, (true, false)), (11, (false, true)), (12, (false, false)), (13, (true, false))]);
    assert_eq!(got, want);
}

// Go: TestRemovedWorktreeOutsideRepo.
#[test]
fn removed_worktree_outside_repo() {
    let procs = vec![proc(10, 1, 100, HOUR), proc(11, 1, 100, HOUR), proc(12, 1, 100, HOUR)];
    let c = cwds([
        (10, "/r/worktrees/feature/a"),
        (11, "/r/worktrees/feature/b/c"),
        (12, "/r/other/x"), // parent is not named worktrees
    ]);
    let stat = stat_of(&["/r/worktrees/feature/a", "/r/worktrees/feature/b/c", "/r/other/x"]);
    let got = removed_map(&find(&procs, &c, &opts(&["/r"], Some(&stat))));
    let want = BTreeMap::from([("/r/worktrees/feature".to_string(), true), ("/r/other/x".to_string(), false)]);
    assert_eq!(got, want);
}

// Go: TestLinuxDeletedCwdThroughHost. Goes through the real Linux cwd reader: the deleted marker
// must survive it even when a directory was recreated at the same path.
#[test]
fn linux_deleted_cwd_through_host() {
    let fs = MapFs::new([]).with_links([("/proc/10/cwd", "/r/job (deleted)")]);
    let runner = spectra_base::proc::FakeRunner::new();
    let host = Host { os: Kind::Linux, runner: &runner, fs: &fs, cpus: 1, cgroup_pid: 0 };
    let always = |_: &str| Ok(());
    let res = find(&[proc(10, 1, 100, HOUR)], &host.cwds_raw(&[10]), &opts(&["/r"], Some(&always))); // path exists again
    assert!(res.groups.len() == 1 && res.groups[0].processes.len() == 1, "{res:?}");
    let p = &res.groups[0].processes[0];
    assert!(p.cwd_missing && p.cwd == "/r/job", "{p:?}");
}

// Go: TestGroupRSSIsSubtree.
#[test]
fn group_rss_is_subtree() {
    let procs = vec![proc(10, 1, 100, HOUR), proc(11, 10, 400, HOUR), proc(12, 1, 50, HOUR)];
    let res = find(&procs, &cwds([(10, "/r/a"), (12, "/r/a")]), &opts(&["/r"], None));
    assert_eq!(res.groups[0].rss_kib, 550);
}

// ---- origins --------------------------------------------------------------------------------

/// A fake classifier keyed by command name.
fn name_roles(inputs: &[Input]) -> Vec<Role> {
    inputs
        .iter()
        .map(|x| match x.command.as_str() {
            "claude" => Role::AiAgent,
            "zsh" => Role::Shell,
            _ => Role::Cli,
        })
        .collect()
}

fn origin_fixture() -> (Vec<Info>, Vec<Group>) {
    let procs = vec![
        proc(10, 1, 100, HOUR),                                                  // orphan with a recorded origin
        proc(11, 1, 100, 2 * HOUR),                                              // orphan, no record
        Info { pid: 12, ppid: 1, command: "nostart".into(), ..Info::default() }, // no start time
        proc(100, 1, 1, 3 * HOUR),                                               // the agent, still alive
    ];
    let row = |pid| Process { pid, ..Process::default() };
    (procs, vec![Group { processes: vec![row(10), row(11), row(12)], ..Group::default() }])
}

fn plus_ms(t: GoTime, ms: i64) -> GoTime {
    GoTime::utc(t.instant + SignedDuration::from_millis(ms))
}

// Go: TestAttachOriginsKnown.
#[test]
fn attach_origins_known() {
    let (procs, mut groups) = origin_fixture();
    let exited = ago(50 * 60);
    let src = OriginSource {
        response: Response {
            recording_since: ago(4 * HOUR),
            answers: vec![
                Answer {
                    pid: 10,
                    start_time: ago(HOUR),
                    found: true,
                    record: Some(Record {
                        pid: 10,
                        start_time: plus_ms(ago(HOUR), 400),
                        ppid: 200,
                        parent_start_time: ago(2 * HOUR),
                        parent_comm: "zsh".into(),
                        first_seen: ago(HOUR),
                        ..Record::default()
                    }),
                    chain: vec![
                        Record {
                            pid: 200,
                            start_time: ago(2 * HOUR),
                            ppid: 100,
                            parent_start_time: ago(3 * HOUR),
                            comm: "zsh".into(),
                            argv: "zsh -c npm run dev".into(),
                            cwd: "/r/lane-7".into(),
                            exited_at: exited,
                            ..Record::default()
                        },
                        Record {
                            pid: 100,
                            start_time: ago(3 * HOUR),
                            ppid: 1,
                            comm: "claude".into(),
                            argv: "claude".into(),
                            cwd: "/r".into(),
                            ..Record::default()
                        },
                    ],
                    ..Answer::default()
                },
                Answer { pid: 11, start_time: ago(2 * HOUR), ..Answer::default() },
            ],
            ..Response::default()
        },
        ..OriginSource::default()
    };
    let res = FindResult { groups: groups.clone(), ..FindResult::default() };
    let q = queries(&res, &procs);
    assert!(q.len() == 2 && q[0].pid == 10 && q[1].pid == 11, "{q:?}");
    attach_origins(&mut groups, &procs, &src, Some(&name_roles));
    let ps = &groups[0].processes;
    let o = ps[0].origin.as_ref().expect("origin");
    let parent = o.parent.as_ref().expect("parent");
    assert!(
        o.known && parent.pid == 200 && !parent.alive && parent.exited_at == Some(exited) && parent.cwd == "/r/lane-7",
        "origin = {o:?}"
    );
    let session = o.session.as_ref().expect("session");
    assert!(session.pid == 200 && session.role == "shell", "{session:?}");
    let agent = o.agent.as_ref().expect("agent");
    assert!(agent.pid == 100 && agent.alive && agent.depth == 2, "{agent:?}");
    let o1 = ps[1].origin.as_ref().expect("origin");
    assert!(!o1.known && o1.reason == REASON_NO_RECORD, "{o1:?}");
    let o2 = ps[2].origin.as_ref().expect("origin");
    assert!(!o2.known && o2.reason == REASON_NO_START_TIME, "{o2:?}");
}

// Go: TestAttachOriginsPIDReuse.
#[test]
fn attach_origins_pid_reuse() {
    let (procs, mut groups) = origin_fixture();
    // The daemon answers for an earlier owner of pid 10; the answer's start time does not match
    // the live process, so it must not attach.
    let src = OriginSource {
        response: Response {
            answers: vec![Answer {
                pid: 10,
                start_time: ago(5 * HOUR),
                found: true,
                record: Some(Record { pid: 10, ppid: 200, parent_start_time: now(), parent_comm: "zsh".into(), ..Record::default() }),
                ..Answer::default()
            }],
            ..Response::default()
        },
        ..OriginSource::default()
    };
    attach_origins(&mut groups, &procs, &src, Some(&name_roles));
    let o = groups[0].processes[0].origin.as_ref().expect("origin");
    assert!(!o.known && o.reason == REASON_NO_RECORD, "reused pid got origin {o:?}");
}

// Go: TestAttachOriginsNoParentAndUnrecordedParent.
#[test]
fn attach_origins_no_parent_and_unrecorded_parent() {
    let (procs, mut groups) = origin_fixture();
    let src = OriginSource {
        response: Response {
            answers: vec![
                Answer {
                    pid: 10,
                    start_time: ago(HOUR),
                    found: true,
                    record: Some(Record { pid: 10, ppid: 1, ..Record::default() }),
                    ..Answer::default()
                },
                Answer {
                    pid: 11,
                    start_time: ago(2 * HOUR),
                    found: true,
                    record: Some(Record {
                        pid: 11,
                        ppid: 5,
                        parent_start_time: ago(9 * HOUR),
                        parent_comm: "sshd".into(),
                        ..Record::default()
                    }),
                    ..Answer::default()
                },
            ],
            ..Response::default()
        },
        ..OriginSource::default()
    };
    attach_origins(&mut groups, &procs, &src, Some(&name_roles));
    let o = groups[0].processes[0].origin.as_ref().expect("origin");
    assert!(!o.known && o.reason == REASON_NO_PARENT, "orphan-at-first-sight origin = {o:?}");
    let o = groups[0].processes[1].origin.as_ref().expect("origin");
    let parent = o.parent.as_ref().expect("parent");
    assert!(o.known && parent.command == "sshd" && !parent.alive && o.session.is_none(), "unrecorded parent origin = {o:?}");
}

// Go: TestAttachOriginsUnavailable.
#[test]
fn attach_origins_unavailable() {
    let (procs, mut groups) = origin_fixture();
    attach_origins(
        &mut groups,
        &procs,
        &OriginSource { unavailable: "spectra daemon is not running".into(), ..OriginSource::default() },
        None,
    );
    for p in &groups[0].processes {
        let o = p.origin.as_ref().expect("origin");
        assert!(!o.known && o.reason.contains("not running"), "pid {} origin = {o:?}", p.pid);
    }
}

// Go: TestOriginLookupError.
#[test]
fn origin_lookup_error_text() {
    assert!(origin::origin_lookup_error(Some(-32601), "").contains("restart"));
    assert!(origin::origin_lookup_error(None, "boom").contains("boom"));
}

#[test]
fn build_report_defaults_and_no_daemon() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let procs = || vec![Info { pid: 1, ppid: 0, command: "launchd".into(), ..Info::default() }, proc(10, 1, 100, HOUR)];
    let cw = |_: &[i64]| cwds([(10, "/r/wt")]);
    let stat = |_: &str| Ok(());
    let n = now;
    let wd = || Ok("/r".to_string());
    let asked = AtomicBool::new(false);
    struct Spy<'a>(&'a AtomicBool);
    impl OriginsSource for Spy<'_> {
        fn origins(&self, _: &[crate::spawnorigin::Query]) -> OriginSource {
            self.0.store(true, Ordering::SeqCst);
            OriginSource { unavailable: "x".into(), ..OriginSource::default() }
        }
    }
    let spy = Spy(&asked);
    let deps = ReportDeps {
        os: Kind::Darwin,
        procs: &procs,
        cwds: &cw,
        stat: &stat,
        now: &n,
        getwd: &wd,
        pid: 999,
        abs: None,
        eval_symlinks: None,
        origins: Some(&spy),
        roles: None,
    };
    let opts = ReportOptions { roots: vec![], min_age: Duration::from_secs(60), no_daemon: true };
    let rep = build_report(&opts, &deps).expect("report");
    assert_eq!((rep.roots.clone(), rep.total, asked.load(Ordering::SeqCst)), (vec!["/r".to_string()], 1, false), "--no-daemon never asks");
    let origin = rep.groups[0].processes[0].origin.as_ref().expect("origin");
    assert_eq!(origin.reason, "daemon access is disabled (--no-daemon)");
    let rep = build_report(&ReportOptions { no_daemon: false, ..opts.clone() }, &deps).expect("report");
    assert!(asked.load(Ordering::SeqCst));
    assert_eq!(rep.groups[0].processes[0].origin.as_ref().expect("origin").reason, "x");
    let no_src = ReportDeps { origins: None, ..deps };
    let rep = build_report(&ReportOptions { no_daemon: false, ..opts }, &no_src).expect("report");
    assert_eq!(rep.groups[0].processes[0].origin.as_ref().expect("origin").reason, ORIGIN_NO_DAEMON);
    assert_eq!(rep.limitations.len(), 4);
}

// #1025: on Linux a process adopted by `systemd --user` (left in a `.scope`) is a candidate,
// and a root-owned one reparented to init is too; services are not. macOS keeps Go's rule.
#[test]
fn linux_subreaper_and_root_orphans() {
    let user = "/user.slice/user-1000.slice/user@1000.service";
    let mut root_owned = proc(11, 1, 1, HOUR);
    root_owned.uid = 0;
    let procs = vec![
        Info {
            command: "systemd".into(),
            full_command_line: "/usr/lib/systemd/systemd --user".into(),
            cgroup: format!("{user}/init.scope"),
            ..proc(5, 1, 1, HOUR)
        },
        Info { cgroup: format!("{user}/app.slice/vte-spawn-9.scope"), ..proc(10, 5, 1, HOUR) },
        root_owned,
        // A user service the manager started, running in $HOME: not an orphan.
        Info { cgroup: format!("{user}/app.slice/app-org.freedesktop.portal.Desktop.service"), ..proc(12, 5, 1, HOUR) },
        // A system service started by init.
        Info { cgroup: "/system.slice/cron.service".into(), ..proc(13, 1, 1, HOUR) },
    ];
    let c: BTreeMap<i64, String> = procs.iter().map(|p| (p.pid, "/home/me".to_string())).collect();
    let linux = Options { os: Kind::Linux, ..opts(&["/home/me"], None) };
    assert_eq!(pids(&find(&procs, &c, &linux).groups), [10, 11]);
    // macOS: Go's rule, a non-root child of pid 1.
    assert_eq!(pids(&find(&procs, &c, &opts(&["/home/me"], None)).groups), [5, 13]);
}

// #1025 review: with the root at $HOME, `systemd --user` services (cwd = home) are not orphans;
// a process left in a session scope is.
#[test]
fn linux_user_services_under_home_root_not_orphans() {
    let unit = |pid: i64, cmd: &str, cg: &str| Info {
        command: cmd.into(),
        cgroup: format!("/user.slice/user-501.slice/user@501.service/{cg}"),
        ..proc(pid, 5, 1, HOUR)
    };
    let procs = vec![
        Info {
            command: "systemd".into(),
            full_command_line: "/lib/systemd/systemd --user".into(),
            cgroup: "/user.slice/user-501.slice/user@501.service/init.scope".into(),
            ..proc(5, 1, 1, HOUR)
        },
        unit(20, "pipewire", "session.slice/pipewire.service"),
        unit(21, "wireplumber", "session.slice/wireplumber.service"),
        unit(22, "xdg-desktop-portal", "app.slice/xdg-desktop-portal.service"),
        unit(23, "gvfsd", "app.slice/gvfs-daemon.service"),
        Info { command: "gvfsd-trash".into(), ..proc(24, 5, 1, HOUR) },
        unit(30, "node", "app.slice/app-org.gnome.Terminal.slice/vte-spawn-1.scope"),
    ];
    let c: BTreeMap<i64, String> = procs.iter().map(|p| (p.pid, "/home/me".to_string())).collect();
    let linux = Options { os: Kind::Linux, ..opts(&["/home/me"], None) };
    assert_eq!(pids(&find(&procs, &c, &linux).groups), [30]);
}

// #1282: a process a CI job leaves behind is reparented to init but stays in the runner's
// `.service` cgroup. It is listed; the unit's main process (the cgroup's earliest) and a lone
// service process are not, and macOS keeps Go's rule.
#[test]
fn linux_leftover_in_service_cgroup() {
    let runner = "/system.slice/actions.runner.org-repo.runner-1.service";
    let svc = |pid: i64, ppid: i64, age: i64, cg: &str| Info { cgroup: cg.into(), ..proc(pid, ppid, 1, age) };
    let procs = vec![
        svc(10, 1, 2 * HOUR, runner), // runsvc.sh, the unit's main process
        svc(11, 10, 2 * HOUR, runner),
        svc(20, 1, HOUR, runner), // `nohup sleep 600 &` from a finished step
        svc(30, 1, HOUR, "/system.slice/cron.service"),
        svc(40, 1, HOUR, "/system.slice/other.service"),
        Info { cgroup: "/system.slice/other.service".into(), ..proc(41, 1, 1, 0) }, // unknown age
    ];
    let c: BTreeMap<i64, String> = procs.iter().map(|p| (p.pid, "/r/wt".to_string())).collect();
    let linux = Options { os: Kind::Linux, ..opts(&["/r"], None) };
    assert_eq!(pids(&find(&procs, &c, &linux).groups), [20]);
    assert_eq!(pids(&find(&procs, &c, &opts(&["/r"], None)).groups), [10, 20, 30, 40, 41]);
}

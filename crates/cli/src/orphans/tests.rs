//! Ports of Go's `orphans_test.go` and `orphans_origin_test.go` (`cmd/spectra`): the command over
//! a fake host.

use std::collections::BTreeMap;
use std::io;
use std::sync::Mutex;

use jiff::{SignedDuration, Timestamp};
use spectra_host::orphans::origin::{FixedOrigins, REASON_NO_RECORD};
use spectra_host::orphans::{OriginSource, OriginsSource};
use spectra_host::process::Info;
use spectra_host::spawnorigin::{Answer, Query, Record, Response};

use super::*;

fn now() -> GoTime {
    GoTime::utc("2026-11-19T12:00:00Z".parse::<Timestamp>().expect("ts"))
}

fn ago(secs: i64) -> GoTime {
    GoTime::utc(now().instant - SignedDuration::from_secs(secs))
}

fn info(pid: i64, ppid: i64, command: &str, rss: i64, start: GoTime) -> Info {
    Info { pid, ppid, uid: 501, command: command.into(), rss_kib: rss, start_time: start, ..Info::default() }
}

fn table() -> Vec<Info> {
    let old = ago(3600);
    vec![
        Info { pid: 1, command: "launchd".into(), ..Info::default() },
        Info { user: "me".into(), ..info(10, 1, "node", 2048, old) },
        Info { user: "me".into(), ..info(11, 1, "gradle", 4096, old) },
        info(12, 50, "child", 1, old),
        info(13, 1, "other", 1, old),
        info(14, 1, "young", 1, ago(1)),
        info(15, 1, "noperm", 1, old),
        info(50, 1, "me", 0, old),
        info(99, 50, "spectra", 0, old),
    ]
}

fn cwd_table() -> BTreeMap<i64, String> {
    [
        (10, "/private/tmp/work/wt1/sub"),
        (11, "/private/tmp/work/gone"),
        (12, "/private/tmp/work/wt1"),
        (13, "/elsewhere"),
        (14, "/private/tmp/work/wt1"),
        (50, "/private/tmp/work/wt1"),
    ]
    .into_iter()
    .map(|(k, v)| (k, v.to_string()))
    .collect()
}

/// What `orphansFakeDeps` replaces, parameterised where a test changes it.
struct Fake<'a> {
    procs: Vec<Info>,
    cwds: BTreeMap<i64, String>,
    origins: Option<Box<dyn OriginsSource + 'a>>,
    roles: bool,
}

impl Fake<'_> {
    fn new() -> Fake<'static> {
        Fake { procs: table(), cwds: cwd_table(), origins: None, roles: false }
    }

    fn build(&self, opts: &Options) -> Result<Report, String> {
        let procs = || self.procs.clone();
        let cwds = |_: &[i64]| self.cwds.clone();
        let stat = |p: &str| {
            if p == "/private/tmp/work/wt1/.git" || p == "/private/tmp/work/wt1/sub" {
                Ok(())
            } else {
                Err(io::Error::from(io::ErrorKind::NotFound))
            }
        };
        let n = now;
        let getwd = || Ok("/private/tmp/work".to_string());
        let abs = |p: &str| Some(if p.starts_with('/') { p.to_string() } else { format!("/home/u/{p}") });
        let eval = |p: &str| {
            Some(
                match p {
                    "/tmp/work" | "/home/u/rel" => "/private/tmp/work",
                    other => other,
                }
                .to_string(),
            )
        };
        let roles = |inputs: &[Input]| -> Vec<Role> {
            inputs.iter().map(|x| if x.command == "claude" { Role::AiAgent } else { Role::Unset }).collect()
        };
        let deps = ReportDeps {
            os: spectra_base::hostos::Kind::Darwin,
            cgroup: None,
            procs: &procs,
            cwds: &cwds,
            stat: &stat,
            now: &n,
            getwd: &getwd,
            pid: 99,
            abs: Some(&abs),
            eval_symlinks: Some(&eval),
            origins: self.origins.as_deref(),
            roles: if self.roles { Some(&roles) } else { None },
        };
        orphans::build_report(opts, &deps)
    }
}

struct Run {
    code: i32,
    out: String,
    err: String,
}

fn run_fake(fake: &Fake<'_>, args: &[&str]) -> Run {
    let ctx = Ctx::system("test");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = {
        let mut cli = Cli::new(&ctx, false, &mut out, &mut err);
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        run_with(&mut cli, &args, &|o| fake.build(o))
    };
    Run { code, out: String::from_utf8(out).expect("utf8"), err: String::from_utf8(err).expect("utf8") }
}

// Go: TestRunOrphansFindsAndGroups.
#[test]
fn finds_and_groups() {
    for root in ["/tmp/work", "rel", "/private/tmp/work"] {
        let r = run_fake(&Fake::new(), &["--root", root, "--json"]);
        assert_eq!(r.code, 3, "root {root}: {}", r.err);
        let v: serde_json::Value = serde_json::from_str(&r.out).expect("json");
        assert!(
            v["total"] == 2
                && v["groups"].as_array().map(Vec::len) == Some(2)
                && v["limitations"].as_array().map(Vec::len) == Some(4)
                && v["roots"][0] == root,
            "root {root}: {v}"
        );
        let g = &v["groups"][0];
        assert!(
            g["worktree"] == "/private/tmp/work/gone" && g["rss_kib"] == 4096 && g["processes"][0]["cwd_missing"] == true,
            "root {root}: {g}"
        );
        let g = &v["groups"][1];
        assert!(g["processes"][0]["pid"] == 10 && g["processes"][0]["cwd_missing"] == false, "root {root}: {g}");
    }
}

// Go: TestRunOrphansTextDefaultRootAndPids.
#[test]
fn text_default_root_and_pids() {
    let r = run_fake(&Fake::new(), &[]);
    assert_eq!(r.code, 3, "{}", r.err);
    for want in ["[cwd missing]", "1 skipped", "PPID 1 is a heuristic", "evidence, not a kill list", "nohup/disown", "incl. descendants"] {
        assert!(r.out.contains(want), "output missing {want:?}:\n{}", r.out);
    }
}

// Go: TestRunOrphansPidsFlagAndDaemons.
#[test]
fn pids_flag_and_daemons() {
    let mut fake = Fake::new();
    fake.procs.push(Info { full_command_line: format!("tmux new -s {}", "x".repeat(200)), ..info(16, 1, "tmux", 9, ago(3600)) });
    fake.cwds.insert(16, "/private/tmp/work/wt1".into());
    let r = run_fake(&fake, &[]);
    assert_eq!(r.code, 3);
    assert!(!r.out.contains("pids:"), "pids line printed without --pids:\n{}", r.out);
    let idx = r.out.find("Probably intentional (daemonize by design)").expect("daemon section");
    assert!(
        r.out[idx..].contains("tmux new") && !r.out[..idx].contains("tmux new") && r.out.contains('\u{2026}'),
        "daemon section/truncation wrong:\n{}",
        r.out
    );
    let r = run_fake(&fake, &["--pids"]);
    assert!(r.out.contains("pids: 11 10\n"), "--pids output:\n{}", r.out);
    let r = run_fake(&fake, &["--json"]);
    assert!(
        r.out.contains("\"daemon_by_design\": true") && r.out.contains(&"x".repeat(200)),
        "json missing daemon flag or full command_line:\n{}",
        r.out
    );
    // Only daemons: exit 0.
    let only =
        Fake { procs: vec![info(16, 1, "tmux", 0, ago(3600))], cwds: [(16, "/private/tmp/work/wt1".to_string())].into(), ..Fake::new() };
    assert_eq!(run_fake(&only, &[]).code, 0, "daemon-only");
}

// Go: TestRunOrphansNoneExitsZero.
#[test]
fn none_exits_zero() {
    let r = run_fake(&Fake::new(), &["--root", "/nowhere"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(!r.out.contains("pids:"), "pid line printed with no orphans:\n{}", r.out);
}

// Go: TestRunOrphansMinAgeFlag.
#[test]
fn min_age_flag() {
    let r = run_fake(&Fake::new(), &["--min-age", "0s", "--json"]);
    assert!(r.code == 3 && r.out.contains("\"pid\": 14"), "code {}, young process missing with --min-age 0:\n{}", r.code, r.out);
}

struct FailWriter;

impl Write for FailWriter {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("disk full"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// Go: TestRunOrphansWriteErrorAndUsage.
#[test]
fn write_error_and_usage() {
    let ctx = Ctx::system("test");
    let mut err = Vec::new();
    let fake = Fake::new();
    let mut failing = FailWriter;
    let code = {
        let mut cli = Cli::new(&ctx, false, &mut failing, &mut err);
        run_with(&mut cli, &[], &|o| fake.build(o))
    };
    assert_eq!(code, 1, "write error");
    assert!(String::from_utf8_lossy(&err).contains("write output"), "{}", String::from_utf8_lossy(&err));
    for args in [&["extra"][..], &["--min-age", "-1s"], &["--bogus"]] {
        assert_eq!(run_fake(&fake, args).code, 2, "{args:?}");
    }
}

fn rows(out: &str) -> BTreeMap<i64, serde_json::Value> {
    let v: serde_json::Value = serde_json::from_str(out).expect("json");
    v["groups"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|g| g["processes"].as_array().into_iter().flatten())
        .map(|p| (p["pid"].as_i64().expect("pid"), p.clone()))
        .collect()
}

struct Recording {
    answer: OriginSource,
    asked: Mutex<Vec<Query>>,
}

impl OriginsSource for &Recording {
    fn origins(&self, q: &[Query]) -> OriginSource {
        *self.asked.lock().expect("lock") = q.to_vec();
        self.answer.clone()
    }
}

// Go: TestRunOrphansReportsRecordedOrigin.
#[test]
fn reports_recorded_origin() {
    let old = ago(3600);
    let exited = ago(30 * 60);
    let rec = |pid: i64, start: GoTime, ppid: i64, parent_start: GoTime, comm: &str, argv: &str, cwd: &str, exited_at: GoTime| Record {
        pid,
        start_time: start,
        ppid,
        parent_start_time: parent_start,
        comm: comm.into(),
        argv: argv.into(),
        cwd: cwd.into(),
        exited_at,
        ..Record::default()
    };
    let minute = |t: GoTime, s: i64| GoTime::utc(t.instant - SignedDuration::from_secs(s));
    let answer = OriginSource {
        response: Response {
            answers: vec![Answer {
                pid: 10,
                start_time: old,
                found: true,
                record: Some(Record { parent_comm: "zsh".into(), ..rec(10, old, 70, minute(old, 60), "", "", "", GoTime::zero()) }),
                chain: vec![
                    rec(70, minute(old, 60), 60, minute(old, 3600), "zsh", "zsh -c npm run dev", "/private/tmp/work/wt1", exited),
                    rec(60, minute(old, 3600), 1, GoTime::zero(), "claude", "claude", "", GoTime::zero()),
                ],
                ..Answer::default()
            }],
            ..Response::default()
        },
        ..OriginSource::default()
    };
    let src = Recording { answer, asked: Mutex::new(Vec::new()) };
    // The trait is implemented for references so the test can read what was asked afterwards.
    let mut fake = Fake::new();
    fake.origins = Some(Box::new(&src));
    fake.roles = true;
    let r = run_fake(&fake, &["--json"]);
    assert_eq!(r.code, 3, "{}", r.err);
    assert_eq!(src.asked.lock().expect("lock").len(), 2);
    let rows = rows(&r.out);
    let o = &rows[&10]["origin"];
    assert!(
        o["known"] == true
            && o["parent"]["pid"] == 70
            && o["parent"]["command_line"] == "zsh -c npm run dev"
            && o["parent"]["exited_at"] == exited.to_string(),
        "origin = {o}"
    );
    assert!(o["agent"]["pid"] == 60 && o["agent"]["role"] == "ai_agent", "agent = {}", o["agent"]);
    let unrecorded = &rows[&11]["origin"];
    assert!(unrecorded["known"] == false && unrecorded["reason"] == REASON_NO_RECORD, "unrecorded origin = {unrecorded}");
    let r = run_fake(&fake, &[]);
    assert!(
        r.out.contains("origin: zsh -c npm run dev (pid 70, exited by") && r.out.contains("agent: claude (pid 60, ai_agent)"),
        "text output:\n{}",
        r.out
    );
}

// Go: TestRunOrphansOriginUnknownWithoutDaemon.
#[test]
fn origin_unknown_without_daemon() {
    let r = run_fake(&Fake::new(), &["--json"]); // no origins source: no daemon
    for (pid, row) in rows(&r.out) {
        assert!(row["origin"]["known"] == false && row["origin"]["reason"] == orphans::origin::ORIGIN_NO_DAEMON, "pid {pid}: {row}");
    }
    let mut fake = Fake::new();
    fake.origins =
        Some(Box::new(FixedOrigins(OriginSource { unavailable: "daemon asked despite --no-daemon".into(), ..OriginSource::default() })));
    let r = run_fake(&fake, &["--json", "--no-daemon"]);
    for row in rows(&r.out).values() {
        assert!(row["origin"]["known"] == false && row["origin"]["reason"].as_str().is_some_and(|s| s.contains("--no-daemon")), "{row}");
    }
}

#[test]
fn local_date_time_uses_the_context_zone() {
    let tz = jiff::tz::TimeZone::fixed(jiff::tz::Offset::from_seconds(-21600).expect("offset"));
    assert_eq!(local_date_time(&now(), &tz), "2026-11-19 06:00:00");
}

//! Ports of Go's `owner_test.go` (`cmd/spectra`): the command over injected lookups.

use std::cell::RefCell;

use spectra_host::owner::{HOLD_CWD, HOLD_LISTEN, Holder, Link, Report};

use super::*;

fn link(pid: i64, command: &str) -> Link {
    Link { pid, command: command.into() }
}

struct Run {
    code: i32,
    out: String,
    err: String,
    queries: Vec<Query>,
}

fn run_lookup(args: &[&str], cwd: &str, answer: Result<Answer, String>) -> Run {
    let ctx = Ctx::system("test");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let queries = RefCell::new(Vec::new());
    let code = {
        let mut cli = Cli::new(&ctx, false, &mut out, &mut err);
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        run_with(&mut cli, &args, cwd, &|_, q| {
            queries.borrow_mut().push(q.clone());
            answer.clone()
        })
    };
    Run { code, out: String::from_utf8(out).expect("utf8"), err: String::from_utf8(err).expect("utf8"), queries: queries.into_inner() }
}

fn target_answer(r: Report) -> Result<Answer, String> {
    Ok(Answer::Target(r))
}

fn dirs_of(q: &[Query]) -> Vec<String> {
    match q.first() {
        Some(Query::Under(d)) => d.clone(),
        other => panic!("not an under query: {other:?}"),
    }
}

// Go: TestRunOwner.
#[test]
fn run_owner() {
    let found = Report {
        holders: vec![Holder {
            pid: 20,
            user: "jason".into(),
            command: "app".into(),
            hold: HOLD_LISTEN.into(),
            detail: "tcp *:8080".into(),
            chain: vec![link(10, "sshd"), link(1, "launchd")],
            ..Holder::default()
        }],
        ..Report::default()
    };
    let incomplete = Report { incomplete: true, hint: "not running as root".into(), ..Report::default() };
    struct Case {
        name: &'static str,
        args: &'static [&'static str],
        res: Result<Answer, String>,
        code: i32,
        out: &'static str,
        err: &'static str,
    }
    let none = || target_answer(Report::default());
    let cases = [
        Case {
            name: "found",
            args: &[":8080"],
            res: target_answer(found.clone()),
            code: 0,
            out: "20  jason  app  listen tcp *:8080",
            err: "",
        },
        Case { name: "chain", args: &[":8080"], res: target_answer(found), code: 0, out: "sshd (10) <- launchd (1)", err: "" },
        Case { name: "none", args: &[":8080"], res: none(), code: 3, out: "No owner found", err: "" },
        Case { name: "incomplete", args: &[":8080"], res: target_answer(incomplete), code: 3, out: "may be incomplete", err: "" },
        Case { name: "error", args: &[":8080"], res: Err("lsof: boom".into()), code: 1, out: "", err: "boom" },
        Case { name: "no args", args: &[], res: none(), code: 2, out: "", err: "Exit codes" },
        Case { name: "bad target", args: &["garbage"], res: none(), code: 2, out: "", err: "unrecognised" },
        Case { name: "bad flag", args: &["--nope", "1"], res: none(), code: 2, out: "", err: "" },
        Case { name: "flag after target", args: &[":8080", "--nope"], res: none(), code: 2, out: "", err: "" },
    ];
    for c in cases {
        let r = run_lookup(c.args, "/work", c.res);
        assert_eq!(r.code, c.code, "{}: out={:?} err={:?}", c.name, r.out, r.err);
        assert!(r.out.contains(c.out) && r.err.contains(c.err), "{}: out={:?} err={:?}", c.name, r.out, r.err);
    }
}

// Go: TestRunOwnerJSON.
#[test]
fn run_owner_json() {
    let target =
        owner::Target { kind: owner::TargetKind::Port, raw: "tcp:80".into(), proto: "tcp".into(), port: 80, ..owner::Target::default() };
    let r = run_lookup(&["--json", "tcp:80"], "/work", target_answer(Report { target, ..Report::default() }));
    assert_eq!(r.code, 3);
    let v: serde_json::Value = serde_json::from_str(&r.out).expect("json");
    assert_eq!((v["target"]["kind"].as_str(), v["target"]["raw"].as_str()), (Some("port"), Some("tcp:80")));
    assert!(v["holders"].as_array().is_some_and(Vec::is_empty), "holders is [] never null: {}", r.out);
    let Some(Query::Target(t)) = r.queries.first() else { panic!("no target query") };
    assert_eq!((t.proto.as_str(), t.port), ("tcp", 80));
}

fn under_answer(r: UnderResult) -> Result<Answer, String> {
    Ok(Answer::Under(r))
}

// Go: TestRunOwnerUnder.
#[test]
fn run_owner_under() {
    let busy = UnderResult {
        holders: vec![Holder {
            pid: 20,
            user: "jason".into(),
            command: "gradle".into(),
            hold: HOLD_CWD.into(),
            cwd: "/work/repo/app".into(),
            chain: vec![link(10, "zsh")],
            ..Holder::default()
        }],
        ..UnderResult::default()
    };
    let denied = |holders: Vec<Holder>| UnderResult { holders, incomplete: true, hint: "denied".into(), ..UnderResult::default() };
    struct Case {
        name: &'static str,
        args: &'static [&'static str],
        res: Result<Answer, String>,
        dirs: &'static [&'static str],
        code: i32,
        out: &'static str,
        err: &'static str,
    }
    let none = || under_answer(UnderResult::default());
    let cases = [
        Case {
            name: "found",
            args: &["--under", "/work/repo"],
            res: under_answer(busy.clone()),
            dirs: &["/work/repo"],
            code: 0,
            out: "cwd: /work/repo/app",
            err: "",
        },
        Case {
            name: "relative",
            args: &["--under", "repo", "/b/../c"],
            res: none(),
            dirs: &["/work/repo", "/c"],
            code: 3,
            out: "No process is working under /work/repo, /c",
            err: "",
        },
        Case {
            name: "incomplete",
            args: &["--under", "/x"],
            res: under_answer(denied(vec![])),
            dirs: &[],
            code: 4,
            out: "could not be read: denied",
            err: "",
        },
        Case {
            name: "incomplete with holder",
            args: &["--under", "/x"],
            res: under_answer(denied(busy.holders.clone())),
            dirs: &[],
            code: 0,
            out: "may be incomplete: denied",
            err: "",
        },
        Case {
            name: "flags after dirs",
            args: &["--under", "/x", "--timeout", "0s"],
            res: none(),
            dirs: &[],
            code: 2,
            out: "",
            err: "positive",
        },
        Case {
            name: "under after dir",
            args: &["/work/repo", "--under"],
            res: under_answer(busy),
            dirs: &["/work/repo"],
            code: 0,
            out: "",
            err: "",
        },
        Case {
            name: "double dash",
            args: &["--under", "--", "-odd", "--json"],
            res: none(),
            dirs: &["/work/-odd", "/work/--json"],
            code: 3,
            out: "No process is working",
            err: "",
        },
        Case {
            name: "deadline",
            args: &["--under", "--timeout", "1ms", "/x"],
            res: Err("context deadline exceeded".into()),
            dirs: &[],
            code: 1,
            out: "",
            err: "deadline",
        },
        Case { name: "no dirs", args: &["--under"], res: none(), dirs: &[], code: 2, out: "", err: "--under" },
        Case {
            name: "bad timeout",
            args: &["--under", "--timeout", "0s", "/x"],
            res: none(),
            dirs: &[],
            code: 2,
            out: "",
            err: "positive",
        },
    ];
    for c in cases {
        let r = run_lookup(c.args, "/work", c.res);
        assert_eq!(r.code, c.code, "{}: out={:?} err={:?}", c.name, r.out, r.err);
        assert!(r.out.contains(c.out) && r.err.contains(c.err), "{}: out={:?} err={:?}", c.name, r.out, r.err);
        if !c.dirs.is_empty() {
            assert_eq!(dirs_of(&r.queries), c.dirs, "{}", c.name);
        }
    }
}

// Go: TestRunOwnerUnderJSON.
#[test]
fn run_owner_under_json() {
    let r = run_lookup(&["--under", "/w", "--json"], "/", under_answer(UnderResult { incomplete: true, ..UnderResult::default() }));
    assert_eq!(r.code, 4, "none visible, incomplete: {}", r.out);
    let v: serde_json::Value = serde_json::from_str(&r.out).expect("json");
    assert_eq!(v["dirs"], serde_json::json!(["/w"]), "dirs fall back to the ones asked about");
    assert!(v["holders"].as_array().is_some_and(Vec::is_empty) && v["incomplete"] == true, "{}", r.out);
}

#[test]
fn rfc3339_drops_the_fraction() {
    let t = GoTime::parse_rfc3339("2026-11-23T02:30:00.25-06:00").expect("time");
    assert_eq!(rfc3339(&t), "2026-11-23T02:30:00-06:00");
    let z = GoTime::parse_rfc3339("2026-11-23T02:30:00Z").expect("time");
    assert_eq!(rfc3339(&z), "2026-11-23T02:30:00Z");
}

//! Ports of Go's `idle_test.go` (`cmd/spectra`): the command over a fake host.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use spectra_base::fs::{FileInfo, FileType};
use spectra_base::gojson::GoTime;
use spectra_host::idle::{BASIS_WINDOW, Sample, Wait};
use spectra_host::process::Info;

use super::*;

fn now() -> GoTime {
    GoTime::utc("2026-11-20T12:00:00Z".parse::<Timestamp>().expect("ts"))
}

fn ago(secs: i64) -> GoTime {
    GoTime::utc(now().instant - SignedDuration::from_secs(secs))
}

fn dir() -> FileInfo {
    FileInfo { file_type: FileType::Dir, len: 0, mode: 0o755, modified: None, dev: 0, ino: 0, ctime: None, uid: 0, nlink: 1, blocks: 0 }
}

/// What `fakeIdleDeps` replaces: the table, CPU and the hooks tests change.
struct Fake {
    cpu: BTreeMap<i64, f64>,
    mutate: Box<dyn Fn(&mut Sample)>,
    sample_err: Option<String>,
    window: Cell<Duration>,
}

impl Fake {
    fn new(cpu: &[(i64, f64)]) -> Fake {
        Fake { cpu: cpu.iter().copied().collect(), mutate: Box::new(|_| {}), sample_err: None, window: Cell::new(Duration::ZERO) }
    }

    fn build(&self, opts: &Options) -> Result<spectra_host::idle::Report, String> {
        let procs = vec![
            Info { pid: 1, command: "init".into(), ..Info::default() },
            Info { pid: 20, ppid: 1, command: "slot".into(), start_time: ago(3600), ..Info::default() },
            Info { pid: 21, ppid: 20, command: "slot".into(), start_time: ago(3600), ..Info::default() },
            Info { pid: 99, ppid: 1, command: "spectra".into(), start_time: now(), ..Info::default() },
        ];
        let sample = |w: Duration| {
            self.window.set(w);
            if let Some(e) = &self.sample_err {
                return Err(e.clone());
            }
            let mut s = Sample { procs: procs.clone(), cpu: self.cpu.clone(), window: w, basis: BASIS_WINDOW.to_string() };
            (self.mutate)(&mut s);
            Ok(s)
        };
        let cwds = |_: &[Info]| {
            Ok((BTreeMap::from([(20, "/work/lane".to_string()), (21, "/work/lane/sub".to_string()), (99, "/work/lane".to_string())]), true))
        };
        let waits =
            |_: &[i64]| BTreeMap::from([(21, Wait { wchan: "futex_wait_queue".into(), lock_files: vec!["/work/lane/slot.lock".into()] })]);
        let stat = |p: &str| if p.starts_with("/work/") { Ok(dir()) } else { Err(io::Error::from(io::ErrorKind::NotFound)) };
        let n = now;
        let getwd = || Ok("/work/lane".to_string());
        let ident = |p: &str| Some(p.to_string());
        let no_timeout = || None;
        let deps = ReportDeps {
            sample: &sample,
            cwds: &cwds,
            waits: &waits,
            under: None,
            stat: Some(&stat),
            now: &n,
            pid: 99,
            getwd: &getwd,
            abs: &ident,
            eval_symlinks: &ident,
            timeout_err: &no_timeout,
        };
        idle::build_report(opts, &deps)
    }
}

struct Run {
    code: i32,
    out: String,
    err: String,
}

fn run_fake(fake: &Fake, args: &[&str]) -> Run {
    // Never the machine's own daemon: a developer's running one would answer these.
    let ctx = Ctx { reports: Arc::new(crate::reports::NoDaemon), ..Ctx::system("test") };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = {
        let mut cli = Cli::new(&ctx, false, &mut out, &mut err);
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        run_with(&mut cli, &args, &|o| fake.build(o))
    };
    Run { code, out: String::from_utf8(out).expect("utf8"), err: String::from_utf8(err).expect("utf8") }
}

// Go: TestRunIdle.
#[test]
fn run_idle() {
    struct Case {
        name: &'static str,
        args: &'static [&'static str],
        cpu: &'static [(i64, f64)],
        code: i32,
        out: &'static str,
        err: &'static str,
    }
    let cases = [
        Case { name: "idle tree", args: &[], cpu: &[(20, 0.0), (21, 0.1)], code: 3, out: "lock file: /work/lane/slot.lock", err: "" },
        Case {
            name: "busy child",
            args: &[],
            cpu: &[(20, 0.0), (21, 80.0)],
            code: 0,
            out: "No idle holders under /work/lane (checked 2: 2 busy",
            err: "",
        },
        Case { name: "by pid", args: &["--pids", "21,555"], cpu: &[(21, 0.0)], code: 3, out: "Not running: 555", err: "" },
        Case { name: "bad pids", args: &["--pids", "x"], cpu: &[], code: 2, out: "", err: "invalid pid" },
        Case { name: "bad window", args: &["--window", "1ms"], cpu: &[], code: 2, out: "", err: "invalid arguments" },
        Case { name: "timeout below window", args: &["--window", "5s", "--timeout", "1s"], cpu: &[], code: 2, out: "", err: "" },
        Case { name: "extra arg", args: &["x"], cpu: &[], code: 2, out: "", err: "" },
        Case { name: "missing root", args: &["--root", "/gone"], cpu: &[(20, 0.0), (21, 0.0)], code: 1, out: "", err: "--root /gone" },
    ];
    for c in cases {
        let r = run_fake(&Fake::new(c.cpu), c.args);
        assert_eq!(r.code, c.code, "{}: out={:?} err={:?}", c.name, r.out, r.err);
        assert!(r.out.contains(c.out) && r.err.contains(c.err), "{}: out={:?} err={:?}", c.name, r.out, r.err);
    }
}

// Go: TestRunIdleJSON.
#[test]
fn run_idle_json() {
    let fake = Fake::new(&[(20, 0.0), (21, 0.0)]);
    let r = run_fake(&fake, &["--json", "--root", "/work/lane", "--window", "2s", "--min-age", "30m"]);
    assert_eq!(r.code, 3, "{}", r.out);
    assert_eq!(fake.window.get(), Duration::from_secs(2));
    let v: serde_json::Value = serde_json::from_str(&r.out).expect("json");
    let hs = v["result"]["holders"].as_array().expect("holders");
    assert!(
        v["cpu_basis"] == "window"
            && v["incomplete"] == true
            && hs.len() == 1
            && hs[0]["pid"] == 20
            && hs[0]["chain"].as_array().map(Vec::len) == Some(1)
            && hs[0]["descendants"].as_array().map(Vec::len) == Some(1)
            && hs[0]["descendants"][0]["wait"]["wchan"] == "futex_wait_queue",
        "{}",
        r.out
    );
}

// Go: TestRunIdleUnmeasurableIsError.
#[test]
fn run_idle_unmeasurable_is_error() {
    type Mutate = Box<dyn Fn(&mut Sample)>;
    let cases: [(&str, Mutate); 3] = [
        ("lifetime basis", Box::new(|s| s.basis = "lifetime".into())),
        ("zero window", Box::new(|s| s.window = Duration::ZERO)),
        ("empty table", Box::new(|s| s.procs.clear())),
    ];
    for (name, mutate) in cases {
        let mut fake = Fake::new(&[(20, 0.0), (21, 0.0)]);
        fake.mutate = mutate;
        let r = run_fake(&fake, &[]);
        assert_eq!(r.code, 1, "{name}: out={:?} err={:?}", r.out, r.err);
    }
}

// Go: TestRunIdleSampleError.
#[test]
fn run_idle_sample_error() {
    let mut fake = Fake::new(&[]);
    fake.sample_err = Some("sampling CPU: context deadline exceeded".into());
    let r = run_fake(&fake, &[]);
    assert!(r.code == 1 && r.err.contains("deadline"), "code = {} err = {:?}", r.code, r.err);
}

#[test]
fn parse_pid_list_skips_blanks_and_rejects_bad_pids() {
    assert_eq!(parse_pid_list(" 1, ,2,"), Ok(vec![1, 2]));
    assert_eq!(parse_pid_list(""), Ok(vec![]));
    assert_eq!(parse_pid_list("1,0"), Err("invalid pid \"0\"".to_string()));
}

#[test]
fn truncate_counts_runes() {
    assert_eq!(truncate("abc", 3), "abc");
    assert_eq!(truncate("abcdef", 4), "abc\u{2026}");
}

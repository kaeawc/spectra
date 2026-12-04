#![allow(clippy::disallowed_methods)] // a live daemon on a real socket

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::Timestamp;
use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_daemon::Paths;
use spectra_daemon::hostwatch::{Alert, Event, KindStat, ProcStat, Sample, SpawnCommand, SpawnParent, SpawnState};
use spectra_daemon::server::{Options, Server, reply};

use super::*;
use crate::api::Interrupt;

fn fired() -> GoTime {
    GoTime::utc("2026-09-27T12:00:00Z".parse().expect("timestamp"))
}

fn alert() -> Alert {
    Alert {
        id: "a1".into(),
        key: "load".into(),
        title: "High load".into(),
        detail: "Busy".into(),
        severity: "warning".into(),
        state: "firing".into(),
        fired_at: fired(),
        ..Alert::default()
    }
}

fn sample() -> Sample {
    Sample {
        at: fired(),
        ncpu: 8,
        load1: 5.0,
        memory_pressure: "warn".into(),
        data_free_gb: 50.0,
        top_cpu: Some(vec![ProcStat { pid: 42, name: "app".into(), cpu_pct: 25.0, rss_mb: 0.0 }]),
        ..Sample::default()
    }
}

/// A daemon serving the canned host-watch answers of Go's `alertTestServer`.
struct TestDaemon {
    paths: Paths,
    server: Server,
    done: std::sync::mpsc::Receiver<Result<(), spectra_daemon::lifecycle::Error>>,
}

fn test_daemon() -> TestDaemon {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = format!("/tmp/spc-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let paths = Paths::in_dir(&dir);
    let server = Server::new(Options { paths: paths.clone(), version: "dev".into(), ..Options::default() });
    let (a, s) = (alert(), sample());
    {
        let (a, s) = (a.clone(), s.clone());
        server.register_blocking("watch.current", move |_| reply(&serde_json::json!({"sample": s, "active_alerts": [a]})));
    }
    {
        let s = s.clone();
        server.register_blocking("watch.samples", move |_| reply(std::slice::from_ref(&s)));
    }
    {
        let a = a.clone();
        server.register_blocking("alerts.list", move |_| reply(std::slice::from_ref(&a)));
    }
    {
        let a = a.clone();
        server.register_blocking("alerts.ack", move |_| reply(&a));
    }
    {
        let (a, s) = (a.clone(), s.clone());
        server.register(
            "alerts.subscribe",
            Arc::new(move |req| {
                let (a, s) = (a.clone(), s.clone());
                Box::pin(async move {
                    let notifier = req.notifier.clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(20));
                        let _ = notifier.notify("alerts.event", &Event::new("fired", a));
                        let _ = notifier.notify("watch.sample", &s);
                    });
                    reply(&BTreeMap::from([("subscribed", true)]))
                })
            }),
        );
    }
    let (done_tx, done) = std::sync::mpsc::channel();
    let running = server.clone();
    std::thread::spawn(move || {
        let _ = done_tx.send(running.run_blocking(std::future::pending()));
    });
    for _ in 0..200 {
        if WatchClient::connect(None, &paths).is_some() {
            return TestDaemon { paths, server, done };
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("server did not start");
}

impl Drop for TestDaemon {
    fn drop(&mut self) {
        self.server.stop();
        let _ = self.done.recv_timeout(Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&self.paths.dir);
    }
}

struct AtPaths(Paths);

impl Source for AtPaths {
    fn connect(&self, _: &Ctx) -> Option<Box<dyn Client>> {
        WatchClient::connect(None, &self.0).map(|c| Box::new(c) as Box<dyn Client>)
    }
}

struct NoDaemon;

impl Source for NoDaemon {
    fn connect(&self, _: &Ctx) -> Option<Box<dyn Client>> {
        None
    }
}

fn ctx_with(src: Arc<dyn Source>, env: &[(&str, &str)]) -> Ctx {
    Ctx {
        alerts: src,
        env: Arc::new(MapEnv::new(env.iter().copied())),
        clock: Arc::new(FakeClock::new("2026-09-27T12:01:00Z".parse::<Timestamp>().expect("timestamp"))),
        ..Ctx::system("dev")
    }
}

fn run_alerts(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let args: Vec<String> = args.iter().map(ToString::to_string).collect();
    let mut full = vec!["alerts".to_string()];
    full.extend(args);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run(&full, ctx, &mut out, &mut err);
    (code, String::from_utf8_lossy(&out).into_owned(), String::from_utf8_lossy(&err).into_owned())
}

// Go: TestPrintAlertsSustainedCPU.
#[test]
fn the_table_shows_a_sustained_alert_with_its_age() {
    let fired = GoTime::utc("2026-09-27T09:00:00Z".parse().expect("timestamp"));
    let a = Alert {
        id: "s1".into(),
        key: "cpu.sustained:diagnosticd:412".into(),
        severity: "warn".into(),
        title: "diagnosticd sustained high CPU".into(),
        state: "firing".into(),
        fired_at: fired,
        detail: "diagnosticd (pid 412) averaged 87% CPU for 3h0m0s since 2026-09-27T09:00:00Z; owner chain: launchd(1) > diagnosticd(412); next: sample 412 10".into(),
        ..Alert::default()
    };
    let mut out = Vec::new();
    print_alerts(&mut out, Some(&[a]), false, "2026-09-27T12:00:00Z".parse().expect("timestamp")).expect("print");
    let text = String::from_utf8(out).expect("utf8");
    for want in
        ["cpu.sustained:diagnosticd:412", "for 3h0m0s", "owner chain: launchd(1) > diagnosticd(412)", "next: sample 412 10", "3h0m0s ago"]
    {
        assert!(text.contains(want), "output lacks {want:?}: {text}");
    }
}

#[test]
fn the_table_is_aligned_like_tabwriter() {
    let a = Alert {
        id: "a1".into(),
        key: "load".into(),
        title: "High load".into(),
        detail: "Busy".into(),
        severity: "warning".into(),
        fired_at: fired(),
        ..Alert::default()
    };
    let mut out = Vec::new();
    print_alerts(&mut out, Some(&[a, Alert::default()]), false, "2026-09-27T12:01:00Z".parse().expect("timestamp")).expect("print");
    assert_eq!(
        String::from_utf8(out).expect("utf8"),
        "SEVERITY  KEY   TITLE      DETAIL  FIRED     ID\nwarning   load  High load  Busy    1m0s ago  a1\n                                   unknown   \n"
    );
}

// Go: TestAlertsModes.
#[test]
fn every_mode_answers_from_a_running_daemon() {
    let d = test_daemon();
    let ctx = ctx_with(Arc::new(AtPaths(d.paths.clone())), &[]);
    for (args, want) in [
        (vec!["--state", "all"], "SEVERITY"),
        (vec!["--json"], "\"id\":\"a1\""),
        (vec!["ack", "a1"], "High load"),
        (vec!["ack", "a1", "--json"], "\"id\":\"a1\""),
        (vec!["health"], "Top processes:"),
        (vec!["health", "--json"], "\"active_alerts\""),
    ] {
        let (code, out, err) = run_alerts(&ctx, &args);
        assert_eq!(code, 0, "{args:?} exit: {err}");
        assert!(out.contains(want), "{args:?} output {out:?} lacks {want:?}");
    }
}

// Go: TestHealthShowsSpawnStateAndParents.
#[test]
fn health_shows_the_spawn_state_and_the_biggest_parents() {
    let spawn = SpawnState {
        procs_total: 912,
        uid: 501,
        procs_uid: 480,
        uid_limit: 10666,
        new_per_sec: 3.0,
        top_parents: vec![SpawnParent { pid: 1234, comm: "go".into(), child_count: 30, argv: "go test ./...".into() }],
        top_commands: vec![SpawnCommand { comm: "go".into(), count: 3 }],
        ..SpawnState::default()
    };
    let s = Sample { at: GoTime::utc("2026-11-23T10:00:00Z".parse().expect("timestamp")), spawn: Some(spawn), ..Sample::default() };
    let alerts = vec![Alert { key: "spawn.rate".into(), state: "firing".into(), ..Alert::default() }];
    let mut out = Vec::new();
    print_health(&mut out, &Health { sample: Some(s.clone()), active_alerts: Some(alerts.clone()) }, false).expect("print");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("Processes: 912 total (uid 501: 480/10666, 4%) \u{b7} spawn 3/s"), "health: {text}");
    assert!(text.contains("parent go (pid 1234): 30 children go test ./..."), "health: {text}");
    let mut out = Vec::new();
    print_health(&mut out, &Health { sample: Some(s), active_alerts: Some(alerts) }, true).expect("print");
    let json = String::from_utf8(out).expect("utf8");
    assert!(json.contains("\"spawn\":{\"at\":") && json.contains("\"top_parents\""), "JSON health: {json}");
}

/// Raises Ctrl-C after two writes, like Go's `cancelWriter` cancelling its context.
struct CancelWriter {
    buf: Arc<Mutex<Vec<u8>>>,
    writes: usize,
    flag: Arc<AtomicBool>,
}

impl Write for CancelWriter {
    fn write(&mut self, p: &[u8]) -> std::io::Result<usize> {
        self.writes += 1;
        self.buf.lock().expect("lock").extend_from_slice(p);
        if self.writes >= 2 {
            self.flag.store(true, Ordering::SeqCst);
        }
        Ok(p.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct Flag(Arc<AtomicBool>);

impl Interrupt for Flag {
    fn catch(&self) {}

    fn raised(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

// Go: TestAlertsWatch.
#[test]
fn watch_streams_events_and_samples_until_interrupted() {
    let d = test_daemon();
    for as_json in [false, true] {
        let flag = Arc::new(AtomicBool::new(false));
        let ctx = Ctx { interrupt: Arc::new(Flag(Arc::clone(&flag))), ..ctx_with(Arc::new(AtPaths(d.paths.clone())), &[]) };
        let buf = Arc::new(Mutex::new(Vec::new()));
        let mut out = CancelWriter { buf: Arc::clone(&buf), writes: 0, flag };
        let mut err = Vec::new();
        let mut args: Vec<String> = ["alerts", "watch", "--samples"].map(String::from).to_vec();
        if as_json {
            args.push("--json".into());
        }
        let code = crate::run(&args, &ctx, &mut out, &mut err);
        let text = String::from_utf8(buf.lock().expect("lock").clone()).expect("utf8");
        assert_eq!(code, 0, "watch exit: {}", String::from_utf8_lossy(&err));
        let token = if as_json { "\"load1\"" } else { "sample" };
        assert!(text.contains("fired") && text.contains(token), "watch output {text:?}");
    }
}

// Go: TestAlertsUnavailable.
#[test]
fn no_daemon_is_an_error_with_the_start_hint() {
    let ctx = ctx_with(Arc::new(NoDaemon), &[]);
    let (code, _, err) = run_alerts(&ctx, &[]);
    assert_eq!((code, err.trim()), (1, DAEMON_NOT_RUNNING));
}

// Go: TestAlertsDaemonDisabled.
#[test]
fn disabled_daemon_access_never_connects() {
    struct Panics;
    impl Source for Panics {
        fn connect(&self, _: &Ctx) -> Option<Box<dyn Client>> {
            panic!("connect called while daemon access is disabled");
        }
    }
    for (name, args, env) in [("flag", vec!["--no-daemon"], vec![]), ("environment", vec![], vec![("SPECTRA_NO_DAEMON", "true")])] {
        let ctx = ctx_with(Arc::new(Panics), &env);
        let (code, _, err) = run_alerts(&ctx, &args);
        assert_eq!((code, err.trim()), (1, DAEMON_ACCESS_DISABLED), "{name}");
    }
}

// Go: TestHealthBeforeFirstSample.
#[test]
fn health_before_the_first_sample_says_so() {
    let mut out = Vec::new();
    print_health(&mut out, &Health::default(), false).expect("print");
    let text = String::from_utf8(out).expect("utf8");
    assert!(
        text.contains("No host sample yet") && text.contains("Retry `spectra alerts health`") && !text.contains("0 cores"),
        "text = {text:?}"
    );
    let mut out = Vec::new();
    print_health(&mut out, &Health::default(), true).expect("print");
    assert!(String::from_utf8(out).expect("utf8").contains("\"sample\":null"));
}

#[test]
fn the_arguments_parse_like_go() {
    let parse = |args: &[&str]| {
        let args: Vec<String> = args.iter().map(ToString::to_string).collect();
        let mut err = Vec::new();
        (parse_options(&args, &mut err), String::from_utf8(err).expect("utf8"))
    };
    let (o, _) = parse(&["--state", "all", "--limit", "5", "--json"]);
    let o = o.expect("list");
    assert!(o.mode == Mode::List && o.state == "all" && o.limit == 5 && o.as_json);
    let (o, _) = parse(&["ack", "a1", "--json"]);
    assert!(o.as_ref().is_some_and(|o| o.mode == Mode::Ack && o.id == "a1" && o.as_json), "{o:?}");
    let (o, _) = parse(&["ack", "--json", "a1"]);
    assert!(o.is_some_and(|o| o.id == "a1"), "the id may follow the flags");
    let usage = format!("{USAGE}\n");
    for bad in [
        vec!["ack"],
        vec!["--state", "bogus"],
        vec!["--limit", "0"],
        vec!["--limit", "2001"],
        vec!["extra"],
        vec!["health", "extra"],
        vec!["ack", "a", "b"],
    ] {
        let (o, err) = parse(&bad);
        assert!(o.is_none() && err.ends_with(&usage), "{bad:?}: {err:?}");
    }
    let (o, err) = parse(&["--nope"]);
    assert!(o.is_none() && err.contains("flag provided but not defined: -nope"), "{err:?}");
    let (o, _) = parse(&["watch", "--samples"]);
    assert!(o.is_some_and(|o| o.mode == Mode::Watch && o.samples));
}

#[test]
fn health_text_sorts_kinds_by_cpu() {
    let s = Sample {
        at: fired(),
        ncpu: 8,
        load1: 1.0,
        load5: 2.0,
        load15: 3.0,
        memory_pressure: "normal".into(),
        swap_used_mb: 12.4,
        mem_free_pct: 41.25,
        data_free_gb: 99.95,
        kinds: Some(BTreeMap::from([
            ("node".into(), KindStat { count: 2, cpu_pct: 12.5, rss_mb: 1.0 }),
            ("go".into(), KindStat { count: 1, cpu_pct: 80.0, rss_mb: 1.0 }),
        ])),
        top_cpu: Some(vec![ProcStat { pid: 7, name: "gopls".into(), cpu_pct: 80.0, rss_mb: 512.4 }]),
        ..Sample::default()
    };
    let mut out = Vec::new();
    print_health(
        &mut out,
        &Health {
            sample: Some(s),
            active_alerts: Some(vec![Alert { severity: "warn".into(), title: "T".into(), detail: "D".into(), ..Alert::default() }]),
        },
        false,
    )
    .expect("print");
    assert_eq!(
        String::from_utf8(out).expect("utf8"),
        "Load: 1.00 / 2.00 / 3.00 across 8 cores\nMemory: normal, swap 12 MiB, free 41.2%\nDisk free: 100.0 GB\nTop kinds by CPU:\n  go 80.0%\n  node 12.5%\nTop processes:\n  gopls (pid 7) 80.0% CPU, 512 MiB RSS\nActive alerts: 1\n  [warn] T: D\n"
    );
}

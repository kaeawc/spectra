//! Cross-wire parity for `daemon.status`: the Go CLI against the Rust daemon, and the Rust
//! client against the Go daemon, over sockets in a short `/tmp/sd-xw-*` directory (macOS's
//! 104-byte `sun_path`).
//!
//! Needs a Go build of spectra: `SPECTRA_GO_BIN=/path/to/spectra-go`; skipped without it. With
//! `SPECTRA_RUST_BIN` (the Rust `spectra` binary) the Rust daemon is `spectra daemon run`;
//! otherwise it is this crate's server in-process. Every daemon started here runs with `HOME`,
//! `TMPDIR` and its socket directory under the temp directory, and a child daemon is killed by
//! its own pid if it does not stop.

#![allow(clippy::disallowed_methods)] // real processes, sockets, files and waits

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use spectra_daemon::Paths;
use spectra_daemon::client::{self, Client};
use spectra_daemon::hostwatch::{Alert, Sample, Sampler, Service, ServiceOptions, register_methods};
use spectra_daemon::protocol::{self, StatusResult};
use spectra_daemon::server::{Options, Server};
use spectra_daemon::watchclient::WatchClient;

fn bin(var: &str) -> Option<PathBuf> {
    std::env::var_os(var).filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// A short temp tree: `home/`, `tmp/` and the daemon directory `d/`.
struct Tree(PathBuf);

impl Tree {
    fn new(tag: &str) -> Tree {
        let root = PathBuf::from(format!("/tmp/sd-xw-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for sub in ["home", "tmp"] {
            std::fs::create_dir_all(root.join(sub)).expect("temp tree");
        }
        Tree(root)
    }

    fn paths(&self) -> Paths {
        let mut p = Paths::in_dir(&self.0.join("d").to_string_lossy());
        p.log = self.0.join("daemon.jsonl").to_string_lossy().into_owned();
        p
    }

    /// Stand-ins for the external tools a daemon would run, first on the tree's `PATH`: `jps` lists
    /// no JVM and `jcmd` and `jstat` fail, so a daemon in this tree never discovers, or attaches
    /// to, a JVM the test did not start; `atos` answers one fixed frame per call, so no binary on
    /// the machine is symbolicated. `sample` and `lsmp` fail the same way, and [`Tree::command`]
    /// points `SPECTRA_SAMPLE_BIN` and `SPECTRA_LSMP_BIN` at them, since whatswrong runs those two
    /// by absolute path unless told otherwise.
    fn stub_external_tools(&self) {
        use std::os::unix::fs::PermissionsExt;
        let bin = self.0.join("bin");
        std::fs::create_dir_all(&bin).expect("stub dir");
        for (tool, body) in [
            ("jps", "exit 0"),
            ("jcmd", "echo 'stub: no JVM' >&2; exit 1"),
            ("jstat", "echo 'stub: no JVM' >&2; exit 1"),
            ("atos", "echo 'stub_symbol (in stub) (stub.c:1)'"),
            ("sample", "echo 'stub: no such process' >&2; exit 1"),
            ("spindump", "echo 'stub: no such process' >&2; exit 1"),
            ("lsmp", "echo 'stub: no such process' >&2; exit 1"),
        ] {
            let path = bin.join(tool);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("stub tool");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("stub mode");
        }
    }

    /// A command with only the temp tree's environment (and `PATH`, led by the stub external tools
    /// when [`Tree::stub_external_tools`] made them).
    fn command(&self, exe: &Path) -> Command {
        let mut c = Command::new(exe);
        let mut path = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).collect::<Vec<_>>();
        c.env_clear();
        let stubs = self.0.join("bin");
        if stubs.is_dir() {
            c.env("SPECTRA_SAMPLE_BIN", stubs.join("sample")).env("SPECTRA_LSMP_BIN", stubs.join("lsmp"));
            path.insert(0, stubs);
        }
        c.env("PATH", std::env::join_paths(path).expect("PATH"))
            .env("HOME", self.0.join("home"))
            .env("TMPDIR", self.0.join("tmp"))
            .env("SPECTRA_DAEMON_DIR", self.0.join("d"))
            .env("SPECTRA_DAEMON_LOG", self.0.join("daemon.jsonl"))
            .env("SPECTRA_WATCH_DB", self.0.join("watch.db"))
            .stdin(Stdio::null());
        c
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A daemon child process; killed by its own pid unless it exited.
struct ChildDaemon(Child);

impl ChildDaemon {
    fn wait_exit(&mut self, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        while Instant::now() < deadline {
            if matches!(self.0.try_wait(), Ok(Some(_))) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }
}

impl Drop for ChildDaemon {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn jsonrpc_params(text: &str) -> Box<serde_json::value::RawValue> {
    serde_json::value::RawValue::from_string(text.to_string()).expect("params")
}

fn wait_for_client(paths: &Paths, within: Duration) -> Client {
    let deadline = Instant::now() + within;
    loop {
        if let Some(c) = Client::discover(paths) {
            return c;
        }
        assert!(Instant::now() < deadline, "no daemon answered on {}", paths.socket);
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The methods `daemon.status` lists: the built-ins only for the in-process server, and
/// what `daemon run` registers (sorted, built-ins included) for the binary.
fn check_methods(methods: &[String], binary: bool) {
    if !binary {
        assert_eq!(methods, ["daemon.profile", "daemon.shutdown", "daemon.status"]);
        return;
    }
    let mut sorted = methods.to_vec();
    sorted.sort();
    assert_eq!(methods, sorted);
    for m in ["daemon.profile", "daemon.shutdown", "daemon.status", "watch.current", "alerts.list"] {
        assert!(methods.iter().any(|x| x == m), "{m} missing from {methods:?}");
    }
}

fn run_go(tree: &Tree, go: &Path, args: &[&str]) -> (i32, String, String) {
    let out = tree.command(go).args(args).output().expect("run the Go build");
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn go_cli_against_the_rust_daemon() {
    let Some(go) = bin("SPECTRA_GO_BIN") else {
        eprintln!("skipped: set SPECTRA_GO_BIN to a Go build of spectra");
        return;
    };
    let tree = Tree::new("r");
    let paths = tree.paths();
    // The Rust daemon: the binary when given, else this crate's server on a thread.
    let (mut child, mut inproc, want_pid) = match bin("SPECTRA_RUST_BIN") {
        Some(rust) => {
            let c =
                tree.command(&rust).args(["daemon", "run"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn rust daemon");
            let pid = i64::from(c.id());
            (Some(ChildDaemon(c)), None, pid)
        }
        None => {
            let server = Server::new(Options { paths: paths.clone(), version: "dev".into(), ..Options::default() });
            let running = server.clone();
            let thread = std::thread::spawn(move || running.run_blocking(std::future::pending()));
            (None, Some((server, thread)), i64::from(std::process::id()))
        }
    };
    drop(wait_for_client(&paths, Duration::from_secs(10)));

    let (code, out, err) = run_go(&tree, &go, &["daemon", "status", "--json"]);
    assert_eq!(code, 0, "Go status: {err}");
    let st: StatusResult = serde_json::from_str(&out).expect("Go printed a status");
    assert_eq!((st.protocol.as_str(), st.pid, st.socket.as_str()), (protocol::PROTOCOL_VERSION, want_pid, paths.socket.as_str()));
    check_methods(&st.methods, child.is_some());
    let (code, out, err) = run_go(&tree, &go, &["daemon", "status"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("daemon running (pid {want_pid}, socket {}, version {})\n", paths.socket, st.version));

    let (code, out, err) = run_go(&tree, &go, &["daemon", "stop"]);
    assert_eq!((code, out.as_str()), (0, "daemon stopping\n"), "Go stop: {err}");
    if let Some(c) = child.as_mut() {
        assert!(c.wait_exit(Duration::from_secs(10)), "the Rust daemon did not stop");
    }
    if let Some((_, thread)) = inproc.take() {
        thread.join().expect("server thread").expect("clean stop");
    }
    assert!(std::fs::symlink_metadata(&paths.socket).is_err(), "socket remains");
    assert!(std::fs::symlink_metadata(&paths.pid).is_err(), "pid file remains");
}

/// The host-watch methods, through the typed client: the Go daemon samples at once.
fn check_host_watch_against_go(c: &Client, paths: &Paths) {
    let watch = WatchClient::connect(None, paths).expect("the typed client connects");
    let deadline = Instant::now() + Duration::from_secs(30);
    let (sample, alerts) = loop {
        let (sample, alerts) = watch.current().expect("watch.current from Go");
        if !sample.at.is_zero() {
            break (sample, alerts);
        }
        assert!(Instant::now() < deadline, "the Go daemon never sampled");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(sample.ncpu > 0 && !sample.memory_pressure.is_empty(), "{sample:?}");
    assert!(alerts.is_some(), "active_alerts is a list, not null");
    // Go's answer re-encodes byte for byte through the Rust types.
    let raw = c.call_raw("watch.current", None, Duration::from_secs(5)).expect("raw").expect("result");
    #[derive(serde::Deserialize, serde::Serialize, Default)]
    struct Current {
        sample: Sample,
        active_alerts: Vec<Alert>,
    }
    let cur: Current = serde_json::from_str(raw.get()).expect("decode");
    assert_eq!(spectra_base::gojson::to_vec(&cur).expect("encode"), raw.get().as_bytes(), "watch.current");
    let raw = c.call_raw("watch.samples", Some(&jsonrpc_params(r#"{"limit":3}"#)), Duration::from_secs(5)).expect("raw").expect("result");
    let rows: Vec<Sample> = serde_json::from_str(raw.get()).expect("decode");
    assert!(!rows.is_empty(), "watch.samples");
    assert_eq!(spectra_base::gojson::to_vec(&rows).expect("encode"), raw.get().as_bytes(), "watch.samples");
    assert!(watch.alerts("all", 10).expect("alerts.list").is_some());
    let err = watch.ack("no-such-alert").expect_err("unknown alert");
    assert_eq!(err.to_string(), "daemon RPC -32602: unknown alert id");
    let err = c
        .call::<_, serde_json::Value>("alerts.list", Some(&serde_json::json!({"state": "bogus"})), Duration::from_secs(5))
        .expect_err("state");
    assert_eq!(err.to_string(), "daemon RPC -32602: state must be firing, resolved, or all");
    let origins = watch.origins(&[]).expect("process.origins");
    assert!(origins.max_records > 0, "{origins:?}");
}

#[test]
fn rust_client_against_the_go_daemon() {
    let Some(go) = bin("SPECTRA_GO_BIN") else {
        eprintln!("skipped: set SPECTRA_GO_BIN to a Go build of spectra");
        return;
    };
    let tree = Tree::new("g");
    let paths = tree.paths();
    let child = tree
        .command(&go)
        .args(["daemon", "run", "--no-notify", "--idle-timeout", "2m"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn the Go daemon");
    let mut child = ChildDaemon(child);
    let pid = i64::from(child.0.id());
    let c = wait_for_client(&paths, Duration::from_secs(20));
    let st = c.status(Duration::from_secs(5)).expect("daemon.status from Go");
    assert_eq!((st.protocol.as_str(), st.pid, st.socket.as_str()), (protocol::PROTOCOL_VERSION, pid, paths.socket.as_str()));
    for m in [protocol::METHOD_PROFILE, protocol::METHOD_SHUTDOWN, protocol::METHOD_STATUS] {
        assert!(st.methods.iter().any(|x| x == m), "{m} missing from {:?}", st.methods);
    }
    client::check_version(&st, "dev").expect("a source-build Go daemon matches a source-build client");
    // The Go daemon's answer re-encodes byte for byte through gojson.
    let raw = c.call_raw(protocol::METHOD_STATUS, None, Duration::from_secs(5)).expect("raw").expect("result");
    let again: StatusResult = serde_json::from_str(raw.get()).expect("decode");
    assert_eq!(spectra_base::gojson::to_vec(&again).expect("encode"), raw.get().as_bytes());
    check_host_watch_against_go(&c, &paths);
    // A method the Go daemon lacks answers method-not-found, through the Rust client.
    let err = c.call::<(), serde_json::Value>("crosswire.missing", None, Duration::from_secs(5)).expect_err("missing");
    assert_eq!(err.to_string(), "daemon RPC -32601: method not found");
    #[derive(serde::Deserialize, Default)]
    struct Ok {
        ok: bool,
    }
    let res: Ok = c.call::<(), _>(protocol::METHOD_SHUTDOWN, None, Duration::from_secs(5)).expect("shutdown");
    assert!(res.ok);
    assert!(child.wait_exit(Duration::from_secs(15)), "the Go daemon did not stop");
}

/// One scripted sample: the data disk is nearly full, so `disk.free` fires on the first tick.
struct FullDisk;

impl Sampler for FullDisk {
    fn collect(&self, _: &spectra_base::proc::CancelToken) -> Result<Sample, String> {
        Ok(Sample {
            at: spectra_base::gojson::GoTime::utc(jiff::Timestamp::now()),
            ncpu: 4,
            load1: 1.0,
            memory_pressure: "normal".into(),
            data_free_gb: 4.0,
            kinds: Some(Default::default()),
            limits: Some(Default::default()),
            ..Sample::default()
        })
    }
}

/// A Rust daemon for the alerts test: the binary when given (real host sampling), else a scripted
/// service in this process.
enum RustDaemon {
    Binary(ChildDaemon),
    InProcess(Server, std::thread::JoinHandle<Result<(), spectra_daemon::lifecycle::Error>>),
}

fn start_rust_daemon(tree: &Tree, paths: &Paths, rust: Option<&Path>) -> RustDaemon {
    if let Some(rust) = rust {
        let c = tree
            .command(rust)
            .args(["daemon", "run", "--no-notify", "--watch-interval", "1s", "--idle-timeout", "2m"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn rust daemon");
        return RustDaemon::Binary(ChildDaemon(c));
    }
    let db = Arc::new(spectra_store::store::Db::open(&tree.0.join("watch.db")).expect("database"));
    let svc = Service::new(ServiceOptions { store: Some(db), collector: Some(Arc::new(FullDisk)), ..ServiceOptions::default() });
    svc.tick(&spectra_base::proc::CancelToken::new()).expect("tick");
    let server = Server::new(Options { paths: paths.clone(), version: "dev".into(), ..Options::default() });
    register_methods(&server, &svc);
    let running = server.clone();
    let thread = std::thread::spawn(move || {
        let _keep = &svc;
        running.run_blocking(std::future::pending())
    });
    RustDaemon::InProcess(server, thread)
}

/// Waits for the daemon's first sample.
fn wait_for_sample(paths: &Paths) {
    let watch = WatchClient::connect(None, paths).expect("connect");
    let deadline = Instant::now() + Duration::from_secs(30);
    while watch.current().expect("watch.current").0.at.is_zero() {
        assert!(Instant::now() < deadline, "the Rust daemon never sampled");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// `spectra alerts` JSON through the Go CLI, and through the Rust one when there is a binary.
fn check_alert_clis(tree: &Tree, go: &Path, rust: Option<&Path>) {
    for args in [&["alerts", "--json", "--state", "all"][..], &["alerts", "health", "--json"]] {
        let (code, out, err) = run_go(tree, go, args);
        assert_eq!(code, 0, "{args:?}: {err}");
        let v: serde_json::Value = serde_json::from_str(&out).expect("Go printed JSON");
        assert!(v.is_array() || v["sample"].is_object(), "{args:?}: {out}");
        let Some(rust) = rust else { continue };
        let o = tree.command(rust).args(args).output().expect("run the Rust CLI");
        assert_eq!(o.status.code(), Some(0), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
        // Health changes between two reads of a live host; the list is the same bytes.
        if args[1] != "health" {
            assert_eq!(String::from_utf8_lossy(&o.stdout), out, "{args:?}");
        }
    }
    let (code, out, err) = run_go(tree, go, &["alerts", "ack", "no-such-alert"]);
    assert_eq!(code, 1, "{out}");
    assert_eq!(err.trim(), "daemon RPC -32602: unknown alert id");
    let (code, out, err) = run_go(tree, go, &["alerts", "health"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Load:") && out.contains("Top processes:"), "{out}");
}

/// Lists, then acknowledges, the scripted alert through the Go CLI.
fn check_go_ack(tree: &Tree, go: &Path) {
    let (code, out, _) = run_go(tree, go, &["alerts"]);
    assert_eq!(code, 0);
    assert!(out.contains("disk.free") && out.contains("Data disk nearly full"), "{out}");
    let id = out.lines().nth(1).and_then(|l| l.split_whitespace().last()).expect("an alert id").to_string();
    let (code, out, err) = run_go(tree, go, &["alerts", "ack", &id]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Data disk nearly full"), "{out}");
}

/// The Go and Rust CLIs print the same bytes for the same daemon.
#[test]
fn go_and_rust_alerts_against_the_rust_daemon() {
    let Some(go) = bin("SPECTRA_GO_BIN") else {
        eprintln!("skipped: set SPECTRA_GO_BIN to a Go build of spectra");
        return;
    };
    let tree = Tree::new("a");
    let paths = tree.paths();
    let rust = bin("SPECTRA_RUST_BIN");
    let mut daemon = start_rust_daemon(&tree, &paths, rust.as_deref());
    drop(wait_for_client(&paths, Duration::from_secs(20)));
    wait_for_sample(&paths);
    check_alert_clis(&tree, &go, rust.as_deref());
    if matches!(daemon, RustDaemon::InProcess(..)) {
        check_go_ack(&tree, &go);
    }
    match &mut daemon {
        RustDaemon::InProcess(server, _) => server.stop(),
        RustDaemon::Binary(c) => {
            let (code, _, err) = run_go(&tree, &go, &["daemon", "stop"]);
            assert_eq!(code, 0, "Go stop: {err}");
            assert!(c.wait_exit(Duration::from_secs(15)), "the Rust daemon did not stop");
        }
    }
    if let RustDaemon::InProcess(_, thread) = daemon {
        thread.join().expect("server thread").expect("clean stop");
    }
}

/// The structured data an RPC error carries, if any.
fn rpc_data(e: &spectra_daemon::client::CallError) -> Option<String> {
    match e {
        spectra_daemon::client::CallError::Rpc(e) => e.data.as_ref().map(|d| d.get().to_string()),
        _ => None,
    }
}

/// Both daemons answered with something: more than `{}` or `[]`, except for `snapshot.list`, which
/// an empty temp store answers as `[]`.
fn assert_answered(method: &str, go: &[u8], rust: &[u8]) {
    let least = if method == "snapshot.list" { 2 } else { 3 };
    assert!(go.len() >= least && rust.len() >= least, "{method}: Go {} bytes, Rust {} bytes", go.len(), rust.len());
}

/// What a daemon's answer to `method` looks like: the JSON structure, with no values.
fn answer(c: &Client, method: &str, params: &str) -> Vec<u8> {
    let params = jsonrpc_params(params);
    let raw = c
        .call_raw(method, Some(&params), Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{method}: {e}"))
        .unwrap_or_else(|| panic!("{method}: no result"));
    raw.get().as_bytes().to_vec()
}

/// A real daemon of each build answers the host-facts and process methods with the same JSON
/// structure. The
/// values are this machine's, read at different moments, so only keys and types are compared.
#[test]
fn the_host_facts_methods_have_the_go_daemons_shape() {
    let (Some(go), Some(rust)) = (bin("SPECTRA_GO_BIN"), bin("SPECTRA_RUST_BIN")) else {
        eprintln!("skipped: set SPECTRA_GO_BIN and SPECTRA_RUST_BIN to the two builds of spectra");
        return;
    };
    let (go_tree, rust_tree) = (Tree::new("hg"), Tree::new("hr"));
    go_tree.stub_external_tools();
    rust_tree.stub_external_tools();
    let spawn = |tree: &Tree, exe: &Path| {
        ChildDaemon(
            tree.command(exe)
                .args(["daemon", "run", "--no-notify", "--idle-timeout", "5m"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn a daemon"),
        )
    };
    let (mut go_daemon, mut rust_daemon) = (spawn(&go_tree, &go), spawn(&rust_tree, &rust));
    let go_client = wait_for_client(&go_tree.paths(), Duration::from_secs(20));
    let rust_client = wait_for_client(&rust_tree.paths(), Duration::from_secs(20));
    // A sleeping child of this test is the pid every call asks about: it exists for both daemons,
    // has no children of its own whose flags could change between the two calls, and no call
    // reaches for pid 1, whose lineage and owner depend on how the host was booted.
    let sleeper = ChildDaemon(Command::new("sleep").arg("300").stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn sleep"));
    let me = sleeper.0.id();
    let calls: Vec<(&str, String)> = vec![
        ("memory.current", r#"{"refresh":true}"#.to_string()),
        ("thermal.current", r#"{"refresh":true}"#.to_string()),
        ("power.current", r#"{"refresh":true}"#.to_string()),
        ("network.current", r#"{"refresh":true}"#.to_string()),
        ("toolchain.current", "{}".to_string()),
        ("timeline.report", "{}".to_string()),
        ("timeline.report", r#"{"since_ms":7200000}"#.to_string()),
        ("snapshot.list", "{}".to_string()),
        ("snapshot.list", r#"{"kind":"baseline"}"#.to_string()),
        ("lineage.report", format!(r#"{{"pid":{me}}}"#)),
        ("owner.report", format!(r#"{{"target":"{me}"}}"#)),
        ("owner.report", format!(r#"{{"under":true,"dirs":["/tmp"],"exclude_pid":{me}}}"#)),
        ("process.list", r#"{"refresh":true}"#.to_string()),
        ("process.list", r#"{"refresh":true,"classify":true}"#.to_string()),
        (
            "load.report",
            r#"{"top":5,"roots":["/tmp"],"max_load_per_cpu":1.5,"min_free_gb":8,"backoff_free_gb":4,"sample_ms":0,"boot_window_ms":60000}"#
                .to_string(),
        ),
        (
            "idle.report",
            format!(r#"{{"roots":["/tmp"],"min_age_ms":600000,"max_cpu":1,"window_ms":200,"timeout_ms":20000,"exclude_pid":{me}}}"#),
        ),
        // On macOS this may run `sample` and `lsmp` on a busy XPC service; the stubs stand in.
        ("whatswrong.current", r#"{"refresh":true}"#.to_string()),
    ];
    let mut differ = Vec::new();
    for (method, params) in calls {
        let (g, r) = (answer(&go_client, method, &params), answer(&rust_client, method, &params));
        assert_answered(method, &g, &r);
        if method == "process.list" {
            assert_classify_warnings_read_like_go(&[("Go", &g), ("Rust", &r)]);
        }
        let ignore = live_only_paths(method);
        let report = spectra_contract::shape::compare_json(&g, &r, &ignore).unwrap_or_else(|e| panic!("{method}: {e}"));
        if !report.differences.is_empty() {
            differ.push(format!("{method}: {:?}", report.differences));
        }
    }
    // The error texts of a rejected call are Go's, from either daemon.
    for (method, params) in [
        ("load.report", r#"{"top":0}"#),
        ("idle.report", r#"{"roots":["rel"]}"#),
        ("memory.current", r#""bad""#),
        ("lineage.report", r#"{"pid":0}"#),
        ("lineage.report", r#"{"pid":99999999}"#),
        ("owner.report", r#"{"target":"docs/x"}"#),
        ("owner.report", r#"{"under":true,"dirs":["x"]}"#),
        ("logs.query", r#"{"grep":"a**"}"#),
        ("logs.query", r#"{"last_ms":-1}"#),
        ("services.list", r#"{"domain":"gui"}"#),
        ("profile.start", r#"{"kind":"hang"}"#),
        ("profile.start", r#"{"kind":"sample","pid":"1"}"#),
        ("profile.start", r#"{"kind":"flamegraph","pid":1,"out":"g.svg"}"#),
        ("profile.start", r#"{"kind":"spindump","pid":1,"input":"/r.txt"}"#),
        ("profile.status", r#"{"id":"nope"}"#),
        ("profile.result", r#"{"id":"nope"}"#),
        ("profile.cancel", r#"{"id":"nope"}"#),
    ] {
        let p = jsonrpc_params(params);
        let go_err = go_client.call_raw(method, Some(&p), Duration::from_secs(5)).expect_err("rejected").to_string();
        let rust_err = rust_client.call_raw(method, Some(&p), Duration::from_secs(5)).expect_err("rejected").to_string();
        if go_err != rust_err {
            differ.push(format!("{method} {params}: Go {go_err:?}, Rust {rust_err:?}"));
        }
    }
    // The JVM methods, against stub external tools: `jps` lists no JVM and `jcmd` fails, so nothing here
    // reads a JVM the test did not start. Both answer, or both fail the same way.
    for (method, params) in [
        ("jvm.list", "{}"),
        ("jvm.gc_stats", r#"{"pid":99999999}"#),
        ("jvm.vm_memory", r#"{"pid":99999999}"#),
        ("jvm.nmt", r#"{"pid":99999999}"#),
        ("jvm.heap_histogram", r#"{"pid":99999999}"#),
        ("jvm.thread_dump", r#"{"pid":99999999}"#),
        ("jvm.explain", r#"{"pid":99999999}"#),
        ("jvm.findings", r#"{"pid":99999999}"#),
        ("snapshot.list", r#"{"kind":"weird"}"#),
        ("profile.list", "{}"),
        ("profile.start", r#"{"kind":"sample","pid":99999999}"#),
        ("timeline.report", r#"{"since_ms":-1}"#),
        ("timeline.report", r#"{"since_ms":"1"}"#),
        ("snapshot.diff", "{}"),
        ("snapshot.diff", r#"{"a":"x"}"#),
        ("snapshot.diff", r#"{"since_ms":-5}"#),
        ("snapshot.diff", r#"{"since_ms":1000,"a":"x"}"#),
        ("snapshot.diff", r#"{"a":"nope","b":"nope"}"#),
        ("snapshot.diff", r#"{"baseline":true}"#),
        ("snapshot.diff", r#"{"since_ms":1000}"#),
        ("crash.list", r#"{"dir":"/tmp/spectra-xw-no-such-dir"}"#),
        ("crash.signatures", r#"{"dir":"/tmp/spectra-xw-no-such-dir"}"#),
        ("crash.oom", r#"{"dir":"/tmp/spectra-xw-no-such-dir"}"#),
        ("crash.list", "{}"),
        ("crash.inspect", r#"{"path":"/tmp/spectra-xw-no-such-report.ips"}"#),
        ("symbolicate.addresses", r#"{"binary":"/bin/true","load_address":"0x1000","addresses":["0x1010"]}"#),
    ] {
        let p = jsonrpc_params(params);
        let go_out = go_client.call_raw(method, Some(&p), Duration::from_secs(60));
        let rust_out = rust_client.call_raw(method, Some(&p), Duration::from_secs(60));
        match (go_out, rust_out) {
            (Ok(Some(g)), Ok(Some(r))) => {
                if method == "jvm.list" {
                    assert_eq!((g.get(), r.get()), ("[]", "[]"), "the stub jps lists no JVM");
                }
                let report =
                    spectra_contract::shape::compare_json(g.get().as_bytes(), r.get().as_bytes(), &live_only_paths(method)).expect("JSON");
                if !report.differences.is_empty() {
                    differ.push(format!("{method}: {:?}", report.differences));
                }
            }
            (Ok(None), Ok(None)) => {}
            (Err(g), Err(r)) if g.to_string() == r.to_string() && rpc_data(&g) == rpc_data(&r) => {}
            (g, r) => differ.push(format!("{method}: Go {g:?}, Rust {r:?}")),
        }
    }
    let _ = go_client.call::<(), serde_json::Value>(protocol::METHOD_SHUTDOWN, None, Duration::from_secs(5));
    let _ = rust_client.call::<(), serde_json::Value>(protocol::METHOD_SHUTDOWN, None, Duration::from_secs(5));
    assert!(go_daemon.wait_exit(Duration::from_secs(15)) && rust_daemon.wait_exit(Duration::from_secs(15)), "a daemon did not stop");
    assert!(differ.is_empty(), "the Rust daemon differs from the Go one:\n{}", differ.join("\n"));
}

/// A `process.list` warning, when a daemon sets one, reads as Go's does.
fn assert_classify_warnings_read_like_go(bodies: &[(&str, &[u8])]) {
    for (build, body) in bodies {
        let value = serde_json::from_slice::<serde_json::Value>(body).ok();
        if let Some(w) = value.as_ref().and_then(|v| v.get("warning")).and_then(|w| w.as_str()) {
            assert!(
                w.starts_with("classify: ") && w.ends_with(" (remaining processes left unknown)"),
                "process.list: the {build} daemon's warning is {w:?}"
            );
        }
    }
}

/// The paths of a method's reply that depend on the live machine, so two daemons asked a moment
/// apart can differ in whether they are there. They are the paths the CLI shape-diff steps in
/// `.github/workflows/rust.yml` already skip for the same report (owner decision 2026-11-28).
fn live_only_paths(method: &str) -> Vec<String> {
    let paths: &[&str] = match method {
        // Which processes moved bytes during the sample.
        "network.current" => &["$.process_throughput"],
        // Power assertions (omitempty) come and go between two live runs.
        "power.current" => &["$.assertions"],
        // What leads the load, and a row's working directory, depend on the live machine; the CLI
        // shape-diff skips `.cause.runner` for the same reason. A ci-runner cause sets runner and
        // repo together, and the root and worktree follow whichever process leads at that moment;
        // `spotlight` is filled only while indexing is the cause (Go's report.go).
        "load.report" => {
            &["$.cause.runner", "$.cause.repo", "$.cause.root", "$.cause.worktree", "$.top_cpu[].cwd", "$.top_rss[].cwd", "$.spotlight"]
        }
        // Both daemons set `warning` on the same condition (the classifier errors or outlasts its
        // timeout), and on a loaded runner either may: its presence is the machine's.
        "process.list" => &["$.warning"],
        // Which causes fire (`null` when none), the process families, and which process leads
        // CPU and RSS (each with its own omitempty fields) are the machine's at that moment. Both
        // daemons read their own host watch (#897), but which alerts it holds depends on what each
        // watch sampled and since when (a sustained alert needs several ticks), so the alerts and
        // the causes they merge into stay live. The trend is there once a watch has sampled, which
        // both do as they start.
        "whatswrong.current" => &["$.causes", "$.families", "$.daemon_alerts", "$.signals.top_cpu", "$.signals.top_rss"],
        // A holder's executable and chain depend on which processes were seen.
        "owner.report" => &["$.holders[].executable", "$.holders[].chain"],
        // What an idle holder waits on and its descendants depend on which processes were seen.
        // `incomplete` and its hint are set when another user's processes could not be read.
        "idle.report" => &["$.result.holders[].wait", "$.result.holders[].descendants", "$.incomplete", "$.hint"],
        _ => &[],
    };
    paths.iter().map(|p| (*p).to_string()).collect()
}

/// The Go CLI's `load` and `idle` ask a Rust daemon first, and take its answers (and its
/// rejections, which the CLI reports before it measures locally).
#[test]
fn the_go_load_and_idle_commands_use_the_rust_daemon() {
    let (Some(go), Some(rust)) = (bin("SPECTRA_GO_BIN"), bin("SPECTRA_RUST_BIN")) else {
        eprintln!("skipped: set SPECTRA_GO_BIN and SPECTRA_RUST_BIN to the two builds of spectra");
        return;
    };
    let tree = Tree::new("hl");
    let mut daemon = ChildDaemon(
        tree.command(&rust)
            .args(["daemon", "run", "--no-notify", "--idle-timeout", "5m"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn the Rust daemon"),
    );
    let client = wait_for_client(&tree.paths(), Duration::from_secs(20));
    let (code, out, err) = run_go(&tree, &go, &["load", "--json", "--root", "/tmp", "--sample", "0"]);
    assert!(matches!(code, 0 | 3 | 4), "load exited {code}: {err}");
    assert!(!err.contains("measuring locally"), "the daemon refused: {err}");
    let report: serde_json::Value = serde_json::from_str(&out).expect("load JSON");
    assert!(report["verdict"].is_string() && report["cpus"].is_number(), "{out}");
    // A call the daemon rejects shows through: the CLI says so before it measures itself.
    let (_, _, err) = run_go(&tree, &go, &["idle", "--root", "/tmp", "--window", "100ms", "--timeout", "10m", "--json"]);
    assert!(
        err.contains("spectra idle: daemon: daemon RPC -32602: timeout must be at most 5m0s; measuring locally"),
        "the daemon did not answer: {err}"
    );
    let (code, out, err) = run_go(&tree, &go, &["idle", "--root", "/tmp", "--window", "100ms", "--timeout", "20s", "--json"]);
    assert!(matches!(code, 0 | 3), "idle exited {code}: {err}");
    assert!(!err.contains("measuring locally"), "{err}");
    let report: serde_json::Value = serde_json::from_str(&out).expect("idle JSON");
    assert!(report["result"].is_object(), "{out}");
    let _ = client.call::<(), serde_json::Value>(protocol::METHOD_SHUTDOWN, None, Duration::from_secs(5));
    assert!(daemon.wait_exit(Duration::from_secs(15)), "the Rust daemon did not stop");
}

/// The Rust CLI's `load` and `idle` ask a Go daemon first, as the Go CLI does.
#[test]
fn the_rust_load_and_idle_commands_use_the_go_daemon() {
    let (Some(go), Some(rust)) = (bin("SPECTRA_GO_BIN"), bin("SPECTRA_RUST_BIN")) else {
        eprintln!("skipped: set SPECTRA_GO_BIN and SPECTRA_RUST_BIN to the two builds of spectra");
        return;
    };
    let tree = Tree::new("hm");
    let mut daemon = ChildDaemon(
        tree.command(&go)
            .args(["daemon", "run", "--no-notify", "--idle-timeout", "5m"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn the Go daemon"),
    );
    let client = wait_for_client(&tree.paths(), Duration::from_secs(20));
    let run_rust = |args: &[&str]| {
        let o = tree.command(&rust).args(args).output().expect("run the Rust CLI");
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
    };
    let (code, out, err) = run_rust(&["load", "--json", "--root", "/tmp", "--sample", "0"]);
    assert!(matches!(code, 0 | 3 | 4), "load exited {code}: {err}");
    assert!(!err.contains("measuring locally"), "the daemon refused: {err}");
    let report: serde_json::Value = serde_json::from_str(&out).expect("load JSON");
    assert!(report["verdict"].is_string() && report["cpus"].is_number(), "{out}");
    let (_, _, err) = run_rust(&["idle", "--root", "/tmp", "--window", "100ms", "--timeout", "10m", "--json"]);
    assert!(
        err.contains("spectra idle: daemon: daemon RPC -32602: timeout must be at most 5m0s; measuring locally"),
        "the Go daemon did not answer: {err}"
    );
    let (code, out, err) = run_rust(&["idle", "--root", "/tmp", "--window", "100ms", "--timeout", "20s", "--json"]);
    assert!(matches!(code, 0 | 3), "idle exited {code}: {err}");
    assert!(!err.contains("measuring locally"), "{err}");
    let report: serde_json::Value = serde_json::from_str(&out).expect("idle JSON");
    assert!(report["result"].is_object(), "{out}");
    let _ = client.call::<(), serde_json::Value>(protocol::METHOD_SHUTDOWN, None, Duration::from_secs(5));
    assert!(daemon.wait_exit(Duration::from_secs(15)), "the Go daemon did not stop");
}

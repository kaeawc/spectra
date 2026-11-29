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

    /// A command with only the temp tree's environment (and `PATH`).
    fn command(&self, exe: &Path) -> Command {
        let mut c = Command::new(exe);
        c.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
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

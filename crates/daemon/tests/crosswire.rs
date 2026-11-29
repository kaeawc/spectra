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
use std::time::{Duration, Instant};

use spectra_daemon::Paths;
use spectra_daemon::client::{self, Client};
use spectra_daemon::protocol::{self, StatusResult};
use spectra_daemon::server::{Options, Server};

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
    assert_eq!(st.methods, ["daemon.profile", "daemon.shutdown", "daemon.status"]);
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

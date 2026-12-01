//! Short temporary directories for test sockets: `$TMPDIR` on macOS is too long for a 104-byte
//! `sun_path`, so tests use `/tmp/sd-XXXXXX`, removed on drop.

#![allow(clippy::disallowed_methods)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub struct ShortDir(PathBuf);

impl ShortDir {
    pub fn new() -> ShortDir {
        static N: AtomicU64 = AtomicU64::new(0);
        loop {
            let n = N.fetch_add(1, Ordering::SeqCst);
            let p = PathBuf::from(format!("/tmp/sd-{}-{n}", std::process::id()));
            if std::fs::create_dir(&p).is_ok() {
                return ShortDir(p);
            }
        }
    }

    pub fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    pub fn str(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for ShortDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Polls `cond` until it holds or `within` passes.
pub fn wait_until(within: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    cond()
}

/// A daemon server running on its own thread, stopped when dropped.
pub struct RunningServer {
    pub paths: crate::paths::Paths,
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
    done: std::sync::mpsc::Receiver<Result<(), crate::lifecycle::Error>>,
    _dir: ShortDir,
}

impl RunningServer {
    /// Starts `server` (built with [`RunningServer::options`]) and waits for its socket.
    pub fn start(dir: ShortDir, server: &crate::server::Server) -> RunningServer {
        let paths = crate::paths::Paths::in_dir(&dir.str());
        let (cancel, rx) = tokio::sync::oneshot::channel::<()>();
        let (done_tx, done) = std::sync::mpsc::channel();
        let s = server.clone();
        std::thread::spawn(move || {
            let _ = done_tx.send(s.run_blocking(async {
                let _ = rx.await;
            }));
        });
        assert!(wait_until(Duration::from_secs(5), || std::fs::symlink_metadata(&paths.socket).is_ok()), "server did not start");
        RunningServer { paths, cancel: Some(cancel), done, _dir: dir }
    }

    pub fn options(dir: &ShortDir) -> crate::server::Options {
        crate::server::Options {
            paths: crate::paths::Paths::in_dir(&dir.str()),
            version: "dev".into(),
            ..crate::server::Options::default()
        }
    }

    pub fn client(&self) -> crate::client::Client {
        crate::client::Client::dial(&self.paths.socket).expect("dial the test daemon")
    }

    /// Stops the server and returns how `run` ended.
    pub fn stop(&mut self) -> Result<(), crate::lifecycle::Error> {
        if let Some(c) = self.cancel.take() {
            let _ = c.send(());
        }
        self.done.recv_timeout(Duration::from_secs(5)).expect("server did not stop in time")
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        if let Some(c) = self.cancel.take() {
            let _ = c.send(());
        }
    }
}

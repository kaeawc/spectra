//! The daemon's single-instance lock, stale-file cleanup and detached startup (Go's
//! `internal/daemon/lock.go` and `internal/daemonclient/spawn.go`).
//!
//! The lock is an exclusive `flock` on `daemon.lock`, the same lock Go's daemon takes, so a Rust
//! and a Go daemon for one user exclude each other. These are real OS objects (a lock held by a
//! live process, a listening socket), so this module touches the filesystem directly rather than
//! through `spectra_base::fs::Fs`.

#![allow(clippy::disallowed_methods)]

use std::fmt;
use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use spectra_base::clock::{Clock, Sleeper};
use spectra_host::goerr;

use crate::client::Client;
use crate::paths::Paths;

/// A lifecycle failure; the text is Go's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Another daemon holds the lock or answers on the socket (Go's `ErrAlreadyRunning`, with
    /// whatever Go wraps around it).
    AlreadyRunning(String),
    Other(String),
}

impl Error {
    pub fn is_already_running(&self) -> bool {
        matches!(self, Error::AlreadyRunning(_))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::AlreadyRunning(s) | Error::Other(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for Error {}

/// Go's `ErrAlreadyRunning` text.
pub const ALREADY_RUNNING: &str = "daemon: already running";

/// `EWOULDBLOCK`, what `flock` reports for a held lock.
const EWOULDBLOCK: i32 = if cfg!(target_os = "linux") { 11 } else { 35 };

/// Its `syscall.Errno` text, as Go wraps it.
fn would_block_text() -> String {
    goerr::errno_text(&io::Error::from_raw_os_error(EWOULDBLOCK))
}

fn open_lock(path: &str) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(path)
}

/// Whether a daemon holds `paths.lock`, and its pid when its pid file is readable (Go's
/// `Probe`). With the lock free it is taken briefly to remove a stale socket and pid file; a
/// socket that still answers is [`Error::AlreadyRunning`]. A missing directory means no daemon.
pub fn probe(paths: &Paths) -> Result<(bool, i64), Error> {
    let f = match open_lock(&paths.lock) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((false, 0)),
        Err(e) => return Err(Error::Other(format!("daemon: open lock: {}", goerr::path_error("open", &paths.lock, &e)))),
    };
    match f.try_lock() {
        Ok(()) => {
            let res = cleanup_unlocked(paths);
            let _ = f.unlock();
            res.map(|()| (false, 0))
        }
        Err(TryLockError::WouldBlock) => match read_locked_pid(&paths.pid) {
            Ok(pid) => Ok((true, pid)),
            Err(e) if e == PID_MISSING => Ok((true, 0)),
            Err(e) => Err(Error::Other(e)),
        },
        Err(TryLockError::Error(e)) => Err(Error::Other(format!("daemon: probe lock: {}", goerr::errno_text(&e)))),
    }
}

const PID_MISSING: &str = "pid file missing";

fn read_locked_pid(path: &str) -> Result<i64, String> {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(PID_MISSING.into()),
        Err(e) => return Err(format!("daemon: read locked pid: {}", goerr::path_error("open", path, &e))),
    };
    match String::from_utf8_lossy(&data).trim().parse::<i64>() {
        Ok(pid) if pid > 0 => Ok(pid),
        _ => Err("daemon: invalid locked pid file".into()),
    }
}

/// Removes the socket (unless a daemon still answers on it) and the pid file of a daemon that
/// no longer holds the lock (Go's `cleanupUnlocked`).
fn cleanup_unlocked(paths: &Paths) -> Result<(), Error> {
    match std::fs::symlink_metadata(&paths.socket) {
        Ok(m) if m.file_type().is_socket() => {
            if answers(&paths.socket) {
                return Err(Error::AlreadyRunning(ALREADY_RUNNING.into()));
            }
            remove_if_present(&paths.socket).map_err(|e| Error::Other(format!("daemon: remove stale socket: {e}")))?;
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(Error::Other(format!("daemon: inspect stale socket: {}", goerr::path_error("lstat", &paths.socket, &e))));
        }
    }
    remove_if_present(&paths.pid).map_err(|e| Error::Other(format!("daemon: remove stale pid: {e}")))
}

/// Whether something accepts connections on `socket` (Go dials with a 200ms timeout; a Unix
/// `connect` succeeds or fails at once, so none is needed here).
pub(crate) fn answers(socket: &str) -> bool {
    UnixStream::connect(socket).is_ok()
}

fn remove_if_present(path: &str) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(goerr::path_error("remove", path, &e)),
    }
}

/// The held single-instance lock; dropping it releases the lock.
#[derive(Debug)]
pub struct Lock(File);

/// Takes `lock` without waiting (Go's `acquireLock`). A held lock is
/// [`Error::AlreadyRunning`], naming the holder's pid when `pid_path` has it.
pub fn acquire_lock(lock: &str, pid_path: &str) -> Result<Lock, Error> {
    let f = open_lock(lock).map_err(|e| Error::Other(format!("daemon: open lock: {}", goerr::path_error("open", lock, &e))))?;
    match f.try_lock() {
        Ok(()) => Ok(Lock(f)),
        Err(e) => {
            let why = match e {
                TryLockError::WouldBlock => would_block_text(),
                TryLockError::Error(e) => goerr::errno_text(&e),
            };
            let pid = std::fs::read(pid_path).ok().and_then(|d| String::from_utf8_lossy(&d).trim().parse::<i64>().ok());
            Err(Error::AlreadyRunning(match pid {
                Some(pid) => format!("{ALREADY_RUNNING} (pid {pid}): {why}"),
                None => format!("{ALREADY_RUNNING}: {why}"),
            }))
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// How [`ensure_running`] starts a daemon (Go's `SpawnOptions`).
#[derive(Clone, Debug, Default)]
pub struct SpawnOptions {
    pub exe: String,
    pub args: Vec<String>,
    /// How long to wait for the socket; zero means five seconds.
    pub wait: Duration,
    /// Where the child's stdout and stderr go (appended).
    pub log_path: String,
}

/// Go's `os.MkdirAll` with its error text.
pub fn mkdir_all(path: &str, mode: u32) -> Result<(), String> {
    std::fs::DirBuilder::new().recursive(true).mode(mode).create(path).map_err(|e| goerr::path_error("mkdir", path, &e))
}

/// A connected client to the daemon at `paths`, starting `opts.exe opts.args` detached (a new
/// session, stdin closed, output appended to `opts.log_path`) when none answers, then polling
/// every 25ms until it does or `opts.wait` passes (Go's `EnsureRunning`). `Err` is Go's text.
pub fn ensure_running(paths: &Paths, opts: &SpawnOptions, clock: &dyn Clock, sleeper: &dyn Sleeper) -> Result<Client, String> {
    ensure_running_with(paths, opts.wait, &mut || spawn_detached(opts), clock, sleeper)
}

/// [`ensure_running`] with the start of the daemon as `spawn`, which the lifecycle traces replace
/// with a server on a thread.
pub(crate) fn ensure_running_with(
    paths: &Paths,
    wait: Duration,
    spawn: &mut dyn FnMut() -> Result<(), String>,
    clock: &dyn Clock,
    sleeper: &dyn Sleeper,
) -> Result<Client, String> {
    if let Some(c) = Client::discover(paths) {
        return Ok(c);
    }
    let wait = if wait.is_zero() { Duration::from_secs(5) } else { wait };
    spawn()?;
    let deadline = clock.now() + jiff::SignedDuration::try_from(wait).unwrap_or(jiff::SignedDuration::MAX);
    loop {
        if let Some(c) = Client::discover(paths) {
            return Ok(c);
        }
        if clock.now() >= deadline {
            return Err(format!("daemon spawn: timed out waiting for {}", paths.socket));
        }
        sleeper.sleep(Duration::from_millis(25));
    }
}

fn spawn_detached(opts: &SpawnOptions) -> Result<(), String> {
    if opts.exe.is_empty() {
        return Err("daemon spawn: empty executable".into());
    }
    let log_dir = spectra_host::pressure::gopath::dir(&opts.log_path);
    mkdir_all(&log_dir, 0o700).map_err(|e| format!("daemon spawn log directory: {e}"))?;
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&opts.log_path)
        .map_err(|e| format!("daemon spawn log: {}", goerr::path_error("open", &opts.log_path, &e)))?;
    let err_log = log.try_clone().map_err(|e| format!("daemon spawn log: {}", goerr::errno_text(&e)))?;
    let mut cmd = std::process::Command::new(&opts.exe);
    cmd.args(&opts.args).stdin(std::process::Stdio::null()).stdout(log).stderr(err_log);
    spectra_sys::peercred::new_session_on_spawn(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| format!("daemon spawn: fork/exec {}: {}", opts.exe, goerr::errno_text(&e)))?;
    // Reap the child whenever it exits, as Go's `go cmd.Wait()` does.
    std::thread::spawn(move || child.wait());
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod trace_tests;

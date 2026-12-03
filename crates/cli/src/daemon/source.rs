//! What `spectra daemon` touches outside the process (Go's `daemonDeps`): the executable, the
//! service files, the pid file and log, signals, the lock probe and the running daemon.
//! `launchctl` and `systemctl` run through `ctx.runner`. [`HostDaemon`] is the real host;
//! [`FixedDaemon`] is a recorded one whose "running daemon" is a client over a socket pair
//! answered with canned replies, with every change logged instead of made.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde_json::value::RawValue;
use spectra_base::fs::Fs;
use spectra_daemon::lifecycle::{self, SpawnOptions};
use spectra_daemon::{Client, Paths};
use spectra_host::goerr;
use spectra_macos::mutlog::{Log, Mutation, mode_text};

/// The two signals `spectra daemon stop` sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    /// Signal 0: does the process exist?
    Check,
    /// SIGTERM.
    Term,
}

impl Signal {
    /// Go's `os.Signal.String()`.
    pub fn as_str(self) -> &'static str {
        match self {
            Signal::Check => "signal 0",
            Signal::Term => "terminated",
        }
    }
}

/// A failed signal: Go's error text, and whether it is `ESRCH`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalError {
    pub text: String,
    pub no_such_process: bool,
}

/// A failed read: Go's error text, and whether the file does not exist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadError {
    pub text: String,
    pub not_found: bool,
}

/// What a pid runs: its executable path and argv, as `spectra daemon stop` reads them before
/// signalling a pid file's pid (#1012: a daemon in its own pid namespace writes a pid that means
/// another process on the host).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub exe: String,
    pub argv: Vec<String>,
}

impl ProcessIdentity {
    /// A spectra daemon: the executable's name starts with `spectra` and the arguments hold
    /// `daemon run` (every launch path: detached start, launchd, systemd), so a short-lived
    /// `spectra daemon status` that reused the pid does not pass.
    pub fn is_spectra_daemon(&self) -> bool {
        let name = self.exe.rsplit('/').next().unwrap_or_default();
        name.starts_with("spectra") && self.argv.windows(2).any(|w| w[0] == "daemon" && w[1] == "run")
    }
}

/// `pid`'s identity from `/proc/<pid>/exe` and the NUL-separated `/proc/<pid>/cmdline` (Linux).
pub fn linux_identity(fs: &dyn Fs, pid: i64) -> Result<ProcessIdentity, String> {
    if pid <= 0 {
        return Err(format!("invalid pid {pid}"));
    }
    let cmdline_path = format!("/proc/{pid}/cmdline");
    let cmdline = fs.read(Path::new(&cmdline_path)).map_err(|e| goerr::path_error("open", &cmdline_path, &e))?;
    let exe_path = format!("/proc/{pid}/exe");
    let exe = fs.read_link(Path::new(&exe_path)).map_err(|e| goerr::path_error("readlink", &exe_path, &e))?;
    let body = cmdline.strip_suffix(&[0]).unwrap_or(&cmdline);
    let argv =
        if body.is_empty() { Vec::new() } else { body.split(|&b| b == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect() };
    Ok(ProcessIdentity { exe: exe.to_string_lossy().into_owned(), argv })
}

/// `spectra daemon`'s host (Go's `daemonDeps` without `paths`, `home`, `goos` and `uid`, which
/// come from `ctx.env`, `ctx.os` and `ctx.system`, and `run`/`output`, which are `ctx.runner`).
/// Errors carry Go's full text.
pub trait Source: Send + Sync {
    /// Go's `os.Executable`.
    fn executable(&self) -> Result<String, String>;
    /// Go's `os.MkdirAll`.
    fn mkdir_all(&self, path: &str, perm: u32) -> Result<(), String>;
    /// Go's `fsutil.WriteFileAtomic`.
    fn write_file(&self, path: &str, data: &[u8], perm: u32) -> Result<(), String>;
    /// Go's `os.Remove`; a missing file is `Err` with [`io::ErrorKind::NotFound`].
    fn remove(&self, path: &str) -> io::Result<()>;
    /// Go's `os.ReadFile`.
    fn read_file(&self, path: &str) -> Result<Vec<u8>, ReadError>;
    /// Go's `os.FindProcess(pid).Signal(sig)`.
    fn signal(&self, pid: i64, sig: Signal) -> Result<(), SignalError>;
    /// Go's `time.Sleep`, between polls.
    fn sleep(&self, d: Duration);
    /// What `pid` runs; `Err` when it cannot be inspected (gone, or not readable by this user).
    /// Linux reads `/proc` through `fs`.
    fn process_identity(&self, pid: i64, fs: &dyn Fs) -> Result<ProcessIdentity, String>;
    /// Go's `daemon.Probe`: whether a daemon holds the lock, and its pid when known.
    fn probe(&self, paths: &Paths) -> Result<(bool, i64), String>;
    /// Go's `daemonclient.Discover`: a client when a daemon answers.
    fn discover(&self, paths: &Paths) -> Option<Client>;
    /// Go's `daemonclient.EnsureRunning`.
    fn ensure_running(&self, paths: &Paths, opts: &SpawnOptions) -> Result<Client, String>;
}

/// The real host.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostDaemon;

impl Source for HostDaemon {
    fn executable(&self) -> Result<String, String> {
        std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).map_err(|e| goerr::errno_text(&e))
    }

    fn mkdir_all(&self, path: &str, perm: u32) -> Result<(), String> {
        lifecycle::mkdir_all(path, perm)
    }

    fn write_file(&self, path: &str, data: &[u8], perm: u32) -> Result<(), String> {
        spectra_base::fsutil::write_file_atomic(std::path::Path::new(path), data, perm).map_err(|e| e.to_string())
    }

    fn remove(&self, path: &str) -> io::Result<()> {
        std::fs::remove_file(path).map_err(|e| io::Error::new(e.kind(), goerr::path_error("remove", path, &e)))
    }

    #[allow(clippy::disallowed_methods)] // the daemon's own pid file and log
    fn read_file(&self, path: &str) -> Result<Vec<u8>, ReadError> {
        std::fs::read(path)
            .map_err(|e| ReadError { text: goerr::path_error("open", path, &e), not_found: e.kind() == io::ErrorKind::NotFound })
    }

    fn signal(&self, pid: i64, sig: Signal) -> Result<(), SignalError> {
        let n = match sig {
            Signal::Check => 0,
            Signal::Term => spectra_sys::peercred::SIGTERM,
        };
        spectra_sys::peercred::kill(pid, n).map_err(|e| {
            // Go's os.Process.Signal turns ESRCH into ErrProcessDone, which is not ESRCH; the
            // same text and classification keep `daemon stop` byte-identical to Go.
            if e.raw_os_error() == Some(ESRCH) {
                SignalError { text: "os: process already finished".into(), no_such_process: false }
            } else {
                SignalError { text: goerr::errno_text(&e), no_such_process: false }
            }
        })
    }

    fn sleep(&self, d: Duration) {
        spectra_base::clock::Sleeper::sleep(&spectra_base::clock::SystemSleeper, d);
    }

    #[cfg(target_os = "macos")]
    fn process_identity(&self, pid: i64, _fs: &dyn Fs) -> Result<ProcessIdentity, String> {
        use spectra_host::process::{HostProcesses, ProcessSource};
        let p = i32::try_from(pid).map_err(|e| e.to_string())?;
        if p <= 0 {
            return Err(format!("invalid pid {pid}"));
        }
        let exe = spectra_sys::darwin::proc_pidpath(p).map_err(|e| format!("proc_pidpath pid {pid}: {}", goerr::errno_text(&e)))?;
        let argv = HostProcesses.argv(pid)?;
        Ok(ProcessIdentity { exe, argv })
    }

    #[cfg(not(target_os = "macos"))]
    fn process_identity(&self, pid: i64, fs: &dyn Fs) -> Result<ProcessIdentity, String> {
        linux_identity(fs, pid)
    }

    fn probe(&self, paths: &Paths) -> Result<(bool, i64), String> {
        lifecycle::probe(paths).map_err(|e| e.to_string())
    }

    fn discover(&self, paths: &Paths) -> Option<Client> {
        Client::discover(paths)
    }

    fn ensure_running(&self, paths: &Paths, opts: &SpawnOptions) -> Result<Client, String> {
        lifecycle::ensure_running(paths, opts, &spectra_base::clock::SystemClock, &spectra_base::clock::SystemSleeper)
    }
}

const ESRCH: i32 = 3;

/// One scripted answer of the lock probe.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProbeAnswer {
    pub running: bool,
    pub pid: i64,
    pub error: String,
}

/// A recorded host (Go's contract `daemonDeps`): a fixed executable and files, scripted probe,
/// discover, signal and spawn answers, canned daemon replies by method, and every change logged
/// in order.
#[derive(Default)]
pub struct FixedDaemon {
    pub executable: Option<Result<String, String>>,
    /// Paths whose `mkdir_all` fails, with Go's error text.
    pub mkdir_errors: BTreeMap<String, String>,
    pub write_error: Option<String>,
    /// The error `remove` fails with; `missing` makes it a not-exist error.
    pub remove_error: Option<(String, bool)>,
    /// What `read_file` returns by path; other paths do not exist.
    pub files: BTreeMap<String, Vec<u8>>,
    pub read_errors: BTreeMap<String, String>,
    /// The pid file reads as missing once SIGTERM was sent.
    pub pid_gone: bool,
    /// Probe answers in order; the last repeats (none: not running).
    pub probes: Vec<ProbeAnswer>,
    /// Discover answers in order; the last repeats (none: no daemon).
    pub discover: Vec<bool>,
    /// The JSON object after `id` each method is answered with (`result` or `error`).
    pub replies: BTreeMap<String, Box<RawValue>>,
    /// Signals that fail, by [`Signal::as_str`], with an errno name (`ESRCH`, `EPERM`, `EIO`).
    pub signal_errors: BTreeMap<String, String>,
    pub spawn_error: Option<String>,
    /// What each pid runs; a pid not listed is a spectra daemon (`spectra daemon run`).
    pub processes: BTreeMap<i64, Result<ProcessIdentity, String>>,
    pub log: Log,
    pub(crate) state: Mutex<FixedState>,
}

#[derive(Default)]
pub(crate) struct FixedState {
    probes: usize,
    discovers: usize,
    term_sent: bool,
}

fn next<T: Clone + Default>(list: &[T], i: &mut usize) -> T {
    let Some(last) = list.len().checked_sub(1) else { return T::default() };
    let v = list[(*i).min(last)].clone();
    *i += 1;
    v
}

impl FixedDaemon {
    fn state(&self) -> std::sync::MutexGuard<'_, FixedState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A client whose daemon is a thread answering [`FixedDaemon::replies`].
    fn client(&self) -> Client {
        let (near, far) = UnixStream::pair().unwrap_or_else(|e| panic!("socketpair: {e}"));
        // One line per message: a reply recorded indented is compacted first, as Go's
        // json.Marshal compacts a RawMessage.
        let compact = |raw: &RawValue| serde_json::from_str::<serde_json::Value>(raw.get()).map(|v| v.to_string()).unwrap_or_default();
        let replies: BTreeMap<String, String> = self.replies.iter().map(|(k, v)| (k.clone(), compact(v))).collect();
        std::thread::spawn(move || answer(far, &replies));
        Client::from_stream(near).unwrap_or_else(|e| panic!("client: {e}"))
    }
}

/// Answers each request line on `conn` with its method's canned reply, until the client goes.
fn answer(conn: UnixStream, replies: &BTreeMap<String, String>) {
    let Ok(mut out) = conn.try_clone() else { return };
    let mut r = io::BufReader::new(conn);
    let mut line = Vec::new();
    loop {
        line.clear();
        if r.read_until(b'\n', &mut line).unwrap_or(0) == 0 {
            return;
        }
        #[derive(serde::Deserialize)]
        struct Req {
            id: Box<RawValue>,
            method: String,
        }
        let Ok(req) = serde_json::from_slice::<Req>(&line) else { return };
        let body = replies.get(&req.method).map_or(r#"{"error":{"code":-32601,"message":"method not found"}}"#, String::as_str);
        let Ok(mut obj) = serde_json::from_str::<BTreeMap<String, Box<RawValue>>>(body) else { return };
        obj.insert("jsonrpc".into(), RawValue::from_string("\"2.0\"".into()).unwrap_or_else(|_| RawValue::NULL.to_owned()));
        obj.insert("id".into(), req.id);
        let Ok(mut msg) = serde_json::to_vec(&obj) else { return };
        msg.push(b'\n');
        if out.write_all(&msg).is_err() {
            return;
        }
    }
}

fn errno_text(name: &str) -> &'static str {
    match name {
        "ESRCH" => "no such process",
        "EPERM" => "operation not permitted",
        _ => "input/output error",
    }
}

impl Source for FixedDaemon {
    fn executable(&self) -> Result<String, String> {
        self.executable.clone().unwrap_or_else(|| Ok("/usr/local/bin/spectra".into()))
    }

    fn mkdir_all(&self, path: &str, perm: u32) -> Result<(), String> {
        let error = self.mkdir_errors.get(path).cloned().unwrap_or_default();
        self.log.push(Mutation {
            op: "mkdir_all".into(),
            path: path.into(),
            mode: mode_text(perm),
            error: error.clone(),
            ..Mutation::default()
        });
        if error.is_empty() { Ok(()) } else { Err(error) }
    }

    fn write_file(&self, path: &str, data: &[u8], perm: u32) -> Result<(), String> {
        let error = self.write_error.clone().unwrap_or_default();
        self.log.push(Mutation {
            op: "write".into(),
            path: path.into(),
            mode: mode_text(perm),
            data: String::from_utf8_lossy(data).into_owned(),
            error: error.clone(),
            ..Mutation::default()
        });
        if error.is_empty() { Ok(()) } else { Err(error) }
    }

    fn remove(&self, path: &str) -> io::Result<()> {
        let err = match &self.remove_error {
            Some((_, true)) => Some(io::Error::new(io::ErrorKind::NotFound, format!("remove {path}: no such file or directory"))),
            Some((text, false)) => Some(io::Error::other(text.clone())),
            None => None,
        };
        let error = err.as_ref().map(ToString::to_string).unwrap_or_default();
        self.log.push(Mutation { op: "remove".into(), path: path.into(), error, ..Mutation::default() });
        err.map_or(Ok(()), Err)
    }

    fn read_file(&self, path: &str) -> Result<Vec<u8>, ReadError> {
        if let Some(e) = self.read_errors.get(path) {
            return Err(ReadError { text: e.clone(), not_found: false });
        }
        let missing = || ReadError { text: format!("open {path}: no such file or directory"), not_found: true };
        if path.ends_with("daemon.pid") && self.pid_gone && self.state().term_sent {
            return Err(missing());
        }
        self.files.get(path).cloned().ok_or_else(missing)
    }

    fn signal(&self, pid: i64, sig: Signal) -> Result<(), SignalError> {
        let failure = self.signal_errors.get(sig.as_str());
        let err = failure.map(|name| SignalError { text: errno_text(name).into(), no_such_process: name == "ESRCH" });
        self.log.push(Mutation {
            op: "signal".into(),
            args: vec![pid.to_string(), sig.as_str().into()],
            error: err.as_ref().map(|e| e.text.clone()).unwrap_or_default(),
            ..Mutation::default()
        });
        if err.is_none() && sig == Signal::Term {
            self.state().term_sent = true;
        }
        err.map_or(Ok(()), Err)
    }

    fn sleep(&self, _d: Duration) {}

    fn process_identity(&self, pid: i64, _fs: &dyn Fs) -> Result<ProcessIdentity, String> {
        self.processes.get(&pid).cloned().unwrap_or_else(|| {
            Ok(ProcessIdentity { exe: "/usr/local/bin/spectra".into(), argv: vec!["spectra".into(), "daemon".into(), "run".into()] })
        })
    }

    fn probe(&self, _paths: &Paths) -> Result<(bool, i64), String> {
        let p = next(&self.probes, &mut self.state().probes);
        if !p.error.is_empty() {
            return Err(p.error);
        }
        Ok((p.running, p.pid))
    }

    fn discover(&self, _paths: &Paths) -> Option<Client> {
        let up = next(&self.discover, &mut self.state().discovers);
        up.then(|| self.client())
    }

    fn ensure_running(&self, _paths: &Paths, opts: &SpawnOptions) -> Result<Client, String> {
        self.log.push(Mutation {
            op: "spawn".into(),
            name: opts.exe.clone(),
            args: opts.args.clone(),
            path: opts.log_path.clone(),
            error: self.spawn_error.clone().unwrap_or_default(),
            ..Mutation::default()
        });
        match &self.spawn_error {
            Some(e) => Err(e.clone()),
            None => Ok(self.client()),
        }
    }
}

/// A [`spectra_base::proc::Runner`] that logs every call as a `run` mutation before running it
/// through `inner`, as Go's daemon recorder logs `launchctl` and `systemctl`.
pub struct LoggingRunner<R> {
    pub inner: R,
    pub log: Log,
}

impl<R: spectra_base::proc::Runner> spectra_base::proc::Runner for LoggingRunner<R> {
    fn run(&self, cmd: &spectra_base::proc::Cmd) -> Result<spectra_base::proc::Output, spectra_base::proc::RunError> {
        self.log.push(Mutation { op: "run".into(), name: cmd.name.clone(), args: cmd.args.clone(), ..Mutation::default() });
        self.inner.run(cmd)
    }
}

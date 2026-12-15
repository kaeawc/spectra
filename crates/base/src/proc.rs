//! Running other programs (Go's `internal/proc`). Collectors take `&dyn Runner` instead of
//! spawning processes, so tests answer with [`FakeRunner`] and the parity harness can replay
//! recorded output.

use std::fmt;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::clock::lock;

/// The timeout [`Cmd::bounded`] applies, as Go's `proc.DefaultTimeout`.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);

/// A command to run.
#[derive(Clone, Debug, Default)]
pub struct Cmd {
    pub name: String,
    pub args: Vec<String>,
    pub dir: Option<PathBuf>,
    /// The whole environment for the child; `None` inherits this process's.
    pub env: Option<Vec<(String, String)>>,
    pub stdin: Vec<u8>,
    /// Kill the child and fail once it has run this long.
    pub timeout: Option<Duration>,
    /// Kill the child and fail once this is cancelled.
    pub cancel: Option<CancelToken>,
}

impl Cmd {
    pub fn new<S: Into<String>>(name: impl Into<String>, args: impl IntoIterator<Item = S>) -> Self {
        Cmd { name: name.into(), args: args.into_iter().map(Into::into).collect(), ..Cmd::default() }
    }

    /// With [`DEFAULT_TIMEOUT`], like Go's `BoundedOutput`.
    pub fn bounded(mut self) -> Self {
        self.timeout = Some(DEFAULT_TIMEOUT);
        self
    }

    pub fn timeout(mut self, d: Duration) -> Self {
        self.timeout = Some(d);
        self
    }

    pub fn env(mut self, env: Vec<(String, String)>) -> Self {
        self.env = Some(env);
        self
    }

    pub fn cancel(mut self, token: CancelToken) -> Self {
        self.cancel = Some(token);
        self
    }

    /// `name arg1 arg2`, for error messages.
    pub fn display(&self) -> String {
        std::iter::once(self.name.as_str()).chain(self.args.iter().map(String::as_str)).collect::<Vec<_>>().join(" ")
    }
}

/// What a finished command printed and how it exited. `exit_code` is -1 when it was killed by a
/// signal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Output {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
}

/// Why a command produced no [`Output`]. A non-zero exit is not an error here; see [`output`].
#[derive(Debug)]
pub enum RunError {
    /// The program could not be started (not found, not executable...).
    Spawn {
        cmd: String,
        source: io::Error,
    },
    TimedOut {
        cmd: String,
        after: Duration,
    },
    Cancelled {
        cmd: String,
    },
    /// Reading its output or waiting for it failed.
    Io {
        cmd: String,
        source: io::Error,
    },
    /// From [`output`]: it ran and exited non-zero.
    Exit {
        cmd: String,
        code: i32,
        stderr: String,
    },
    /// From [`FakeRunner`]: no rule matched.
    Unmatched {
        cmd: String,
    },
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RunError::Spawn { cmd, source } => write!(f, "{cmd}: {source}"),
            RunError::TimedOut { cmd, after } => write!(f, "{cmd} timed out after {after:?}"),
            RunError::Cancelled { cmd } => write!(f, "{cmd}: cancelled"),
            RunError::Io { cmd, source } => write!(f, "{cmd}: {source}"),
            // Same text as Go's proc.Output.
            RunError::Exit { cmd, code, stderr } => write!(f, "{cmd} exited {code}: {stderr}"),
            RunError::Unmatched { cmd } => write!(f, "proc::FakeRunner: no rule matched {cmd}"),
        }
    }
}

impl std::error::Error for RunError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RunError::Spawn { source, .. } | RunError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Runs commands.
pub trait Runner: Send + Sync {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError>;

    /// Runs `cmd`, handing its stdout to `on_stdout` as it arrives, for a command that runs until
    /// cancelled (`log stream`). The returned [`Output`] carries stderr and the exit code; its
    /// stdout went to `on_stdout`. A cancelled run still delivered what the child printed first.
    /// The default runs the command to completion and hands over its whole stdout at once, which
    /// is how fakes and recorded replays answer.
    fn run_streaming(&self, cmd: &Cmd, on_stdout: &mut dyn FnMut(&[u8])) -> Result<Output, RunError> {
        let mut out = self.run(cmd)?;
        on_stdout(&out.stdout);
        out.stdout.clear();
        Ok(out)
    }
}

/// Runs `cmd` and returns its stdout, failing on a non-zero exit (Go's `proc.Output`).
pub fn output(runner: &dyn Runner, cmd: &Cmd) -> Result<Vec<u8>, RunError> {
    let out = runner.run(cmd)?;
    if out.exit_code != 0 {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(RunError::Exit { cmd: cmd.display(), code: out.exit_code, stderr });
    }
    Ok(out.stdout)
}

/// A shared flag that stops a running command. Cloning shares the flag.
#[derive(Clone, Debug, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    pub fn new() -> Self {
        CancelToken::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// Runs real processes. At most one `lsof` runs at a time in this process (see [`gate_for`]).
#[derive(Clone, Copy, Debug, Default)]
pub struct OsRunner;

/// How often a running child is checked for exit, timeout or cancel.
const POLL: Duration = Duration::from_millis(5);

impl Runner for OsRunner {
    #[allow(clippy::disallowed_methods)] // the one place real processes are started and timed
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        let started = Instant::now();
        exclusive(gate_for(&cmd.name), cmd, started, || {
            let mut child = Reaped(command(cmd).spawn().map_err(|source| RunError::Spawn { cmd: cmd.display(), source })?);
            let stdin = feed_stdin(&mut child.0, cmd.stdin.clone());
            let stdout = drain(child.0.stdout.take());
            let stderr = drain(child.0.stderr.take());
            let status = supervise(&mut child.0, cmd, started, &mut || std::thread::sleep(POLL));
            let _ = stdin.map(JoinHandle::join);
            let stdout = join(stdout);
            let stderr = join(stderr);
            let status = status?;
            Ok(Output { stdout, stderr, exit_code: status.code().unwrap_or(-1) })
        })
    }

    fn run_streaming(&self, cmd: &Cmd, on_stdout: &mut dyn FnMut(&[u8])) -> Result<Output, RunError> {
        self.stream(cmd, on_stdout)
    }
}

impl OsRunner {
    #[allow(clippy::disallowed_methods)] // the one place real processes are started and timed
    fn stream(&self, cmd: &Cmd, on_stdout: &mut dyn FnMut(&[u8])) -> Result<Output, RunError> {
        let started = Instant::now();
        exclusive(gate_for(&cmd.name), cmd, started, || {
            let mut child = Reaped(command(cmd).spawn().map_err(|source| RunError::Spawn { cmd: cmd.display(), source })?);
            let stdin = feed_stdin(&mut child.0, cmd.stdin.clone());
            let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
            let reader = child.0.stdout.take().map(|mut pipe| {
                std::thread::spawn(move || {
                    let mut buf = [0u8; 16 * 1024];
                    while let Ok(n) = pipe.read(&mut buf) {
                        if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                })
            });
            let stderr = drain(child.0.stderr.take());
            let status = supervise(&mut child.0, cmd, started, &mut || {
                if let Ok(chunk) = rx.recv_timeout(POLL) {
                    on_stdout(&chunk);
                }
                while let Ok(chunk) = rx.try_recv() {
                    on_stdout(&chunk);
                }
            });
            let _ = reader.map(JoinHandle::join);
            // What the child printed before it exited (or was killed) is still delivered.
            while let Ok(chunk) = rx.try_recv() {
                on_stdout(&chunk);
            }
            let _ = stdin.map(JoinHandle::join);
            let stderr = join(stderr);
            let status = status?;
            Ok(Output { stdout: Vec::new(), stderr, exit_code: status.code().unwrap_or(-1) })
        })
    }
}

#[allow(clippy::disallowed_methods)] // the one place real processes are started
fn command(cmd: &Cmd) -> std::process::Command {
    let mut c = std::process::Command::new(&cmd.name);
    c.args(&cmd.args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(dir) = &cmd.dir {
        c.current_dir(dir);
    }
    if let Some(env) = &cmd.env {
        c.env_clear().envs(env.iter().map(|(k, v)| (k, v)));
    }
    c
}

/// A started child that is killed and reaped when dropped unless it already exited. `supervise`
/// reaps it on every normal path; this covers a panic between `spawn` and `supervise` (a pipe
/// thread that cannot start), so unwinding never releases a [`Gate`] turn over a live child: the
/// child is declared inside the turn's body and drops before the turn does.
struct Reaped(Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

/// What [`supervise`] needs of a started child, so the kill-then-reap order is testable.
trait Supervised {
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>>;
    fn kill(&mut self) -> io::Result<()>;
    fn wait(&mut self) -> io::Result<ExitStatus>;
}

impl Supervised for Child {
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        Child::try_wait(self)
    }

    fn kill(&mut self) -> io::Result<()> {
        Child::kill(self)
    }

    fn wait(&mut self) -> io::Result<ExitStatus> {
        Child::wait(self)
    }
}

/// Waits for `child` to exit, calling `pause` between checks, until `cmd`'s timeout (counted
/// from `started`) or cancel. A child that did not exit is killed and reaped before this
/// returns, so a caller holding a [`Gate`] turn never releases it over a live child.
fn supervise(child: &mut dyn Supervised, cmd: &Cmd, started: Instant, pause: &mut dyn FnMut()) -> Result<ExitStatus, RunError> {
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => {}
            Err(source) => break Err(RunError::Io { cmd: cmd.display(), source }),
        }
        if cmd.cancel.as_ref().is_some_and(CancelToken::is_cancelled) {
            break Err(RunError::Cancelled { cmd: cmd.display() });
        }
        if let Some(after) = cmd.timeout.filter(|t| started.elapsed() >= *t) {
            break Err(RunError::TimedOut { cmd: cmd.display(), after });
        }
        pause();
    };
    if status.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    status
}

/// Lets one child of a program run at a time across the whole process.
struct Gate {
    busy: Mutex<bool>,
    freed: Condvar,
}

impl Gate {
    const fn new() -> Gate {
        Gate { busy: Mutex::new(false), freed: Condvar::new() }
    }
}

/// `lsof` walks every process's open files in the kernel. A macOS kernel panic (spectra #1293)
/// hit while two of the daemon's `lsof` children ran at once, so this process never runs two.
static LSOF: Gate = Gate::new();

/// The gate a command's program runs under, by base name: only `lsof` has one.
fn gate_for(name: &str) -> Option<&'static Gate> {
    (Path::new(name).file_name().is_some_and(|n| n == "lsof")).then_some(&LSOF)
}

/// A held turn of a [`Gate`]; dropping it lets the next waiter start.
struct Turn<'a>(&'a Gate);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        *lock(&self.0.busy) = false;
        self.0.freed.notify_one();
    }
}

/// Runs `body` holding a turn of `gate` (none: at once). Waiting for the turn counts against
/// `cmd`'s timeout from `started` and stops when `cmd` is cancelled, so a bounded caller is never
/// held past its budget by someone else's child.
fn exclusive<T>(gate: Option<&Gate>, cmd: &Cmd, started: Instant, body: impl FnOnce() -> Result<T, RunError>) -> Result<T, RunError> {
    let _turn = match gate {
        Some(gate) => Some(take_turn(gate, cmd, started)?),
        None => None,
    };
    body()
}

fn take_turn<'a>(gate: &'a Gate, cmd: &Cmd, started: Instant) -> Result<Turn<'a>, RunError> {
    let mut busy = lock(&gate.busy);
    // Cancel and timeout are checked before every grant, including the first and after each wake,
    // so a waiter whose budget ran out while it waited never starts a child.
    loop {
        if cmd.cancel.as_ref().is_some_and(CancelToken::is_cancelled) {
            return Err(RunError::Cancelled { cmd: cmd.display() });
        }
        if let Some(after) = cmd.timeout.filter(|t| started.elapsed() >= *t) {
            return Err(RunError::TimedOut { cmd: cmd.display(), after });
        }
        if !*busy {
            break;
        }
        busy = gate.freed.wait_timeout(busy, POLL).unwrap_or_else(PoisonError::into_inner).0;
    }
    *busy = true;
    Ok(Turn(gate))
}

fn feed_stdin(child: &mut Child, data: Vec<u8>) -> Option<JoinHandle<()>> {
    let mut pipe = child.stdin.take()?;
    if data.is_empty() {
        return None; // dropping the pipe closes the child's stdin
    }
    Some(std::thread::spawn(move || {
        let _ = pipe.write_all(&data);
    }))
}

fn drain<R: Read + Send + 'static>(pipe: Option<R>) -> Option<JoinHandle<Vec<u8>>> {
    let mut pipe = pipe?;
    Some(std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = pipe.read_to_end(&mut buf);
        buf
    }))
}

fn join(handle: Option<JoinHandle<Vec<u8>>>) -> Vec<u8> {
    handle.and_then(|h| h.join().ok()).unwrap_or_default()
}

/// Decides whether a [`FakeRunner`] rule answers a command.
pub type Matcher = Box<dyn Fn(&Cmd) -> bool + Send + Sync>;

/// Matches `name` with exactly `args`.
pub fn match_exact(name: &str, args: &[&str]) -> Matcher {
    let name = name.to_string();
    let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    Box::new(move |c| c.name == name && c.args == args)
}

/// Matches `name` whose arguments start with `args`.
pub fn match_prefix(name: &str, args: &[&str]) -> Matcher {
    let name = name.to_string();
    let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    Box::new(move |c| c.name == name && c.args.starts_with(&args))
}

/// A recorded call: the command as the collector built it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    pub name: String,
    pub args: Vec<String>,
    pub dir: Option<PathBuf>,
    pub env: Option<Vec<(String, String)>>,
}

/// Answers commands from rules, first match wins, and records every call.
#[derive(Default)]
pub struct FakeRunner {
    rules: std::sync::Mutex<Vec<(Matcher, Result<Output, String>)>>,
    calls: std::sync::Mutex<Vec<Call>>,
}

impl FakeRunner {
    pub fn new() -> Self {
        FakeRunner::default()
    }

    /// Commands that `matcher` accepts get `output`.
    pub fn on(&self, matcher: Matcher, output: Output) -> &Self {
        lock(&self.rules).push((matcher, Ok(output)));
        self
    }

    /// Commands that `matcher` accepts exit 0 with `stdout`.
    pub fn on_stdout(&self, matcher: Matcher, stdout: impl Into<Vec<u8>>) -> &Self {
        self.on(matcher, Output { stdout: stdout.into(), ..Output::default() })
    }

    /// Commands that `matcher` accepts fail to start with `message`.
    pub fn on_error(&self, matcher: Matcher, message: impl Into<String>) -> &Self {
        lock(&self.rules).push((matcher, Err(message.into())));
        self
    }

    pub fn calls(&self) -> Vec<Call> {
        lock(&self.calls).clone()
    }
}

impl Runner for FakeRunner {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        lock(&self.calls).push(Call { name: cmd.name.clone(), args: cmd.args.clone(), dir: cmd.dir.clone(), env: cmd.env.clone() });
        let rules = lock(&self.rules);
        match rules.iter().find(|(m, _)| m(cmd)) {
            Some((_, Ok(out))) => Ok(out.clone()),
            Some((_, Err(msg))) => Err(RunError::Spawn { cmd: cmd.display(), source: io::Error::other(msg.clone()) }),
            None => Err(RunError::Unmatched { cmd: cmd.display() }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_runner_captures_output_and_exit_code() {
        let out = OsRunner.run(&Cmd::new("/bin/sh", ["-c", "printf out; printf err >&2; exit 3"])).expect("run");
        assert_eq!(out, Output { stdout: b"out".to_vec(), stderr: b"err".to_vec(), exit_code: 3 });
    }

    #[test]
    fn os_runner_feeds_stdin_and_env() {
        let mut cmd = Cmd::new("/bin/sh", ["-c", "cat; printf \"$SPECTRA_T\""]).env(vec![("SPECTRA_T".into(), "x".into())]);
        cmd.stdin = b"in-".to_vec();
        assert_eq!(OsRunner.run(&cmd).expect("run").stdout, b"in-x");
    }

    #[test]
    fn os_runner_times_out() {
        let err = OsRunner.run(&Cmd::new("/bin/sleep", ["5"]).timeout(Duration::from_millis(50))).expect_err("timeout");
        assert!(matches!(err, RunError::TimedOut { .. }), "{err}");
    }

    #[test]
    fn os_runner_cancels() {
        let token = CancelToken::new();
        token.cancel();
        let err = OsRunner.run(&Cmd::new("/bin/sleep", ["5"]).cancel(token)).expect_err("cancel");
        assert!(matches!(err, RunError::Cancelled { .. }), "{err}");
    }

    #[test]
    fn os_runner_streams_stdout_before_exit() {
        let mut got = Vec::new();
        let out = OsRunner
            .run_streaming(&Cmd::new("/bin/sh", ["-c", "printf a; printf b >&2; printf c; exit 2"]), &mut |b| got.extend_from_slice(b))
            .expect("run");
        assert_eq!((got.as_slice(), out.stderr.as_slice(), out.exit_code), (&b"ac"[..], &b"b"[..], 2));
    }

    #[test]
    fn os_runner_stream_delivers_output_before_cancel() {
        let token = CancelToken::new();
        let mut got = Vec::new();
        let t = token.clone();
        let err = OsRunner
            .run_streaming(&Cmd::new("/bin/sh", ["-c", "echo first; exec sleep 5"]).cancel(token), &mut |b| {
                got.extend_from_slice(b);
                t.cancel();
            })
            .expect_err("cancelled");
        assert!(matches!(err, RunError::Cancelled { .. }), "{err}");
        assert_eq!(got, b"first\n");
    }

    #[test]
    fn fake_runner_streams_its_whole_answer() {
        let fake = FakeRunner::new();
        fake.on_stdout(match_exact("log", &["stream"]), "x\ny\n");
        let mut got = Vec::new();
        let out = fake.run_streaming(&Cmd::new("log", ["stream"]), &mut |b| got.extend_from_slice(b)).expect("run");
        assert_eq!((got.as_slice(), out.stdout.len()), (&b"x\ny\n"[..], 0));
    }

    #[test]
    fn only_lsof_runs_under_the_gate() {
        assert!(gate_for("lsof").is_some() && gate_for("/usr/sbin/lsof").is_some());
        assert!(gate_for("ps").is_none() && gate_for("lsofx").is_none() && gate_for("/opt/lsof/bin/fuser").is_none());
    }

    #[test]
    #[allow(clippy::disallowed_methods)] // real instants
    fn os_runner_waits_for_the_static_lsof_gate() {
        // Holding the process-global LSOF turn proves OsRunner::run and run_streaming both go
        // through exclusive(gate_for(...)): without the gate they would try to spawn lsof and
        // fail with Spawn or Exit rather than waiting out the bounded timeout.
        let gate = gate_for("lsof").expect("lsof has a gate");
        let held = take_turn(gate, &Cmd::new("lsof", ["-p", "1"]), Instant::now()).expect("turn");
        let cmd = Cmd::new("lsof", ["-p", "1"]).timeout(Duration::from_millis(30));
        let run = OsRunner.run(&cmd);
        let mut got = Vec::new();
        let stream = OsRunner.run_streaming(&cmd, &mut |b| got.extend_from_slice(b));
        drop(held);
        assert!(matches!(run, Err(RunError::TimedOut { .. })), "{run:?}");
        assert!(matches!(stream, Err(RunError::TimedOut { .. })), "{stream:?}");
        assert!(got.is_empty(), "stdout from a child that never started: {got:?}");
    }

    #[test]
    #[allow(clippy::disallowed_methods)] // real threads and instants
    fn a_second_gated_caller_waits_for_the_first() {
        let gate = Gate::new();
        let lsof = Cmd::new("lsof", ["-a", "-d", "cwd"]);
        let (entered, first_in) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (second_entered, second_in) = std::sync::mpsc::channel();
        let (gate, lsof) = (&gate, &lsof);
        std::thread::scope(|s| {
            let first = s.spawn(move || {
                exclusive(Some(gate), lsof, Instant::now(), || {
                    let _ = entered.send(());
                    let _ = released.recv();
                    Ok(())
                })
            });
            first_in.recv().expect("first caller entered");
            let second = s.spawn(move || exclusive(Some(gate), lsof, Instant::now(), || Ok(second_entered.send(()))));
            assert!(second_in.recv_timeout(Duration::from_millis(150)).is_err(), "two gated callers ran at once");
            let other = Cmd::new("ps", ["-o", "pid"]).timeout(Duration::from_secs(5));
            assert!(exclusive(None, &other, Instant::now(), || Ok(())).is_ok(), "an ungated program waited");
            release.send(()).expect("release");
            assert!(first.join().expect("first").is_ok());
            second_in.recv_timeout(Duration::from_secs(5)).expect("the second caller ran once the first finished");
            assert!(second.join().expect("second").is_ok());
        });
    }

    #[test]
    #[allow(clippy::disallowed_methods)] // real threads and instants
    fn a_gated_caller_gives_up_at_its_timeout_or_cancel() {
        let gate = Gate::new();
        let _held = take_turn(&gate, &Cmd::new("lsof", ["-p", "1"]), Instant::now()).expect("turn");
        let bounded = Cmd::new("lsof", ["-p", "2"]).timeout(Duration::from_millis(30));
        let err = exclusive(Some(&gate), &bounded, Instant::now(), || Ok(())).expect_err("timed out waiting");
        assert!(matches!(err, RunError::TimedOut { .. }), "{err}");
        let token = CancelToken::new();
        token.cancel();
        let err = exclusive(Some(&gate), &Cmd::new("lsof", ["-p", "3"]).cancel(token), Instant::now(), || Ok(())).expect_err("cancelled");
        assert!(matches!(err, RunError::Cancelled { .. }), "{err}");
    }

    #[test]
    #[allow(clippy::disallowed_methods)] // real instants
    fn a_free_gate_is_not_granted_past_the_budget() {
        // The gate is free, but the waiter's budget is already spent: no turn, so no child.
        let gate = Gate::new();
        let expired = Cmd::new("lsof", ["-p", "4"]).timeout(Duration::ZERO);
        let err = take_turn(&gate, &expired, Instant::now()).err().expect("timed out before the grant");
        assert!(matches!(err, RunError::TimedOut { .. }), "{err}");
        let token = CancelToken::new();
        token.cancel();
        let err = take_turn(&gate, &Cmd::new("lsof", ["-p", "5"]).cancel(token), Instant::now()).err().expect("cancelled before the grant");
        assert!(matches!(err, RunError::Cancelled { .. }), "{err}");
        assert!(!*lock(&gate.busy), "a refused waiter leaves the gate free");
    }

    #[test]
    #[allow(clippy::disallowed_methods)] // a real child, the one this guard exists for
    fn a_dropped_live_child_is_killed_and_reaped() {
        let child = std::process::Command::new("/bin/sleep").arg("5").spawn().expect("spawn sleep");
        let pid = child.id();
        drop(Reaped(child));
        // Reaped: the pid no longer names a live process (kill -0 fails).
        let alive = std::process::Command::new("/bin/kill").args(["-0", &pid.to_string()]).status().expect("kill -0").success();
        assert!(!alive, "the child outlived its Reaped guard");
    }

    /// A child that never exits on its own, recording what the runner does to it.
    struct Stuck(Arc<Mutex<Vec<&'static str>>>);

    impl Supervised for Stuck {
        fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
            Ok(None)
        }

        fn kill(&mut self) -> io::Result<()> {
            lock(&self.0).push("kill");
            Ok(())
        }

        fn wait(&mut self) -> io::Result<ExitStatus> {
            lock(&self.0).push("reap");
            Err(io::Error::other("stub child has no real status"))
        }
    }

    #[test]
    #[allow(clippy::disallowed_methods)] // real threads and instants
    fn a_timed_out_lsof_is_killed_and_reaped_before_the_next_one_starts() {
        let gate = Gate::new();
        let log = Arc::new(Mutex::new(Vec::new()));
        let slow = Cmd::new("lsof", ["-a", "-d", "cwd"]).timeout(Duration::from_millis(20));
        let (entered, first_in) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            let first = s.spawn(|| {
                let started = Instant::now();
                exclusive(Some(&gate), &slow, started, || {
                    let _ = entered.send(());
                    supervise(&mut Stuck(Arc::clone(&log)), &slow, started, &mut std::thread::yield_now)
                })
            });
            first_in.recv().expect("first lsof started");
            let next = s.spawn(|| {
                exclusive(Some(&gate), &Cmd::new("lsof", ["-p", "1"]), Instant::now(), || {
                    lock(&log).push("next");
                    Ok(())
                })
            });
            let err = first.join().expect("first").expect_err("the stuck lsof times out");
            assert!(matches!(err, RunError::TimedOut { .. }), "{err}");
            assert!(next.join().expect("next").is_ok());
        });
        assert_eq!(*lock(&log), ["kill", "reap", "next"]);
    }

    #[test]
    fn os_runner_reports_missing_program() {
        let err = OsRunner.run(&Cmd::new("/nonexistent/spectra-test", Vec::<String>::new())).expect_err("spawn");
        assert!(matches!(err, RunError::Spawn { .. }));
    }

    #[test]
    fn output_fails_on_nonzero_exit_like_go() {
        let fake = FakeRunner::new();
        fake.on(match_exact("sysctl", &["-n", "x"]), Output { stderr: b" unknown oid \n".to_vec(), exit_code: 1, ..Output::default() });
        let err = output(&fake, &Cmd::new("sysctl", ["-n", "x"])).expect_err("exit");
        assert_eq!(err.to_string(), "sysctl -n x exited 1: unknown oid");
    }

    #[test]
    fn fake_runner_matches_first_rule_and_records_calls() {
        let fake = FakeRunner::new();
        fake.on_stdout(match_prefix("ps", &["-o"]), "first").on_stdout(match_prefix("ps", &[]), "second");
        assert_eq!(output(&fake, &Cmd::new("ps", ["-o", "pid"])).expect("ps"), b"first");
        assert_eq!(output(&fake, &Cmd::new("ps", ["aux"])).expect("ps"), b"second");
        assert!(matches!(fake.run(&Cmd::new("top", ["-l1"])), Err(RunError::Unmatched { .. })));
        let calls: Vec<String> = fake.calls().iter().map(|c| c.name.clone()).collect();
        assert_eq!(calls, vec!["ps", "ps", "top"]);
    }
}

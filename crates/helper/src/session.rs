//! What the long-running sessions (`fs_usage`, `tcpdump`) share: Go's `context.WithTimeout`
//! for one session, the output buffer, the process seam and the real process behind it.

use std::io::{Read, Write};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

/// Why a session context is done (Go's `ctx.Err()`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Done {
    Canceled,
    DeadlineExceeded,
}

impl Done {
    /// Go's `context.Canceled` and `context.DeadlineExceeded` texts.
    pub fn text(self) -> &'static str {
        match self {
            Done::Canceled => "context canceled",
            Done::DeadlineExceeded => "context deadline exceeded",
        }
    }
}

/// Go's `context.WithTimeout(context.Background(), d)`: done when cancelled or when `d` has
/// passed. Cloning shares it.
#[derive(Clone, Default)]
pub struct SessionCtx {
    inner: Arc<(Mutex<Option<Done>>, Condvar)>,
}

impl SessionCtx {
    /// A context that is done after `timeout` unless cancelled first. A timer thread waits on
    /// it and exits as soon as it is done.
    pub fn with_timeout(timeout: Duration) -> SessionCtx {
        let ctx = SessionCtx::default();
        let timer = ctx.clone();
        std::thread::spawn(move || {
            let (lock, cv) = &*timer.inner;
            let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
            let (mut state, _) = cv.wait_timeout_while(guard, timeout, |s| s.is_none()).unwrap_or_else(PoisonError::into_inner);
            if state.is_none() {
                *state = Some(Done::DeadlineExceeded);
                cv.notify_all();
            }
        });
        ctx
    }

    /// A context that is done only when cancelled (for tests).
    pub fn background() -> SessionCtx {
        SessionCtx::default()
    }

    /// Whether `other` is this context (a clone of it).
    pub fn same(&self, other: &SessionCtx) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Go's `cancel()`.
    pub fn cancel(&self) {
        let (lock, cv) = &*self.inner;
        let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
        if state.is_none() {
            *state = Some(Done::Canceled);
        }
        cv.notify_all();
    }

    /// Go's `ctx.Err()`: `None` while running.
    pub fn err(&self) -> Option<Done> {
        *self.inner.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Blocks until the context is done (Go's `<-ctx.Done()`).
    pub fn wait(&self) -> Done {
        let (lock, cv) = &*self.inner;
        let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let state = cv.wait_while(guard, |s| s.is_none()).unwrap_or_else(PoisonError::into_inner);
        state.unwrap_or(Done::Canceled)
    }

    /// Waits up to `d` for the context to be done; whether it is.
    pub fn wait_timeout(&self, d: Duration) -> bool {
        let (lock, cv) = &*self.inner;
        let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (state, _) = cv.wait_timeout_while(guard, d, |s| s.is_none()).unwrap_or_else(PoisonError::into_inner);
        state.is_some()
    }
}

/// Go's `lockedBuffer`: what a session's process printed.
#[derive(Default)]
pub struct LockedBuffer(Mutex<Vec<u8>>);

impl LockedBuffer {
    pub fn append(&self, p: &[u8]) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(p);
    }

    /// Go's `string(b.buf)`.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
    }
}

/// A started session process (Go's `fsUsageProcess` / `netCaptureProcess`).
pub trait Process: Send {
    /// Blocks until the process has exited; the error is Go's `Cmd.Wait` text.
    fn wait(self: Box<Self>) -> Result<(), String>;
}

/// Where a session process's standard output goes.
pub enum Stdout {
    /// Into the session's buffer, with stderr (fs_usage).
    Buffer,
    /// Into the pre-created capture file (tcpdump).
    File(std::fs::File),
}

/// Starts a session's process (Go's `fsUsageStarter` / `netCaptureStarter`): `stdout` as asked,
/// stderr into `buf`, killed once `ctx` is done.
pub trait Starter: Send + Sync {
    fn start(
        &self,
        ctx: &SessionCtx,
        stdout: Stdout,
        buf: Arc<LockedBuffer>,
        name: &str,
        args: &[String],
    ) -> Result<Box<dyn Process>, String>;
}

/// Real processes (Go's `exec.CommandContext`).
pub struct OsStarter;

struct OsProcess {
    child: std::process::Child,
    ctx: SessionCtx,
    readers: Vec<std::thread::JoinHandle<()>>,
}

fn drain(mut r: impl Read + Send + 'static, buf: Arc<LockedBuffer>) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        loop {
            match r.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.append(&chunk[..n]),
            }
        }
    })
}

impl Starter for OsStarter {
    #[allow(clippy::disallowed_methods)] // the helper's sessions are real, killable processes
    fn start(
        &self,
        ctx: &SessionCtx,
        stdout: Stdout,
        buf: Arc<LockedBuffer>,
        name: &str,
        args: &[String],
    ) -> Result<Box<dyn Process>, String> {
        use std::process::Stdio;
        let mut cmd = std::process::Command::new(name);
        cmd.args(args).stdin(Stdio::null()).stderr(Stdio::piped());
        let to_buffer = matches!(stdout, Stdout::Buffer);
        match stdout {
            Stdout::Buffer => cmd.stdout(Stdio::piped()),
            Stdout::File(f) => cmd.stdout(Stdio::from(f)),
        };
        let mut child = cmd.spawn().map_err(|e| exec_error(name, &e))?;
        let mut readers = Vec::new();
        if to_buffer && let Some(out) = child.stdout.take() {
            readers.push(drain(out, Arc::clone(&buf)));
        }
        if let Some(err) = child.stderr.take() {
            readers.push(drain(err, buf));
        }
        Ok(Box::new(OsProcess { child, ctx: ctx.clone(), readers }))
    }
}

impl Process for OsProcess {
    fn wait(mut self: Box<Self>) -> Result<(), String> {
        let status = loop {
            match self.child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(e) => return Err(spectra_host::goerr::errno_text(&e)),
            }
            if self.ctx.wait_timeout(Duration::from_millis(20)) {
                let _ = self.child.kill();
                match self.child.wait() {
                    Ok(status) => break status,
                    Err(e) => return Err(spectra_host::goerr::errno_text(&e)),
                }
            }
        };
        for r in self.readers.drain(..) {
            let _ = r.join();
        }
        exit_error(status)
    }
}

/// Go's `exec.ExitError` text for a finished process: `exit status N` or `signal: <name>`.
pub fn exit_error(status: std::process::ExitStatus) -> Result<(), String> {
    use std::os::unix::process::ExitStatusExt;
    if status.success() {
        return Ok(());
    }
    if let Some(code) = status.code() {
        return Err(format!("exit status {code}"));
    }
    Err(format!("signal: {}", signal_name(status.signal().unwrap_or(0))))
}

/// Go's `syscall.Signal.String()` for the signals a session process ends with.
fn signal_name(sig: i32) -> String {
    match sig {
        1 => "hangup".into(),
        2 => "interrupt".into(),
        3 => "quit".into(),
        6 => "abort trap".into(),
        9 => "killed".into(),
        11 => "segmentation fault".into(),
        13 => "broken pipe".into(),
        15 => "terminated".into(),
        n => format!("signal {n}"),
    }
}

/// Go's `exec` start error: a missing program is `exec: "name": executable file not found in
/// $PATH`; anything else is `fork/exec name: <errno>`.
pub fn exec_error(name: &str, e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::NotFound && !name.contains('/') {
        return format!("exec: {}: executable file not found in $PATH", spectra_host::goerr::quote(name));
    }
    format!("fork/exec {name}: {}", spectra_host::goerr::errno_text(e))
}

/// A writer into a [`LockedBuffer`], for starters that hand out `io::Write`.
pub struct BufferWriter(pub Arc<LockedBuffer>);

impl Write for BufferWriter {
    fn write(&mut self, p: &[u8]) -> std::io::Result<usize> {
        self.0.append(p);
        Ok(p.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

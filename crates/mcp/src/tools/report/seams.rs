//! The command layer's seams as one tool call sees them (Go's `context` plumbing): sleeps end
//! when the call is cancelled (`hostload.SleepContext`), and a call that reports progress
//! announces the slow phases of `load` as they start (`loadProgress`).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use spectra_base::clock::Sleeper;
use spectra_base::fs::{DirEntry, FileInfo, Fs};
use spectra_base::proc::{Cmd, Output, RunError, Runner};
use spectra_cli::api::Ctx;
use spectra_host::process::PS_COLUMNS;

use crate::ctx::{CallCtx, Cancel};
use crate::wire::go_duration;

/// How often a sleep looks at the call's cancellation.
const SLICE: Duration = Duration::from_millis(20);

/// Waits `d` or until the call is cancelled, in slices of the inner sleeper.
struct CancelSleeper {
    inner: Arc<dyn Sleeper>,
    cancel: Cancel,
}

impl Sleeper for CancelSleeper {
    fn sleep(&self, d: Duration) {
        let mut left = d;
        while !left.is_zero() && !self.cancel.is_cancelled() {
            let step = left.min(SLICE);
            self.inner.sleep(step);
            left -= step;
        }
    }
}

/// Announces the CPU window before it is slept (Go: `sampling CPU for %s`).
struct StepSleeper {
    inner: Arc<dyn Sleeper>,
    call: CallCtx,
}

impl Sleeper for StepSleeper {
    fn sleep(&self, d: Duration) {
        self.call.step(&format!("sampling CPU for {}", go_duration(i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))));
        self.inner.sleep(d);
    }
}

const COLLECTING: &str = "collecting processes";

/// Announces a process collection on Linux: it starts by listing `/proc`.
struct StepFs {
    inner: Arc<dyn Fs>,
    call: CallCtx,
}

impl Fs for StepFs {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.inner.read(path)
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        if path == Path::new("/proc") {
            self.call.step(COLLECTING);
        }
        self.inner.read_dir(path)
    }

    fn read_dir_unsorted(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        self.inner.read_dir_unsorted(path)
    }

    fn metadata(&self, path: &Path) -> io::Result<FileInfo> {
        self.inner.metadata(path)
    }

    fn symlink_metadata(&self, path: &Path) -> io::Result<FileInfo> {
        self.inner.symlink_metadata(path)
    }

    fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        self.inner.read_link(path)
    }

    fn read_at(&self, path: &Path, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(path, offset, buf)
    }
}

/// Announces a process collection on macOS: it starts with the `ps` listing.
struct StepRunner {
    inner: Arc<dyn Runner>,
    call: CallCtx,
}

impl Runner for StepRunner {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        if cmd.name == "ps" && cmd.args.get(1).map(String::as_str) == Some(PS_COLUMNS) {
            self.call.step(COLLECTING);
        }
        self.inner.run(cmd)
    }

    fn run_streaming(&self, cmd: &Cmd, on_stdout: &mut dyn FnMut(&[u8])) -> Result<Output, RunError> {
        self.inner.run_streaming(cmd, on_stdout)
    }
}

/// The command layer's seams for one call: `base` with sleeps that a cancelled call cuts short,
/// and, when `steps` and the call reports progress, the load report's phases announced.
pub fn for_call(base: &Ctx, call: &CallCtx, steps: bool) -> Ctx {
    let mut ctx = base.clone();
    ctx.sleeper = Arc::new(CancelSleeper { inner: Arc::clone(&base.sleeper), cancel: call.cancel.clone() });
    if steps && call.progress.is_some() {
        ctx.sleeper = Arc::new(StepSleeper { inner: Arc::clone(&ctx.sleeper), call: call.clone() });
        ctx.fs = Arc::new(StepFs { inner: Arc::clone(&base.fs), call: call.clone() });
        ctx.runner = Arc::new(StepRunner { inner: Arc::clone(&base.runner), call: call.clone() });
    }
    ctx
}

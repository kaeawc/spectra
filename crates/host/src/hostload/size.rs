//! The live host's answers for [`super::source::HostLoad`]: the CPU count, the working
//! directory, and the bounded allocated-size walk of a root ([`crate::diskusage::walk`]: file
//! count, allocated bytes, and whether the time bound cut it short).
//! This is the one place that reads the real filesystem and clock for `load`.
#![allow(clippy::disallowed_methods)]

use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};

use spectra_base::clock::SystemClock;
use spectra_base::fs::OsFs;

use super::source::RootSize;
use crate::diskusage;

/// How long one root is walked, so a huge worktree cannot stall the load check.
pub const ROOT_SIZE_BOUND: Duration = Duration::from_secs(3);

/// Go's `runtime.NumCPU`: the CPUs this process may run on.
pub fn num_cpus() -> usize {
    spectra_sys::num_cpus()
}

/// Go's `os.Getwd`: `$PWD` when it names the current directory, else the kernel's answer.
pub fn getwd() -> Option<String> {
    if let Ok(pwd) = std::env::var("PWD")
        && pwd.starts_with('/')
        && let (Ok(dot), Ok(named)) = (std::fs::metadata("."), std::fs::metadata(&pwd))
        && dot.dev() == named.dev()
        && dot.ino() == named.ino()
    {
        return Some(pwd);
    }
    std::env::current_dir().ok().and_then(|p| p.into_os_string().into_string().ok())
}

/// Walks `path` with Go's `diskusage.Walk` and a [`ROOT_SIZE_BOUND`] deadline: a missing root is
/// an error; what cannot be read below it is skipped.
pub fn walk(path: &str) -> Result<RootSize, String> {
    let deadline = Instant::now() + ROOT_SIZE_BOUND;
    let cancelled = || Instant::now() >= deadline;
    let env = diskusage::Env { fs: &OsFs, clock: &SystemClock, cwd: &getwd, cancelled: &cancelled };
    match diskusage::walk(&env, path, &diskusage::Options { top: 1, ..diskusage::Options::default() }) {
        Ok(r) => Ok(RootSize { files: r.file_count, bytes: r.total_bytes, partial: r.partial }),
        Err(e) => Err(format!("size {path}: {e}")),
    }
}

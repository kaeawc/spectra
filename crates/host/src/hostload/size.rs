//! The live host's answers for [`super::source::HostLoad`]: the CPU count, the working
//! directory, and the bounded allocated-size walk of a root (the part of Go's `diskusage.Walk`
//! the load report uses: file count, allocated bytes, and whether the time bound cut it short).
//! This is the one place that reads the real filesystem and clock for `load`.
#![allow(clippy::disallowed_methods)]

use std::collections::HashSet;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use super::source::RootSize;
use crate::goerr;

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

/// Allocation, as Go's `statOf`: 512-byte blocks.
fn alloc(m: &std::fs::Metadata) -> u64 {
    m.blocks().saturating_mul(512)
}

struct Walk {
    deadline: Instant,
    root_dev: u64,
    seen: HashSet<(u64, u64)>,
    visited: HashSet<(u64, u64)>,
    files: i64,
    bytes: u64,
}

impl Walk {
    fn expired(&self) -> bool {
        Instant::now() >= self.deadline
    }

    fn add_file(&mut self, m: &std::fs::Metadata) -> u64 {
        if m.nlink() > 1 && !self.seen.insert((m.dev(), m.ino())) {
            return 0;
        }
        self.files += 1;
        alloc(m)
    }

    fn walk_dir(&mut self, path: &Path, m: &std::fs::Metadata) -> u64 {
        let mut total = alloc(m);
        let Ok(entries) = std::fs::read_dir(path) else { return total };
        for e in entries {
            if self.expired() {
                break;
            }
            let Ok(e) = e else { continue };
            let Ok(em) = std::fs::symlink_metadata(e.path()) else { continue };
            if em.is_dir() {
                if em.dev() != self.root_dev || !self.visited.insert((em.dev(), em.ino())) {
                    continue;
                }
                total = total.saturating_add(self.walk_dir(&e.path(), &em));
            } else {
                total = total.saturating_add(self.add_file(&em));
            }
        }
        total
    }
}

/// Walks `path`: a missing root is an error; what cannot be read below it is skipped.
pub fn walk(path: &str) -> Result<RootSize, String> {
    let root = Path::new(path);
    let m = std::fs::metadata(root).map_err(|e: io::Error| format!("size {path}: {}", goerr::path_error("stat", path, &e)))?;
    let mut w = Walk {
        deadline: Instant::now() + ROOT_SIZE_BOUND,
        root_dev: m.dev(),
        seen: HashSet::new(),
        visited: HashSet::new(),
        files: 0,
        bytes: 0,
    };
    w.bytes = if m.is_dir() {
        w.visited.insert((m.dev(), m.ino()));
        w.walk_dir(root, &m)
    } else {
        w.add_file(&m)
    };
    Ok(RootSize { files: w.files, bytes: w.bytes, partial: w.expired() })
}

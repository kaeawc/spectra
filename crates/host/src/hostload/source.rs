//! What `spectra load` reads about the machine that is neither a file nor a command: the CPU
//! count, the working directory roots are made absolute against, and the bounded size walk of a
//! root. The live host answers through [`HostLoad`]; recorded cases replay a [`FixedLoad`].

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde::{Deserialize, Serialize};

use crate::hostcpu::{self, Ticks};

/// A bounded walk of a root (Go's `RootSize`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RootSize {
    pub files: i64,
    pub bytes: u64,
    /// Set when the walk stopped at its time bound.
    pub partial: bool,
}

/// Where the load check's host facts come from.
pub trait LoadSource: Send + Sync {
    /// The logical CPU count (Go's `runtime.NumCPU`).
    fn cpus(&self) -> usize;
    /// The working directory (Go's `os.Getwd`); `None` when it cannot be read.
    fn cwd(&self) -> Option<String>;
    /// The files and allocated bytes under `path`, walked for at most
    /// [`super::size::ROOT_SIZE_BOUND`]. The error carries Go's text.
    fn root_size(&self, path: &str) -> Result<RootSize, String>;
    /// Free bytes on the volume holding `path` (unprivileged `f_bavail`).
    fn disk_free_bytes(&self, path: &str) -> Result<u64, String>;
    /// The host's cumulative CPU ticks now, for a host-wide CPU window. Linux reads
    /// `/proc/stat` through the filesystem seam, so only hosts that answer outside it
    /// (macOS, through Mach) supply ticks here.
    fn cpu_ticks(&self) -> Option<Ticks> {
        None
    }
}

/// The live host.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostLoad;

impl LoadSource for HostLoad {
    fn cpus(&self) -> usize {
        super::size::num_cpus()
    }

    fn cwd(&self) -> Option<String> {
        super::size::getwd()
    }

    fn root_size(&self, path: &str) -> Result<RootSize, String> {
        super::size::walk(path)
    }

    fn disk_free_bytes(&self, path: &str) -> Result<u64, String> {
        super::size::disk_free_bytes(path)
    }

    fn cpu_ticks(&self) -> Option<Ticks> {
        super::size::host_cpu_ticks()
    }
}

/// One recorded [`LoadSource::root_size`] answer.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct SizeAnswer {
    pub files: i64,
    pub bytes: u64,
    pub partial: bool,
    /// When set, the walk failed with this text.
    pub error: String,
}

/// One recorded [`LoadSource::disk_free_bytes`] answer.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct DiskAnswer {
    pub bytes: u64,
    /// When set, the read failed with this text.
    pub error: String,
}

/// A recorded host: its CPU count, working directory, root sizes, free disk space by path and
/// scripted host CPU tick samples. A path with no answer fails to walk or read.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct FixedLoad {
    pub cpus: usize,
    pub cwd: String,
    pub sizes: BTreeMap<String, SizeAnswer>,
    pub disk_free: BTreeMap<String, DiskAnswer>,
    /// Host CPU ticks, in [`hostcpu::from_mach`] order; each call takes the next, repeating the
    /// last.
    pub host_cpu_ticks: Vec<[u32; 4]>,
    /// How many recorded tick samples have been read; advances on each [`LoadSource::cpu_ticks`].
    #[serde(skip)]
    #[doc(hidden)]
    pub ticks_next: AtomicUsize,
}

impl Clone for FixedLoad {
    fn clone(&self) -> Self {
        FixedLoad {
            cpus: self.cpus,
            cwd: self.cwd.clone(),
            sizes: self.sizes.clone(),
            disk_free: self.disk_free.clone(),
            host_cpu_ticks: self.host_cpu_ticks.clone(),
            ticks_next: AtomicUsize::new(self.ticks_next.load(Ordering::SeqCst)),
        }
    }
}

impl PartialEq for FixedLoad {
    fn eq(&self, other: &Self) -> bool {
        self.cpus == other.cpus
            && self.cwd == other.cwd
            && self.sizes == other.sizes
            && self.disk_free == other.disk_free
            && self.host_cpu_ticks == other.host_cpu_ticks
    }
}

impl Eq for FixedLoad {}

impl LoadSource for FixedLoad {
    fn cpus(&self) -> usize {
        self.cpus
    }

    fn cwd(&self) -> Option<String> {
        (!self.cwd.is_empty()).then(|| self.cwd.clone())
    }

    fn root_size(&self, path: &str) -> Result<RootSize, String> {
        match self.sizes.get(path) {
            Some(a) if !a.error.is_empty() => Err(a.error.clone()),
            Some(a) => Ok(RootSize { files: a.files, bytes: a.bytes, partial: a.partial }),
            None => Err(format!("size {path}: no such file or directory")),
        }
    }

    fn disk_free_bytes(&self, path: &str) -> Result<u64, String> {
        match self.disk_free.get(path) {
            Some(a) if !a.error.is_empty() => Err(a.error.clone()),
            Some(a) => Ok(a.bytes),
            None => Err(format!("statvfs {path}: no such file or directory")),
        }
    }

    fn cpu_ticks(&self) -> Option<Ticks> {
        if self.host_cpu_ticks.is_empty() {
            return None;
        }
        let i = self.ticks_next.fetch_add(1, Ordering::SeqCst).min(self.host_cpu_ticks.len() - 1);
        Some(hostcpu::from_mach(self.host_cpu_ticks[i]))
    }
}

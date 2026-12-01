//! What `spectra load` reads about the machine that is neither a file nor a command: the CPU
//! count, the working directory roots are made absolute against, and the bounded size walk of a
//! root. The live host answers through [`HostLoad`]; recorded cases replay a [`FixedLoad`].

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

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

/// A recorded host: its CPU count, working directory and root sizes by path. A path with no
/// answer fails to walk.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct FixedLoad {
    pub cpus: usize,
    pub cwd: String,
    pub sizes: BTreeMap<String, SizeAnswer>,
}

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
}

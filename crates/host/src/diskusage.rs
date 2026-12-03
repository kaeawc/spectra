//! The largest directories and files under a path by allocated (on-disk) size (Go's
//! `internal/diskusage`).
//!
//! Sizes are `st_blocks * 512`, not the apparent length, so a sparse file reports what it really
//! occupies and the apparent size is shown only when it differs by more than 10%. The tree is
//! read through [`Fs`], so a walk replays from a fixture.

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashSet};
use std::io;
use std::path::Path;

use serde::Serialize;
use spectra_base::clock::Clock;
use spectra_base::fs::{FileInfo, FileType, Fs};

use crate::goerr;
use crate::hostload::resolve;
use crate::pressure::gopath;

const REASON_OTHER_FS: &str = "different filesystem";
const REASON_VISITED: &str = "already visited";

/// What to report; the zero value is the top 15 entries with no depth limit, staying on the root's
/// filesystem (Go's `Options`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Entries per list; `<= 0` means 15.
    pub top: i64,
    /// Deepest directory level reported (the root's children are 1); `<= 0` means unlimited.
    pub depth: i64,
    /// Omit reported entries smaller than this many allocated bytes.
    pub min_size: u64,
    /// Descend into directories on other filesystems.
    pub cross_mounts: bool,
}

/// A reported directory with its cumulative allocated size.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DirEntry {
    pub path: String,
    pub allocated_bytes: u64,
}

/// A reported file. `apparent_bytes` is set only when it differs from the allocation by more than
/// 10% (sparse or compressed files).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FileEntry {
    pub path: String,
    pub allocated_bytes: u64,
    #[serde(skip_serializing_if = "spectra_base::gojson::is_empty")]
    pub apparent_bytes: u64,
}

/// A path that could not be read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Unreadable {
    pub path: String,
    pub error: String,
}

/// A directory that was deliberately not descended into.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Skipped {
    pub path: String,
    pub reason: String,
}

/// The outcome of a walk (Go's `Result`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Result {
    pub root: String,
    #[serde(skip_serializing_if = "spectra_base::gojson::is_empty")]
    pub resolved_root: String,
    pub skipped: Vec<Skipped>,
    pub total_bytes: u64,
    pub file_count: i64,
    pub dir_count: i64,
    #[serde(rename = "top_dirs")]
    pub dirs: Vec<DirEntry>,
    #[serde(rename = "top_files")]
    pub files: Vec<FileEntry>,
    pub unreadable: Vec<Unreadable>,
    pub partial: bool,
    pub elapsed_ms: i64,
}

/// What a walk reads: the tree, the clock that times it, the working directory relative roots
/// resolve against (Go's `os.Getwd`), and whether the caller cancelled (Go's `ctx.Err() != nil`).
pub struct Env<'a> {
    pub fs: &'a dyn Fs,
    pub clock: &'a dyn Clock,
    pub cwd: &'a dyn Fn() -> Option<String>,
    pub cancelled: &'a dyn Fn() -> bool,
}

/// The allocation and identity of one entry (Go's `statOf` on Unix).
#[derive(Clone, Copy)]
struct FileStat {
    alloc: u64,
    dev: u64,
    ino: u64,
    nlink: u64,
}

fn stat_of(fi: &FileInfo) -> FileStat {
    FileStat { alloc: fi.blocks.saturating_mul(512), dev: fi.dev, ino: fi.ino, nlink: fi.nlink }
}

type Inode = (u64, u64);

/// An item ordered as Go's `less`: ascending by size, then descending by path, so the smallest
/// element is the one a full heap evicts.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Ranked<T> {
    size: u64,
    path: String,
    item: T,
}

impl<T: Eq> Ord for Ranked<T> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.size.cmp(&other.size).then_with(|| other.path.cmp(&self.path))
    }
}

impl<T: Eq> PartialOrd for Ranked<T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Keeps the `n` largest items (Go's `topN`).
struct TopN<T: Eq> {
    n: usize,
    heap: BinaryHeap<Reverse<Ranked<T>>>,
}

impl<T: Eq> TopN<T> {
    fn new(n: usize) -> Self {
        TopN { n, heap: BinaryHeap::new() }
    }

    fn push(&mut self, size: u64, path: &str, item: T) {
        let ranked = Ranked { size, path: path.to_string(), item };
        if self.heap.len() < self.n {
            self.heap.push(Reverse(ranked));
        } else if self.heap.peek().is_some_and(|min| min.0 < ranked) {
            self.heap.pop();
            self.heap.push(Reverse(ranked));
        }
    }

    /// The items, largest first.
    fn sorted(self) -> Vec<T> {
        let mut all: Vec<Ranked<T>> = self.heap.into_iter().map(|r| r.0).collect();
        all.sort_by(|a, b| b.cmp(a));
        all.into_iter().map(|r| r.item).collect()
    }
}

struct Walker<'a, 'e> {
    env: &'a Env<'e>,
    opts: Options,
    root_dev: u64,
    seen: HashSet<Inode>,
    visited: HashSet<Inode>,
    dirs: TopN<DirEntry>,
    files: TopN<FileEntry>,
    res: Result,
}

/// Measures `root`. A missing root is an error; everything below it that cannot be read is
/// recorded in [`Result::unreadable`]. If the walk is cancelled the partial result is returned with
/// `partial` set. The error carries Go's text.
pub fn walk(env: &Env<'_>, root: &str, opts: &Options) -> std::result::Result<Result, String> {
    let mut opts = *opts;
    if opts.top <= 0 {
        opts.top = 15;
    }
    let top = usize::try_from(opts.top).unwrap_or(usize::MAX);
    let start = env.clock.now();

    // The root is user-named, so following it (a stat) is not following a symlink found during the
    // walk. Entries keep the typed prefix.
    let fi = env.fs.metadata(Path::new(root)).map_err(|e| format!("stat {root}: {}", goerr::path_error("stat", root, &e)))?;
    let mut w = Walker {
        env,
        opts,
        root_dev: fi.dev,
        seen: HashSet::new(),
        visited: HashSet::new(),
        dirs: TopN::new(top),
        files: TopN::new(top),
        res: Result {
            root: root.to_string(),
            resolved_root: String::new(),
            skipped: Vec::new(),
            total_bytes: 0,
            file_count: 0,
            dir_count: 0,
            dirs: Vec::new(),
            files: Vec::new(),
            unreadable: Vec::new(),
            partial: false,
            elapsed_ms: 0,
        },
    };
    // Children are opened under the resolved root: joining onto the typed root would lexically
    // cancel a ".." that follows a symlink.
    let mut real_root = root.to_string();
    if let Ok(resolved) = resolve_root(env, root) {
        if resolved != gopath::clean(root) {
            w.res.resolved_root.clone_from(&resolved);
        }
        real_root = resolved;
    }
    let st = stat_of(&fi);
    if fi.file_type == FileType::Dir {
        w.visited.insert((st.dev, st.ino));
        w.res.total_bytes = w.walk_dir(root, &real_root, &fi, 0);
    } else {
        w.res.total_bytes = w.add_file(root, &fi);
    }
    w.res.dirs = w.dirs.sorted();
    w.res.files = w.files.sorted();
    w.res.partial = (env.cancelled)();
    let elapsed = env.clock.now().duration_since(start);
    w.res.elapsed_ms = elapsed.as_millis().try_into().unwrap_or(i64::MAX);
    Ok(w.res)
}

/// Go's `ResolveRoot`: the real absolute path of `root`, from the working directory `env.cwd`.
pub fn resolve_root(env: &Env<'_>, root: &str) -> std::result::Result<String, String> {
    let cwd = (env.cwd)().ok_or_else(|| "resolve cwd: getwd failed".to_string())?;
    resolve_root_from(env.fs, &cwd, root)
}

/// [`resolve_root`] from the working directory `cwd`. Symlink evaluation cleans `..`
/// lexically first, which is wrong after a symlink, so `..` components are applied to the
/// already-resolved prefix instead.
pub fn resolve_root_from(fs: &dyn Fs, cwd: &str, root: &str) -> std::result::Result<String, String> {
    let mut cur = resolve::eval_symlinks(fs, cwd).map_err(|e| format!("resolve cwd: {e}"))?;
    if root.starts_with('/') {
        cur = "/".to_string();
    }
    for c in root.split('/') {
        match c {
            "" | "." => {}
            ".." => cur = gopath::dir(&cur),
            _ => cur = resolve::eval_symlinks(fs, &gopath::join(&[&cur, c])).map_err(|e| format!("resolve {root}: {e}"))?,
        }
    }
    Ok(cur)
}

impl Walker<'_, '_> {
    fn cancelled(&self) -> bool {
        (self.env.cancelled)()
    }

    /// Takes both the display path and the real path used for I/O.
    fn walk_dir(&mut self, path: &str, real: &str, fi: &FileInfo, depth: i64) -> u64 {
        self.res.dir_count += 1;
        let mut total = stat_of(fi).alloc;
        total = total.saturating_add(self.read_entries(path, real, depth));
        let in_depth = self.opts.depth <= 0 || depth <= self.opts.depth;
        if depth > 0 && in_depth && total >= self.opts.min_size {
            self.dirs.push(total, path, DirEntry { path: path.to_string(), allocated_bytes: total });
        }
        total
    }

    fn read_entries(&mut self, path: &str, real: &str, depth: i64) -> u64 {
        let Some(entries) = self.list_dir(path, real) else { return 0 };
        let mut total = 0u64;
        for name in entries {
            if self.cancelled() {
                break;
            }
            total = total.saturating_add(self.walk_entry(path, real, &name, depth));
        }
        total
    }

    fn list_dir(&mut self, path: &str, real: &str) -> Option<Vec<String>> {
        if self.cancelled() {
            return Some(Vec::new());
        }
        // Go walks the directory in listing order (File.ReadDir), which decides which name of a
        // hard-linked file it meets first.
        match self.env.fs.read_dir_unsorted(Path::new(real)) {
            Ok(entries) => Some(entries.into_iter().map(|e| e.name).collect()),
            Err(e) => {
                let error = goerr::path_error("open", real, &e);
                self.res.unreadable.push(Unreadable { path: path.to_string(), error });
                None
            }
        }
    }

    fn walk_entry(&mut self, parent: &str, real_parent: &str, name: &str, depth: i64) -> u64 {
        let p = gopath::join(&[parent, name]);
        let rp = gopath::join(&[real_parent, name]);
        // lstat semantics: symlinks are not followed.
        let fi = match self.env.fs.symlink_metadata(Path::new(&rp)) {
            Ok(fi) => fi,
            Err(e) => {
                self.unreadable_entry(&p, &rp, &e);
                return 0;
            }
        };
        if fi.file_type != FileType::Dir {
            return self.add_file(&p, &fi);
        }
        let st = stat_of(&fi);
        if !self.opts.cross_mounts && st.dev != self.root_dev {
            self.res.skipped.push(Skipped { path: p, reason: REASON_OTHER_FS.to_string() });
            return 0;
        }
        if !self.visited.insert((st.dev, st.ino)) {
            self.res.skipped.push(Skipped { path: p, reason: REASON_VISITED.to_string() });
            return 0;
        }
        self.walk_dir(&p, &rp, &fi, depth + 1)
    }

    fn unreadable_entry(&mut self, p: &str, rp: &str, e: &io::Error) {
        self.res.unreadable.push(Unreadable { path: p.to_string(), error: goerr::path_error("lstat", rp, e) });
    }

    fn add_file(&mut self, p: &str, fi: &FileInfo) -> u64 {
        let st = stat_of(fi);
        if st.nlink > 1 && !self.seen.insert((st.dev, st.ino)) {
            return 0;
        }
        self.res.file_count += 1;
        if st.alloc >= self.opts.min_size {
            let apparent = fi.len;
            let apparent_bytes = if differs_by_10_pct(st.alloc, apparent) { apparent } else { 0 };
            self.files.push(st.alloc, p, FileEntry { path: p.to_string(), allocated_bytes: st.alloc, apparent_bytes });
        }
        st.alloc
    }
}

fn differs_by_10_pct(alloc: u64, apparent: u64) -> bool {
    let (base, small) = if apparent > alloc { (apparent, alloc) } else { (alloc, apparent) };
    base > 0 && (base - small).saturating_mul(10) > base
}

#[cfg(test)]
mod tests;

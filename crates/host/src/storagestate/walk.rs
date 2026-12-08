//! The on-disk usage of one directory tree (Go's `storagestate/walk.go`): sparse-aware
//! allocation (`st_blocks * 512`) of every non-directory entry, an inode with several hard links
//! counted once, symlinks sized as links and never followed, unreadable directories skipped.
//!
//! On the real filesystem on macOS each directory is read with `getattrlistbulk`
//! ([`spectra_sys::bulkdir`]), which returns a batch of entries with their allocation and inode
//! identity per call. Elsewhere, for an entry the bulk call could not fully describe, and for a
//! directory it could not list, the walk reads through [`Fs`] and sizes entries with one `lstat`
//! each; both paths give the same totals. Go also reads on a small worker pool; this walk is
//! sequential.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use spectra_base::fs::{FileInfo, FileType, Fs};
use spectra_sys::bulkdir::{BulkEntry, BulkReader, ObjType};

use crate::pressure::gopath;

/// The on-disk usage of one directory tree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TreeUsage {
    /// The allocation of every non-directory entry under the root, an inode with several hard links
    /// counted once.
    pub total: i64,
    /// `total` split by the root's immediate child directory name; files directly in the root are
    /// keyed `""`. An inode linked under two children belongs to whichever is seen first, so the
    /// parts sum to `total`.
    pub top: BTreeMap<String, i64>,
    /// Per path passed to [`walk_tree`], the usage beneath it. Each tracked subtree dedupes hard
    /// links only within itself.
    pub tracked: Vec<i64>,
    /// Directories that could not be opened or fully read (typically TCC-protected or
    /// permission-denied paths).
    pub skipped_dirs: i64,
}

/// Go's `diskBytes`: what a file occupies, from `st_blocks` in 512-byte units.
pub fn disk_bytes(fi: &FileInfo) -> i64 {
    blocks_bytes(fi.blocks)
}

fn blocks_bytes(blocks: u64) -> i64 {
    i64::try_from(blocks).unwrap_or(i64::MAX).saturating_mul(512)
}

type Inode = (u64, u64);

struct DirJob {
    path: String,
    top: String,
    /// Indexes into the tracked list of the subtrees this directory sits in.
    tracked: Vec<usize>,
}

struct Walker<'a> {
    fs: &'a dyn Fs,
    root: String,
    tracked: Vec<String>,
    /// Hard-link dedupe: scope -1 is the whole tree, `i >= 0` tracked subtree `i`.
    seen: HashSet<(i64, Inode)>,
    res: TreeUsage,
    /// `None` reads every directory through `fs` alone.
    bulk: Option<BulkReader>,
}

/// The usage of `root` and of each `tracked` path beneath it, from one traversal. A missing root
/// yields a zero result.
pub fn walk_tree(fs: &dyn Fs, root: &str, tracked: &[String]) -> TreeUsage {
    walk(fs, root, tracked, Some(BulkReader::new()))
}

/// [`walk_tree`] with one `lstat` per entry, never the bulk call: the reference the bulk walk is
/// tested against.
#[cfg(test)]
pub(crate) fn walk_tree_lstat(fs: &dyn Fs, root: &str, tracked: &[String]) -> TreeUsage {
    walk(fs, root, tracked, None)
}

fn walk(fs: &dyn Fs, root: &str, tracked: &[String], bulk: Option<BulkReader>) -> TreeUsage {
    let root = gopath::clean(root);
    let tracked: Vec<String> = tracked.iter().map(|t| gopath::clean(t)).collect();
    let res = TreeUsage { total: 0, top: BTreeMap::new(), tracked: vec![0; tracked.len()], skipped_dirs: 0 };
    let Ok(fi) = fs.symlink_metadata(Path::new(&root)) else { return res };
    let mut w = Walker { fs, root: root.clone(), tracked, seen: HashSet::new(), res, bulk };
    if fi.file_type != FileType::Dir {
        w.res.total = disk_bytes(&fi);
        w.res.top.insert(String::new(), w.res.total);
        for (i, p) in w.tracked.iter().enumerate() {
            if *p == root {
                w.res.tracked[i] = w.res.total;
            }
        }
        return w.res;
    }
    let first = DirJob { tracked: w.tracked_at(&root, &[]), path: root, top: String::new() };
    // LIFO keeps the queue shallow (depth-first) on wide trees, as Go's queue does.
    let mut queue = vec![first];
    while let Some(d) = queue.pop() {
        w.read_dir(&d, &mut queue);
    }
    w.res
}

impl Walker<'_> {
    /// `inherited` plus the tracked paths equal to `path`.
    fn tracked_at(&self, path: &str, inherited: &[usize]) -> Vec<usize> {
        let mut out = inherited.to_vec();
        out.extend(self.tracked.iter().enumerate().filter(|(_, p)| p.as_str() == path).map(|(i, _)| i));
        out
    }

    fn child(&self, d: &DirJob, name: &str) -> DirJob {
        // A name never holds a separator, so joining is plain concatenation onto a clean path.
        let path = if d.path == "." {
            name.to_string()
        } else if d.path.ends_with('/') {
            format!("{}{name}", d.path)
        } else {
            format!("{}/{name}", d.path)
        };
        let top = if d.path == self.root { name.to_string() } else { d.top.clone() };
        DirJob { tracked: self.tracked_at(&path, &d.tracked), path, top }
    }

    /// Sizes the files directly inside `d` and queues its subdirectories.
    fn read_dir(&mut self, d: &DirJob, queue: &mut Vec<DirJob>) {
        let mut scoped = vec![0i64; self.tracked.len()];
        let total = match self.bulk_listing(&d.path) {
            Some(entries) => self.read_dir_bulk(d, entries, queue, &mut scoped),
            None => self.read_dir_lstat(d, queue, &mut scoped),
        };
        self.res.total += total;
        *self.res.top.entry(d.top.clone()).or_insert(0) += total;
        for (slot, b) in self.res.tracked.iter_mut().zip(&scoped) {
            *slot += b;
        }
    }

    /// The directory at `path` from one bulk listing, sorted and filtered as [`Fs::read_dir`]
    /// sorts and filters (by name; names that are not UTF-8 skipped), so the walk meets entries,
    /// and so hard links, in the same order. `None` when this filesystem or directory cannot be
    /// read in bulk.
    fn bulk_listing(&mut self, path: &str) -> Option<Vec<(String, BulkEntry)>> {
        let host = self.fs.host_path(Path::new(path))?;
        let entries = self.bulk.as_mut()?.read_dir(&host).ok()?;
        let mut out: Vec<(String, BulkEntry)> =
            entries.into_iter().filter_map(|mut e| Some((String::from_utf8(std::mem::take(&mut e.name)).ok()?, e))).collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Some(out)
    }

    fn read_dir_bulk(&mut self, d: &DirJob, entries: Vec<(String, BulkEntry)>, queue: &mut Vec<DirJob>, scoped: &mut [i64]) -> i64 {
        let mut total = 0;
        for (name, e) in entries {
            if e.obj_type == Some(ObjType::Dir) {
                queue.push(self.child(d, &name));
                continue;
            }
            match (e.complete(), e.blocks, e.link) {
                (true, Some(blocks), Some((dev, ino, nlink))) => {
                    let linked = e.obj_type == Some(ObjType::File) && nlink > 1;
                    total += self.account(blocks_bytes(blocks), (dev, ino), linked, &d.tracked, scoped);
                }
                // The filesystem could not describe this entry in bulk; lstat it.
                _ => total += self.lstat_entry(d, &name, queue, scoped),
            }
        }
        total
    }

    /// An entry the bulk listing left incomplete: queued if `lstat` says it is a directory,
    /// otherwise sized as [`Walker::size_entry`] sizes it.
    fn lstat_entry(&mut self, d: &DirJob, name: &str, queue: &mut Vec<DirJob>, scoped: &mut [i64]) -> i64 {
        let path = self.entry_path(d, name);
        match self.fs.symlink_metadata(Path::new(&path)) {
            Ok(fi) if fi.file_type == FileType::Dir => {
                queue.push(self.child(d, name));
                0
            }
            Ok(fi) => self.size_info(d, &fi, scoped),
            Err(_) => 0,
        }
    }

    fn read_dir_lstat(&mut self, d: &DirJob, queue: &mut Vec<DirJob>, scoped: &mut [i64]) -> i64 {
        let Ok(entries) = self.fs.read_dir(Path::new(&d.path)) else {
            self.res.skipped_dirs += 1;
            return 0;
        };
        let mut total = 0;
        for e in entries {
            if e.file_type == FileType::Dir {
                queue.push(self.child(d, &e.name));
                continue;
            }
            total += self.size_entry(d, &e.name, scoped);
        }
        total
    }

    /// Sizes one non-directory entry as itself (an `lstat`); an entry that vanished or cannot be
    /// stat'd counts as zero.
    fn size_entry(&mut self, d: &DirJob, name: &str, scoped: &mut [i64]) -> i64 {
        let path = self.entry_path(d, name);
        let Ok(fi) = self.fs.symlink_metadata(Path::new(&path)) else { return 0 };
        self.size_info(d, &fi, scoped)
    }

    fn entry_path(&self, d: &DirJob, name: &str) -> String {
        if d.path == "." { name.to_string() } else { format!("{}/{name}", d.path.trim_end_matches('/')) }
    }

    fn size_info(&mut self, d: &DirJob, fi: &FileInfo, scoped: &mut [i64]) -> i64 {
        let linked = fi.file_type == FileType::File && fi.nlink > 1;
        self.account(disk_bytes(fi), (fi.dev, fi.ino), linked, &d.tracked, scoped)
    }

    /// Adds `b` bytes to each tracked subtree in `scopes` and returns the whole-tree contribution.
    /// A linked inode counts once per scope.
    fn account(&mut self, b: i64, id: Inode, linked: bool, scopes: &[usize], tracked: &mut [i64]) -> i64 {
        for &i in scopes {
            if !linked || self.first_sighting(i64::try_from(i).unwrap_or(i64::MAX), id) {
                tracked[i] += b;
            }
        }
        if linked && !self.first_sighting(-1, id) {
            return 0;
        }
        b
    }

    fn first_sighting(&mut self, scope: i64, id: Inode) -> bool {
        self.seen.insert((scope, id))
    }
}

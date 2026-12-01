//! A case's filesystem when file sizes, allocated blocks, inode identity and times matter.
//!
//! `root/` can hold the bytes a case reads, but a git checkout cannot hold what a disk walk
//! reports: a sparse file's `st_blocks`, a second hard link, an empty directory, a permission
//! denied, a time stamp. A case that needs them also has a `tree.json` manifest written by the
//! same Go test that recorded the case. [`TreeFs`] serves every path the manifest names from it
//! and everything else (file contents, paths it does not name) from `root/`.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use spectra_base::fs::{DirEntry, FileInfo, FileType, Fs, RootedFs};

/// One path of the manifest (Go's `ctNode` in `cmd/spectra/contract_storage_test.go`).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Node {
    pub path: String,
    /// `dir`, `file` or `symlink`.
    #[serde(rename = "type")]
    pub kind: String,
    pub size: u64,
    pub blocks: u64,
    pub nlink: u64,
    pub dev: u64,
    pub ino: u64,
    pub mtime: i64,
    pub mtime_nsec: u32,
    /// A symlink's target.
    pub target: String,
    /// A directory that cannot be opened, or a file that cannot be read (`EACCES`).
    pub denied: bool,
    /// Where the entry comes in its directory's listing: ascending, then by name, so a case can
    /// list a directory out of name order as a real readdir does.
    pub order: i64,
}

#[derive(Default, Deserialize)]
struct Manifest {
    /// The working directory relative paths resolve against.
    #[serde(default)]
    cwd: String,
    #[serde(default)]
    nodes: Vec<Node>,
}

/// The manifest over `root/`.
pub struct TreeFs {
    cwd: String,
    nodes: BTreeMap<String, Node>,
    root: RootedFs,
}

fn errno(code: i32) -> io::Error {
    io::Error::from_raw_os_error(code)
}

const ENOENT: i32 = 2;
const EACCES: i32 = 13;
const ENOTDIR: i32 = 20;
const EINVAL: i32 = 22;
const ELOOP: i32 = 62;

impl TreeFs {
    /// `manifest` is the bytes of `tree.json`, or `None` for a case without one.
    pub fn new(manifest: Option<&[u8]>, root: PathBuf) -> TreeFs {
        let m: Manifest = manifest.map(|b| serde_json::from_slice(b).unwrap_or_else(|e| panic!("tree.json: {e}"))).unwrap_or_default();
        let nodes = m.nodes.into_iter().map(|n| (n.path.clone(), n)).collect();
        TreeFs { cwd: m.cwd, nodes, root: RootedFs::new(root) }
    }

    /// The manifest key of `path`: absolute and cleaned, relative paths made absolute by the
    /// manifest's working directory.
    fn key(&self, path: &Path) -> String {
        let p = path.to_str().unwrap_or("");
        let joined = if p.starts_with('/') || self.cwd.is_empty() { p.to_string() } else { format!("{}/{p}", self.cwd) };
        let mut parts: Vec<&str> = Vec::new();
        for part in joined.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                _ => parts.push(part),
            }
        }
        format!("/{}", parts.join("/"))
    }

    fn info(n: &Node) -> FileInfo {
        let file_type = match n.kind.as_str() {
            "dir" => FileType::Dir,
            "symlink" => FileType::Symlink,
            _ => FileType::File,
        };
        FileInfo {
            file_type,
            len: n.size,
            mode: if file_type == FileType::Dir { 0o755 } else { 0o644 },
            modified: Some((n.mtime, n.mtime_nsec)),
            dev: n.dev,
            ino: n.ino,
            ctime: None,
            nlink: if n.nlink == 0 { 1 } else { n.nlink },
            uid: 0,
            blocks: n.blocks,
        }
    }

    /// Follows symlinks the way `stat` does; targets are absolute.
    fn resolve(&self, path: &Path) -> io::Result<&Node> {
        let mut key = self.key(path);
        for _ in 0..40 {
            let n = self.nodes.get(&key).ok_or_else(|| errno(ENOENT))?;
            if n.kind != "symlink" {
                return Ok(n);
            }
            key = n.target.clone();
        }
        Err(errno(ELOOP))
    }

    /// The manifest's children of `dir`, by name.
    fn children(&self, dir: &str) -> Vec<&Node> {
        let prefix = if dir == "/" { "/".to_string() } else { format!("{dir}/") };
        self.nodes.values().filter(|n| n.path.strip_prefix(&prefix).is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))).collect()
    }
}

impl Fs for TreeFs {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        if self.nodes.get(&self.key(path)).is_some_and(|n| n.denied && n.kind == "file") {
            return Err(errno(EACCES));
        }
        self.root.read(path)
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        let mut out = self.read_dir_unsorted(path)?;
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// The listing in each node's `order`, then by name.
    fn read_dir_unsorted(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        let key = self.key(path);
        let Some(n) = self.nodes.get(&key) else { return self.root.read_dir(path) };
        // A symlink to a directory opens as that directory.
        let n = if n.kind == "symlink" { self.resolve(path)? } else { n };
        if n.kind != "dir" {
            return Err(errno(ENOTDIR));
        }
        if n.denied {
            return Err(errno(EACCES));
        }
        let mut kids = self.children(&n.path);
        kids.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.path.cmp(&b.path)));
        Ok(kids
            .into_iter()
            .map(|c| DirEntry { name: c.path.rsplit('/').next().unwrap_or_default().to_string(), file_type: Self::info(c).file_type })
            .collect())
    }

    fn metadata(&self, path: &Path) -> io::Result<FileInfo> {
        if self.nodes.contains_key(&self.key(path)) {
            return self.resolve(path).map(Self::info);
        }
        self.root.metadata(path)
    }

    fn symlink_metadata(&self, path: &Path) -> io::Result<FileInfo> {
        match self.nodes.get(&self.key(path)) {
            Some(n) => Ok(Self::info(n)),
            None => self.root.symlink_metadata(path),
        }
    }

    fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        match self.nodes.get(&self.key(path)) {
            Some(n) if n.kind == "symlink" => Ok(PathBuf::from(&n.target)),
            Some(_) => Err(errno(EINVAL)),
            None => self.root.read_link(path),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> TreeFs {
        let manifest = br#"{"nodes":[
          {"path":"/a","type":"dir","blocks":8,"dev":1,"ino":2},
          {"path":"/a/f","type":"file","size":10,"blocks":8,"dev":1,"ino":3,"nlink":2,"mtime":100,"mtime_nsec":5},
          {"path":"/a/locked","type":"dir","denied":true},
          {"path":"/a/link","type":"symlink","target":"/a/f"},
          {"path":"/empty","type":"dir"}
        ]}"#;
        TreeFs::new(Some(manifest), PathBuf::from("/nonexistent-treefs-root"))
    }

    #[test]
    fn serves_stat_values_from_the_manifest() {
        let t = tree();
        let fi = t.symlink_metadata(Path::new("/a/f")).expect("stat");
        assert_eq!((fi.len, fi.blocks, fi.nlink, fi.ino, fi.modified), (10, 8, 2, 3, Some((100, 5))));
        assert_eq!(t.symlink_metadata(Path::new("/a/link")).expect("lstat").file_type, FileType::Symlink);
        assert_eq!(t.metadata(Path::new("/a/link")).expect("stat").ino, 3, "a stat follows the link");
        assert_eq!(t.symlink_metadata(Path::new("/empty")).expect("dir").nlink, 1, "nlink defaults to 1");
    }

    #[test]
    fn lists_children_sorted_and_refuses_what_the_manifest_denies() {
        let t = tree();
        let names: Vec<String> = t.read_dir(Path::new("/a")).expect("dir").into_iter().map(|e| e.name).collect();
        assert_eq!(names, vec!["f", "link", "locked"]);
        assert!(t.read_dir(Path::new("/empty")).expect("empty").is_empty(), "an empty directory survives git");
        assert_eq!(t.read_dir(Path::new("/a/locked")).expect_err("denied").raw_os_error(), Some(EACCES));
        assert_eq!(t.read_dir(Path::new("/a/f")).expect_err("file").raw_os_error(), Some(ENOTDIR));
        assert_eq!(t.read_link(Path::new("/a/link")).expect("link"), PathBuf::from("/a/f"));
    }

    #[test]
    fn falls_back_to_root_for_what_the_manifest_does_not_name() {
        let t = tree();
        assert!(t.read(Path::new("/proc/mounts")).is_err());
        assert!(t.metadata(Path::new("/nowhere")).is_err());
    }
}

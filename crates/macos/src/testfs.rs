//! An in-memory filesystem for unit tests: directories, files with a mode, symlinks and
//! unreadable directories. Every node's mtime is [`MTIME`].

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use spectra_base::fs::{DirEntry, FileInfo, FileType, Fs};

use crate::detect::gopath;

#[derive(Clone)]
enum Node {
    Dir { denied: bool },
    File { data: Vec<u8>, mode: u32 },
    Link(String),
}

/// Nodes by cleaned absolute path.
#[derive(Default)]
pub struct MemFs {
    nodes: Mutex<BTreeMap<String, Node>>,
}

/// The modification time (Unix seconds) every node reports.
pub const MTIME: i64 = 1_780_000_000;

fn errno(code: i32) -> io::Error {
    io::Error::from_raw_os_error(code)
}

impl MemFs {
    pub fn new() -> MemFs {
        MemFs::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Node>> {
        self.nodes.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn parents(&self, p: &str) {
        let mut cur = gopath::dir(&gopath::clean(p));
        let mut nodes = self.lock();
        while cur != "/" && cur != "." {
            nodes.entry(cur.clone()).or_insert(Node::Dir { denied: false });
            cur = gopath::dir(&cur);
        }
    }

    pub fn dir(&self, p: &str) -> &Self {
        self.parents(p);
        self.lock().entry(gopath::clean(p)).or_insert(Node::Dir { denied: false });
        self
    }

    /// A directory that cannot be listed (`EACCES`).
    pub fn denied(&self, p: &str) -> &Self {
        self.parents(p);
        self.lock().insert(gopath::clean(p), Node::Dir { denied: true });
        self
    }

    pub fn file(&self, p: &str, data: impl Into<Vec<u8>>) -> &Self {
        self.file_mode(p, data, 0o644)
    }

    pub fn file_mode(&self, p: &str, data: impl Into<Vec<u8>>, mode: u32) -> &Self {
        self.parents(p);
        self.lock().insert(gopath::clean(p), Node::File { data: data.into(), mode });
        self
    }

    pub fn link(&self, p: &str, target: &str) -> &Self {
        self.parents(p);
        self.lock().insert(gopath::clean(p), Node::Link(target.to_string()));
        self
    }

    fn raw(&self, p: &Path) -> io::Result<Node> {
        self.lock().get(&gopath::clean(p.to_str().unwrap_or(""))).cloned().ok_or_else(|| errno(2))
    }

    fn follow(&self, p: &Path) -> io::Result<Node> {
        let mut node = self.raw(p)?;
        for _ in 0..40 {
            match node {
                Node::Link(t) => node = self.raw(Path::new(&t))?,
                other => return Ok(other),
            }
        }
        Err(errno(62))
    }

    fn info(node: &Node) -> FileInfo {
        let (file_type, len, mode) = match node {
            Node::Dir { .. } => (FileType::Dir, 0, 0o755),
            Node::File { data, mode } => (FileType::File, data.len() as u64, *mode),
            Node::Link(t) => (FileType::Symlink, t.len() as u64, 0o777),
        };
        FileInfo {
            file_type,
            len,
            mode,
            modified: Some((MTIME, 0)),
            dev: 1,
            ino: 1,
            ctime: None,
            uid: 0,
            nlink: 1,
            blocks: len.div_ceil(4096) * 8,
        }
    }
}

impl Fs for MemFs {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        match self.follow(path)? {
            Node::File { data, .. } => Ok(data),
            _ => Err(errno(21)),
        }
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        match self.follow(path)? {
            Node::Dir { denied: true } => return Err(errno(13)),
            Node::Dir { .. } => {}
            _ => return Err(errno(20)),
        }
        let clean = gopath::clean(path.to_str().unwrap_or(""));
        let prefix = if clean == "/" { "/".to_string() } else { format!("{clean}/") };
        Ok(self
            .lock()
            .iter()
            .filter_map(|(k, v)| {
                let rest = k.strip_prefix(&prefix)?;
                (!rest.is_empty() && !rest.contains('/')).then(|| DirEntry { name: rest.to_string(), file_type: MemFs::info(v).file_type })
            })
            .collect())
    }

    fn metadata(&self, path: &Path) -> io::Result<FileInfo> {
        Ok(MemFs::info(&self.follow(path)?))
    }

    fn symlink_metadata(&self, path: &Path) -> io::Result<FileInfo> {
        Ok(MemFs::info(&self.raw(path)?))
    }

    fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        match self.raw(path)? {
            Node::Link(t) => Ok(PathBuf::from(t)),
            _ => Err(errno(22)),
        }
    }
}

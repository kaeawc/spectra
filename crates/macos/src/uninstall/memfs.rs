//! An in-memory filesystem for uninstall fixtures and recorded cases: owners and permission bits
//! per path (what a git checkout cannot hold), file contents, symlinks, and the renames and
//! `mkdir`s apply makes, applied to the tree and written to a [`Log`] instead of the disk.
//!
//! Its rules are the ones `cmd/spectra/contract_uninstall_test.go`'s `ctUninstallFS` follows, so
//! a case replays against the same tree Go ran on: reads follow symlinks (lstat does not);
//! relative paths resolve against `/`; a rename moves the entry and everything below it, and
//! fails with Go's errno text when the source is missing, the destination's folder is missing,
//! the destination exists, or the source is listed in [`MemFs::fail_rename`]; a `mkdir` fails
//! when anything exists there or the parent folder is missing, and the new folder belongs to the
//! fixture's user.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use spectra_base::fs::{DirEntry, FileInfo, FileType};
use spectra_host::pressure::gopath;

use super::fs::{Fs, Meta};
use crate::mutlog::{Log, Mutation, mode_text};

/// The modification time every fixture node carries (Go's `ctMTime`).
pub const FIXTURE_MTIME: i64 = 1_780_000_000;

/// One path of the tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub file_type: FileType,
    pub size: u64,
    pub blocks: u64,
    pub nlink: u64,
    pub dev: u64,
    pub ino: u64,
    pub mtime: i64,
    /// A symlink's target.
    pub target: String,
    /// A directory that cannot be opened (`EACCES`).
    pub denied: bool,
    pub uid: i64,
    pub gid: i64,
    /// Permission bits.
    pub perm: u32,
    /// A file's bytes; empty for one known by size only.
    pub content: Vec<u8>,
}

impl Default for Node {
    fn default() -> Self {
        Node {
            file_type: FileType::File,
            size: 0,
            blocks: 0,
            nlink: 1,
            dev: 1,
            ino: 0,
            mtime: FIXTURE_MTIME,
            target: String::new(),
            denied: false,
            uid: 0,
            gid: 0,
            perm: 0o644,
            content: Vec::new(),
        }
    }
}

struct State {
    nodes: BTreeMap<String, Node>,
    next_ino: u64,
}

/// The fixture filesystem. Build it with [`MemFs::new`] and [`MemFs::insert`] (or the
/// [`MemFs::dir`], [`MemFs::file`] and [`MemFs::link`] shorthands), then hand it to the planner.
pub struct MemFs {
    state: Mutex<State>,
    /// Where renames and `mkdir`s are logged.
    pub log: Log,
    /// Renames of these source paths fail with `EPERM`, as App Management or an immutable flag
    /// would make them.
    pub fail_rename: BTreeSet<String>,
    /// The owner of folders `mkdir` creates.
    pub uid: i64,
    pub gid: i64,
}

const ENOENT: i32 = 2;
const EACCES: i32 = 13;
const ENOTDIR: i32 = 20;
const EISDIR: i32 = 21;
const EINVAL: i32 = 22;

fn errno(code: i32) -> io::Error {
    io::Error::from_raw_os_error(code)
}

/// The tree key of `path`: absolute and cleaned, relative paths taken from `/`.
fn key(path: &str) -> String {
    if path.starts_with('/') { gopath::clean(path) } else { gopath::clean(&format!("/{path}")) }
}

fn key_of(path: &Path) -> String {
    key(path.to_str().unwrap_or(""))
}

impl MemFs {
    /// An empty tree with `/`, acting for `uid`/`gid`.
    pub fn new(uid: i64, gid: i64) -> MemFs {
        let mut nodes = BTreeMap::new();
        nodes.insert("/".to_string(), Node { file_type: FileType::Dir, perm: 0o755, blocks: 8, ino: 2, ..Node::default() });
        MemFs { state: Mutex::new(State { nodes, next_ino: 100 }), log: Log::new(), fail_rename: BTreeSet::new(), uid, gid }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds (or replaces) `path`, creating missing parent folders owned like it. A node with
    /// `ino` 0 gets the next free inode.
    pub fn insert(&self, path: &str, mut node: Node) {
        let path = key(path);
        let mut st = self.lock();
        let mut parents = Vec::new();
        let mut d = gopath::dir(&path);
        while !st.nodes.contains_key(&d) {
            parents.push(d.clone());
            d = gopath::dir(&d);
        }
        for p in parents.into_iter().rev() {
            st.next_ino += 1;
            let ino = st.next_ino;
            st.nodes
                .insert(p, Node { file_type: FileType::Dir, perm: 0o755, blocks: 8, ino, uid: node.uid, gid: node.gid, ..Node::default() });
        }
        if node.ino == 0 {
            st.next_ino += 1;
            node.ino = st.next_ino;
        }
        st.next_ino = st.next_ino.max(node.ino);
        st.nodes.insert(path, node);
    }

    /// A folder owned by the fixture's user.
    pub fn dir(&self, path: &str) {
        self.insert(path, Node { file_type: FileType::Dir, perm: 0o755, blocks: 8, uid: self.uid, gid: self.gid, ..Node::default() });
    }

    /// A file with `content`, owned by the fixture's user, allocating its size rounded up to 4 KiB.
    pub fn file(&self, path: &str, content: &[u8]) {
        let size = content.len() as u64;
        self.insert(
            path,
            Node { size, blocks: size.div_ceil(4096) * 8, uid: self.uid, gid: self.gid, content: content.to_vec(), ..Node::default() },
        );
    }

    /// A symbolic link to `target`.
    pub fn link(&self, path: &str, target: &str) {
        self.insert(
            path,
            Node {
                file_type: FileType::Symlink,
                size: target.len() as u64,
                perm: 0o755,
                uid: self.uid,
                gid: self.gid,
                target: target.to_string(),
                ..Node::default()
            },
        );
    }

    /// Changes the owner of `path` and everything below it.
    pub fn chown_tree(&self, path: &str, uid: i64, gid: i64) {
        let root = key(path);
        let prefix = format!("{}/", root.trim_end_matches('/'));
        for (p, n) in self.lock().nodes.iter_mut() {
            if *p == root || p.starts_with(&prefix) {
                n.uid = uid;
                n.gid = gid;
            }
        }
    }

    /// Changes one node's permission bits.
    pub fn chmod(&self, path: &str, perm: u32) {
        if let Some(n) = self.lock().nodes.get_mut(&key(path)) {
            n.perm = perm;
        }
    }

    /// Removes `path` and everything below it.
    pub fn remove_all(&self, path: &str) {
        let root = key(path);
        let prefix = format!("{}/", root.trim_end_matches('/'));
        self.lock().nodes.retain(|p, _| *p != root && !p.starts_with(&prefix));
    }

    /// Whether anything exists at `path` (lstat).
    pub fn has(&self, path: &str) -> bool {
        self.lock().nodes.contains_key(&key(path))
    }

    /// A copy of the node at `path` (lstat).
    pub fn node(&self, path: &str) -> Option<Node> {
        self.lock().nodes.get(&key(path)).cloned()
    }

    /// The names directly in `path`, sorted.
    pub fn children(&self, path: &str) -> Vec<String> {
        let st = self.lock();
        children_of(&st.nodes, &key(path)).into_iter().map(|(name, _)| name).collect()
    }

    /// The tree key `path` names once every symbolic link on the way is followed, as the kernel
    /// resolves a path: all components but the last always, the last only when `follow_last`.
    /// A missing last component still resolves (to where it would be).
    fn canonical(nodes: &BTreeMap<String, Node>, path: &str, follow_last: bool) -> io::Result<String> {
        let mut pending: Vec<String> = key(path).split('/').filter(|c| !c.is_empty()).map(str::to_string).collect();
        pending.reverse();
        let mut cur = "/".to_string();
        let mut hops = 0;
        while let Some(comp) = pending.pop() {
            if comp == ".." {
                cur = gopath::dir(&cur);
                continue;
            }
            let last = pending.is_empty();
            let cand = if cur == "/" { format!("/{comp}") } else { format!("{cur}/{comp}") };
            let Some(n) = nodes.get(&cand) else {
                if last {
                    return Ok(cand);
                }
                return Err(errno(ENOENT));
            };
            if n.file_type == FileType::Symlink && (!last || follow_last) {
                hops += 1;
                if hops > 40 {
                    return Err(io::Error::other("too many levels of symbolic links"));
                }
                let target = n.target.clone();
                if target.starts_with('/') {
                    cur = "/".to_string();
                }
                pending.extend(target.split('/').filter(|c| !c.is_empty() && *c != ".").rev().map(str::to_string));
                continue;
            }
            if !last && n.file_type != FileType::Dir {
                return Err(errno(ENOTDIR));
            }
            cur = cand;
        }
        Ok(cur)
    }

    /// The node `stat` sees (every link followed).
    fn resolve(nodes: &BTreeMap<String, Node>, path: &str) -> io::Result<(String, Node)> {
        let k = MemFs::canonical(nodes, path, true)?;
        nodes.get(&k).cloned().map(|n| (k, n)).ok_or_else(|| errno(ENOENT))
    }

    /// The node `lstat` sees (the last component not followed).
    fn lresolve(nodes: &BTreeMap<String, Node>, path: &str) -> io::Result<(String, Node)> {
        let k = MemFs::canonical(nodes, path, false)?;
        nodes.get(&k).cloned().map(|n| (k, n)).ok_or_else(|| errno(ENOENT))
    }

    fn info(n: &Node) -> FileInfo {
        FileInfo {
            file_type: n.file_type,
            len: n.size,
            mode: n.perm,
            modified: Some((n.mtime, 0)),
            dev: n.dev,
            ino: n.ino,
            ctime: None,
            uid: u32::try_from(n.uid).unwrap_or(0),
            nlink: n.nlink.max(1),
            blocks: n.blocks,
        }
    }

    fn log_op(&self, mut m: Mutation, err: Option<&io::Error>) {
        if let Some(e) = err {
            m.error = e.to_string();
        }
        self.log.push(m);
    }

    fn try_rename(&self, old: &str, new: &str) -> io::Result<()> {
        let fail = |text: &str, kind: io::ErrorKind| Err(io::Error::new(kind, format!("rename {old} {new}: {text}")));
        if self.fail_rename.contains(old) {
            return fail("operation not permitted", io::ErrorKind::PermissionDenied);
        }
        let mut st = self.lock();
        let (Ok(from), Ok(to)) = (MemFs::canonical(&st.nodes, old, false), MemFs::canonical(&st.nodes, new, false)) else {
            return fail("no such file or directory", io::ErrorKind::NotFound);
        };
        if !st.nodes.contains_key(&from) {
            return fail("no such file or directory", io::ErrorKind::NotFound);
        }
        match st.nodes.get(&gopath::dir(&to)) {
            None => return fail("no such file or directory", io::ErrorKind::NotFound),
            Some(p) if p.file_type != FileType::Dir => return fail("not a directory", io::ErrorKind::NotADirectory),
            Some(_) => {}
        }
        if st.nodes.contains_key(&to) {
            return fail("file exists", io::ErrorKind::AlreadyExists);
        }
        let prefix = format!("{from}/");
        let moving: Vec<String> = st.nodes.keys().filter(|p| **p == from || p.starts_with(&prefix)).cloned().collect();
        for p in moving {
            if let Some(n) = st.nodes.remove(&p) {
                st.nodes.insert(format!("{to}{}", &p[from.len()..]), n);
            }
        }
        Ok(())
    }

    fn try_mkdir(&self, path: &str, perm: u32) -> io::Result<()> {
        let fail = |text: &str, kind: io::ErrorKind| Err(io::Error::new(kind, format!("mkdir {path}: {text}")));
        let mut st = self.lock();
        let Ok(k) = MemFs::canonical(&st.nodes, path, false) else {
            return fail("no such file or directory", io::ErrorKind::NotFound);
        };
        if st.nodes.contains_key(&k) {
            return fail("file exists", io::ErrorKind::AlreadyExists);
        }
        match st.nodes.get(&gopath::dir(&k)) {
            None => return fail("no such file or directory", io::ErrorKind::NotFound),
            Some(p) if p.file_type != FileType::Dir => return fail("not a directory", io::ErrorKind::NotADirectory),
            Some(_) => {}
        }
        st.next_ino += 1;
        let ino = st.next_ino;
        st.nodes.insert(k, Node { file_type: FileType::Dir, perm, blocks: 8, ino, uid: self.uid, gid: self.gid, ..Node::default() });
        Ok(())
    }
}

fn children_of(nodes: &BTreeMap<String, Node>, dir: &str) -> Vec<(String, FileType)> {
    let prefix = if dir == "/" { "/".to_string() } else { format!("{dir}/") };
    nodes
        .range(prefix.clone()..)
        .take_while(|(p, _)| p.starts_with(&prefix))
        .filter_map(|(p, n)| {
            let rest = &p[prefix.len()..];
            (!rest.is_empty() && !rest.contains('/')).then(|| (rest.to_string(), n.file_type))
        })
        .collect()
}

impl spectra_base::fs::Fs for MemFs {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        let st = self.lock();
        let (_, n) = MemFs::resolve(&st.nodes, &key_of(path))?;
        if n.file_type == FileType::Dir {
            return Err(errno(EISDIR));
        }
        Ok(n.content)
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        let st = self.lock();
        let (resolved, n) = MemFs::resolve(&st.nodes, &key_of(path))?;
        if n.denied {
            return Err(errno(EACCES));
        }
        if n.file_type != FileType::Dir {
            return Err(errno(ENOTDIR));
        }
        let mut out: Vec<DirEntry> =
            children_of(&st.nodes, &resolved).into_iter().map(|(name, file_type)| DirEntry { name, file_type }).collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn metadata(&self, path: &Path) -> io::Result<FileInfo> {
        let st = self.lock();
        MemFs::resolve(&st.nodes, &key_of(path)).map(|(_, n)| MemFs::info(&n))
    }

    fn symlink_metadata(&self, path: &Path) -> io::Result<FileInfo> {
        MemFs::lresolve(&self.lock().nodes, &key_of(path)).map(|(_, n)| MemFs::info(&n))
    }

    fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        let (_, n) = MemFs::lresolve(&self.lock().nodes, &key_of(path))?;
        if n.file_type == FileType::Symlink { Ok(PathBuf::from(&n.target)) } else { Err(errno(EINVAL)) }
    }
}

impl Fs for MemFs {
    fn reader(&self) -> &dyn spectra_base::fs::Fs {
        self
    }

    fn meta(&self, path: &str) -> io::Result<Meta> {
        let (_, n) = MemFs::lresolve(&self.lock().nodes, path)?;
        Ok(Meta { file_type: n.file_type, perm: n.perm, uid: n.uid, gid: n.gid })
    }

    fn rename(&self, old: &str, new: &str) -> io::Result<()> {
        let res = self.try_rename(old, new);
        self.log_op(Mutation { op: "rename".into(), path: old.into(), to: new.into(), ..Mutation::default() }, res.as_ref().err());
        res
    }

    fn mkdir(&self, path: &str, perm: u32) -> io::Result<()> {
        let res = self.try_mkdir(path, perm);
        self.log_op(Mutation { op: "mkdir".into(), path: path.into(), mode: mode_text(perm), ..Mutation::default() }, res.as_ref().err());
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uninstall::fs::{eval_symlinks, read_file};

    #[test]
    fn renames_move_subtrees_and_log_in_order() {
        let fs = MemFs::new(501, 20);
        fs.dir("/Users/u/.Trash");
        fs.file("/Users/u/Library/Caches/com.x.y/a/b", b"data");
        fs.mkdir("/Users/u/.Trash/t", 0o700).expect("mkdir");
        fs.rename("/Users/u/Library/Caches/com.x.y", "/Users/u/.Trash/t/com.x.y").expect("rename");
        assert!(!fs.has("/Users/u/Library/Caches/com.x.y/a/b"));
        assert_eq!(read_file(&fs, "/Users/u/.Trash/t/com.x.y/a/b").expect("read"), b"data");
        let err = fs.mkdir("/Users/u/.Trash/t", 0o700).expect_err("exists");
        assert_eq!((err.kind(), err.to_string()), (io::ErrorKind::AlreadyExists, "mkdir /Users/u/.Trash/t: file exists".to_string()));
        let err = fs.rename("/Users/u/gone", "/Users/u/.Trash/x").expect_err("missing");
        assert_eq!(err.to_string(), "rename /Users/u/gone /Users/u/.Trash/x: no such file or directory");
        let ops: Vec<(String, String)> = fs.log.entries().into_iter().map(|m| (m.op, m.error)).collect();
        assert_eq!(ops.len(), 4);
        assert_eq!(ops[0], ("mkdir".to_string(), String::new()));
        assert!(!ops[3].1.is_empty(), "a failed attempt carries its error");
        assert_eq!(fs.node("/Users/u/.Trash/t").expect("new dir").uid, 501);
    }

    #[test]
    fn reads_follow_links_and_lstat_does_not() {
        let fs = MemFs::new(501, 20);
        fs.file("/real/f", b"x");
        fs.link("/Users/u/link", "/real");
        assert_eq!(read_file(&fs, "/Users/u/link/f").expect("read"), b"x");
        assert!(fs.meta("/Users/u/link").expect("lstat").is_symlink());
        assert_eq!(eval_symlinks(&fs, "/Users/u/link/f").expect("eval"), "/real/f");
        assert_eq!(eval_symlinks(&fs, "/Users/u/nope").expect_err("missing"), "lstat /Users/u/nope: no such file or directory");
        assert_eq!(read_file(&fs, "/real").expect_err("dir"), "read /real: is a directory");
    }
}

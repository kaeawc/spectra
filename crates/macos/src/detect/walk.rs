//! Directory walks over [`Fs`]: Go's `filepath.WalkDir` (sorted, depth first, symlinks not
//! followed) and the single bundle walk that sizes a tree (`treewalk.go`).

use std::io;
use std::path::Path;

use spectra_base::fs::{FileType, Fs};

use super::gopath;

/// One entry a walk visits (Go's `fs.DirEntry`): its name and type as the directory listing
/// reported it (the root's from `lstat`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub file_type: FileType,
}

impl Entry {
    pub fn is_dir(&self) -> bool {
        self.file_type == FileType::Dir
    }
}

/// What a walk callback tells the walk (Go's `fs.SkipAll` and `io.EOF` both end it here).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    Continue,
    Stop,
}

/// One `WalkDir` callback: the path, its entry (`None` when the root could not be `lstat`ed) and
/// the error a directory listing or the root's `lstat` returned.
pub struct Visit<'a> {
    pub path: &'a str,
    pub entry: Option<&'a Entry>,
    pub err: Option<&'a io::Error>,
}

/// Go's `filepath.WalkDir(root, fn)` over `fs`.
pub fn walk_dir(fs: &dyn Fs, root: &str, f: &mut dyn FnMut(Visit<'_>) -> Flow) {
    match fs.symlink_metadata(Path::new(root)) {
        Err(e) => {
            f(Visit { path: root, entry: None, err: Some(&e) });
        }
        Ok(info) => {
            let entry = Entry { name: gopath::base(root), file_type: info.file_type };
            walk_entry(fs, root, &entry, f);
        }
    }
}

fn walk_entry(fs: &dyn Fs, path: &str, entry: &Entry, f: &mut dyn FnMut(Visit<'_>) -> Flow) -> Flow {
    if f(Visit { path, entry: Some(entry), err: None }) == Flow::Stop {
        return Flow::Stop;
    }
    if !entry.is_dir() {
        return Flow::Continue;
    }
    let children = match fs.read_dir(Path::new(path)) {
        Ok(c) => c,
        Err(e) => return f(Visit { path, entry: Some(entry), err: Some(&e) }),
    };
    for c in children {
        let child = Entry { name: c.name.clone(), file_type: c.file_type };
        if walk_entry(fs, &gopath::join(&[path, &c.name]), &child, f) == Flow::Stop {
            return Flow::Stop;
        }
    }
    Flow::Continue
}

/// One recorded `WalkDir` callback (Go's `pythonWalkEntry`).
#[derive(Clone, Debug)]
pub struct Walked {
    pub path: String,
    pub entry: Entry,
}

/// Every callback of `WalkDir(root)` up to (not including) the first error, which would have
/// ended the per-root walks the Python scan replays.
pub fn entries(fs: &dyn Fs, root: &str) -> Vec<Walked> {
    let mut out = Vec::new();
    walk_dir(fs, root, &mut |v| match (v.err, v.entry) {
        (None, Some(e)) => {
            out.push(Walked { path: v.path.to_string(), entry: e.clone() });
            Flow::Continue
        }
        _ => Flow::Stop,
    });
    out
}

/// What one walk of a bundle yields (Go's `bundleTree`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BundleTree {
    /// Allocated bytes (blocks × 512) of every regular file.
    pub actual: i64,
    /// The files' logical size.
    pub apparent: i64,
    /// `.jar` entries under `Contents`.
    pub jars: i64,
    /// The directory holding the first `libjvm.dylib` under `Contents/` in lexical depth-first
    /// order, or "".
    pub libjvm_dir: String,
}

/// Visits every non-directory entry under `root` (or `root` itself when it is not a directory)
/// with whether it is a regular file and its allocated and apparent sizes. Symlinks are not
/// followed; unreadable directories are skipped; an entry that cannot be `lstat`ed is visited
/// with no size. The order is unspecified (Go's `walkNonDirsWith`).
pub fn walk_non_dirs(fs: &dyn Fs, root: &str, visit: &mut dyn FnMut(&str, &str, bool, i64, i64)) {
    let Ok(info) = fs.symlink_metadata(Path::new(root)) else { return };
    if info.file_type != FileType::Dir {
        let regular = info.file_type == FileType::File;
        visit(root, &gopath::base(root), regular, disk_bytes(info.blocks), size(info.len));
        return;
    }
    let mut stack = vec![gopath::clean(root)];
    while let Some(dir) = stack.pop() {
        let Ok(children) = fs.read_dir(Path::new(&dir)) else { continue };
        for c in children {
            let p = format!("{dir}/{}", c.name);
            if c.file_type == FileType::Dir {
                stack.push(p);
                continue;
            }
            match fs.symlink_metadata(Path::new(&p)) {
                Ok(fi) => visit(&p, &c.name, fi.file_type == FileType::File, disk_bytes(fi.blocks), size(fi.len)),
                Err(_) => visit(&p, &c.name, false, 0, 0),
            }
        }
    }
}

fn disk_bytes(blocks: u64) -> i64 {
    i64::try_from(blocks.saturating_mul(512)).unwrap_or(i64::MAX)
}

fn size(len: u64) -> i64 {
    i64::try_from(len).unwrap_or(i64::MAX)
}

/// Go's `bundleTreeStats`: one walk for the size totals, the `.jar` count and the bundled JVM.
pub fn bundle_tree_stats(fs: &dyn Fs, app_path: &str) -> BundleTree {
    let root = gopath::clean(app_path);
    let contents = format!("{root}/Contents");
    let contents_slash = format!("{contents}/");
    let mut t = BundleTree::default();
    let mut jvm_file = String::new();
    walk_non_dirs(fs, app_path, &mut |path, name, regular, actual, apparent| {
        if path.starts_with(&contents) {
            if name.ends_with(".jar") {
                t.jars += 1;
            }
            if name == "libjvm.dylib" && path.starts_with(&contents_slash) && (jvm_file.is_empty() || path_before(path, &jvm_file)) {
                jvm_file = path.to_string();
            }
        }
        if regular {
            t.actual += actual;
            t.apparent += apparent;
        }
    });
    if let Some(i) = jvm_file.rfind('/') {
        t.libjvm_dir = jvm_file[..i].to_string();
    }
    t
}

/// Go's `treeBytes`: the allocated bytes of every regular file under `root`.
pub fn tree_bytes(fs: &dyn Fs, root: &str) -> i64 {
    let mut actual = 0;
    walk_non_dirs(fs, root, &mut |_, _, regular, a, _| {
        if regular {
            actual += a;
        }
    });
    actual
}

/// Whether `a` precedes `b` in a lexical depth-first walk, which compares paths component by
/// component (so `a/b` < `a-b` although `/` sorts after `-`).
pub fn path_before(a: &str, b: &str) -> bool {
    let (mut a, mut b) = (a, b);
    while !a.is_empty() && !b.is_empty() {
        let (ac, ar) = a.split_once('/').unwrap_or((a, ""));
        let (bc, br) = b.split_once('/').unwrap_or((b, ""));
        if ac != bc {
            return ac < bc;
        }
        a = ar;
        b = br;
    }
    a.is_empty() && !b.is_empty()
}

//! The uninstall filesystem seam (Go's `uninstall.FS`). Every read is lstat-based, so a symlink
//! item is treated as the link and never its target; the two changes apply makes (a rename into
//! the Trash and the one new Trash folder) go through [`Fs::rename`] and [`Fs::mkdir`], so a
//! fixture ([`super::memfs::MemFs`]) records them instead of touching the disk.

use std::io;
use std::path::Path;

use spectra_base::clock::Clock;
use spectra_base::fs::{DirEntry, FileType, OsFs};
use spectra_host::diskusage;
use spectra_host::goerr;
use spectra_host::pressure::gopath;

/// The lstat view of a path: it never follows a final symlink. `perm` is the permission bits
/// (Go's `Mode.Perm()`); `uid` and `gid` are -1 when unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Meta {
    pub file_type: FileType,
    pub perm: u32,
    pub uid: i64,
    pub gid: i64,
}

impl Meta {
    /// Whether the path itself is a symbolic link.
    pub fn is_symlink(&self) -> bool {
        self.file_type == FileType::Symlink
    }

    pub fn is_dir(&self) -> bool {
        self.file_type == FileType::Dir
    }
}

/// The filesystem the planner reads and apply changes. Errors from [`Fs::rename`] and
/// [`Fs::mkdir`] carry Go's full error text (`rename <old> <new>: <errno>`, `mkdir <path>:
/// <errno>`) as their message and the matching [`io::ErrorKind`].
pub trait Fs: Send + Sync {
    /// Reads, directory listings, lstat and readlink.
    fn reader(&self) -> &dyn spectra_base::fs::Fs;
    /// The lstat view of `path`, with its owner.
    fn meta(&self, path: &str) -> io::Result<Meta>;
    fn rename(&self, old: &str, new: &str) -> io::Result<()>;
    /// Creates one directory and fails if anything already exists there.
    fn mkdir(&self, path: &str, perm: u32) -> io::Result<()>;
}

/// Go's `exists`.
pub fn exists(f: &dyn Fs, path: &str) -> bool {
    f.meta(path).is_ok()
}

/// Go's `isDir` (lstat: a symlink to a directory is not one).
pub fn is_dir(f: &dyn Fs, path: &str) -> bool {
    f.meta(path).is_ok_and(|m| m.is_dir())
}

/// Go's `os.ReadDir` through the seam: entries sorted by name.
pub fn read_dir(f: &dyn Fs, path: &str) -> io::Result<Vec<DirEntry>> {
    f.reader().read_dir(Path::new(path))
}

/// `EISDIR`, the same number on macOS and Linux.
const EISDIR: i32 = 21;

/// Go's `os.ReadFile(filepath.Clean(path))`; the error is Go's `open <path>: <errno>` (`read` for
/// a directory, which opens but cannot be read).
pub fn read_file(f: &dyn Fs, path: &str) -> Result<Vec<u8>, String> {
    let p = gopath::clean(path);
    f.reader().read(Path::new(&p)).map_err(|e| {
        let op = if e.raw_os_error() == Some(EISDIR) { "read" } else { "open" };
        goerr::path_error(op, &p, &e)
    })
}

/// Go's `os.Readlink`.
pub fn readlink(f: &dyn Fs, path: &str) -> Result<String, String> {
    let target = f.reader().read_link(Path::new(path)).map_err(|e| goerr::path_error("readlink", path, &e))?;
    target.to_str().map(str::to_string).ok_or_else(|| format!("readlink {path}: not UTF-8"))
}

/// Go's `canWrite`: whether uid (with gids) holds write permission on a path with meta `m`,
/// judged from the mode bits.
pub fn can_write(m: &Meta, uid: i64, gids: &[i64]) -> bool {
    if uid == 0 {
        return true;
    }
    if m.uid == uid {
        return m.perm & 0o200 != 0;
    }
    if gids.contains(&m.gid) {
        return m.perm & 0o020 != 0;
    }
    m.perm & 0o002 != 0
}

/// Go's `removable`: the user owns the path, can write its parent, and (for a directory, whose
/// `..` entry changes) can write the directory itself. It never tries.
pub fn removable(f: &dyn Fs, path: &str, m: &Meta, uid: i64, gids: &[i64]) -> bool {
    if uid == 0 || m.uid != uid {
        return false;
    }
    match f.meta(&gopath::dir(path)) {
        Ok(parent) if can_write(&parent, uid, gids) => {}
        _ => return false,
    }
    !(m.is_dir() && !can_write(m, uid, gids))
}

/// Go's `FS.Size`: allocated bytes, the link itself for a symlink and the whole tree (not
/// following symlinks) for a directory.
pub fn size(f: &dyn Fs, clock: &dyn Clock, path: &str) -> u64 {
    let Ok(fi) = f.reader().symlink_metadata(Path::new(path)) else { return 0 };
    if fi.file_type != FileType::Dir {
        if fi.blocks > 0 {
            return fi.blocks.saturating_mul(512);
        }
        if fi.file_type == FileType::File && fi.len > 0 {
            return fi.len;
        }
        return 0;
    }
    let cwd = || None;
    let cancelled = || false;
    let env = diskusage::Env { fs: f.reader(), clock, cwd: &cwd, cancelled: &cancelled };
    diskusage::walk(&env, path, &diskusage::Options { top: 1, ..diskusage::Options::default() }).map_or(0, |r| r.total_bytes)
}

/// The index of the last `/` in `dest` at or after `from`.
fn last_sep(dest: &str, from: usize) -> Option<usize> {
    dest.rfind('/').filter(|&r| r >= from)
}

/// Go's `filepath.EvalSymlinks` (`walkSymlinks`) on Unix, with Go's error texts: every component
/// must exist; `..` after a symlink applies to the resolved prefix; more than 255 links is an
/// error.
pub fn eval_symlinks(f: &dyn Fs, path: &str) -> Result<String, String> {
    let fs = f.reader();
    let mut path = path.to_string();
    let vol_len = usize::from(path.starts_with('/'));
    let vol = path[..vol_len].to_string();
    let mut dest = vol.clone();
    let mut links = 0;
    let mut start = vol_len;
    while start < path.len() {
        let bytes = path.as_bytes();
        while start < bytes.len() && bytes[start] == b'/' {
            start += 1;
        }
        let mut end = start;
        while end < bytes.len() && bytes[end] != b'/' {
            end += 1;
        }
        if end == start {
            break;
        }
        let comp = path[start..end].to_string();
        if comp == "." {
            start = end;
            continue;
        }
        if comp == ".." {
            match last_sep(&dest, vol_len) {
                Some(r) if &dest[r + 1..] != ".." => dest.truncate(r),
                _ => {
                    if dest.len() > vol_len {
                        dest.push('/');
                    }
                    dest.push_str("..");
                }
            }
            start = end;
            continue;
        }
        if !dest.is_empty() && !dest.ends_with('/') {
            dest.push('/');
        }
        dest.push_str(&comp);
        let fi = fs.symlink_metadata(Path::new(&dest)).map_err(|e| goerr::path_error("lstat", &dest, &e))?;
        if fi.file_type != FileType::Symlink {
            if fi.file_type != FileType::Dir && end < path.len() {
                return Err("not a directory".to_string());
            }
            start = end;
            continue;
        }
        links += 1;
        if links > 255 {
            return Err("EvalSymlinks: too many links".to_string());
        }
        let link = readlink(f, &dest)?;
        path = format!("{link}{}", &path[end..]);
        if link.starts_with('/') {
            dest = "/".to_string();
            end = 1;
        } else {
            match last_sep(&dest, vol_len) {
                Some(r) => dest.truncate(r),
                None => dest = vol.clone(),
            }
            end = 0;
        }
        start = end;
    }
    Ok(gopath::clean(&dest))
}

/// Go's `filepath.Ext`: the suffix from the last dot in the final element.
pub fn ext(path: &str) -> &str {
    let bytes = path.as_bytes();
    let mut i = bytes.len();
    while i > 0 && bytes[i - 1] != b'/' {
        i -= 1;
        if bytes[i] == b'.' {
            return &path[i..];
        }
    }
    ""
}

/// The real filesystem.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsUninstallFs;

/// Go's error text for an OS error: `<op> <path>: <errno>`, kind kept.
fn os_err(e: &io::Error, text: String) -> io::Error {
    io::Error::new(e.kind(), text)
}

impl Fs for OsUninstallFs {
    fn reader(&self) -> &dyn spectra_base::fs::Fs {
        &OsFs
    }

    #[allow(clippy::disallowed_methods)] // the real filesystem's owner bits
    fn meta(&self, path: &str) -> io::Result<Meta> {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(path)?;
        let t = m.file_type();
        let file_type = if t.is_symlink() {
            FileType::Symlink
        } else if t.is_dir() {
            FileType::Dir
        } else if t.is_file() {
            FileType::File
        } else {
            FileType::Other
        };
        Ok(Meta { file_type, perm: m.mode() & 0o777, uid: i64::from(m.uid()), gid: i64::from(m.gid()) })
    }

    fn rename(&self, old: &str, new: &str) -> io::Result<()> {
        // A rename moves a symlink as the link and never copies; across filesystems it fails.
        std::fs::rename(old, new).map_err(|e| os_err(&e, format!("rename {old} {new}: {}", goerr::errno_text(&e))))
    }

    fn mkdir(&self, path: &str, perm: u32) -> io::Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(perm).create(path).map_err(|e| os_err(&e, goerr::path_error("mkdir", path, &e)))
    }
}

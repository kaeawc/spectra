//! Who holds a path open on Linux, from `/proc` (Go's `procfs.go`): fd, cwd and executable links,
//! matched by device and inode so a deleted-and-recreated file is not confused with the live one.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::ErrorKind;
use std::path::Path;

use spectra_base::fs::{FileInfo, Fs};

use super::{HOLD_CWD, HOLD_FD, HOLD_TXT, Holder};
use crate::goerr::parse_int;
use crate::pressure::gopath;

const S_IFMT: u32 = 0o170000;
const S_IFSOCK: u32 = 0o140000;

/// `os.SameFile`: the same device and inode. An inode of 0 names nothing.
pub(super) fn same_file(a: &FileInfo, b: &FileInfo) -> bool {
    a.ino != 0 && a.ino == b.ino && a.dev == b.dev
}

fn is_socket(fi: &FileInfo) -> bool {
    fi.mode & S_IFMT == S_IFSOCK
}

fn readlink(fs: &dyn Fs, p: &str) -> std::io::Result<String> {
    fs.read_link(Path::new(p)).map(|t| t.to_string_lossy().into_owned())
}

/// Decides whether a `/proc` link refers to the queried path (Go's `pathMatcher`).
struct PathMatcher<'a> {
    fs: &'a dyn Fs,
    paths: &'a [String],
    /// Identity of the queried path, unknown when it cannot be stat-ed.
    reference: Option<FileInfo>,
    /// `socket:[inode]` links of unix sockets bound to the paths.
    socks: BTreeSet<String>,
    /// `socket:[inode]` links of sockets bound to a relative name whose base name equals the
    /// queried one, mapped to that name.
    rel: BTreeMap<String, String>,
    /// The distinct processes accepted through a relative-bound socket: one process holding
    /// several such sockets (a listener plus its accepted connections) is a single candidate.
    rel_hits: RefCell<HashSet<i64>>,
}

/// The process being scanned.
struct Scan<'a> {
    dir: &'a str,
    pid: i64,
}

impl<'a> PathMatcher<'a> {
    fn new(fs: &'a dyn Fs, procfs: &str, paths: &'a [String]) -> PathMatcher<'a> {
        let (socks, rel) = unix_socket_links(fs, procfs, paths);
        let reference = paths.first().and_then(|p| fs.metadata(Path::new(p)).ok());
        PathMatcher { fs, paths, reference, socks, rel, rel_hits: RefCell::new(HashSet::new()) }
    }

    fn matches(&self, scan: &Scan<'_>, link: &str) -> bool {
        self.matches_link(scan, link).0
    }

    /// Compares by device and inode when the link target is a file path, so a descriptor on an
    /// unlinked file is not mistaken for a new file created at the same path and descriptors
    /// opened via another hard link still match. `denied` reports a permission failure reading
    /// the link; a vanished link (the fd closed mid-scan) is not a denial.
    fn matches_link(&self, scan: &Scan<'_>, link: &str) -> (bool, bool) {
        let t = match readlink(self.fs, link) {
            Ok(t) => t,
            Err(e) => return (false, e.kind() == ErrorKind::PermissionDenied),
        };
        if let Some(name) = self.rel.get(&t) {
            let (ok, denied) = self.relative_socket_matches(scan, name);
            if ok {
                self.rel_hits.borrow_mut().insert(scan.pid);
            }
            return (ok, denied);
        }
        (self.matches_target(link, &t), false)
    }

    /// Resolves a relative bound name against the holder's current directory, which only proves
    /// where it bound if it never changed directory afterwards. The kernel exposes no link from a
    /// socket inode to its filesystem inode, so a process that bound elsewhere and then moved
    /// into the queried directory is indistinguishable here; [`proc_path_holders`] reports that
    /// as ambiguous when more than one such candidate is accepted.
    fn relative_socket_matches(&self, scan: &Scan<'_>, name: &str) -> (bool, bool) {
        let Some(reference) = self.reference.as_ref().filter(|r| is_socket(r)) else { return (false, false) };
        let cwd = match readlink(self.fs, &gopath::join(&[scan.dir, "cwd"])) {
            Ok(c) => c,
            Err(e) => return (false, e.kind() == ErrorKind::PermissionDenied),
        };
        if cwd.ends_with(" (deleted)") {
            return (false, false);
        }
        // Not a lexical join: cleaning would fold "link/.." away, but the kernel resolved the
        // symlink before applying "..".
        let abs = format!("{cwd}/{name}");
        if !has_dot_dot(name) && self.paths.contains(&gopath::clean(&abs)) {
            return (true, false);
        }
        if let Ok(fi) = self.fs.metadata(Path::new(&abs))
            && is_socket(&fi)
            && same_file(reference, &fi)
        {
            return (true, false);
        }
        (false, false)
    }

    fn matches_target(&self, link: &str, t: &str) -> bool {
        if self.socks.contains(t) {
            return true;
        }
        let (name, deleted) = match t.strip_suffix(" (deleted)") {
            Some(n) => (n, true),
            None => (t, false),
        };
        if !name.starts_with('/') {
            return false;
        }
        if let Some(reference) = &self.reference
            && let Ok(fi) = self.fs.metadata(Path::new(link))
            && same_file(reference, &fi)
        {
            return true;
        }
        !deleted && self.paths.iter().any(|p| p == name)
    }
}

fn has_dot_dot(name: &str) -> bool {
    name.split('/').any(|c| c == "..")
}

/// Go's `unixSocketLinks`: resolves bound socket paths through `/proc/net/unix` (Num RefCount
/// Protocol Flags Type St Inode Path) because an fd on a socket links to `socket:[inode]`, never
/// to its pathname. A `bind("name")` socket is listed with its relative name, so those with a
/// matching base name are returned separately as candidates for a per-process working-directory
/// check.
pub(super) fn unix_socket_links(fs: &dyn Fs, procfs: &str, paths: &[String]) -> (BTreeSet<String>, BTreeMap<String, String>) {
    let (mut abs, mut rel) = (BTreeSet::new(), BTreeMap::new());
    let Ok(b) = fs.read(Path::new(&gopath::join(&[procfs, "net", "unix"]))) else { return (abs, rel) };
    for line in String::from_utf8_lossy(&b).split('\n') {
        let Some((inode, path)) = parse_unix_line(line) else { continue };
        let link = format!("socket:[{inode}]");
        if paths.iter().any(|p| p == path) {
            abs.insert(link);
        } else if is_relative_socket_name(path) && base_matches(paths, path) {
            rel.insert(link, path.to_string());
        }
    }
    (abs, rel)
}

fn is_relative_socket_name(p: &str) -> bool {
    !p.starts_with('/') && !p.starts_with('@')
}

fn base_matches(paths: &[String], name: &str) -> bool {
    paths.iter().any(|p| gopath::base(p) == gopath::base(name))
}

/// Splits a `/proc/net/unix` row into its inode and bound path. The first seven columns never
/// contain spaces; everything after the single separator is the path verbatim, which may itself
/// contain spaces.
pub(super) fn parse_unix_line(line: &str) -> Option<(&str, &str)> {
    let mut rest = line.trim_end_matches(['\r', '\n']);
    let mut cols = [""; 7];
    for col in &mut cols {
        rest = rest.trim_start_matches(' ');
        let end = rest.find(' ')?;
        *col = &rest[..end];
        rest = &rest[end + 1..];
    }
    if rest.is_empty() {
        return None;
    }
    Some((cols[6], rest))
}

/// Go's `procPathHolders`: scans procfs for processes holding the path as an fd, cwd or
/// executable. `denied` is true when some process could not be inspected; `ambiguous` is true
/// when more than one process was accepted through a relative-bound socket by working directory,
/// so at most one of them is the real holder.
pub(super) fn proc_path_holders(fs: &dyn Fs, procfs: &str, paths: &[String]) -> (Vec<Holder>, bool, bool) {
    let entries = match fs.read_dir(Path::new(procfs)) {
        Ok(e) => e,
        Err(e) => return (Vec::new(), e.kind() == ErrorKind::PermissionDenied, false),
    };
    let m = PathMatcher::new(fs, procfs, paths);
    let (mut holders, mut denied) = (Vec::new(), false);
    for e in entries {
        let Ok(pid) = parse_int(&e.name) else { continue };
        let (hs, d) = proc_pid_holders(&m, &gopath::join(&[procfs, &e.name]), pid);
        holders.extend(hs);
        denied = denied || d;
    }
    let ambiguous = m.rel_hits.borrow().len() > 1;
    (holders, denied, ambiguous)
}

fn proc_pid_holders(m: &PathMatcher<'_>, dir: &str, pid: i64) -> (Vec<Holder>, bool) {
    let scan = Scan { dir, pid };
    let mut holders = Vec::new();
    if m.matches(&scan, &gopath::join(&[dir, "cwd"])) {
        holders.push(Holder { pid, hold: HOLD_CWD.to_string(), ..Holder::default() });
    }
    if m.matches(&scan, &gopath::join(&[dir, "exe"])) {
        holders.push(Holder { pid, hold: HOLD_TXT.to_string(), detail: "exe".to_string(), ..Holder::default() });
    }
    let fd_dir = gopath::join(&[dir, "fd"]);
    let fds = match m.fs.read_dir(Path::new(&fd_dir)) {
        Ok(f) => f,
        Err(e) => return (holders, e.kind() == ErrorKind::PermissionDenied),
    };
    let mut denied = false;
    for fd in fds {
        let (ok, d) = m.matches_link(&scan, &gopath::join(&[&fd_dir, &fd.name]));
        denied = denied || d;
        if ok {
            holders.push(Holder {
                pid,
                hold: HOLD_FD.to_string(),
                detail: format!("fd {}", fd.name),
                mode: fd_mode(m.fs, dir, &fd.name).to_string(),
                ..Holder::default()
            });
        }
    }
    (holders, denied)
}

/// Reads the open flags from fdinfo; the low two bits are the access mode.
fn fd_mode(fs: &dyn Fs, dir: &str, fd: &str) -> &'static str {
    let Ok(b) = fs.read(Path::new(&gopath::join(&[dir, "fdinfo", fd]))) else { return "" };
    for line in String::from_utf8_lossy(&b).split('\n') {
        let Some(v) = line.strip_prefix("flags:") else { continue };
        // ParseInt(strings.TrimSpace(v), 8, 64).
        let Ok(flags) = parse_octal(v.trim()) else { return "" };
        return ["r", "w", "rw"][usize::try_from((flags & 3).min(2)).unwrap_or(2)];
    }
    ""
}

fn parse_octal(s: &str) -> Result<i64, ()> {
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'+') => (false, &s[1..]),
        Some(b'-') => (true, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.bytes().all(|c| (b'0'..=b'7').contains(&c)) {
        return Err(());
    }
    let v = i64::from_str_radix(digits, 8).map_err(|_| ())?;
    Ok(if neg { -v } else { v })
}

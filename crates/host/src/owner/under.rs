//! Which processes are working inside a directory tree (Go's `under.go`): their working
//! directories from `lsof -d cwd` on macOS and `/proc/<pid>/cwd` on Linux, compared with the
//! trees as given and symlink-resolved.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::ErrorKind;
use std::path::Path;

use serde::Serialize;
use spectra_base::fs::{FileInfo, FileType, Fs};
use spectra_base::gojson;
use spectra_base::hostos::{Kind, Unsupported};
use spectra_base::proc::Cmd;

use super::net::{LsofRec, atoi, lsof_name_spellings, parse_lsof_f};
use super::procfs::same_file;
use super::{Error, Finder, HOLD_CWD, Holder, enrich, parent_chain};
use crate::goerr::{parse_int, path_error, quote};
use crate::pressure::gopath;
use crate::process::Info;

/// What Linux appends to the cwd link of a removed directory.
const DELETED_SUFFIX: &str = " (deleted)";

const UNDER_DENIED_HINT_DARWIN: &str = "other users' processes are not visible without root; re-run with sudo";
const UNDER_DENIED_HINT_LINUX: &str = "some /proc/<pid>/cwd links were permission-denied (other users, or no CAP_SYS_PTRACE)";

/// Bounds the identity walk from a cwd towards `/`.
const MAX_ANCESTORS: usize = 64;

/// "Which processes are working inside these trees?" (Go's `UnderResult`).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct UnderResult {
    pub dirs: Vec<String>,
    pub holders: Vec<Holder>,
    /// Set when some other user's process could not be read, so a process working under a
    /// directory may be missing.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub incomplete: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub hint: String,
}

/// One process's working directory as the cwd source saw it. The command and parent come from
/// that source too, so a process the process table missed can still be reported and excluded when
/// it is Spectra's own.
#[derive(Clone, Debug, Default)]
struct CwdEntry {
    cwd: String,
    command: String,
    ppid: i64,
}

impl Finder<'_> {
    /// Go's `Cwds`: the working directory of every process in `procs` (and, on Linux, of any
    /// other pid `/proc` lists; on macOS, of every pid `lsof` reports). `denied` is true when a
    /// process owned by someone else (or, on Linux, any process) could not be read. macOS issues
    /// one `lsof -d cwd` and decodes its escapes; Linux readlinks `/proc/<pid>/cwd` and keeps
    /// the ` (deleted)` suffix of a removed directory.
    pub fn cwds(&self, procs: &[Info]) -> Result<(BTreeMap<i64, String>, bool), Error> {
        let (entries, denied) = self.cwd_entries(procs)?;
        Ok((entries.into_iter().map(|(pid, e)| (pid, e.cwd)).collect(), denied))
    }

    fn cwd_entries(&self, procs: &[Info]) -> Result<(BTreeMap<i64, CwdEntry>, bool), Error> {
        let osk = self.os.resolve();
        let (entries, denied) = match osk {
            Kind::Linux => self.proc_cwds(procs),
            Kind::Darwin => {
                let entries = self.lsof_cwds()?;
                let denied = !self.is_root && others_missing(procs, &entries, self.uid);
                (entries, denied)
            }
            Kind::Unknown => return Err(Unsupported::new("cwd lookup", osk).into()),
        };
        if let Some(e) = self.deadline.and_then(|d| d.err()) {
            return Err(Error(format!("reading working directories: {e}")));
        }
        Ok((entries, denied))
    }

    fn proc_cwds(&self, procs: &[Info]) -> (BTreeMap<i64, CwdEntry>, bool) {
        let mut out = BTreeMap::new();
        let mut denied = false;
        let known: HashSet<i64> = procs.iter().map(|p| p.pid).collect();
        for pid in self.proc_pids(procs) {
            if self.deadline.and_then(|d| d.err()).is_some() {
                break;
            }
            let dir = gopath::join(&[self.procfs(), &pid.to_string()]);
            match self.fs.read_link(Path::new(&gopath::join(&[&dir, "cwd"]))) {
                Ok(d) if !d.as_os_str().is_empty() => {
                    let mut e = CwdEntry { cwd: d.to_string_lossy().into_owned(), ..CwdEntry::default() };
                    if !known.contains(&pid) {
                        (e.command, e.ppid) = self.proc_stat(&dir);
                    }
                    out.insert(pid, e);
                }
                Err(e) if e.kind() == ErrorKind::PermissionDenied => denied = true,
                _ => {}
            }
        }
        (out, denied)
    }

    /// Every pid in `procs` plus any numeric `/proc` entry, so a process the collector missed is
    /// still read.
    fn proc_pids(&self, procs: &[Info]) -> Vec<i64> {
        let mut seen = HashSet::new();
        let mut pids = Vec::new();
        for p in procs {
            if seen.insert(p.pid) {
                pids.push(p.pid);
            }
        }
        let Ok(ents) = self.fs.read_dir(Path::new(self.procfs())) else { return pids };
        for e in ents {
            if let Ok(pid) = parse_int(&e.name)
                && pid > 0
                && seen.insert(pid)
            {
                pids.push(pid);
            }
        }
        pids
    }

    /// Reads comm and ppid from `/proc/<pid>/stat`: `pid (comm) S ppid ...`.
    fn proc_stat(&self, dir: &str) -> (String, i64) {
        let Ok(b) = self.fs.read(Path::new(&gopath::join(&[dir, "stat"]))) else { return (String::new(), 0) };
        let s = String::from_utf8_lossy(&b);
        let (Some(open), Some(end)) = (s.find('('), s.rfind(')')) else { return (String::new(), 0) };
        if end < open {
            return (String::new(), 0);
        }
        let fields: Vec<&str> = s[end + 1..].split_whitespace().collect();
        let ppid = if fields.len() >= 2 { atoi(fields[1]) } else { 0 };
        (s[open + 1..end].to_string(), ppid)
    }

    /// One host-wide `lsof -d cwd`. Unlike a path or port lookup, a non-zero exit here means
    /// lsof failed part-way, so any partial output is discarded rather than read as "these are
    /// all the working directories".
    fn lsof_cwds(&self) -> Result<BTreeMap<i64, CwdEntry>, Error> {
        let res = self
            .run(Cmd::new("lsof", ["-w", "-nP", "-a", "-d", "cwd", "-FpRcn"]))
            .map_err(|e| Error(format!("lsof: {}", crate::goerr::run_error("lsof", &e))))?;
        if res.exit_code != 0 {
            return Err(Error(format!("lsof -d cwd exited {}: {}", res.exit_code, String::from_utf8_lossy(&res.stderr).trim())));
        }
        let mut cwds = BTreeMap::new();
        for r in parse_lsof_f(&res.stdout) {
            let LsofRec { fd, name, pid, command, ppid, .. } = r;
            if fd == "cwd" && !name.is_empty() && pid > 0 {
                cwds.insert(pid, CwdEntry { cwd: self.pick_spelling(&lsof_name_spellings(&name)), command, ppid });
            }
        }
        Ok(cwds)
    }

    /// Prefers the first decoding of an ambiguous lsof name that exists on disk.
    fn pick_spelling(&self, names: &[String]) -> String {
        if names.len() > 1
            && let Some(n) = names.iter().find(|n| self.fs.metadata(Path::new(n)).is_ok())
        {
            return n.clone();
        }
        names[0].clone()
    }

    /// The pids `--under` leaves out with their children: Spectra itself and `exclude_pid`.
    fn skipped(&self, pid: i64) -> bool {
        pid == self.self_pid || (self.exclude_pid > 0 && pid == self.exclude_pid)
    }

    /// Go's `Under`: every visible process whose working directory is one of `dirs` or below it.
    /// Both the directories and the process cwds are compared as given and with symlinks
    /// resolved; on macOS a cwd that still does not match is compared by file identity, so a
    /// different letter case on a case-insensitive volume matches. Spectra itself and its own
    /// children (the lsof it runs) are left out, and so are `exclude_pid` and its children. Each
    /// dir must be an absolute path to an existing directory. An empty process table is an error,
    /// never "none".
    pub fn under(&self, dirs: &[String]) -> Result<UnderResult, Error> {
        let osk = self.os.resolve();
        if osk != Kind::Darwin && osk != Kind::Linux {
            return Err(Unsupported::new("owner --under", osk).into());
        }
        let roots = self.under_roots(dirs)?;
        let procs = (self.procs)();
        if let Some(e) = self.deadline.and_then(|d| d.err()) {
            return Err(Error(format!("owner --under: {e}")));
        }
        if procs.is_empty() {
            return Err(Error("owner --under: the process list is empty (ps or /proc could not be read)".into()));
        }
        let f = Finder { os: osk, ..*self };
        let (entries, denied) = f.cwd_entries(&procs)?;
        let mut hs = f.under_holders(&entries, &procs, &roots);
        if let Some(e) = self.deadline.and_then(|d| d.err()) {
            return Err(Error(format!("owner --under: {e}")));
        }
        if osk == Kind::Linux {
            f.fill_linux_exe(&mut hs);
        }
        let hint = match (denied, osk) {
            (true, Kind::Darwin) => UNDER_DENIED_HINT_DARWIN,
            (true, _) => UNDER_DENIED_HINT_LINUX,
            _ => "",
        };
        Ok(UnderResult { dirs: dirs.to_vec(), holders: hs, incomplete: denied, hint: hint.to_string() })
    }

    /// Builds holders from the cwd source, not the process table: a pid the cwd source saw but
    /// the table missed is still reported, with the command and parent the cwd source gave.
    fn under_holders(&self, entries: &BTreeMap<i64, CwdEntry>, procs: &[Info], roots: &[String]) -> Vec<Holder> {
        let by_pid: BTreeMap<i64, &Info> = procs.iter().map(|p| (p.pid, p)).collect();
        let mut m = self.new_cwd_matcher();
        let (mut hs, mut unknown) = (Vec::new(), Vec::new());
        for (&pid, e) in entries {
            let known = by_pid.get(&pid);
            let ppid = known.map_or(e.ppid, |p| p.ppid);
            if self.skipped(pid) || self.skipped(ppid) {
                continue;
            }
            let cwd = e.cwd.strip_suffix(DELETED_SUFFIX).unwrap_or(&e.cwd);
            if !m.under(cwd, roots) {
                continue;
            }
            let mut h = Holder { pid, hold: HOLD_CWD.to_string(), cwd: cwd.to_string(), ..Holder::default() };
            if known.is_none() {
                h.command = e.command.clone();
                h.chain = parent_chain(&by_pid, ppid);
                unknown.push(h);
                continue;
            }
            hs.push(h);
        }
        enrich(&mut hs, procs);
        hs.extend(unknown);
        hs.sort_by_key(|h| h.pid);
        hs
    }

    /// Each dir plus its resolved spelling.
    fn under_roots(&self, dirs: &[String]) -> Result<Vec<String>, Error> {
        if dirs.is_empty() {
            return Err(Error("no directory given".into()));
        }
        let mut roots = Vec::new();
        for d in dirs {
            if !d.starts_with('/') {
                return Err(Error(format!("directory {} is not absolute", quote(d))));
            }
            let d = gopath::clean(d);
            let fi = self.fs.metadata(Path::new(&d)).map_err(|e| Error(format!("directory {d}: {}", path_error("stat", &d, &e))))?;
            if fi.file_type != FileType::Dir {
                return Err(Error(format!("{d} is not a directory")));
            }
            roots.push(d.clone());
            if let Ok(r) = (self.eval_symlinks)(&d)
                && r != d
            {
                roots.push(r);
            }
        }
        Ok(roots)
    }

    /// Go's `NewCwdMatcher`: a matcher for this finder's OS and filesystem. On macOS it falls
    /// back to comparing file identity (device and inode) of the cwd and each of its ancestors
    /// against each root, which catches a different letter case on a case-insensitive volume and
    /// any other spelling lsof may report.
    pub fn new_cwd_matcher(&self) -> CwdMatcher<'_> {
        CwdMatcher { fs: self.fs, eval: self.eval_symlinks, identity: self.os.resolve() == Kind::Darwin, stats: HashMap::new() }
    }
}

/// Whether a process owned by another user has no cwd: lsof without root silently skips those.
fn others_missing(procs: &[Info], cwds: &BTreeMap<i64, CwdEntry>, uid: i64) -> bool {
    procs.iter().any(|p| !cwds.contains_key(&p.pid) && p.uid != uid && p.pid > 0)
}

/// Decides whether a process working directory is inside a root. It caches stat results for one
/// scan.
pub struct CwdMatcher<'a> {
    fs: &'a dyn Fs,
    eval: &'a dyn Fn(&str) -> Result<String, String>,
    identity: bool,
    stats: HashMap<String, Option<FileInfo>>,
}

impl<'a> CwdMatcher<'a> {
    /// A matcher over `fs`. With `identity` (macOS) it falls back to comparing file identity of
    /// the cwd and each of its ancestors against each root.
    pub fn new(fs: &'a dyn Fs, eval: &'a dyn Fn(&str) -> Result<String, String>, identity: bool) -> CwdMatcher<'a> {
        CwdMatcher { fs, eval, identity, stats: HashMap::new() }
    }

    /// Whether `cwd` is one of `roots` or below one. It matches lexically first; only a miss pays
    /// for resolving the cwd (the kernel normally reports it resolved already) and then for the
    /// identity walk.
    pub fn under(&mut self, cwd: &str, roots: &[String]) -> bool {
        if cwd.is_empty() {
            return false;
        }
        if path_under_any(cwd, roots) {
            return true;
        }
        if let Ok(r) = (self.eval)(cwd)
            && r != cwd
            && path_under_any(&r, roots)
        {
            return true;
        }
        self.identity && self.same_ancestor(cwd, roots)
    }

    fn same_ancestor(&mut self, cwd: &str, roots: &[String]) -> bool {
        if !cwd.starts_with('/') {
            return false;
        }
        let root_infos: Vec<FileInfo> = roots.iter().filter_map(|r| self.stat(r)).collect();
        if root_infos.is_empty() {
            return false;
        }
        let mut p = gopath::clean(cwd);
        for _ in 0..MAX_ANCESTORS {
            if let Some(fi) = self.stat(&p)
                && root_infos.iter().any(|ri| same_file(&fi, ri))
            {
                return true;
            }
            let parent = gopath::dir(&p);
            if parent == p {
                break;
            }
            p = parent;
        }
        false
    }

    fn stat(&mut self, p: &str) -> Option<FileInfo> {
        if let Some(fi) = self.stats.get(p) {
            return fi.clone();
        }
        let fi = self.fs.metadata(Path::new(p)).ok();
        self.stats.insert(p.to_string(), fi.clone());
        fi
    }
}

fn path_under_any(p: &str, roots: &[String]) -> bool {
    roots.iter().any(|r| path_under(p, r))
}

/// Whether `p` is `root` or inside it, by path components.
pub fn path_under(p: &str, root: &str) -> bool {
    if p == root || root == "/" {
        return p.starts_with('/');
    }
    p.strip_prefix(root).is_some_and(|rest| rest.starts_with('/'))
}

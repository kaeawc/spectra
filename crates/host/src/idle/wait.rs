//! Cheap evidence of what a process is blocked on (Go's `wait.go`): Linux reads
//! `/proc/<pid>/wchan` and the fd links; macOS runs one `lsof -p` over all pids. Unreadable
//! evidence is omitted, never an error.

use std::collections::BTreeMap;
use std::path::Path;

use spectra_base::fs::Fs;
use spectra_base::hostos::Kind;
use spectra_base::proc::{Cmd, Runner};

use super::{DELETED_SUFFIX, Wait};
use crate::pressure::gopath;

/// How many processes wait evidence is read for.
const MAX_WAIT_PIDS: usize = 128;

pub struct WaitReader<'a> {
    /// [`Kind::Unknown`] means the host.
    pub os: Kind,
    pub runner: &'a dyn Runner,
    pub fs: &'a dyn Fs,
    /// The Linux procfs root; empty means `/proc`.
    pub proc_fs: &'a str,
}

impl WaitReader<'_> {
    /// Go's `Read`: the evidence for each pid that has any.
    pub fn read(&self, pids: &[i64]) -> BTreeMap<i64, Wait> {
        let pids = &pids[..pids.len().min(MAX_WAIT_PIDS)];
        if pids.is_empty() {
            return BTreeMap::new();
        }
        match self.os.resolve() {
            Kind::Linux => self.read_linux(pids),
            Kind::Darwin => self.read_darwin(pids),
            Kind::Unknown => BTreeMap::new(),
        }
    }

    fn procfs(&self) -> &str {
        if self.proc_fs.is_empty() { "/proc" } else { self.proc_fs }
    }

    fn read_linux(&self, pids: &[i64]) -> BTreeMap<i64, Wait> {
        let mut out = BTreeMap::new();
        for pid in pids {
            let dir = gopath::join(&[self.procfs(), &pid.to_string()]);
            let mut wt = Wait::default();
            if let Ok(b) = self.fs.read(Path::new(&gopath::join(&[&dir, "wchan"]))) {
                let s = String::from_utf8_lossy(&b);
                let s = s.trim();
                if !s.is_empty() && s != "0" {
                    wt.wchan = s.to_string();
                }
            }
            if let Ok(fds) = self.fs.read_dir(Path::new(&gopath::join(&[&dir, "fd"]))) {
                for fd in fds {
                    let link = gopath::join(&[&dir, "fd", &fd.name]);
                    if let Ok(t) = self.fs.read_link(Path::new(&link))
                        && is_lock_path(&t.to_string_lossy())
                    {
                        wt.lock_files.push(t.to_string_lossy().into_owned());
                    }
                }
            }
            add_wait(&mut out, *pid, wt);
        }
        out
    }

    fn read_darwin(&self, pids: &[i64]) -> BTreeMap<i64, Wait> {
        let list: Vec<String> = pids.iter().map(i64::to_string).collect();
        // lsof exits 1 when some pid has gone; what it printed is still good.
        let cmd = Cmd::new("lsof", ["-w", "-nP", "-p", &list.join(","), "-Fpn"]);
        let Ok(res) = self.runner.run(&cmd) else { return BTreeMap::new() };
        let mut out = BTreeMap::new();
        for (pid, files) in parse_lsof_locks(&res.stdout) {
            add_wait(&mut out, pid, Wait { lock_files: files, ..Wait::default() });
        }
        out
    }
}

fn parse_lsof_locks(b: &[u8]) -> BTreeMap<i64, Vec<String>> {
    let mut out: BTreeMap<i64, Vec<String>> = BTreeMap::new();
    let mut pid = 0;
    for raw in b.split(|&c| c == b'\n') {
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if line.len() < 2 {
            continue;
        }
        let val = String::from_utf8_lossy(&line[1..]).into_owned();
        match line[0] {
            b'p' => pid = crate::goerr::parse_int(&val).unwrap_or_else(|e| e.value),
            b'n' if pid > 0 && is_lock_path(&val) => out.entry(pid).or_default().push(val),
            _ => {}
        }
    }
    out
}

fn add_wait(out: &mut BTreeMap<i64, Wait>, pid: i64, mut w: Wait) {
    if w.wchan.is_empty() && w.lock_files.is_empty() {
        return;
    }
    w.lock_files.sort();
    w.lock_files.dedup();
    out.insert(pid, w);
}

/// Go's `IsLockPath`: whether an absolute path is named like a lock file (`foo.lock`, `foo.lck`,
/// `LOCK`, `.lock-x`, `lockfile`).
pub fn is_lock_path(p: &str) -> bool {
    if !p.starts_with('/') {
        return false;
    }
    let base = gopath::base(p.strip_suffix(DELETED_SUFFIX).unwrap_or(p)).to_lowercase();
    base.ends_with(".lock")
        || base.ends_with(".lck")
        || base == "lock"
        || base == "lockfile"
        || base.starts_with(".lock")
        || base.contains(".lock.")
}

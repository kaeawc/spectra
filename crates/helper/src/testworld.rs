//! The recorded world the helper cases replay (Go's `launchd_fake_test.go` world, serialized by
//! `internal/helper/helper_contract_test.go`): a filesystem with owners, modes and inodes, the
//! recorded commands in order, Directory Services' answers, fake fs_usage and tcpdump
//! sessions, and scratch directories.

#![allow(clippy::disallowed_methods)] // scratch directories and fixture files for the replay

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine;
use serde::Deserialize;
use spectra_base::proc::{Cmd, Output, RunError, Runner};
use spectra_macos::detect::gopath;

use crate::launchd::fs::{FileMeta, FsError, LaunchdFs, MODE_SYMLINK};
use crate::session::{LockedBuffer, Process, SessionCtx, Starter, Stdout};

/// One recorded node (Go's `ctHelperNode`).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Node {
    pub path: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub dev: u64,
    pub ino: u64,
    pub size: i64,
    pub mtime_ns: i64,
    pub data: String,
    pub data_b64: String,
    pub data_gz_b64: String,
    pub link: String,
}

struct Entry {
    meta: FileMeta,
    data: Vec<u8>,
    link: String,
}

fn decode_data(n: &Node) -> Vec<u8> {
    let b64 = base64::engine::general_purpose::STANDARD;
    if !n.data_gz_b64.is_empty() {
        let gz = b64.decode(&n.data_gz_b64).expect("data_gz_b64");
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(gz.as_slice()).read_to_end(&mut out).expect("gunzip");
        return out;
    }
    if !n.data_b64.is_empty() {
        return b64.decode(&n.data_b64).expect("data_b64");
    }
    n.data.clone().into_bytes()
}

/// Go's `fakeFS`, loaded from a snapshot; a step may replace the snapshot.
#[derive(Default)]
pub struct FakeFs(Mutex<BTreeMap<String, Entry>>);

fn not_exist(op: &str, p: &str) -> FsError {
    FsError { text: format!("{op} {p}: file does not exist"), not_exist: true }
}

impl FakeFs {
    pub fn new(nodes: &[Node]) -> FakeFs {
        let fs = FakeFs::default();
        fs.replace(nodes);
        fs
    }

    pub fn replace(&self, nodes: &[Node]) {
        let mut m = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        m.clear();
        for n in nodes {
            let meta = FileMeta { mode: n.mode, uid: n.uid, gid: n.gid, dev: n.dev, ino: n.ino, size: n.size, mtime_ns: n.mtime_ns };
            m.insert(n.path.clone(), Entry { meta, data: decode_data(n), link: n.link.clone() });
        }
    }

    /// Changes a node's owner (Go's `fakeFS.chown`), for tests that edit a loaded world.
    pub fn chown(&self, path: &str, uid: u32, gid: u32) {
        let mut m = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let e = m.get_mut(path).expect("node");
        (e.meta.uid, e.meta.gid) = (uid, gid);
    }
}

impl LaunchdFs for FakeFs {
    fn lstat(&self, path: &str) -> Result<FileMeta, FsError> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).get(path).map(|e| e.meta).ok_or_else(|| not_exist("lstat", path))
    }

    fn read_dir(&self, dir: &str) -> Result<Vec<String>, FsError> {
        let m = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let e = m.get(dir).ok_or_else(|| not_exist("readdir", dir))?;
        if !e.meta.is_dir() {
            return Err(FsError::other(format!("readdir {dir}: not a directory")));
        }
        let mut names: Vec<String> = m.keys().filter(|p| p.as_str() != "/" && gopath::dir(p) == dir).map(|p| gopath::base(p)).collect();
        names.sort();
        Ok(names)
    }

    fn open_no_follow(&self, path: &str) -> Result<(Box<dyn Read + Send>, FileMeta), FsError> {
        let m = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let e = m.get(path).ok_or_else(|| not_exist("open", path))?;
        if e.meta.mode & MODE_SYMLINK != 0 {
            return Err(FsError::other(format!("open {path}: too many levels of symbolic links")));
        }
        Ok((Box::new(std::io::Cursor::new(e.data.clone())), e.meta))
    }

    fn eval_symlinks(&self, path: &str) -> Result<String, FsError> {
        let m = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut p = path.to_string();
        for _ in 0..40 {
            let mut changed = false;
            let trimmed = p.strip_prefix('/').unwrap_or(&p).to_string();
            let parts: Vec<&str> = trimmed.split('/').collect();
            let mut cur = "/".to_string();
            for (i, part) in parts.iter().enumerate() {
                cur = gopath::join(&[&cur, part]);
                let e = m.get(&cur).ok_or_else(|| not_exist("evalsymlinks", &cur))?;
                if !e.link.is_empty() {
                    let mut all = vec![e.link.as_str()];
                    all.extend(&parts[i + 1..]);
                    p = gopath::join(&all);
                    changed = true;
                    break;
                }
            }
            if !changed {
                return Ok(p);
            }
        }
        Err(FsError::other("too many links"))
    }
}

/// One recorded command (Go's `contracttest.Call`).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Call {
    name: String,
    args: Option<Vec<String>>,
    stdout: String,
    stdout_b64: String,
    stderr: String,
    stderr_b64: String,
    exit_code: i32,
    error: String,
}

type Answer = Result<Output, String>;
type Queues = BTreeMap<(String, Vec<String>), VecDeque<Answer>>;

/// `calls.json` in order per command line, serving both the launchd runner and the plain
/// commands' runner; errors keep Go's text verbatim. Calls past the last recorded answer of a
/// command get that answer again.
#[derive(Default)]
pub struct Replay(Mutex<Queues>);

impl Replay {
    pub fn load(path: &std::path::Path) -> Replay {
        let r = Replay::default();
        let Ok(raw) = std::fs::read(path) else { return r };
        let calls: Option<Vec<Call>> = serde_json::from_slice(&raw).expect("calls.json");
        let b64 = base64::engine::general_purpose::STANDARD;
        let text = |t: &str, b: &str| if b.is_empty() { t.as_bytes().to_vec() } else { b64.decode(b).expect("b64") };
        let mut m = r.0.lock().unwrap_or_else(PoisonError::into_inner);
        for c in calls.into_iter().flatten() {
            let answer = if c.error.is_empty() {
                Ok(Output { stdout: text(&c.stdout, &c.stdout_b64), stderr: text(&c.stderr, &c.stderr_b64), exit_code: c.exit_code })
            } else {
                Err(c.error)
            };
            m.entry((c.name, c.args.unwrap_or_default())).or_default().push_back(answer);
        }
        drop(m);
        r
    }

    fn next(&self, name: &str, args: &[String]) -> Answer {
        let mut m = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (name.to_string(), args.to_vec());
        let q = m.get_mut(&key).unwrap_or_else(|| panic!("unrecorded command {name} {args:?}"));
        if q.len() > 1 { q.pop_front().expect("answer") } else { q.front().cloned().expect("answer") }
    }

    /// The plain commands' runner.
    pub fn cmd(self: &Arc<Self>) -> Arc<crate::methods::CmdRunner> {
        let r = Arc::clone(self);
        Arc::new(move |name: &str, args: &[String]| r.next(name, args).map(|o| o.stdout))
    }
}

impl Runner for Replay {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        self.next(&cmd.name, &cmd.args).map_err(|e| RunError::Spawn { cmd: cmd.display(), source: std::io::Error::other(e) })
    }
}

/// One recorded admin answer (Go's `ctHelperAdmin`).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Admin {
    pub uid: u32,
    pub ok: bool,
    pub error: String,
}

/// Directory Services' answers in the order the Go build asked.
pub fn admin_answers(answers: Vec<Admin>) -> Arc<crate::launchd::IsAdmin> {
    let q = Mutex::new(VecDeque::from(answers));
    Arc::new(move |uid: u32| {
        let a = q.lock().unwrap_or_else(PoisonError::into_inner).pop_front().unwrap_or_else(|| panic!("unrecorded admin check for {uid}"));
        assert_eq!(a.uid, uid, "admin checks asked in another order");
        if a.error.is_empty() { Ok(a.ok) } else { Err(a.error) }
    })
}

/// A fake session process: it prints `output`, then runs until its context is done and
/// returns the context's error (Go's `ctHelperProcess`).
#[derive(Default)]
pub struct FakeStarter {
    pub output: String,
    pub error: String,
}

struct FakeProcess(SessionCtx);

impl Process for FakeProcess {
    fn wait(self: Box<Self>) -> Result<(), String> {
        Err(self.0.wait().text().to_string())
    }
}

impl Starter for FakeStarter {
    fn start(
        &self,
        ctx: &SessionCtx,
        stdout: Stdout,
        buf: Arc<LockedBuffer>,
        _name: &str,
        _args: &[String],
    ) -> Result<Box<dyn Process>, String> {
        if !self.error.is_empty() {
            return Err(self.error.clone());
        }
        match stdout {
            Stdout::Buffer => buf.append(self.output.as_bytes()),
            Stdout::File(mut f) => f.write_all(self.output.as_bytes()).map_err(|e| e.to_string())?,
        }
        Ok(Box::new(FakeProcess(ctx.clone())))
    }
}

/// A scratch directory, removed when dropped.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(tag: &str) -> Scratch {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!("sh-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        Scratch(dir)
    }

    pub fn path(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A writer the dispatcher's audit log shares with the test.
#[derive(Clone, Default)]
pub struct SharedBuf(pub Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuf {
    fn write(&mut self, p: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(p);
        Ok(p.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl SharedBuf {
    pub fn bytes(&self) -> Vec<u8> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

//! Artifacts: files a tool produced that a client reads back through a `resource_link` (Go's
//! `internal/mcp/artifacts.go` and `artifacts_fs.go`).
//!
//! Only files Spectra itself wrote under its artifacts directory are ever served: a request
//! names a kind and an id, never a path. Every directory on the way must be a real directory the
//! current user owns that nobody else can write, and an artifact is opened without following a
//! symlink and checked on the open file.
//!
//! The filesystem is the [`ArtifactFs`] seam ([`OsArtifactFs`] in production, [`MemArtifactFs`]
//! in tests and replays); the home directory, clock, id source and uid come from the command
//! layer's seams ([`Artifacts::host`]).
//!
//! What a tool handler uses:
//!
//! ```ignore
//! // a small result saved in one step
//! let link = deps.artifacts.save(KIND_SAMPLE, "sample-20", ".txt", "Sample of pid 20", data);
//! // a capture an external tool writes: stage, check, publish
//! let staged = deps.artifacts.new_staged("flamegraph-20", ".html")?;
//! run_tool_into(&staged.path);
//! if let Some(size) = deps.artifacts.staged_size(&staged.staging, &staged.id) {
//!     let link = deps.artifacts.publish_staged(KIND_FLAMEGRAPH, &staged.staging, &staged.id, "Flamegraph", size);
//! }
//! // attach to the success result (resources/read serves it back)
//! let res = artifacts::with_links(res, link.into_iter().collect());
//! ```

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use spectra_base::clock::Clock;
use spectra_base::env::Env;
use spectra_base::gojson::{self, GoTime};
use spectra_base::idgen::IdGen;
use spectra_host::pressure::gopath;

use crate::ctx::lock;
use crate::result::{Content, ToolResult};

/// `spectra://artifact/`.
pub const URI_PREFIX: &str = "spectra://artifact/";
/// The resource template clients see.
pub const URI_TEMPLATE: &str = "spectra://artifact/{kind}/{id}";
/// Caps the raw bytes of one artifact a resource read returns (a binary one goes out base64
/// encoded). Larger ones answer with metadata and the local path instead.
pub const MAX_BLOB: usize = 8 << 20;
/// Caps the copy of a captured artifact written to a caller's dest.
pub const MAX_COPY: i64 = 64 << 20;
/// A heap sidecar read is capped at this; real ones are a few hundred bytes.
const MAX_HEAP_RECORD: usize = 64 << 10;

pub const KIND_SAMPLE: &str = "sample";
pub const KIND_FLAMEGRAPH: &str = "flamegraph";
pub const KIND_HEAP: &str = "heap";
pub const KIND_SNAPSHOT: &str = "snapshot";

/// Go's `artifactKinds`, in order.
pub const KINDS: [&str; 4] = [KIND_SAMPLE, KIND_FLAMEGRAPH, KIND_HEAP, KIND_SNAPSHOT];

/// Per-kind retention: a save sweeps artifacts older than this, then the oldest ones until the
/// kind holds at most [`KIND_BYTES`].
const MAX_AGE_SECS: i64 = 7 * 24 * 3600;
const KIND_BYTES: i64 = 512 << 20;
/// Holds captures still being written; it is not a kind, so it is never served or swept.
const STAGING_DIR: &str = ".staging";

/// The dest extensions `jvm flamegraph` accepts (Go's `flamegraphFormats`).
pub const FLAMEGRAPH_FORMATS: [&str; 6] = [".html", ".svg", ".jfr", ".collapsed", ".folded", ".txt"];

/// Go's `validArtifactKind`.
pub fn valid_kind(kind: &str) -> bool {
    KINDS.contains(&kind)
}

/// Go's `validArtifactID`: `^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$` and no `..`. File names Spectra
/// generates have no separators and no leading dot.
pub fn valid_id(id: &str) -> bool {
    let b = id.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= 128
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'));
    ok && !id.contains("..")
}

/// `spectra://artifact/<kind>/<id>`.
pub fn uri(kind: &str, id: &str) -> String {
    format!("{URI_PREFIX}{kind}/{id}")
}

/// Go's `parseArtifactURI`: the kind and id of `spectra://artifact/<kind>/<id>`, both valid.
pub fn parse_uri(uri: &str) -> Option<(&str, &str)> {
    let rest = uri.strip_prefix(URI_PREFIX)?;
    let (kind, id) = rest.split_once('/')?;
    (valid_kind(kind) && valid_id(id)).then_some((kind, id))
}

/// Go's `artifactMIME`.
pub fn mime_for_ext(ext: &str) -> &'static str {
    match ext.to_ascii_lowercase().as_str() {
        ".html" => "text/html",
        ".svg" => "image/svg+xml",
        ".txt" | ".collapsed" | ".folded" => "text/plain",
        ".json" => "application/json",
        _ => "application/octet-stream",
    }
}

/// Go's `textMIME`: served as `text`, anything else as a base64 `blob`.
pub fn text_mime(mime: &str) -> bool {
    mime.starts_with("text/") || mime == "image/svg+xml" || mime == "application/json"
}

/// Go's `filepath.Ext`: the suffix from the last dot of the final element.
pub fn file_ext(name: &str) -> &str {
    let base = name.rsplit('/').next().unwrap_or(name);
    base.rfind('.').map_or("", |i| &base[i..])
}

/// Go's `flamegraphExt`: the capture's extension for `dest` (its own when asprof supports it,
/// `.html` when `dest` is empty), or `""` when unsupported.
pub fn flamegraph_ext(dest: &str) -> String {
    if dest.is_empty() {
        return ".html".to_string();
    }
    let ext = file_ext(dest).to_ascii_lowercase();
    if FLAMEGRAPH_FORMATS.contains(&ext.as_str()) { ext } else { String::new() }
}

/// A `resource_link` content item a tool result carries (Go's `artifactLink`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub uri: String,
    pub name: String,
    pub description: String,
    pub mime_type: String,
    pub size: i64,
}

#[derive(Serialize)]
struct WireLink<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(rename = "mimeType", skip_serializing_if = "str::is_empty")]
    mime_type: &'a str,
    uri: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    name: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    description: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<i64>,
}

impl Link {
    /// The item as the SDK marshals `ResourceLink` (a zero size is left out).
    pub fn content(&self) -> Content {
        let wire = WireLink {
            kind: "resource_link",
            mime_type: &self.mime_type,
            uri: &self.uri,
            name: &self.name,
            description: &self.description,
            size: (self.size > 0).then_some(self.size),
        };
        let bytes = gojson::to_vec(&wire).unwrap_or_default();
        let text = String::from_utf8(bytes).unwrap_or_default();
        Content::Raw(RawValue::from_string(text).unwrap_or_else(|_| crate::result::empty_object()))
    }
}

/// Go's `withLinks`: attaches resource links to a successful result.
pub fn with_links(mut res: ToolResult, links: impl IntoIterator<Item = Link>) -> ToolResult {
    if res.is_error {
        return res;
    }
    res.content.extend(links.into_iter().map(|l| l.content()));
    res
}

/// What a file is, for the checks the store makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// What `lstat` and `fstat` report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub kind: NodeKind,
    /// The permission bits.
    pub mode: u32,
    pub uid: u32,
    pub size: u64,
    pub mtime: Timestamp,
    /// Identifies the file across an `lstat` and the open that follows it.
    pub ident: (u64, u64),
}

/// The writable filesystem the store works on. Paths are absolute.
pub trait ArtifactFs: Send + Sync {
    /// Does not follow a final symlink.
    fn lstat(&self, path: &Path) -> io::Result<Stat>;
    /// Fails with `AlreadyExists` when `path` exists.
    fn mkdir(&self, path: &Path, mode: u32) -> io::Result<()>;
    fn chmod(&self, path: &Path, mode: u32) -> io::Result<()>;
    /// Opens a regular file for reading without blocking and without following a final
    /// symlink, and reports what was opened.
    fn open_read(&self, path: &Path) -> io::Result<(Box<dyn Read + Send>, Stat)>;
    /// The entries of a directory, each as `lstat` sees it, in directory order.
    fn read_dir(&self, path: &Path) -> io::Result<Vec<(String, Stat)>>;
    fn remove(&self, path: &Path) -> io::Result<()>;
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;
    /// Creates a new empty file (`O_EXCL`, no symlink followed).
    fn create_new(&self, path: &Path, mode: u32) -> io::Result<()>;
    /// Go's `fsutil.WriteFileAtomicStream`: `path` is replaced (a symlink there is replaced, not
    /// followed) only when `write` succeeds.
    fn write_atomic(&self, path: &Path, mode: u32, write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>) -> io::Result<()>;
}

/// The real filesystem.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsArtifactFs;

/// `O_NONBLOCK`, so opening a FIFO returns at once instead of waiting for a writer.
#[cfg(target_os = "macos")]
const O_NONBLOCK: i32 = 0x0004;
#[cfg(not(target_os = "macos"))]
const O_NONBLOCK: i32 = 0o4000;

#[allow(clippy::disallowed_methods)] // the one place the real artifacts directory is read
impl OsArtifactFs {
    fn stat(m: &std::fs::Metadata) -> Stat {
        use std::os::unix::fs::MetadataExt;
        let t = m.file_type();
        let kind = if t.is_symlink() {
            NodeKind::Symlink
        } else if t.is_dir() {
            NodeKind::Dir
        } else if t.is_file() {
            NodeKind::File
        } else {
            NodeKind::Other
        };
        let mtime = Timestamp::new(m.mtime(), i32::try_from(m.mtime_nsec()).unwrap_or(0)).unwrap_or(Timestamp::UNIX_EPOCH);
        Stat { kind, mode: m.mode() & 0o7777, uid: m.uid(), size: m.len(), mtime, ident: (m.dev(), m.ino()) }
    }
}

#[allow(clippy::disallowed_methods)]
impl ArtifactFs for OsArtifactFs {
    fn lstat(&self, path: &Path) -> io::Result<Stat> {
        std::fs::symlink_metadata(path).map(|m| Self::stat(&m))
    }

    fn mkdir(&self, path: &Path, mode: u32) -> io::Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(mode).create(path)
    }

    fn chmod(&self, path: &Path, mode: u32) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    }

    fn open_read(&self, path: &Path) -> io::Result<(Box<dyn Read + Send>, Stat)> {
        use std::os::unix::fs::OpenOptionsExt;
        // No O_NOFOLLOW without libc: refuse a symlink up front and compare what was opened
        // with what was seen, so a path swapped in between is refused too.
        let before = self.lstat(path)?;
        if before.kind == NodeKind::Symlink {
            return Err(io::Error::other("too many levels of symbolic links"));
        }
        let f = std::fs::OpenOptions::new().read(true).custom_flags(O_NONBLOCK).open(path)?;
        let after = Self::stat(&f.metadata()?);
        if after.ident != before.ident {
            return Err(io::Error::other("artifact changed while it was opened"));
        }
        Ok((Box::new(f), after))
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<(String, Stat)>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else { continue };
            if let Ok(m) = std::fs::symlink_metadata(entry.path()) {
                out.push((name, Self::stat(&m)));
            }
        }
        Ok(out)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        std::fs::remove_file(path)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        std::fs::rename(from, to)
    }

    fn create_new(&self, path: &Path, mode: u32) -> io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(s) = self.lstat(path)
            && s.kind == NodeKind::Symlink
        {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(path).map(drop)
    }

    fn write_atomic(&self, path: &Path, mode: u32, write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>) -> io::Result<()> {
        spectra_base::fsutil::write_file_atomic_with(path, mode, |w| write(w))
    }
}

#[derive(Clone, Debug)]
enum MemNode {
    Dir,
    File(Vec<u8>),
    Symlink(PathBuf),
}

#[derive(Clone, Debug)]
struct MemEntry {
    node: MemNode,
    mode: u32,
    uid: u32,
    mtime: Timestamp,
    ino: u64,
}

#[derive(Default)]
struct MemState {
    entries: BTreeMap<PathBuf, MemEntry>,
    next_ino: u64,
}

/// An in-memory tree for tests and replays. Directories it makes are owned by `uid`; a test
/// builds fixtures with [`MemArtifactFs::dir`], [`MemArtifactFs::file`] and
/// [`MemArtifactFs::symlink`] (which create missing parents as `0700` directories).
pub struct MemArtifactFs {
    uid: u32,
    clock: Arc<dyn Clock>,
    state: Mutex<MemState>,
}

impl MemArtifactFs {
    pub fn new(uid: u32, clock: Arc<dyn Clock>) -> MemArtifactFs {
        let fs = MemArtifactFs { uid, clock, state: Mutex::new(MemState::default()) };
        fs.dir(Path::new("/"), 0o755, uid);
        fs
    }

    fn put(&self, path: &Path, node: MemNode, mode: u32, uid: u32, mtime: Option<Timestamp>) {
        let mtime = mtime.unwrap_or_else(|| self.clock.now());
        let mut st = lock(&self.state);
        let mut parent = path.parent();
        let mut missing = Vec::new();
        while let Some(p) = parent {
            if st.entries.contains_key(p) {
                break;
            }
            missing.push(p.to_path_buf());
            parent = p.parent();
        }
        for p in missing.into_iter().rev() {
            st.next_ino += 1;
            let ino = st.next_ino;
            st.entries.insert(p, MemEntry { node: MemNode::Dir, mode: 0o700, uid: self.uid, mtime, ino });
        }
        st.next_ino += 1;
        let ino = st.next_ino;
        st.entries.insert(path.to_path_buf(), MemEntry { node, mode, uid, mtime, ino });
    }

    /// A directory with `mode`, owned by `uid`.
    pub fn dir(&self, path: &Path, mode: u32, uid: u32) {
        self.put(path, MemNode::Dir, mode, uid, None);
    }

    /// A regular file owned by the filesystem's user.
    pub fn file(&self, path: &Path, data: &[u8], mode: u32) {
        self.put(path, MemNode::File(data.to_vec()), mode, self.uid, None);
    }

    /// A regular file with an owner and modification time.
    pub fn file_at(&self, path: &Path, data: &[u8], mode: u32, uid: u32, mtime: Timestamp) {
        self.put(path, MemNode::File(data.to_vec()), mode, uid, Some(mtime));
    }

    pub fn symlink(&self, path: &Path, target: &Path) {
        self.put(path, MemNode::Symlink(target.to_path_buf()), 0o777, self.uid, None);
    }

    /// The bytes of a regular file, if there is one at `path`.
    pub fn contents(&self, path: &Path) -> Option<Vec<u8>> {
        match &lock(&self.state).entries.get(path)?.node {
            MemNode::File(d) => Some(d.clone()),
            _ => None,
        }
    }

    /// The entry names directly under `dir`, sorted.
    pub fn names(&self, dir: &Path) -> Vec<String> {
        let st = lock(&self.state);
        st.entries
            .keys()
            .filter(|p| p.parent() == Some(dir) && p.as_path() != dir)
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect()
    }

    pub fn mode(&self, path: &Path) -> Option<u32> {
        lock(&self.state).entries.get(path).map(|e| e.mode)
    }

    fn stat_of(e: &MemEntry) -> Stat {
        let (kind, size) = match &e.node {
            MemNode::Dir => (NodeKind::Dir, 0),
            MemNode::File(d) => (NodeKind::File, d.len() as u64),
            MemNode::Symlink(t) => (NodeKind::Symlink, t.as_os_str().len() as u64),
        };
        Stat { kind, mode: e.mode, uid: e.uid, size, mtime: e.mtime, ident: (1, e.ino) }
    }

    fn not_found() -> io::Error {
        io::ErrorKind::NotFound.into()
    }
}

impl ArtifactFs for MemArtifactFs {
    fn lstat(&self, path: &Path) -> io::Result<Stat> {
        lock(&self.state).entries.get(path).map(Self::stat_of).ok_or_else(Self::not_found)
    }

    fn mkdir(&self, path: &Path, mode: u32) -> io::Result<()> {
        {
            let st = lock(&self.state);
            if st.entries.contains_key(path) {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            if !path.parent().is_some_and(|p| matches!(st.entries.get(p).map(|e| &e.node), Some(MemNode::Dir))) {
                return Err(Self::not_found());
            }
        }
        self.put(path, MemNode::Dir, mode, self.uid, None);
        Ok(())
    }

    fn chmod(&self, path: &Path, mode: u32) -> io::Result<()> {
        lock(&self.state).entries.get_mut(path).map(|e| e.mode = mode).ok_or_else(Self::not_found)
    }

    fn open_read(&self, path: &Path) -> io::Result<(Box<dyn Read + Send>, Stat)> {
        let st = lock(&self.state);
        let e = st.entries.get(path).ok_or_else(Self::not_found)?;
        match &e.node {
            MemNode::File(d) => Ok((Box::new(io::Cursor::new(d.clone())), Self::stat_of(e))),
            MemNode::Symlink(_) => Err(io::Error::other("too many levels of symbolic links")),
            MemNode::Dir => Err(io::Error::other("is a directory")),
        }
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<(String, Stat)>> {
        let st = lock(&self.state);
        match st.entries.get(path).map(|e| &e.node) {
            Some(MemNode::Dir) => {}
            Some(_) => return Err(io::Error::other("not a directory")),
            None => return Err(Self::not_found()),
        }
        Ok(st
            .entries
            .iter()
            .filter(|(p, _)| p.parent() == Some(path) && p.as_path() != path)
            .filter_map(|(p, e)| Some((p.file_name()?.to_string_lossy().into_owned(), Self::stat_of(e))))
            .collect())
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        lock(&self.state).entries.remove(path).map(drop).ok_or_else(Self::not_found)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        let mut st = lock(&self.state);
        let e = st.entries.remove(from).ok_or_else(Self::not_found)?;
        st.entries.insert(to.to_path_buf(), e);
        Ok(())
    }

    fn create_new(&self, path: &Path, mode: u32) -> io::Result<()> {
        if lock(&self.state).entries.contains_key(path) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        if !path.parent().is_some_and(|p| lock(&self.state).entries.contains_key(p)) {
            return Err(Self::not_found());
        }
        self.put(path, MemNode::File(Vec::new()), mode, self.uid, None);
        Ok(())
    }

    fn write_atomic(&self, path: &Path, mode: u32, write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>) -> io::Result<()> {
        let mut buf = Vec::new();
        write(&mut buf)?;
        if !path.parent().is_some_and(|p| lock(&self.state).entries.contains_key(p)) {
            return Err(Self::not_found());
        }
        self.put(path, MemNode::File(buf), mode, self.uid, None);
        Ok(())
    }
}

/// A capture a tool writes into a file [`Artifacts::new_staged`] created.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Staged {
    /// The staging directory.
    pub staging: PathBuf,
    /// The file's path (what the tool writes to).
    pub path: PathBuf,
    /// The file name, which becomes the artifact id.
    pub id: String,
}

/// Where the store's inputs come from.
pub struct Config {
    pub fs: Arc<dyn ArtifactFs>,
    pub env: Arc<dyn Env>,
    pub clock: Arc<dyn Clock>,
    pub ids: Arc<dyn IdGen>,
    /// The current user (Go's `os.Getuid()`).
    pub uid: u32,
}

/// The artifact store (Go's artifact methods on `Server`).
#[derive(Clone)]
pub struct Artifacts {
    fs: Arc<dyn ArtifactFs>,
    env: Arc<dyn Env>,
    clock: Arc<dyn Clock>,
    ids: Arc<dyn IdGen>,
    uid: u32,
    /// Overrides the artifacts directory (Go's `SetArtifactDir`).
    dir: Option<PathBuf>,
    /// Overrides how the home directory is found (Go's `SetHomeDir`).
    home: Option<PathBuf>,
    kind_bytes: i64,
    copy_bytes: i64,
    /// The working directory, for the relative path of a heap dump (Go's `os.Getwd`).
    cwd: Option<Arc<dyn Fn() -> Option<String> + Send + Sync>>,
}

/// Why an artifact could not be served.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotFound;

/// One `resources/read` content item before it is encoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadContents {
    pub uri: String,
    pub mime_type: String,
    pub text: Option<String>,
    pub blob: Option<Vec<u8>>,
}

impl ReadContents {
    /// Go's `contentsResource`: text for a text type, the bytes (base64 on the wire) otherwise.
    pub fn new(uri: &str, mime: &str, data: Vec<u8>) -> ReadContents {
        if text_mime(mime) {
            ReadContents {
                uri: uri.to_string(),
                mime_type: mime.to_string(),
                text: Some(String::from_utf8_lossy(&data).into_owned()),
                blob: None,
            }
        } else {
            ReadContents { uri: uri.to_string(), mime_type: mime.to_string(), text: None, blob: Some(data) }
        }
    }
}

/// Where a `snapshot` artifact is read from (the local snapshot store).
pub trait SnapshotSource: Send + Sync {
    /// The stored snapshot's JSON, `None` when there is none.
    fn snapshot_json(&self, id: &str) -> Option<Vec<u8>>;
    /// Every stored snapshot id, in the store's order.
    fn snapshot_ids(&self) -> Vec<String>;
}

/// No snapshot store.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSnapshots;

impl SnapshotSource for NoSnapshots {
    fn snapshot_json(&self, _: &str) -> Option<Vec<u8>> {
        None
    }
    fn snapshot_ids(&self) -> Vec<String> {
        Vec::new()
    }
}

/// Go's `heapRecord`: the sidecar for a heap dump.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct HeapRecord {
    pid: i64,
    path: String,
    size_bytes: i64,
    created: Option<GoTimeText>,
}

/// A `time.Time` kept as it was written.
#[derive(Clone, Copy, Debug)]
struct GoTimeText(GoTime);

impl Serialize for GoTimeText {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

impl<'de> Deserialize<'de> for GoTimeText {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // Go's `Time.UnmarshalJSON` reads the string's raw bytes: an escaped `Z` fails.
        let raw = Box::<serde_json::value::RawValue>::deserialize(d)?;
        let mut t = GoTime::zero();
        spectra_base::gojsondecode::time_json(raw.get().as_bytes(), &mut t).map_err(serde::de::Error::custom)?;
        Ok(GoTimeText(t))
    }
}

impl Artifacts {
    pub fn new(cfg: Config) -> Artifacts {
        Artifacts {
            fs: cfg.fs,
            env: cfg.env,
            clock: cfg.clock,
            ids: cfg.ids,
            uid: cfg.uid,
            dir: None,
            home: None,
            kind_bytes: 0,
            copy_bytes: 0,
            cwd: None,
        }
    }

    /// The real filesystem under the command layer's environment, clock and user.
    pub fn host(ctx: &spectra_cli::api::Ctx) -> Artifacts {
        let load = Arc::clone(&ctx.load);
        Artifacts::new(Config {
            fs: Arc::new(OsArtifactFs),
            env: Arc::clone(&ctx.env),
            clock: Arc::clone(&ctx.clock),
            ids: Arc::new(spectra_base::idgen::default_generator()),
            uid: u32::try_from(ctx.system.uid()).unwrap_or(u32::MAX),
        })
        .with_cwd(move || load.cwd())
    }

    /// Where a relative heap-dump path is resolved (Go's `filepath.Abs`); without it only
    /// absolute paths are linked.
    #[must_use]
    pub fn with_cwd(mut self, cwd: impl Fn() -> Option<String> + Send + Sync + 'static) -> Artifacts {
        self.cwd = Some(Arc::new(cwd));
        self
    }

    /// Go's `SetArtifactDir`.
    #[must_use]
    pub fn with_dir(mut self, dir: impl Into<PathBuf>) -> Artifacts {
        self.dir = Some(dir.into());
        self
    }

    /// Go's `SetHomeDir`.
    #[must_use]
    pub fn with_home(mut self, home: impl Into<PathBuf>) -> Artifacts {
        self.home = Some(home.into());
        self
    }

    /// Go's `artifactKindBytes` and `artifactCopyBytes` overrides (0 keeps the default).
    #[must_use]
    pub fn with_limits(mut self, kind_bytes: i64, copy_bytes: i64) -> Artifacts {
        self.kind_bytes = kind_bytes;
        self.copy_bytes = copy_bytes;
        self
    }

    /// The filesystem the store works on.
    pub fn fs(&self) -> &Arc<dyn ArtifactFs> {
        &self.fs
    }

    /// Go's `artifactsRoot`: `~/.spectra/artifacts` unless another directory was given, and
    /// the `~/.spectra` parent that must also be safe (`None` for an overridden root).
    pub fn root(&self) -> Result<(PathBuf, Option<PathBuf>), String> {
        if let Some(d) = &self.dir {
            return Ok((d.clone(), None));
        }
        let home = match &self.home {
            Some(h) => h.clone(),
            None => match self.env.var("HOME") {
                Some(h) if !h.is_empty() => PathBuf::from(h),
                _ => return Err("artifacts directory: $HOME is not defined".to_string()),
            },
        };
        let spectra = home.join(".spectra");
        Ok((spectra.join("artifacts"), Some(spectra)))
    }

    fn owned(&self, st: &Stat) -> bool {
        st.uid == self.uid
    }

    /// Go's `checkDir`: `path` must be a real directory the current user owns. With `create`, a
    /// missing directory is made 0700. With `tighten`, an owned directory that is group- or
    /// world-accessible is chmodded to 0700; without it, a group- or world-writable one is
    /// refused.
    fn check_dir(&self, path: &Path, create: bool, tighten: bool) -> io::Result<()> {
        let mut st = self.fs.lstat(path);
        if matches!(&st, Err(e) if e.kind() == io::ErrorKind::NotFound) && create {
            match self.fs.mkdir(path, 0o700) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(io::Error::new(e.kind(), format!("create {}: {e}", path.display()))),
            }
            st = self.fs.lstat(path);
        }
        let st = st?;
        if st.kind != NodeKind::Dir || !self.owned(&st) {
            return Err(unsafe_dir(format!("{} is not a directory owned by the current user", path.display())));
        }
        if tighten && st.mode & 0o777 != 0o700 {
            return self.fs.chmod(path, 0o700).map_err(|e| io::Error::new(e.kind(), format!("tighten {}: {e}", path.display())));
        }
        if st.mode & 0o022 != 0 {
            return Err(unsafe_dir(format!("{} is group- or world-writable", path.display())));
        }
        Ok(())
    }

    /// Go's `artifactKindDir`: the kind's directory after checking `~/.spectra` (for the
    /// default root), the artifacts root and the kind directory itself. `create` makes missing
    /// directories (a save); a read never creates.
    pub fn kind_dir(&self, kind: &str, create: bool) -> io::Result<PathBuf> {
        if !valid_kind(kind) {
            return Err(io::Error::other(format!("unknown artifact kind {}", crate::wire::quote(kind))));
        }
        self.subdir(kind, create)
    }

    /// Go's `artifactStagingDir`: where captures are written before they are published.
    pub fn staging_dir(&self, create: bool) -> io::Result<PathBuf> {
        self.subdir(STAGING_DIR, create)
    }

    fn subdir(&self, name: &str, create: bool) -> io::Result<PathBuf> {
        let (root, spectra) = self.root().map_err(io::Error::other)?;
        if let Some(s) = spectra {
            self.check_dir(&s, create, false)?;
        }
        self.check_dir(&root, create, true)?;
        let dir = root.join(name);
        self.check_dir(&dir, create, false)?;
        Ok(dir)
    }

    /// Go's `openArtifact`: `id` inside `dir`, opened without following a symlink and checked
    /// on the open file (a regular file the current user owns).
    fn open(&self, dir: &Path, id: &str) -> io::Result<(Box<dyn Read + Send>, Stat)> {
        if !valid_id(id) {
            return Err(io::Error::other("invalid artifact id"));
        }
        let (r, st) = self.fs.open_read(&dir.join(id))?;
        if st.kind != NodeKind::File || !self.owned(&st) {
            return Err(io::Error::other("artifact is not a regular file owned by the current user"));
        }
        Ok((r, st))
    }

    /// Go's `newArtifactID`: `<prefix>-<UTC time>-<8 id characters><ext>`.
    pub fn new_id(&self, prefix: &str, ext: &str) -> String {
        let when = self.clock.now().strftime("%Y%m%dT%H%M%SZ");
        let rand: String = self.ids.next().chars().take(8).collect();
        format!("{prefix}-{when}-{rand}{ext}")
    }

    /// Go's `saveArtifact`: stores `data` as a new artifact and returns its link. A failure to
    /// store only means the result carries no link.
    pub fn save(&self, kind: &str, prefix: &str, ext: &str, description: &str, data: &[u8]) -> Option<Link> {
        let dir = self.kind_dir(kind, true).ok()?;
        let id = self.new_id(prefix, ext);
        self.fs.write_atomic(&dir.join(&id), 0o600, &mut |w| w.write_all(data)).ok()?;
        self.sweep(&dir, &id);
        Some(Link {
            uri: uri(kind, &id),
            name: id,
            description: description.to_string(),
            mime_type: mime_for_ext(ext).to_string(),
            size: i64::try_from(data.len()).unwrap_or(i64::MAX),
        })
    }

    /// Go's `newStagedArtifact`: a fresh, empty file in the staging directory for a tool to
    /// capture into (`O_EXCL`, so it is ours and new).
    pub fn new_staged(&self, prefix: &str, ext: &str) -> io::Result<Staged> {
        let staging = self.staging_dir(true)?;
        let id = self.new_id(prefix, ext);
        let path = staging.join(&id);
        self.fs.create_new(&path, 0o600)?;
        Ok(Staged { staging, path, id })
    }

    /// Go's `stagedSize`: checks a capture a tool wrote into a staged file. An empty or
    /// unreadable capture is removed and reports `None`.
    pub fn staged_size(&self, staging: &Path, id: &str) -> Option<i64> {
        let (_, st) = self.open(staging, id).ok()?;
        if st.size == 0 {
            let _ = self.fs.remove(&staging.join(id));
            return None;
        }
        i64::try_from(st.size).ok()
    }

    /// Go's `publishStaged`: moves a finished capture from the staging directory into its kind
    /// directory and links it. Only then can a sweep see it.
    pub fn publish_staged(&self, kind: &str, staging: &Path, id: &str, description: &str, size: i64) -> Option<Link> {
        let dir = self.kind_dir(kind, true).ok()?;
        self.fs.rename(&staging.join(id), &dir.join(id)).ok()?;
        self.sweep(&dir, id);
        Some(Link {
            uri: uri(kind, id),
            name: id.to_string(),
            description: description.to_string(),
            mime_type: mime_for_ext(file_ext(id)).to_string(),
            size,
        })
    }

    /// Go's `artifactCopyLimit`.
    pub fn copy_limit(&self) -> i64 {
        if self.copy_bytes > 0 { self.copy_bytes } else { MAX_COPY }
    }

    /// Go's `copyArtifactTo`: writes the caller's requested copy of a staged capture. `dest` is
    /// replaced atomically, so a symlink there is replaced, not followed, and a capture over the
    /// copy cap fails without touching `dest`.
    pub fn copy_to(&self, staging: &Path, id: &str, dest: &Path) -> Result<(), String> {
        let (mut f, _) = self.open(staging, id).map_err(|e| e.to_string())?;
        let limit = self.copy_limit();
        self.fs
            .write_atomic(dest, 0o600, &mut |w| {
                let n = io::copy(&mut (&mut f).take(u64::try_from(limit).unwrap_or(0) + 1), w)?;
                if i64::try_from(n).unwrap_or(i64::MAX) > limit {
                    return Err(io::Error::other(format!("capture is over the {limit}-byte copy limit")));
                }
                Ok(())
            })
            .map_err(|e| e.to_string())
    }

    /// Go's `registerHeapDump`: links a heap dump through a sidecar record of its metadata and
    /// local path. The dump itself is never served.
    pub fn register_heap_dump(&self, pid: i64, path: &str) -> Option<Link> {
        // Go stats the path as given, which the process resolves against its working directory.
        let abs =
            if path.starts_with('/') { gopath::clean(path) } else { gopath::join(&[&self.cwd.as_ref().and_then(|cwd| cwd())?, path]) };
        let info = self.fs.lstat(Path::new(&abs)).ok()?;
        if info.kind != NodeKind::File {
            return None;
        }
        let rec = HeapRecord {
            pid,
            path: abs,
            size_bytes: i64::try_from(info.size).unwrap_or(i64::MAX),
            created: Some(GoTimeText(GoTime::utc(self.clock.now()))),
        };
        let data = gojson::to_vec(&rec).ok()?;
        let desc = format!("Heap dump of pid {pid} (metadata and local path; the dump itself is not served)");
        let mut link = self.save(KIND_HEAP, &format!("heap-{pid}"), ".json", &desc, &data)?;
        link.size = rec.size_bytes;
        Some(link)
    }

    /// Go's `sweepArtifacts`: deletes a kind's artifacts older than the age limit, then the
    /// oldest until the kind holds at most the size limit. `keep` is never deleted.
    fn sweep(&self, dir: &Path, keep: &str) {
        let (mut items, mut total) = self.inventory(dir, keep);
        if let Ok(st) = self.fs.lstat(&dir.join(keep)) {
            total += i64::try_from(st.size).unwrap_or(i64::MAX);
        }
        let limit = if self.kind_bytes > 0 { self.kind_bytes } else { KIND_BYTES };
        items.sort_by_key(|i| i.mtime);
        for it in items {
            if total <= limit {
                break;
            }
            if self.fs.remove(&dir.join(&it.name)).is_ok() {
                total -= it.size;
            }
        }
    }

    /// Go's `inventoryArtifacts`: every entry of `dir`, deleting those past the age limit and
    /// returning the rest (except `keep`) with their total size.
    fn inventory(&self, dir: &Path, keep: &str) -> (Vec<SweepItem>, i64) {
        let Ok(entries) = self.fs.read_dir(dir) else { return (Vec::new(), 0) };
        let now = self.clock.now();
        let max_age = jiff::SignedDuration::from_secs(MAX_AGE_SECS);
        let (mut items, mut total) = (Vec::new(), 0);
        for (name, st) in entries {
            if name == keep || !valid_id(&name) || st.kind != NodeKind::File || !self.owned(&st) {
                continue;
            }
            if now.duration_since(st.mtime) > max_age {
                let _ = self.fs.remove(&dir.join(&name));
                continue;
            }
            let size = i64::try_from(st.size).unwrap_or(i64::MAX);
            total += size;
            items.push(SweepItem { name, mtime: st.mtime, size });
        }
        (items, total)
    }

    /// Go's `completeArtifactIDs` listing: stored regular artifact ids of `kind` starting with
    /// `prefix`, newest first (ids start with a timestamp), at most [`MAX_DIR_SCAN`] read.
    pub fn list_ids(&self, kind: &str, prefix: &str) -> Vec<String> {
        let Ok(dir) = self.kind_dir(kind, false) else { return Vec::new() };
        let Ok(entries) = self.fs.read_dir(&dir) else { return Vec::new() };
        let mut out: Vec<String> = entries
            .into_iter()
            .take(MAX_DIR_SCAN)
            .filter(|(n, st)| st.kind == NodeKind::File && valid_id(n) && n.starts_with(prefix))
            .map(|(n, _)| n)
            .collect();
        out.sort_by(|a, b| b.cmp(a));
        out
    }

    /// Go's `readArtifact` after the URI is parsed: serves `spectra://artifact/<kind>/<id>`.
    pub fn read(&self, uri: &str, snapshots: &dyn SnapshotSource) -> Result<ReadContents, NotFound> {
        let (kind, id) = parse_uri(uri).ok_or(NotFound)?;
        if kind == KIND_SNAPSHOT {
            return read_snapshot(uri, id, snapshots);
        }
        let dir = self.kind_dir(kind, false).map_err(|_| NotFound)?;
        let (mut f, st) = self.open(&dir, id).map_err(|_| NotFound)?;
        if kind == KIND_HEAP {
            return self.read_heap_record(uri, &mut f);
        }
        // The cap applies to the open file's bytes, so a file that grows after the open still
        // cannot push a larger read through.
        match read_capped(&mut f, MAX_BLOB).map_err(|_| NotFound)? {
            Capped::Data(data) => Ok(ReadContents::new(uri, mime_for_ext(file_ext(id)), data)),
            Capped::Over => Ok(too_large(uri, &dir.join(id).to_string_lossy(), i64::try_from(st.size).unwrap_or(i64::MAX))),
        }
    }

    fn read_heap_record(&self, uri: &str, r: &mut dyn Read) -> Result<ReadContents, NotFound> {
        let Capped::Data(raw) = read_capped(r, MAX_HEAP_RECORD).map_err(|_| NotFound)? else { return Err(NotFound) };
        let rec: HeapRecord = serde_json::from_slice(&raw).map_err(|_| NotFound)?;
        let (size, exists) = match self.fs.lstat(Path::new(&rec.path)) {
            Ok(st) if st.kind == NodeKind::File => (i64::try_from(st.size).unwrap_or(i64::MAX), true),
            _ => (rec.size_bytes, false),
        };
        // Go marshals a map: the keys come out sorted.
        #[derive(Serialize)]
        struct Doc<'a> {
            created: GoTimeText,
            exists: bool,
            kind: &'static str,
            message: &'static str,
            path: &'a str,
            pid: i64,
            served: bool,
            size_bytes: i64,
        }
        let doc = Doc {
            created: rec.created.unwrap_or(GoTimeText(GoTime::zero())),
            exists,
            kind: KIND_HEAP,
            message: "heap dumps can hold secrets and are large; the dump is not served. Analyze it with jvm heap_leak_suspects using dest=path and confirm_sensitive=true.",
            path: &rec.path,
            pid: rec.pid,
            served: false,
            size_bytes: size,
        };
        let out = gojson::to_vec(&doc).map_err(|_| NotFound)?;
        Ok(ReadContents::new(uri, "application/json", out))
    }
}

struct SweepItem {
    name: String,
    mtime: Timestamp,
    size: i64,
}

/// Go's `maxDirScan`: bounds the directory entries read for one completion.
pub const MAX_DIR_SCAN: usize = 2000;

fn unsafe_dir(msg: String) -> io::Error {
    io::Error::other(format!("artifacts directory is unsafe: {msg}"))
}

enum Capped {
    Data(Vec<u8>),
    Over,
}

/// Go's `readCapped`: at most `limit` bytes; `Over` when the reader held more.
fn read_capped(r: &mut dyn Read, limit: usize) -> io::Result<Capped> {
    let mut data = Vec::new();
    r.take(limit as u64 + 1).read_to_end(&mut data)?;
    Ok(if data.len() > limit { Capped::Over } else { Capped::Data(data) })
}

/// Go's `tooLargeResource`: metadata and the local path instead of the bytes.
pub fn too_large(uri: &str, path: &str, size: i64) -> ReadContents {
    // Go marshals a map: the keys come out sorted.
    #[derive(Serialize)]
    struct Doc<'a> {
        max_bytes: usize,
        message: &'static str,
        path: &'a str,
        size_bytes: i64,
        truncated: bool,
    }
    let doc = Doc {
        max_bytes: MAX_BLOB,
        message: "artifact is larger than the resource size cap; read it from the local path",
        path,
        size_bytes: size,
        truncated: true,
    };
    ReadContents::new(uri, "application/json", gojson::to_vec(&doc).unwrap_or_default())
}

fn read_snapshot(uri: &str, id: &str, snapshots: &dyn SnapshotSource) -> Result<ReadContents, NotFound> {
    let raw = snapshots.snapshot_json(id).filter(|r| !r.is_empty()).ok_or(NotFound)?;
    if raw.len() > MAX_BLOB {
        return Ok(too_large(uri, &format!("snapshot store (spectra snapshot get {id})"), i64::try_from(raw.len()).unwrap_or(i64::MAX)));
    }
    Ok(ReadContents::new(uri, "application/json", raw))
}

#[cfg(test)]
mod tests;

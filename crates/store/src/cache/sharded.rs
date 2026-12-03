//! One cache kind on disk (Go's `ShardedStore`).

use std::fs::{DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use jiff::Timestamp;
use serde::Serialize;
use spectra_base::clock::{Clock, SystemClock};
use spectra_base::fs::{FileInfo, FileType, Fs};
use spectra_base::gojson::GoTime;

/// A content-addressed file store for one cache kind (Go's `ShardedStore`). Several share one
/// versioned root (`~/.cache/spectra/v1`). Reads go through `fs`; writes go to the real disk.
pub struct ShardedStore {
    /// `<versionedRoot>/<kind>`.
    root: PathBuf,
    fs: Arc<dyn Fs>,
    /// When set, every [`ShardedStore::put`] sweeps the shard it wrote to.
    max_age: Option<Duration>,
    clock: Mutex<Arc<dyn Clock>>,
}

impl std::fmt::Debug for ShardedStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShardedStore").field("root", &self.root).field("max_age", &self.max_age).finish_non_exhaustive()
    }
}

/// The aggregate stats of one kind (Go's `StoreStats`, which has no JSON tags).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct StoreStats {
    pub kind: String,
    pub entries: i64,
    /// Logical file sizes, as Go's `FileInfo.Size`.
    pub bytes_on_disk: i64,
    /// The newest file's mtime, in UTC; zero when the kind is empty.
    pub last_write: GoTime,
}

impl ShardedStore {
    /// Go's `NewShardedStore`: a store rooted at `<versioned_root>/<kind>`. The directory is
    /// created on the first put.
    pub fn new(versioned_root: &Path, kind: &str, fs: Arc<dyn Fs>) -> ShardedStore {
        ShardedStore { root: versioned_root.join(kind), fs, max_age: None, clock: Mutex::new(Arc::new(SystemClock)) }
    }

    /// Go's `WithMaxAge`: each put then removes files in the shard it wrote to (temp files a
    /// crashed writer left included) last written more than `max_age` ago. An entry is not
    /// refreshed on read.
    pub fn with_max_age(mut self, max_age: Duration) -> ShardedStore {
        self.max_age = (!max_age.is_zero()).then_some(max_age);
        self
    }

    /// Go's `SetClock`: the time pruning compares mtimes against.
    pub fn set_clock(&self, clock: Arc<dyn Clock>) {
        *self.clock.lock().unwrap_or_else(PoisonError::into_inner) = clock;
    }

    /// The age limit [`ShardedStore::with_max_age`] set.
    pub fn max_age(&self) -> Option<Duration> {
        self.max_age
    }

    /// `<versionedRoot>/<kind>`.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The kind: the root's base name.
    pub fn kind(&self) -> String {
        self.root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
    }

    /// Where the entry for `key` lives: `<root>/<hex[:2]>/<hex[2:]>`.
    pub fn path(&self, key: &[u8]) -> PathBuf {
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        let (shard, rest) = hex.split_at(hex.len().min(2));
        self.root.join(shard).join(rest)
    }

    /// Go's `Put`: writes `data` under `key` atomically (a temp file in the shard, then a rename).
    pub fn put(&self, key: &[u8], data: &[u8]) -> io::Result<()> {
        let dest = self.path(key);
        let dir = dest.parent().map(Path::to_path_buf).unwrap_or_else(|| self.root.clone());
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|e| io::Error::new(e.kind(), format!("cache: mkdir {}: {}", dir.display(), spectra_host::goerr::errno_text(&e))))?;
        let (tmp_path, mut tmp) = create_temp(&dir).map_err(|e| io::Error::new(e.kind(), format!("cache: temp file: {e}")))?;
        if let Err(e) = tmp.write_all(data) {
            drop(tmp);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(io::Error::new(e.kind(), format!("cache: write: {e}")));
        }
        drop(tmp);
        std::fs::rename(&tmp_path, &dest)?;
        if self.max_age.is_some() {
            let keep = dest.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            self.prune(&dir, &keep);
        }
        Ok(())
    }

    /// Removes the files in one shard older than the max age, except `keep` (the entry just
    /// written). Best-effort, and the whole shard each time: sharding bounds the work.
    fn prune(&self, dir: &Path, keep: &str) {
        let Some(max_age) = self.max_age else { return };
        let Ok(entries) = self.fs.read_dir(dir) else { return };
        let now = self.clock.lock().unwrap_or_else(PoisonError::into_inner).now();
        let span = jiff::SignedDuration::try_from(max_age).unwrap_or(jiff::SignedDuration::MAX);
        let cutoff = now.checked_sub(span).unwrap_or(Timestamp::MIN);
        for e in entries {
            if e.file_type == FileType::Dir || e.name == keep {
                continue;
            }
            let path = dir.join(&e.name);
            let Ok(info) = self.fs.symlink_metadata(&path) else { continue };
            if mtime(&info).is_some_and(|m| m < cutoff) {
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    /// Go's `Get`: the data under `key`, `None` on a miss.
    pub fn get(&self, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        match self.fs.read(&self.path(key)) {
            Ok(data) => Ok(Some(data)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Go's `Has`: whether `key` exists, without reading it.
    pub fn has(&self, key: &[u8]) -> bool {
        self.fs.metadata(&self.path(key)).is_ok()
    }

    /// Go's `ReadAt`: an open file for a large blob, `None` on a miss.
    #[allow(clippy::disallowed_methods)] // reason: handing back a raw File for ReadAt is not expressible through Fs
    pub fn open(&self, key: &[u8]) -> io::Result<Option<std::fs::File>> {
        match std::fs::File::open(self.path(key)) {
            Ok(f) => Ok(Some(f)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Go's `Stats`: entries, bytes and the newest mtime under the root (Go's `WalkDir`, which
    /// reads entries with lstat). A missing root is an empty kind.
    pub fn stats(&self) -> io::Result<StoreStats> {
        let mut st = StoreStats { kind: self.kind(), ..StoreStats::default() };
        match self.fs.symlink_metadata(&self.root) {
            Ok(info) if info.file_type == FileType::Dir => {}
            Ok(info) => {
                add(&mut st, &info);
                return Ok(st);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(st),
            Err(e) => return Err(e),
        }
        self.walk(&self.root, &mut st)?;
        Ok(st)
    }

    fn walk(&self, dir: &Path, st: &mut StoreStats) -> io::Result<()> {
        let entries = self.fs.read_dir(dir).map_err(|e| path_err("open", dir, &e))?;
        for e in entries {
            let path = dir.join(&e.name);
            if e.file_type == FileType::Dir {
                self.walk(&path, st)?;
                continue;
            }
            let info = self.fs.symlink_metadata(&path).map_err(|err| path_err("lstat", &path, &err))?;
            add(st, &info);
        }
        Ok(())
    }

    /// Go's `Clear`: removes everything under the root, keeping the root itself.
    pub fn clear(&self) -> io::Result<()> {
        let entries = match self.fs.read_dir(&self.root) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(path_err("open", &self.root, &e)),
        };
        for e in entries {
            let path = self.root.join(&e.name);
            let removed = if e.file_type == FileType::Dir { std::fs::remove_dir_all(&path) } else { std::fs::remove_file(&path) };
            match removed {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(path_err("unlinkat", &path, &err)),
            }
        }
        Ok(())
    }
}

/// The classifier's disk cache (`spectra_host::classify::Store`, which Go's `*ShardedStore`
/// satisfies).
impl spectra_host::classify::Store for ShardedStore {
    fn get(&self, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        ShardedStore::get(self, key)
    }

    fn put(&self, key: &[u8], data: &[u8]) -> io::Result<()> {
        ShardedStore::put(self, key, data)
    }
}

fn add(st: &mut StoreStats, info: &FileInfo) {
    st.entries += 1;
    st.bytes_on_disk += i64::try_from(info.len).unwrap_or(i64::MAX);
    if let Some(m) = mtime(info)
        && m > st.last_write.instant
    {
        st.last_write = GoTime::utc(m);
    }
}

fn mtime(info: &FileInfo) -> Option<Timestamp> {
    let (secs, nanos) = info.modified?;
    Timestamp::new(secs, i32::try_from(nanos).ok()?).ok()
}

/// Go's `*PathError` text, keeping the error kind.
fn path_err(op: &str, path: &Path, e: &io::Error) -> io::Error {
    io::Error::new(e.kind(), spectra_host::goerr::path_error(op, &path.to_string_lossy(), e))
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Go's `os.CreateTemp(dir, ".tmp-")`: a new `.tmp-<digits>` file, mode 0600.
#[allow(clippy::disallowed_methods)] // reason: the blob store writer creates its own temp file
fn create_temp(dir: &Path) -> io::Result<(PathBuf, std::fs::File)> {
    let seed = u64::from(std::process::id()).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    loop {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let suffix = (seed ^ n.wrapping_mul(0xBF58_476D_1CE4_E5B9)) % 4_294_967_296;
        let path = dir.join(format!(".tmp-{suffix}"));
        match OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path) {
            Ok(f) => return Ok((path, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(io::Error::new(e.kind(), spectra_host::goerr::path_error("open", &path.to_string_lossy(), &e))),
        }
    }
}

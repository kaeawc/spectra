//! The launchd checks' filesystem seam (Go's `LaunchdFS`): lstat with owners, modes and inodes,
//! directory listings, no-follow opens with the descriptor's fstat, and symlink resolution.
//! Modes are Go `fs.FileMode` bits, so refusal texts print them as Go does.

use std::io::Read;

use spectra_host::goerr;

/// Go's `fs.ModeDir`.
pub const MODE_DIR: u32 = 1 << 31;
/// Go's `fs.ModeSymlink`.
pub const MODE_SYMLINK: u32 = 1 << 27;
/// Go's `fs.ModeDevice`.
pub const MODE_DEVICE: u32 = 1 << 26;
/// Go's `fs.ModeNamedPipe`.
pub const MODE_NAMED_PIPE: u32 = 1 << 25;
/// Go's `fs.ModeSocket`.
pub const MODE_SOCKET: u32 = 1 << 24;
/// Go's `fs.ModeSetuid`.
pub const MODE_SETUID: u32 = 1 << 23;
/// Go's `fs.ModeSetgid`.
pub const MODE_SETGID: u32 = 1 << 22;
/// Go's `fs.ModeCharDevice`.
pub const MODE_CHAR_DEVICE: u32 = 1 << 21;
/// Go's `fs.ModeSticky`.
pub const MODE_STICKY: u32 = 1 << 20;
/// Go's `fs.ModeIrregular`.
pub const MODE_IRREGULAR: u32 = 1 << 19;
/// Go's `fs.ModeType`.
pub const MODE_TYPE: u32 = MODE_DIR | MODE_SYMLINK | MODE_NAMED_PIPE | MODE_SOCKET | MODE_DEVICE | MODE_CHAR_DEVICE | MODE_IRREGULAR;

/// What the launchd checks need from lstat or fstat (Go's `FileMeta`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileMeta {
    /// Go `fs.FileMode` bits.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub dev: u64,
    pub ino: u64,
    pub size: i64,
    /// The modification time in nanoseconds since the Unix epoch.
    pub mtime_ns: i64,
}

impl FileMeta {
    pub fn is_dir(&self) -> bool {
        self.mode & MODE_DIR != 0
    }

    pub fn is_symlink(&self) -> bool {
        self.mode & MODE_SYMLINK != 0
    }

    /// Go's `Mode.IsRegular()`.
    pub fn is_regular(&self) -> bool {
        self.mode & MODE_TYPE == 0
    }

    /// Go's `Mode.Perm()`.
    pub fn perm(&self) -> u32 {
        self.mode & 0o777
    }
}

/// Go's `FileMode.String()` of a permission-only mode (`-rw-r--r--`).
pub fn perm_string(perm: u32) -> String {
    let mut s = String::from("-");
    for (i, c) in "rwxrwxrwx".chars().enumerate() {
        s.push(if perm & (1 << (8 - i)) != 0 { c } else { '-' });
    }
    s
}

/// A filesystem error: Go's text, and whether it is `fs.ErrNotExist`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsError {
    pub text: String,
    pub not_exist: bool,
}

impl FsError {
    pub fn other(text: impl Into<String>) -> FsError {
        FsError { text: text.into(), not_exist: false }
    }
}

impl std::fmt::Display for FsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

/// Every read the launchd checks make.
pub trait LaunchdFs: Send + Sync {
    /// Describes `path` without following a final symlink.
    fn lstat(&self, path: &str) -> Result<FileMeta, FsError>;
    /// The names in `dir`, sorted.
    fn read_dir(&self, dir: &str) -> Result<Vec<String>, FsError>;
    /// Opens `path` read-only with `O_NOFOLLOW` and returns the descriptor's fstat.
    fn open_no_follow(&self, path: &str) -> Result<(Box<dyn Read + Send>, FileMeta), FsError>;
    /// Resolves every symlink in `path`.
    fn eval_symlinks(&self, path: &str) -> Result<String, FsError>;
}

/// The real filesystem (Go's `osLaunchdFS`).
pub struct OsLaunchdFs;

fn os_err(op: &str, path: &str, e: &std::io::Error) -> FsError {
    FsError { text: goerr::path_error(op, path, e), not_exist: e.kind() == std::io::ErrorKind::NotFound }
}

/// Go's `os.fileStat` mode from a Unix `st_mode`.
pub fn go_mode(st_mode: u32) -> u32 {
    let mut mode = st_mode & 0o777;
    match st_mode & 0o170_000 {
        0o060_000 | 0o160_000 => mode |= MODE_DEVICE,
        0o020_000 => mode |= MODE_DEVICE | MODE_CHAR_DEVICE,
        0o040_000 => mode |= MODE_DIR,
        0o010_000 => mode |= MODE_NAMED_PIPE,
        0o120_000 => mode |= MODE_SYMLINK,
        0o140_000 => mode |= MODE_SOCKET,
        _ => {}
    }
    if st_mode & 0o2000 != 0 {
        mode |= MODE_SETGID;
    }
    if st_mode & 0o4000 != 0 {
        mode |= MODE_SETUID;
    }
    if st_mode & 0o1000 != 0 {
        mode |= MODE_STICKY;
    }
    mode
}

/// [`FileMeta`] of real metadata.
pub fn meta_of(m: &std::fs::Metadata) -> FileMeta {
    use std::os::unix::fs::MetadataExt;
    FileMeta {
        mode: go_mode(m.mode()),
        uid: m.uid(),
        gid: m.gid(),
        dev: m.dev(),
        ino: m.ino(),
        size: m.size().try_into().unwrap_or(i64::MAX),
        mtime_ns: m.mtime().saturating_mul(1_000_000_000).saturating_add(m.mtime_nsec()),
    }
}

impl LaunchdFs for OsLaunchdFs {
    #[allow(clippy::disallowed_methods)] // the helper reads root-owned system paths itself
    fn lstat(&self, path: &str) -> Result<FileMeta, FsError> {
        std::fs::symlink_metadata(path).map(|m| meta_of(&m)).map_err(|e| os_err("lstat", path, &e))
    }

    #[allow(clippy::disallowed_methods)] // the helper reads root-owned system paths itself
    fn read_dir(&self, dir: &str) -> Result<Vec<String>, FsError> {
        let entries = std::fs::read_dir(dir).map_err(|e| os_err("open", dir, &e))?;
        let mut names = Vec::new();
        for e in entries {
            let e = e.map_err(|e| os_err("readdirent", dir, &e))?;
            names.push(e.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }

    #[allow(clippy::disallowed_methods)] // reason: the real O_NOFOLLOW|O_NONBLOCK open seam
    fn open_no_follow(&self, path: &str) -> Result<(Box<dyn Read + Send>, FileMeta), FsError> {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK: a FIFO planted where a plist is expected must not hang the helper;
        // regular files ignore the flag.
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(spectra_sys::term::O_NOFOLLOW | spectra_sys::term::O_NONBLOCK)
            .open(path)
            .map_err(|e| os_err("open", path, &e))?;
        let meta = f.metadata().map_err(|e| os_err("stat", path, &e))?;
        Ok((Box::new(f), meta_of(&meta)))
    }

    fn eval_symlinks(&self, path: &str) -> Result<String, FsError> {
        std::fs::canonicalize(path).map(|p| p.to_string_lossy().into_owned()).map_err(|e| os_err("lstat", path, &e))
    }
}

/// Go's `errTooLarge`.
const TOO_LARGE: &str = "file too large";

/// Go's `readNoFollow`: opens `path` without following a symlink, requires the descriptor to be
/// the file lstat saw (same device, inode, size, mtime and type), and reads at most `limit`
/// bytes.
pub fn read_no_follow(fs: &dyn LaunchdFs, path: &str, lst: &FileMeta, limit: i64) -> Result<(Vec<u8>, FileMeta), String> {
    let (mut rc, meta) = fs.open_no_follow(path).map_err(|e| format!("open {path}: {e}"))?;
    if !same_file(lst, &meta) {
        return Err(format!("{path} changed between lstat and open"));
    }
    if meta.size > limit {
        return Err(format!("{path}: {TOO_LARGE} ({} bytes, limit {limit})", meta.size));
    }
    let mut data = Vec::new();
    let cap = u64::try_from(limit).unwrap_or(0).saturating_add(1);
    (&mut rc).take(cap).read_to_end(&mut data).map_err(|e| format!("read {path}: {}", goerr::errno_text(&e)))?;
    let n = i64::try_from(data.len()).unwrap_or(i64::MAX);
    if n > limit || n != meta.size {
        return Err(format!("{path} changed while it was read"));
    }
    Ok((data, meta))
}

/// Go's `sameFile`.
pub fn same_file(a: &FileMeta, b: &FileMeta) -> bool {
    a.dev == b.dev && a.ino == b.ino && a.size == b.size && a.mtime_ns == b.mtime_ns && a.mode & MODE_TYPE == b.mode & MODE_TYPE
}

/// Go's `writableByOthers`: group or world write.
pub fn writable_by_others(m: &FileMeta) -> bool {
    m.perm() & 0o022 != 0
}

/// Go's `rootDir`: a real directory owned by root and not writable by group or others.
pub fn root_dir(fs: &dyn LaunchdFs, path: &str) -> Result<FileMeta, String> {
    let m = fs.lstat(path).map_err(|e| e.text)?;
    if m.is_symlink() {
        return Err(format!("{path} is a symbolic link"));
    }
    if !m.is_dir() {
        return Err(format!("{path} is not a directory"));
    }
    if m.uid != 0 {
        return Err(format!("{path} is owned by uid {}, not root", m.uid));
    }
    if writable_by_others(&m) {
        return Err(format!("{path} is writable by group or others (mode {})", perm_string(m.perm())));
    }
    Ok(m)
}

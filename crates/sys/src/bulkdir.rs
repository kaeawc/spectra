//! A directory listing with each entry's type, allocation and inode identity from macOS
//! `getattrlistbulk(2)` (Go's `internal/fsbulk` and `storagestate/walk_darwin.go`): one call
//! returns a batch of entries instead of one `lstat` each. Other systems have no bulk call;
//! [`BulkReader::read_dir`] reports [`io::ErrorKind::Unsupported`] there and callers `lstat`.
//!
//! The record decoder is plain Rust and builds everywhere, so its bounds checks are tested on
//! every host.

use std::io;
use std::path::Path;

/// What an entry is (`fsobj_type_t` from `<sys/vnode.h>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjType {
    File,
    Dir,
    Symlink,
    Other,
}

/// One directory entry as `getattrlistbulk` reported it. A field the filesystem could not supply
/// is `None`; `errno` is the entry's `ATTR_CMN_ERROR`, 0 when its attributes are good.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BulkEntry {
    /// The raw name bytes (no NUL).
    pub name: Vec<u8>,
    pub obj_type: Option<ObjType>,
    pub errno: u32,
    /// Allocation in 512-byte blocks, as `lstat`'s `st_blocks` derives it from the same
    /// `ATTR_FILE_ALLOCSIZE` (all forks, rounded up). Non-directories only.
    pub blocks: Option<u64>,
    /// `(st_dev, st_ino, st_nlink)`; `dev` is sign-extended as `stat`'s `i32` `st_dev` widens.
    /// Non-directories only.
    pub link: Option<(u64, u64, u64)>,
}

impl BulkEntry {
    /// Whether this entry carries everything an `lstat` would give the footprint walk: a type
    /// and, for a non-directory, its allocation and link identity.
    pub fn complete(&self) -> bool {
        match self.obj_type {
            None => false,
            Some(_) if self.errno != 0 => false,
            Some(ObjType::Dir) => true,
            Some(_) => self.blocks.is_some() && self.link.is_some(),
        }
    }
}

// <sys/attr.h> bits. Kept here rather than taken from `libc` so the decoder builds on Linux.
const ATTR_CMN_NAME: u32 = 0x0000_0001;
const ATTR_CMN_DEVID: u32 = 0x0000_0002;
const ATTR_CMN_OBJTYPE: u32 = 0x0000_0008;
const ATTR_CMN_FILEID: u32 = 0x0200_0000;
const ATTR_CMN_ERROR: u32 = 0x2000_0000;
const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;
const ATTR_FILE_LINKCOUNT: u32 = 0x0000_0001;
const ATTR_FILE_ALLOCSIZE: u32 = 0x0000_0004;

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const COMMON_ATTRS: u32 = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_DEVID | ATTR_CMN_OBJTYPE | ATTR_CMN_FILEID | ATTR_CMN_ERROR;
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const FILE_ATTRS: u32 = ATTR_FILE_LINKCOUNT | ATTR_FILE_ALLOCSIZE;

const VREG: u32 = 1;
const VDIR: u32 = 2;
const VLNK: u32 = 5;

// The record layout under FSOPT_PACK_INVAL_ATTRS: every requested attribute is packed (invalid
// ones zeroed), so offsets do not depend on what the filesystem returned. ATTR_CMN_ERROR is packed
// right after ATTR_CMN_RETURNED_ATTRS; the rest follow in bit order. File attributes are present
// only on non-directory records.
const OFF_RETURNED: usize = 4; // attribute_set_t: common, vol, dir, file, fork
const OFF_ERROR: usize = OFF_RETURNED + 20; // u_int32_t
const OFF_NAME_REF: usize = OFF_ERROR + 4; // attrreference_t { int32 offset, u_int32 length }
const OFF_DEVID: usize = OFF_NAME_REF + 8; // dev_t (int32)
const OFF_OBJTYPE: usize = OFF_DEVID + 4; // fsobj_type_t
const OFF_FILEID: usize = OFF_OBJTYPE + 4; // u_int64_t
const OFF_LINKCOUNT: usize = OFF_FILEID + 8; // u_int32_t
const OFF_ALLOCSIZE: usize = OFF_LINKCOUNT + 4; // off_t
const MIN_COMMON_LEN: usize = OFF_LINKCOUNT;
const MIN_FILE_LEN: usize = OFF_ALLOCSIZE + 8;

/// The result buffer per call; larger means fewer calls on wide directories.
#[cfg(target_os = "macos")]
const BUF_SIZE: usize = 128 << 10;

fn malformed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "getattrlistbulk: malformed record")
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

/// The name an `attrreference_t` at `at` points to: its offset is relative to the reference
/// itself and its length counts the NUL.
fn name_at(rec: &[u8], at: usize) -> io::Result<Vec<u8>> {
    let rel = i64::from(u32_at(rec, at).ok_or_else(malformed)? as i32);
    let len = usize::try_from(u32_at(rec, at + 4).ok_or_else(malformed)?).map_err(|_| malformed())?;
    let start = usize::try_from(i64::try_from(at).map_err(|_| malformed())? + rel).map_err(|_| malformed())?;
    let bytes = start.checked_add(len).and_then(|end| rec.get(start..end)).filter(|b| !b.is_empty()).ok_or_else(malformed)?;
    let name = bytes.split(|&c| c == 0).next().unwrap_or_default();
    if name.is_empty() {
        return Err(malformed());
    }
    Ok(name.to_vec())
}

fn obj_type(t: u32) -> ObjType {
    match t {
        VREG => ObjType::File,
        VDIR => ObjType::Dir,
        VLNK => ObjType::Symlink,
        _ => ObjType::Other,
    }
}

/// Decodes one record, which the caller has already cut to its declared length.
fn decode_record(rec: &[u8]) -> io::Result<BulkEntry> {
    let ret_common = u32_at(rec, OFF_RETURNED).ok_or_else(malformed)?;
    let ret_file = u32_at(rec, OFF_RETURNED + 12).ok_or_else(malformed)?;
    if ret_common & ATTR_CMN_NAME == 0 {
        return Err(malformed());
    }
    let mut e = BulkEntry { name: name_at(rec, OFF_NAME_REF)?, obj_type: None, errno: 0, blocks: None, link: None };
    if ret_common & ATTR_CMN_ERROR != 0 {
        e.errno = u32_at(rec, OFF_ERROR).ok_or_else(malformed)?;
    }
    if ret_common & ATTR_CMN_OBJTYPE != 0 {
        e.obj_type = Some(obj_type(u32_at(rec, OFF_OBJTYPE).ok_or_else(malformed)?));
    }
    if e.obj_type == Some(ObjType::Dir) || rec.len() < MIN_FILE_LEN {
        return Ok(e);
    }
    if ret_file & ATTR_FILE_ALLOCSIZE != 0 {
        // off_t is signed; a negative allocation is unknown.
        let alloc = u64_at(rec, OFF_ALLOCSIZE).and_then(|v| i64::try_from(v).ok());
        e.blocks = alloc.map(|a| u64::try_from(a).unwrap_or(0).div_ceil(512));
    }
    let id_bits = ATTR_CMN_DEVID | ATTR_CMN_FILEID;
    if ret_common & id_bits == id_bits && ret_file & ATTR_FILE_LINKCOUNT != 0 {
        let dev = u32_at(rec, OFF_DEVID).map(|d| i64::from(d as i32) as u64);
        let ino = u64_at(rec, OFF_FILEID);
        let nlink = u32_at(rec, OFF_LINKCOUNT);
        if let (Some(dev), Some(ino), Some(nlink)) = (dev, ino, nlink) {
            e.link = Some((dev, ino, u64::from(nlink)));
        }
    }
    Ok(e)
}

/// Decodes `n` records from `buf` into `out`, never reading past `buf` or a record's own length.
pub fn decode_records(buf: &[u8], n: usize, out: &mut Vec<BulkEntry>) -> io::Result<()> {
    let mut off = 0usize;
    for _ in 0..n {
        let len = usize::try_from(u32_at(buf, off).ok_or_else(malformed)?).map_err(|_| malformed())?;
        if len < MIN_COMMON_LEN {
            return Err(malformed());
        }
        let rec = off.checked_add(len).and_then(|end| buf.get(off..end)).ok_or_else(malformed)?;
        out.push(decode_record(rec)?);
        off += len;
    }
    Ok(())
}

/// Reusable bulk-listing state: one result buffer for every directory a walk reads.
#[derive(Debug, Default)]
pub struct BulkReader {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    buf: Vec<u8>,
}

impl BulkReader {
    pub fn new() -> Self {
        BulkReader::default()
    }

    /// Every entry of the directory at `path` (not following a final symlink), in the order the
    /// directory lists them. Any failure (open, a read, a malformed record) fails the whole
    /// listing, so a caller can fall back to `read_dir` + `lstat` and keep their semantics.
    #[cfg(target_os = "macos")]
    pub fn read_dir(&mut self, path: &Path) -> io::Result<Vec<BulkEntry>> {
        use std::os::unix::ffi::OsStrExt;
        let cpath = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let fd = open_dir(&cpath)?;
        if self.buf.len() != BUF_SIZE {
            self.buf = vec![0u8; BUF_SIZE];
        }
        let mut out = Vec::new();
        let res = loop {
            match bulk_read(fd.0, &mut self.buf) {
                Ok(0) => break Ok(()),
                Ok(n) => {
                    if let Err(e) = decode_records(&self.buf, n, &mut out) {
                        break Err(e);
                    }
                }
                Err(e) => break Err(e),
            }
        };
        res.map(|()| out)
    }

    /// No bulk call off macOS.
    #[cfg(not(target_os = "macos"))]
    pub fn read_dir(&mut self, _path: &Path) -> io::Result<Vec<BulkEntry>> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "getattrlistbulk: macOS only"))
    }
}

/// A directory descriptor closed on drop.
#[cfg(target_os = "macos")]
struct Fd(libc::c_int);

#[cfg(target_os = "macos")]
impl Drop for Fd {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a descriptor this process opened and nothing else closes.
        unsafe { libc::close(self.0) };
    }
}

#[cfg(target_os = "macos")]
fn open_dir(path: &std::ffi::CStr) -> io::Result<Fd> {
    loop {
        // SAFETY: `path` is a valid NUL-terminated string that outlives the call.
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if fd >= 0 {
            return Ok(Fd(fd));
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// One `getattrlistbulk` call: the number of records packed into `buf`, 0 at the end.
#[cfg(target_os = "macos")]
fn bulk_read(fd: libc::c_int, buf: &mut [u8]) -> io::Result<usize> {
    let mut al = libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: COMMON_ATTRS,
        volattr: 0,
        dirattr: 0,
        fileattr: FILE_ATTRS,
        forkattr: 0,
    };
    loop {
        // SAFETY: `al` is a valid attrlist the call only reads; `buf` has `buf.len()` writable
        // bytes and that length is passed, so the kernel writes within it.
        let n = unsafe {
            libc::getattrlistbulk(
                fd,
                (&raw mut al).cast::<libc::c_void>(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                u64::from(libc::FSOPT_PACK_INVAL_ATTRS),
            )
        };
        if n >= 0 {
            return usize::try_from(n).map_err(|_| malformed());
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

#[cfg(test)]
mod tests;

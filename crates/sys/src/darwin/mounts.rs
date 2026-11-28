//! The macOS mount table (`getfsstat(2)`), which Go's `storagestate` reads through
//! `unix.Getfsstat`.

use std::ffi::{CStr, c_char, c_int};
use std::io;

/// One mounted filesystem: the statfs fields `spectra storage` reports.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MountEntry {
    pub device: String,
    pub mount_point: String,
    pub fs_type: String,
    pub block_size: u32,
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub flags: u32,
    pub flags_ext: u32,
}

/// `getfsstat(2)` with `MNT_NOWAIT`: the kernel's cached view, without polling each filesystem.
pub fn getfsstat() -> io::Result<Vec<MountEntry>> {
    // SAFETY: a null buffer asks only for the number of mounted filesystems.
    let n = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let count = usize::try_from(n).unwrap_or(0);
    // SAFETY: an all-zero statfs is valid (integers and char arrays).
    let mut raw: Vec<libc::statfs> = vec![unsafe { std::mem::zeroed() }; count];
    let bytes = c_int::try_from(count * std::mem::size_of::<libc::statfs>()).map_err(io::Error::other)?;
    // SAFETY: `raw` holds `count` statfs structs, `bytes` bytes, and the kernel writes at most
    // that many.
    let got = unsafe { libc::getfsstat(raw.as_mut_ptr(), bytes, libc::MNT_NOWAIT) };
    if got < 0 {
        return Err(io::Error::last_os_error());
    }
    raw.truncate(usize::try_from(got).unwrap_or(0));
    Ok(raw.iter().map(entry).collect())
}

fn entry(s: &libc::statfs) -> MountEntry {
    MountEntry {
        device: c_string(&s.f_mntfromname),
        mount_point: c_string(&s.f_mntonname),
        fs_type: c_string(&s.f_fstypename),
        block_size: s.f_bsize,
        blocks: s.f_blocks,
        bfree: s.f_bfree,
        bavail: s.f_bavail,
        files: s.f_files,
        ffree: s.f_ffree,
        flags: s.f_flags,
        flags_ext: s.f_flags_ext,
    }
}

/// A NUL-terminated C char array as text (Go's `cString`).
fn c_string(buf: &[c_char]) -> String {
    match CStr::from_bytes_until_nul(
        // SAFETY: c_char and u8 have the same size and alignment; the slice is valid for its length.
        unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), buf.len()) },
    ) {
        Ok(c) => c.to_string_lossy().into_owned(),
        Err(_) => String::from_utf8_lossy(
            // SAFETY: as above.
            unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), buf.len()) },
        )
        .into_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mount_table_has_the_root() {
        let mounts = getfsstat().expect("getfsstat");
        assert!(mounts.iter().any(|m| m.mount_point == "/"), "{mounts:?}");
        assert!(mounts.iter().all(|m| m.block_size > 0));
    }
}

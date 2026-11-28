//! The user database (Go's `os/user.LookupId`): a uid's login name and home directory through
//! `getpwuid_r`.

use std::ffi::CStr;
use std::io;

/// One `passwd` entry: what Go's `user.User` keeps as `Username` and `HomeDir`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub home: String,
}

/// The entry for `uid`; `Ok(None)` when no user has it (Go's `user.UnknownUserIdError`).
pub fn lookup_uid(uid: u32) -> io::Result<Option<User>> {
    let mut size = 1024usize;
    loop {
        let mut buf = vec![0 as libc::c_char; size];
        // SAFETY: an all-zero passwd is a valid out-parameter for getpwuid_r.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: every pointer is valid and writable for the call, `buf` is `size` bytes long,
        // and getpwuid_r writes the strings it returns into `buf`, which outlives their use below.
        let rc = unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) };
        if rc == libc::ERANGE && size < 1 << 20 {
            size *= 2;
            continue;
        }
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        if result.is_null() {
            return Ok(None);
        }
        let text = |p: *const libc::c_char| {
            if p.is_null() {
                return String::new();
            }
            // SAFETY: on success pw_name and pw_dir point at NUL-terminated strings inside `buf`,
            // which is still alive.
            unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
        };
        return Ok(Some(User { name: text(pwd.pw_name), home: text(pwd.pw_dir) }));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn root_is_uid_zero() {
        let root = super::lookup_uid(0).expect("getpwuid_r").expect("uid 0 exists");
        assert_eq!(root.name, "root");
        assert!(!root.home.is_empty());
    }
}
